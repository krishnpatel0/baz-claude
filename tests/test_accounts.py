"""accounts: storage per program/target, alias rules, mail parsing; no mailbox is contacted."""

from __future__ import annotations

import email
import json
from email import policy

import pytest

from baz import accounts as acc
from baz import baz_config, common


@pytest.fixture
def env(tmp_path, monkeypatch):
    home, hunt = tmp_path / "baz", tmp_path / "hunt"
    hunt.mkdir()
    monkeypatch.setenv("HUNT_DIR", str(hunt))
    acc._handed_out.clear()
    monkeypatch.setattr(acc, "baz_home", lambda: home)
    monkeypatch.setattr(baz_config, "_file_env", dict)
    for name in ("BAZ_RESEARCH_EMAIL", "BAZ_MAIL_USER", "H1_API_USERNAME", "BUGCROWD_USERNAME",
                 "BAZ_MAIL_APP_PASSWORD", "BAZ_RESEARCH_EMAIL_APP_PASSWORD"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("BAZ_RESEARCH_EMAIL", "res@gmail.com")
    monkeypatch.setenv("BAZ_MAIL_USER", "ops@gmail.com")
    monkeypatch.setenv("H1_API_USERNAME", "hunter")
    monkeypatch.setenv("BUGCROWD_USERNAME", "bchunter")
    return home, hunt


def program(hunt, platform):
    (hunt / "program").mkdir()
    (hunt / "program" / "scope.json").write_text(json.dumps({"platform": platform, "handle": "acme"}))


def test_hackerone_alias_first_research_second(env):
    program(env[1], "hackerone")
    out = json.loads(acc.test_accounts("new_identity"))
    assert out["email"] == "hunter+1@wearehackerone.com" and out["alternate_email"] == "res+1@gmail.com"


def test_bugcrowd_research_first_alias_second(env):
    program(env[1], "bugcrowd")
    out = json.loads(acc.test_accounts("new_identity"))
    assert out["email"] == "res+1@gmail.com" and out["alternate_email"] == "bchunter+1@bugcrowdninja.com"


def test_no_program_research_then_operator_mailbox(env):
    out = json.loads(acc.test_accounts("new_identity"))
    assert out["email"] == "res+1@gmail.com" and out["alternate_email"] == "ops+1@gmail.com"
    assert len(out["password"]) == 16


def test_identities_are_never_handed_out_twice_and_saved_ones_are_skipped(env):
    first = json.loads(acc.test_accounts("new_identity"))
    second = json.loads(acc.test_accounts("new_identity"))
    assert first["email"] != second["email"]
    acc.test_accounts("save", "shop.example", second["email"], "pw")
    acc._handed_out.clear()
    assert json.loads(acc.test_accounts("new_identity"))["email"] == "res+1@gmail.com"


def test_save_list_update_roundtrip_in_program_folder(env):
    program(env[1], "bugcrowd")
    acc.test_accounts("save", "https://www.shop.example/login", "a@x.io", "pw1", role="attacker")
    acc.test_accounts("save", "www.shop.example", "A@x.io", "pw2")  # same account: updated
    acc.test_accounts("update", "www.shop.example", "a@x.io", status="blocked", agent="s1")
    listed = json.loads(acc.test_accounts("list", "www.shop.example"))
    assert listed["total"] == 1 and listed["accounts"][0]["password"] == "pw2"
    assert listed["accounts"][0]["role"] == "attacker" and listed["accounts"][0]["status"] == "blocked"
    assert listed["file"].replace("\\", "/").endswith("baz/programs/bugcrowd-acme/accounts.json")
    with pytest.raises(ValueError, match="No saved account"):
        acc.test_accounts("update", "www.shop.example", "nobody@x.io")


def test_accounts_without_program_are_kept_per_first_target(env):
    (env[1] / "hunt.json").write_text(json.dumps({"targets": ["https://App.Shop.Example:8443/x"]}))
    acc.test_accounts("save", "app.shop.example", "a@x.io", "pw")
    assert (env[0] / "accounts" / "app.shop.example.json").is_file()


def test_missing_mailbox_password_is_explained_without_secrets(env):
    with pytest.raises(RuntimeError, match="No mailbox can be read"):
        acc.read_mail("res+1@gmail.com", wait=0)


def test_mailbox_choice_by_address(env):
    boxes = [("ops@gmail.com", "p1"), ("res@gmail.com", "p2")]
    assert acc.mailboxes_for("res+7@gmail.com", boxes) == [boxes[1]]
    assert acc.mailboxes_for("hunter+1@wearehackerone.com", boxes) == boxes


def test_login_errors_never_show_the_app_password():
    assert "hunter2" not in acc._clean_error(OSError("auth failed for hunter2"), [("a@b.c", "hunter2")])


MAIL = (b"From: Shop <no-reply@shop.example>\r\nTo: res+1@gmail.com\r\nSubject: Your verification code\r\n"
        b"Date: Mon, 01 Jan 2024 10:00:00 +0000\r\nContent-Type: text/html\r\n\r\n"
        b"<p>Your code is 482913</p><p>\xc2\xa9 2024</p><a href='https://shop.example/verify?t=abc'>Confirm email</a>"
        b"<a href='https://shop.example/help'>Help</a>")


def test_codes_and_confirm_links_are_extracted():
    info = acc.extract(email.message_from_bytes(MAIL, policy=policy.default))
    assert info["codes"] == ["482913"] and info["links"][0] == "https://shop.example/verify?t=abc"
    assert "2024" not in info["codes"]


def test_near_miss_names_the_filter_that_kept_a_mail_out():
    message = email.message_from_bytes(MAIL, policy=policy.default)
    criteria = {**acc._ANY_MAIL, "to": "res+1@gmail.com", "subject": "welcome"}
    assert not acc._matches(message, "to: res+1@gmail.com", criteria)
    assert acc._why_missed(message, "to: res+1@gmail.com", criteria) == ["subject"]


def test_register_adds_two_tools(monkeypatch):
    seen = []
    monkeypatch.setattr(common, "tool", lambda name, *a, **k: seen.append(name))
    acc.register()
    assert seen == ["test_accounts", "read_mail"]


def test_accounts_and_logins_of_earlier_hunts_are_found(env, monkeypatch):
    home, hunt = env
    (hunt / "hunt.json").write_text(json.dumps({"targets": ["https://api.shop.com.au"]}))
    saved = home / "programs" / "selfhosted" / "shop.com.au"
    saved.mkdir(parents=True)
    mine = {"site": "app.shop.com.au", "email": "a@x.io", "password": "pw", "role": "attacker"}
    (saved / "accounts.json").write_text(json.dumps([mine, {**mine, "site": "other.com.au"}]))
    (saved / "sessions.json").write_text(json.dumps([{**mine, "status": "active", "cookies": [{"name": "s"}]}]))
    listed = json.loads(acc.test_accounts("list"))["accounts"]
    assert [a["site"] for a in listed] == ["app.shop.com.au"]
    assert json.loads(open(listed[0]["saved_login"], encoding="utf-8").read())["cookies"]
