"""Findings: folder, report.md, pictures, findings.json, warnings. No network, fake sandbox."""

import json
import sys
import threading

import pytest
from PIL import Image

from baz import findings, report


@pytest.fixture
def hunt(tmp_path, monkeypatch):
    monkeypatch.setenv("HUNT_DIR", str(tmp_path))
    monkeypatch.setenv("HUNT_ID", "t")
    monkeypatch.setattr(findings, "sandbox", lambda cmd, **kw: (0, "HTTP/1.1 200 OK\n{\"email\":\"a@b.c\"}\n"))
    monkeypatch.setitem(sys.modules, "baz.proxy", None)  # absent unless a test provides it
    return tmp_path


def file(**kw):
    kw.setdefault("title", "IDOR in /api/orders/{id} returns any order")
    kw.setdefault("steps", [{"title": "Read order 9", "text": "Request it.", "command": "curl -si x/api/orders/9",
                             "expect": "email"}])
    return findings.file_finding(**kw)


def test_files_report_picture_and_record(hunt):
    out = file(target="shop.example", severity="high", summary="Any user reads any order.", impact="Emails leak.",
               fix="Check the owner.", cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N")
    folder = hunt / out["folder"]
    text = (folder / "report.md").read_text("utf-8")
    assert text.startswith("# IDOR in /api/orders/{id} returns any order")
    assert "6.5" in text and "$ curl -si x/api/orders/9" in text and "![Step 1](01-" in text
    png = next(folder.glob("01-*.png"))
    assert Image.open(png).width == 1600
    assert any("Review pending" in w for w in out["warnings"])
    assert json.loads((hunt / "findings" / "findings.json").read_text())["findings"][0]["id"] == "vuln-0001"
    assert png.name in text.split("## Attachments")[1]


def test_refuses_only_when_nothing_to_file(hunt):
    with pytest.raises(ValueError):
        findings.file_finding(title="x", steps=[])
    with pytest.raises(ValueError):
        findings.file_finding(title="", steps=["a"])
    assert findings.list_findings() == []


def test_long_title_shortened_and_text_step_warns(hunt):
    out = file(title="word " * 30, steps=["Only text"])
    assert any("shortened" in w for w in out["warnings"]) and any("No step has a picture" in w for w in out["warnings"])
    assert len(findings.list_findings()[0]["title"]) <= 80


def test_failed_command_warns_but_saves(hunt, monkeypatch):
    monkeypatch.setattr(findings, "sandbox", lambda cmd, **kw: (7, "boom"))
    out = file()
    assert any("proves nothing yet" in w and "boom" in w for w in out["warnings"]) and (hunt / out["folder"] / "report.md").exists()


def test_records_table_and_data_file(hunt):
    rows = [{"email": f"u{i}@example.com", "name": f"User {i}"} for i in range(25)]
    out = file(impact="Users leak.", records=rows, records_total=4000)
    text = (hunt / out["folder"] / "report.md").read_text("utf-8")
    assert text.count("@example.com |") == 10 and "10 of 4000 records shown" in text and "all 25" in text
    assert len(json.loads((hunt / out["folder"] / "records.json").read_text())) == 25


def test_one_record_has_no_file_and_too_few_are_named(hunt):
    out = file(impact="Users leak.", records=[{"email": "a@b.c"}], records_total=14)
    folder = hunt / out["folder"]
    assert not (folder / "records.json").exists() and "1 of 14 records shown." in (folder / "report.md").read_text("utf-8")
    assert any("shows 1 of the 14 records" in w for w in out["warnings"])
    assert any("shows no records" in w for w in file(title="Other thing leaks phone numbers")["warnings"])


def test_scripts_that_ran_are_attached_by_themselves(hunt, monkeypatch):
    ran = []
    monkeypatch.setattr(findings, "sandbox", lambda cmd, **kw: (ran.append(cmd), (0, "hi"))[1])
    (hunt / "poc.py").write_text("print('hi')\n")
    out = file(steps=[{"command": "cd /workspace && python3 /workspace/poc.py --all"}])
    folder = hunt / out["folder"]
    text = (folder / "report.md").read_text("utf-8")
    assert ran == ["python3 poc.py --all"] and "$ python3 poc.py --all" in text  # what ran is what is shown
    assert (folder / "poc.py").read_text() == "print('hi')\n" and "```python\nprint('hi')\n```" in text
    assert "`poc.py`: script, run in step 1" in text
    findings.update_finding(1, steps=[{"command": "curl x"}])
    assert not (folder / "poc.py").exists() and "poc.py" not in (folder / "report.md").read_text("utf-8")


def test_the_model_decides_the_severity(hunt):
    v = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:%s/A:N"
    out = file(severity="high", cvss_vector=v % "N")
    text = lambda: (hunt / out["folder"] / "report.md").read_text("utf-8")  # noqa: E731
    assert "**Severity:** High (CVSS 3.1 6.5" in text() and any("You decide" in w for w in out["warnings"])
    assert not any("You decide" in w for w in findings.update_finding(1, cvss_vector=v % "H")["warnings"])
    assert findings.list_findings()[0]["severity"] == "High"
    file(title="No label given", cvss_vector=v % "N")
    assert findings.list_findings()[1]["severity"] == "Medium"


def test_expect_is_checked_until_the_step_is_retaken(hunt, monkeypatch):
    out = file(steps=[{"title": "Admin list", "command": "curl x", "expect": '"role": "admin"'}])
    assert any("`expect`" in w and "Admin list" in w for w in out["warnings"])
    assert "Admin list" in findings.list_findings()[0]["to_fix"][0]
    monkeypatch.setattr(findings, "sandbox", lambda cmd, **kw: (0, '{"role":"admin"}'))
    done = findings.update_finding(1, add_steps=[{"title": "Admin list", "command": "curl y", "expect": '"role": "admin"'}])
    folder = hunt / out["folder"]
    assert not any("Admin list" in w for w in done["warnings"]) and len(list(folder.glob("*.png"))) == 1
    monkeypatch.setattr(findings, "sandbox", lambda cmd, **kw: (1, "boom"))
    worse = findings.update_finding(1, add_steps=[{"title": "Admin list", "command": "curl z"}])
    assert any("the old one stays" in w for w in worse["warnings"]) and "curl y" in (folder / "report.md").read_text("utf-8")
    assert len(list(folder.glob("*.png"))) == 1


def test_order_drops_and_moves_steps_without_running_them(hunt, monkeypatch):
    out = file(steps=[{"title": t, "command": f"curl {t}"} for t in ("one", "two", "three")])
    monkeypatch.setattr(findings, "sandbox", lambda *a, **kw: pytest.fail("ran again"))
    findings.update_finding(1, order=[3, 1])
    folder = hunt / out["folder"]
    text = (folder / "report.md").read_text("utf-8")
    assert text.index("### 1. three") < text.index("### 2. one") and "two" not in text
    assert sorted(p.name for p in folder.glob("*.png")) == ["01-three.png", "02-one.png"]


def test_steps_that_share_a_title_are_all_kept(hunt):
    file(steps=["a"])
    findings.update_finding(1, add_steps=[{"title": "Same", "command": "curl 1"}, {"title": "Same", "command": "curl 2"}])
    text = findings.list_findings(1)["report_md"]
    assert "curl 1" in text and "curl 2" in text and "### 3." in text


def test_browser_step_shows_the_url_the_code_and_its_result(hunt, monkeypatch):
    (hunt / "shots").mkdir()
    Image.new("RGB", (1600, 1000)).save(hunt / "shots" / "a.png")
    seen = {"image": "/workspace/shots/a.png", "seen": "200 a@b.c", "script": "poc = 1", "output": "200 a@b.c"}
    monkeypatch.setattr(findings.browser, "proof", lambda *a: seen)
    out = file(steps=[{"title": "Read it", "browser": "attacker", "url": "https://x/s?q=<svg>", "script": "1", "expect": "a@b.c"}])
    text = (hunt / out["folder"] / "report.md").read_text("utf-8")
    assert "https://x/s?q=<svg>" in text and "```js\npoc = 1" in text and "200 a@b.c" in text and "01-read-it.png" in text
    assert not any("proves nothing" in w or "browser_photo" in w for w in out["warnings"])


def test_page_only_pictures_text_steps_and_unknown_fields_are_named(hunt):
    Image.new("RGB", (1600, 913)).save(hunt / "page.png")
    out = file(steps=[{"title": "Page", "image": "/workspace/page.png", "screenshot": "x"}, {"title": "Note", "text": "Limits."}])
    said = " ".join(out["warnings"])
    assert "step 1 was not taken with browser_photo" in said and "Step 2 is text only" in said and "ignored screenshot" in said


def test_duplicate_hint(hunt):
    file()
    assert any("duplicate of finding vuln-0001" in w for w in file()["warnings"])


def test_proxy_request_is_drawn(hunt, monkeypatch):
    steps = [{"title": "Replay", "request_id": "42"}]
    monkeypatch.setattr(findings.proxy, "raw", lambda i: (b"GET /api/orders/9 HTTP/1.1\nHost: x\n\n",
                                                          b"HTTP/1.1 200 OK\n\n{\"id\":9}"))
    out = file(title="Another unrelated finding about uploads", steps=steps)
    assert not any("proxy" in w for w in out["warnings"])
    assert "GET /api/orders/9 HTTP/1.1 -> HTTP/1.1 200 OK" in (hunt / out["folder"] / "report.md").read_text("utf-8")


def test_update_adds_steps_notes_and_withdraws(hunt):
    out = file()
    folder = hunt / out["folder"]
    findings.update_finding(1, add_steps=[{"command": "curl x/other"}], counterevidence="Maybe public.",
                            review="confirmed, suggest high", reason="more proof", agent="rev")
    text = (folder / "report.md").read_text("utf-8")
    assert "### 2." in text and "Maybe public" not in text and "confirmed, suggest" not in text
    record = findings.list_findings(1)
    assert "counterevidence" not in record and "history" not in record  # a reviewer judges from the report alone
    assert record["reviews"][0]["agent"] == "rev" and "# IDOR" in record["report_md"]
    stored = json.loads((hunt / "findings" / "findings.json").read_text("utf-8"))["findings"][0]
    assert stored["counterevidence"] == "Maybe public." and stored["history"][-1]["reason"] == "more proof"
    findings.update_finding(1, status="withdrawn", reason="not a bug")
    assert findings.list_findings()[0]["status"] == "withdrawn"
    folder = findings.list_findings()[0]["folder"]
    assert folder.startswith("findings/withdrawn/") and "report_md" in findings.list_findings(1)
    assert not list(findings._root().glob("*/report.md"))
    with pytest.raises(ValueError):
        findings.update_finding(5, summary="x")


def test_concurrent_filing_gets_unique_ids(hunt):
    def go(i):
        file(title=f"Distinct finding number {i} {'abcdefgh'[i]} on host{i}", steps=[f"step {i}"])
    threads = [threading.Thread(target=go, args=(i,)) for i in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    ids = [f["id"] for f in findings.list_findings()]
    assert sorted(ids) == [f"vuln-{n:04d}" for n in range(1, 9)] and len(list((hunt / "findings").glob("vuln-*"))) == 8


def test_cvss_scores():
    assert report.cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == (9.8, "Critical")
    assert report.cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N") == (6.1, "Medium")
    assert report.cvss("nonsense") is None
