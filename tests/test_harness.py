"""The board, scope check, record files, tool server, hunts and guides."""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from baz import board, browser, common, findings, hunt, server

ROOT = hunt.ROOT


@pytest.fixture
def folder(tmp_path, monkeypatch):
    monkeypatch.setenv("HUNT_DIR", str(tmp_path))
    monkeypatch.setenv("HUNT_ID", "t")
    return tmp_path


def test_board_is_a_shared_queue(folder):
    lead = {"kind": "lead", "target": "a.example", "title": "Odd header", "detail": "X-Debug: 1"}
    assert "added #1" in board.board("add", items=[lead, {"kind": "fact", "title": "Runs Rails"}])
    assert "already there" in board.board("add", items=[{**lead, "title": "odd  HEADER"}])
    assert board.open_count() == 1
    assert "claimed" in board.board("claim", id=1, owner="ann")
    assert "ann already has it" in board.board("claim", id=1, owner="bob")
    assert "Say in outcome" in board.board("close", id=1)
    assert "outcome: static page" in board.board("close", id=1, outcome="static page")
    assert board.open_count() == 0 and "Runs Rails" in board.board("list", kind="fact")


def test_open_work_comes_before_facts(folder):
    board.board("add", items=[{"title": "chase me"}, {"kind": "primitive", "title": "small weakness"}])
    board.board("add", items=[{"kind": "fact", "title": f"fact {n}"} for n in range(130)])
    said = board.board("list")
    assert said.index("chase me") < said.index("small weakness") < said.index("fact 129")


def test_board_names_skills_that_fit(folder):
    said = board.board("add", items=[{"title": "SAML SSO: own IdP asserts another user's email"}, {"kind": "fact", "title": "SAML SSO"}])
    assert said.count("may help") == 1 and "saml" in said and "search_reports" in said
    assert "saml" in board.board("claim", id=1, owner="ann")
    assert board.suggest("hello there") == ""


def test_out_of_scope_hosts_are_not_contacted(folder):
    (folder / "program").mkdir()
    (folder / "program" / "scope.json").write_text(
        json.dumps({"scan_targets": ["*.example.com"], "exclusions": ["admin.example.com"]}))
    assert common.excluded_host("curl https://admin.example.com/x") == "admin.example.com"
    assert common.excluded_host("curl https://user@app.example.com:8443/x") == ""
    with pytest.raises(ValueError, match="out-of-scope"):
        common.sandbox("curl http://admin.example.com")


def test_paths_stay_in_the_workspace(folder):
    assert common.host_path("/workspace/a/b.txt") == (folder / "a" / "b.txt").resolve()
    with pytest.raises(ValueError):
        common.host_path("/workspace/../secret")


@pytest.mark.parametrize("name, text", [
    ("r.json", '[{"id": 1}, {"id": 2}]'), ("w.json", '{"total": 2, "items": [{"id": 1}, {"id": 2}]}'),
    ("r.jsonl", '{"id": 1}\n{"id": 2}\n'), ("r.csv", "id\n1\n2\n")])
def test_records_are_read_from_a_file(folder, name, text):
    (folder / name).write_text(text)
    assert [str(r["id"]) for r in findings._read_records(f"/workspace/{name}")] == ["1", "2"]


@pytest.fixture
def tools(monkeypatch):
    monkeypatch.setattr(common, "TOOLS", {})
    for name in server.MODULES:
        __import__(f"baz.{name}", fromlist=["x"]).register()
    return common.TOOLS


def test_the_server_answers_claude_code():
    asked = [{"id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
             {"method": "notifications/initialized"}, {"id": 2, "method": "tools/list"},
             {"id": 3, "method": "tools/call", "params": {"name": "terminal", "arguments": {"command": "id"}}}, {"id": 4, "method": "nope"}]
    with subprocess.Popen([sys.executable, "-m", "baz.server"], cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as server:
        server.stdin.write("".join(json.dumps(m) + "\n" for m in asked).encode())
        server.stdin.flush()
        said = {m["id"]: m for m in (json.loads(server.stdout.readline()) for _ in range(4))}  # hanging up ends the server at once
    assert server.returncode == 0
    assert said[1]["result"]["serverInfo"]["name"] == "baz" and len(said) == 4
    assert {"hunt", "terminal", "browser_exec", "file_finding"} <= {t["name"] for t in said[2]["result"]["tools"]}
    assert said[3]["result"]["isError"] and "start one" in said[3]["result"]["content"][0]["text"]
    assert "error" in said[4]


def test_out_of_scope_calls_are_refused_and_pictures_are_shown(folder, tools, monkeypatch):
    from PIL import Image

    (folder / "program").mkdir()
    (folder / "program" / "scope.json").write_text(json.dumps({"scan_targets": ["*.example.com"], "exclusions": ["admin.example.com"]}))
    refused = server.call("browser_exec", {"agent": "a", "code": "new_tab('https://admin.example.com')"})
    assert refused["isError"] and "out-of-scope" in refused["content"][0]["text"]

    def run(*_, **__):
        Image.new("RGB", (3000, 100)).save(folder / "p.png")
        return 0, "/workspace/p.png"

    monkeypatch.setattr(browser, "_run", run)
    shown = server.call("browser_exec", {"agent": "a", "code": "print(1)"})["content"]
    assert [c["type"] for c in shown] == ["text", "image"]


def test_a_hunt_is_started_continued_and_briefed(tmp_path, monkeypatch):
    monkeypatch.setattr(hunt, "HUNTS", tmp_path)
    monkeypatch.setattr(common, "HUNT", {})
    monkeypatch.setattr(hunt, "_open", lambda folder: common.HUNT.update(HUNT_ID=folder.name, HUNT_DIR=str(folder)))
    said = hunt.hunt("start", targets=["http://localhost:8899"], instruction="focus on billing")
    assert "http://host.docker.internal:8899" in said and "focus on billing" in said and "Board: empty" in said
    name = common.hunt_id()
    assert name in hunt.hunt("list") and common.targets() == ["http://host.docker.internal:8899"]
    (common.hunt_dir() / "threat_model.md").write_text("CSRF | billing | nobody yet", encoding="utf-8")
    assert "CSRF | billing | nobody yet" in hunt.brief()
    assert "now the API" in hunt.hunt("resume", name=name, instruction="now the API")
    with pytest.raises(ValueError, match=name):
        hunt.hunt("resume", name="other")


def test_every_skill_and_tool_the_guides_name_exists(tools):
    skills = {p.parent.name for p in (ROOT / ".claude/skills").glob("*/SKILL.md")}
    hunter = (ROOT / ".claude/agents/hunter.md").read_text("utf-8")
    named = set(re.findall(r"`(\w+)`", "\n".join(line.rsplit("|", 2)[1] for line in hunter.splitlines() if line.startswith("| "))))
    assert len(named) > 40 and named <= skills
    playbook = (ROOT / ".claude/skills/hunt/SKILL.md").read_text("utf-8")
    assert set(re.findall(r"`([a-z0-9]+_[a-z0-9_]+)`", playbook)) <= skills | set(tools) | {"source", "to_fix", "cvss_vector"}
    text = "".join(p.read_text("utf-8") for p in (ROOT / ".claude").rglob("*.md"))
    assert not re.search(r"skill_view|delegate_task|vision_analyze|web_search|process_manage", text)


def test_only_a_targets_own_login_moves_to_the_sandbox(folder, monkeypatch):
    monkeypatch.setattr(common, "targets", lambda: ["*.shop.example"])
    with pytest.raises(ValueError, match="not a target"):
        browser.own_browser_login("attacker", "https://accounts.google.com/", True)
    monkeypatch.setattr(browser, "baz_home", lambda: folder)
    assert "Nobody has signed in" in browser.own_browser_login("attacker", "https://www.shop.example/", True)
    (folder / "sign-in" / "attacker").mkdir(parents=True)
    asked, ran = [], []
    login = {"url": "https://www.shop.example/", "storage": {}, "cookies": [{"name": "sid", "value": "1", "domain": ".shop.example"}]}
    monkeypatch.setattr(browser, "_saved_login", lambda session, url, domain: asked.append(domain) or login)
    monkeypatch.setattr(browser, "_run", lambda action, session, **kw: ran.append(kw["stdin"]) or (0, "Hello Ann"))
    assert "Hello Ann" in browser.own_browser_login("attacker", "https://www.shop.example/", True)
    assert asked == ["shop.example"] and "Network.setCookies" in ran[0]
    login["cookies"] = []
    assert "No login" in browser.own_browser_login("attacker", "https://www.shop.example/", True)


@pytest.mark.parametrize(("script", "typed"), [
    ("document.title;", "poc = document.title"),
    ("() => document.title", "poc = document.title"),
    ("async () => (await fetch('/me')).json()", "poc = await (await fetch('/me')).json()"),
    ("async () => { return 1 }", "poc = await (async () => { return 1 })()"),
    ("const a = 1; return a", "poc = await (async () => { const a = 1; return a })()"),
])
def test_console_code_runs_when_a_person_pastes_it(script, typed):
    from baz import browser

    assert browser._console_code(script) == typed


def test_a_wrong_argument_is_named_and_not_lost(folder, tools):
    from baz import server

    said = server.call("leads", {"action": "list", "titel": "x"})["content"][0]["text"]
    assert "Board: empty" in said and "no such argument: titel" in said


def test_a_stopped_call_ends_its_commands_and_starts_no_more(folder, monkeypatch):
    ran = []
    monkeypatch.setattr(common, "container", lambda: "box")
    monkeypatch.setattr(common.subprocess, "run", lambda args, **kw: ran.append(args) or common.subprocess.CompletedProcess(args, 0, b"ok"))
    monkeypatch.setattr(common, "_sandbox", type("Running", (), {"poll": lambda self: None})())
    token = common.CALL.set("9x")
    try:
        assert common.sandbox("sqlmap", timeout=30) == (0, "ok")
        assert "/tmp/call-9x" in ran[0][-3] and "timeout -k 5 30" in ran[0][-3] and ran[0][-1] == "sqlmap"
        common.stop_call("9x")
        assert "/tmp/call-9x" in ran[1][-1]
        with pytest.raises(RuntimeError, match="stopped"):
            common.sandbox("nuclei")
    finally:
        common.CALL.reset(token)
        common._stopped.clear()

def test_a_reopened_chat_goes_on_with_its_own_hunt(tmp_path, monkeypatch):
    from baz import hunt

    monkeypatch.setattr(hunt, "HUNTS", tmp_path)
    monkeypatch.setattr(common, "HUNT", {})
    for age, (name, saved) in enumerate({"old": {"chat": "a"}, "new": {"chat": "b"}, "none": {}}.items()):
        (tmp_path / name).mkdir()
        (tmp_path / name / "hunt.json").write_text(json.dumps(saved))
        os.utime(tmp_path / name / "hunt.json", (age, age))
    assert hunt._last().name == "new" and hunt._last(name="old").name == "old" and hunt._last(name="none") is None
    monkeypatch.setenv("CLAUDE_CODE_SESSION_ID", "a")
    hunt.reconnect()
    assert common.HUNT["HUNT_ID"] == "old"
    common.HUNT.clear()
    monkeypatch.setenv("CLAUDE_CODE_SESSION_ID", "another chat")
    hunt.reconnect()
    assert not common.HUNT


def test_another_chat_does_not_take_over_a_hunt(tmp_path, monkeypatch):
    from baz import hunt

    monkeypatch.setattr(hunt, "HUNTS", tmp_path)
    monkeypatch.setattr(hunt, "_open", lambda folder: None)
    monkeypatch.setattr(hunt, "brief", lambda: "the brief")
    monkeypatch.setattr(hunt.Path, "home", lambda: tmp_path)
    monkeypatch.setenv("CLAUDE_CODE_SESSION_ID", "b")
    (tmp_path / "h").mkdir()
    (tmp_path / "h" / "hunt.json").write_text('{"chat": "a"}')
    assert hunt.hunt("resume", name="h") == "the brief"  # that chat is no longer on this computer
    (tmp_path / ".claude" / "projects" / "x").mkdir(parents=True)
    (tmp_path / ".claude" / "projects" / "x" / "a.jsonl").touch()
    assert "resume h" in hunt.hunt("resume", name="h", instruction="only billing")
    assert not (tmp_path / "h" / "task.md").exists()
    assert hunt.hunt("resume", name="h", new_agents=True) == "the brief"
    monkeypatch.setenv("CLAUDE_CODE_SESSION_ID", "a")
    assert hunt.hunt("resume", name="h") == "the brief"


def test_every_agent_and_skill_header_is_valid():
    """An unquoted value with ": " in it breaks the header, and Claude Code may then ignore the settings in it."""
    root = Path(__file__).parents[1] / ".claude"
    for path in [*root.glob("agents/*.md"), *root.glob("skills/*/SKILL.md")]:
        header = path.read_text(encoding="utf-8").split("---\n")[1].splitlines()
        assert {"name", "description"} <= {line.split(":")[0] for line in header}, path
        assert not [line for line in header if ": " in line.split(": ", 1)[-1] and line.split(": ", 1)[1][0] not in "\"'"], path


def test_fuzz_inputs_reaches_every_field_once():
    fuzz = {"__name__": "fuzz_inputs"}
    exec((ROOT / "sandbox" / "fuzz-inputs").read_text(encoding="utf-8"), fuzz)  # noqa: S102
    raw = '=== request of request 7 (t:443) ===\nPOST /v1/shops/42/x?lang=en HTTP/1.1\r\nHost: t\r\nX-Tenant: a\r\nCookie: s=1\r\nContent-Type: application/json\r\n\r\n{"a":{"b":[1]},"c":2}'
    tries = list(fuzz["Request"](raw, "https://t").tries(["z"], short=False))
    assert [t[0] for t in tries] == ["query lang", "path 42", "json a", "json a.b", "json a.b.0", "json c"]
    assert tries[1][2] == {"path": "/v1/shops/z/x"} and tries[4][2] == {"body": {"a": {"b": ["z"]}, "c": 2}}
    assert [t[0] for t in fuzz["Request"](raw, "https://t").tries(["z"], short=True)][2] == "header X-Tenant"  # never the login
