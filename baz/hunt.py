"""Start, resume and stop a hunt. Everything it makes is in hunts/<name>/ in this folder, which is
/workspace in the sandbox; the reports are in its findings/ folder."""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path

from . import accounts, board, common
from .accounts import _domain, host_of
from .baz_config import baz_home

ROOT = Path(__file__).resolve().parents[1]
HUNTS = ROOT / "hunts"
SELFHOSTED = """The company runs its own bug bounty program: {url}
Nothing about it is known yet, so before any testing or delegating, read that page yourself, with the pages it \
links to for scope and reporting and /.well-known/security.txt. Then write /workspace/program/scope.json:

{{"name": "...", "url": "{url}", "scan_targets": ["*.example.com"], "exclusions": ["blog.example.com"], \
"report_to": "the email address or form"}}

Copy every in-scope and out-of-scope host exactly as the page names it, down to the last row. If it only says "our \
products", the scope is the company's own domains as wildcards and its official apps; services it buys from others \
are out unless named. Your tools refuse the hosts in exclusions once the file exists, so write it first. Give the scope \
to every agent you start. If the page is not a bug bounty or security policy, or says the program is closed, tell \
the user and stop. If the scope is truly unclear, ask the user."""


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _earlier_notes(targets: list[str], selfhosted: str, folder: Path, program: str) -> str:
    """What earlier hunts (Baz's memory) learned about this target, as a file the agents can read."""
    try:
        notes = json.loads((baz_home() / "memory" / "memory.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ""
    sites = {_domain(host_of(t)) for t in [*targets, selfhosted]} - {"", "docker.internal"}
    notes = [n for n in notes if n["kind"] == "pattern" or n["target"] == program
             or _domain(n["target"].removeprefix("selfhosted-")) in sites
             or n["target"].partition("-")[2] in {site.split(".")[0] for site in sites}]  # hackerone-example
    if all(n["kind"] == "pattern" for n in notes):
        return ""
    (folder / "earlier_notes.md").write_text("\n\n".join(
        f"## {n['title']}\n{n['target']}, {n['bug_class']}, {n['origin'].get('date', '')}\n\n{n['text']}\n\n"
        f"- How it was tested: {n['test']}\n- No longer true when: {n['dies_when']}" for n in notes), encoding="utf-8")
    return ("Earlier hunts here left /workspace/earlier_notes.md: what they tried and learned. Read it first. It may be out of "
            "date, so use it for ideas and check again anything you rely on.")



def _task(folder: Path, targets: list[str], program: str, selfhosted: str, source: str, instruction: str) -> str:
    parts, saved_as = [], ""
    if program:
        from . import program as importer

        settings = importer.load_settings()
        found = importer.fetch_program(program, settings)
        saved = importer.save_program(found)
        shutil.copytree(saved, folder / "program", dirs_exist_ok=True)
        saved_as = saved.name
        parts.append(importer.program_brief(found, settings))
        targets += importer.scan_targets(found)
    if selfhosted:
        parts.append(SELFHOSTED.format(url=selfhosted))
    if source:
        shutil.copytree(source, folder / "source", dirs_exist_ok=True,
                        ignore=shutil.ignore_patterns("node_modules", ".venv", "__pycache__"))
        parts.append("The source code is in /workspace/source: read it to find the bugs, then prove them live.")
    if targets:
        parts.insert(0, "Targets:\n" + "\n".join(f"- {t}" for t in targets))
    if earlier := _earlier_notes(targets, selfhosted, folder, saved_as):
        parts.append(earlier)
    if instruction:
        parts.append("From the user (this comes first; the rest of the hunt continues around it):\n" + instruction)
    return "\n\n".join(parts)


def _saved(folder: Path) -> dict:
    return json.loads((folder / "hunt.json").read_text(encoding="utf-8"))


def _last(chat: str = "", name: str = "") -> Path | None:
    """The newest hunt, or the newest one of this chat or name, that a chat can go on with."""
    found = [p.parent for p in HUNTS.glob("*/hunt.json") if name in ("", p.parent.name)]
    found = [f for f in found if (saved := _saved(f).get("chat")) and chat in ("", saved)]
    return max(found, key=lambda f: (f / "hunt.json").stat().st_mtime, default=None)


def reconnect() -> None:
    """A reopened chat goes on with its own hunt. The sandbox starts when an agent first needs it."""
    chat = os.environ.get("CLAUDE_CODE_SESSION_ID", "")
    if chat and (folder := _last(chat)):
        _use(folder)


def _use(folder: Path) -> None:
    common.HUNT.update(HUNT_ID=folder.name, HUNT_DIR=folder.as_posix(), HUNT_PROXY_PORT=str(_free_port()),
                       HUNT_SCREEN_PORT=str(_free_port()))


def _open(folder: Path) -> None:
    """Make this the chat's hunt and warm up its sandbox, so the first command doesn't wait for it."""
    common.stop_container()
    if subprocess.run(["docker", "version"], capture_output=True, check=False).returncode:
        raise RuntimeError("Docker is not running. Ask the user to start Docker Desktop, then try again.")
    _use(folder)
    chat = os.environ.get("CLAUDE_CODE_SESSION_ID")  # its agents can only be woken in this chat
    (folder / "hunt.json").write_text(json.dumps({**_saved(folder), **({"chat": chat} if chat else {})}, indent=2), encoding="utf-8")
    threading.Thread(target=common.container, daemon=True).start()


def brief() -> str:
    """What every agent needs first: the task, the accounts, the board and the files so far."""
    folder = common.hunt_dir()
    files = [p for p in [*folder.glob("*.md"), *(folder / "recon").rglob("*")] if p.is_file() and p.stat().st_size]
    model = folder / "threat_model.md"
    goal = model.read_text(encoding="utf-8")[:6000] if model.exists() else "Not written yet."
    listed = "\n".join(f"/workspace/{p.relative_to(folder).as_posix()} ({p.stat().st_size:,} bytes)" for p in files[:60])
    return (f"Hunt: {folder.name}\n/workspace is {folder.as_posix()} on this computer: use that path with Read, Write and Grep, "
            "or use the terminal, where /workspace works.\n\n"
            f"{(folder / 'task.md').read_text(encoding='utf-8')}\n\nHow it works, prize and coverage (/workspace/threat_model.md):\n{goal}\n\n{accounts.identities_note()}\n\n"
            f"Accounts saved for this target:\n{accounts.test_accounts('list')}\n\n{board.board('list')[:9000]}\n"
            "(The start of the board. Search the rest for your part: leads(action='list', search='...').)\n\n"
            f"Files:\n{listed or 'none yet'}")


def hunt(action: str, targets: list[str] | None = None, program: str = "", selfhosted: str = "", source: str = "",
         instruction: str = "", name: str = "", new_agents: bool = False) -> str:
    if action == "brief":
        return brief()
    if action == "stop":
        common.stop_container()
        common.HUNT.clear()
        return "Stopped. The files stay; resume continues it."
    if action == "list":
        found = sorted(HUNTS.glob("*/hunt.json"), key=lambda p: p.stat().st_mtime, reverse=True)
        return "\n".join(f"{p.parent.name} ({len(list(p.parent.glob('findings/*/report.md')))} findings)" for p in found) or "No hunts yet."
    if action == "resume":
        folder = HUNTS / name
        if not name or not (folder / "hunt.json").exists():
            raise ValueError(f"No hunt called '{name}'. These exist:\n{hunt('list')}")
        chat = _saved(folder).get("chat")
        if chat not in (None, os.environ.get("CLAUDE_CODE_SESSION_ID")) and not new_agents and any(
                (Path.home() / ".claude" / "projects").glob(f"*/{chat}.jsonl")):
            return ("Not resumed. This hunt's agents, with all they know, are asleep in its own chat and can only be woken there. "
                    f"Start nobody here. Ask the user to close this chat and run  .\\claude resume {name}  in the baz-claude folder "
                    f"(in the desktop app: open that hunt's own session and type continue). Only if they would rather go on here "
                    "with new agents, call this again with new_agents=true.")
        if instruction:
            with (folder / "task.md").open("a", encoding="utf-8") as task:
                task.write(f"\n\nFrom the user, when they continued this hunt on {time.strftime('%d %B')}:\n{instruction}\n")
        _open(folder)
        return brief()
    if action != "start":
        raise ValueError("action is start, resume, brief, list or stop.")
    if not (targets or program or selfhosted or source):
        raise ValueError("Give targets, program, selfhosted or source.")
    # Inside the sandbox "localhost" is the sandbox; this name is the user's computer.
    targets = [re.sub(r"^(\w+://)?(localhost|127\.0\.0\.1|\[::1\])(?=[:/]|$)", r"\1host.docker.internal", t) for t in targets or []]
    label = re.sub(r"[^a-z0-9]+", "-", (targets[0] if targets else program or selfhosted or source).lower())
    folder = HUNTS / f"{re.sub(r'^https?-(www-)?', '', label).strip('-')[:40]}-{time.strftime('%m%d-%H%M')}"
    folder.mkdir(parents=True)
    (folder / ".curlrc").write_text("suppress-connect-headers\n", encoding="utf-8", newline="\n")
    task = _task(folder, targets, program, selfhosted, source, instruction)
    (folder / "task.md").write_text(task, encoding="utf-8")
    (folder / "hunt.json").write_text(json.dumps({"targets": targets or ([selfhosted] if selfhosted else [])}, indent=2), encoding="utf-8")
    _open(folder)
    return brief()


def register() -> None:
    text = {"type": "string"}
    common.tool(
        "hunt",
        "Start or resume a hunt in this chat, or get its brief: task, scope, accounts, board and files. Agents call "
        "brief first. The sandbox starts with the hunt and ends with the chat; the files stay.",
        {"action": {**text, "enum": ["start", "resume", "brief", "list", "stop"]},
         "targets": {"type": "array", "items": text, "description": "URLs, domains, *.domains or IPs."},
         "program": {**text, "description": "HackerOne, Bugcrowd, Intigriti or YesWeHack program page; its scope is imported."},
         "selfhosted": {**text, "description": "A company's own bug bounty page."},
         "source": {**text, "description": "Folder with the target's source code, copied to /workspace/source."},
         "instruction": {**text, "description": "What the user asked for, in their words."},
         "name": {**text, "description": "For resume: the hunt's name from list."},
         "new_agents": {"type": "boolean", "description": "For resume in a chat other than the hunt's own, when the user prefers that."}},
        ["action"], hunt)


if __name__ == "__main__":  # .\claude resume [name]: the chat to reopen
    import sys

    last = _last(name=sys.argv[1] if len(sys.argv) > 1 else "")
    print(_saved(last)["chat"] if last else "")
