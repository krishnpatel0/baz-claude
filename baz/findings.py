"""File, update and list findings.

A finding is a folder, hunt_dir()/findings/<id>-<slug>/, holding report.md, its pictures, the scripts
that ran and, when it is the impact, a data file. findings.json beside the folders is the record
(counterevidence, agent and review notes live there, not in the report). Filing always saves and
returns `warnings` instead of refusing; it refuses only when there is no title or no step.
"""

from __future__ import annotations

import csv
import json
import re
import shutil
import threading
from datetime import UTC, datetime
from secrets import token_hex
from pathlib import Path
from typing import Any

from . import browser, proxy, render, report
from .common import host_path, hunt_dir, sandbox, tool

_lock = threading.RLock()
MAX_TITLE = 80
SAMPLE = 10
IMAGES = {".png", ".jpg", ".jpeg", ".webp", ".gif"}
STEP = ("title", "text", "image", "browser", "url", "script", "command", "request_id", "file", "expect", "timeout")
_SCRIPT = re.compile(r"[\w./-]+\.(?:py|sh|js|rb|pl|php)\b")
_DATA = re.compile(r"\b(?:pii|personal|leak\w*|expos\w*|disclos\w*|dump\w*|idor|bola|records|user (?:data|list))\b", re.IGNORECASE)


def _root() -> Path:
    return hunt_dir() / "findings"


def _load() -> dict:
    path = _root() / "findings.json"
    data = json.loads(path.read_text("utf-8")) if path.exists() else {"findings": []}
    for f in data["findings"]:  # earlier hunts numbered them 1, 2, 3
        f["id"] = _id(f["id"])
    return data


def _id(value: Any) -> str:
    """vuln-0007, from that, "7" or 7."""
    digits = re.sub(r"\D", "", str(value))
    return f"vuln-{int(digits):04d}" if digits else str(value)


def _save(data: dict) -> None:
    _root().mkdir(parents=True, exist_ok=True)
    path = _root() / "findings.json"
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(data, indent=1, ensure_ascii=False, default=str), "utf-8")
    temp.replace(path)


def _find(data: dict, id: str) -> dict:
    for f in data["findings"]:
        if f["id"] == _id(id):
            return f
    raise ValueError(f"No finding {id}. list_findings shows the ones on file.")


def _slug(text: str, limit: int = 40) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    if len(slug) > limit:  # cut at a word, not in the middle of one
        slug = slug[:limit].rsplit("-", 1)[0] if "-" in slug[:limit] else slug[:limit]
    return slug or "x"


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _short(title: str, warnings: list[str]) -> str:
    title = " ".join(str(title).split())
    if len(title) > MAX_TITLE:
        cut = title[:MAX_TITLE]
        title = (cut.rsplit(" ", 1)[0] if " " in cut[50:] else cut).rstrip(" -,:;")
        warnings.append(f"Title was over {MAX_TITLE} characters and was shortened to: {title}")
    return title


def _words(text: str) -> set[str]:
    return {w for w in re.findall(r"[a-z0-9]+", text.lower()) if len(w) > 2}


def _duplicates(data: dict, title: str, target: str) -> list[str]:
    mine, hits = _words(title), []
    for f in data["findings"]:
        if f["status"] in ("withdrawn", "filing"):
            continue
        theirs = _words(f["title"])
        overlap = len(mine & theirs) / max(1, len(mine | theirs))
        if overlap >= 0.6 or (target and target == f.get("target") and overlap >= 0.4):
            hits.append(f"Looks like a duplicate of finding {f['id']} ({f['title']}). If it is the same bug, "
                        "update that finding instead and withdraw this one.")
    return hits


# -- evidence ----------------------------------------------------------------------------


def _unique(folder: Path, name: str) -> str:
    stem, dot, ext = name.rpartition(".")
    stem, ext = (stem, dot + ext) if dot else (name, "")
    candidate, n = name, 2
    while (folder / candidate).exists():
        candidate, n = f"{stem}-{n}{ext}", n + 1
    return candidate


def _step(spec: Any, n: int, folder: Path, warnings: list[str], agent: str = "") -> dict:
    """Run and draw one step. Only real output is drawn: a command and a browser step run now, a request is read
    from the proxy, an image is the agent's own file. `failed` says why a step proves nothing yet."""
    spec = {"text": spec} if isinstance(spec, str) else dict(spec)
    if unknown := [k for k in spec if k not in STEP]:
        warnings.append(f"Step {n}: ignored {', '.join(unknown)}. A step takes {', '.join(STEP)}.")
    command, expect = spec.get("command"), spec.get("expect")
    title = spec.get("title") or (command or spec.get("text") or spec.get("url") or f"Step {n}").strip().split("\n")[0][:70]
    step: dict[str, Any] = {"n": n, "title": title, "text": spec.get("text", ""), "expect": expect}
    seen = None  # the text this step's proof consists of

    def draw(png: bytes) -> None:
        step["image"] = f"new-{token_hex(4)}.png"  # _arrange gives it its number and name
        (folder / step["image"]).write_bytes(png)

    try:
        if spec.get("image"):
            draw(render.screenshot(host_path(spec["image"]).read_bytes(), title=title))
            if "/shots/" not in str(spec["image"]).replace("\\", "/"):
                step["page_only"] = True
        if spec.get("browser"):
            shot = browser.proof(spec["browser"], spec.get("url", ""), spec.get("script", ""), agent)
            draw(render.screenshot(host_path(shot["image"]).read_bytes(), title=title))
            seen = shot["seen"]
            step.update({k: shot[k] for k in ("script", "output") if k in shot})
        if spec.get("url"):
            step["url"] = spec["url"]
        if command:
            command = step["command"] = _run_from_workspace(command, folder, step)
            code, seen = sandbox(command, timeout=float(spec.get("timeout", 60)))
            step.update(output=seen, exit_code=code)
            if code and not expect:
                step["failed"] = f"the command exited with {code}"
            if not step.get("image"):
                draw(render.terminal(command, seen, title=title, expect=expect))
        if spec.get("request_id"):
            seen = _request_step(spec["request_id"], step, title, expect, draw)
        if spec.get("file"):
            source = host_path(spec["file"])
            if source.suffix.lower() in IMAGES and not step.get("image"):
                draw(render.screenshot(source.read_bytes(), title=title))
            else:
                copied = _unique(folder, source.name)
                shutil.copy2(source, folder / copied)
                step["files"] = [copied]
        if expect and seen is not None and _plain(expect) not in _plain(seen):
            step["failed"] = f"`expect` {expect!r} is not in what came back: {' '.join(seen.split())[:300] or 'nothing'}"
    except Exception as exc:  # noqa: BLE001 - a broken step becomes a hint, the finding is still saved
        step["failed"] = f"{type(exc).__name__}: {exc}"
    return step


def _plain(text: str) -> str:
    """For comparing: a pretty-printed or escaped answer still holds what was expected."""
    return re.sub(r'[\s\\"]+', "", str(text)).lower()


def _request_step(rid: Any, step: dict, title: str, expect: str | None, draw) -> str:
    req, resp = (b.decode("utf-8", "replace") for b in proxy.raw(rid))
    step["request_line"] = f"{req.split(chr(10), 1)[0].strip()} -> {resp.split(chr(10), 1)[0].strip()}"
    draw(render.http_pair(req, resp, title=title, expect=expect))
    return resp


def _run_from_workspace(command: str, folder: Path, step: dict) -> str:
    """Attach every script of ours the command runs, as it is now. A script that lies in /workspace, where commands
    run, is called by its bare name, so the report's command works next to the attached file."""
    for path in dict.fromkeys(_SCRIPT.findall(command)):
        try:
            source = host_path(path).resolve()
            if not source.is_file() or not source.is_relative_to(hunt_dir().resolve()):
                continue
        except (OSError, ValueError):
            continue
        text = source.read_text("utf-8", errors="replace")
        name = source.name
        if not (folder / name).exists() or (folder / name).read_text("utf-8", errors="replace") != text:
            name = _unique(folder, name)
            shutil.copy2(source, folder / name)
        step.setdefault("scripts", []).append({"name": name, "text": text})
        if source.parent == hunt_dir().resolve():
            command = command.replace(f"/workspace/{source.name}", source.name)
    if step.get("scripts"):
        command = re.sub(r"^\s*cd /workspace/?\s*(?:&&|;)\s*", "", command)
    return command


def _files(steps: list[dict]) -> set[str]:
    return {name for s in steps for name in (s.get("image"), *s.get("files", []), *(x["name"] for x in s.get("scripts", []))) if name}


def _merge(before: list[dict], made: list[dict], warnings: list[str]) -> list[dict]:
    """The old steps, each replaced by its retake (the same title), then the new ones."""
    now = list(before)
    for m in made:
        at = next((i for i, s in enumerate(before) if s["title"] == m["title"] and now[i] is s), None)
        if at is None:
            now.append({**m, "n": len(now) + 1})
        elif m.get("failed") and not before[at].get("failed"):
            warnings.append(f"The retake of step {at + 1} failed, so the old one stays: {m['failed']}")
        else:
            now[at] = {**m, "n": at + 1}
    return now


def _arrange(folder: Path, before: list[dict], steps: list[dict]) -> list[dict]:
    """Number the steps in this order, name their pictures after them, and remove what only the old steps used."""
    for name in _files(before) - _files(steps):
        (folder / name).unlink(missing_ok=True)
    for s in steps:  # out of the way first: two steps may be swapping names
        if s.get("image") and (folder / s["image"]).exists():
            parked = f"new-{token_hex(4)}.png"
            (folder / s["image"]).rename(folder / parked)
            s["image"] = parked
    for n, s in enumerate(steps, 1):
        s["n"] = n
        if s.get("image") and (folder / s["image"]).exists():
            name = f"{n:02d}-{_slug(s['title'], 32)}.png"
            (folder / s["image"]).rename(folder / name)
            s["image"] = name
    return steps


def _read_records(path: str) -> list:
    """Records an agent saved as JSON (a list, or an object holding one), JSON lines or CSV."""
    source = host_path(path)
    text = source.read_text("utf-8-sig", errors="replace")
    if source.suffix.lower() == ".csv":
        return list(csv.DictReader(text.splitlines()))
    try:
        data = json.loads(text)
    except ValueError:
        return [json.loads(line) for line in text.splitlines() if line.strip()]
    if isinstance(data, dict):
        data = next((v for v in data.values() if isinstance(v, list)), [data])
    return data


def _records(folder: Path, f: dict, records: list | str, total: int | None) -> None:
    if isinstance(records, str):
        records = _read_records(records)
    rows = [r if isinstance(r, dict) else {"value": r} for r in records]
    (folder / "records.json").unlink(missing_ok=True)
    if len(rows) > 1:  # a single one is in the report already
        (folder / "records.json").write_text(json.dumps(rows, indent=1, ensure_ascii=False), "utf-8")
    f.update(records_file="records.json" if len(rows) > 1 else "", records_count=len(rows), sample=rows[:SAMPLE],
             records_total=max(total or 0, len(rows)))


def _gaps(f: dict) -> list[str]:
    """What a triager would still ask for. Told to the agents, who judge what to do about it; nothing is changed or refused."""
    steps = f["steps"]
    out = [f"Step {s['n']} ({s['title']}) proves nothing yet: {s['failed']}. Give it again in add_steps under the same title "
           "and it takes this one's place." for s in steps if s.get("failed")]
    if not any(s.get("image") for s in steps):
        out.append("No step has a picture. Add a `browser`, `command` or `request_id` step, or an `image`, that shows the bug.")
    elif all(s.get("request_line") for s in steps if s.get("image")):
        out.append("Every picture is a request. If the bug shows in a browser (script runs, page changes hands, redirect "
                   "lands), add that moment with a `browser` step or browser_photo.")
    if bare := [str(s["n"]) for s in steps if s.get("page_only")]:
        out.append(f"The picture of step {', '.join(bare)} was not taken with browser_photo. If it is a web page, take it again "
                   "that way (same title), so its address bar shows where it is.")
    if words := [str(s["n"]) for s in steps[1:] if not (s.get("image") or s.get("command") or s.get("files"))]:
        out.append(f"Step {', '.join(words)} is text only. Show it, or leave it out with `order` when it is a note, a limit or a "
                   "retest: those go in counterevidence.")
    if len(steps) > 6:
        out.append(f"{len(steps)} steps are too many for a triager. Keep the 2 to 5 needed to reproduce the bug and see its "
                   "impact: order=[1, 4, 5] keeps those, in that order, without running anything again.")
    if not f.get("impact"):
        out.append("No impact written yet. Say what an attacker gets, with the real data.")
    shown, total = len(f.get("sample") or []), f.get("records_total") or 0
    if _DATA.search(f"{f['title']} {f.get('impact')}") and not shown and not any(s.get("files") for s in steps):
        out.append("The report says data is exposed but shows no records. Save the response the proof already returned and pass "
                   "its path as `records`, with records_total.")
    elif shown < min(total, 3):
        out.append(f"The report shows {shown} of the {total:,} records that came back. Add the ones the proof already returned.")
    if not f.get("cvss_vector") and not f.get("severity"):
        out.append("No severity or CVSS vector yet.")
    score = report.cvss(f["cvss_vector"]) if f.get("cvss_vector") else None
    if score and f.get("severity") and f["severity"] != score[1]:
        out.append(f"Rated {f['severity']}, but the vector scores {score[0]} ({score[1]}), and a triager will notice. You decide which "
                   "is right for what was proven: change the metrics or the severity, or say in the impact why they differ.")
    if f.get("cvss_vector") and not score:
        out.append("The CVSS vector could not be read; use CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N form.")
    return out


def _hints(f: dict) -> list[str]:
    return _gaps(f) + ([] if f["reviews"] else [
        "Review pending: an independent reviewer should reproduce this from report.md alone, and check that each claim under "
        "Impact is shown in a step."])


def _shelve(f: dict) -> None:
    """A withdrawn finding moves to findings/withdrawn/, so only real ones are left to submit."""
    name = f["folder"].rsplit("/", 1)[-1]
    wanted = f"withdrawn/{name}" if f["status"] == "withdrawn" else name
    if wanted != f["folder"]:
        (_root() / wanted).parent.mkdir(parents=True, exist_ok=True)
        shutil.move(_root() / f["folder"], _root() / wanted)
        f["folder"] = wanted


def _write(f: dict) -> None:
    (_root() / f["folder"] / "report.md").write_text(report.render(f), "utf-8")


# -- tools -------------------------------------------------------------------------------


def file_finding(title: str, steps: list, agent: str = "", target: str = "", severity: str = "",
                 cvss_vector: str = "", summary: str = "", impact: str = "", fix: str = "",
                 records: str | list | None = None, records_total: int | None = None,
                 counterevidence: str = "", chained_with: list | None = None) -> dict:
    warnings: list[str] = []
    title = _short(title, warnings) if str(title).strip() else ""
    if not title or not steps:
        raise ValueError("Nothing to file: give a title and at least one step.")
    with _lock:  # reserve the number and the folder; the slow part runs outside the lock
        data = _load()
        number = _id(max((int(f["id"][5:]) for f in data["findings"]), default=0) + 1)
        folder = f"{number}-{_slug(title)}"
        (_root() / folder).mkdir(parents=True, exist_ok=True)
        warnings += _duplicates(data, title, target)
        data["findings"].append({"id": number, "folder": folder, "title": title, "status": "filing", "steps": [],
                                 "reviews": []})
        _save(data)
    path = _root() / folder
    f = {"id": number, "folder": folder, "title": title, "target": target, "severity": severity.title(),
         "cvss_vector": cvss_vector, "summary": summary, "impact": impact, "fix": fix,
         "counterevidence": counterevidence, "chained_with": chained_with or [], "status": "open",
         "agent": agent, "filed": _now(), "history": [], "reviews": []}
    try:
        f["steps"] = _arrange(path, [], [_step(s, n, path, warnings, agent) for n, s in enumerate(steps, 1)])
        if records:
            _records(path, f, records, records_total)
    except BaseException:
        with _lock:
            data = _load()
            data["findings"] = [x for x in data["findings"] if x["id"] != number]
            _save(data)
        shutil.rmtree(path, ignore_errors=True)
        raise
    with _lock:
        data = _load()
        data["findings"] = [f if x["id"] == number else x for x in data["findings"]]
        _save(data)
        _write(f)
    return {"id": number, "folder": f"findings/{folder}", "report": f"findings/{folder}/report.md",
            "warnings": warnings + _hints(f)}


def update_finding(id: str, agent: str = "", title: str = "", target: str = "", severity: str = "",
                   cvss_vector: str = "", summary: str = "", impact: str = "", fix: str = "",
                   records: str | list | None = None, records_total: int | None = None, counterevidence: str = "",
                   chained_with: list | None = None, steps: list | None = None, add_steps: list | None = None,
                   order: list[int] | None = None, review: Any = None, reason: str = "", status: str = "") -> dict:
    warnings: list[str] = []
    with _lock:
        f = _find(_load(), id)
        path = _root() / f["folder"]
    changed = {k: v for k, v in dict(title=title, target=target, severity=severity.title(), cvss_vector=cvss_vector,
                                     summary=summary, impact=impact, fix=fix, counterevidence=counterevidence,
                                     status=status).items() if v}
    if title:
        changed["title"] = _short(title, warnings)
    if chained_with is not None:
        changed["chained_with"] = chained_with
    made = [_step(s, n, path, warnings, agent) for n, s in enumerate(steps or add_steps or [], 1)]
    scratch: dict = {}
    if records:
        _records(path, scratch, records, records_total)
    with _lock:
        data = _load()
        f = _find(data, id)
        f.update(changed)
        f.update(scratch)
        if made or order:
            before = f["steps"]
            now = made if steps else _merge(before, made, warnings)
            if order:
                now = [s for n in order for s in now if s["n"] == n] + [s for s in now if s["n"] > len(before)]
            f["steps"] = _arrange(path, before + made, now or before)
        _shelve(f)
        if review:
            f["reviews"].append({"agent": agent, "at": _now(), "review": review})
        f["history"].append({"at": _now(), "agent": agent, "reason": reason,
                             "changed": [*changed, *scratch, *(["steps"] if made or order else []),
                                         *(["review"] if review else [])]})
        _save(data)
        _write(f)
        hints = [] if f["status"] == "withdrawn" else _hints(f)
    return {"id": f["id"], "status": f["status"], "warnings": warnings + hints}


def list_findings(id: str | None = None) -> Any:
    with _lock:
        data = _load()
        if id is None:
            return [{"id": f["id"], "title": f["title"], "severity": report.severity(f), "status": f["status"],
                     "reviewed": bool(f["reviews"]), "folder": f"findings/{f['folder']}",
                     "to_fix": [] if f["status"] == "withdrawn" else _gaps(f)}
                    for f in data["findings"] if f["status"] != "filing"]
        f = _find(data, id)
        shown = {k: f.get(k) for k in ("id", "title", "status", "severity", "cvss_vector", "chained_with", "reviews")}
        return {**shown, "folder": f"findings/{f['folder']}", "report_md": (_root() / f["folder"] / "report.md").read_text("utf-8")}


def register() -> None:
    steps = {"type": "array", "items": {"type": "object", "properties": {
        "title": {"type": "string", "description": "Short name of the step."},
        "text": {"type": "string", "description": "What to do, and what came back."},
        "image": {"type": "string", "description": "A picture you took: the path browser_photo returned."},
        "browser": {"type": "string", "description": "A browser session: its window is photographed now, with an open alert. "
                    "With `url` that page is opened first; with `script` the code runs in its Console and both are shown."},
        "url": {"type": "string", "description": "The exact address to open, payload included; printed in the report."},
        "script": {"type": "string", "description": "JavaScript for the Console that returns the proof, e.g. "
                   "async () => (await fetch('/api/orders/9')).text()"},
        "command": {"type": "string", "description": "Run in the sandbox now; its real output is drawn and quoted. A script it "
                    "runs is printed in the report and attached."},
        "timeout": {"type": "integer", "description": "Seconds for the command, default 60."},
        "request_id": {"type": "string", "description": "A proxy request id; request and response are drawn."},
        "file": {"type": "string", "description": "A file to copy into the folder (a leak, a dump)."},
        "expect": {"type": "string", "description": "Text in what comes back that proves the point; checked and highlighted. "
                   "Something that stays the same, not a count, a date or a token."}}}}
    fields = {
        "title": {"type": "string", "description": "Bug, where, what it gives. At most 80 characters."},
        "target": {"type": "string"}, "severity": {"type": "string", "description": "Your own judgment: critical, high, medium, low or info. Left out, it is read from the vector."},
        "cvss_vector": {"type": "string", "description": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
        "summary": {"type": "string", "description": "2-4 plain sentences."},
        "impact": {"type": "string", "description": "What an attacker gets, from whom, how many."},
        "fix": {"type": "string", "description": "A sentence or two."},
        "records": {"type": "string", "description": "Path of a JSON, JSON-lines or CSV file with real records the bug "
                    "returned. For real people: 5 to 10, personal values partly masked (jo***@gmail.com). The report shows up to 10."},
        "records_total": {"type": "integer", "description": "How many records are reachable (counted, not downloaded)."},
        "counterevidence": {"type": "string", "description": "The strongest case against this finding. Not in report.md."},
        "chained_with": {"type": "array", "items": {"type": "string"}, "description": "Ids of related findings, e.g. vuln-0002."}}
    tool("file_finding", "File a finding: makes findings/<id>-<slug>/ with report.md, pictures and script. Always saves; "
         "read the returned warnings. Commands run in the sandbox now and are drawn from their real output.",
         {**fields, "steps": {**steps, "description": "Steps to reproduce, each with what to do, what came back and its "
                              "evidence (browser, image, command, request_id, file or text only)."}}, ["title", "steps"],
         file_finding, "📝")
    tool("update_finding", "Change a filed finding: any field, add_steps, a review note, a status such as withdrawn. "
         "`reason` says why. Returns warnings.",
         {"id": {"type": "string", "description": "e.g. vuln-0001"}, **fields,
          "steps": {**steps, "description": "Replaces all steps (commands run again)."},
          "add_steps": {**steps, "description": "Steps to append. One with the title of an existing step takes its place."},
          "order": {"type": "array", "items": {"type": "integer"}, "description": "The step numbers to keep, in reading order. "
                    "The others are removed; nothing runs again."},
          "review": {"type": "string", "description": "Reviewer note: verdict, suggested severity with vector, reasons."},
          "reason": {"type": "string"}, "status": {"type": "string", "description": "open, confirmed, withdrawn ..."}},
         ["id"], update_finding, "✏️")
    tool("list_findings", "List the hunt's findings, or give one id to read its report and review notes.",
         {"id": {"type": "string", "description": "e.g. vuln-0001"}}, [], list_findings, "📋")
