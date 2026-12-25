"""The hunt's shared board: what every agent has seen, suspects or can use.

Sub-agents can't see each other's chats, so anything worth following up goes here. It is
also the hunt's work queue: the hunt is not over while leads are open.
"""

from __future__ import annotations

import re
import sqlite3
import time
from typing import Any

from . import common

KINDS = ("lead", "surface", "primitive", "fact")
_FIELDS = ("id", "kind", "status", "target", "title", "detail", "owner", "outcome")


def _db() -> sqlite3.Connection:
    db = sqlite3.connect(common.hunt_dir() / "board.db", timeout=30)
    db.row_factory = sqlite3.Row
    db.execute(
        "CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY, kind TEXT, status TEXT, target TEXT,"
        " title TEXT, detail TEXT, owner TEXT, outcome TEXT, key TEXT UNIQUE, updated REAL)")
    return db


def _key(kind: str, target: str, title: str) -> str:
    return "|".join(re.sub(r"[^a-z0-9]+", " ", part.lower()).strip() for part in (kind, target, title))


def _line(row: sqlite3.Row, *, full: bool = False) -> str:
    detail = row["detail"] or ""
    if not full and len(detail) > 220:
        detail = detail[:220] + "…"
    parts = [f"#{row['id']} [{row['kind']}, {row['status']}{', ' + row['owner'] if row['owner'] else ''}]",
             f"{row['target']}:" if row["target"] else "", row["title"]]
    text = " ".join(p for p in parts if p)
    if detail:
        text += f"\n    {detail}"
    if row["outcome"]:
        text += f"\n    outcome: {row['outcome']}"
    return text


def open_count() -> int:
    with _db() as db:
        return db.execute(
            "SELECT count(*) FROM items WHERE kind IN ('lead','surface') AND status != 'closed'").fetchone()[0]


def unowned() -> list[str]:
    """Open leads and surface nobody works on."""
    with _db() as db:
        rows = db.execute("SELECT * FROM items WHERE status='open' AND kind != 'fact' AND coalesce(owner,'')='' ORDER BY id")
        return [_line(row) for row in rows]


def board(action: str, items: list[dict[str, Any]] | None = None, id: int | None = None,
          kind: str = "", status: str = "", search: str = "", owner: str = "", detail: str = "",
          outcome: str = "", target: str = "", title: str = "") -> str:
    with _db() as db:
        if action == "add":
            items = items or [{"kind": kind, "target": target, "title": title, "detail": detail}]
            if not any(str(item.get("title") or "").strip() for item in items):
                return "Pass title, kind, target and detail, or several as items."
            said = []
            for item in items:
                kind_ = item.get("kind") if item.get("kind") in KINDS else "lead"
                target, title = str(item.get("target") or ""), str(item.get("title") or "").strip()
                if not title:
                    continue
                key = _key(kind_, target, title)
                old = db.execute("SELECT * FROM items WHERE key=?", (key,)).fetchone()
                if old:
                    said.append(f"already there: {_line(old)}")
                    continue
                status_ = "open" if kind_ in ("lead", "surface") else "known"
                new = db.execute(
                    "INSERT INTO items (kind,status,target,title,detail,owner,outcome,key,updated)"
                    " VALUES (?,?,?,?,?,'','',?,?)",
                    (kind_, status_, target, title, str(item.get("detail") or ""), key, time.time()))
                said.append(f"added #{new.lastrowid} {title}")
            return "\n".join(said)
        if action == "list":
            where, args = ["1=1"], []
            for column, value in (("kind", kind), ("status", status), ("owner", owner)):
                if value:
                    where.append(f"{column}=?")
                    args.append(value)
            if search:
                where.append("(title||' '||detail||' '||target||' '||outcome) LIKE ?")
                args.append(f"%{search}%")
            rows = db.execute(
                f"SELECT {','.join(_FIELDS)} FROM items WHERE {' AND '.join(where)}"
                " ORDER BY status='closed', updated DESC LIMIT 120", args).fetchall()
            counts = db.execute("SELECT kind,status,count(*) n FROM items GROUP BY kind,status").fetchall()
            head = "Board: " + (", ".join(f"{c['n']} {c['status']} {c['kind']}" for c in counts) or "empty")
            return "\n".join([head, *(_line(r) for r in rows)])
        row = db.execute("SELECT * FROM items WHERE id=?", (id,)).fetchone()
        if not row:
            return f"No item #{id}. Use action=list to see the board."
        if action == "show":
            return _line(row, full=True)
        if action == "claim":
            if row["status"] == "claimed" and row["owner"] != owner:
                return f"{row['owner']} already has it: {_line(row)}"
            db.execute("UPDATE items SET status='claimed', owner=?, updated=? WHERE id=?", (owner, time.time(), id))
        elif action == "update":
            db.execute("UPDATE items SET detail=?, status=?, owner=?, updated=? WHERE id=?",
                       ("\n".join(p for p in (row["detail"], detail) if p), status or row["status"],
                        owner or row["owner"], time.time(), id))
        elif action == "close":
            if not outcome:
                return "Say in outcome what was tried and what settled it; the next agent relies on it."
            db.execute("UPDATE items SET status='closed', outcome=?, updated=? WHERE id=?", (outcome, time.time(), id))
        else:
            return "action is one of add, list, show, claim, update, close."
        return _line(db.execute("SELECT * FROM items WHERE id=?", (id,)).fetchone(), full=True)


def register() -> None:
    text = {"type": "string"}
    common.tool(
        "leads",
        "The hunt's shared board, seen by every agent. Kinds: lead (something odd worth chasing), surface "
        "(a feature, host or area nobody has attacked yet), primitive (a small confirmed weakness to chain), "
        "fact (stack, roles, how something works). Add what you notice as you go; read it before you start, "
        "so nobody repeats work; close a lead with what settled it.",
        {
            "action": {**text, "enum": ["add", "list", "show", "claim", "update", "close"]},
            "title": {**text, "description": "For add: one short line."},
            "target": {**text, "description": "For add: host or app."},
            "items": {"type": "array", "description": "To add several at once.", "items": {
                "type": "object", "properties": {
                    "kind": {**text, "enum": list(KINDS)}, "target": {**text, "description": "Host or app."},
                    "title": text, "detail": {**text, "description": "URL, request id, what you saw, what to try."}},
                "required": ["kind", "title"]}},
            "id": {"type": "integer"},
            "kind": {**text, "description": "For add, and a filter for list."},
            "status": {**text, "description": "open, claimed, closed or known. Filter for list, new value for update."},
            "search": {**text, "description": "Words to look for in list."},
            "owner": {**text, "description": "A short name for you, when you claim."},
            "detail": {**text, "description": "For add and update: URL, request id, what you saw, what to try."},
            "outcome": {**text, "description": "For close: what was tried and what settled it."},
        }, ["action"], board, emoji="📌")
