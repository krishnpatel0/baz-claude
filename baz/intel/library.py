"""The knowledge library: disclosed reports and payload references, read-only.

One SQLite file with FTS5 indexes (``~/.baz/knowledge/knowledge.db`` or ``$BAZ_KNOWLEDGE_DIR``),
plus the same reports as markdown under ``reports/<class>/<id>.md``. Built elsewhere; never
written here.
"""

from __future__ import annotations

import os
import re
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

from ..baz_config import baz_home
from .classes import SKILL_ALIASES, TITLE_HINTS, normalize, payload_dirs, report_patterns

PASSAGE_CHARS = 900
_WORD = re.compile(r"[A-Za-z0-9_]{2,}")
_SYNONYMS = {
    "rce": ("remote", "command", "execution"), "sqli": ("sql", "injection"),
    "ssti": ("template", "injection"), "lfi": ("file", "inclusion", "traversal"),
    "ato": ("account", "takeover"), "idor": ("insecure", "direct", "object"),
    "bola": ("idor", "authorization"), "xxe": ("external", "entity"), "csrf": ("forgery",),
    "ssrf": ("forgery", "request"), "2fa": ("mfa", "otp"), "mfa": ("2fa", "otp"),
}


class NotBuilt(RuntimeError):
    pass


def library_dir() -> Path:
    configured = os.environ.get("BAZ_KNOWLEDGE_DIR")
    return Path(configured).expanduser() if configured else baz_home() / "knowledge"


def connect() -> sqlite3.Connection:
    path = library_dir() / "knowledge.db"
    if not path.is_file():
        raise NotBuilt(f"The knowledge library is not built here ({path} is missing). "
                       "Build it with `baz knowledge build` in the Baz project, then retry.")
    conn = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def _fts_query(text: str) -> str:
    """Free text as a forgiving FTS5 query: any term, plus common expansions, quoted."""
    terms: list[str] = []
    for term in _WORD.findall(text)[:12]:
        for item in (term, *_SYNONYMS.get(term.lower(), ())):
            if item.lower() not in (t.lower() for t in terms):
                terms.append(item)
    return " OR ".join(f'"{t}"' for t in terms)


def passage(text: str, query: str, size: int = PASSAGE_CHARS) -> str:
    """The window of ``text`` densest in query terms."""
    if len(text) <= size:
        return text.strip()
    terms = {t.lower() for t in _WORD.findall(query)}
    lowered = text.lower()
    best, best_score = 0, -1
    step = max(1, size // 4)
    for start in range(0, max(1, len(text) - size), step):
        score = sum(lowered[start:start + size].count(t) for t in terms)
        if score > best_score:
            best, best_score = start, score
    chunk = text[best:best + size].strip()
    return ("... " if best else "") + chunk + (" ..." if best + size < len(text) else "")


def _class_clause(bug_class: str) -> tuple[str, list[str]]:
    clauses, params = [], []
    cls = normalize(bug_class)
    for name in (cls, *SKILL_ALIASES.get(cls, ())):
        clauses.append("r.baz_class = ?")
        params.append(name)
    for needle in report_patterns(bug_class):
        clauses.append("lower(r.vuln_type) LIKE ?")
        params.append(f"%{needle}%")
    for needle in TITLE_HINTS.get(cls, ()):
        clauses.append("lower(r.title) LIKE ?")
        params.append(f"%{needle.strip()}%")
    return "(" + " OR ".join(clauses) + ")", params


def search_reports(query: str, bug_class: str = "", limit: int = 5) -> list[dict[str, Any]]:
    where: list[str] = []
    params: list[Any] = []
    if bug_class:
        clause, params_c = _class_clause(bug_class)
        where.append(clause)
        params += params_c
    fts = _fts_query(query)
    if fts:
        sql = ("SELECT r.*, bm25(reports_fts, 4.0, 1.0) AS rank FROM reports_fts "
               "JOIN reports r ON r.rowid = reports_fts.rowid WHERE reports_fts MATCH ?")
        params = [fts, *params]
        if where:
            sql += " AND " + " AND ".join(where)
        # Lower bm25 is better; prefer popular reports and ones with readable steps.
        sql += (" ORDER BY rank - (r.upvotes / 400.0)"
                " - (CASE WHEN length(r.writeup) > 0 THEN 4.0 ELSE 0 END) LIMIT ?")
    else:
        sql = "SELECT r.* FROM reports r" + (" WHERE " + " AND ".join(where) if where else "")
        sql += " ORDER BY (length(r.writeup) > 0) DESC, r.upvotes DESC LIMIT ?"
    with closing(connect()) as conn:
        rows = conn.execute(sql, [*params, max(1, min(limit, 10))]).fetchall()
    return [{**{k: row[k] for k in ("id", "title", "program", "vuln_type", "severity", "upvotes",
                                    "bounty", "url")},
             "passage": passage(row["writeup"] or "", query or row["title"])} for row in rows]


def get_report(report_id: str) -> dict[str, Any] | None:
    rid = report_id.strip().rstrip("/").rsplit("/", 1)[-1]
    with closing(connect()) as conn:
        row = conn.execute("SELECT * FROM reports WHERE id = ?", (rid,)).fetchone()
    if row is not None:
        return dict(row)
    for path in (library_dir() / "reports").glob(f"*/{rid}.md") if re.fullmatch(r"[\w-]+", rid) else ():
        return {"id": rid, "title": path.stem, "writeup": path.read_text(encoding="utf-8", errors="replace"),
                "program": "", "vuln_type": "", "severity": "", "upvotes": 0, "bounty": 0, "asset": "", "url": ""}
    return None


def search_payloads(query: str, topic: str = "", limit: int = 3) -> list[dict[str, str]]:
    where: list[str] = []
    params: list[Any] = []
    if topic:
        clauses = ["p.baz_class = ?"]
        params.append(normalize(topic))
        for directory in payload_dirs(topic):
            clauses.append("p.topic = ?")
            params.append(directory)
        where.append("(" + " OR ".join(clauses) + ")")
    fts = _fts_query(query)
    if fts:
        sql = ("SELECT p.* FROM payload_fts JOIN payload_sections p ON p.id = payload_fts.rowid "
               "WHERE payload_fts MATCH ?")
        params = [fts, *params]
        if where:
            sql += " AND " + " AND ".join(where)
        sql += " ORDER BY bm25(payload_fts, 3.0, 1.0) LIMIT ?"
    else:
        sql = "SELECT p.* FROM payload_sections p" + (" WHERE " + " AND ".join(where) if where else "")
        sql += " ORDER BY p.id LIMIT ?"
    with closing(connect()) as conn:
        rows = conn.execute(sql, [*params, max(1, min(limit, 6))]).fetchall()
    return [{"heading": r["heading"], "file": r["file"], "body": r["body"]} for r in rows]
