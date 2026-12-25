"""The ``dork-library`` skill as data, and a sweep of all of it over one URL index."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .query import describe_unsettled, narrows, parse
from .urls import distinct

if TYPE_CHECKING:
    from collections.abc import Iterable

    from .urls import UrlIndex


_SKILLS = Path(__file__).resolve().parents[2] / ".claude" / "skills"
_FILES = ("search_dorks", "dork_library")
_CELL = re.compile(r"(?<!\\)\|")
_CODE = re.compile(r"`([^`]+)`")
_CDX_FILTER = re.compile(r"[&?]filter=original:(.+?)(?=&(?:filter|fl|from|to|collapse|limit)=|$)")
_GOOGLE = re.compile(r"(?:^|[\s(-])(?:site|inurl|intitle|intext|ext|filetype):")

# Headings that name what usually pays come first in the summary.
_PRIORITY = (
    (0, ("secret", "backup", "dump", "token", "credential", "signed", "key")),
    (1, ("intern", "admin", "debug", "error", "listing", "storage", "share link")),
    (2, ("document", "pii", "auth", "sso", "staging", "saas", "technolog", "wayback")),
)


@dataclass(frozen=True)
class Dork:
    query: str
    finds: str
    next: str
    section: str
    regex: bool = False

    @property
    def rank(self) -> int:
        text = f"{self.section} {self.finds}".lower()
        return next((rank for rank, words in _PRIORITY if any(w in text for w in words)), 3)


def _rows(text: str) -> Iterable[tuple[str, list[str]]]:
    section = ""
    for line in text.splitlines():
        if line.startswith("#"):
            section = line.lstrip("# ").strip()
        elif line.startswith("|"):
            cells = [cell.strip().replace("\\|", "|") for cell in _CELL.split(line)[1:-1]]
            if len(cells) >= 2 and "`" in cells[0]:
                yield section, cells


def _dorks(section: str, cells: list[str]) -> Iterable[Dork]:
    finds, action = cells[1], cells[2] if len(cells) > 2 else ""
    for query in _CODE.findall(cells[0]):
        cdx = _CDX_FILTER.search(query) if "/cdx/search/" in query else None
        if cdx:
            # A leading ".*" is a no-op for a search and makes it hundreds of times slower.
            yield Dork(cdx[1].removeprefix(".*"), finds, action, section, regex=True)
        elif "/cdx/search/" in query or "{scope}" in query:
            continue
        elif _GOOGLE.search(query):
            yield Dork(query, finds, action, section)
        elif query.startswith(("\\.", "/", "[?&]")) and not query.startswith("//"):
            yield Dork(query, finds, action, section, regex=True)


@lru_cache(maxsize=1)
def load_library() -> tuple[Dork, ...]:
    """Every search-engine and URL-pattern dork in the two dork skills, once each."""
    found: dict[str, Dork] = {}
    for name in _FILES:
        files = sorted((_SKILLS / name).rglob("*.md"))
        text = "\n".join(file.read_text(encoding="utf-8") for file in files)
        for section, cells in _rows(text):
            for dork in _dorks(section, cells):
                found.setdefault(" ".join(dork.query.split()).lower(), dork)
    return tuple(found.values())


_MAX_UNSETTLED = 15
"""More URLs than this still needing a page check is a job for a search engine."""


@dataclass
class SweepHit:
    dork: Dork
    query: str
    urls: list[str]
    count: int
    check: str = ""
    """What the page must still contain when the URL alone cannot settle the dork."""

    def record(self, samples: int) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "finds": self.dork.finds,
            "dork": self.query,
            "count": self.count,
            "urls": [url[:300] for url in self.urls[:samples]],
            "next": self.dork.next,
        }
        if self.check:
            entry["check_page_for"] = self.check
        return {key: value for key, value in entry.items() if value not in ("", [])}


@dataclass
class Sweep:
    hits: list[SweepHit] = field(default_factory=list)
    ran: int = 0
    text_only: list[str] = field(default_factory=list)
    """Dorks a URL says nothing about; they need a search engine."""


def _compiled(pattern: str) -> re.Pattern[str] | None:
    try:
        return re.compile(pattern, re.IGNORECASE)
    except re.error:
        return None


def sweep(index: UrlIndex, domain: str, brand: str = "", section: str = "") -> Sweep:
    """Run every library dork about ``domain`` over its URL index."""
    result = Sweep()
    wanted = section.strip().lower()
    found: list[tuple[Dork, str, frozenset[int], str]] = []
    ceiling = max(50, min(3000, len(index) // 10))
    for dork in load_library():
        if wanted and wanted not in f"{dork.section} {dork.finds}".lower():
            continue
        query = dork.query.replace("{domain}", domain).replace("{brand}", brand or "{brand}")
        check = ""
        if dork.regex:
            pattern = _compiled(query)
            if pattern is None:
                continue
            matched = index.matching(pattern)
        else:
            if f"site:{domain}" not in query and f"site:*.{domain}" not in query:
                continue  # about a third-party site: this domain's URLs say nothing
            tree = parse(query)
            certain, possible = index.search(tree)
            if not narrows(tree) or (not certain and len(possible) > _MAX_UNSETTLED):
                result.text_only.append(query)
                continue
            matched = certain or possible
            check = "" if certain else describe_unsettled(tree)
        result.ran += 1
        if matched and len(matched) <= ceiling:
            found.append((dork, query, matched, check))
    # Best and most specific first; a broader dork then only adds what is new.
    found.sort(key=lambda item: (bool(item[3]), item[0].rank, len(item[2])))
    shown: set[int] = set()
    for dork, query, matched, check in found:
        fresh = matched - shown
        if len(fresh) * 5 < len(matched):
            continue
        shown |= matched
        urls = distinct((index.urls[number] for number in fresh), 200)
        result.hits.append(SweepHit(dork, query, urls, len(matched), check))
    return result
