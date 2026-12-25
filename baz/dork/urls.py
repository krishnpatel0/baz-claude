"""A target's public URL history, searchable with dork operators.

Most useful dorks (``site:x ext:sql``, ``site:x inurl:token=``) only ask about the
URL. Search engines answer those badly: keyless clients are throttled or given
loosened results, and secrets are often delisted. The Wayback Machine, Common
Crawl and urlscan.io publish the URLs they have seen, so one download per domain
answers every such dork exactly. Nothing here contacts the target.
"""

from __future__ import annotations

import gzip
import json
import logging
import re
import threading
import time
from bisect import bisect_right
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

import requests

from ..baz_config import baz_home
from .query import Node, Term, on_site

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable


logger = logging.getLogger(__name__)

CACHE_DIR = baz_home() / "cache" / "dork_index"
CACHE_TTL_S = 3 * 24 * 3600
RETRY_AFTER_S = 15 * 60
"""How long an answer without the Wayback Machine is reused before trying it again."""
MAX_URLS = 300_000
BUILD_BUDGET_S = 200.0
_COMMON_CRAWL_INDEXES = 3
_HEADERS = {"User-Agent": "Mozilla/5.0 (compatible; url-history)"}
_PRIVATE = (".local", ".internal", ".localhost", ".test", ".lan", ".corp", ".home", ".arpa")
_DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9_-]+\.)+[a-z][a-z0-9-]+$")
_GONE = re.compile(r"^(404|410|400|5\d\d)$")
"""Archived errors: mostly other people's scanners probing paths that never existed."""


def clean_domain(value: str) -> str | None:
    text = (value or "").strip().lower()
    text = urlsplit(text).hostname or "" if "://" in text else text.split("/", 1)[0]
    text = text.lstrip("*.").split(":", 1)[0]
    # Internal names have no public history, and are not to be sent to public services.
    return text if _DOMAIN.match(text) and not text.endswith(_PRIVATE) else None


class UrlIndex:
    """URLs with C-speed substring lookup and set algebra over dork trees."""

    def __init__(self, urls: Iterable[str]) -> None:
        self.urls = list(dict.fromkeys(url for url in urls if "\n" not in url))
        self._text = "\n".join(self.urls).lower()
        self._starts: list[int] = []
        offset = 0
        self._hosts: dict[str, set[int]] = {}
        self._extensions: dict[str, set[int]] = {}
        self._paths: list[str] = []
        for number, line in enumerate(self._text.split("\n") if self.urls else []):
            self._starts.append(offset)
            offset += len(line) + 1
            host, path = _host_and_path(line)
            self._paths.append(path)
            self._hosts.setdefault(host, set()).add(number)
            name = path.rsplit("/", 1)[-1]
            if "." in name:
                self._extensions.setdefault(name.rsplit(".", 1)[-1], set()).add(number)
        self.everything = frozenset(range(len(self.urls)))
        self._memo: dict[Term, frozenset[int]] = {}

    def __len__(self) -> int:
        return len(self.urls)

    @property
    def hosts(self) -> int:
        return len(self._hosts)

    def _containing(self, needle: str) -> frozenset[int]:
        if "*" in needle:
            pattern = "[^\n]*".join(re.escape(part) for part in needle.split("*"))
            return self.matching(re.compile(pattern))
        found: set[int] = set()
        position = self._text.find(needle)
        while position >= 0:
            line = bisect_right(self._starts, position) - 1
            found.add(line)
            if line + 1 >= len(self._starts):
                break
            position = self._text.find(needle, self._starts[line + 1])
        return frozenset(found)

    def matching(self, pattern: re.Pattern[str]) -> frozenset[int]:
        """URLs a regular expression matches."""
        return frozenset(n for n, url in enumerate(self.urls) if pattern.search(url))

    def _lookup(self, term: Term) -> frozenset[int] | None:
        """URLs satisfying a term, or None when a URL cannot tell."""
        if term.op not in ("site", "ext", "inurl"):
            return None
        if term not in self._memo:
            if term.op == "ext":
                self._memo[term] = frozenset(self._extensions.get(term.value, ()))
            elif term.op == "inurl":
                self._memo[term] = self._containing(term.value)
            else:
                site = term.value.partition("/")
                numbers = [
                    number
                    for host, lines in self._hosts.items()
                    if on_site(host, "", site[0])
                    for number in lines
                ]
                self._memo[term] = frozenset(
                    n
                    for n in numbers
                    if not site[2] or on_site(site[0], self._paths[n], term.value)
                )
        return self._memo[term]

    def search(self, node: Node) -> tuple[frozenset[int], frozenset[int]]:
        """``(certain, possible)`` line numbers; ``possible`` includes ``certain``."""
        if node.term is not None:
            found = self._lookup(node.term)
            return (frozenset(), self.everything) if found is None else (found, found)
        parts = [self.search(child) for child in node.children]
        if not parts:
            return frozenset(), self.everything
        if node.kind == "not":
            certain, possible = parts[0]
            return self.everything - possible, self.everything - certain
        certain, possible = parts[0]
        for other_certain, other_possible in parts[1:]:
            if node.kind == "and":
                certain &= other_certain
                possible &= other_possible
            else:
                certain |= other_certain
                possible |= other_possible
        return certain, possible


def _host_and_path(line: str) -> tuple[str, str]:
    rest = line.split("://", 1)[-1]
    cut = min((i for i in (rest.find(c) for c in "/?#") if i >= 0), default=len(rest))
    host = rest[:cut].rsplit("@", 1)[-1].split(":", 1)[0]
    path = re.split(r"[?#]", rest[cut:], maxsplit=1)[0]
    return host, path


@dataclass
class Corpus:
    domain: str
    index: UrlIndex
    sources: dict[str, str] = field(default_factory=dict)
    stopped_at: str = ""
    """Host where a cut-off Wayback list ended; hosts sorting after it are missing."""
    built_at: float = 0.0
    complete: bool = True
    """Whether the Wayback Machine, by far the largest source, answered."""
    failed: dict[str, str] = field(default_factory=dict)
    """Sources that could not be read, with why. Worth asking again later."""

    @property
    def fresh(self) -> bool:
        return time.time() - self.built_at <= (CACHE_TTL_S if self.complete else RETRY_AFTER_S)


_CUT = "cut short"
_RETRY_STATUS = (429, 500, 502, 503, 504)
BACKOFF_S = (3.0, 8.0, 15.0)
"""Pauses between tries of an archive that is down or throttling."""


def _sleep(seconds: float) -> None:
    time.sleep(seconds)


def _reason(exc: requests.exceptions.RequestException) -> str:
    if isinstance(exc, requests.exceptions.Timeout):
        return "timed out"
    return "connection failed"


def _get(url: str, params: dict[str, str], deadline: float, note: Callable[[str], None], *,
         stream: bool = False, timeout: float = 60.0) -> requests.Response | None:
    """GET with retries and backoff while the service is down. None after the last try.

    The reason of the final failure goes to ``note``, with the number of tries.
    """
    problem = ""
    for attempt in range(len(BACKOFF_S) + 1):
        left = deadline - time.monotonic()
        if left < 5:
            break
        try:
            response = requests.get(url, params=params, headers=_HEADERS, stream=stream,
                                    timeout=(20, max(5.0, min(left, timeout))))
        except requests.exceptions.RequestException as exc:
            problem = _reason(exc)
        else:
            if response.status_code not in _RETRY_STATUS:
                return response
            problem = f"HTTP {response.status_code}"
            response.close()
        if attempt < len(BACKOFF_S):
            _sleep(min(BACKOFF_S[attempt], max(0.0, left - 5)))
    note(f"{problem or 'out of time'} after {attempt + 1} tries")
    return None


def _wayback_site(domain: str, deadline: float, note: Callable[[str], None]) -> list[str]:
    return _wayback({"url": domain, "matchType": "host"}, deadline, note)


def _wayback_subdomains(domain: str, deadline: float, note: Callable[[str], None]) -> list[str]:
    """Hosts below ``domain``. Asked separately: the archive lists the main site first,
    so on a big domain a cut-off combined list contains no subdomain at all."""
    key = ",".join(reversed(domain.split(".")))
    scope = {"url": domain, "matchType": "domain", "filter": f"!urlkey:{re.escape(key)}\\)/.*"}
    return _wayback(scope, deadline, note)


def _wayback(scope: dict[str, str], deadline: float, note: Callable[[str], None]) -> list[str]:
    """Archived URLs, streamed so a slow answer still yields what arrived."""
    params = {**scope, "fl": "original,statuscode", "collapse": "urlkey", "limit": str(MAX_URLS)}
    response = _get("https://web.archive.org/cdx/search/cdx", params, deadline, note,
                    stream=True, timeout=120)
    if response is None:
        return []
    urls: list[str] = []
    rows = 0
    try:
        with response:
            response.raise_for_status()
            for line in response.iter_lines(decode_unicode=True):
                rows += 1
                url, _, status = str(line).rpartition(" ")
                if url and not _GONE.match(status):
                    urls.append(url)
                if time.monotonic() > deadline:
                    note(_CUT)
                    break
    except requests.exceptions.RequestException as exc:
        note(_reason(exc) if not urls else _CUT)
    if rows >= MAX_URLS:
        note(_CUT)
    return urls


def _common_crawl(domain: str, deadline: float, note: Callable[[str], None]) -> list[str]:
    listing = _get("https://index.commoncrawl.org/collinfo.json", {}, deadline, note, timeout=20)
    if listing is None:
        return []
    try:
        collections = listing.json()
    except ValueError:
        note("unreadable index list")
        return []
    urls: list[str] = []
    for collection in collections[:_COMMON_CRAWL_INDEXES]:
        response = _get(f"https://index.commoncrawl.org/{collection['id']}-index",
                        {"url": f"*.{domain}", "output": "json", "fl": "url", "limit": "50000"},
                        deadline, note, timeout=60)
        if response is None or response.status_code != 200:
            if response is not None and response.status_code != 404:  # 404: nothing in that crawl
                note(f"HTTP {response.status_code}")
            continue
        for line in response.text.splitlines():
            try:
                urls.append(str(json.loads(line)["url"]))
            except (ValueError, KeyError, TypeError):
                continue
    return urls


def _urlscan(domain: str, deadline: float, note: Callable[[str], None]) -> list[str]:
    response = _get("https://urlscan.io/api/v1/search/",
                    {"q": f"page.domain:{domain} OR page.apexDomain:{domain}", "size": "100"},
                    deadline, note, timeout=30)
    if response is None:
        return []
    try:
        response.raise_for_status()
        rows = response.json().get("results") or []
    except (requests.exceptions.RequestException, ValueError):
        note(f"HTTP {response.status_code}" if response.status_code >= 400 else "unreadable answer")
        return []
    found = []
    for row in rows:
        found += [str((row.get(part) or {}).get("url") or "") for part in ("page", "task")]
    return found


_WAYBACK = ("wayback", "wayback subdomains")
_SOURCES = {
    "wayback": _wayback_site,
    "wayback subdomains": _wayback_subdomains,
    "commoncrawl": _common_crawl,
    "urlscan": _urlscan,
}
_TRACKING = re.compile(
    r"(?<=[?&])(?:utm_\w+|ref|ref_src|gclid|fbclid|msclkid|ocid|mc_[ce]id|_hs\w+|trk)=[^&#]*&?",
    re.IGNORECASE,
)


def _tidy(url: str) -> str:
    """The URL without campaign parameters, which match dorks by accident."""
    return _TRACKING.sub("", url).rstrip("?&") if "?" in url else url


_ASSETS = (
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".css",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
)
"""Never what a dork is after, and often most of an archive."""


def _belongs(url: str, domain: str) -> bool:
    if not url.startswith(("http://", "https://")):
        return False
    host, path = _host_and_path(url.lower())
    return on_site(host, "", domain) and not path.endswith(_ASSETS)


def build(domain: str, extra: Iterable[str] = ()) -> Corpus:
    deadline = time.monotonic() + BUILD_BUDGET_S
    notes: dict[str, list[str]] = {name: [] for name in _SOURCES}
    with ThreadPoolExecutor(len(_SOURCES)) as pool:
        jobs = {
            name: pool.submit(fetch, domain, deadline, notes[name].append)
            for name, fetch in _SOURCES.items()
        }
        fetched = {name: job.result() for name, job in jobs.items()}
    fetched["your recon files"] = list(extra)
    sources = {}
    merged: list[str] = []
    for name, urls in fetched.items():
        kept = [_tidy(url) for url in urls if _belongs(url, domain)]
        merged += kept
        problems = ", ".join(dict.fromkeys(notes.get(name, [])))
        if kept or problems:
            sources[name] = f"{len(kept)} URLs" + (f" ({problems})" if problems else "")
    stopped_at = ", ".join(
        _host_and_path(fetched[name][-1].lower())[0]
        for name in _WAYBACK
        if fetched[name] and _CUT in notes[name]
    )
    complete = all(fetched[name] or not notes[name] for name in _WAYBACK)
    failed = {name: ", ".join(dict.fromkeys(n for n in notes[name] if n != _CUT))
              for name in _SOURCES if any(n != _CUT for n in notes[name])}
    return Corpus(domain, UrlIndex(merged), sources, stopped_at, time.time(), complete and not failed, failed)


_MEMORY: dict[str, Corpus] = {}
_LOCKS: dict[str, threading.Lock] = {}
_LOCKS_GUARD = threading.Lock()


def load(domain: str, extra: Iterable[str] = ()) -> Corpus:
    """The domain's corpus: memory, then disk, then a fresh download.

    Callers for one domain wait for a single download instead of each starting one.
    """
    with _LOCKS_GUARD:
        lock = _LOCKS.setdefault(domain, threading.Lock())
    with lock:
        corpus = _MEMORY.get(domain) or _from_disk(domain)
        if corpus is None or not corpus.fresh:
            corpus = build(domain, extra)
            if corpus.complete:
                _to_disk(corpus)
        _MEMORY[domain] = corpus
        return corpus


def cached(domain: str) -> Corpus | None:
    """The corpus for ``domain`` or a parent domain, without downloading."""
    labels = domain.split(".")
    for start in range(len(labels) - 1):
        name = ".".join(labels[start:])
        corpus = _MEMORY.get(name) or _from_disk(name)
        if corpus is not None and corpus.fresh:
            _MEMORY[name] = corpus
            return corpus
    return None


def _from_disk(domain: str) -> Corpus | None:
    try:
        with gzip.open(CACHE_DIR / f"{domain}.gz", "rt", encoding="utf-8") as handle:
            head = json.loads(handle.readline())
            corpus = Corpus(
                domain, UrlIndex(()), head["sources"], head["stopped_at"], float(head["built_at"]),
                failed=head.get("failed", {})
            )
            if not corpus.fresh:
                return None
            corpus.index = UrlIndex(url for url in handle.read().split("\n") if url)
    except (OSError, EOFError, ValueError, KeyError, TypeError):
        return None
    return corpus


def _to_disk(corpus: Corpus) -> None:
    head = {
        "built_at": corpus.built_at,
        "sources": corpus.sources,
        "stopped_at": corpus.stopped_at,
        "failed": corpus.failed,
    }
    try:
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        target = CACHE_DIR / f"{corpus.domain}.gz"
        partial = target.with_suffix(".tmp")
        with gzip.open(partial, "wt", encoding="utf-8", errors="replace", newline="\n") as handle:
            handle.write(json.dumps(head) + "\n")
            handle.write("\n".join(corpus.index.urls))
        partial.replace(target)
    except OSError:
        logger.debug("could not cache the URL index for %s", corpus.domain, exc_info=True)


_NUMBERS = re.compile(r"\d+")
_HEXISH = re.compile(r"\b[0-9a-f]{12,}\b", re.IGNORECASE)
_VALUES = re.compile(r"=[^&#]*")


def distinct(urls: Iterable[str], limit: int) -> list[str]:
    """Up to ``limit`` URLs of different shapes: one per path template, not 40 order pages.

    Clean, short URLs first: archives are full of links with pasted text behind them.
    """
    seen: dict[str, str] = {}
    for url in sorted(urls, key=lambda u: ("://" in u.split("?")[0][8:], "%" in u, len(u))):
        shape = url.split("://", 1)[-1].lower()
        shape = _NUMBERS.sub("0", _HEXISH.sub("h", _VALUES.sub("=", shape)))
        seen.setdefault(shape, url)
        if len(seen) >= limit:
            break
    return list(seen.values())
