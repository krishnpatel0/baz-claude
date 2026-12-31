"""Dork tools: run search-engine dorks with their operators honoured, passive only.

- A ``site:`` dork about a domain is answered from that domain's public URL history
  (Wayback, Common Crawl, urlscan): exact for ``inurl:`` and ``ext:``, keyless.
- Page text and third-party sites go to a search API if one is configured, else Exa and
  ``ddgs``. Hits that break the dork are dropped.
- Code dorks (``repo:``, ``file:``, ``lang:``, ``patterntype:``, ``/regex/``) go to Sourcegraph,
  and grep.app together. ``page.*`` / ``task.*`` queries go to urlscan.

Nothing here contacts the target.
"""

from __future__ import annotations

import json
import re
import threading
import time
from pathlib import Path
from typing import Any

from .. import common
from . import engines, library
from . import urls as url_index
from .query import Node, describe_unsettled, narrows, on_site, parse, terms

CAP = 12000
MAX_DORKS = 10
BATCH_BUDGET_S = 220
SWEEP_SHOWN = 35
_RECON_FILES = ("url", "endpoint", "crawl", "katana", "wayback", "gau")
WAIT_S = 20  # the archives can take minutes; no agent sits that out
_LOADING: dict[str, threading.Thread] = {}
_GUARD = threading.Lock()
_RERUN = "worth rerunning later: these services throttle or go down at times"


def recon_urls(domain: str) -> list[str]:
    """URLs the hunt's own crawls already found (files named like url/endpoint/crawl...)."""
    folder = common.hunt_dir() / "recon"
    found: list[str] = []
    pattern = re.compile(r"https?://[^\s\"<>]+")
    for path in folder.rglob("*") if folder.is_dir() else ():
        if not path.is_file() or path.stat().st_size > 60_000_000:
            continue
        if not any(word in path.name.lower() for word in _RECON_FILES):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        found += [u for u in pattern.findall(text) if domain in u.lower()]
        if len(found) > 400_000:
            break
    return found


def _corpus(domain: str) -> url_index.Corpus | None:
    """The domain's URL history, or None while it is still downloading (it goes on in the background)."""
    if ready := url_index.cached(domain):
        return ready
    with _GUARD:
        loading = _LOADING.get(domain)
        first = loading is None or not loading.is_alive()
        if first:
            loading = threading.Thread(target=lambda: url_index.load(domain, recon_urls(domain)), daemon=True)
            _LOADING[domain] = loading
            loading.start()
    if first:  # the wait is worth it once, not for every dork meanwhile
        loading.join(WAIT_S)
    return url_index.cached(domain)


def _own_domain(tree: Node) -> str | None:
    """The domain whose URL history answers this dork: one of the hunt's targets, or one already swept."""
    targets = [url_index.clean_domain(t) for t in common.targets()]
    for term, negated in terms(tree):
        host = term.value.partition("/")[0]
        if term.op != "site" or negated or url_index.clean_domain(host) != host:
            continue
        if url_index.cached(host) or any(
                on_site(host, "", target) or on_site(target, "", host) for target in targets if target):
            return host
    return None


def _from_history(tree: Node, corpus: url_index.Corpus, count: int) -> tuple[list[engines.Hit], int, bool]:
    certain, possible = corpus.index.search(tree)
    settled = bool(certain) or possible == certain
    matched = certain if settled else (possible if narrows(tree) else frozenset())
    found = [corpus.index.urls[n] for n in sorted(matched)]
    check = "" if settled else f"URL matches; the page must also contain {describe_unsettled(tree)}"
    hits = [{"title": "", "url": u, "snippet": check, "source": "url_history"}
            for u in url_index.distinct(found, count)]
    return hits, len(found), settled


def run_dork(query: str, count: int) -> dict[str, Any]:
    """One dork's hits and problems."""
    query = " ".join(query.split())
    problems: list[str] = []
    if engines.URLSCAN_OPERATOR.search(query):
        hits = engines.attempt("urlscan", lambda: engines.urlscan_hits(query, count), problems)
        return {"query": query, "hits": hits or [], "problems": problems, "source": "urlscan"}
    if engines.is_code_dork(query):
        hits, problems, source = engines.code_hits(query, count)
        return {"query": query, "hits": hits, "problems": problems, "source": source}
    tree = parse(query)
    out: dict[str, Any] = {"query": query, "problems": problems, "source": "web"}
    hits: list[engines.Hit] = []
    settled = False
    domain = _own_domain(tree)
    if domain:
        if corpus := _corpus(domain):
            hits, total, settled = _from_history(tree, corpus, count)
            out["history"] = f"{len(corpus.index)} archived URLs searched, {total} match"
            problems += [f"{name}: {why}" for name, why in corpus.failed.items()]
            out["source"] = "url_history"
        else:
            problems.append(f"the URL history of {domain} is still downloading")
    if not (settled and hits):
        web, more = engines.web_hits(query, count)
        problems += more
        known = {h["url"] for h in hits}
        hits = [h for h in web if h["url"] not in known] + hits  # engine hits are confirmed pages
    out["hits"] = hits[: count if settled else count * 2]
    return out


def _format_dork(result: dict[str, Any], budget: int) -> str:
    lines = [f"## {result['query']}  [{result['source']}]"]
    if result.get("history"):
        lines.append(f"URL history: {result['history']}. Archived URLs may no longer be live: "
                     "fetch one before calling it a finding.")
    for n, hit in enumerate(result["hits"], 1):
        title = f" - {hit['title']}" if hit.get("title") else ""
        lines.append(f"{n}. {hit['url'][:300]}{title[:120]}  ({hit.get('source', result['source'])})")
        if hit.get("snippet"):
            lines.append(f"   {hit['snippet'][:200]}")
    if not result["hits"]:
        lines.append("No hits. Drop one text condition or try a sibling dork; dork_sweep covers "
                     "every URL dork for a domain at once.")
    if result["problems"]:
        lines.append("Problems: " + "; ".join(dict.fromkeys(result["problems"]))
                     + f". Results may be incomplete; {_RERUN}.")
    text = "\n".join(lines)
    return text if len(text) <= budget else text[:budget] + "\n[... cut; ask for fewer hits (limit) or a narrower dork]"


def dork_search(query: str, limit: int = 20) -> str:
    queries = list(dict.fromkeys(q.strip() for q in (query or "").splitlines() if q.strip()))
    if not queries:
        raise ValueError("query cannot be empty")
    count = max(1, min(int(limit or 20), 50))
    started = time.monotonic()
    blocks: list[str] = []
    for number, one in enumerate(queries):
        if number >= MAX_DORKS or (number and time.monotonic() - started > BATCH_BUDGET_S):
            blocks.append("Not run (too many or too slow; ask again): " + " | ".join(queries[number:]))
            break
        blocks.append(_format_dork(run_dork(one, count), CAP // len(queries)))
    out = "\n\n".join(blocks)
    return out if len(out) <= CAP else out[:CAP] + "\n[... cut: run fewer dorks per call]"


def _sweep_text(domain: str, corpus: url_index.Corpus, found: library.Sweep, saved: str) -> str:
    head = [f"{domain}: {len(corpus.index)} archived URLs over {corpus.index.hosts} hosts "
            f"({'; '.join(f'{k}: {v}' for k, v in corpus.sources.items())})",
            f"{found.ran} URL dorks run, {len(found.hits)} with hits."]
    if corpus.failed:
        head.append("SOURCES THAT FAILED: " + "; ".join(f"{k} ({v})" for k, v in corpus.failed.items())
                    + f". The history is incomplete; {_RERUN}.")
    elif corpus.stopped_at:
        head.append(f"The archive's host list was cut off at {corpus.stopped_at}; sweep important "
                    "subdomains that sort after it separately.")
    if saved:
        head.append(f"All hits saved to {saved}. Probe them for liveness before reporting "
                    "(an archived URL is only a lead).")
    body: list[str] = []
    for n, hit in enumerate(found.hits[:SWEEP_SHOWN], 1):
        rec = hit.record(3)
        body.append(f"{n}. {rec.get('finds', '')} ({rec['count']} URLs) dork: {rec['dork'][:120]}")
        body += [f"   {u[:200]}" for u in rec.get("urls", [])]
        if rec.get("check_page_for"):
            body.append(f"   check page for: {rec['check_page_for'][:120]}")
        if rec.get("next"):
            body.append(f"   next: {rec['next'][:160]}")
    tail = []
    if found.text_only:
        tail.append("Dorks needing page content (run with dork_search): "
                    + " | ".join(q[:90] for q in found.text_only[:8]))
    text = "\n".join(head + body)
    if len(text) > CAP - 1200:
        text = text[:CAP - 1200] + "\n[... more hits are in the saved file]"
    return text + ("\n" + "\n".join(tail) if tail else "")


def _save_sweep(domain: str, section: str, found: library.Sweep) -> str:
    label = re.sub(r"[^a-z0-9]+", "-", section.lower()).strip("-")
    stem = f"recon/{domain}/dorks" + (f"-{label}" if label else "")
    target = common.hunt_dir() / stem
    target.parent.mkdir(parents=True, exist_ok=True)
    records = json.dumps([hit.record(200) for hit in found.hits], ensure_ascii=False, indent=1)
    target.with_suffix(".json").write_text(records, encoding="utf-8")
    target.with_suffix(".txt").write_text(
        "\n".join(dict.fromkeys(u for hit in found.hits for u in hit.urls)) + "\n", encoding="utf-8")
    return f"/workspace/{stem}.json and /workspace/{stem}.txt"


def _save_history(domain: str, corpus: url_index.Corpus) -> str:
    """Every archived URL, for the whole team: when each agent downloads them again, the archives block us."""
    stem = f"recon/{domain}/urls/history.txt"
    target = common.hunt_dir() / stem
    if not target.exists() or target.stat().st_mtime < corpus.built_at:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("\n".join(corpus.index.urls) + "\n", encoding="utf-8", newline="\n")
    return f"\nAll {len(corpus.index):,} archived URLs, for everyone: /workspace/{stem}"


def dork_sweep(domain: str, brand: str = "", section: str = "") -> str:
    name = url_index.clean_domain(domain)
    if name is None:
        raise ValueError(f"'{domain}' is not a public domain name")
    corpus = _corpus(name)
    if corpus is None:
        return (f"The archives for {name} are still downloading in the background; they are slow today. Go on with "
                "something else and call this again in a few minutes.")
    if not len(corpus.index):
        why = "; ".join(f"{k}: {v}" for k, v in {**corpus.failed, **corpus.sources}.items())
        raise RuntimeError(f"No public URL history could be read for {name} ({why or 'nothing archived'}). "
                           f"If sources failed, {_RERUN}.")
    found = library.sweep(corpus.index, name, brand, section)
    saved = _save_sweep(name, section, found) if found.hits else ""
    return _sweep_text(name, corpus, found, saved) + _save_history(name, corpus)


def register() -> None:
    common.tool(
        "dork_sweep",
        "Runs the whole dork library against one domain's public URL history (Wayback, Common "
        "Crawl, urlscan, your recon files) in one call and lists exposed configs, backups, keys, "
        "admin panels and risky parameters. Call it once per apex domain early; it never touches the target.",
        {"domain": {"type": "string", "description": "Apex domain or host, e.g. acme.com."},
         "brand": {"type": "string", "description": "Company or product name, for dorks that need it."},
         "section": {"type": "string", "description": "Only dorks whose heading mentions this word, e.g. backup, token, admin."}},
        ["domain"], dork_sweep, "🕵️")
    common.tool(
        "dork_search",
        "Runs search dorks with their operators honoured (site:, inurl:, ext:, intitle:, quoted text) "
        "and code dorks (repo:, file:, lang:, /regex/). Use it instead of plain web search whenever the "
        "query has operators; passive.",
        {"query": {"type": "string", "description": "One dork, or up to 10 separated by newlines."},
         "limit": {"type": "integer", "description": "Hits per dork, 1-50 (default 20)."}},
        ["query"], dork_search, "🔍")
