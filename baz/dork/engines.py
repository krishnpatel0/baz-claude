"""Where a dork is answered: Exa, code search and urlscan.

``web_search`` style tools ignore ``site:``, ``inurl:`` and the other operators. Here each
dork goes to a service that honours them, and hits that break the dork are dropped.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, wait
import json
import re
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

import requests

from ..baz_config import setting
from .query import Node, Term, evaluate, on_site, parse

TIMEOUT = 30
Hit = dict[str, str]


def _request(method: str, url: str, **kwargs: Any) -> requests.Response:
    """One request; a throttled or failing service (429, 5xx) gets a second try after a pause."""
    reply = requests.request(method, url, **kwargs)
    if reply.status_code in (429, 502, 503, 504):
        time.sleep(6)
        reply = requests.request(method, url, **kwargs)
    return reply


class Refused(Exception):
    """The service answered, but would not run the query."""


def _rows(items: list[dict[str, Any]], url: str, title: str, snippet: str) -> list[Hit]:
    return [{"title": str(r.get(title) or ""), "url": str(r.get(url) or ""),
             "snippet": str(r.get(snippet) or "")} for r in items]


def _match(tree: Node, url: str, title: str) -> bool:
    """Whether a hit satisfies the URL and title parts of the dork. Engines loosen or ignore
    operators for keyless clients, and an off-site hit sends agents out of scope."""
    parsed = urlsplit(url.lower())
    host = parsed.netloc.rsplit("@", 1)[-1].split(":", 1)[0]

    def leaf(term: Term) -> bool | None:
        if term.op == "site":
            return on_site(host, parsed.path, term.value)
        if term.op == "ext":
            return parsed.path.endswith("." + term.value)
        if term.op == "inurl":
            return all(part in url.lower() for part in term.value.split("*"))
        if term.op == "intitle":
            return term.value in title.lower()
        return None  # page text: only the engine saw it

    return evaluate(tree, leaf) is not False


_TOKEN = re.compile(r'\(*(-?)(?:(\w+):)?("[^"]*"|[^\s()]+)\)*')


def _exa_parts(query: str) -> dict[str, list[str]]:
    parts: dict[str, list[str]] = {k: [] for k in ("sites", "not_sites", "words", "phrases")}
    for neg, op, raw in _TOKEN.findall(query):
        value, op = raw.strip('"'), op.lower()
        if not value or raw.upper() == "OR":
            continue
        if op == "site":
            parts["not_sites" if neg else "sites"].append(value.lstrip("*."))
        elif neg:
            continue
        elif op in ("ext", "filetype", "inurl", "allinurl", "intitle", "allintitle"):
            parts["words"].append(value)
        elif op == "intext" or raw.startswith('"'):
            parts["phrases"].append(value)
        else:
            parts["words"].append(value)
    return parts


def _exa(key: str, query: str, count: int) -> list[Hit]:
    """Exa filters domains and one phrase itself; the other operators are applied afterwards."""
    parts, tree = _exa_parts(query), parse(query)
    payload: dict[str, Any] = {
        "query": " ".join(parts["words"] + parts["phrases"]) or " ".join(parts["sites"]),
        "type": "auto", "numResults": min(100, max(count * 4, 40))}
    if parts["sites"]:
        payload["includeDomains"] = parts["sites"][:20]
    if parts["not_sites"]:
        payload["excludeDomains"] = parts["not_sites"][:20]
    phrase = next((p for p in parts["phrases"] if len(p.split()) <= 5), None)
    if phrase:
        payload["includeText"] = [phrase]
    reply = requests.post("https://api.exa.ai/search", timeout=60, json=payload,
                          headers={"x-api-key": key, "Content-Type": "application/json"})
    reply.raise_for_status()
    hits = [{"title": str(h.get("title") or ""), "url": str(h.get("url") or ""), "snippet": ""}
            for h in reply.json().get("results") or []]
    return [h for h in hits if h["url"] and _match(tree, h["url"], h["title"])][:count]


def web_hits(query: str, count: int) -> tuple[list[Hit], list[str]]:
    """Search-engine hits and problems. Each engine sees a different slice of the web, so both are merged."""
    problems: list[str] = []
    jobs: list[tuple[str, Callable[[], list[Hit]]]] = []
    if exa := setting("EXA_API_KEY"):
        jobs.append(("exa", lambda: _exa(exa, query, count)))
    else:
        problems.append("no search engine: EXA_API_KEY is not set. Ask WebSearch the same dork")
    merged: dict[str, Hit] = {}
    for name, call in jobs:
        for hit in attempt(name, call, problems) or []:
            merged.setdefault(hit["url"], {**hit, "source": name})
    return list(merged.values()), problems


def attempt(name: str, call: Callable[[], list[Hit]], problems: list[str]) -> list[Hit] | None:
    """The service's hits, or None when it failed (as opposed to finding nothing)."""
    try:
        return [h for h in call() if h.get("url")]
    except requests.exceptions.RequestException as exc:
        status = getattr(getattr(exc, "response", None), "status_code", None)
        problems.append(f"{name}: {'HTTP ' + str(status) if status else 'network error'}")
    except Refused as exc:
        problems.append(f"{name}: {exc}")
    except (ValueError, KeyError, TypeError, AttributeError):
        problems.append(f"{name}: unexpected response")
    return None


# --- code search: Sourcegraph, then grep.app ------------------------------------------

_CODE_OPS = (r"repo|r|file|f|content|lang|language|l|context|type|select|org|user|path|filename|"
             r"extension|patterntype|case|count|fork|archived|rev|repohasfile|repohascommitafter|"
             r"visibility|timeout")
CODE_OPERATOR = re.compile(rf"(?:^|[\s(])-?(?:{_CODE_OPS}):", re.IGNORECASE)
_SLASH_REGEX = re.compile(r"(?:^|\s)-?/(?P<body>[^/\s][^\s]*?)/(?=\s|$)")
_PLAIN_PATH = re.compile(r"^[\w.~%-]+(?:/[\w.~%-]+)*$")
URLSCAN_OPERATOR = re.compile(r"(?:^|[\s(])(?:page|task|certificate)\.\w+:")


def is_code_dork(query: str) -> bool:
    """Sourcegraph syntax: a repo/file/lang-style operator anywhere, or a /regex/ token."""
    if CODE_OPERATOR.search(query):
        return True
    return any(not _PLAIN_PATH.match(m.group("body")) for m in _SLASH_REGEX.finditer(query))


def _to_sourcegraph(query: str) -> str:
    """GitHub code-search qualifiers in Sourcegraph's syntax (public code, no login)."""
    rules = (
        (r"(^|[\s(])(-?)(?:org|user):([\w.-]+)", r"\1\2repo:^github\\.com/\3/"),
        (r"(^|[\s(])(-?)repo:([\w.-]+/[\w.-]+)(?=[\s)]|$)", r"\1\2repo:^github\\.com/\3$"),
        (r"(^|[\s(])(-?)(?:path|filename):", r"\1\2file:"),
        (r"(^|[\s(])(-?)extension:(\w+)", r"\1\2file:\\.\3$"),
        (r"(^|[\s(])(-?)language:", r"\1\2lang:"),
    )
    for pattern, replacement in rules:
        query = re.sub(pattern, replacement, query)
    return query if "context:" in query else f"context:global {query}"


def _sourcegraph(query: str, count: int) -> list[Hit]:
    text = _to_sourcegraph(query)
    if "count:" not in text:
        text += f" count:{max(count, 30)}"
    reply = _request("GET", "https://sourcegraph.com/.api/search/stream", timeout=90,
                         params={"q": text, "v": "V3", "display": str(count)},
                         headers={"Accept": "text/event-stream"})
    if reply.status_code == 403:
        # Cloudflare's challenge page, served for queries that look like secret hunting
        # (for example file:\.env$ or AWS_SECRET_ACCESS_KEY). Not something to get around.
        raise Refused("403 (Cloudflare challenge) for this query")
    reply.raise_for_status()
    hits: list[Hit] = []
    event = ""
    for line in reply.text.splitlines():
        if line.startswith("event:"):
            event = line[6:].strip()
        elif line.startswith("data:") and event == "alert":
            alert = json.loads(line[5:])
            raise Refused(str(alert.get("description") or alert.get("title"))[:200])
        elif line.startswith("data:") and event == "matches":
            for match in json.loads(line[5:]):
                lines, chunks = match.get("lineMatches") or [], match.get("chunkMatches") or []
                preview = (lines[0].get("line", "") if lines else "") or (
                    chunks[0].get("content", "") if chunks else "")
                path = match.get("path") or match.get("label") or ""
                url = f"https://{match.get('repository', '')}"
                if match.get("path"):
                    url += f"/blob/{match.get('commit') or 'HEAD'}/{path}"
                hits.append({"title": str(path)[:160], "url": url, "snippet": preview.strip()[:240]})
    return hits[:count]


_LANGUAGES = {
    name.lower(): name
    for name in (
        "JavaScript", "TypeScript", "TSX", "JSX", "PHP", "YAML", "JSON", "HTML", "CSS", "XML",
        "SQL", "HCL", "TOML", "INI", "C++", "C#",
    )
} | {"js": "JavaScript", "ts": "TypeScript", "yml": "YAML", "terraform": "HCL", "bash": "Shell",
     "sh": "Shell", "py": "Python"}  # fmt: skip
"""grep.app matches language names exactly, capitals included."""


def _grep_arguments(query: str) -> dict[str, Any]:
    """Sourcegraph (or GitHub) dork as the arguments of grep.app's searchGitHub tool."""
    args: dict[str, Any] = {}
    languages: list[str] = []
    words: list[str] = []
    regexp = bool(re.search(r"patterntype:regex", query, re.IGNORECASE))
    for token in re.findall(r'-?(?:\w+:)?"[^"]*"|(?<!\S)/(?:\\.|[^/\\])+/(?!\S)|\S+', query):
        low = token.lower()
        name, _, value = token.partition(":")
        name = name.lower()
        if token.startswith("-") and ":" in token:
            continue  # grep.app has no negative filters
        if name in ("repo", "r") and value:
            args["repo"] = value.replace("^github\\.com/", "").replace("^github.com/", "").rstrip("$/")
        elif name in ("org", "user") and value:
            args["repo"] = value + "/"
        elif name in ("file", "f", "path", "filename") and value:
            args["path"] = value.replace("\\.", ".").rstrip("$").lstrip("^")
        elif name == "extension" and value:
            args["path"] = "." + value
        elif name in ("lang", "language", "l") and value:
            languages.append(_LANGUAGES.get(value.lower(), value.capitalize()))
        elif name in ("context", "count", "patterntype", "case", "fork", "archived", "type",
                      "select", "rev", "timeout", "visibility") and value:
            continue
        elif len(token) > 2 and token.startswith("/") and token.endswith("/"):
            regexp = True
            words.append(token[1:-1])
        elif low in ("and", "or"):
            continue
        else:
            words.append(token.strip('"') if token.startswith('"') else token)
    if languages:
        args["language"] = languages
    args["query"] = " ".join(words) or r"\w+"  # a file-only dork: any content will do
    args["useRegexp"] = regexp or not words
    if len(words) > 1:  # plain words would have to stand side by side, in this order
        parts = words if regexp else [re.escape(word) for word in words]
        orders = [parts, parts[::-1]] if len(parts) == 2 else [parts]
        args["query"] = f"(?s)({'|'.join('.*'.join(order) for order in orders)})"
        args["useRegexp"] = True
    return args


def _grep_app(query: str, count: int) -> list[Hit]:
    """grep.app's public MCP endpoint: JSON-RPC over HTTP, no key, no session."""
    arguments = _grep_arguments(query)
    wanted = arguments.get("repo", "").lower()  # grep.app matches it anywhere: "python/" also finds biopython/
    reply = _request(
        "POST", "https://mcp.grep.app", timeout=60,
        headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream"},
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
              "params": {"name": "searchGitHub", "arguments": arguments}})
    reply.raise_for_status()
    body = next((json.loads(line[5:]) for line in reply.text.splitlines() if line.startswith("data:")), None)
    if body is None:
        body = reply.json()
    if body.get("error"):
        raise Refused(str(body["error"].get("message"))[:200])
    hits: list[Hit] = []
    for block in (body.get("result") or {}).get("content", []):
        text = block.get("text", "")
        repo = re.search(r"^Repository: (.+)$", text, re.MULTILINE)
        path = re.search(r"^Path: (.+)$", text, re.MULTILINE)
        url = re.search(r"^URL: (.+)$", text, re.MULTILINE)
        snippet = text.split("Snippets:", 1)[-1]
        preview = next((ln.strip() for ln in snippet.splitlines()
                        if ln.strip() and not ln.startswith("---")), "")
        if url and (repo.group(1) if repo else "").lower().startswith(wanted):
            hits.append({"title": f"{repo.group(1) if repo else ''} {path.group(1) if path else ''}".strip(),
                         "url": url.group(1).strip(), "snippet": preview[:240]})
    return hits[:count]


def code_hits(query: str, count: int) -> tuple[list[Hit], list[str], str]:
    """Code dork: Sourcegraph and grep.app asked together. Sourcegraph can take a minute, so it is
    left behind after 25 seconds when grep.app already has an answer."""
    problems: list[str] = []
    pool = ThreadPoolExecutor(2)
    asked = {"sourcegraph": pool.submit(attempt, "sourcegraph", lambda: _sourcegraph(query, count), problems),
             "grep.app": pool.submit(attempt, "grep.app", lambda: _grep_app(query, count), problems)}
    pool.shutdown(wait=False)
    done, late = wait(asked.values(), timeout=25)
    if late and not any(f.result() for f in done):
        done, late = wait(asked.values(), timeout=50)
    hits: dict[str, Hit] = {}
    answered = []
    for engine, future in asked.items():
        if future not in done:
            problems.append(f"{engine}: no answer in time")
        elif (found := future.result()) is not None:
            answered.append(engine)
            for hit in found:
                hits.setdefault(hit["url"], hit)
    return list(hits.values())[:count], list(problems), " + ".join(answered) or "sourcegraph"


def urlscan_hits(query: str, count: int) -> list[Hit]:
    reply = requests.get("https://urlscan.io/api/v1/search/", timeout=TIMEOUT,
                         params={"q": query, "size": str(min(count, 100))})
    reply.raise_for_status()
    return [{"title": str((r.get("page") or {}).get("title") or ""),
             "url": str((r.get("page") or {}).get("url") or ""), "snippet": str(r.get("result") or "")}
            for r in reply.json().get("results") or []]
