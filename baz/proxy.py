"""Caido proxy tools: list captured traffic, read it, change it and send it again.

Caido runs inside the hunt's sandbox and is reachable from the host at ``common.proxy_url()``.
We speak its GraphQL API directly. Replays go through a fresh Replay session each and are
read back by polling the new entry, so parallel and repeated replays are independent and a
target that answers in a millisecond cannot leave a call waiting for an event nobody hears.
"""

from __future__ import annotations

import base64
import re
import threading
import time
import zlib
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit

import httpx

from . import common

CAP = 12000
_REPLAY_BODY_CHARS = 4000
_REPLAY_TIMEOUT = 30.0
_MAX_INFLATE = 4_000_000
_AGENT = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
          "(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36")

_HTTPQL_HELP = (
    'HTTPQL clause: namespace.field.operator:value. Fields: req.method/host/path/query/ext/raw '
    '(strings), req.port/len, resp.code/len/roundtrip (integers), row.id. String operators '
    'eq ne cont ncont like nlike regex nregex take a "quoted" value; integer operators '
    'eq ne gt gte lt lte take a bare number. Combine with AND / OR and parentheses; a bare '
    '"quoted string" searches the raw request and response. '
    'Example: req.host.cont:"api" AND resp.code.gte:400')

_lock = threading.Lock()
_tokens: dict[str, str] = {}
_clients: dict[str, httpx.Client] = {}


# --- talking to Caido ---------------------------------------------------------------

def _client() -> httpx.Client:
    url = common.proxy_url()
    with _lock:
        if url not in _clients:
            _clients[url] = httpx.Client(base_url=url, timeout=40, trust_env=False)
        return _clients[url]


def _login() -> str:
    reply = _client().post("/graphql", json={
        "query": "mutation { loginAsGuest { token { accessToken } } }"})
    reply.raise_for_status()
    token = reply.json()["data"]["loginAsGuest"]["token"]["accessToken"]
    with _lock:
        _tokens[common.proxy_url()] = token
    return token


def _post(query: str, variables: dict[str, Any] | None, renew: bool) -> httpx.Response:
    token = _tokens.get(common.proxy_url())
    if token is None or renew:
        token = _login()
    return _client().post("/graphql", json={"query": query, "variables": variables or {}},
                          headers={"Authorization": f"Bearer {token}"})


def gql(query: str, variables: dict[str, Any] | None = None) -> dict[str, Any]:
    """Run one GraphQL operation and return ``data``. Starts the sandbox if Caido is not up."""
    try:
        reply = _post(query, variables, renew=False)
    except httpx.TransportError:
        common.container()  # starts the sandbox and waits for Caido
        reply = _post(query, variables, renew=True)
    body = reply.json() if reply.content else {}
    errors = body.get("errors") or []
    if reply.status_code == 401 or any("nauthor" in str(e) or "nauthent" in str(e) for e in errors):
        reply = _post(query, variables, renew=True)
        body = reply.json() if reply.content else {}
        errors = body.get("errors") or []
    if errors and not body.get("data"):
        raise RuntimeError("; ".join(str(e.get("message", e)) for e in errors)[:600])
    reply.raise_for_status()
    return body["data"]


# --- reading HTTP messages ----------------------------------------------------------

def _split(raw: bytes) -> tuple[bytes, bytes]:
    head, sep, body = raw.partition(b"\r\n\r\n")
    if not sep:
        head, sep, body = raw.partition(b"\n\n")
    return head, body


def _headers(head: bytes) -> list[tuple[str, str]]:
    out = []
    for line in head.decode("latin-1").splitlines()[1:]:
        if ":" in line:
            name, _, value = line.partition(":")
            out.append((name.strip(), value.strip()))
    return out


def _header(headers: list[tuple[str, str]], name: str) -> str:
    return next((v for k, v in headers if k.lower() == name), "")


def _unchunk(body: bytes) -> bytes:
    out, pos = b"", 0
    while True:
        end = body.find(b"\r\n", pos)
        if end < 0:
            raise ValueError("not chunked")
        size = int(body[pos:end].split(b";")[0].strip() or b"0", 16)
        if size == 0:
            return out
        out += body[end + 2:end + 2 + size]
        pos = end + 2 + size + 2


def _inflate(body: bytes, wbits: int) -> bytes:
    inflater = zlib.decompressobj(wbits)
    return inflater.decompress(body, _MAX_INFLATE)


def _decode_body(headers: list[tuple[str, str]], body: bytes) -> tuple[bytes, str]:
    """The body as it would be after the transfer and content encodings. Returns (bytes, note)."""
    note = ""
    if "chunked" in _header(headers, "transfer-encoding").lower():
        try:
            body = _unchunk(body)
        except ValueError:
            note = "chunked framing left as is"
    encoding = _header(headers, "content-encoding").lower()
    try:
        if "gzip" in encoding:
            body = _inflate(body, 47)
        elif "deflate" in encoding:
            try:
                body = _inflate(body, 15)
            except zlib.error:
                body = _inflate(body, -15)
        elif "br" in encoding:
            try:
                import brotlicffi

                body = brotlicffi.decompress(body)
            except ImportError:
                return body, "brotli body not decompressed (install brotlicffi)"
            except brotlicffi.error:
                note = "brotli body could not be decompressed"
    except zlib.error:
        note = f"{encoding} body could not be decompressed"
    return body, note


def _is_binary(data: bytes) -> bool:
    sample = data[:2000]
    if not sample:
        return False
    odd = sum(1 for b in sample if b < 9 or 13 < b < 32)
    return b"\x00" in sample or odd / len(sample) > 0.1


def _render(raw: bytes) -> tuple[str, str, str]:
    """(head text, body text, note) for a raw HTTP request or response."""
    head, body = _split(raw)
    body, note = _decode_body(_headers(head), body)
    if _is_binary(body):
        kind = _header(_headers(head), "content-type") or "unknown type"
        return (head.decode("utf-8", "replace"),
                f"[binary body, {len(body)} bytes, {kind}; first bytes hex: {body[:48].hex()}]", note)
    return head.decode("utf-8", "replace"), body.decode("utf-8", "replace"), note


def _clip(text: str, cap: int, hint: str) -> str:
    if len(text) <= cap:
        return text
    return f"{text[:cap]}\n[... {len(text) - cap} more characters. {hint}]"


def _search(text: str, pattern: str, label: str, context: int = 2, limit: int = 30) -> list[str]:
    try:
        regex = re.compile(pattern, re.IGNORECASE)
    except re.error:
        regex = re.compile(re.escape(pattern), re.IGNORECASE)
    lines = text.splitlines()
    hits = [i for i, line in enumerate(lines) if regex.search(line)]
    out: list[str] = []
    shown_to = -1
    for count, i in enumerate(hits):
        if count >= limit:
            out.append(f"[{len(hits) - limit} more matching lines in the {label}; narrow the search]")
            break
        first = max(i - context, shown_to + 1)
        if first > shown_to + 1 and out:
            out.append("--")
        for j in range(first, min(i + context + 1, len(lines))):
            line = lines[j]
            if len(line) > 300:  # minified files: show the neighbourhood of the match
                found = regex.search(line)
                start = max((found.start() if found else 0) - 140, 0)
                line = ("..." if start else "") + line[start:start + 300] + "..."
            out.append(f"{label}:{j + 1}{':' if j == i else '-'} {line}")
        shown_to = min(i + context, len(lines) - 1)
    return out


def _request_id(value: Any) -> str:
    text = str(value).strip()
    if not text.isdigit():
        raise ValueError(f"'{value}' is not a request id. Ids are the whole numbers proxy_history "
                         "lists (for example 1423).")
    return text


# --- proxy_history ------------------------------------------------------------------

_HISTORY = """query($first: Int, $after: String, $filter: HTTPQLInput) {
  requests(first: $first, after: $after, filter: $filter, order: {by: ID, ordering: DESC}) {
    edges { cursor node { id host port method path query isTls createdAt source
                          response { statusCode length roundtripTime } } }
    pageInfo { hasNextPage endCursor }
  }
}"""


def proxy_history(filter: str = "", limit: int = 30, after: str = "") -> str:
    limit = max(1, min(int(limit), 200))
    variables: dict[str, Any] = {"first": limit, "after": after or None,
                                 "filter": {"code": filter} if filter.strip() else None}
    try:
        data = gql(_HISTORY, variables)["requests"]
    except RuntimeError as exc:
        if filter.strip():
            raise RuntimeError(f"{exc}. {_HTTPQL_HELP}") from None
        raise
    # Starting a Replay session stores a response-less copy of the request; it is not traffic.
    edges = [e for e in data["edges"] if not (e["node"]["source"] == "REPLAY" and e["node"]["response"] is None)]
    if not edges and not data["pageInfo"]["hasNextPage"]:
        note = "No requests match." if filter.strip() else (
            "The proxy has captured nothing yet. Caido does not record traffic to localhost or "
            "127.0.0.1; send requests to the real hostname or the target's IP.")
        return note
    lines = ["id | method | host/path | status | bytes | ms | time (UTC)"]
    for edge in edges:
        node, resp = edge["node"], edge["node"]["response"]
        default = 443 if node["isTls"] else 80
        host = node["host"] + (f":{node['port']}" if node["port"] != default else "")
        target = node["path"] + (f"?{node['query']}" if node["query"] else "")
        when = datetime.fromtimestamp(node["createdAt"] / 1000, UTC).strftime("%m-%d %H:%M:%S")
        lines.append(" | ".join([
            node["id"], node["method"], f"{host}{target[:160]}{"..." if len(target) > 160 else ""}",
            str(resp["statusCode"]) if resp else "-", str(resp["length"]) if resp else "-",
            str(resp["roundtripTime"]) if resp else "-", when]))
    page = data["pageInfo"]
    if page["hasNextPage"]:
        lines.append(f'More: call again with after="{page["endCursor"]}" (newest first).')
    return _clip("\n".join(lines), CAP, "Use a narrower filter or a smaller limit.")


# --- proxy_view ---------------------------------------------------------------------

_VIEW = """query($id: ID!) {
  request(id: $id) { id host port isTls raw response { id statusCode raw } }
}"""


def _fetch(request_id: str) -> dict[str, Any]:
    found = gql(_VIEW, {"id": request_id})["request"]
    if found is None:
        raise ValueError(f"No request with id {request_id}. Call proxy_history to list ids.")
    return found


def _part_text(raw_b64: str | None) -> tuple[str, str]:
    """(text, note) of one decoded message; empty if it does not exist."""
    if not raw_b64:
        return "", ""
    head, body, note = _render(base64.b64decode(raw_b64))
    return head + "\r\n\r\n" + body if body else head + "\r\n\r\n", note


def proxy_view(id: str, part: str = "both", search: str = "", offset: int = 0) -> str:
    rid = _request_id(id)
    found = _fetch(rid)
    parts = {"request": _part_text(found["raw"]),
             "response": _part_text((found["response"] or {}).get("raw"))}
    wanted = ["request", "response"] if part == "both" else [part]
    if part not in ("both", "request", "response"):
        raise ValueError("part must be both, request or response")
    if search:
        out = []
        for name in wanted:
            hits = _search(parts[name][0], search, name)
            out.extend(hits or [f"{name}: no match for {search!r}"])
        return _clip("\n".join(out), CAP, "Use a more specific search.")
    sections = []
    for name in wanted:
        text, note = parts[name]
        if not text:
            sections.append(f"=== {name} (none: the request got no response) ===")
            continue
        text = text.replace("\r\n", "\n")
        budget = CAP - 400 if len(wanted) == 1 else (4500 if name == "request" else 7000)
        start = max(int(offset), 0) if len(wanted) == 1 else 0
        title = f"=== {name} of request {rid} ({found['host']}:{found['port']}) ==="
        if note:
            title += f" [{note}]"
        rest = (f"proxy_view id={rid} part={name} offset={start + budget} for the rest, "
                "or search=<regex> to find a part")
        sections.append(f"{title}\n{_clip(text[start:], budget, rest)}")
    return "\n\n".join(sections)


# --- proxy_replay -------------------------------------------------------------------

_NEW_SESSION = """mutation($input: CreateReplaySessionInput!) {
  createReplaySession(input: $input) {
    error { __typename }
    session { id ... on ReplaySessionHttp { activeEntry { id } } }
  }
}"""
_DRAFT = """mutation($id: ID!, $input: UpdateReplayEntryDraftInput!) {
  updateReplayEntryDraft(id: $id, input: $input) { entry { id } }
}"""
_SETTINGS = """mutation($id: ID!, $input: ReplaySessionSettingsInput!) {
  updateReplaySessionSettings(id: $id, input: $input) { session { id } }
}"""
_START = """mutation($sessionId: ID!) {
  startReplayTask(sessionId: $sessionId) {
    error { __typename ... on OtherUserError { code } }
    task { id ... on ReplayTask { replayEntry { id } } }
  }
}"""
_ENTRY = """query($id: ID!) {
  replayEntry(id: $id, sessionKind: HTTP) {
    ... on ReplayEntryHttp { id error request { id response { raw } } }
  }
}"""


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _normalise_raw(raw: str) -> bytes:
    """Send exactly what was typed. Only a request written with bare newlines gets CRLF."""
    return (raw if "\r\n" in raw else raw.replace("\n", "\r\n")).encode("utf-8")


def _edit_headers(headers: list[tuple[str, str]], changes: dict[str, Any]) -> list[tuple[str, str]]:
    headers = list(headers)
    for name, value in (changes.get("headers") or {}).items():
        slots = [i for i, (k, _) in enumerate(headers) if k.lower() == name.lower()]
        if slots:
            headers[slots[0]] = (headers[slots[0]][0], str(value))
            for i in reversed(slots[1:]):
                del headers[i]
        else:
            headers.append((name, str(value)))
    if changes.get("cookies"):
        jar: dict[str, str] = {}
        for pair in _header(headers, "cookie").split(";"):
            if "=" in pair:
                key, _, value = pair.partition("=")
                jar[key.strip()] = value.strip()
        jar.update({k: str(v) for k, v in changes["cookies"].items()})
        headers = [(k, v) for k, v in headers if k.lower() != "cookie"]
        headers.append(("Cookie", "; ".join(f"{k}={v}" for k, v in jar.items())))
    drop = {str(n).lower() for n in changes.get("remove_headers") or []}
    return [(k, v) for k, v in headers if k.lower() not in drop]


def build_request(original: bytes, base: dict[str, Any], changes: dict[str, Any]
                  ) -> tuple[bytes, dict[str, Any]]:
    """Apply ``changes`` to a captured request. Returns (raw bytes, connection)."""
    head, body = _split(original)
    first, *_ = head.decode("latin-1").splitlines() or [""]
    parts = first.split(" ")
    if len(parts) < 2:
        raise ValueError("The captured request has no readable request line.")
    method, target = parts[0], parts[1]
    version = parts[2] if len(parts) > 2 and parts[2] in ("HTTP/1.0", "HTTP/1.1") else "HTTP/1.1"
    headers = _headers(head)
    connection = {"host": base["host"], "port": base["port"], "isTLS": base["isTls"]}

    if changes.get("method"):
        method = str(changes["method"]).upper()
    url = str(changes.get("url") or "")
    if url.startswith("/"):
        target = url
    elif url:
        split = urlsplit(url)
        if not split.scheme or not split.netloc:
            raise ValueError(f"url must be absolute (https://host/path) or a path: {url}")
        tls = split.scheme.lower() == "https"
        connection = {"host": split.hostname, "port": split.port or (443 if tls else 80), "isTLS": tls}
        target = (split.path or "/") + (f"?{split.query}" if split.query else "")
        if "host" not in {str(k).lower() for k in (changes.get("headers") or {})}:
            headers = [(k, v) for k, v in headers if k.lower() != "host"] + [("Host", split.netloc)]
    if changes.get("params"):
        path, _, query = target.partition("?")
        pairs = parse_qsl(query, keep_blank_values=True)
        for key, value in changes["params"].items():
            pairs = [p for p in pairs if p[0] != key] + [(key, str(value))]
        target = path + "?" + urlencode(pairs)
    headers = _edit_headers(headers, changes)
    if "body" in changes:
        body = str(changes["body"] or "").encode("utf-8")
        headers = [(k, v) for k, v in headers if k.lower() not in ("content-length", "transfer-encoding")]
        if body or method in ("POST", "PUT", "PATCH"):
            headers.append(("Content-Length", str(len(body))))
    if not any(k.lower() == "host" for k, _ in headers):
        headers.insert(0, ("Host", f"{connection['host']}:{connection['port']}"))
    if not any(k.lower() == "user-agent" for k, _ in headers):
        headers.append(("User-Agent", _AGENT))
    text = "\r\n".join([f"{method} {target} {version}", *(f"{k}: {v}" for k, v in headers)])
    return text.encode("utf-8") + b"\r\n\r\n" + body, connection


def _send(source_id: str, raw: bytes, connection: dict[str, Any], exact: bool) -> dict[str, Any]:
    made = gql(_NEW_SESSION, {"input": {"kind": "HTTP", "requestSource": {"id": source_id}}})
    made = made["createReplaySession"]
    if made.get("error") or not made.get("session"):
        raise RuntimeError(f"Caido refused to create a replay session: {made.get('error')}")
    session = made["session"]
    gql(_DRAFT, {"id": session["activeEntry"]["id"], "input": {"http": {
        "connection": connection, "editorState": _b64(raw), "raw": _b64(raw),
        "settings": {"placeholders": []}}}})
    # Exact is byte for byte: Caido must not touch it. Otherwise it asks the server to close the connection,
    # because it waits a second for more on an open one.
    gql(_SETTINGS, {"id": session["id"], "input": {"http": {
        "connectionClose": not exact, "updateContentLength": not exact}}})
    started = gql(_START, {"sessionId": session["id"]})["startReplayTask"]
    if started.get("error") or not started.get("task"):
        raise RuntimeError(f"Caido could not start the replay: {started.get('error')}")
    entry_id = started["task"]["replayEntry"]["id"]
    begun = time.monotonic()
    while time.monotonic() - begun < _REPLAY_TIMEOUT:
        entry = gql(_ENTRY, {"id": entry_id})["replayEntry"] or {}
        if entry.get("error"):
            return {"error": entry["error"], "ms": int((time.monotonic() - begun) * 1000)}
        sent = entry.get("request")
        if sent:
            raw_response = (sent.get("response") or {}).get("raw")
            return {"id": sent["id"], "response": base64.b64decode(raw_response) if raw_response else b"",
                    "ms": int((time.monotonic() - begun) * 1000)}
        time.sleep(0.05)
    raise RuntimeError(f"Caido did not finish the replay within {_REPLAY_TIMEOUT:.0f}s. The target may "
                       "be unreachable from the sandbox; check host and port.")


def proxy_replay(id: str, changes: dict[str, Any] | None = None, raw: str = "") -> str:
    rid = _request_id(id)
    base = _fetch(rid)
    if not base["raw"]:
        raise ValueError(f"Request {rid} has no stored bytes to replay.")
    original = base64.b64decode(base["raw"])
    changes = changes or {}
    if raw.strip():
        _, connection = build_request(original, base, {"url": changes["url"]} if changes.get("url") else {})
        packet, exact = _normalise_raw(raw), True
    else:
        packet, connection = build_request(original, base, changes)
        exact = False
    result = _send(rid, packet, connection, exact)
    first_line = packet.split(b"\r\n", 1)[0].decode("utf-8", "replace")
    scheme = "https" if connection["isTLS"] else "http"
    sent = f"Sent: {first_line} -> {scheme}://{connection['host']}:{connection['port']}"
    if "error" in result:
        return f"{sent}\nFailed after {result['ms']} ms: {result['error']}"
    if not result["response"]:
        return f"{sent}\nNo response was recorded (request id {result['id']}, {result['ms']} ms)."
    head, body, note = _render(result["response"])
    shown = _clip(body, _REPLAY_BODY_CHARS,
                  f"proxy_view id={result['id']} part=response offset={_REPLAY_BODY_CHARS} reads on, "
                  "or search=<regex> finds a part")
    head = _clip(head, 3500, "headers cut")
    title = f"{sent}\nNew request id: {result['id']}  ({result['ms']} ms)" + (f"  [{note}]" if note else "")
    return _clip(f"{title}\n\n{head}\n\n{shown}", CAP, f"proxy_view id={result['id']} for the rest")


# --- registration -------------------------------------------------------------------

def register() -> None:
    common.tool(
        "proxy_history",
        "Lists the HTTP requests Caido has captured, newest first, one line each. Use it to "
        "find an id to read or replay, or to filter traffic by host, path, status or content.",
        {"filter": {"type": "string", "description": 'HTTPQL, e.g. req.host.cont:"api" AND resp.code.gte:400. Empty lists everything.'},
         "limit": {"type": "integer", "description": "Rows to return, 1-200 (default 30)."},
         "after": {"type": "string", "description": "Cursor from the previous page's 'More:' line."}},
        [], proxy_history, "📜")
    common.tool(
        "proxy_view",
        "Shows a captured request and its response as text, decoded and decompressed. Use "
        "search to find a string or pattern in a long response instead of reading it all.",
        {"id": {"type": "string", "description": "Request id from proxy_history."},
         "part": {"type": "string", "enum": ["both", "request", "response"], "description": "Which half to show (default both)."},
         "search": {"type": "string", "description": "Regex; returns only matching lines with context."},
         "offset": {"type": "integer", "description": "Characters to skip when reading the rest of one long part."}},
        ["id"], proxy_view, "🔎")
    common.tool(
        "proxy_replay",
        "Sends a captured request again, with changes or as a hand-written raw request, and "
        "returns the response. The result gets its own request id you can cite as evidence.",
        {"id": {"type": "string", "description": "Request id to start from."},
         "changes": {"type": "object", "description": "Edits to the captured request; every key is optional.",
                     "properties": {
                         "method": {"type": "string", "description": "New HTTP method."},
                         "url": {"type": "string", "description": "New absolute URL, or a path on the same host."},
                         "headers": {"type": "object", "description": "Headers to set (name: value)."},
                         "remove_headers": {"type": "array", "items": {"type": "string"}, "description": "Header names to drop."},
                         "cookies": {"type": "object", "description": "Cookies to set (name: value)."},
                         "params": {"type": "object", "description": "Query parameters to set (name: value)."},
                         "body": {"type": "string", "description": "Replacement body; Content-Length is recomputed."}}},
         "raw": {"type": "string", "description": "Complete raw request, sent byte for byte to the original host and port (smuggling, malformed requests)."}},
        ["id"], proxy_replay, "🔁")


def raw(id: str | int) -> tuple[bytes, bytes]:
    """Full raw request and response of a captured request; the response body is decoded and
    decompressed. For code (findings.py), not a tool. Raises ValueError for an unknown id."""
    found = _fetch(_request_id(id))
    request = base64.b64decode(found["raw"] or "")
    stored = (found["response"] or {}).get("raw")
    if not stored:
        return request, b""
    response = base64.b64decode(stored)
    head, body = _split(response)
    body, _ = _decode_body(_headers(head), body)
    return request, head + b"\r\n\r\n" + body
