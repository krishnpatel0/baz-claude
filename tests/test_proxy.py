"""proxy.py: message decoding, request editing and the replay flow against a fake Caido."""

from __future__ import annotations

import base64
import gzip

import pytest

from baz import common, proxy

ORIGINAL = (b"POST /api/user?id=7&x=1 HTTP/1.1\r\nHost: shop.test\r\nAuthorization: Bearer abc\r\n"
            b"Cookie: s=1; t=2\r\nContent-Length: 3\r\nX-Dup: a\r\nX-Dup: b\r\n\r\nabc")
BASE = {"host": "shop.test", "port": 443, "isTls": True}


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def test_gzip_and_chunked_response_are_decoded():
    inner = gzip.compress(b'{"secret": "token123"}')
    chunked = b"".join(b"%x\r\n%s\r\n" % (len(inner[i:i + 7]), inner[i:i + 7]) for i in range(0, len(inner), 7))
    raw = (b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n"
           + chunked + b"0\r\n\r\n")
    head, body, note = proxy._render(raw)
    assert head.startswith("HTTP/1.1 200 OK")
    assert body == '{"secret": "token123"}' and note == ""


def test_binary_body_is_summarised():
    _, body, _ = proxy._render(b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\n" + bytes(range(256)))
    assert body.startswith("[binary body, 256 bytes, image/png")


def test_brotli_response_is_decoded():
    brotlicffi = pytest.importorskip("brotlicffi")
    head = b"HTTP/1.1 200 OK\r\nContent-Encoding: br\r\n\r\n"
    assert proxy._render(head + brotlicffi.compress(b'{"role": "admin"}'))[1] == '{"role": "admin"}'
    assert "could not be decompressed" in proxy._render(head + b"not brotli")[2]


def test_broken_gzip_is_reported_not_raised():
    _, body, note = proxy._render(b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\nnot gzip")
    assert body == "not gzip" and "could not be decompressed" in note


def test_search_shows_context_and_trims_minified_lines():
    text = "a\nb\nneedle here\nc\nd\ne\n" + "x" * 2000 + "needle" + "y" * 2000
    hits = proxy._search(text, "needle", "response")
    assert any(h.startswith("response:3: needle here") for h in hits)
    long_hit = [h for h in hits if h.startswith("response:7")][0]
    assert len(long_hit) < 400 and "needle" in long_hit


def test_search_treats_invalid_regex_as_literal():
    assert proxy._search("a(b\nzzz", "a(b", "request")[0].startswith("request:1:")


def test_edit_params_headers_cookies_and_duplicates():
    raw, connection = proxy.build_request(ORIGINAL, BASE, {
        "params": {"id": "9", "new": "v w"}, "headers": {"authorization": "Bearer evil", "X-A": "1"},
        "remove_headers": ["X-Dup"], "cookies": {"t": "9"}})
    text = raw.decode()
    assert text.startswith("POST /api/user?x=1&id=9&new=v+w HTTP/1.1\r\n")
    assert "Authorization: Bearer evil" in text and "Authorization: Bearer abc" not in text
    assert "X-Dup" not in text and "Cookie: s=1; t=9" in text and "X-A: 1" in text
    assert connection == {"host": "shop.test", "port": 443, "isTLS": True}
    assert text.endswith("\r\n\r\nabc")  # body and its framing untouched


def test_new_body_recomputes_framing_and_url_moves_connection():
    raw, connection = proxy.build_request(
        ORIGINAL, BASE, {"body": "héllo", "url": "http://other.test:8080/p?q=1", "method": "put"})
    text = raw.decode()
    assert text.startswith("PUT /p?q=1 HTTP/1.1\r\n")
    assert "Content-Length: 6\r\n" in text and text.count("Content-Length") == 1
    assert "Host: other.test:8080" in text and "Host: shop.test" not in text
    assert connection == {"host": "other.test", "port": 8080, "isTLS": False}


def test_url_that_is_a_path_keeps_the_host():
    raw, connection = proxy.build_request(ORIGINAL, BASE, {"url": "/admin"})
    assert raw.startswith(b"POST /admin HTTP/1.1\r\nHost: shop.test\r\n")
    assert connection["host"] == "shop.test"


def test_relative_url_without_host_is_rejected():
    with pytest.raises(ValueError):
        proxy.build_request(ORIGINAL, BASE, {"url": "shop.test/x"})


def test_raw_request_bytes_are_kept_when_it_has_crlf_and_fixed_when_it_has_none():
    smuggle = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\n\r\n0\r\n\r\n"
    assert proxy._normalise_raw(smuggle) == smuggle.encode()
    assert proxy._normalise_raw("GET / HTTP/1.1\nHost: a\n\n") == b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"


def test_request_id_must_be_a_number():
    with pytest.raises(ValueError, match="not a request id"):
        proxy.proxy_view("abc")


class FakeCaido:
    """Answers the operations proxy.py sends; a replay is "done" after ``slow`` polls."""

    def __init__(self, slow: int = 2, reply: bytes | None = None, error: str | None = None):
        self.calls: list[tuple[str, dict]] = []
        self.polls = 0
        self.slow = slow
        self.error = error
        self.reply = reply or b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nsent-ok"
        self.sent = b""

    def __call__(self, query, variables=None):
        variables = variables or {}
        name = query
        self.calls.append((name, variables))
        if "request(id: $id)" in query:
            if variables["id"] == "404":
                return {"request": None}
            return {"request": {"id": variables["id"], "host": "shop.test", "port": 443, "isTls": True,
                                "raw": b64(ORIGINAL), "response": {"id": "r", "statusCode": 200,
                                                                   "raw": b64(self.reply)}}}
        if "createReplaySession" in query:
            return {"createReplaySession": {"error": None, "session": {"id": "S1", "activeEntry": {"id": "E1"}}}}
        if "updateReplayEntryDraft" in query:
            self.sent = base64.b64decode(variables["input"]["http"]["raw"])
            return {"updateReplayEntryDraft": {"entry": {"id": "E1"}}}
        if "updateReplaySessionSettings" in query:
            return {"updateReplaySessionSettings": {"session": {"id": "S1"}}}
        if "startReplayTask" in query:
            return {"startReplayTask": {"error": None, "task": {"id": "T", "replayEntry": {"id": "E2"}}}}
        if "replayEntry(id" in query:
            self.polls += 1
            if self.error:
                return {"replayEntry": {"id": "E2", "error": self.error, "request": None}}
            if self.polls <= self.slow:
                return {"replayEntry": {"id": "E2", "error": None, "request": None}}
            return {"replayEntry": {"id": "E2", "error": None, "request": {
                "id": "77", "response": {"raw": b64(self.reply)}}}}
        raise AssertionError(query)


@pytest.fixture
def caido(monkeypatch):
    fake = FakeCaido()
    monkeypatch.setattr(proxy, "gql", fake)
    monkeypatch.setattr(proxy.time, "sleep", lambda s: None)
    return fake


def test_replay_waits_for_the_answer_and_reports_the_new_id(caido):
    out = proxy.proxy_replay("5", {"params": {"id": "9"}})
    assert "New request id: 77" in out and "sent-ok" in out
    assert "Sent: POST /api/user?x=1&id=9 HTTP/1.1 -> https://shop.test:443" in out
    assert caido.sent.startswith(b"POST /api/user?x=1&id=9 HTTP/1.1\r\n")
    settings = [v for c, v in caido.calls if "updateReplaySessionSettings" in c][0]
    assert settings["input"]["http"] == {"connectionClose": True, "updateContentLength": True}


def test_raw_replay_sends_exact_bytes_and_stops_caido_fixing_content_length(caido):
    raw = "POST /x HTTP/1.1\r\nHost: shop.test\r\nContent-Length: 1\r\n\r\nABCDEF"
    proxy.proxy_replay("5", raw=raw)
    assert caido.sent == raw.encode()
    settings = [v for c, v in caido.calls if "updateReplaySessionSettings" in c][0]
    assert settings["input"]["http"]["updateContentLength"] is False


def test_replay_failure_is_a_plain_sentence(monkeypatch):
    fake = FakeCaido(error="Connection refused")
    monkeypatch.setattr(proxy, "gql", fake)
    out = proxy.proxy_replay("5")
    assert "Failed after" in out and "Connection refused" in out


def test_replay_that_never_finishes_times_out(monkeypatch):
    monkeypatch.setattr(proxy, "gql", FakeCaido(slow=10**9))
    ticks = iter(range(0, 1000, 10))
    monkeypatch.setattr(proxy.time, "monotonic", lambda: next(ticks))
    monkeypatch.setattr(proxy.time, "sleep", lambda s: None)
    with pytest.raises(RuntimeError, match="did not finish"):
        proxy.proxy_replay("5")


def test_parallel_replays_each_get_their_own_answer(monkeypatch):
    import threading

    monkeypatch.setattr(proxy.time, "sleep", lambda s: None)
    answers: dict[int, str] = {}

    def run(n: int) -> None:
        fake = FakeCaido(reply=b"HTTP/1.1 200 OK\r\n\r\nanswer-%d" % n)
        local.fake = fake
        answers[n] = proxy.proxy_replay("5")

    local = threading.local()
    monkeypatch.setattr(proxy, "gql", lambda q, v=None: local.fake(q, v))
    threads = [threading.Thread(target=run, args=(n,)) for n in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert all(f"answer-{n}" in answers[n] for n in range(8))


def test_view_missing_id_and_search(monkeypatch):
    monkeypatch.setattr(proxy, "gql", FakeCaido(reply=b"HTTP/1.1 200 OK\r\n\r\nline one\nSECRET=1\nline three"))
    with pytest.raises(ValueError, match="No request with id 404"):
        proxy.proxy_view("404")
    out = proxy.proxy_view("5", part="response", search="secret")
    assert "response:4: SECRET=1" in out and "request" not in out


def test_view_long_response_is_capped_with_a_way_to_continue(monkeypatch):
    body = b"A" * 30000
    monkeypatch.setattr(proxy, "gql", FakeCaido(reply=b"HTTP/1.1 200 OK\r\n\r\n" + body))
    out = proxy.proxy_view("5", part="response")
    assert len(out) <= proxy.CAP and "offset=" in out and "search=" in out
    both = proxy.proxy_view("5")
    assert len(both) <= proxy.CAP


def test_history_lists_rows_hides_replay_seeds_and_pages(monkeypatch):
    def node(i, source, resp):
        return {"cursor": f"c{i}", "node": {"id": str(i), "host": "shop.test", "port": 443, "method": "GET",
                                             "path": "/a", "query": "q=1", "isTls": True, "createdAt": 1797998908673,
                                             "source": source, "response": resp}}
    page = {"requests": {"edges": [node(9, "INTERCEPT", {"statusCode": 200, "length": 12, "roundtripTime": 5}),
                                   node(8, "REPLAY", None), node(7, "INTERCEPT", None)],
                         "pageInfo": {"hasNextPage": True, "endCursor": "abc"}}}
    seen = {}
    monkeypatch.setattr(proxy, "gql", lambda q, v=None: seen.update(v=v) or page)
    out = proxy.proxy_history('req.host.cont:"shop"', limit=3)
    assert "9 | GET | shop.test/a?q=1 | 200 | 12 | 5 |" in out
    assert "\n8 |" not in out and "\n7 | GET | shop.test/a?q=1 | - |" in out
    assert 'after="abc"' in out and seen["v"]["filter"] == {"code": 'req.host.cont:"shop"'}


def test_history_filter_error_carries_the_httpql_help(monkeypatch):
    def boom(q, v=None):
        raise RuntimeError("Invalid HTTPQL query")
    monkeypatch.setattr(proxy, "gql", boom)
    with pytest.raises(RuntimeError, match="HTTPQL clause"):
        proxy.proxy_history("req.method.eq:POST AND")


def test_register_adds_three_tools(monkeypatch):
    seen = []
    monkeypatch.setattr(common, "tool", lambda name, *a, **k: seen.append(name))
    proxy.register()
    assert seen == ["proxy_history", "proxy_view", "proxy_replay"]


def test_raw_returns_request_and_decoded_response(monkeypatch):
    reply = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n" + gzip.compress(b"hello")
    monkeypatch.setattr(proxy, "gql", FakeCaido(reply=reply))
    request, response = proxy.raw(5)
    assert request == ORIGINAL and response.endswith(b"\r\n\r\nhello")
    with pytest.raises(ValueError):
        proxy.raw("404")
