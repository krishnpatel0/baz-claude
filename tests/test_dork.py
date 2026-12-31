"""dork: routing of code dorks, the grep.app fallback, archive retries and the URL sweep."""

from __future__ import annotations

import json
import threading

import pytest
import requests

from baz import dork
from baz.dork import engines, library, urls
from baz.dork.query import parse


class Reply:
    def __init__(self, status=200, text="", payload=None):
        self.status_code, self.text, self._payload = status, text, payload

    def json(self):
        if self._payload is None:
            raise ValueError("no json")
        return self._payload

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.exceptions.HTTPError(f"{self.status_code}", response=self)

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass

    def iter_lines(self, decode_unicode=True):
        return iter(self.text.splitlines())


@pytest.mark.parametrize("query", [
    'patterntype:regexp AKIA[0-9A-Z]{16}',
    'file:\\.env$ DB_PASSWORD',
    'repo:acme/api "secret"',
    '"token" lang:python',
    '(repo:acme/api OR repo:acme/web) password',
    '/AKIA[0-9A-Z]{16}/',
    'org:acme -file:test "api_key"',
])
def test_code_dorks_are_recognised(query):
    assert engines.is_code_dork(query)


@pytest.mark.parametrize("query", [
    'site:acme.com inurl:admin',
    'site:acme.com "index of" intitle:backup',
    'inurl:/admin/ site:acme.com',
    '"password" filetype:env site:acme.com',
])
def test_web_dorks_are_not_code_dorks(query):
    assert not engines.is_code_dork(query)


def test_grep_arguments_translate_sourcegraph_syntax():
    args = engines._grep_arguments('repo:^github\\.com/acme/api$ lang:python file:\\.env$ /AKIA\\w{16}/ patterntype:regexp')
    assert args == {"repo": "acme/api", "language": ["Python"], "path": ".env", "query": "AKIA\\w{16}", "useRegexp": True}


SOURCEGRAPH_OK = ('event: matches\ndata: [{"repository":"github.com/acme/api","path":"a.py","commit":"abc",'
                  '"lineMatches":[{"line":"key = AKIAXXXX"}]}]\n\n')
GREP_APP = {"result": {"content": [{"type": "text", "text": (
    "Repository: acme/api\nPath: a.py\nURL: https://github.com/acme/api/blob/main/a.py\nLicense: MIT\n\n"
    "Snippets:\n--- Snippet 1 (Line 3) ---\nkey = AKIAXXXX\n")}]}}


@pytest.fixture
def web(monkeypatch):
    """Route requests.request through a table of (method, host fragment) -> reply or callable."""
    table: dict[tuple[str, str], object] = {}
    seen: list[tuple[str, str, dict]] = []
    monkeypatch.setattr(engines.time, "sleep", lambda s: None)

    def request(method, url, **kw):
        seen.append((method, url, kw))
        for (m, fragment), answer in table.items():
            if m == method and fragment in url:
                return answer(url, **kw) if callable(answer) else answer
        raise AssertionError(f"unexpected {method} {url}")
    monkeypatch.setattr(requests, "request", request)
    table[("seen", "")] = seen
    return table


def test_sourcegraph_answer_is_used_when_it_works(web):
    web[("GET", "sourcegraph")] = Reply(200, SOURCEGRAPH_OK)
    web[("POST", "mcp.grep.app")] = Reply(500, "x")
    out = dork.run_dork('file:\\.py$ "AKIA" patterntype:regexp', 5)
    assert out["source"] == "sourcegraph" and out["hits"][0]["url"].endswith("/blob/abc/a.py")


def test_both_code_searches_are_asked_and_a_slow_one_is_left(web, monkeypatch):
    web[("GET", "sourcegraph")] = Reply(200, SOURCEGRAPH_OK)
    web[("POST", "mcp.grep.app")] = lambda url, **kw: Reply(200, "event: message\ndata: " + json.dumps(GREP_APP) + "\n\n")
    out = dork.run_dork('repo:acme/api "AKIA"', 5)
    assert out["source"] == "sourcegraph + grep.app" and len(out["hits"]) == 2
    monkeypatch.setattr(engines, "wait", lambda futures, timeout: (set(list(futures)[1:]), set()) if [f.result() for f in futures] else None)
    out = dork.run_dork('repo:acme/api "AKIA"', 5)
    assert out["source"] == "grep.app" and "sourcegraph: no answer in time" in out["problems"]


def test_sourcegraph_403_falls_back_to_grep_app(web):
    web[("GET", "sourcegraph")] = Reply(403, "<html>Just a moment...</html>")
    web[("POST", "mcp.grep.app")] = lambda url, **kw: Reply(200, "event: message\ndata: " + json.dumps(GREP_APP) + "\n\n")
    out = dork.run_dork("file:\\.env$ AWS_SECRET_ACCESS_KEY", 5)
    posted = [kw for m, u, kw in web[("seen", "")] if m == "POST"][0]["json"]
    assert out["source"] == "grep.app" and posted["params"]["name"] == "searchGitHub"
    assert out["hits"][0] == {"title": "acme/api a.py", "url": "https://github.com/acme/api/blob/main/a.py",
                              "snippet": "key = AKIAXXXX"}
    assert any("sourcegraph: 403" in p for p in out["problems"])


def test_throttled_sourcegraph_is_tried_twice_before_falling_back(web):
    answers = iter([Reply(429), Reply(200, SOURCEGRAPH_OK)])
    web[("GET", "sourcegraph")] = lambda url, **kw: next(answers)
    web[("POST", "mcp.grep.app")] = Reply(200, "")
    out = dork.run_dork('repo:acme/api "AKIA"', 5)
    assert "sourcegraph" in out["source"] and out["hits"] and not any("sourcegraph" in p for p in out["problems"])


def test_both_code_engines_down_says_so(web):
    web[("GET", "sourcegraph")] = Reply(403, "x")
    web[("POST", "mcp.grep.app")] = Reply(500, "x")
    text = dork.dork_search("repo:acme/api password")
    assert "No hits" in text and "grep.app: HTTP 500" in text and "rerunning later" in text


def test_archive_is_retried_with_backoff_then_gives_up(monkeypatch):
    pauses, calls = [], []
    monkeypatch.setattr(urls, "_sleep", pauses.append)

    def get(url, **kw):
        calls.append(url)
        return Reply(503)
    monkeypatch.setattr(requests, "get", get)
    notes: list[str] = []
    got = urls._get("https://web.archive.org/cdx/search/cdx", {}, urls.time.monotonic() + 100, notes.append)
    assert got is None and len(calls) == 4 and pauses == list(urls.BACKOFF_S)
    assert notes == ["HTTP 503 after 4 tries"]


def test_archive_that_recovers_is_used(monkeypatch):
    monkeypatch.setattr(urls, "_sleep", lambda s: None)
    answers = iter([Reply(504), Reply(200, "ok")])
    monkeypatch.setattr(requests, "get", lambda *a, **k: next(answers))
    got = urls._get("u", {}, urls.time.monotonic() + 100, lambda n: None)
    assert got is not None and got.text == "ok"


def test_down_archives_are_reported_and_the_rest_still_used(monkeypatch):
    monkeypatch.setattr(urls, "_sleep", lambda s: None)

    def get(url, **kw):
        if "web.archive.org" in url:
            return Reply(503)
        if "commoncrawl" in url:
            return Reply(504)
        return Reply(200, payload={"results": [
            {"page": {"url": "https://shop.test/backup.sql"}, "task": {"url": "https://shop.test/a"}}]})
    monkeypatch.setattr(requests, "get", get)
    corpus = urls.build("shop.test")
    assert set(corpus.failed) >= {"wayback", "commoncrawl"} and "503" in corpus.failed["wayback"]
    assert not corpus.complete and len(corpus.index) == 2
    found = library.sweep(corpus.index, "shop.test")
    text = dork._sweep_text("shop.test", corpus, found, "")
    assert "SOURCES THAT FAILED" in text and "wayback (HTTP 503" in text and "rerunning later" in text
    assert "backup.sql" in text


def test_library_loads_and_sweep_finds_exposed_files():
    assert len(library.load_library()) > 100
    index = urls.UrlIndex(["https://shop.test/db/dump.sql", "https://shop.test/home", "https://shop.test/.env"])
    found = library.sweep(index, "shop.test")
    assert any("dump.sql" in u or ".env" in u for hit in found.hits for u in hit.urls)


def test_history_answers_site_dorks_exactly(monkeypatch, tmp_path):
    monkeypatch.setenv("HUNT_DIR", str(tmp_path))
    index = urls.UrlIndex(["https://api.shopco.io/a.sql", "https://api.shopco.io/b.html", "https://other.test/c.sql"])
    corpus = urls.Corpus("shopco.io", index, {"wayback": "3 URLs"})
    monkeypatch.setattr(urls, "cached", lambda d: corpus)
    out = dork.run_dork("site:shopco.io ext:sql", 10)
    assert [h["url"] for h in out["hits"]] == ["https://api.shopco.io/a.sql"]


def test_engine_hits_that_break_the_dork_are_dropped():
    tree = parse("site:shop.test ext:pdf")
    assert engines._match(tree, "https://shop.test/a.pdf", "")
    assert not engines._match(tree, "https://evil.test/a.pdf", "")
    assert not engines._match(tree, "https://shop.test/a.html", "")


def test_only_the_hunts_own_domains_trigger_an_archive_download(monkeypatch):
    monkeypatch.setattr(urls, "cached", lambda d: None)
    monkeypatch.setattr(dork.common, "targets", lambda: ["https://app.shopco.io/login", "10.0.0.5"])
    assert dork._own_domain(parse('site:github.com "acme"')) is None
    assert dork._own_domain(parse("site:shopco.io ext:sql")) == "shopco.io"


def test_register_adds_two_tools(monkeypatch):
    from baz import common
    seen = []
    monkeypatch.setattr(common, "tool", lambda name, *a, **k: seen.append(name))
    dork.register()
    assert seen == ["dork_sweep", "dork_search"]


def test_a_slow_archive_never_holds_an_agent_up(monkeypatch):
    done = threading.Event()
    monkeypatch.setattr(dork, "WAIT_S", 0.1)
    monkeypatch.setattr(dork, "recon_urls", lambda domain: [])
    monkeypatch.setattr(dork.url_index, "cached", lambda domain: None)
    monkeypatch.setattr(dork.url_index, "load", lambda domain, extra: done.wait(5))
    try:
        assert "still downloading" in dork.dork_sweep("slow-archive.com")
    finally:
        done.set()


def test_the_whole_url_history_is_shared_with_the_team(monkeypatch, tmp_path):
    urls = [f"https://app.shared.com/old/{n}" for n in range(3)]
    corpus = dork.url_index.Corpus("shared.com", dork.url_index.UrlIndex(urls), built_at=1.0)
    monkeypatch.setattr(dork, "_corpus", lambda domain: corpus)
    monkeypatch.setattr(dork.common, "hunt_dir", lambda: tmp_path)
    assert "All 3 archived URLs, for everyone: /workspace/recon/shared.com/urls/history.txt" in dork.dork_sweep("shared.com")
    assert (tmp_path / "recon/shared.com/urls/history.txt").read_text(encoding="utf-8").split() == urls
