"""intel: report/payload library (read-only), tech_detect and cve_lookup with a fake sandbox."""

from __future__ import annotations

import json
import sqlite3

import pytest

from baz import common, intel
from baz.intel import library

SCHEMA = """
CREATE TABLE reports (id TEXT PRIMARY KEY, title TEXT, program TEXT, vuln_type TEXT, baz_class TEXT,
  severity TEXT, upvotes INTEGER, bounty REAL, asset TEXT, url TEXT, disclosed_at TEXT, writeup TEXT);
CREATE VIRTUAL TABLE reports_fts USING fts5(title, writeup, content='reports', content_rowid='rowid',
  tokenize='porter unicode61');
CREATE TABLE payload_sections (id INTEGER PRIMARY KEY, topic TEXT, baz_class TEXT, file TEXT, heading TEXT, body TEXT);
CREATE VIRTUAL TABLE payload_fts USING fts5(heading, body, content='payload_sections', content_rowid='id',
  tokenize='porter unicode61');
"""


@pytest.fixture
def lib(tmp_path, monkeypatch):
    monkeypatch.setenv("BAZ_KNOWLEDGE_DIR", str(tmp_path))
    db = sqlite3.connect(tmp_path / "knowledge.db")
    db.executescript(SCHEMA)
    rows = [("1", "IDOR on export endpoint", "Acme", "Insecure Direct Object Reference (IDOR)", "idor", "high", 40, 500.0,
             "", "https://h1/1", "", "Change the id in /export?id=1 to read another user's invoice. " * 40),
            ("2", "XSS in profile", "Beta", "Cross-site Scripting (XSS)", "xss", "low", 3, 0.0, "", "https://h1/2", "",
             "Payload <svg onload=alert(1)> in the name field")]
    db.executemany("INSERT INTO reports VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", rows)
    db.execute("INSERT INTO reports_fts(rowid, title, writeup) SELECT rowid, title, writeup FROM reports")
    db.execute("INSERT INTO payload_sections VALUES (1,'SQL Injection','sql_injection','SQL Injection/MySQL.md',"
               "'MySQL > Error based','extractvalue(1,concat(0x7e,version()))')")
    db.execute("INSERT INTO payload_fts(rowid, heading, body) SELECT id, heading, body FROM payload_sections")
    db.commit()
    db.close()
    (tmp_path / "reports" / "idor").mkdir(parents=True)
    (tmp_path / "reports" / "idor" / "999.md").write_text("# file only report\nsteps", encoding="utf-8")
    return tmp_path


def test_search_reports_finds_by_text_and_class(lib):
    out = intel.search_reports("export invoice", "idor", 5)
    assert "[1] IDOR on export endpoint" in out and "[2]" not in out and "$500" in out
    assert len(out) < intel.CAP


def test_unknown_class_filter_falls_back_to_every_class(lib):
    assert "[2] XSS in profile" in intel.search_reports("svg onload", "dom_xss_special", 5)


def test_read_report_from_db_url_and_files(lib):
    assert "another user's invoice" in intel.read_report("https://hackerone.com/reports/1")
    assert "file only report" in intel.read_report("999")
    with pytest.raises(ValueError, match="No report"):
        intel.read_report("nope")


def test_long_report_is_cut_with_a_note(lib):
    db = sqlite3.connect(lib / "knowledge.db")
    db.execute("UPDATE reports SET writeup = ? WHERE id = '1'", ("x" * 40000,))
    db.commit()
    db.close()
    out = intel.read_report("1")
    assert len(out) <= intel.CAP and "more characters" in out


def test_library_is_opened_read_only(lib):
    with library.connect() as conn, pytest.raises(sqlite3.OperationalError):
        conn.execute("DELETE FROM reports")


def test_search_payloads_with_topic(lib):
    out = intel.search_payloads("extractvalue error based", 3, "sql_injection")
    assert "MySQL > Error based" in out and "extractvalue" in out
    assert "No payload reference" in intel.search_payloads("zzzzqqq", 3)


def test_missing_library_says_how_to_build_it(tmp_path, monkeypatch):
    monkeypatch.setenv("BAZ_KNOWLEDGE_DIR", str(tmp_path / "none"))
    with pytest.raises(library.NotBuilt, match="baz knowledge build"):
        intel.search_reports("x")


def test_tech_detect_reads_headers_of_the_final_response(monkeypatch):
    out = ("https://shop.example/ 200\n#HEADERS\nHTTP/1.1 301 Moved\nLocation: /\n\n"
           "HTTP/2 200\nserver: nginx/1.18.0\nx-powered-by: PHP/7.4.3\nset-cookie: a=1\nset-cookie: b=2\n\n"
           "#BODY\n<html><meta name=\"generator\" content=\"WordPress 5.8\"></html>")
    monkeypatch.setattr(common, "sandbox", lambda command, **kw: (0, out))
    text = intel.tech_detect("shop.example")
    assert "nginx 1.18.0" in text and "php 7.4.3" in text.lower() or "PHP" in text
    assert "https://shop.example/ 200" in text and "cve_lookup" in text
    assert "Skills for this stack:" in text and "wordpress" in text.split("Skills for this stack:")[1]


def test_tech_detect_rejects_non_web_urls():
    with pytest.raises(ValueError):
        intel.tech_detect("ftp://x.example/")


VULNX = "\n".join(json.dumps(r) for r in [
    {"cve_id": "CVE-2021-41773", "description": "Apache HTTP Server 2.4.49 path traversal", "cvss_score": 9.8,
     "epss_score": 0.97, "is_poc": True, "is_kev": True, "is_template": True, "poc_count": 50,
     "vulnerability_type": "path_traversal", "products": ["http_server"], "citations": [], "pocs": [{"url": "https://x/poc"}]},
    {"cve_id": "CVE-2000-0001", "description": "Apache HTTP Server before 2.4.10 overflow", "cvss_score": 7.0,
     "epss_score": 0.1, "products": ["http_server"], "citations": [], "pocs": []}]) + "\n#done"


def test_cve_lookup_orders_matches_and_rules_out_old_ranges(monkeypatch):
    intel._cache.clear()
    monkeypatch.setattr(common, "sandbox", lambda command, **kw: (0, VULNX))
    out = intel.cve_lookup([{"product": "apache", "version": "2.4.49"}])
    assert "CVE-2021-41773" in out and "KEV" in out and "nuclei template" in out
    assert "CVE-2000-0001" not in out and "1 ruled out" in out


def test_cve_lookup_reports_failures_instead_of_an_empty_queue(monkeypatch):
    intel._cache.clear()
    monkeypatch.setattr(common, "sandbox", lambda command, **kw: (0, "ERR something broke\n#done"))
    out = intel.cve_lookup([{"product": "apache", "version": "2.4.49"}, "wordpress"])
    assert "NOT CHECKED" in out and "something broke" in out and "wordpress" in out


def test_cve_lookup_without_components_asks_for_them():
    intel._remembered.clear()
    with pytest.raises(ValueError, match="No components"):
        intel.cve_lookup([])


def test_register_adds_five_tools(monkeypatch):
    seen = []
    monkeypatch.setattr(common, "tool", lambda name, *a, **k: seen.append(name))
    intel.register()
    assert seen == ["tech_detect", "cve_lookup", "search_reports", "read_report", "search_payloads"]
