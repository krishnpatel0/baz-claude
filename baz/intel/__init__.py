"""Intel tools: identify a target's stack, match versions to CVEs, and consult the library of
disclosed reports and payload references."""

from __future__ import annotations

import re
import shlex
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .. import common
from . import library
from .cve_match import CveRecord, match_components, parse_cvemap_output
from .tech import detect, summary, to_components
from .version_range import slugs

CAP = 12000
MAX_LOOKUPS = 12
QUEUE_HEAD = 15
RATE_WAIT_S = 62
_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"


@dataclass(slots=True)
class Component:
    product: str
    version: str


_remembered: list[Component] = []
_cache: dict[tuple[str, ...], list[CveRecord]] = {}
_lock = threading.Lock()


def _clip(text: str, hint: str) -> str:
    return text if len(text) <= CAP else text[:CAP] + f"\n[... cut. {hint}]"


# --- tech_detect --------------------------------------------------------------------

def _fetch(url: str) -> tuple[str, dict[str, str], str, str]:
    """GET through the sandbox (so the proxy records it): (final url + status, headers, body)."""
    script = (
        'd=$(mktemp -d); curl -sk -m 25 -L --max-redirs 3 -A ' + shlex.quote(_UA)
        + ' -D "$d/h" -o "$d/b" -w "%{url_effective} %{http_code}" ' + shlex.quote(url)
        + '; echo; echo "#HEADERS"; tr -d "\\r" < "$d/h"; echo "#BODY"; head -c 262144 "$d/b"')
    code, out = common.sandbox(script, timeout=60)
    head, _, rest = out.partition("#HEADERS\n")
    headers_text, _, body = rest.partition("#BODY\n")
    if code != 0 or not head.strip():
        raise RuntimeError(f"Could not fetch {url}: {out.strip()[:300] or 'no answer'}")
    blocks = [b for b in headers_text.split("\n\n") if b.strip()]
    headers: dict[str, str] = {}
    for line in (blocks[-1].splitlines()[1:] if blocks else []):
        name, _, value = line.partition(":")
        if name and value:
            key = name.strip().lower()
            headers[key] = f"{headers[key]}, {value.strip()}" if key in headers else value.strip()
    return head.strip(), headers, body, blocks[-1].splitlines()[0] if blocks else ""


def _skills_for(techs: list[Any]) -> list[str]:
    """Skills whose name or description mentions a detected product."""
    found = {"waf_bypass", "origin_and_waf", "cache_poisoning"} if {t.category for t in techs} & {"cdn", "waf"} else set()
    words = {re.sub(r"[^a-z0-9]", "", t.product.lower()) for t in techs}
    for path in (Path(__file__).resolve().parents[2] / ".claude" / "skills").glob("*/SKILL.md"):
        about = re.sub(r"[^a-z0-9 ]", "", path.read_text(encoding="utf-8").split("---", 2)[1].lower())
        if words & {*about.split(), path.parent.name.replace("_", "")}:
            found.add(path.parent.name)
    return sorted(found)


def tech_detect(url: str) -> str:
    split = urlsplit(url if "://" in url else f"https://{url}")
    if split.scheme not in ("http", "https") or not split.netloc:
        raise ValueError(f"Not a web URL: {url}")
    final, headers, body, _ = _fetch(split.geturl())
    techs = detect(headers=headers, body=body)
    with _lock:
        _remembered.extend(Component(c["product"], c["version"]) for c in to_components(techs) if c["version"])
    lines = [f"{url} -> {final}", f"Stack: {summary(techs)}"]
    for tech in techs[:25]:
        version = f" {tech.version} (from {tech.version_source})" if tech.version else " (version hidden)"
        signals = "; ".join(f"{s.kind}: {s.value[:60]}" for s in tech.signals[:3])
        lines.append(f"- {tech.product}{version} [{tech.category}, confidence {tech.confidence:.2f}] {signals}")
        if tech.notes:
            lines.append(f"  note: {tech.notes[:160]}")
    if skills := _skills_for(techs):
        lines.append(f"Skills for this stack: {', '.join(skills)}")
    lines.append("A lone Server header is weak evidence; two independent signals make a claim strong. "
                 + ("Run cve_lookup on the versioned components, and probe for the version of the rest."
                    if techs else "Nothing identified: try a page that returns HTML."))
    return _clip("\n".join(lines), "Ask for a narrower URL.")


# --- cve_lookup ---------------------------------------------------------------------

def _components(raw: Any) -> list[Component]:
    found: list[Component] = []
    for item in raw or []:
        if isinstance(item, str):
            product, _, version = item.strip().rpartition(" ")
            item = {"product": product or item, "version": version if product else ""}
        if isinstance(item, dict) and item.get("product"):
            found.append(Component(str(item["product"]).strip(), str(item.get("version") or "").strip()))
    return found


def _lookup(names: tuple[str, ...]) -> tuple[list[CveRecord] | None, str]:
    """(records, why not) for one product from vulnx in the sandbox."""
    query = " || ".join(f"affected_products.product:{n}" for n in names)
    trim = (".results[]?|{cve_id,name,description,cvss_score,epss_score,is_poc,is_kev,is_template,"
            "poc_count,vulnerability_type,products:([.affected_products[]?.product]|unique),"
            "citations:([.citations[]?|{url}]|.[:3]),pocs:([.pocs[]?|{url}]|.[:12])}")
    script = ("d=$(mktemp -d); vulnx search --json --silent -n 500 --sort-desc epss_score "
              f'{shlex.quote(query)} >"$d/out" 2>"$d/err"; jq -c {shlex.quote(trim)} "$d/out" 2>/dev/null; '
              '[ -s "$d/out" ] || grep -iE "FTL|ERR|error" "$d/err" | tail -c 300; echo "#done"')
    _, text = common.sandbox(script, timeout=90)
    if '"cve_id"' in text:
        return parse_cvemap_output(text), ""
    if "#done" not in text:
        return None, "the lookup did not finish in the sandbox"
    if text.strip() == "#done":
        return [], ""
    return None, text.replace("#done", "").strip()[:200]


def cve_lookup(components: list[Any] | None = None) -> str:
    wanted = _components(components)
    if not wanted:
        with _lock:
            wanted = list({(c.product, c.version): c for c in _remembered}.values())
        if not wanted:
            raise ValueError("No components given and none remembered from tech_detect. "
                             "Pass [{product, version}] or run tech_detect first.")
    versioned = [c for c in wanted if c.version][:MAX_LOOKUPS]
    skipped = [c.product for c in wanted if c not in versioned]
    names = {slugs(c.product): c.product for c in versioned}
    failed: dict[tuple[str, ...], str] = {}

    def run(slug: tuple[str, ...]) -> None:
        records, why = _lookup(slug)
        if records is not None:
            _cache[slug] = records
            failed.pop(slug, None)
        else:
            failed[slug] = why

    todo = [s for s in names if s not in _cache]
    with ThreadPoolExecutor(4) as pool:
        list(pool.map(run, todo))
    limited = [s for s, why in failed.items() if "rate limit" in why.lower()]
    if limited:
        time.sleep(RATE_WAIT_S)
        with ThreadPoolExecutor(4) as pool:
            list(pool.map(run, limited))
    records = list({r.cve_id: r for s in names for r in _cache.get(s, [])}.values())
    matches, ruled_out = match_components(versioned, records)
    no_records = [p for s, p in names.items() if s in _cache and not _cache[s]]
    lines = ["Checked: " + (", ".join(f"{c.product} {c.version}" for c in versioned
                                      if slugs(c.product) in _cache and c.product not in no_records) or "nothing"),
             f"{len(matches)} possible CVEs, {ruled_out} ruled out because the advisory excludes the version. "
             "A version match is not a finding: confirm the preconditions first."]
    for m in matches[:QUEUE_HEAD]:
        r = m.record
        flags = ", ".join(x for x in (
            f"CVSS {r.cvss}" if r.cvss else "", f"EPSS {r.epss:.2f}" if r.epss else "",
            "KEV" if r.kev else "", f"{r.poc_count} PoC" if r.poc_count else "",
            "nuclei template" if r.template else "", r.kind) if x)
        lines.append(f"- {r.cve_id} {m.component_product} {m.component_version}: "
                     f"{'in range per advisory' if m.range_claimed else 'range not stated, read it'} [{flags}]")
        lines.append(f"  {r.summary[:200]}")
        lines.append(f"  confirm: {'; '.join(m.preconditions[:2])}")
        if r.poc_urls:
            lines.append(f"  PoCs: {', '.join(r.poc_urls[:2])}")
    if len(matches) > QUEUE_HEAD:
        lines.append("More (ids): " + ", ".join(m.record.cve_id for m in matches[QUEUE_HEAD:QUEUE_HEAD + 40]))
    if failed:
        lines.append("NOT CHECKED (service failed or rate-limited, retry later): "
                     + "; ".join(f"{names[s]}: {why}" for s, why in failed.items()))
    if no_records:
        lines.append("No CVE records under that product name (try another spelling): " + ", ".join(no_records))
    if skipped:
        lines.append("Not looked up (no version, or past 12 per call): " + ", ".join(dict.fromkeys(skipped)))
    return _clip("\n".join(lines), "Pass fewer components.")


# --- reports and payloads -----------------------------------------------------------

def _money(value: float) -> str:
    return f"${value:,.0f}" if value else "no bounty"


def search_reports(query: str, bug_class: str = "", limit: int = 5) -> str:
    hits = library.search_reports(query, bug_class, limit)
    if not hits and bug_class:  # many classes are filed under a broader one (jwt under authentication)
        hits = library.search_reports(query, "", limit)
    if not hits:
        return f"No disclosed reports matched '{query}'. Try fewer or broader terms."
    blocks = []
    for h in hits:
        meta = ", ".join(x for x in (h["program"], h["vuln_type"], h["severity"],
                                     f"{h['upvotes']} upvotes", _money(h["bounty"])) if x)
        blocks.append(f"### [{h['id']}] {h['title']}\n{meta} - {h['url']}\n"
                      f"{h['passage'] or '(no public write-up; metadata only)'}")
    return _clip("\n\n".join(blocks) + "\n\nread_report(id) gives one in full. These are patterns "
                 "to try, not evidence about this target.", "Lower limit.")


def read_report(id: str) -> str:
    report = library.get_report(str(id))
    if report is None:
        raise ValueError(f"No report {id} in the library. Use an id from search_reports.")
    head = (f"# [{report['id']}] {report['title']}\nProgram: {report['program']} | Weakness: "
            f"{report['vuln_type']} | Severity: {report['severity'] or 'n/a'} | {report['upvotes']} upvotes | "
            f"{_money(report['bounty'] or 0)}\nAsset: {report.get('asset') or 'n/a'} | {report['url']}\n\n")
    body = report["writeup"] or "(No public write-up text; metadata only.)"
    room = CAP - len(head) - 200
    if len(body) > room:
        body = body[:room] + f"\n[... {len(report['writeup']) - room} more characters of the write-up are cut]"
    return head + body


def search_payloads(query: str, limit: int = 3, topic: str = "") -> str:
    hits = library.search_payloads(query, topic, limit)
    if not hits:
        return f"No payload reference matched '{query}'. Try other terms or drop topic."
    out, used = [], 0
    for h in hits:
        block = f"### {h['heading']}\n({h['file']})\n\n{h['body']}"
        room = CAP - used - 300
        if room < 400:
            out.append("[more sections matched; lower limit or narrow the query]")
            break
        out.append(block if len(block) <= room else block[:room] + "\n[... section cut]")
        used += len(out[-1])
    return "\n\n---\n\n".join(out) + "\n\nSource: PayloadsAllTheThings (MIT). Adapt and prove on the target."


def register() -> None:
    common.tool(
        "tech_detect",
        "Fetches a URL once through the proxy and identifies its software stack with version claims "
        "and the evidence for each. Use it early on every new host, then pass the versioned parts to cve_lookup.",
        {"url": {"type": "string", "description": "Page to fetch, e.g. https://app.example.com/."}},
        ["url"], tech_detect, "🧬")
    common.tool(
        "cve_lookup",
        "Matches product versions to known CVEs and orders them by what is exploitable now (KEV, "
        "nuclei template, public PoC, EPSS). CVEs whose advisory excludes the version are dropped.",
        {"components": {"type": "array", "description": "What you fingerprinted; omit to use tech_detect's.",
                        "items": {"type": "object", "properties": {
                            "product": {"type": "string", "description": "Product name, e.g. nginx."},
                            "version": {"type": "string", "description": "Version, e.g. 1.18.0."}},
                            "required": ["product", "version"]}}},
        [], cve_lookup, "🛡️")
    common.tool(
        "search_reports",
        "Searches about 11,000 real disclosed bug-bounty reports for how a bug class was found, "
        "proven and paid. Use it before working a class and when a technique stalls.",
        {"query": {"type": "string", "description": "Feature, parameter, technology or technique, e.g. 'password reset host header'."},
         "bug_class": {"type": "string", "description": "Optional class: xss, idor, ssrf, sql_injection, account_takeover, ..."},
         "limit": {"type": "integer", "description": "Reports to return, 1-10 (default 5)."}},
        ["query"], search_reports, "📚")
    common.tool(
        "read_report",
        "Reads one disclosed report's write-up in full: steps, requests and impact argument.",
        {"id": {"type": "string", "description": "Report id from search_reports, e.g. 1069854 or ext-effa50552c34."}},
        ["id"], read_report, "📖")
    common.tool(
        "search_payloads",
        "Searches the payload reference (PayloadsAllTheThings) for the technique or bypass that fits "
        "your situation, e.g. a WAF in front of SQLi or a specific template engine.",
        {"query": {"type": "string", "description": "What you need, e.g. 'jinja2 rce without quotes'."},
         "limit": {"type": "integer", "description": "Sections to return, 1-6 (default 3)."},
         "topic": {"type": "string", "description": "Optional topic: xss, sql_injection, ssrf, ssti, jwt, ..."}},
        ["query"], search_payloads, "💣")
