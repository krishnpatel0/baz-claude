"""CVE intelligence — match pinned versions to known-broken ranges.

`vulnx` (ProjectDiscovery's cvemap) is in the sandbox image and is the primary
lookup: it returns CVE ids, affected ranges when available, EPSS scores and
exploit references. This module wraps it, adds the range-and-precondition
checking that turns a CVE list into a work queue, and never claims a match it
cannot substantiate.

The rule that makes this useful rather than noisy: **a version match is not a
finding.** The output of this module is a prioritised queue of hypotheses, each
with the preconditions an agent must confirm before spending a turn.
"""

from __future__ import annotations

import contextlib
import json
import logging
import re
from dataclasses import dataclass, field
from typing import Any

from .version_range import is_affected, slugs

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class CveRecord:
    """One CVE as returned by cvemap, normalised."""

    cve_id: str
    product: str
    summary: str = ""
    cvss: float | None = None
    epss: float | None = None
    products: tuple[str, ...] = ()
    """Every product the record lists as affected, as vulnx spells them."""
    references: tuple[str, ...] = ()
    has_poc: bool = False
    kev: bool = False
    """In CISA's Known Exploited Vulnerabilities catalog."""
    poc_count: int = 0
    """How many public PoCs vulnx knows of."""
    template: bool = False
    """A nuclei template exists: `nuclei -id <cve>` checks it in one request."""
    kind: str = ""
    """vulnx's vulnerability type, e.g. ``denial_of_service``."""
    poc_urls: tuple[str, ...] = ()
    """Where the public PoCs are (GitHub, Exploit-DB, Packet Storm, writeups)."""

    def to_wire(self) -> dict[str, Any]:
        return {
            "cve_id": self.cve_id,
            "product": self.product,
            "summary": self.summary[:300],
            "cvss": self.cvss,
            "epss": self.epss,
            "references": list(self.references)[:3],
            "has_poc": self.has_poc,
            "kev": self.kev,
            "poc_count": self.poc_count,
            "nuclei_template": self.template,
            "type": self.kind,
            "poc_urls": list(self.poc_urls)[:4],
        }


@dataclass(slots=True)
class Match:
    """A CVE matched to a component, with the work still to do."""

    component_product: str
    component_version: str
    record: CveRecord
    range_claimed: bool = False
    """True when the advisory's own wording puts this version in range."""
    preconditions: list[str] = field(default_factory=list)
    """What must be true on the target before a PoC is worth firing."""

    def to_wire(self) -> dict[str, Any]:
        return {
            **self.record.to_wire(),
            "component_product": self.component_product,
            "component_version": self.component_version,
            "range_claimed": self.range_claimed,
            "preconditions": self.preconditions,
        }


def parse_cvemap_output(text: str) -> list[CveRecord]:
    """Parse `vulnx search --json` output into records, tolerating partial data.

    vulnx emits either a JSON array or newline-delimited objects (one per
    record) depending on flags; both are handled. Field names differ between
    the CVE and the KEV/TEMPLATE shapes, so every access is defensive and a
    malformed record is skipped rather than failing the batch.
    """
    records: list[CveRecord] = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        # vulnx --json with no array wrapper emits one object per line.
        items = []
        for raw_line in text.splitlines():
            stripped = raw_line.strip()
            if not stripped.startswith("{"):
                continue
            with contextlib.suppress(json.JSONDecodeError):
                items.append(json.loads(stripped))
        if not items:
            logger.debug("cvulnx output was neither JSON nor NDJSON")
            return _parse_cvemap_lines(text)
        data = items

    items = data if isinstance(data, list) else data.get("results", [])
    for item in items:
        if not isinstance(item, dict):
            continue
        # vulnx names the id `doc_id` for CVE-shaped records.
        cve_id = str(item.get("doc_id") or item.get("id") or item.get("cve_id") or "").upper()
        if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", cve_id):
            continue
        records.append(
            CveRecord(
                cve_id=cve_id,
                # Field names are the live vulnx schema, verified against
                # `vulnx search --json`: cve_id, description, remediation,
                # cvss_score, epss_score, is_poc, is_kev, cwe_id. Earlier
                # guesses (doc_id/name/poc/kev) matched nothing and produced
                # an empty queue.
                product=_product_of(item),
                summary=str(item.get("description") or item.get("cve_description") or ""),
                cvss=_float(item.get("cvss_score") or item.get("cvss")),
                epss=_float(item.get("epss_score") or item.get("epss")),
                products=_products(item),
                references=_urls(item.get("citations") or item.get("references")),
                has_poc=bool(item.get("is_poc") or item.get("poc") or item.get("poc_count")),
                kev=bool(item.get("is_kev") or item.get("kev")),
                poc_count=int(_float(item.get("poc_count")) or 0),
                template=bool(item.get("is_template")),
                kind=str(item.get("vulnerability_type") or ""),
                poc_urls=_poc_urls(item.get("pocs")),
            )
        )
    return records


def _products(item: dict[str, Any]) -> tuple[str, ...]:
    listed = item.get("products") or item.get("affected_products") or []
    names = (p.get("product") if isinstance(p, dict) else p for p in listed)
    return tuple(dict.fromkeys(str(n).lower() for n in names if n))


def _urls(refs: Any) -> tuple[str, ...]:
    urls = (str(r.get("url") if isinstance(r, dict) else r) for r in refs or [])
    return tuple(u for u in urls if u.startswith("http"))[:10]


def _poc_urls(pocs: Any) -> tuple[str, ...]:
    """PoC links from vulnx's ``pocs`` list, code repositories first."""
    if not isinstance(pocs, list):
        return ()
    urls = [str(p.get("url") or "") for p in pocs if isinstance(p, dict)]
    urls = [u for u in dict.fromkeys(urls) if u.startswith("http")]
    code = ("github.com", "gitlab.com", "exploit-db.com", "packetstormsecurity")
    return tuple(sorted(urls, key=lambda u: 0 if any(c in u for c in code) else 1))[:10]


def _parse_cvemap_lines(text: str) -> list[CveRecord]:
    """Fallback for the table output when JSON is unavailable."""
    return [
        CveRecord(cve_id=m.group(1), product="") for m in re.finditer(r"(CVE-\d{4}-\d{4,7})", text)
    ]


def _product_of(item: dict[str, Any]) -> str:
    """Best-effort product name from a vulnx record.

    vulnx records carry no dedicated product field. The description leads with
    it in practice — "Traefik 3.7.11 before 3.7.15 contains an authorization
    bypass" — so the first token before a version or a verb is the product.
    """
    for key in ("product", "vendor_product", "cpe_product", "package"):
        value = item.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    for key in ("name", "title"):
        value = item.get(key)
        if isinstance(value, str) and value.strip():
            head = re.split(r"[-:]", value, maxsplit=1)[0].strip()
            return re.sub(r"\s+\d.*$", "", head).lower()
    description = str(item.get("description") or "").strip()
    if not description:
        return ""
    # First 1-3 words, stopping at a version number, a lowercase verb, or
    # punctuation: "Traefik 3.7.11 before ..." -> "traefik".
    match = re.match(r"([A-Za-z][\w.+\- ]{1,40}?)(?=\s+\d|\s+[a-z]+\s|[,.:;]|$)", description)
    return match.group(1).strip().lower() if match else description.split()[0].lower()


def _float(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def prioritise(matches: list[Match]) -> list[Match]:
    """Order the work queue: exploitable-now first.

    Versions the advisory names as affected come before unconfirmed ones, and
    denial of service goes last. Then KEV (actively exploited), a ready nuclei
    template (one request to check), PoC availability and how many PoCs exist,
    EPSS, CVSS. A critical with no PoC and low EPSS loses to a medium with a
    public exploit and a 90 EPSS — that ordering is the difference between a
    queue and a list.
    """

    def key(m: Match) -> tuple[int, int, int, int, int, int, float, float]:
        rec = m.record
        return (
            0 if m.range_claimed else 1,
            1 if rec.kind == "denial_of_service" else 0,  # never tested on a live target
            0 if rec.kev else 1,
            0 if rec.template else 1,
            0 if rec.has_poc else 1,
            -rec.poc_count,
            -(rec.epss or 0.0),
            -(rec.cvss or 0.0),
        )

    return sorted(matches, key=key)


def match_components(
    components: list[Any],
    records: list[CveRecord],
) -> tuple[list[Match], int]:
    """CVEs that may apply to the components, and how many were ruled out.

    ``components`` are :class:`the fingerprint Component`. A CVE whose
    advisory excludes the version is dropped. One that does not state a readable
    range stays in the queue as *unconfirmed*, for the agent to check.
    """
    matches: list[Match] = []
    ruled_out = 0
    for record in records:
        for comp in components:
            names = slugs(comp.product)
            if not any(n in record.products for n in names):
                continue
            affected = is_affected(comp.product, comp.version, record.summary)
            if affected is False:
                ruled_out += 1
                continue
            matches.append(
                Match(
                    component_product=comp.product,
                    component_version=comp.version,
                    record=record,
                    range_claimed=bool(affected),
                    preconditions=_preconditions_for(record),
                )
            )
    return prioritise(matches), ruled_out


_PRECONDITION_HINTS: tuple[tuple[str, str], ...] = (
    (r"debug|actuator|console", "debug/management endpoint must be exposed"),
    (r"webdav", "WebDAV must be enabled"),
    (r"deserializ|unserial", "a deserialization sink must accept attacker input"),
    (r"upload", "file upload must be reachable in scope"),
    (r"auth|login|credential", "valid credentials or a bypass are needed"),
    (r"template", "template editing must be reachable"),
    (r"proxy|cache", "the relevant cache/proxy must front the origin"),
)


def _preconditions_for(record: CveRecord) -> list[str]:
    """Preconditions to confirm before spending a turn on this CVE."""
    text = record.summary.lower()
    out = [hint for pattern, hint in _PRECONDITION_HINTS if re.search(pattern, text)]
    if not out:
        out = ["read the advisory: what must be enabled/exposed for this to fire?"]
    return out
