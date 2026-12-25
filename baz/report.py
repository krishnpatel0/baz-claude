"""report.md from a finding record, and the CVSS 3.1 score of a vector. Pure functions."""

from __future__ import annotations

import json
import math

_W = {"AV": {"N": .85, "A": .62, "L": .55, "P": .2}, "AC": {"L": .77, "H": .44},
      "UI": {"N": .85, "R": .62}, "CIA": {"H": .56, "L": .22, "N": 0}}


def severity(f: dict) -> str:
    """The model's own rating, or the vector's when it gave none."""
    score = cvss(f["cvss_vector"]) if f.get("cvss_vector") else None
    return f.get("severity") or (score[1] if score else "")


def cvss(vector: str) -> tuple[float, str] | None:
    """(score, severity) for a CVSS:3.x vector, or None when it cannot be read."""
    try:
        m = dict(p.split(":") for p in vector.strip().split("/") if not p.startswith("CVSS"))
        changed = m["S"] == "C"
        pr = {"N": .85, "L": .68 if changed else .62, "H": .5 if changed else .27}[m["PR"]]
        iss = 1 - math.prod(1 - _W["CIA"][m[k]] for k in "CIA")
        impact = 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15 if changed else 6.42 * iss
        explo = 8.22 * _W["AV"][m["AV"]] * _W["AC"][m["AC"]] * pr * _W["UI"][m["UI"]]
    except (KeyError, ValueError):
        return None
    if impact <= 0:
        return 0.0, "None"
    raw = min((impact + explo) * (1.08 if changed else 1), 10)
    n = round(raw * 100000)
    score = n / 100000 if n % 10000 == 0 else (n // 10000 + 1) / 10
    band = "Critical" if score >= 9 else "High" if score >= 7 else "Medium" if score >= 4 else "Low" if score > 0 else "None"
    return score, band


def _cell(value: object) -> str:
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    text = " ".join(text.split()).replace("|", "\\|")
    return text if len(text) <= 90 else text[:89] + "…"


def table(rows: list[dict]) -> str:
    cols = list(dict.fromkeys(k for r in rows for k in r))[:8]
    lines = ["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    lines += ["| " + " | ".join(_cell(r.get(c, "")) for c in cols) + " |" for r in rows]
    return "\n".join(lines)


def _step(s: dict) -> str:
    out = [f"### {s['n']}. {s['title']}", ""]
    if s.get("text"):
        out += [s["text"].strip(), ""]
    if s.get("request_line"):
        out += [f"`{s['request_line']}`", ""]
    if s.get("url"):
        out += ["```text", s["url"], "```", ""]
    if s.get("script"):
        out += ["In the browser's Console:", "", "```js", s["script"], "```", ""]
    if "output" in s:
        shown = [line if len(line) <= 2000 else line[:2000] + " ..." for line in s["output"].rstrip().split("\n")]
        if len(shown) > 40:
            shown = shown[:40] + [f"... ({len(shown) - 40} more lines)"]
        out += ["```console", *([f"$ {s['command'].strip()}"] if s.get("command") else []), *shown, "```", ""]
    if s.get("image"):
        out += [f"![Step {s['n']}]({s['image']})", ""]
    return "\n".join(out)


def scripts(f: dict) -> dict[str, str]:
    return {x["name"]: x["text"] for s in f["steps"] for x in s.get("scripts", [])}


def attachments(f: dict) -> list[tuple[str, str]]:
    rows = [(s["image"], f"step {s['n']}") for s in f["steps"] if s.get("image")]
    rows += [(name, f"step {s['n']}") for s in f["steps"] for name in s.get("files", [])]
    for name in scripts(f):
        ran = [str(s["n"]) for s in f["steps"] if any(x["name"] == name for x in s.get("scripts", []))]
        rows.append((name, "script, run in step " + ", ".join(ran)))
    if f.get("records_file"):
        rows.append((f["records_file"], "impact, all records"))
    return rows


def render(f: dict) -> str:
    score = cvss(f["cvss_vector"]) if f.get("cvss_vector") else None
    sev = severity(f)
    line = sev
    if f.get("cvss_vector"):
        line += f" (CVSS 3.1{f' {score[0]}' if score else ''}, `{f['cvss_vector']}`)"
    head = [f"# {f['title']}", ""]
    if line:
        head.append(f"**Severity:** {line}  ")
    if f.get("target"):
        head.append(f"**Target:** {f['target']}  ")
    parts = [*head, ""]
    if f.get("summary"):
        parts += ["## Summary", "", f["summary"].strip(), ""]
    parts += ["## Steps to Reproduce", "", *(_step(s) for s in f["steps"])]
    for name, text in scripts(f).items():
        lang = {"py": "python", "sh": "bash", "js": "javascript", "rb": "ruby"}.get(name.rsplit(".", 1)[-1], "")
        parts += [f"### Script `{name}`", "", f"```{lang}", text.rstrip(), "```", ""]
    if f.get("impact") or f.get("sample"):
        parts += ["## Impact", ""]
        if f.get("impact"):
            parts += [f["impact"].strip(), ""]
        if f.get("sample"):
            total = f.get("records_total") or f["records_count"]
            note = f"{len(f['sample'])} of {total} records shown"
            if f.get("records_file"):
                note += f"; all {f['records_count']} that came back are in `{f['records_file']}`"
            parts += [table(f["sample"]), "", *([note + ".", ""] if total > 1 else [])]
        if f.get("chained_with"):
            parts += ["Chains with finding " + ", ".join(str(i) for i in f["chained_with"]) + ".", ""]
    if f.get("fix"):
        parts += ["## Fix", "", f["fix"].strip(), ""]
    rows = attachments(f)
    if rows:
        parts += ["## Attachments", "", *(f"- `{name}`: {where}" for name, where in rows), ""]
    return "\n".join(parts).rstrip() + "\n"
