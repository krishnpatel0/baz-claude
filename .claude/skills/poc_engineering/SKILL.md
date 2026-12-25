---
name: poc_engineering
description: "Write proof-of-concept exploits triagers can run: reliable, parameterized, non-destructive scripts and pages, adapting public PoCs safely, race harnesses, nuclei regression templates."
---

# PoC Engineering

A finding is as strong as its PoC. Triagers run it once, often hours later,
from a different network, with their own test accounts. Write PoCs that survive
that.

## Properties of a good PoC

| Property | How |
|---|---|
| Parameterized | target URL, session cookies/tokens, victim id via CLI args or env vars — no hardcoded secrets of yours |
| Deterministic | prints a clear `VULNERABLE: <reason>` / `NOT VULNERABLE` line and exits non-zero on failure |
| Minimal | the fewest requests that prove the claim; no scanning, no loops beyond what the class needs |
| Non-destructive | creates its own objects and deletes them; uses markers (`research-poc-<rand>`) instead of real data changes |
| Self-explaining | each step printed with request summary and the field that proves it |
| Environment-independent | only stdlib + `requests` (Python) or `curl`; Foundry for web3; no local paths |

## Template (Python)

```python
#!/usr/bin/env python3
"""PoC: <title>. Usage: poc.py --base https://target --attacker-cookie A --victim-id 123"""
import argparse, sys, uuid, requests

p = argparse.ArgumentParser()
p.add_argument("--base", required=True)
p.add_argument("--attacker-cookie", required=True)
p.add_argument("--attacker-id", required=True)
p.add_argument("--victim-id", required=True)
a = p.parse_args()

s = requests.Session()
s.cookies.set("session", a.attacker_cookie)
marker = f"research-poc-{uuid.uuid4().hex[:8]}"   # use in any object you create, then delete it

print(f"[1] attacker reads victim object {a.victim_id}")
r = s.get(f"{a.base}/api/invoices/{a.victim_id}", timeout=20)
try:
    owner = str(r.json().get("owner_id"))
except ValueError:
    owner = "-"
print(f"    HTTP {r.status_code}, owner={owner}")
if r.ok and owner not in ("-", "None", a.attacker_id):
    print("VULNERABLE: attacker session returned another user's invoice")
    sys.exit(0)
print("NOT VULNERABLE")
sys.exit(1)
```

Browser-side PoCs (CSRF, CORS, clickjacking, postMessage, CSWSH): a single
self-contained HTML file with inline JS, the attacker listener URL as a
constant at the top, and visible on-page output as well as exfiltration.
Verify it in the browser tool before filing.

## Adapting public exploits

0. Vet it first: `poc-vet <file-or-dir>` flags obfuscation, decode-and-exec, hidden Unicode, binaries, exfiltration and destructive commands (`version_1day` explains the verdicts). `REJECT` means never run it.
1. Read it completely. Identify: target assumptions (paths, versions), payload, and **side effects** (shells, file writes, account creation, persistence).
2. Replace destructive payloads with markers: `id`/`hostname` instead of reverse shells; DNS callback instead of file drops; write to a temp file with a random name and delete it.
3. Pin behaviour to the target's version (paths and parameters change between versions).
4. Remove anything that touches other users or third parties.
5. Record changes in the report ("adapted from <source>: removed X, replaced Y").

Never run downloaded exploit code you haven't read; run it inside the sandbox only.

## Timing and race harnesses

- Races: HTTP/2 single-packet via Turbo Intruder-like scripts, or Python `httpx` with HTTP/2 + `asyncio.gather` after pre-warming connections; last-byte sync for HTTP/1.1 (see `race_conditions`). Report the success ratio over N trials.
- Timing: N≥3 samples per condition, report median and spread.

## Regression-friendly: nuclei template

For bugs that are a single request/response, ship a template so the program can
re-test their fix:

```yaml
id: target-idor-invoices
info: {name: IDOR on invoice API, severity: high, author: researcher}
http:
  - method: GET
    path: ["{{BaseURL}}/api/invoices/{{victim_id}}"]
    headers: {Cookie: "session={{attacker_cookie}}"}
    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: word
        part: body
        words: ['"owner_id":"{{victim_id_owner}}"']
```

Run it with the variables supplied:
`nuclei -t idor.yaml -u https://target -var victim_id=123 -var attacker_cookie=... -var victim_id_owner=456`.
Validate syntax first with `nuclei -validate -t idor.yaml`.

## With the harness

- Attach the PoC as a `file_finding` step with `command` (`python3 poc.py ...` with `expect` on `VULNERABLE`), so it runs at filing and its real output becomes the evidence. The script it runs is printed in the report and attached by itself.
- Save the PoC directly in `/workspace`: the report then shows the command exactly as it works next to the attached file.

## Anti-patterns

- PoCs that only work with your cookies/IDs baked in.
- PoCs that print raw responses and leave interpretation to the triager.
- "Run this exploit from GitHub" without adapting or reading it.
