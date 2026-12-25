---
name: api_spec_testing
description: "Spec-driven API pentesting — systematically exercise every endpoint from an ingested OpenAPI/Swagger/Postman inventory for authz, injection, and business-logic flaws"
---

# API Spec Testing

Use this when the program gives an API description (OpenAPI 3.x, Swagger 2.0, a
Postman collection) or recon finds one. Read it first and build the endpoint
inventory from it: every operation with method, path, parameters, request-body
schema (resolve `$ref`/`allOf`) and auth scheme. Test only base URLs that are in
scope; a `servers` entry can point at a third party or a host the program
excludes. Stay around 5 requests a second.

## Methodology

**1. Baseline the contract.** For each endpoint, send a well-formed request that
matches the declared schema and record the normal response (status, shape,
auth requirement). This baseline is what every abuse case is compared against.

Inventory in one pass (OpenAPI 3 / Swagger 2 in JSON; there is no YAML parser in
the sandbox Python — for a YAML spec run `pip install pyyaml` first and
replace `json.load` with `yaml.safe_load`):

```python
import json, sys
spec = json.load(open(sys.argv[1]))
base = (spec.get("servers") or [{"url": spec.get("basePath", "")}])[0]["url"]
for path, ops in spec.get("paths", {}).items():
    for m, op in ops.items():
        if m not in ("get", "post", "put", "patch", "delete"): continue
        params = [p.get("name") for p in op.get("parameters", []) + ops.get("parameters", []) if isinstance(p, dict)]
        sec = op.get("security", spec.get("security"))
        print(f"{m.upper():6} {base}{path}  params={params}  auth={'none' if sec == [] else bool(sec)}")
```

Save the output as `/workspace/pocs/api-inventory.txt` and mark rows as you test
them. Operations declaring `security: []` (no auth) and every write operation go first.

**2. Enumerate coverage.** Track every `METHOD path` in the inventory and mark it
tested. Undocumented-but-implied siblings are worth probing too (e.g. if
`GET /users/{id}` exists, try `PUT`/`DELETE`/`PATCH` on the same path even when
the spec omits them; specs under-document writes). Writes, and `DELETE` above all, go only to objects your own test accounts created.

**3. Prioritize by risk.** Object-scoped reads/writes, exports, admin/staff
operations, and anything touching billing, auth, or PII first.

## What to test per endpoint

Test the full range of API weaknesses against each operation, driven by what the
contract reveals — do not treat the following as an exhaustive checklist. The
highest-yield classes on APIs are **authorization** flaws, since the spec hands
you the object identifiers and privilege boundaries to abuse: examples include
BOLA/IDOR (swap `{id}`/`accountId`/`tenantId` across two accounts), BFLA
(privileged operations with a lower-privilege token), and missing/broken auth
(replay with the token stripped or expired against endpoints whose declared auth
says one is required). Beyond authorization, use the declared parameters and
body schema as a launch point for mass assignment and excessive data exposure,
injection and type-confusion on every parameter, and multi-step business_logic
and rate-limit abuse — and follow the contract wherever it suggests something
else worth probing.

## Validation

A finding is only real once reproduced against the live base URL with a
concrete request/response pair. Capture the exact HTTP request (method, path,
headers, body) and the response proving impact (another account's data, a
privileged action succeeding, an injected payload executing). Prefer two-account
diffs for authorization findings: same request, different token, unauthorized
success. Controls: the owner gets the same data, and a random id gets an error; otherwise the data may just be public.

## Real-world patterns

- Adobe #1736378, Ionity #2534300 — DOM XSS / HTML injection in outdated Swagger UI via `configUrl`/`url`.
- Cloudflare #2174818 — YAML schema injection risk in Swagger UI via `schema_url`.
- Starbucks #275714 — subdomain takeover of an OpenAPI developer portal.

## Triage reality

- An exposed OpenAPI/Swagger document is a **map**, not a finding — test what it reveals (`idor`, `broken_function_level_authorization`, `mass_assignment`). Old Swagger UI versions with the `?url=`/`configUrl` XSS are reportable when reachable on the main origin.

