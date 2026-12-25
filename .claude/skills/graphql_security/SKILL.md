---
name: graphql_security
description: "Start here for any GraphQL target: get the schema with or without introspection, test object, field and mutation authorization, batching and alias abuse, injection through arguments, and prove it"
---

# GraphQL Security

One URL, but every field and mutation is its own endpoint: get the schema, then
run the authorization matrix per **field and operation** (`api_authz_matrices`).
Federation (`_entities`, `_service`), subscriptions, `@defer`, Relay cursors,
OneOf inputs, persisted queries, uploads and WAF reshaping are in `graphql`.

## Recon: find the endpoint, get the schema

```bash
ffuf -w /opt/wordlists/discovery/graphql.txt -u https://target/FUZZ -mc 200,400,405 -rate 5
# /graphql /api/graphql /v1/graphql /gql /internal/graphql /admin/.../graphql ; probe with {__typename}
```

```graphql
{ __schema { queryType{name} mutationType{name} types { name fields { name args{name} type { name kind ofType{name} } } } } }
```

Introspection blocked:

- Try it over GET (`?query=`), as form-encoded, and over the WebSocket endpoint.
- Field suggestions (`{usr}` → `Did you mean "user"?`) leak the schema;
  `clairvoyance` automates it:
  `clairvoyance https://target/graphql -o /workspace/pocs/schema.json -H "Authorization: Bearer <A>" -c 2 -p slow -w words.txt`
  (words from the JS bundle work best).
- The app's own operations are in its JS bundles (query strings, persisted-query
  manifests) and in `proxy_history`.

Save the schema and your queries under `/workspace/pocs/`.

## Probe → signal

| Probe | Vulnerable signal |
|---|---|
| `user(id:"<B>"){email}`, `node(id:"<base64 B>")` with A's token | B's data (`idor`) |
| `me{passwordHash mfaSecret}`, sensitive fields on any type A can reach | served, not filtered |
| Nested edges: `me{org{members{email phone}}}`, `invoice{customer{paymentMethods}}`, back-edges `user{orders{user{...}}}` | checked on the first hop only |
| Every mutation as a lower role, especially undocumented ones | function-level gap (`broken_function_level_authorization`) |
| Ask for the whole object on a mutation's result | the payload returns what the read path redacts |
| Many aliases or an array body `[{...},{...}]` of `login`/`verifyOtp` | several attempts counted as one request: rate limit bypass |
| Type confusion in variables: `["1"]`, `{"$ne":null}`, `{"$regex":".*"}`, `"ADMIN "` | the backing store takes operators or arrays (`nosql_injection`, `orm_leak`) |
| `filter`, `where`, `orderBy`, `search` arguments | SQL/NoSQL/ORM injection |
| `url`, `source`, `callback` arguments | SSRF |
| Mutation over GET or form content type, cookie auth | CSRF (`csrf`) |
| `errors` with stack traces, `extensions.tracing` | internals leaked |

**Reading the answer.** GraphQL returns 200 for refusals: read `data` and
`errors` together. `data` can hold the leaked part even when `errors` is set, and
`null` can mean denied or not found: compare with a made-up id and with B reading
its own. For a mutation, re-read as B. A field also served to anonymous or shown
on a public page is not a leak.

## Batching and aliases

One batch, on your own account, with the real code among a few wrong ones:

```python
import json, requests
codes = ["000001", "000002", "000003", "<real code>"]     # up to about 30
ops = " ".join(f'a{i}: verifyOtp(code:{json.dumps(c)}){{ok}}' for i, c in enumerate(codes))
r = requests.post("https://target/graphql", json={"query": f"mutation {{ {ops} }}"},
                  headers={"Authorization": "Bearer <A>"}, timeout=30)
print(r.status_code, r.json())
```

Show that separate requests get throttled and the batched ones do not
(`rate_limit_bypass`).

## Denial of service

Depth, circular fragments and huge alias counts are usually out of scope. Only if
the program allows it: one modest probe, describe the missing limit, never loop.

## Real-world patterns

`search_reports(query="graphql <issue>")`:

- HackerOne #489146 — confidential user data via GraphQL; #792927 — any user's email via a GraphQL type; #707433 — `payment_transactions` disclosure.
- Shopify #2207248 — IDOR on billing GraphQL queries ($5,000).
- Mozilla #3782701 — unauthenticated RCE via a GraphQL filter argument ($12,000).
- EXNESS #1864188 — SSRF in a GraphQL query ($3,000).
- X #885539 — private list members disclosed via GraphQL.

## Proof standard

| Claim | Evidence |
|---|---|
| BOLA / field leak | A's query and response holding B's marker or private field; B's own read as baseline |
| mutation | before and after, read by B |
| alias / batching | one request, N operations actually performed |

Introspection or field suggestions alone are informative on most programs. Paid
is what the schema lets you reach: IDOR, auth bypass, injection, rate-limit
bypass on OTP or login.

## Tells from disclosed reports
- **Type objects disclose private fields to anyone:** HackerOne's Team and SurveyRatingItem leaked `private_comment`, `report_sources`, `vpn_suspended` and counts ($2.5k each). `gid://` node lookups gave $25k. Query `node(id:)` with other types' gids and ask for every field.
- **Undocumented mutations:** Shopify `fileCopy` across stores ($2k), `AdminGenerateSessionPayload` leaked to staff without permission. Harvest names from JS bundles and field suggestions.
- **Arguments passed to backends:** `filter` into sift `$where` (RCE $12k), `sort_query` into Elasticsearch painless ($7k), `source` URLs (SSRF, EXNESS $3k).
- **GraphQL via GET** allows CSRF on mutations (GitLab $3.37k).
- **Mutation responses leak** (SaveCollaborators returned invitee emails, $12.5k).
- **Aliasing and batching** bypass per-request rate limits on OTP or phone verification.
- **Enumerable ids in `node()`.** Unauthenticated `node(id:"gid://hackerone/PolicyPageAssetGroupsIndex::PolicyPageAssetGroup/<a>-<b>")` with an inline fragment returned private program assets (#1618347, $25k). Guess gid class names from errors and try each type without auth.
- **Null vs value is an existence oracle.** `team(handle:)` returned `industry` for private handles and null for missing ones (HackerOne #707406, $500).
- **Select extra fields on mutation payloads.** `ShareReportViaEmail` returned `report{impact title vulnerability_information}` and bypassed the redaction the REST view applied (#2357012). Ask for the full object on every mutation result.
- **Internal admin endpoints.** `adminGenerateSession` at `/admin/internal/web/graphql/core` worked for staff without the permission (Shopify #898528). Try `/admin/internal/...` and `/internal/graphql` routes.
- **Alias abuse is DoS, and policies tighten.** Aliasing `verifyAccountRecoveryPhoneNumber` (8s each) caused DoS and was handled under stricter DoS rules (#3287208). Circular introspection (`__schema{types{fields{type{fields...}}}}`) returned 3.7MB (Sorare #2048725); keep it small and only where allowed.
