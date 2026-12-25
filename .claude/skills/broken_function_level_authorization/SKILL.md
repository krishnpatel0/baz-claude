---
name: broken_function_level_authorization
description: "BFLA testing for action-level authorization failures across endpoints, admin functions, and API operations"
---

# Broken Function Level Authorization (BFLA)

BFLA is action-level authorization failure: callers invoke functions (endpoints, mutations, admin tools) they are not entitled to. It appears when enforcement differs across transports, gateways, roles, or when services trust client hints. Bind subject × action at the service that performs the action.

## Attack Surface

- Vertical authz: privileged/admin/staff-only actions reachable by basic users
- Feature gates: toggles enforced at edge/UI, not at core services
- Transport drift: REST vs GraphQL vs gRPC vs WebSocket with inconsistent checks
- Gateway trust: backends trust X-User-Id/X-Role injected by proxies/edges
- Background workers/jobs performing actions without re-checking authz

## High-Value Actions

- Role/permission changes, impersonation/sudo, invite/accept into orgs
- Approve/void/refund/credit issuance, price/plan overrides
- Export/report generation, data deletion, account suspension/reactivation
- Feature flag toggles, quota/grant adjustments, license/seat changes
- Security settings: 2FA reset, email/phone verification overrides

## Reconnaissance

### Surface Enumeration

- Admin/staff consoles and APIs, support tools, internal-only endpoints exposed via gateway
- Hidden buttons and disabled UI paths (feature-flagged) mapped to still-live endpoints
- GraphQL schemas: mutations and admin-only fields/types; gRPC service descriptors (reflection)
- Mobile clients often reveal extra endpoints/roles in app bundles or network logs

### Signals

- 401/403 on UI but 200 via direct API call; differing status codes across transports
- Actions succeed via background jobs when direct call is denied
- Changing only headers (role/org) alters access without token change

## Key Vulnerabilities

### Verb Drift and Aliases

- Alternate methods: GET performing state change; POST vs PUT vs PATCH differences; X-HTTP-Method-Override/_method
- Alternate endpoints performing the same action with weaker checks (legacy vs v2, mobile vs web)

### Edge vs Core Mismatch

- Edge blocks an action but core service RPC accepts it directly; call internal service via exposed API route or SSRF
- Gateway-injected identity headers override token claims; supply conflicting headers to test precedence

### Feature Flag Bypass

- Client-checked feature gates; call backend endpoints directly
- Admin-only mutations exposed but hidden in UI; invoke via GraphQL or gRPC tools

### Batch Job Paths

- Create export/import jobs where creation is allowed but finalize/approve lacks authz; finalize others' jobs
- Replay webhooks/background tasks endpoints that perform privileged actions without verifying caller

### Content-Type Paths

- JSON vs form vs multipart handlers using different middleware: send the action via the most permissive parser

## Transports and hidden doors

- Headers the gateway injects (`X-User-Id`, `X-Role`, `X-Organization`): send ones that contradict the token and see which wins.
- gRPC reflection and GraphQL schema list admin methods the UI and gateway hide; call them with the low role. WebSocket: emit privileged events after a normal handshake.
- Multi-step jobs: creation is checked, `finalize`/`approve`/`download` often is not.

## False Positives

- Read-only endpoints mislabeled as admin but publicly documented
- Feature toggles intentionally open to all roles for preview/beta with clear policy
- Simulated environments where admin endpoints are stubbed with no side effects


## Probe → signal

Build the role matrix: every role you can obtain (anonymous, user, read-only,
member, admin of org A) × every function (admin endpoints, management APIs,
exports, invites, billing). Capture each function as the highest role, replay as
each lower role with `proxy_replay`.

| Probe | Vulnerable signal |
|---|---|
| Admin API (`/api/admin/*`, `/internal/*`, `/manage/*`, GraphQL mutations only admins see) as a normal user | 2xx with real effect (re-read to confirm) |
| Same with **no** session | works unauthenticated |
| Read-only / viewer role performing writes (invite, delete, publish, change settings) | write succeeds |
| API key / OAuth app with limited scope calling out-of-scope endpoints | scope not enforced (X #1032468: read-only app could publish/delete) |
| Hidden UI functions (disabled buttons, feature flags) called directly | function works |
| Method swap on the same route (GET allowed, POST/PUT/DELETE not checked) | write allowed |
| Version/legacy routes, mobile API host | missing role checks |
| Path tricks on protected routes (`/admin;/`, `/ADMIN`, `/admin/.`) | gateway rule bypassed (`proxy_path_confusion`) |

`api_authz_matrices` has the matrix workflow; `graphql_security` for per-field checks.

## Real-world patterns

`search_reports(query="<role> can <action>", bug_class="access_control")`:

- GitLab #446585 — exfiltrate/mutate repository data through an injected templated service ($11,000); #689314 — project templates copying private data ($12,000).
- HackerOne #792927 — any user's email queryable on a GraphQL type.
- Shopify #910300 — email confirmation bypass leading to privilege escalation.
- X #1032468 — read-only application able to publish/delete.

## Proof standard

- A 2xx on a write means nothing until a separate read shows the change. Use a fresh object or value each time, so the state cannot be left over from the high role's baseline run.
- Confirm the low session really is low (`/me` role) and not a jar that picked up the admin cookie.
- Two roles you own. The function performed as the high role (baseline) and the identical request as the low role, plus a re-read proving the effect.
- Note where enforcement differs (REST vs GraphQL, web vs mobile API, JSON vs form) and that the UI hid the action the backend accepted.

## Triage reality

- Rejected: endpoints that return 200 with an error body, "admin page loads but every action 403s", reading data the low role can already see elsewhere.
- Paid: privileged writes, admin data reads, cross-org management, unauthenticated admin functions.

## Reference files

Longer material moved out of this file word for word. Load one when you need it, e.g. `references/disclosed_report_tells.md`:

- `references/disclosed_report_tells.md` — disclosed-report case write-ups: the full "Tells from disclosed reports" section.
