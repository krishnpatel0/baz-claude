---
name: session_management
description: "Session lifecycle flaws: fixation, missing invalidation on logout/password/MFA change, refresh token reuse, session puzzling, cookie scope and tossing, tokens in URLs/Referer, IdP vs app mismatch."
---

# Session Management

A session is the server's memory that a browser (or app) already proved who it is. Bugs here are not about guessing credentials; they are about the **lifecycle** of that proof: who can plant it before login, how long it lives after the user tried to kill it, what else it is accepted for, and which other origins can write or read it. The class is crowded with noise ("session not expired on logout", "cookie has no HttpOnly"), so the work is to pick the variants that have a realistic attacker and prove that attacker end to end.

Real impact needs a **story with a named attacker**: someone who already holds a stolen cookie/token and the victim "fixes" it (change password, logout, enable MFA) but the attacker keeps access; someone who can write a cookie into the victim's browser (sibling subdomain XSS, CRLF, cookie tossing) and gets the victim to log in *as the attacker's session*; someone whose token leaks from a URL, log or Referer. Without such a story, report-it-and-move-on.

## Attack Surface

- Login, logout, "log out everywhere", session list/"active devices" page, password change/reset, email change, phone change, MFA enable/disable/recovery, role or permission change, account deactivation/deletion, team removal
- Cookie-session apps (`Set-Cookie`), JWT/opaque bearer sessions, refresh-token pairs, API keys minted from sessions, mobile apps sharing a backend with the web
- Anonymous pre-login sessions that become authenticated ones (carts, wizards, password-protected public shares, guest chat rooms)
- Multi-step flows that stash state in the session: password reset, MFA step, OAuth `state`, checkout, onboarding, invitation acceptance (session puzzling)
- SSO/OIDC/SAML: IdP session vs app session, back-channel/front-channel logout, `sid`/`session_state`
- "Remember me", trusted-device, "keep me signed in", biometric-unlock and long-lived device tokens
- Multi-host deployments: `app.`, `api.`, `admin.`, `*.shopify-apps`-style satellite apps sharing a parent domain; user-content subdomains; staging hosts under the same registrable domain

## Recon: read the session before attacking it

Log in once with a proxy running and capture everything. For each cookie/token note:

| Item | Where / how | Why it matters |
|---|---|---|
| Which cookie is the real session | delete cookies one at a time, replay a protected GET; the one whose removal logs you out | many apps set 5 cookies, only 1 matters; the others (CSRF, locale, `ARRAffinity`) are noise |
| Format | opaque random / signed (JWT, Rails/Flask/Django signed cookie, `itsdangerous`) / encrypted | signed-cookie sessions are **stateless**: logout cannot invalidate them unless a server-side denylist or version counter exists, so "not invalidated" is by design until proven otherwise |
| Attributes | `Domain`, `Path`, `Secure`, `HttpOnly`, `SameSite`, `Max-Age`/`Expires`, `Partitioned`, prefix | scope = who can read/overwrite it (below) |
| Lifetime | `Expires` vs server-side idle/absolute timeout | set a cookie in a file and replay after a day/week |
| Rotation | does the value change at login, at privilege change, at MFA completion? | no rotation at login = fixation |
| Transport | cookie only, or also accepted via header, query (`?sid=`, `?token=`), body, path (`;jsessionid=`) | extra channels = leak and fixation channels |
| Companion state | CSRF token, `remember_*`, device cookie, refresh token, localStorage items | each has its own lifecycle; test them separately |

In the browser (`browser_exec`): `js("document.cookie")` shows non-HttpOnly cookies; `proxy_view` with `part="response"` on the login response shows `Set-Cookie` with full attributes; the proxy history shows which request first issues each cookie.

## Detection: probe -> signal

Use two browser identities (`browser_exec(session="attacker")` and `browser_exec(session="victim")`) so a stolen-cookie replay is a *separate cookie jar*, not the victim's own tab.

| Probe | Vulnerable signal |
|---|---|
| **Fixation.** Note the session cookie as anonymous (before login). Log in. Compare | cookie value unchanged after login, and the old value now authenticated |
| **Fixation, active.** Plant a value in an isolated jar (`document.cookie="sid=KNOWN; path=/"` or `Cookie` header), log in with that jar as the victim | logged in under `KNOWN`, so the attacker who set `KNOWN` is logged in too. Server accepts client-chosen IDs (no server-generated check) |
| **Fixation via MFA step / sub-flow.** Session id before and after the 2FA step, before/after password-protected share unlock, before/after guest chat join | id not rotated at that privilege boundary (Nextcloud public share and Talk room) |
| **Logout.** Copy session cookie/token. Click logout. Replay a protected GET with the copied value from the other jar | 200 with data = not invalidated server-side (only the browser copy was deleted). Check the **API** and a **mobile token** too, not just the page |
| **Logout, back button / cache.** Logout, then browser back | protected page rendered from cache (`Cache-Control: no-store` missing). Weak; report only with sensitive data and no re-fetch |
| **Password change, session B.** Log in twice (jars A, B). Change password in A. Use B | B still works = other sessions survive password change. Test B's **refresh token** too, and whether B can change the password again without the old one (HackerOne GraphQL #283847) |
| **Password reset.** Same, but via the reset email flow | old sessions and refresh tokens survive a reset (Gener8 #917213, Airflow CVE-2023-40273) |
| **MFA enable.** Two jars, enable TOTP in A, reload B | B not forced to step-up; B can change password or disable MFA without a code (Grammarly #667739, SideFX #2234736 $300) |

## Exploitation and Escalation

### Fixation

Three ways to get a known session ID into the victim:

1. **Cookie write primitive on a related origin** (the only one that works against a modern `HttpOnly` + server-generated-ID app when login does not rotate): XSS or HTML injection on any sibling subdomain, CRLF/header injection (`%0d%0aSet-Cookie:sid=X;domain=.target.com`; seen in DoD, ownCloud, MariaDB reports), a user-content host, a takeover (`subdomain_takeover`), or an open HTTP port on the same host (cookies are not isolated by port). Cookie in browser: `document.cookie="_session=ATTACKER;domain=.target.com;path=/;Secure"`.
2. **Session ID in the URL/header accepted** (`?JSESSIONID=`, `;jsessionid=`, `X-Session-Id`, magic-link ids): send the victim a link.
3. **MITM on HTTP** or a Set-Cookie-accepting HTTP sibling (a non-`Secure` cookie can overwrite a `Secure` one in some clients: curl cookie injection #1560324).

PoC shape: attacker logs in as themselves (account B), copies `_session`; plants it in the victim's browser; victim logs in (or is silently logged in via SSO redirect); attacker's browser, still holding the same value, now reads victim data. With `browser_exec` do this with two sessions: session "victim" gets `document.cookie` set from session "attacker"'s value, victim logs in, the attacker session reloads `/api/me`.

**Pre-auth shared state fixation (often missed):** password-protected public shares and guest rooms (Nextcloud #237184, #1181962). The anonymous session is pre-provisioned; entering the password marks that same session unlocked. Attacker pre-sets the cookie in the victim's browser (or just waits and steals it), victim enters the password, attacker's copy is now authorised.

**Satellite-app fixation** (Shopify Flow/Transporter/Launchpad #423136): server-side-id apps on `*.vendor-apps.com` where an accepted XSS elsewhere on the parent domain writes `_flow_session=ATTACKER;domain=.parent` and the victim's SSO login binds to it. Check every app under a shared parent domain whose session is an opaque ID rather than a signed cookie.

### Invalidation failures (the commonest finding, lowest payout)

Chain it or it is "informative": **stolen cookie + victim changes password** is the realistic story. Strengthen with: attacker session can *also* change the password/email again (re-take after recovery), disable MFA, mint API tokens or add an SSH key that survives. Refresh tokens that survive password reset are the strongest variant (Gener8 #917213), since the attacker never loses access, not even at access-token expiry. "Pending MFA logins not expired on password change" (Moneybird #743518) is the pre-MFA analogue: half-authenticated sessions outlive the credential reset.

### Refresh and device tokens

- **No rotation / no reuse detection:** capture R1 from a mobile app's proxy log, victim keeps using R1->R2->R3, attacker uses R1 later. Either R1 still works (no rotation) or both chains stay alive (no family revocation).
- **Replay race:** send the same refresh request 20x in a single-packet burst; if two return distinct valid chains the rotation is not atomic (`race_conditions`).
- **Refresh tokens not tied to client or scope:** swap `client_id`/`scope` and ask for a more powerful access token; refresh token from a low-trust app accepted by the admin API.
- **Device/trusted-browser tokens** ("skip MFA for 30 days"): see whether the token is bound to the user (try it on another user), whether it survives password change and "log out everywhere", and whether it is a bare user id/predictable value. See `mfa_bypass`.
- **Remember-me cookies:** decode them. `base64(user:expiry:md5(...))`, bare user ids, unsigned serialisations, tokens that never rotate, tokens still accepted after logout. Spring `remember-me` and legacy PHP `user_auth_token` patterns recur (Shopify #105991: a remember-me style token was created even when the box was unchecked, and regenerated an admin session cookie via `/admin/users.json`).

### Session puzzling (aka session variable overloading)

Frameworks keep one server-side bag per session. Find two flows writing the same key. Examples: password-reset step 1 writes `session.user_id = victim` before the token is validated and the profile page trusts `user_id`; OAuth/SSO callback writes `email` that the "complete your profile" page reuses; a guest checkout writes `customer_id`; an MFA step stores `pending_user` and the next step reads `user` if `pending_user` is empty. Recipe: map the session keys each endpoint reads/writes (white-box reading is quick; black-box: run flow X for victim, stop midway, then request pages from other flows and watch for identity changes). A reset for `victim@x` started in jar A, then `GET /account` in jar A, is the classic probe.

## Bypasses

- **"Invalidated" only for the cookie, not the token:** the browser session dies but the bearer in `Authorization`, the API key, the websocket ticket, the export URL or the refresh token lives on. Test every credential class issued during login.
- **Denylist by session id, not by user:** password change adds only the *current* id to a revocation list. Check B, C, D sessions and API/mobile ids.
- **Revocation checked at login, not per request** (cache TTL, JWT `iat` vs `password_changed_at` never compared, edge cache validating signature only). Wait out cache TTL and retest; see `authentication_jwt`.
- **ID rotates on login but old pre-auth value still honoured** for a grace period (race window), or rotation happens on `/login` but not on the OAuth/SSO/magic-link/MFA-complete path. Test **each** authentication entry point separately.
- **Sticky sessions / load balancer cookies** (`ARRAffinity`, `AWSALB`) are not session ids; do not report them as fixation.
- **Client-side expiry:** cookie `Expires` deleted by the browser but the server never expires the id. Replay with `curl -b` days later.
- **Fixation filter bypasses:** servers that reject an unknown id but accept any *well-formed* one (generate-on-first-use); ids accepted in lowercase/uppercase variants or with trailing junk; the server regenerates on login but only if a cookie exists, so send none first and plant the value via a second, unauthenticated, endpoint that "adopts" an id (SSO callback, `?sid=`).
- **Old and legacy auth routes:** `/login.php`, `/api/v1/login`, `/mobile/auth`, SAML ACS and magic-link verify skip the new rotation logic added to the main form.

## Proof standard

- **Invalidation:** two jars, timestamps and request/response pairs: login A and B, change password (or logout/enable MFA) in A, call an authenticated endpoint in B that returns the victim's data or changes state. Include the **old token still working N minutes later**. For refresh-token claims show R1 reuse after rotation or after password reset.
- **Fixation:** the pre-login value, the post-login value (identical), and the second jar making an authenticated call with it. Say how the value reaches the victim (which primitive: subdomain XSS, CRLF, URL param) and show that primitive working, otherwise the report is theoretical.
- **Tossing:** `document.cookie` write from sibling, browser sends both cookies, server uses the attacker's. Show the request with both `Cookie` entries and ordering.
- **Leakage:** the actual leaked value in a Referer/log line and proof it is still a valid session (replayed in a clean jar).
- State the attacker prerequisite and the clock (idle/absolute lifetime), as triage decides on both.

## Triage reality

- Rejected or informative on most programs: "session not invalidated after logout" with no theft path (WakaTime #244875, #245124, #798812, WordPress #18503, Gratipay #193556, Shopify #3161827 "intended behaviour"), cookie flag nits (no `HttpOnly`/`Secure` on a non-session cookie), `Expires` far in the future alone (Twitter #37822), "session not expired after idle" with no number, back-button caching of non-sensitive pages. Programs often cite "if the attacker has your cookie they already have your account".
- Paid, low to medium ($100-$540): other sessions survive password change/reset/MFA enable (SideFX $300, Airflow CVE $540, Hiro $150 for logout bypass), especially with refresh tokens or API-token minting from the stale session; fixation on a public share or guest room with a concrete write primitive (Nextcloud $100).
- Higher: cookie tossing or fixation with a **working primitive** that ends in account takeover, over-broad `Domain` plus an XSS/takeover on a sibling, predictable/enumerable session IDs (DoD #1150573: session id in a portal URL let one user view any service member's data), a token-minting endpoint that skips authentication (Snapchat #921780: logout endpoint took a `user_id` and issued a session for it, critical), IdP-offboarding gaps in enterprise apps.
- Dups are heavy; check for a documented "session policy" or "log out everywhere" feature (if it exists and works, a missing global logout is not a bug).

## Reference files

Longer material moved out of this file word for word. Load one when you need it, e.g. `references/detection.md`:

- `references/detection.md` — the rest of "Detection: probe -> signal" (the later part of that section).
- `references/exploitation.md` — the rest of "Exploitation and Escalation": Cookie scope, tossing and prefixes; Tokens leaking in transit and at rest; SSO, IdP and app session mismatches; Mobile vs web.
- `references/sandbox_tooling.md` — the full section "Tooling in the sandbox".
- `references/disclosed_report_tells.md` — disclosed-report case write-ups: the full "Tells from disclosed reports" section.
