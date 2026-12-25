---
name: oauth
description: "OAuth 2.0 and OIDC flow security testing covering redirect manipulation, token leakage, PKCE bypass, and client misconfiguration"
---

# OAuth 2.0 / OIDC

OAuth and OIDC failures often enable account takeover, token theft, and cross-client token confusion. Treat every redirect, client identifier, and token exchange as an authorization boundary — not a convenience layer.

## Attack Surface

**Flows**
- Authorization code (with/without PKCE)
- Implicit (legacy), hybrid, device authorization, client credentials
- Refresh token rotation, token introspection, revocation

**Endpoints**
- `/authorize`, `/token`, `/userinfo`, `/introspect`, `/revoke`, `/logout`
- `/.well-known/openid-configuration`, `/jwks.json`
- Dynamic client registration (if enabled)

**Token Types**
- Authorization codes, access tokens, refresh tokens, ID tokens
- Opaque vs JWT formats; reference tokens vs self-contained JWTs

**Client Types**
- Public clients (SPAs, mobile) vs confidential (server-side)
- Multiple redirect URIs, wildcard/pattern matching, custom URI schemes

## Reconnaissance

**Discovery**
```
GET /.well-known/openid-configuration
GET /oauth2/.well-known/openid-configuration
GET /.well-known/oauth-authorization-server
```

Extract: `authorization_endpoint`, `token_endpoint`, `registration_endpoint`, supported `response_types`, `code_challenge_methods_supported`, `grant_types_supported`.

**Client Enumeration**
- Inspect JS bundles, mobile APK/IPA configs, GitHub repos for `client_id`, redirect URIs, scopes
- Check error messages for client validation hints ("invalid redirect_uri", "unregistered client")

## Key Vulnerabilities

### Redirect URI Manipulation

**Open Redirect Chains**
- Register or guess permissive redirect patterns: `https://app.com/callback`, path-prefix only, subdomain wildcards
- Test: append paths, fragments, query injection, `@` tricks, encoded slashes, backslash variants

```
https://app.com/callback.evil.com
https://app.com/callback%2f..%2f@evil.com
https://app.com/callback?next=https://evil.com
com.app://callback  (mobile custom scheme)
```

**Redirect URI Validation Bypasses**
- Trailing slash, case, port, scheme downgrade (`http` vs `https`)
- Path normalization differentials between IdP validator and consuming app
- `redirect_uri` parameter pollution (first vs last wins)
- Wildcard subdomain acceptance: `*.app.com` → register `attacker.app.com` or find dangling subdomain

### Authorization Code Issues

**Code Leakage**
- Codes in URL fragments, Referer headers, browser history, server logs, analytics
- Code replay before expiry; missing one-time-use enforcement
- Code sent to wrong redirect_uri if binding is weak

**Code Injection / Mix-Up**
- Attacker initiates flow, victim completes login, code delivered to attacker's redirect
- Mix-up attack: swap `client_id` between authorize and token steps
- Missing `redirect_uri` binding at token endpoint

### State and Nonce

- Missing, predictable, or reusable `state` → test CSRF on OAuth login (session fixation, account linking); RFC 9700 also permits correctly bound PKCE, or OIDC `nonce`, to provide CSRF protection, so establish whether that protection survives a cross-session callback
- Missing `nonce` in OIDC → ID token injection/replay
- `state` not bound to client session or PKCE verifier

### PKCE Bypass

- `code_challenge_method` downgrade: accept `plain` instead of `S256`
- Missing PKCE requirement on public clients
- `code_verifier` not validated or compared case-insensitively with weak matching
- Authorization code issued without challenge, token endpoint accepts any verifier

### Client Authentication

**Public Client Abuse**
- Token endpoint accepts requests without `client_secret` for confidential clients
- `client_id` only authentication on token/introspection endpoints
- Dynamic registration with attacker-controlled redirect URIs

**Secret Leakage**
- Hardcoded secrets in mobile apps, SPAs, or public repos
- `client_secret` accepted in query string or logged in access logs

### Scope and Token Issues

- Scope escalation: request `admin`/`offline_access`/`openid profile email` beyond app need; server grants all requested scopes
- Public-client refresh tokens neither sender-constrained nor rotated with reuse detection → persistent access; a non-rotating token bound to the client's key is permitted by RFC 9700, so test replay without that key
- Access token accepted across services (missing audience/resource binding)
- Token introspection returns `active:true` without proper auth on introspection endpoint

### OpenID Connect Specific

- ID token accepted as access token at resource servers (token confusion)
- `acr`, `amr`, `auth_time` not validated for step-up requirements
- Userinfo endpoint returns PII without matching access token scope
- `sub` collision across issuers if `iss` not validated

### OAuth Security BCP (RFC 9700)

Authorization servers must support PKCE, public clients must use it, and confidential clients are also recommended to use it. Test challenge stripping and verifier injection across both client types. Resource-owner-password grants must not be used; implicit access-token responses are discouraged because tokens can leak or be replayed. For mix-up defenses, bind the selected issuer and endpoints to the authorization transaction; validate an authorization-response `iss` when that defense is used, rather than merely checking the issuer of a later ID token ([RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html)).

## Advanced Techniques

**"Dirty dancing": stealing codes and tokens from non-happy paths**

Most OAuth flows are safe on the happy path. The code or token leaks when the
flow is pushed onto a path the developers never looked at, and a gadget on that
page hands the URL to the attacker:

1. Break the flow on purpose, so the victim lands on a page that still has the
   `code`/`access_token` in its URL but does not consume it:
   - an invalid or attacker-chosen `state` (the client shows an error page);
   - switch `response_type` (`code` → `code id_token` or `token`) so the
     secret moves to the fragment, which the client page does not expect;
   - switch `response_mode` (`query`, `fragment`, `form_post`, `web_message`);
   - an allowed-but-unexpected `redirect_uri` path on the same origin (an
     article page, a 404 page, a help center on the same host).
2. On the landing page, find a gadget that reads `location` and sends it out:
   - a `postMessage` listener or sender that posts `location.href` to any
     origin (`postMessage(..., "*")`), reachable from an attacker page that
     opened the flow with `window.open`;
   - third-party scripts (analytics, chat widgets) that record the full URL;
   - `window.name` or an iframe the attacker page can still read;
   - Referer to an external resource on that page when the code is in the
     query string.
3. Prove with your own two accounts: the attacker page opens the
   authorization URL for the victim's logged-in session at the IdP, receives
   the code/token through the gadget, and the attacker completes login with it.

Silent-login flows (`prompt=none`) make this zero-click when the victim has a
session at the IdP.

**Non-happy-path matrix and SSO gadgets (additions)**

- Run on every flow: `response_type` ∈ {code, token, id_token, `code,id_token`, `id_token,code`} × `response_mode` ∈ {query, fragment, form_post}; missing/invalid `state`; `prompt=none`; `redirect_uri` case change (`/CaLlBaCk`), appended path/params, sibling origin or start page. Non-`code` types may skip the server-side redirect_uri check and move the code to the fragment. Gadgets on landing/error pages: postMessage listeners returning `location.href` (analytics SDKs), sandbox-iframe XSS, storage iframes with an empty allowlist, chat widgets sending `current_url` (Detectify, src: oauth-dirty-dancing-error-page-leak-gadgets).
- App fallback branch that redirects by `Referer`, plus Google `response_type=id_token,code` and `prompt=none`, leaks the code in the fragment (src: oauth-non-happy-path-referer-redirect-ato).
- XSS/self-XSS → ATO: from same-origin script open a popup to the IdP with `prompt=none`. Implicit (`response_type=token`) → read the fragment; code flow without PKCE → read the victim's code and swap it into your own login; SPA+PKCE → use your own verifier and POST to the token endpoint (+`offline_access`). For self-XSS, login-CSRF into the attacker's account first (src: xss-to-oauth-code-theft-sso-gadgets).
- Making the callback fail on purpose (WAF-blocked cookie, oversized header) leaves the one-time `code` in an iframe URL that stays readable same-origin (castilho, Salesforce Commerce; src: salesforce-commerce-waf-gadget-oauth-code-theft).
- Google Identity Services: XSS can re-`initialize({auto_select:true,callback})` + `prompt()` to get a victim JWT (One Tap now runs through FedCM in Chrome, which may show UI; test whether it is still silent); check device-trust cookies are HttpOnly (src: dom-xss-gis-sdk-silent-oauth-2fa-bypass).
- Cookie tossing at linking/callback paths binds the victim's external account to the attacker's app account (GitPod CVE-2024-21583); check the `__Host-` prefix (src: oauth-cookie-tossing-gitpod).

**Referer Leakage**
- Needs a loose `Referrer-Policy`: browsers default to `strict-origin-when-cross-origin`, which sends only the origin cross-site, and fragments are never sent. Check the header on the landing page before claiming it; third-party scripts reading `location.href` are the likelier leak.

**Device Flow Abuse**
- Short `user_code`s with weak rate limits: prove the missing limit with a bounded sample on your own flow, never by guessing other users' codes
- User approves attacker-initiated device login: check whether the approval page names the client, scopes and device, and whether it accepts a prefilled `verification_uri_complete` with one click

**Client ID Metadata Documents and dynamic registration** (common on MCP-style servers)
- `client_id_metadata_document_supported: true` or a `registration_endpoint`: the server takes client details from you. A URL `client_id`, `logo_uri` or `jwks_uri` it fetches is an SSRF probe (interactsh); a client name or logo imitating a first-party app on the consent screen, with your `redirect_uri`, is the impact to show

**Account Linking**
- OAuth login links attacker's IdP identity to victim's local account without re-auth
- After any attacker-controlled link, enumerate every identity consumer (provider sign-in, callback, session/token issuance, recovery, authorization). Prove whether the linked identity authenticates as or controls the victim. A stored profile change is not the impact boundary
- Email collision: same email from different IdP providers

## Testing Methodology

1. **Map flows** — Identify all grant types, clients, and redirect URIs in use
2. **Redirect matrix** — For each client, fuzz redirect_uri validation with encoding and parser tricks
3. **CSRF** — Initiate OAuth without `state`; swap sessions mid-flow
4. **PKCE** — Replay codes with wrong/missing verifier; downgrade challenge method
5. **Token exchange** — Swap codes/tokens between clients; test cross-audience acceptance
6. **Mobile/deep links** — Custom schemes, intent filters, universal links hijacking


## False Positives

- Redirect URI rejected consistently across all bypass attempts
- Public client correctly requires PKCE S256 with strict verifier validation
- `state`/`nonce` enforced and bound; CSRF test fails as expected
- Token audience/issuer correctly validated at resource server
- Custom scheme redirects require app ownership proof (verified Android/iOS app links)

## Tooling

- **`jwt_tool`** (on `PATH`) for ID tokens and JWT access tokens — full flag table in `authentication_jwt`: `jwt_tool <ID_TOKEN>` to decode, `-X a` alg:none, `-X k -pk pub.pem` key confusion, `-I -pc aud -pv <other-client>` audience swap.
- **curl** — drive the authorize → callback → token chain by hand so you control every parameter (`redirect_uri`, `client_id`, `state`, PKCE `code_challenge`/`code_verifier`) and can test the binding/downgrade cases above. Make a PKCE pair with:
  ```bash
  V=$(python3 -c "import secrets;print(secrets.token_urlsafe(48))")
  C=$(printf %s "$V" | openssl dgst -sha256 -binary | base64 | tr '+/' '-_' | tr -d '=')
  ```
- `browser_exec` for the consent step and for capturing where the code lands (the full redirect chain is in `proxy_history`, since the browser's traffic goes through the proxy).

Humans often use Burp's **EsPReSSO** (RUB-NDS) SSO extension for flow visualization; it is GUI-only, so prefer manual `curl` + `jwt_tool` in-sandbox.

## Probe → signal (quick)

| Probe | Vulnerable signal |
|---|---|
| `redirect_uri` variants: other path, subdomain, `https://target.com.attacker.tld`, `https://target.com@attacker.tld`, `..%2f`, IDN homograph, extra query/fragment | code/token delivered to a URL you control |
| `redirect_uri` on an allowlisted host with an open redirect | code leaks via the redirect / Referer |
| Remove or reuse `state` | CSRF on the callback — attacker's account linked to the victim (`csrf`, `account_takeover`) |
| `response_type=token` / `id_token` / `code token` switch | token in the fragment reaches a page that leaks it (Reddit #1567186) |
| PKCE: omit `code_verifier`, use `plain`, reuse a code | code redeemable without the verifier |
| Code reuse / long-lived codes | second redemption works |
| Scope upgrade at token exchange | broader scope than consented |
| Email claim trust: IdP account with unverified email = victim's email | login as victim (`account_takeover` pre-account / linking) |
| Client secret in mobile app/JS | impersonate the client (`secret_validation`) |

## Real-world patterns

`search_reports(query="oauth <issue>")`:

- pixiv #1861974 — stealing authorization codes via `redirect_uri` ($2,000).
- Semrush #861940 — `redirect_uri` bypass with an IDN homograph leaking access tokens.
- X/Periscope #110293 — insufficient OAuth callback validation leading to account takeover.
- GitLab #922456 — email-verification bypass for OAuth grants enabling takeovers on third parties ($3,000); #1148364 — minting an access token for a targeted user ($5,580).
- Reddit #1567186 — one-click account hijack via `response_type` switch.

## Proof standard

- Controls: the exact registered `redirect_uri` works and an unrelated one (`https://attacker.tld`) is rejected, so your variant is what got through. A consent page rendering is not acceptance: finish the flow and see where the browser really lands.
- The crafted authorization URL, the victim (your second account) consenting/clicking once in the browser tool, and the code/token arriving at your listener; then one API call with it showing the victim's identity.
- Name the validation gap (redirect_uri binding, `state`, PKCE, audience) and include the full authorize → callback → token chain.

## Triage reality

- Paid: code/token theft, account linking CSRF, IdP email trust → ATO.
- Rejected: `state` missing on a login-only flow without a demonstrated linking/CSRF impact.

## Tells from disclosed reports
- **Code and token theft:** `redirect_uri` path traversal onto a page you control (pixiv $2k), a subdomain on the allow-list leaking its URL (Hostinger marketing subdomain, 1-click ATO), a Host header changing the redirect destination (Periscope), `response_type`/`response_mode` switching plus a postMessage or XSS leak (Reddit Apple sign-in).
- **Unauthenticated dynamic client registration** with any `redirect_uri` (ReadMe OIDC `/oidc/reg`, critical).
- **Trusted-by-default apps skip consent,** so a group owner can mint tokens for a targeted user (GitLab $5.6k).
- **Integration connect flows** with `state` not bound to the user (HackerOne Slack CSRF).
- **Codes reusable or checked against the wrong expiry column** (Taskcluster, $2k). Races on code exchange.
- **Social tokens from other apps accepted** server-side (Reverb Facebook token, full ATO).
