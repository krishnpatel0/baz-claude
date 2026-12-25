# session_management: disclosed report tells

Reference material for the `session_management` skill, moved out of SKILL.md unchanged.

## Tells from disclosed reports

- **Sessions kept alive through credential changes:** old sessions survive password change (Omise #514577, UPchieve #1295187, DoD #1069392, RelateIQ #10186, Uzbey #17252), reset (Gener8 #917213 refresh tokens, Airflow CVE-2023-40273 $540), MFA enable (Grammarly #667739, SideFX #2234736 $300), and pending-MFA logins survive password change (Moneybird #743518). HackerOne's own GraphQL session could still change the password after a password change (#283847).
- **Logout does not kill the server session:** WakaTime (#244875, #245124, #798812), WordPress.com (#18503), Shopify themes (#3161827, closed as intended). A back-button variant (Hiro #3062299, $150). Chat widgets (Intercom) retained identity after logout (Legal Robot #249798).
- **Same ID before and after login:** JSESSIONID and XSRF token unchanged (RelateIQ #2421), cookie importable into a clean browser (Acronis #1486341, ReddAPI #6504).
- **Pre-auth shared sessions:** password-protected Nextcloud public download (#237184) and Talk room (#1181962, $100): the cookie was provisioned before the password and never replaced.
- **Fixation via a cookie primitive on a related host:** XSS on `*.shopifycloud.com` writing `_flow_session` with `domain=.shopifycloud.com`, then victim SSO login (Shopify #423136); CRLF injection setting `Set-Cookie ... domain=.target` on DoD, ownCloud docs (#154275), MariaDB downloads (#490997), Khan Academy (#13314). Treat any CRLF/header injection as a cookie-write primitive.
- **Cookie-jar/parsing library bugs that spoof prefixes or scopes:** Rack decoded cookie names so `__%48ost-` forged `__Host-` (Rails #895727); Ruby `CGI::Cookie.parse` same (#1464396, $2,000); curl cookie injection from HTTP (#1560324), trailing-dot TLD (#1565615), `.co.uk` without libpsl (#3475472).
- **Cookie tossing in the wild:** unauthenticated go-httpbin on `*.aws.dev` honoured `Domain=aws.dev` on `/cookies/set` (AWS VDP #3966599). Hunt for httpbin, request-echo, `/set-cookie`, language/theme-setting and redirect endpoints on sibling hosts that accept a `domain` parameter.
- **Remember-me and long-lived tokens:** Twitter `auth_token` with a ~10-year expiry (#37822); Shopify created a remember token with the box unchecked and the token re-minted an admin session cookie (#105991, $500).
- **Token-minting endpoints that skip authentication:** Snapchat `/scauth/otp/droid/logout` accepted a victim `user_id` and returned a login for it (#921780); WakaTime accepted a replayed captured login response during a failed login (#3120790, high but no bounty), a client-trusted-response pattern worth testing wherever the client decides whether login succeeded.
- **Predictable or enumerable sessions:** a DoD portal showed any service member's PII by typing another member's session id (#1150573); cookie in URL on ownCloud apps (#83667); token in URL (Sifchain #1197078, none).
- **Sessions on the endpoint side:** CLI/IDE tools writing OAuth/refresh tokens `0644` (AWS Kiro #3630605); WebAuthn credentials surviving user deletion so a recycled user id inherits an old key (Nextcloud #1202590); see `webauthn_passkeys`.
- **Old unauthenticated login-ish endpoints:** `otp/login`, `/oauth/token` ROPC and SSO ACS often skip hooks (email verification, device check, rotation). Test every endpoint that returns a session.
- **What programs closed:** no-bounty logout and expiry reports almost always cite "requires prior compromise"; the same bug with an attacker story (subdomain write primitive, refresh token outliving password reset, public-share fixation, URL-borne token leaking Referer to a third party) was accepted.
