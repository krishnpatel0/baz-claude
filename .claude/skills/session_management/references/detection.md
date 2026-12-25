# session_management: detection

Reference material for the `session_management` skill, moved out of SKILL.md unchanged.

## Detection: probe -> signal (continued)
| Probe | Vulnerable signal |
|---|---|
| **Email/phone change, role change, user disabled/deleted/removed from org** | session/token keeps old privileges; deleted user's token still works; removed team member still reads data |
| **Concurrent sessions.** Log in 20 times, list the sessions page | no cap and no device list, or the list lacks a per-session revoke; revoking in the list does not actually kill the token |
| **Refresh rotation.** Use refresh token R1 -> get R2. Replay R1 | R1 works again = no rotation. If R1 gives a *new* chain, no reuse detection. Correct behaviour: R1 replay revokes the whole family (including R2) |
| **Refresh token binding.** Use a refresh token from a different IP/UA/device/client_id | accepted. Also: refresh token usable with a different `client_id`, or issued for a public client without PKCE-less constraint |
| **Access token after revoke.** Revoke the session, call the API with the access token before its `exp` | still valid until expiry; note the lifetime (15 min is fine, 30 days is not) |
| **Absolute timeout.** Keep using a session with periodic requests for the claimed max lifetime | sliding expiry with no absolute cap; cookie `Expires` years ahead (Twitter "remember me" #37822: auth_token valid ~10 years, no bounty) |
| **Cookie replay across hosts.** Send the prod session cookie to staging/api/admin hosts under the same domain, and vice versa | accepted = shared signing key; staging account takeover pivots to prod |
| **Token in URL.** Search proxy history for the session value outside `Cookie`/`Authorization` | in query/path (`?sid=`, `;jsessionid=`, magic-link, SSE/WebSocket URLs, export links); then check `Referer`, access logs, analytics, third-party scripts |
| **Predictability.** Collect 20+ ids (curl loop against the login page) | sequential, timestamp, short, `md5(user+time)`, base64 of `user:ts`. See `insecure_randomness` |
| **Session puzzling.** Start flow X (reset for victim, MFA step, SSO callback) in jar A, then call a post-login-only endpoint | the shared session variable (`user_id`, `email`, `mfa_ok`, `reset_user`) set by flow X satisfies a different flow's check |

Use `browser_exec` with `js("fetch('/api/me',{credentials:'include'}).then(r=>r.status)")` as a cheap "am I authenticated" oracle from any tab/jar.
