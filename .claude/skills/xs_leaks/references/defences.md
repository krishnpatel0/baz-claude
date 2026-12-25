# xs_leaks: defences

Reference material for the `xs_leaks` skill, moved out of SKILL.md unchanged.

## Defences and how to tell whether a leak is exploitable or blocked

| Defence | Effect on the leak | How to check quickly |
|---|---|---|
| `SameSite=Strict` | Cookie never sent cross-site, even on top-level navigation. Kills nearly all XS-Leaks from a cross-site attacker origin | `Set-Cookie` header; test from `http://127.0.0.1:8088` (cross-site to the target): does the response differ between states? |
| `SameSite=Lax` (default) | Blocks subresource/iframe cookies, still sends on top-level `GET` navigations (`window.open`, links) | repeat the oracle using `window.open` only |
| `SameSite=None; Secure` | Fully exposed (third-party cookie phase-out depends on the browser) | no protection |
| `Cross-Origin-Opener-Policy: same-origin` (on the victim page) | popup reference severed: `w.length`, `w.closed`-based oracles, `history.length` via the popup stop working | `w.length` returns `0`/throws, `w.opener===null` |
| COEP / CORP / CORS | CORP `same-origin`/`same-site` blocks cross-origin subresource loads; COEP blocks embedding of resources lacking CORP/CORS | `onerror` always fires regardless of state → blocked |
| `X-Frame-Options`/CSP `frame-ancestors` | Stops iframe-based oracles on that page, but if only the **error** state lacks the header, the framing difference is itself the oracle | compare frame load on each state |
| Fetch Metadata (`Sec-Fetch-Site`, `-Mode`, `-Dest`) resource isolation | Server rejects cross-site requests that are not navigations | request with `Sec-Fetch-Site: cross-site` via `proxy_replay` returns 403 for every state → blocked; only `navigate` requests remain |
| Identical responses for both states (constant status, size, frame count, timing) | Closes the oracle | diff in step 0 shows no difference |
| `Cache-Control: no-store`, `Vary: Cookie` | Stops cache probing / cache leakage | headers |
| Cache partitioning (browser default) | Cross-site cache probing dead | only same-site attackers |
| CSRF tokens in GETs, POST-only search | Stops GET-based search oracles (can't navigate a cross-site POST with cookies under Lax) | does `GET` search work? |

Exploitable = oracle works in current Chrome/Firefox for the victim's real
cookie configuration, separates two **authenticated** states, and carries a
secret that matters. Blocked = any row above makes the states identical from
the attacker origin; say which defence and stop.
