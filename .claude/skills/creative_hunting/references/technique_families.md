# creative_hunting: technique families

Reference material for the `creative_hunting` skill, moved out of SKILL.md unchanged.

## Technique families (continued)
### 4. Concurrency
Check-then-act without a lock means limit overruns, double spends, duplicate redemptions and verify-while-changing identity races.

```python
# single-packet attack over HTTP/2: N requests released in one TCP packet
import asyncio, httpx
async def burst(n=20):
    async with httpx.AsyncClient(http2=True, headers={"Authorization": "Bearer A"}) as c:
        reqs = [c.build_request("POST", "https://app.example.com/api/redeem", json={"code": "GIFT"}) for _ in range(n)]
        rs = await asyncio.gather(*(c.send(r) for r in reqs))
        print([r.status_code for r in rs])
asyncio.run(burst())
```

The script above uses the installed `httpx` with `h2`. For tighter windows, `pip install h2spacex` gives a true single-packet attack over HTTP/2, with last-byte sync for HTTP/1.1. Turbo Intruder is a Burp extension and is not in this sandbox. Race different endpoints against each other too, not only the same one (confirm email and change email; apply coupon and checkout; accept invite and remove member). Widen the window by making the slow part slower (large payload, many items).

### 5. Type confusion and value edges
Send what the schema doesn't expect, one field at a time:

- **Types:** `[]`, `{}`, `null`, `true`, `0`, `"0"`, `"1e3"`, `[1,2]`, `{"$gt":""}`, an array where a scalar goes (`email[]=a&email[]=b`).
- **Numbers:** `-1`, `0`, `-0`, `0.0000001`, `1e-9`, `2147483648`, `9223372036854775808`, `NaN`, `Infinity`, very many decimals. Watch money rounding: pay 0.004 three times.
- **Strings:** empty, very long (truncation collisions at column limits: `admin` followed by spaces, then extra characters), unicode, `\r\n` (header and email injection), `%00`.
- **Ids:** other users', your own deleted ones, ids from another tenant, UUIDs of a different object type, `0`, `-1`, `*`, `%`.

### 6. Hidden surface from the client
The client usually ships more than the UI shows.

- Pull every JS chunk and source map (`*.js.map`). Grep routes (`/api/`, `fetch(`, `axios`, `graphql`), operation names, feature flags (`isEnabled(`, `flags.`, `beta`), roles (`isAdmin`, `can(`), hardcoded keys, internal hostnames and environment names.
- Call admin or beta endpoints with a normal session. Flip feature flags client-side (localStorage, query parameters, headers seen in code) to reach unreleased features. Unreleased features are the least reviewed code in the company.
- Mobile apps (APK) often hit older or broader APIs with weaker checks. Their endpoints are in the decompiled code.

### 7. Second-order and cross-context
Input stored now, used later by a different component with different assumptions:

- a profile name rendered in the admin panel (blind XSS), in a PDF (SSRF or file read via HTML), in a CSV export, in an email template (HTML or header injection), in logs viewed in a dashboard, or in an LLM prompt (prompt injection);
- a filename used in a later shell or git command, or in a storage path;
- a URL stored now and fetched later by a worker (SSRF from a cron or import job, with fewer protections than the request path).

Plant unique markers (`zz<marker>`, an OOB callback domain) in every field you control, then watch where they surface.

### 8. Trust in internal headers and hops
Services behind a gateway often trust headers the gateway is supposed to set:

- `X-Forwarded-For`, `X-Real-IP`, `True-Client-IP`, `X-Client-IP` (IP allow-lists, rate limits);
- `X-Forwarded-Host`, `X-Host`, `Forwarded` (link generation, routing);
- `X-Original-URL`, `X-Rewrite-URL` (path-based auth bypass);
- `X-User-Id`, `X-User`, `X-Auth-User`, `X-Tenant-Id`, `X-Internal`, `X-Debug` (look in JS and error messages for header names).

Send them and see whether the response changes.

### 9. Cache layers
Find the cache key (which parts of the URL and which headers), then:

- **Deception:** an authenticated page plus a static-looking suffix (`/account/settings/x.css`, `/account;x.js`, `/account%2fx.png`, `/account/.css`). Fetch it logged-out and check whether it serves your data.
- **Poisoning:** unkeyed headers (`X-Forwarded-Host`, `X-Forwarded-Scheme`, `X-Original-URL`) changing the response, fat GET bodies, parameter cloaking (`?a=1;b=2`), normalisation differences (`\` vs `/`, encoded characters). Use a cache-buster query on your own tests so you never poison real users.

### 10. Failure paths, time and locale
- **Fail-open:** what does the app do when a dependency fails? Force errors (huge input, invalid encoding, timeouts via slow external URLs) and see whether the check is skipped.
- **Expiry and time:** tokens checked against the wrong clock or column, time zones (a trial extended by changing the zone), DST, leap days, negative durations.
- **Locale:** different validation per language or region (`Accept-Language`, `?lang=`); currency conversion rounding between currencies.
