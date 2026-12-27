---
name: http_request_smuggling
description: "HTTP request smuggling testing covering CL.TE, TE.CL, H2.CL, H2.TE, and HTTP/2 desync techniques with practical detection and exploitation methodology"
---

# HTTP Request Smuggling

HTTP request smuggling (HRS) exploits disagreements between a front-end proxy and a back-end server about where one HTTP request ends and the next begins. When the two systems parse `Content-Length` and `Transfer-Encoding` headers differently, an attacker can prefix a hidden request to the back-end's socket, which is then prepended to the next legitimate user's request. The impact ranges from bypassing front-end security controls to full cross-user session hijacking.

## Attack Surface

**Infrastructure Topologies**
- CDN or load balancer in front of origin server (Cloudflare, Nginx, HAProxy, AWS ALB)
- Reverse proxy chains (Nginx → Gunicorn, HAProxy → Node.js, Varnish → Apache)
- API gateways forwarding to microservices
- HTTP/2 front-end to HTTP/1.1 back-end translation (H2.CL / H2.TE)
- Tunneling servers or WAFs that terminate and re-forward requests

**HTTP Versions in Play**
- HTTP/1.1: CL.TE and TE.CL classic smuggling
- HTTP/2: H2.CL (downgrade injects Content-Length) and H2.TE (injects Transfer-Encoding)
- HTTP/3: emerging QUIC-based desync (less common, research-stage)

**Parser Differentials**
- Treatment of duplicate `Content-Length` headers
- Handling of `Transfer-Encoding: chunked` when `Content-Length` is also present
- Chunk size obfuscation via whitespace, tab, case, or invalid extensions

## High-Value Targets

- Front-end security controls (authentication bypass via desync)
- Endpoints shared by many users (high-traffic APIs, chat, feeds)
- Request capture endpoints (search, logging, analytics)
- Session-sensitive endpoints (auth callbacks, account settings)
- Internal admin interfaces proxied through the same connection pool

## Core Concepts

### CL.TE — Front-end uses Content-Length, Back-end uses Transfer-Encoding

Front-end reads `Content-Length: X` bytes and forwards. Back-end reads until the `0\r\n\r\n` chunk terminator. Attacker appends a hidden request after the `0` terminator that the front-end considers part of the same body but the back-end treats as a new request.

```http
POST / HTTP/1.1
Host: target.com
Content-Length: 6
Transfer-Encoding: chunked

0

G
```
The `G` is left in the back-end's socket buffer and prepended to the next request.

### TE.CL — Front-end uses Transfer-Encoding, Back-end uses Content-Length

Front-end reads chunked body to completion. Back-end reads only `Content-Length` bytes, leaving the remainder on the socket.

```http
POST / HTTP/1.1
Host: target.com
Content-Type: application/x-www-form-urlencoded
Content-Length: 3
Transfer-Encoding: chunked

8
SMUGGLED
0


```

### H2.CL — HTTP/2 Front-end Downgrades to HTTP/1.1, Injects Content-Length

HTTP/2 has no `Content-Length` vs `TE` ambiguity in its own framing. But when the front-end downgrades to HTTP/1.1 for the back-end, an attacker can inject a `content-length` header in the HTTP/2 request that conflicts with the actual body length. Note: `content-length` is a regular HTTP/2 header — pseudo-headers are exclusively `:method`, `:path`, `:authority`, and `:scheme`:
```
:method POST
:path /
:authority target.com
content-type application/x-www-form-urlencoded
content-length: 0

SMUGGLED_PREFIX
```

## Key Vulnerabilities

### Front-End Security Control Bypass

A front-end proxy enforces authentication or IP restriction by checking request headers and blocking or allowing based on rules. If a smuggled prefix bypasses the front-end (because it's buried in a prior request's body from the front-end's view), the back-end processes it without the security check.

**PoC structure (CL.TE):**
```http
POST /not-restricted HTTP/1.1
Host: target.com
Content-Length: 99
Transfer-Encoding: chunked

0

GET /admin HTTP/1.1
Host: target.com
X-Forwarded-Host: target.com
Content-Length: 10

x=1
```
The `GET /admin` is seen by the back-end as a new request from the trusted proxy. `Content-Length` must equal the bytes sent exactly (CRLF line ends, no newline after `x=1`): recount after every edit.

### Cross-User Request Capture

Poison the back-end socket with a partial request prefix that captures the next victim user's request (including their cookies, tokens, request body) into the response of a controlled endpoint (search, comment submission).

On a live target only your own second account's request may fill this: send it yourself right after, and do not fire it when others share the connection pool more than your follow-up can beat.

**PoC structure (CL.TE capture):**
```http
POST /search HTTP/1.1
Host: target.com
Content-Length: 120
Transfer-Encoding: chunked

0

POST /search HTTP/1.1
Host: target.com
Content-Type: application/x-www-form-urlencoded
Content-Length: 100

q=
```
`Content-Length: 100` in the smuggled prefix is longer than the actual smuggled body, so the back-end waits for 100 bytes — which it sources from the *next* user's request. The `/search` endpoint reflects the query, capturing headers and body of the subsequent request.

### Response Queue Poisoning

On pipelined connections, cause a misaligned response to be delivered to the wrong user (HTTP/1.1 response queue poisoning). Used to deliver attacker-controlled content or steal another user's response.

### Request Reflection / Cache Poisoning Chain

Smuggle a prefix that hits a cacheable endpoint with an injected `Host` header. If the cache stores the response keyed only on URL, the poisoned response is served to all users requesting that URL.

### WebSocket Handshake Hijacking

If the proxy performs WebSocket upgrade, a smuggled `Upgrade` request can hijack an existing WebSocket connection from a subsequent user.

## Detection Techniques

### Timing-Based Detection

**CL.TE:** Send a request where `Content-Length` is complete but `Transfer-Encoding` body is missing the `0\r\n\r\n` terminator. A CL.TE-vulnerable back-end waits for the terminator, causing a timeout.

```http
POST / HTTP/1.1
Host: target.com
Transfer-Encoding: chunked
Content-Length: 6

3
abc
X
```
If response is delayed 10–30 seconds, CL.TE desync likely.

**TE.CL:** Send `Content-Length: 6` with body `0\r\n\r\nX`. A chunked front-end forwards only up to the `0` chunk, so a back-end using `Content-Length` waits for the sixth byte and times out. (A `Content-Length` larger than everything you send makes any server wait, which proves nothing.) Run the CL.TE probe first: on a CL.TE target this TE.CL probe leaves `X` on the back-end socket.

### Differential Response Detection

Send two requests in sequence. If the second request receives an unexpected response (error, redirect, wrong content), the first may have poisoned the socket. Use a unique string in the smuggled prefix to confirm.


## Transfer-Encoding Obfuscation

To force TE disagreement:
```
Transfer-Encoding: xchunked
Transfer-Encoding : chunked       # space before colon
Transfer-Encoding:<TAB>chunked    # real tab byte
 Transfer-Encoding: chunked       # leading space before the name
X: X<CRLF>Transfer-Encoding: chunked # header injection — inject actual CRLF bytes at <CRLF>, not the literal string \r\n
Transfer-Encoding: chunked<CRLF>Transfer-Encoding: x  # TE twice — inject actual CRLF bytes at <CRLF>
```

## HTTP/2-Specific Detection

- Send HTTP/2 requests with an injected `content-length` regular header that differs from the actual body length
- Inject `transfer-encoding: chunked` in HTTP/2 headers (spec-forbidden but sometimes passed through)
- Use HTTP/2 header injection: inject newlines in header values if the front-end passes them to HTTP/1.1 back-end unescaped
- Observe whether the HTTP/2 connection ID corresponds to a persistent HTTP/1.1 connection to the back-end (connection reuse amplifies impact)

## Testing Methodology

1. **Map the proxy chain** — identify front-end (CDN, load balancer, WAF) and back-end (app server)
2. **Probe CL.TE** — send a timing probe with mismatched chunked terminator; observe delay
3. **Probe TE.CL** — only if CL.TE was negative: `Content-Length: 6`, body `0\r\n\r\nX`
4. **Obfuscate TE header** — try each obfuscation variant (tab, extra space, duplicate, non-standard value)
5. **Confirm with differential response** — send two rapid identical requests; if second gets an unexpected response, socket is poisoned
6. **Attempt bypass exploit** — craft a smuggled `GET /admin` or restricted endpoint and observe if back-end accepts it
7. **Capture (own traffic only)** — poison with a partial POST to a reflective endpoint, then immediately send your *second account's* request on the same path so it fills the buffer; never leave a capture prefix waiting for real users
8. **Test H2.CL/H2.TE** — repeat the same probes over HTTP/2 connections if the target supports HTTP/2

### Three or more servers

CDN → load balancer or ingress → app is common, and each neighbouring pair can disagree on its own. A clean result from the CDN says nothing about the pair behind it.

- **Count them.** Compare `Server`, `Via` and `X-*` headers and the error page for a bad path, a bad `Host`, an oversized header and an oversized URL: each style of error is a different server. `OPTIONS` with `Max-Forwards: 0, 1, 2` can make them answer in turn.
- **Aim at the pair.** A probe only reaches as far as its path goes. A cached file stops at the CDN, a redirect often at the balancer, a dynamic uncached path reaches the app. Run the same probe on one path of each kind.
- **Get past the first server.** If it rewrites `Transfer-Encoding`, the inner pair never sees your variant. Use the ones it forwards untouched, or HTTP/2 downgrade. When it normalises everything, stop working on that pair.
- **Connection state** is a relative of this: some proxies check or route only the first request on a connection. Send an allowed `Host` first, then the internal one on the same connection, and compare with the internal one alone.

## False Positives

- General network latency or server-side processing delays unrelated to smuggling
- Server consistently close connection after first request (no connection reuse, no socket sharing)
- HTTP/2 with full end-to-end HTTP/2 to back-end (no HTTP/1.1 downgrade, no desync surface)
- WAF or proxy that normalizes TE/CL headers before forwarding (removes the ambiguity)

## Pro Tips

1. Use Burp Suite's HTTP Request Smuggler extension as a rapid scanner, but always confirm manually — false positives are common
2. When plain CL.TE/TE.CL fail, work through the TE obfuscations one at a time
3. Keep smuggled prefixes short during detection; use the minimal body to confirm desync before attempting capture attacks
4. H2.CL is the most impactful modern variant — many CDNs translate HTTP/2 to HTTP/1.1 and derive `Content-Length` from the `content-length` regular header sent in the HTTP/2 request (not a pseudo-header — inject it as a normal header field)
5. In capture attacks, set `Content-Length` in the smuggled prefix larger than your partial body by 50–100 bytes to catch a full auth header from the next user
6. Every desync probe can hit a real user's request on a shared back-end connection: keep probes few, prefixes harmless (`GET /404-baz-<token>`), and capture attempts limited to your own accounts
7. `curl`/`requests` normalise framing; send raw bytes over a TLS socket (script in `http2_desync`) and HTTP/2 frames with the `h2` library
8. If timing probes are inconsistent, pipeline two requests over the same connection and look for unexpected response swapping; a swap that happens only on your own reused connection can be ordinary pipelining, so repeat on a fresh connection

## Probe → signal (quick)

Run detection with timing first; never send attack payloads that capture
others' requests until a harmless differential is confirmed.

| Probe | Vulnerable signal |
|---|---|
| CL.TE timing: `Content-Length` covers a partial chunk, `Transfer-Encoding: chunked` | ~10 s delay on the probe vs instant on control |
| TE.CL timing (after CL.TE is negative): `Content-Length: 6`, body `0\r\n\r\nX` | delay |
| `smuggler -u https://target/ -m POST` (installed; one method per run) | reports a likely desync type |
| Differential (your own two requests on one connection): smuggle `GET /404-marker` prefix, follow with a normal request | the follow-up gets the 404-marker response |
| TE obfuscation: `Transfer-Encoding : chunked`, `Transfer-Encoding: xchunked`, tab, duplicate TE headers, `\n` vs `\r\n` | one hop honours, the other ignores |
| HTTP/2 downgrade: `content-length` in H2, CRLF in H2 header values, `transfer-encoding` in H2 | H2.CL / H2.TE desync (`http2_desync`) |
| Client-side desync / pause-based (Apache, older Node) | browser-powered desync (Kettle's research) |

## Real-world patterns

`search_reports(query="request smuggling", bug_class="request_smuggling")`:

- Slack #737140 — mass account takeover by stealing session cookies through smuggling.
- Zomato #771666 — bulk theft of `X-Access-Token` via smuggling.
- data.gov #726773 — request smuggling on labs.data.gov.
- Node.js #922597, #735748 — parser-level smuggling bugs; Apache #1667974 — pause-based desync.

### From the disclosed-report library

Patterns the highest-paid public reports in this class share (query `search_reports` for the full write-ups):

- **Trailer sections.** Chunked trailers without a colon or over a size limit desynchronise some servers (Tomcat CVEs).
- **Client-side desync.** Servers that ignore `Content-Length` on certain POST endpoints let a browser poison its own connection — exploitable from a web page, no proxy needed.
- **Duplicate `Transfer-Encoding`.** TE.TE with one obfuscated header.
- Detect with timing (a request that hangs until the back end times out) before any poisoning, and keep probes on your own connection.

## Proof standard

- Timing table (control vs probe, 3 runs) and a **self-contained** differential: both requests yours, the second response showing the smuggled prefix's effect.
- Impact demo only against your own second session (e.g. capture your own victim request into a stored field) and only with program permission.
- The exact raw bytes sent, a unique marker in the smuggled prefix, and for an ACL bypass the direct 403 next to the smuggled 200.

## Triage reality

- Rejected: scanner output without a differential, timing-only results on noisy endpoints.
- Critical: capturing other users' requests/cookies, cache poisoning via desync, bypassing front-end access controls.

## Reference files

Longer material moved out of this file word for word. Load one when you need it, e.g. `references/core_concepts.md`:

- `references/core_concepts.md` — the rest of "Core Concepts": H2.TE — HTTP/2 Injects Transfer-Encoding Header; CL.0, 0.CL, and Double Desync.
- `references/disclosed_report_tells.md` — disclosed-report case write-ups: the full "Tells from disclosed reports" section.
