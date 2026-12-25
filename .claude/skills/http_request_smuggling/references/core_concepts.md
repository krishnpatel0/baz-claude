# http_request_smuggling: core concepts

Reference material for the `http_request_smuggling` skill, moved out of SKILL.md unchanged.

## Core Concepts (continued)
### H2.TE — HTTP/2 Injects Transfer-Encoding Header

Inject `transfer-encoding: chunked` in HTTP/2 headers (which the HTTP/2 spec forbids, but some front-ends pass through). Back-end receives both headers, may prefer TE over CL.

```
:method POST
:path /
transfer-encoding: chunked

0

SMUGGLED
```

### CL.0, 0.CL, and Double Desync

In CL.0, the front end honors `Content-Length` while the back end ignores the body; in 0.CL the front end ignores it while the back end expects it. The latter commonly deadlocks until an early-response gadget responds without consuming the body and keeps the connection open. Test redirects and early errors for that specific connection behavior. A subsequent controlled request can expose the boundary shift; two successive desyncs can convert 0.CL into CL.0. A lone timeout or 400 does not establish that chain.

Include `Expect: 100-continue` handling and interim/final response sequencing in differential tests. Calculate offsets from what the back end receives, including proxy-added headers. Use controlled follow-up requests to establish which bytes are consumed and which response belongs to each request ([HTTP/1.1 must die](https://portswigger.net/research/http1-must-die), [0.CL walkthrough](https://portswigger.net/blog/http-1-1-must-die-conquering-the-0-cl-challenge)).

Additional desync variants:

- **TE.0**: front end honours `Transfer-Encoding: chunked`, back end ignores it (length 0). Probe (Burp, disable auto Content-Length): `OPTIONS / HTTP/1.1` + `Transfer-Encoding: chunked`, body `50\r\nGET http://COLLAB/ HTTP/1.1\r\nx: X\r\n0\r\n\r\n\r\n` (hex size, two blank lines). Only OPTIONS worked on Google Cloud LB (`Via: 1.1 google`, IAP "Invalid IAP credentials: empty token"), which spoke HTTP/1.1 upstream. Impact: redirect users, steal tokens, bypass IAP ($8.5k). (src: te0-google-cloud-load-balancer-smuggling)
- **Expect desync**: vanilla `Expect: 100-continue` → 0.CL (T-Mobile $12k) or CL.0 (Netlify); obfuscated `Expect: y 100-continue` → 0.CL (GitLab) / CL.0 (Akamai CVE-2025-32094, 74 bounties). The 100-Continue exchange yields a second header block that bypasses front-end header scrubbing. IIS early-response gadget for 0.CL: reserved device names `/con`, `/nul`. If GET bodies are rejected switch to OPTIONS. Scan with HTTP Request Smuggler v3 header-obfuscation permutations (V-H → CL.0, H-V → 0.CL/CL.TE). (src: http1-must-die-0cl-expect-desync)
- **Trailer merge**: put a forbidden header (X-Forwarded-For, Host, Content-Length) in chunked trailers, `0\r\nx-forwarded-for: 127.0.0.1\r\n\r\n`, after the proxy ACL check; back ends that merge trailers into headers (fasthttp, lighttpd CVE-2025-12642, http4s, eventlet, cpp-httplib) honour it. A colon-less trailer line can hide a second request. (src: trailer-merge-header-smuggling-acl-bypass)
- **Header injection → response queue poisoning**: CRLF in a value sent upstream, `...%20HTTP/1.1%0d%0aHost:%20T%0d%0aConnection:%20keep-alive%0d%0a%0d%0a`, then a second request ($12.5k). (src: header-injection-to-response-queue-poisoning)
