# webhooks: detection outbound

Reference material for the `webhooks` skill, moved out of SKILL.md unchanged.

## Detection: outbound (SSRF through webhooks) (continued)
| Probe | Signal |
|---|---|
| Number/format variants: `2130706433`, `0x7f000001`, `0177.0.0.1`, `127.1`, `127.0.0.1.nip.io`, `localtest.me`, trailing dot | blocklist bypass (see `ssrf`) |
| Your domain pointing to an internal IP; rebinding hostname such as `A.<public>.1time.127.0.0.1.1time.repeat.rebind.network` | rebinding passed the check-then-fetch gap (Omise dashboard webhook, #1379656) |
| Your server returns `302 Location: http://169.254.169.254/...` or `Location: gopher://host:6379/_...`; also 303/307/308 | redirects followed and not re-validated; POST converted to GET on 302 reaches GET-only internals |
| Scheme variants: `file:///etc/passwd`, `ftp://`, `gopher://`, `dict://`, `ldap://`, `jar:` | non-HTTP protocol support |
| Header/secret fields with CRLF: `X-A: b%0d%0a...`, `secret=abc%0d%0aPING` | request splitting or injected protocol lines to Redis/Memcached/SMTP (GitLab hook secret to Redis, #299473) |
| Port variants (`:22`, `:6379`, `:9200`, `:2375`, `:10250`) with a timeout | open vs closed timing differences in the delivery status |
| `User-Agent`, headers and body in your hits | internal header leaks, signing secret behaviour, a stable egress IP that explains an IP allowlist elsewhere |

For blind targets, the delivery log, "test webhook" result, email on failure, retry counters, `x-response-time`, and error classes (`ECONNREFUSED` vs `ETIMEDOUT` vs `TLS error`) form the oracle. Without any channel back, outbound webhook SSRF is typically triaged low; with a body or distinguishing error it is high.
