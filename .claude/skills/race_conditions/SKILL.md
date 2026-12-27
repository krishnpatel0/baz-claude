---
name: race_conditions
description: "Race condition testing for TOCTOU bugs, double-spend, and concurrent state manipulation"
---

# Race Conditions

Concurrency bugs enable duplicate state changes, quota bypass, financial abuse, and privilege errors. Treat every read–modify–write and multi-step workflow as adversarially concurrent.

## Attack Surface

**Read-Modify-Write**
- Sequences without atomicity or proper locking

**Multi-Step Operations**
- Check → reserve → commit with gaps between phases

**Cross-Service Workflows**
- Sagas, async jobs with eventual consistency

**Rate Limits and Quotas**
- Controls implemented at the edge only

## High-Value Targets

- Payments: auth/capture/refund/void; credits/loyalty points; gift cards
- Coupons/discounts: single-use codes, stacking checks, per-user limits
- Quotas/limits: API usage, inventory reservations, seat counts, vote limits
- Auth flows: password reset/OTP consumption, session minting, device trust
- File/object storage: multi-part finalize, version writes, share-link generation
- Background jobs: export/import create/finalize endpoints; job cancellation/approve
- GraphQL mutations and batch operations; WebSocket actions

## Reconnaissance

### Identify Race Windows

- Look for explicit sequences: "check balance then deduct", "verify coupon then apply", "check inventory then purchase"
- Watch for optimistic concurrency markers: ETag/If-Match, version fields, updatedAt checks
- Examine idempotency-key support: scope (path vs principal), TTL, and persistence (cache vs DB)
- Map cross-service steps: when is state written vs published, what retries/compensations exist

### Signals

- Sequential request fails but parallel succeeds
- Duplicate rows, negative counters, over-issuance, or inconsistent aggregates
- Distinct response shapes/timings for simultaneous vs sequential requests
- Audit logs out of order; multiple 2xx for the same intent; missing or duplicate correlation IDs

## Key Vulnerabilities

### Request Synchronization

- HTTP/2 multiplexing for tight concurrency; send many requests on warmed connections
- Last-byte synchronization: hold requests open and release final byte simultaneously
- Connection warming: pre-establish sessions, cookies, and TLS to remove jitter

### Idempotency and Dedup Bypass

- Reuse the same idempotency key across different principals/paths if scope is inadequate
- Hit the endpoint before the idempotency store is written (cache-before-commit windows)
- App-level dedup drops only the response while side effects (emails/credits) still occur

### Atomicity Gaps

- Lost update: read-modify-write increments without atomic DB statements
- Partial two-phase workflows: success committed before validation completes
- Unique checks done outside a unique index/upsert: create duplicates under load

### Cross-Service Races

- Saga/compensation timing gaps: execute compensation without preventing the original success path
- Eventual consistency windows: act in Service B before Service A's write is visible
- Retry storms: duplicate side effects due to at-least-once delivery without idempotent consumers

### Rate Limits and Quotas

- Per-IP or per-connection enforcement: bypass with multiple IPs/sessions
- Counter updates not atomic or sharded inconsistently; send bursts before counters propagate

### Optimistic Concurrency Evasion

- Omit If-Match/ETag where optional; supply stale versions if server ignores them
- Version fields accepted but not validated across all code paths (e.g., GraphQL vs REST)

### Database Isolation

- Exploit READ COMMITTED/REPEATABLE READ anomalies: phantoms, non-serializable sequences
- Upsert races: use unique indexes with proper ON CONFLICT/UPSERT or exploit naive existence checks
- Lock granularity issues: row vs table; application locks held only in-process

### Distributed Locks

- Redis locks without NX/EX or fencing tokens allow multiple winners
- Locks stored in memory on a single node; bypass by hitting other nodes/regions

### Single-endpoint collisions and timing alignment (additions)

- Send the same endpoint with different values in one burst (email=a vs email=b): Devise `unconfirmed_email` CVE-2022-4037 mailed A's confirmation token while B was rendered. Also look for deferred collisions from batch jobs; before racing, predict what the key is and whether the action edits or appends. PHP session locking serialises requests and masks races (use separate sessions). Use rate-limit-induced delays to align windows; for dual-packet timing use a ping-frame sync (src: single-packet-attack-smashing-state-machine).

## Bypass Techniques

- Distribute across IPs, sessions, and user accounts to evade per-entity throttles
- Switch methods/content-types/endpoints that trigger the same state change via different code paths
- Intentionally trigger timeouts to provoke retries that cause duplicate side effects
- Look for slow legs (email sending, third-party calls) that widen the window; never add load to do it

## Special Contexts

### GraphQL

- Parallel mutations and batched operations may bypass per-mutation guards
- Ensure resolver-level idempotency and atomicity
- Persisted queries and aliases can hide multiple state changes in one request

### WebSocket

- Per-message authorization and idempotency must hold
- Concurrent emits can create duplicates if only the handshake is checked

### Files and Storage

- Parallel finalize/complete on multi-part uploads can create duplicate or corrupted objects
- Re-use pre-signed URLs concurrently

### Auth Flows

- Concurrent consumption of one-time tokens (reset codes, magic links) to mint multiple sessions
- Verify consume is atomic
- Login itself: some apps write the username into the session, then run the slow password hash, then clear it again. While the hash runs, a second request with the **same session cookie** is that user. The clue is a login that takes 100 ms or more longer for a user that exists

## Chaining Attacks

- Race + Business logic: violate invariants (double-refund, limit slicing)
- Race + IDOR: modify or read others' resources before ownership checks complete
- Race + CSRF: trigger parallel actions from a victim to amplify effects
- Race + Caching: stale caches re-serve privileged states after concurrent changes

## False Positives

- Truly idempotent operations with enforced ETag/version checks or unique constraints
- Serializable transactions or correct advisory locks/queues
- Visual-only glitches without durable state change
- Rate limits that reject excess with atomic counters


## Probe → signal

| Target | Probe | Vulnerable signal |
|---|---|---|
| Limit overrun (coupon, gift card, vote, invite, withdrawal, transfer) | 20–30 identical requests released together (HTTP/2 single-packet or last-byte sync) | more successes than the limit / balance goes negative / item used N times |
| Multi-endpoint | `apply_coupon` and `checkout` (or `change_email` and `confirm_email`) in the same burst | state mixes two flows (e.g. confirmation sent for one address, applied to another) |
| Partial construction | create object + immediately use it before its permissions/owner are set | access to an object in a half-initialised state |
| TOCTOU on auth | revoke/downgrade and use in parallel | action succeeds after revocation |
| Login writes the session too early | with one cookie: a login as your *second* account with a wrong password, and `GET /me` every 20–40 ms until it answers | `/me` shows the second account before the login returns 401. Always refused: also try a server without session locks in front (PHP locks hide it) |
| Rate limits | burst of OTP/login attempts in one packet | more attempts processed than the limit |

## Sending the burst

No Turbo Intruder here, and no `h2spacex`. `asyncio.gather` with `httpx` is not a
single-packet attack, and through `$http_proxy` (Caido in the middle) you do not
control the HTTP/2 connection at all. Use `h2` on a raw TLS socket (tested in the sandbox: 25
requests arrived within 1 ms on loopback):

```python
# /workspace/pocs/sp.py: the final frame of every request leaves in one TLS write
import socket, ssl, time, collections
import h2.connection, h2.events, h2.config

def single_packet(host, reqs, port=443, timeout=15):
    """reqs: list of (method, path, headers dict, body bytes); at most ~30."""
    ctx = ssl._create_unverified_context(); ctx.set_alpn_protocols(["h2"])
    s = ctx.wrap_socket(socket.create_connection((host, port), timeout), server_hostname=host)
    assert s.selected_alpn_protocol() == "h2", "no HTTP/2: use last-byte sync instead"
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    c = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True, header_encoding="utf-8"))
    c.initiate_connection(); s.sendall(c.data_to_send())
    held = []
    for method, path, headers, body in reqs:
        sid = c.get_next_available_stream_id()
        c.send_headers(sid, [(":method", method), (":authority", host), (":scheme", "https"), (":path", path)]
                       + [(k.lower(), v) for k, v in headers.items()]
                       + ([("content-length", str(len(body)))] if body else []))
        if body[:-1]: c.send_data(sid, body[:-1])
        held.append((sid, body[-1:]))
    s.sendall(c.data_to_send()); time.sleep(0.2)      # everything but the final byte
    c.ping(b"\0" * 8); s.sendall(c.data_to_send())     # warms the connection
    for sid, last in held: c.send_data(sid, last, end_stream=True)
    s.sendall(c.data_to_send())                        # one write = one packet
    res = collections.OrderedDict((sid, [None, b""]) for sid, _ in held); done = set()
    while len(done) < len(res):
        data = s.recv(65535)
        if not data: break
        for e in c.receive_data(data):
            if isinstance(e, h2.events.ResponseReceived): res[e.stream_id][0] = dict(e.headers)[":status"]
            elif isinstance(e, h2.events.DataReceived):
                res[e.stream_id][1] += e.data; c.acknowledge_received_data(e.flow_controlled_length, e.stream_id)
            elif isinstance(e, (h2.events.StreamEnded, h2.events.StreamReset)): done.add(e.stream_id)
        s.sendall(c.data_to_send())
    s.close()
    return list(res.values())
```

```python
from sp import single_packet
req = ("POST", "/api/redeem", {"cookie": "session=A", "content-type": "application/json"}, b'{"code":"GIFT-123"}')
for status, body in single_packet("target.com", [req] * 20): print(status, body[:120])
# multi-endpoint: single_packet("target.com", [apply_req] + [checkout_req] * 5)
```

The socket goes direct, not through the proxy, so save the printed output as
evidence and re-read the state with `proxy_replay`. Different bodies per request
are just different tuples. A session lock (PHP) serialises requests: give each
one its own logged-in session.

No HTTP/2: last-byte sync on one socket per request (`ssl`, ALPN `http/1.1`).
`sendall(request[:-1])` on every socket, sleep 0.2 s, then loop
`sendall(request[-1:])`; read the responses afterwards.

**Read the result, not the status codes.** Controls: first send the same request
twice in sequence and see the second one refused. After the burst, count the
effect in the product (balance, redemptions, rows). Twenty 200s with one credit
applied is a correct server. Each attempt needs a fresh coupon or object.

## Real-world patterns

`search_reports(query="race condition <feature>", bug_class="race_conditions")`:

- Reverb #759247 — gift cards redeemed multiple times.
- Shopify #300305 — race to bypass partner email confirmation and take over stores ($15,250).
- HackerOne #429026 — duplicated retest payments; #604534 — undeletable group member.
- Vend #331940 — loyalty claim raced for extra rewards.

### From the disclosed-report library

Patterns the highest-paid public reports in this class share (query `search_reports` for the full write-ups):

- **Email confirmation.** Racing email change against confirmation confirmed an arbitrary address — store takeover, $15k.
- **Money and credits.** Payouts, retest rewards, fee discounts and gift cards credited twice under parallel requests.
- **Membership and counters.** Joining groups, voting and invite acceptance duplicated.

## Proof standard

- The burst script, the per-request results, and the resulting state (balance, count of redemptions) compared with the single-request baseline.
- Repeat 3 times and report the success ratio; races are probabilistic.

## Triage reality

- Rejected: duplicate likes/follows/votes with no business impact, races that only create duplicate harmless rows.
- Paid: money/credit duplication, limit bypass on paid features, auth/verification bypass, 2FA/OTP rate-limit bypass.
## Tells from disclosed reports
- **Identity races pay most:** verify-email for your address in parallel with changing it to the victim's (Shopify store takeover, $15.25k).
- **Money and limits:** gift cards (Reverb), coupons over the redemption limit (Stripe, Dropbox), fee discounts, faucets, "infinite diamonds" on email activation, free premium days, retest payments.
- **Membership:** joining groups, undeletable members, subdomain limits.
- **OAuth:** a race in code exchange gave multiple valid sessions (Razer).
- **Limits counted in app code, not the database.** WorldID's maximum-verification check ran in the service, not as a DB constraint, so parallel requests passed it ($3k); Starport's faucet `coins_max` was beaten the same way ($5k). Any "max N per user", "once per nullifier" or balance check done read-then-write is a target.
- **Social counters and ratings.** Parallel follow, like, vote or review requests created duplicates (every.org follow, inDrive repeated ratings). Low alone; worth reporting when the count drives money, ranking or trust scores.
- **Client-side races exist too.** HackerOne's Marketo listener had no origin check, so a page could race its own `postMessage` in before the legitimate one and redirect the user. When a page waits on a message, try to answer first.
- **Staggered races on slow endpoints.** Shopify's change-email request took 1-2.5s, so the winning move was release it, wait a few ms, then fire the old confirmation link for your own address (#300305, $15.25k). When one leg is slow, time the legs rather than sending an identical burst.
- **Receipt and transaction replays.** Mobile IAP verify endpoints credited the same Google Play `transaction_id`/token 9 of 10 times (Reddit #801743). Race any "verify purchase", "redeem code", "claim credential" call with the same token (HackerOne `claimCredential` GraphQL mutation #488985 returned extra credentials even when `was_successful` was false).
- **Race plus refund or cancel loop.** Invites sent in parallel cost one credit, and cancelling returned the credit, so the quota became unlimited (FetLife #1460373). Look for a cancel/refund path that restores a counter you just beat.
- **Retention and winback promos.** The "get free premium" offer on the delete-account flow, raced, gave 9 days instead of 3 (Badoo #1037430). Promo screens shown at unsubscribe, downgrade or delete time are rarely hardened.
- **Same promo on two checkouts.** Two payment links of one merchant with the same single-use promo code, paid simultaneously, both applied the discount (Stripe #1717650). Race across carts or sessions, not only within one.
- **Duplicated rows break later logic.** Joining a group twice in parallel left an undeletable member (#604534, retested #1540969, $500 each). Check that delete, leave and unlike still work after the race.
- **Long-running request vs session revocation.** Logging out while a slow request (product creation) was in flight left the session alive (Shopify #340191). Try logout, password change and token revoke during slow operations.
- **Negative counters.** Parallel unlike/unvote drove counts below zero (Figma #996141, $150; Urban Dictionary #152717). Only worth filing where the count gates something.
- **Check-then-use in network filters.** The Kubernetes apiserver proxy resolved a host twice (validate, then connect), so a TTL-0 DNS server alternating public and internal answers bypassed the SSRF filter (#859962). Rebinding is a race on the resolver.
- **Local TOCTOU is mostly unpaid.** Symlink swaps between `stat` and `fopen`, and `renameat2(RENAME_EXCHANGE)` loops in curl, Node and Rust stdlib paid $0 to $4k; only report with a reliable loop and a concrete privilege boundary.

