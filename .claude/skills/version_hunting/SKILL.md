---
name: version_hunting
description: "Tech-stack detection, version pinning and CVE triage — turning a fingerprint into a prioritised queue of exploitable versions."
---

# Version-Level Hunting

The 1-day workflow, end to end. Two tools (`tech_detect`, `cve_lookup`) do the mechanical work; this is when
and how to call them, and what the output does and does not mean.

```
tech_detect ──► cve_lookup ──► read the advisory ──► PoC ──► prove
    │               │                │
 fingerprint    prioritised      preconditions
 + versions      CVE list          must be met
```

## 1. Fingerprint with `tech_detect`

Give it a URL:

```
tech_detect(url="https://target.example/")
```

It fingerprints the response headers and body (for example
`server: nginx/1.18.0`, `x-powered-by: PHP/7.4.3`, a `PHPSESSID` cookie, a
`<meta name="generator" content="WordPress 6.4.2">` tag) and returns components
with a confidence and, where the target disclosed one, a version plus the signal
it came from. Run it on the pages that matter, not just the root: different
paths often sit behind different stacks.

**Read the confidence.** Two independent signals is what makes a claim strong —
WordPress at 1.00 came from a generator tag *and* a cookie. A lone
`Server: nginx` header is 0.90 for the product but tells you nothing about the
version being current. Do not treat a low-confidence match as a stack.

**Product is not version.** "They run WordPress" is worth a probe for the
version; "they run WordPress 6.4.2" is worth a CVE lookup. The output keeps
them separate because the follow-up differs.

## 2. Hunt the version when it is missing

The detector reports what it found; a missing version is your next question, not
a dead end:

- `/CHANGELOG.md`, `/CHANGELOG.txt`, `changelog.html` on the origin
- WordPress: `/feed/` (`<generator>`), `/readme.html`, `/wp-json/` (`version.php` returns a blank page over HTTP)
- `composer.lock`, `package-lock.json`, `yarn.lock` if shipped
- `/server-status`, `/phpinfo.php`, actuator endpoints
- versioned static assets — fetch the asset and read its header comment, do
  **not** trust a `?ver=` query string alone
- behaviour: a feature present only in certain releases

Record where the version came from. "From a cached asset" and "from a live
changelog" are different claims.

## 3. Queue with `cve_lookup`

```
cve_lookup(components=[{"product": "nginx", "version": "1.18.0"}])
```

Pass the products and versions `tech_detect` found (and the ones you hunted down
in section 2).

CVEs whose advisory excludes your version are already removed (`ruled_out`).
What is left is ordered by what is worth trying first: versions the advisory
names as affected, then KEV (known exploited in the wild), a ready nuclei
template, a public PoC, EPSS and CVSS. Denial of service comes last.

Every product needs a version, including WordPress plugins: `tech_detect` reads
them from `/wp-content/plugins/<name>/...?ver=`, and that is where most
WordPress 1-days are. Three fields say what was **not** covered, and none of
them means "patched":

- `not_checked`: the CVE service failed or rate-limited. Call again later.
- `no_records`: it does not know that name. Try the vendor's product name, or
  search the advisories with `WebSearch`.
- `not_looked_up`: you gave no version. Find it (section 2), then call again.

## 4. What the queue does not tell you

**A version match is not a finding.**

`cve_lookup` returns hypotheses. Two fields decide whether a hypothesis is worth
a turn:

- **`range_claimed`** — true means the advisory's own wording covers your
  version. False means it states no range that could be read: *unconfirmed*,
  never *not affected*. Read the advisory.
- **`preconditions`** — what must be true on the target before a PoC can fire:
  debug endpoint exposed, WebDAV enabled, a deserialization sink that accepts
  input, the component actually loaded. Most false 1-days die here, not at the
  version check.

For each candidate, answer before testing:

1. Is the discovered version inside the affected range, as the advisory states it?
2. Is the vulnerable component deployed and enabled?
3. Can you meet the auth precondition?
4. Does the public PoC require something you do not have (a debug port, a
   specific config)?

"Vulnerable version present" with those four unanswered is a scanner output, and
programs reject scanner output.

## 5. Prove it

Once a candidate survives the preconditions, follow
`version_1day` for PoC adaptation and
`product_exploits` for the proof standard per class. The short
version:

| Claim | Evidence |
|---|---|
| version present | the artifact you read it from, fetched live |
| vulnerable to CVE-X | the advisory range + the precondition confirmed |
| exploitable | the PoC's effect, not its exit code — a canary, a callback, a file |

## Anti-patterns

- Treating a version from a cache or a `?ver=` string as current
- Reporting a CVE whose precondition is a debug endpoint that returns 403
- Reading a nuclei template match as a finding — templates fire on version
  alone
- Calling `cve_lookup` without a version for the product, then wondering why
  it is empty

## Triage reality

- A version number alone is informative everywhere. Reports are accepted when the vulnerable behaviour is reproduced (or, for programs that accept them, when the vulnerable code path is shown reachable with exact version evidence).
- Backported fixes (distributions, vendor patches) make many version matches false — `version_1day` covers range checking and patch diffing.

