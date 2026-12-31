---
name: subdomain_takeover
description: "Subdomain takeover testing for dangling DNS records and unclaimed cloud resources"
---

# Subdomain Takeover

Subdomain takeover lets an attacker serve content from a trusted subdomain by claiming resources referenced by dangling DNS (CNAME/A/ALIAS/NS) or mis-bound provider configurations. Consequences include phishing on a trusted origin, cookie and CORS pivot, OAuth redirect abuse, and CDN cache poisoning.

Use `infrastructure_lifecycle` instead for expired registrable domains, MX/recovery identity, update/control endpoints, or long-lived software consumers. Provider error fingerprints are leads; confirm current claimability and custom-domain ownership requirements from authoritative provider behavior/documentation.

## Attack Surface

- Dangling CNAME/A/ALIAS to third-party services (hosting, storage, serverless, CDN)
- Orphaned NS delegations (child zones with abandoned/expired nameservers)
- Decommissioned SaaS integrations (support, docs, marketing, forms) referenced via CNAME
- CDN "alternate domain" mappings (CloudFront/Fastly/Azure CDN) lacking ownership verification
- Storage and static hosting endpoints (S3/Blob/GCS buckets, GitHub/GitLab Pages)

## Reconnaissance

### Enumeration Pipeline

- Start from recon: `/workspace/recon/<domain>/live/resolved.jsonl` (CNAME chains) and `subs/all.txt`; also IaC output and asset lists
- Resolver sweep: use IPv4/IPv6-aware resolvers; track NXDOMAIN vs SERVFAIL vs provider-branded 4xx/5xx
- Record graph: build a CNAME graph and collapse chains to identify external endpoints

### DNS Indicators

- CNAME targets ending in provider domains: `github.io`, `amazonaws.com`, `cloudfront.net`, `azurewebsites.net`, `blob.core.windows.net`, `fastly.net`, `vercel.app`, `netlify.app`, `herokudns.com`, `trafficmanager.net`, `azureedge.net`, `akamaized.net`
- Orphaned NS: subzone delegated to nameservers on a domain that has expired or no longer hosts authoritative servers
- MX to third-party mail providers with decommissioned domains
- TXT/verification artifacts (`asuid`, `_dnsauth`, `_github-pages-challenge`) suggesting previous external bindings

### Beyond the CNAME

| Record | Suspicious | Candidate when | Usually nothing |
|---|---|---|---|
| NS | `dnsx -l subs/all.txt -rcode servfail,refused`; then `dig +trace sub.t.com` and ask each delegated server itself: `dig @<ns> sub.t.com SOA` says REFUSED or SERVFAIL | the server belongs to a DNS host where anyone can create that zone (Route 53, DigitalOcean, Azure DNS and others: check `can-i-take-over-dns` with `WebSearch`), or its own domain is unregistered | one server of four fails; it answers a minute later |
| A, AAAA | an address in a cloud range where nothing of theirs answers: closed ports, a stranger's certificate or page | the address was released. Which address you would get is chance, so report the state, don't collect addresses | a firewall, a sleeping host, a shared load balancer |
| MX | the mail host, or its domain, doesn't exist: `dig +short MX D`, then resolve each | that domain can be registered, or the mail provider lets anyone add this one | the provider is down |
| Pages of theirs | `script`, `iframe`, `link` and social links to hosts, buckets, packages or handles that are gone | the name is free. A script is as good as stored XSS on every page that loads it | a 404 on a host that is alive |

A failing delegation controls every name below it, mail and certificates included, so it ranks above a CNAME.

### HTTP Fingerprints

Service-specific unclaimed messages (examples):
- **GitHub Pages**: "There isn't a GitHub Pages site here."
- **Fastly**: "Fastly error: unknown domain"
- **Heroku**: "No such app" or "There's nothing here, yet."
- **S3 static site**: "NoSuchBucket" / "The specified bucket does not exist"
- **CloudFront**: 403/400 with "The request could not be satisfied"
- **Azure**: the `*.azurewebsites.net` / `*.cloudapp.net` / `*.trafficmanager.net` target itself is NXDOMAIN
- **Shopify**: "Sorry, this shop is currently unavailable"

TLS clues: certificate CN/SAN referencing provider default host instead of the custom subdomain

## Key Vulnerabilities

### Claim Third-Party Resource

- Create the resource with the exact required name:
  - Storage/hosting: S3 bucket "sub.example.com" (website endpoint)
  - Pages hosting: create repo/site and add the custom domain
  - Serverless/app hosting: create app/site matching the target hostname

### CDN Alternate Domains

- Only where the CDN lets a domain be added without proving ownership; CloudFront requires a certificate covering the name, Fastly verifies domains

### NS Delegation Takeover

- If a child zone is delegated to nameservers under an expired domain, register that domain and host authoritative NS
- Publish records to control all hosts under the delegated subzone

### Mail Surface

- If MX points to a decommissioned provider, takeover could enable email receipt for that subdomain

## Severity

- Score severity based on current claimability plus trusted-origin impact, not just a provider-branded error page
- When evaluating severity, use `WebSearch` (if available) for the exact provider/product to confirm whether it now enforces subdomain takeover prevention such as TXT/custom-domain ownership verification or reserved-hostname protections; if search is unavailable, do not treat that absence as evidence that the provider prevents claiming
- If you have positively confirmed the provider currently prevents third-party claiming and you cannot bypass that control, treat the finding as low severity rather than a confirmed takeover — an unconfirmed provider control is not grounds for downgrading
- Reserve high/critical severity for cases where you can claim the resource or strongly prove claimability and show meaningful impact such as OAuth redirect abuse, cookie scope abuse, CSP trust, email receipt, or NS delegation control. E.g. Elastic Beanstalk takeovers are still generally legitimate.

## False Positives

- "Unknown domain" pages that are not claimable due to enforced TXT/ownership checks
- Provider-branded default pages for valid, owned resources (not a takeover)
- Soft 404s from your own infrastructure or catch-all vhosts

## Probe → signal

| Probe | Vulnerable signal |
|---|---|
| `dig CNAME sub.target.com` → third-party target | CNAME to a service (S3, GitHub Pages, Heroku, Azure, Fastly, Shopify, Zendesk, ...) |
| HTTP response of the subdomain | service's "unclaimed" fingerprint ("NoSuchBucket", "There isn't a GitHub Pages site here", "No such app", Azure 404 for `*.azurewebsites.net`) |
| `dig` on the CNAME target | NXDOMAIN on the target name (e.g. deleted `*.cloudapp.net`) — claimable on some providers |
| NS delegation to a zone that no longer exists (Route53/other DNS provider) | NS takeover — create the zone and control all records |
| `subzy run --targets subs.txt` / `nuclei -tags takeover` | candidate list to verify by hand |

Fingerprint reference: the `can-i-take-over-xyz` project's per-service table
(fetch with `WebSearch`) — some services look vulnerable but aren't claimable.
Then follow `subdomain_takeover_verification` for safe claiming.

## Real-world patterns

`search_reports(query="subdomain takeover <service>", bug_class="subdomain_takeover")`:

- Uber #219205 — authentication bypass on auth.uber.com via a taken-over subdomain.
- Starbucks #665398, #661751 — takeovers of Starbucks subdomains.
- Grab #352869 — takeover via an insecure CloudFront distribution.
- Snapchat #154425 — Fastly subdomain takeover ($3,000).

## Proof standard

- DNS record, the unclaimed fingerprint, then (only if the program permits claiming) a harmless page at a random path containing your handle and a unique token — no content at `/`, no JS beyond a static marker.
- Release the resource after triage confirms, and say so.
- Name what trusts the subdomain (cookies scoped to the parent, CORS/CSP/OAuth allowlists) — that sets severity.
- The sandbox has no provider accounts and agents must not create them: claims go through the user (ask through the lead, giving the exact resource name), otherwise report the verified unclaimed state (`subdomain_takeover_verification` step 4).

## Triage reality

- Rejected: dangling records on services that can't be claimed, takeovers of out-of-scope domains, "possible takeover" without verification.
- Higher: subdomains in cookie scope (`.target.com`), OAuth/CSP/CORS allowlists, or used for auth (Uber #219205).

## Tells from disclosed reports
- **Marketing SaaS is the usual dangling CNAME:** HubSpot (Roblox `devrel`, used for an auth bypass), Uberflip (`read.uberflip.com`, "Non-hub domain"), Brandpad, Instapage, Unbounce, Landingi, Pantheon, Azure App Service (`*.azurewebsites.net`, Starbucks). Match the provider's "unclaimed" page text, then claim it in a free account.
- **Not only CNAMEs:** an A record to a released cloud IP (Zomato VPN host on an AWS IP), S3 bucket names in build scripts and READMEs (Reddit, Mapbox), expired social handles linked from the site (broken-link hijacking, Liberapay team accounts).
- **Raise impact before filing:** check whether the subdomain is in cookie scope, an OAuth redirect allow-list, a CSP `script-src`, a CORS allow-list or a mail SPF include. A plain defacement pays little.
- **Triagers want a non-destructive claim.** Starbucks first closed `openapi.starbucks.com` as a false positive until a harmless claimed page was shown (#241503). Show the claimed resource, not just the fingerprint.
- **Broken-link hijack counts.** A dead Heroku app linked from a blog (Panther #1379910) and an expired domain linked from the handbook (GitLab `gitxlab.com`, #2599840) were accepted at low severity: the link is only the lead, re-registration is the proof.
- **Trailing-dot and odd names.** GitBook accepted `coding-exercises.udemy.com.` (trailing dot) as a separate claim (Udemy #223625). Random-looking hostnames can be Squarespace or similar bindings that need a paid plan to serve; the "manage domain" link on the page proves the claim (Imgur #1527405).
- **Cookie and CORS scope turns it critical.** A HubSpot `devrel` takeover on Roblox read chat because `.ROBLOSECURITY` was scoped to `*.roblox.com` and `devrel` sat in a CORS allowlist (#335330). Check this before filing.
- **ANAME/redirect chains.** `blog.snapchat.com` redirected to `snapchat-blog.com`, which pointed at Tumblr; adding the domain in Tumblr settings claimed it (#171942). Follow every hop of the redirect or ALIAS chain, the last external hop is the one that dangles.
- **CloudFront and S3 region claim.** `rubygems.org/names` returned `NoSuchBucket` for `index.rubygems.org`; claiming the bucket returned `TemporaryRedirect` to a region endpoint, showing CloudFront used the wrong region, so create the bucket in the right region (#2262939, IBB). Claiming a bucket behind a CDN lets you serve and cache content on the main domain.
- **Cloud endpoints in provider-owned zones.** Mozilla's dangling records under `mozaws.net` and `mozgcp.net` were claimed by about 20 researchers in 2023-24 (medium). Check vendor-owned alternate domains, not just the brand domain.
- **Dangling MX.** Snapchat's information_disclosure reports flagged MX records pointing at dead mail providers; receiving mail for the subdomain enables password-reset capture. Test MX and SPF includes next to CNAME.
- **Often not claimable.** Fastly "unknown domain" when the parent domain is already in the owner's Fastly account (RubyGems #178409, Shopify), Webflow `proxy-ssl.webflow.com` 404 needs a paid plan (Khan Academy #399165), WordPress.com "domain mapping upgrade not found" (#295330), GitLab Pages shows content for 7 days before verification (#2523654, low), Gymshark's unclaimed Shopify staging store was claimed with a password-protected PoC (#1711890), abandoned Zendesk (8x8 #1486670), Vercel (Sifchain #1487793).
