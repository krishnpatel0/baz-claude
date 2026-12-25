---
name: dork_library
description: "Large deduplicated dork library by engine: Google/Bing, GitHub/GitLab code-search secret patterns, Shodan/Censys/FOFA, Wayback/urlscan URL patterns, tech-specific surface, templated for a domain or brand."
---

# Dork library

Passive recon queries, templated for one target. Placeholders: `{domain}` = apex
(`example.com`), `{brand}` = company or product name, `{org}` = the organisation
name in the certificate or whois (`Example Inc`), `{scope}` = a code-search scope
(`org:{brand}` on GitHub, `"{domain}"` as a string, `user:<employee>`, or
`repo:`/`context:global` on Sourcegraph). The `search_dorks` skill holds the order of
work, the runnable `sg`/`gh`/`pm`/`us` commands and the verification rules; this
file is the catalogue. Read the target's stack first and run only the
categories that match it.

How to use:

- `dork_sweep` runs every row that only needs the URL (`site:{domain}` with `inurl:`/`ext:`, and the patterns in section 4) in one call: do that first and do not repeat those rows. Run the page-text and third-party rows with `dork_search` (never `WebSearch`, which ignores operators), up to 10 per call. If a long `OR` group returns nothing, split it into two or three smaller queries (engines cap `OR` terms) rather than dropping it. `filetype:` and `ext:` are interchangeable.
- Replace `{domain}` with the apex first, then with each internal domain you have found. A query that returns open-source noise needs a tighter string (an internal hostname, a product codename), not more terms.
- Every hit is a lead: open it, confirm it is the target's, confirm it is still live, then sample minimally (a few rows, one read-only call). Never bulk-download, never use a credential beyond proving it works.
- Stay passive: nothing here touches the target until you verify a hit. Do not run Shodan's on-demand scan. Do not query a target's hosts with a dork's follow-up path unless it is in scope.
- Inside a table cell `\|` is a literal `|` (regex alternation or FOFA `||`): type it without the backslash.
- The `Next` column is the one short action for a hit; "stop" means validate and report, do not go further.

## Reference files

Longer material moved out of this file word for word. Load one when you need it, e.g. `references/google_bing.md`:

- `references/google_bing.md` — the full section "1. Google / Bing" (Secrets and config files; Backups and dumps; Documents and PII; Admin panels and dashboards; Errors and debug; Directory listings; Auth, SSO and parameters; Staging, dev and internal; ...).
- `references/code_search.md` — the full section "2. Code search (GitHub, GitLab, Sourcegraph)" (AWS, GCP, Azure and cloud; Source control, CI/CD and registries; Payment, messaging and SaaS APIs; Crypto material, JWTs and app secrets; Sourcegraph and commit-history patterns; Advanced: low-noise secret patterns; Advanced: Sourcegraph regex and removed-secret hunting).
- `references/shodan_censys_fofa.md` — the full section "3. Shodan, Censys and FOFA" (Shodan: scoping and discovery; Shodan: exposed services by product; Censys; FOFA and ZoomEye; Advanced: Shodan certificate, hash and vuln pivots; Advanced: Censys; Advanced: FOFA and ZoomEye).
- `references/wayback_urlscan_otx.md` — the full section "4. Wayback, urlscan, OTX and Common Crawl" (Advanced: runnable CDX, urlscan and Common Crawl filters).
- `references/technology_specific.md` — the full section "5. Technology-specific surface".
- `references/indexed_tokens_share_links.md` — the full section "6. Indexed tokens and share links" (Tokens and state in indexed URLs; Public share links of SaaS tools).
