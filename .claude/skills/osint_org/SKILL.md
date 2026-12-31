---
name: osint_org
description: "Organisation OSINT for bug bounty: acquisitions and brands, GitHub/GitLab/Postman/Docker Hub leaks, employee-tool exposure, SaaS tenants, paste/archive sources; find in-scope assets and leaked access."
---

# Organisation OSINT

Recon beyond DNS: where the company's code, credentials, tenants and forgotten
assets leak in public. The goal is in-scope assets and access, never profiling
individuals. Collect what relates to the organisation; do not dig into
employees' private lives, and never interact with people.

## Scope first

Read the program's scope: wildcard domains, acquisitions ("all assets owned by
X"), and explicit exclusions. Many OSINT finds (an employee's personal repo, a
vendor's bucket) are **out of scope** or belong to a third party — check before
testing.

## Sources and what they give

| Source | Query / tool | Gives |
|---|---|---|
| Acquisitions and brands | Crunchbase/Wikipedia/press releases via `WebSearch`; "© <brand>" footers; WHOIS org/registrant email reverse lookups | more root domains |
| Certificates | crt.sh by org name (`O=`), not just domain | subsidiaries' domains |
| ASN / IP space | `asset_discovery` (bgp.he.net, RIR whois) | owned netblocks |
| GitHub / GitLab | code dorks from `search_dorks` (`"target.com" password`, `org:<org> filename:.env`), org members' public repos referencing internal hosts; `trufflehog github --org=<org> --only-verified` | secrets, internal hostnames, API paths |
| Postman public workspaces | search the org/domain on postman.com/explore | collections with live tokens and internal endpoints |
| Docker Hub / GHCR / npm / PyPI | org namespaces; `trufflehog docker --image org/app` (reads from the registry, no docker daemon needed) | secrets baked into images, internal package names (`npx_confusion`) |
| SwaggerHub / ReadMe / Stoplight | API definitions published by mistake | internal APIs |
| Archives | `urls/history.txt` from `dork_sweep`, `gau` for more sources | old endpoints, leaked tokens in URLs |
| Paste / code search | paste and code dorks from `search_dorks` (pastebin, gist, sourcegraph) | credential dumps, configs |
| SaaS tenants | `<org>.atlassian.net` (public Jira/Confluence spaces), `<org>.zendesk.com`, `<org>.slack.com`, `<org>.okta.com`, `<org>.my.salesforce.com` / Salesforce Experience sites, `<org>.sharepoint.com`, `<org>.service-now.com`, `<org>.freshdesk.com` | public spaces/tickets/knowledge bases, misconfigured guest access |
| Cloud storage | `search_dorks` storage section, bucket-name permutations | public buckets (`aws`, `gcp`, `azure`) |
| Mobile apps | Play Store / App Store developer pages | apps in scope → `android_apps` |
| Job postings | tech stack, internal tool names | targeting `tech_detect`/`cve_lookup` |

## High-yield checks

| Check | Finding when |
|---|---|
| Public Jira/Confluence on `<org>.atlassian.net` (`/wiki/rest/api/space`, `/servicedesk/customer/portals`, `/rest/api/3/search/jql?jql=created>=-90d` anonymously (the old `/search` is gone on Cloud)) | internal docs/tickets readable; service-desk signup lets anyone read portal content |
| Salesforce Experience Cloud (`/s/`, `/aura` endpoint) guest user access to objects (`getConfigData`, `getItems` actions) | customer records readable by guests |
| Postman collection with `Authorization` values | live tokens — `secret_validation` |
| Docker image layers | `.env`, private keys, cloud credentials |
| GitHub Actions logs in org's public repos | secrets printed (`ci_cd_pipelines`) |
| Employee-owned repo with company credentials | in scope only if the program accepts leaked-credential reports; validate and report, never use |

## Proof standard

- Where the asset/secret is, why it belongs to the program (domain, org name, commit email, internal hostname), and what it gives — validated per `secret_validation` or tested per the relevant class skill.

- Control before claiming exposure: a SaaS tenant existing, or a `200` with an empty result list, is not public data. Show one non-public record read with no session, and count the rest.
- A name match is not ownership: anyone can register `<org>` on a SaaS or package registry.

## Anti-patterns

- Collecting personal information about employees (home addresses, family, social profiles). Out of bounds.
- Social engineering, phishing, contacting staff — out of scope for bug bounty unless explicitly allowed.
- Reporting third-party SaaS misconfigurations owned by a vendor rather than the program.
- Reporting "employee email list found".
