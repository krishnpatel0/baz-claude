---
name: asset_discovery
description: "Passive asset and attack-surface discovery via certificate transparency, TLS SAN pivoting, passive DNS, and ASN/IP enumeration to find hosts beyond subdomain brute force"
---

# Asset Discovery

The product of recon is not a list. It is the answer to "where would I attack first, and why?", and it is worth something while the hunt is young: put a good target on the board the moment you see it and let the long tail finish in the background.

Good hunters find what others miss: the forgotten staging copy, the acquisition nobody remembers, the host that went live last week, the admin tool on a strange port, the API version the new app stopped using, the server whose version has a fresh CVE. Think about how this company names, builds and hosts things, and follow that. Loop back whenever a new name, certificate, IP range or product turns up.

How you get there is up to you. The table is a menu: take what fits the size of the scope and skip what doesn't. Work goes in `/workspace/recon/<domain>/` (`subs/`, `live/`, `urls/`, `js/`, `ports/`), so others find it; look at what is already there first. Slow commands run in the background with their output in a file. Respect the exclusions (`/workspace/program/exclusions.txt`) before you probe, and stay around 5 requests a second per host. Skip broad discovery when only one host is in scope.

| What (in this order) | How |
|---|---|
| Ownership and scope | which domains are the program's, what is excluded; `osint_org` for other brands and acquisitions |
| Passive subdomains | `subfinder -d D -all -silent` (see `subfinder`); every name source appends to `subs/all.txt` (`anew`) |
| Certificate transparency | `curl -s --retry 3 -m 120 "https://crt.sh/?q=%25.D&output=json" \| jq -r '.[].name_value' \| sed 's/^\*\.//' \| sort -u` |
| Archive hostnames | hosts in the URL history (below): `cut -d/ -f3 \| cut -d: -f1 \| sort -u` |
| Permutations (deep) | `alterx -l subs/all.txt -silent \| dnsx -silent -rl 50`; skip when a random name resolves (wildcard DNS) |
| Brute force (deep) | `dnsx -d D -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-20000.txt -silent -rl 50` |
| Resolution and CNAMEs | `dnsx -l subs/all.txt -a -cname -resp -json -silent -rl 50 -o live/resolved.jsonl`, then `jq -r .host live/resolved.jsonl > live/resolved.txt` and `jq -r ".a[]?" live/resolved.jsonl \| sort -u > live/resolved_ips.txt` |
| Takeover candidates | CNAMEs to third-party services that do not resolve, and `subzy run --targets live/resolved.txt --hide_fails`: hand them to the takeover agent |
| Live hosts, tech, versions | `httpx` with status, title, tech, server, CDN, TLS grab into `live/httpx.jsonl`; URLs into `live/live.txt` (see `httpx`) |
| TLS SANs | `tlsx -l live/resolved.txt -san -cn -silent -resp-only`: new names go back through resolution |
| Shodan | every resolved IP through InternetDB (free), banners of the non-CDN ones, certificate/org/favicon searches, exposed services, origin IPs behind the CDN (see `shodan`; `$SHODAN_API_KEY` is set when a key is configured) |
| Ports | `naabu -list live/resolved_ips.txt -top-ports 100 -exclude-cdn -rate 100 -o ports/naabu.txt` where the program allows it (see `naabu`), `nmap -sV` on what answers |
| URL history | `gau --subs --providers wayback,commoncrawl,otx,urlscan D` and `waybackurls D`, merged with `uro` into `urls/all.txt` |
| Crawl | `katana` on every app host, JavaScript parsing on (see `katana`); `gospider` as a second crawler |
| JavaScript | every script from history and crawl: endpoints, secrets, source maps (see `javascript_analysis`) |
| Hidden parameters | `arjun` on the main pages and API routes (see `parameter_discovery`) |
| Hidden endpoints | the continuous hidden-surface hunter: target-built and generated wordlists, technology and Assetnote lists, kiterunner, source maps and every JS chunk (see `hidden_surface`) |
| Screenshots | `gowitness` over live hosts to triage at a glance (`vhost_and_visual_recon`) |
| Versions to CVEs | `tech_detect` on captured responses, then `cve_lookup` |
| Leaks | dorks, GitHub, pastes, buckets: the leak hunter (`search_dorks`) |

**Sorting URLs by bug class** makes a big URL list useful, one file per class for the matching hunter:

```bash
O=/workspace/recon/D/urls; U=$O/all.txt; mkdir -p $O   # all.txt: history + crawl, after uro
grep -iE '\.(env|sql|bak|old|backup|orig|swp|zip|tar|t?gz|rar|7z|log|conf|cfg|ini|ya?ml|toml|db|sqlite3?|mdb|pem|key|p12|pfx|jks|ovpn|kdbx|htpasswd|xlsx?|csv|dump|properties)(\?|$)|/\.(git|svn|env|aws|npmrc)|web\.config|wp-config|phpinfo|server-status|/actuator|heapdump|id_rsa|docker-compose|elmah\.axd|trace\.axd' $U > $O/sensitive_file.txt
grep -iE '\.js(\?|$)' $U > $O/js.txt
grep -iE '/api/|/v[0-9]+/|/rest/|/graphql|/gql|swagger|openapi|api-docs|/wp-json/|/odata|/rpc|\.wsdl' $U > $O/api.txt
grep -iE 'login|signin|sso|saml|oauth|oidc|authorize|/token|register|signup|password|reset|forgot|/admin|/account|/mfa|/2fa' $U > $O/auth.txt
grep -iE 'upload|import|attachment' $U > $O/upload.txt
grep -iE '[?&](url|uri|redirect|redirect_uri|redirect_url|return|return_to|returnurl|next|goto|dest|destination|continue|redir|forward|success_url|callback_url|r|u)=' $U > $O/redirect.txt
grep -iE '[?&](url|uri|host|domain|site|feed|fetch|proxy|callback|webhook|image|img|image_url|src|source|load|link|request|remote|endpoint|server|target|file_url|pdf_url|avatar_url)=' $U > $O/ssrf.txt
grep -iE '[?&](file|path|page|template|include|inc|doc|document|folder|dir|download|filename|filepath|lang|view|layout|style)=' $U > $O/lfi.txt
grep -iE '[?&](id|select|report|query|search|cat|category|sort|order|orderby|column|col|table|pid|page_id|product|product_id|num|year|month|type|where|filter)=' $U > $O/sqli.txt
grep -iE '[?&](q|s|search|query|keyword|term|name|message|msg|comment|title|text|callback|jsonp|error|err|description|html|body)=' $U > $O/xss.txt
grep -iE '[?&](id|uid|user_id|userid|account|account_id|order_id|invoice|invoice_id|doc_id|document_id|file_id|profile_id|customer_id|member_id|report_id|ticket_id)=' $U > $O/idor.txt
grep -iE '[?&](cmd|exec|command|execute|ping|ip|daemon|process|run|code|shell|func|function|arg|payload)=' $U > $O/rce.txt
grep -iE '[?&](template|tpl|preview|content|render)=' $U > $O/ssti.txt
grep -iE '[?&](debug|test|dev|env|config|verbose|trace|show_errors|mode)=' $U > $O/debug.txt
```

Check `sensitive_file.txt` live (`httpx -l ... -mc 200 -cl`) and, for what is gone, the archived copy (`https://web.archive.org/web/2id_/<url>`): each real one is a lead.

**Record as you go.** Keep the raw output in the recon layout. Add one fact per apex (`leads(action="add", kind="surface", ...)`): the live hosts with a one-word tier each (`app` serves an application, `static` is static or marketing content, `redirect` goes to another host, `dead` does not answer), the stack, and the endpoints worth testing. Add one lead per lead (live sensitive file, secret, takeover candidate, open bucket, admin or staging host): `leads(action="add", kind="lead", title="lead: …", ...)` with what and where. Testers start from the board. Tell your parent when each checklist line is done, with counts.

**End with `SUMMARY.md`:** the ten or so places most worth attacking, each with the reason and the file it came from, then what you left out. Usual suspects: hosts named `admin`, `staging`, `dev`, `internal`, `old`, `v1`, `beta`; a 401, 403 or login on the root; non-standard ports; origin IPs behind the CDN; old versions; API docs; sensitive files, live or archived; JavaScript with internal hosts, keys or admin routes; parameters that take URLs, paths or templates.

## Loop and verify

- Every new name, PTR result, CNAME target and certificate SAN is a new seed: resolve it, probe it, grab its certificate, until a pass adds nothing.
- Certificate fingerprint, favicon hash (`httpx -favicon`) and page title searched on Shodan tie unnamed IPs and acquisitions to the target. ASN ranges only when the company owns the ASN; a cloud provider's netblock is not theirs.
- A wildcard SAN or naming pattern (`<service>.<env>.example.com`) is worth targeted guesses.
- Before calling an asset theirs: it resolves and answers now, and a certificate org, fingerprint or DNS under a seed domain ties it to them. CDN edges, shared-hosting neighbours, stale records pointing at reassigned IPs and provider default names are the usual false positives.

## Triage reality

- Discovery is never the finding. What gets paid is what an asset exposes: an unauthenticated admin panel, a vulnerable version reproduced, data, a takeover. Confirm each asset belongs to the program (scope, ownership evidence) before testing it — out-of-scope assets are the most common reason reports are closed.
- Next steps per asset: `vhost_and_visual_recon` (triage), `exposed_services`, `subdomain_takeover`, `version_hunting`.

## Reference files

Longer material moved out of this file word for word. Load one when you need it, e.g. `references/high_value_sources.md`:

- `references/high_value_sources.md` — the full section "High-Value Sources" (Certificate Transparency (CT); TLS Certificate SAN/CN; Passive DNS; ASN & IP Ranges).
