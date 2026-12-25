---
name: search_dorks
description: "Leak hunting and dorking: code and CI leaks for internal domains and employees, Postman, urlscan/OTX, Google/Bing operators, cloud buckets; every source with a runnable command. Pairs with dork_sweep."
---

# Dorking and leak hunting

Passive recon: these queries go to search engines and third parties, never to the
target. They find what the target leaked elsewhere — code, CI logs, API
collections, documents, buckets, indexed files — and surface it before anything
noisy runs. A dork that returns noise is worse than none: an agent burns turns
triaging it. Run what pays first.

**`dork_sweep(domain="{domain}")` is the quick start.** One call runs every
URL-based dork here and in `dork_library` over the domain's public URL history. Do not
repeat those by hand; spend your turns on what the sweep cannot see: page text,
third-party sites, code, and dorks you invent from this target's own names. The
catalogue itself is the `dork_library` skill.

## What actually pays (disclosed reports)

| Source | Paid examples |
|---|---|
| Code on GitHub: employee repos, configs, tokens | Shopify GitHub token $50,000; Snapchat JFrog Artifactory credentials on GitHub $15,000; Uber vCenter scripts and passwords $1,000; Shopify GitHub login in a mobile app's Podfile $1,500 |
| CI build logs (Travis, CircleCI, GitHub Actions) | employee GitHub tokens in Travis logs $5,000 (Grammarly) and $2,000 (HackerOne); private key in a Travis log $1,000 |
| Leaked internal-domain credentials | Uber Phabricator API access from leaked credentials $40,000 |
| Exposed VCS on a host | public SVN repository $10,000 (Pornhub); `.git` on a file server $1,024 (Dropbox) |
| Public API collections | Postman collection with internal access $500 (MetaMask); public Postman tokens with full API access (several write-ups) |
| Third-party sites | Slack token on StackOverflow $300 (Shipt); TestRail API key $3,375 (HelloSign) |
| Buckets | S3 iOS builds and config $1,500 (Slack); world-readable/writeable S3 $500-$2,000 (Shopify, Uber, Mapbox) |
| Keys in JavaScript | Google/Firebase keys with real abuse $300-$500 |

The lesson from the big ones: search for the company's **internal** names
(internal domains, internal hostnames, employee accounts, product codenames),
not its main domain. The main domain returns open-source noise; an internal
domain like `uberinternal.com` returns almost only real leaks, and they are in scope.

## Where to look, best first

Work from the apex, not from each subdomain, and change the order when the target suggests it. If the sweep says the
archives are still downloading, go on with the next source and call it again later.

1. **Identifiers.** Collect what is unique to the target: apex domains, internal
   domains and hostnames (from JavaScript, certificates, CSP headers, error pages,
   email addresses: `*.corp.*`, `*internal*`, `jira.*`, `<brand>.atlassian.net`),
   the brand and product names, GitHub organisations and their public members,
   custom API key prefixes and header names (`X-<Brand>-Key`). Keep them in a note.
2. **Code and CI leaks** (Sourcegraph, GitHub API, trufflehog): highest yield.
3. **API and collaboration platforms** (Postman first).
4. **URL history** (`dork_sweep`): files, tokens, reset links, panels and parameters.
   If it says the archives are still downloading, go on and call it again later; the phase is not finished until it has answered once.
5. **Page-text and third-party dorks** (`dork_search`), starting with the sweep's `text_dorks`.
6. **Buckets.**
7. **Record and verify** every hit (below).

The dorks that find something new are the ones you invent from what you just learned:
a codename in a script, a header prefix, an employee's repo, a document template. Stay
passive: nothing here is sent to the target until you verify a hit.

## How to run each source

`dork_sweep` downloads the domain's URLs from Wayback, Common Crawl and urlscan (plus
URL files your team saved under `/workspace/recon`), matches the library locally, and
saves every hit to `/workspace/recon/<domain>/dorks.json` and `dorks.txt`. Then:

```bash
httpx -l /workspace/recon/<domain>/dorks.txt -sc -cl -ct -title -rl 5 -silent   # which are live
# removed files often survive in the archive: read the copy
curl -s "https://web.archive.org/web/2id_/<url>" | head -c 2000
```

- `check_page_for`: the URL fits, but the dork also needs that text on the page.
- `partial`: an archive was down or the list was cut off. Do what it says; an empty
  result then proves nothing.
- `section="token"` (or `backup`, `admin`, `redirect`...) sweeps one topic.

`dork_search` takes one dork, or up to 10 separated by newlines. `OR` binds tighter
than a space, as on Google. It sends each dork where its operators work:

| Dork | Answered by |
|---|---|
| `site:` your target with `inurl:`/`ext:` | the same URL history, exactly |
| `intext:`, `intitle:`, phrases, or a third-party `site:` | search engines (an API key if set, else Exa and `ddgs`); hits that break the dork are dropped |
| `org:acme "AKIA"`, `repo:`, `path:`, `lang:` | Sourcegraph, over public code |
| `page.domain:`, `task.url:` | urlscan |

Keyless engines miss a lot of page-text dorks: before concluding, drop one `intext:`
term or split the `OR` group. `problems` lists engines that failed. Everything else
is a command in the sandbox:

```bash
q(){ python3 -c 'import sys,urllib.parse;print(urllib.parse.quote(sys.argv[1]))' "$1"; }

# Sourcegraph: public code on GitHub/GitLab/Bitbucket, including commit history; no login
sg(){ curl -s -m 90 "https://sourcegraph.com/.api/search/stream?q=$(q "context:global $1 count:200")" \
      | grep -A1 '^event: matches' | grep -o '"repository":"[^"]*"\|"path":"[^"]*"\|"commit":"[^"]*"'; }

# GitHub API: orgs, members, their repos and gists. With $GITHUB_TOKEN (when configured)
# 5,000 requests/hour; without it 60/hour shared by every agent, so spend them carefully.
gh(){ curl -s -m 30 -H 'Accept: application/vnd.github+json' ${GITHUB_TOKEN:+-H "Authorization: Bearer $GITHUB_TOKEN"} "https://api.github.com/$1"; }

# Postman public network (25 results per page; pm QUERY [from])
pm(){ curl -s -m 60 -A 'Mozilla/5.0' -X POST https://www.postman.com/_api/ws/proxy -H 'Content-Type: application/json' \
  -d "{\"service\":\"search\",\"method\":\"POST\",\"path\":\"/search-all\",\"body\":{\"queryIndices\":[\"collaboration.workspace\",\"runtime.collection\",\"runtime.request\"],\"queryText\":\"$1\",\"size\":25,\"from\":${2:-0},\"requestOrigin\":\"srp\",\"mergeEntities\":\"true\",\"nonNestedRequests\":\"true\",\"domain\":\"public\"}}" \
  | jq -r '.data[]?.document | [.entityType, .name, .publisherHandle, .slug // .id] | @tsv'; }

# urlscan.io (public scans) and AlienVault OTX URL history
us(){ curl -s -m 60 "https://urlscan.io/api/v1/search/?q=$(q "$1")&size=1000" | jq -r '.results[].page.url' | sort -u; }
otx(){ for p in 1 2 3 4 5; do curl -s -m 60 "https://otx.alienvault.com/api/v1/indicators/domain/$1/url_list?limit=500&page=$p" | jq -r '.url_list[]?.url'; done | sort -u; }

# Other sites hosted on an IP (virtual hosts; free tier: about 50 lookups a day)
rip(){ curl -s -m 30 "https://api.hackertarget.com/reverseiplookup/?q=$1"; }

# Shodan InternetDB: open ports, CPEs and CVEs per IP, free
idb(){ curl -s -m 20 "https://internetdb.shodan.io/$1"; }
```

Space requests out (a second or two between calls; Sourcegraph and GitHub
rate-limit), and stop a source that starts returning 429.

## 1. Code and CI leaks

### Sourcegraph (the GitHub code search that works without a login)

Search the internal identifiers first, then the domain with a secret shape.
Exclude noisy repositories with `-repo:` and keep going until the results are
yours (hunters often exclude 10-15 repos before the real leak shows).

| Query (`sg '<query>'`) | Finds |
|---|---|
| `"{internal}"` (each internal domain or hostname) | code that talks to internal services: configs, scripts, tokens; almost all in scope |
| `"{domain}" /(password|passwd|pwd|secret|token|api[_-]?key|client[_-]?secret|auth)\s*[:=]/ patterntype:regexp` | credentials next to the domain |
| `"{domain}" /(AKIA|ASIA)[A-Z0-9]{16}/ patterntype:regexp` | AWS access keys |
| `"{domain}" /-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/ patterntype:regexp` | private keys |
| `"{domain}" /(jdbc:|mongodb(\+srv)?:\/\/|postgres(ql)?:\/\/|mysql:\/\/|redis:\/\/|amqp:\/\/)/ patterntype:regexp` | connection strings |
| `"{domain}" file:(\.env|\.npmrc|\.pypirc|\.netrc|\.dockercfg|\.git-credentials|credentials|secrets?\.(ya?ml|json)|settings\.py|application\.(ya?ml|properties)|appsettings.*\.json|wp-config\.php|config\.(json|ya?ml|php))$` | config files referencing the target |
| `"{domain}" file:(Podfile|build\.gradle|gradle\.properties|google-services\.json|GoogleService-Info\.plist)$` | mobile build files (the Shopify Podfile pattern) |
| `"{domain}" file:vim_settings\.xml` | IntelliJ settings holding recently pasted secrets ($2,400 in one write-up) |
| `"{domain}" "Authorization: Bearer"` | hard-coded bearer tokens in scripts and tests |
| `"hooks.slack.com/services" "{brand}"` / `"discord.com/api/webhooks" "{brand}"` | live webhooks |
| `"{brand}.jfrog.io"` / `"{brand}.atlassian.net"` / `"{brand}.slack.com"` | tool instances with credentials nearby |
| `repo:^github\.com/ORG/ type:diff select:commit.diff.removed /(password|secret|token|api[_-]?key)/ patterntype:regexp` | secrets removed in a later commit, per organisation or employee (history search needs a `repo:` filter): still in history, often still valid. For a full history sweep use `trufflehog` (below) |

### GitHub organisations and employees

```bash
gh "search/users?q={brand}+type:org"            # the org(s)
gh "orgs/ORG/public_members?per_page=100"        # public members = employees
gh "search/users?q={domain}+in:email"            # accounts using a company email
gh "users/USER/repos?per_page=100&sort=pushed"   # each employee's own repos
gh "users/USER/gists?per_page=100"               # and gists
```

Scan the org and each employee's repositories with full history (verified
secrets only, so the output is short):

```bash
trufflehog github --org=ORG --only-verified --no-update ${GITHUB_TOKEN:+--token=$GITHUB_TOKEN}
trufflehog git https://github.com/USER/REPO --only-verified --no-update
```

Employees' personal repos and forks are where the large payouts came from: a
work config pushed to a personal dotfiles repo, a token in a side project. Only
report what belongs to the target (its domain, its services) and still works.

### CI logs (search with `dork_search`)

| Query | Finds |
|---|---|
| `site:app.travis-ci.com "{brand}"` (travis-ci.org is shut down) | Travis build logs (most leaks are in the environment-variable step) |
| `site:app.circleci.com "{brand}"` | CircleCI build pages |
| `site:gitlab.com "{domain}" inurl:"/-/jobs/"` | public GitLab CI job logs |
| `site:github.com "{brand}" inurl:"/actions/runs/"` | public GitHub Actions runs of the org's repos |

## 3. URL intelligence

`dork_sweep` already covers Wayback, Common Crawl and the latest urlscan pages.
Third-party scanners and threat feeds store full URLs, including tokens that
should never be shared: password-reset and invite links, signed URLs, API keys
in query strings, internal hostnames.

```bash
us "domain:{domain}" > urlscan.txt; otx {domain} > otx.txt
cat urlscan.txt otx.txt | grep -iE 'token=|reset|invite|verify|confirm|signature=|sig=|key=|apikey|access_token|session|code=|password|secret|X-Amz-' | sort -u
cat urlscan.txt otx.txt | cut -d/ -f3 | sort -u     # hostnames: record new ones
```

A live reset or invite token for someone else's account is a finding (report it,
do not use it). Old ones show the URL patterns to test.

## 4. Search-engine arsenal

The sweep has run the rows that only use `inurl:`/`ext:`; run the others with
`dork_search`. `{domain}` = apex, `{brand}` = company name. If an operator-heavy query returns nothing, split it into smaller queries (search
engines cap the number of `OR` terms) rather than dropping it.

**Secrets and sensitive files**

| Query | A hit means / next |
|---|---|
| `site:{domain} ext:log \| ext:txt \| ext:conf \| ext:cnf \| ext:ini \| ext:env \| ext:sh \| ext:bak \| ext:backup \| ext:swp \| ext:old \| ext:~ \| ext:git \| ext:svn \| ext:htpasswd \| ext:htaccess \| ext:json` | juicy extensions in one query (TakSec): fetch each |
| `site:{domain} (ext:env OR ext:ini OR ext:cfg OR ext:conf OR ext:cnf OR ext:properties OR ext:toml)` | config files: DB URLs, keys, SMTP, cloud credentials |
| `site:{domain} (ext:sql OR ext:dbf OR ext:mdb OR ext:sqlite OR ext:db OR ext:dump)` | dumps: confirm served now, sample a few rows, never bulk-download |
| `site:{domain} (ext:bak OR ext:old OR ext:backup OR ext:orig OR ext:save OR ext:swp OR ext:tmp OR ext:zip OR ext:tar OR ext:gz OR ext:7z)` | backups: a source archive is a white-box target |
| `site:{domain} (ext:pem OR ext:key OR ext:ppk OR ext:p12 OR ext:pfx OR intext:"BEGIN RSA PRIVATE KEY" OR intext:"BEGIN OPENSSH PRIVATE KEY")` | private keys: identify what the key opens |
| `site:{domain} (intext:"aws_secret_access_key" OR intext:"AKIA" OR intext:"AccountKey=" OR intext:"x-goog-api-key" OR intext:"private_key_id")` | cloud credentials: validate read-only and stop |
| `site:{domain} (intext:"DB_PASSWORD" OR intext:"DATABASE_URL" OR intext:"mongodb+srv://" OR intext:"jdbc:" OR intext:"Password=")` | connection strings: reachability only |
| `site:{domain} (inurl:"/.git/" OR inurl:"/.svn/" OR inurl:"/.hg/" OR intitle:"index of" ".git")` | VCS metadata: `.git/HEAD`, `config`, rebuild with git-dumper ($10,000 SVN pattern) |
| `site:{domain} (inurl:wp-config OR inurl:configuration.php OR inurl:settings.py OR inurl:appsettings.json OR inurl:web.config OR inurl:application.properties OR inurl:application.yml OR inurl:.npmrc OR inurl:docker-compose)` | framework configs by name |
| `site:{domain} ext:log (intext:password OR intext:token OR intext:secret OR intext:session OR intext:Authorization)` | logs with credentials or sessions |
| `site:{domain} (ext:xls OR ext:xlsx OR ext:csv) (intext:email OR intext:password OR intext:phone OR intext:ssn OR intext:salary)` | personal data: field types and row counts only |
| `site:{domain} ext:json (intext:"client_secret" OR intext:"private_key" OR intext:"api_key" OR intext:"access_token")` | JSON secrets |
| `site:{domain} intitle:"index of" ("backup" OR "db" OR "dump" OR "private" OR ".env" OR "id_rsa" OR "config" OR "credentials")` | sensitive listings |
| `site:{domain} (ext:pdf OR ext:doc OR ext:docx OR ext:ppt OR ext:pptx OR ext:xls OR ext:xlsx) ("confidential" OR "internal use only" OR "not for public release" OR "do not distribute" OR "password")` | internal documents (also read author metadata) |

## Recording and verifying

Record every hit worth checking as a lead:
`leads(action="add", kind="lead", title="lead: <what it is>", ...)` with `<source>: <query>: <url>` as the detail.
Then verify each:

1. **Is it the target's?** Its domain, its services, its employees, its data.
2. **Is it live?** A file still served, a token that still authenticates
   (one read-only call: `secret_validation`), a bucket that still lists.
3. **What does it give?** The real impact, sampled minimally (at most a few
   records), never bulk-downloaded, never used beyond proving access.

Close each with `leads(action="close", ...)` (confirmed or dismissed, with what you checked).
A confirmed secret goes to `secret_validation` and then to a report.

## Discipline

1. **Dorks are recon, not testing.** Nothing here touches the target until you
   verify a hit, and then only to confirm it.
2. **Scope check before follow-up.** A hit on `staging.{domain}` is in scope if
   `{domain}` is; a third party's asset is not, however interesting. On a bug
   bounty program, respect `/workspace/program/exclusions.txt`.
3. **No repetition.** Each query once per apex per scan; record what ran.
4. **Never use a leaked credential beyond proving it works**, never access real
   users' data beyond a minimal sample, never keep or reuse what you found.

## Triage reality

- A dork result is a lead. What gets paid is the vulnerability it gives: a working
  credential with its access, exposed personal data, an unauthenticated function,
  a takeover. Indexed public pages and expired tokens are not findings.
- Third-party leaks (an employee's personal repo, a public Postman workspace) are
  accepted when the secret is the target's and still works; programs often list
  "leaked credentials on third-party sites" separately, so read the policy.

## Reference files

Longer material moved out of this file word for word. Load one when you need it, e.g. `references/platform_sources.md`:

- `references/platform_sources.md` — the full section "2. API and collaboration platforms"; the full section "5. Cloud buckets".
- `references/search_engine_arsenal.md` — the rest of "4. Search-engine arsenal" (the later part of that section).
