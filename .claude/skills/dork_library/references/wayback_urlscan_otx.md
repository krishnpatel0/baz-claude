# dork_library: wayback urlscan otx

Reference material for the `dork_library` skill, moved out of SKILL.md unchanged.

## 4. Wayback, urlscan, OTX and Common Crawl

Historical URL stores hold removed files, old API routes, tokens and internal
hosts. `dork_sweep` fetches the list and runs the patterns and CDX filters below for
you; the commands are for going further by hand. Keep each result as a lead, not a
finding.

```bash
# every archived URL of the apex and subdomains
curl -s "https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey" > wb.txt
# Common Crawl index (newest ids: https://index.commoncrawl.org/collinfo.json)
curl -s "https://index.commoncrawl.org/CC-MAIN-2026-51-index?url=*.{domain}&output=json&fl=url" | jq -r .url > cc.txt
```

| Pattern (grep -iE on the URL list) | Finds | Next |
|---|---|---|
| `\.(sql\|bak\|backup\|old\|orig\|zip\|tar\|gz\|7z\|rar)(\?\|$)` | removed backups and dumps | fetch the archived copy, check live |
| `\.(env\|ini\|conf\|cfg\|config\|properties\|toml\|yaml\|yml)(\?\|$)` | config files | fetch, validate secrets |
| `\.(pem\|key\|pfx\|p12\|ppk\|jks\|kdbx)(\?\|$)` | key material | fetch, stop |
| `\.(log\|txt)(\?\|$)` with `error\|debug\|access` | logs | fetch, read |
| `\.(xls\|xlsx\|csv\|doc\|docx\|pdf\|pptx)(\?\|$)` | documents | fetch, read metadata |
| `\.(json\|xml)(\?\|$)` with `api\|export\|config` | data and config responses | fetch |
| `/\.git/\|/\.svn/\|/\.hg/\|/\.DS_Store` | VCS metadata once exposed | check live, git-dumper |
| `/(admin\|administrator\|manage\|console\|dashboard\|panel)` | historic admin paths | probe live |
| `/(swagger\|api-docs\|openapi\|graphql\|graphiql)` | API docs | probe live |
| `/(actuator\|heapdump\|env\|jolokia\|phpinfo\|server-status)` | debug endpoints | probe live |
| `[?&](token\|access_token\|auth\|api_key\|apikey\|key\|secret\|password\|pwd)=` | credentials in query strings | validate, stop |
| `[?&](reset\|invite\|verify\|confirm\|code\|signature\|sig\|expires)=` | reset, invite and signed links | test replay (own accounts) |
| `[?&](redirect\|redirect_uri\|return\|returnTo\|next\|url\|dest\|continue)=` | redirect and SSRF params | test |
| `[?&](file\|path\|page\|include\|template\|doc\|download)=` | LFI and traversal params | test |
| `[?&](id\|uid\|user_id\|account\|order\|invoice)=[0-9]+` | numeric object IDs | IDOR test (own objects) |
| `/(api\|rest\|v[0-9])/` | API routes, old versions | probe old versions for missing auth |
| `/(upload\|uploads\|files\|attachments\|media)/` | storage paths | note naming pattern, IDOR test |
| `X-Amz-Signature\|X-Goog-Signature\|sig=.*se=` | signed storage URLs | check expiry and scope |
| `/wp-content/uploads/.*\.(sql\|zip\|csv\|xlsx)` | data files in WP uploads | fetch, stop |
| `amazonaws\.com\|blob\.core\.windows\.net\|storage\.googleapis\.com\|digitaloceanspaces\.com` | bucket names referenced | test listing |

| urlscan query (`us '<query>'`) | Finds | Next |
|---|---|---|
| `domain:{domain}` | all scanned URLs of the apex | grep with the patterns above |
| `page.domain:{domain} AND page.url:*token*` | tokens in scanned URLs | validate, stop |
| `page.domain:{domain} AND (page.url:*reset* OR page.url:*invite* OR page.url:*verify*)` | live recovery links | test, report |
| `page.domain:{domain} AND page.url:*redirect*` | redirect URLs | test |
| `page.domain:{domain} AND page.url:*.env` | env files | fetch, stop |
| `page.domain:{domain} AND filename:*.map` | source maps | download, mine |
| `domain:{domain} AND task.method:automatic AND page.status:200 AND page.url:*admin*` | admin pages seen live | probe |
| `page.domain:{domain} AND page.title:"Index of"` | listings | list, stop |
| `page.domain:{domain} AND (page.title:"Swagger UI" OR page.title:"GraphiQL")` | API consoles | pull spec |
| `page.domain:{domain} AND page.title:"phpMyAdmin"` | DB consoles | check auth |
| `hash:<sha256 of homepage> AND NOT page.domain:{domain}` | clones and origin copies | verify ownership |
| `page.ip:<ip> AND NOT page.domain:{domain}` | other hosts on a target IP | verify ownership |
| `page.asn:AS<number>` | org ASN pivot (proven ranges only) | record hosts |
| `page.tlsIssuer:"{brand}"` | internal CA certs | record hosts |
| `certificate.subject_cn:{domain}` | scans of cert-matched hosts | record |
| `task.url:*{domain}* AND page.url:*docs.google.com*` | pages linking Google Docs | read |
| `task.url:*{domain}* AND (page.url:*s3.amazonaws.com* OR page.url:*blob.core.windows.net*)` | pages referencing buckets | test listing |

OTX: `https://otx.alienvault.com/api/v1/indicators/domain/{domain}/url_list`
(already wrapped as `otx {domain}`); grep it with the same patterns.

### Advanced: runnable CDX, urlscan and Common Crawl filters

Wayback CDX filters run server-side (`filter=`, `collapse=`, `from`/`to`), so
they cut transfer and noise. `{domain}` is the apex. Pipe through `sort -u`;
`statuscode:200` limits to captures that served content.

| Query | Finds | Next |
|---|---|---|
| `https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&filter=original:.*\.(sql\|bak\|zip\|tar\.gz\|7z\|env\|pem\|key\|kdbx)$&filter=statuscode:200` | archived backups, env and keys that returned 200 | fetch snapshot, check live, stop |
| `https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&filter=original:.*(token\|access_token\|api_key\|apikey\|secret\|password)=` | credentials in archived query strings | validate once, stop |
| `https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&filter=original:.*[?&](redirect\|redirect_uri\|return\|returnTo\|next\|url\|dest\|continue\|callback)=http` | redirect and SSRF params holding URLs | test, stop |
| `https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&filter=original:.*[?&](file\|path\|page\|include\|template\|doc\|download\|dir)=` | LFI and traversal params | test own host paths, stop |
| `https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&filter=original:.*[?&](debug\|test\|admin\|dev\|internal\|trace)=` | debug and privilege params | test on own account |
| `https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&filter=original:.*/(api\|rest)/v[0-9]+/` | versioned API routes (old versions) | probe old versions for missing auth |
| `https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&filter=original:.*/(v0\|v1\|beta\|legacy\|old\|internal)/` | legacy and internal API prefixes | probe |
| `https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&filter=original:.*\.(js\|json)$&filter=statuscode:200` | JS and JSON assets for endpoint mining | download, grep routes and keys |
| `https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&filter=original:.*\.map$` | source maps | download, mine |
| `https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&filter=original:.*\.(xls\|xlsx\|csv\|doc\|docx\|pdf\|pptx)$&filter=statuscode:200` | documents | read metadata only |
| `https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&filter=original:.*(actuator\|heapdump\|phpinfo\|server-status\|jolokia\|swagger\|graphiql\|\.git/\|\.svn/)` | debug and VCS paths ever seen | probe live, stop |
| `https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&filter=original:.*X-Amz-Signature\|.*GoogleAccessId\|.*[?&]sig=` | signed URLs captured | check expiry, stop |
| `https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&filter=original:.*(reset\|invite\|verify\|confirm\|magic).*[?&](token\|code\|key)=` | recovery and invite links | test own-account equivalents, report |
| `https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&filter=mimetype:application/(json\|xml)&filter=statuscode:200` | archived API responses | fetch, read leaked fields |
| `https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&filter=statuscode:30[12]&filter=original:.*[?&]url=` | redirect endpoints that redirected | test |
| `https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original,timestamp&collapse=urlkey&from=2015&to=2020&filter=statuscode:200` | older endpoints (before hardening) | diff against live |
| `https://web.archive.org/cdx/search/cdx?url={domain}/robots.txt&output=text&fl=timestamp,original&collapse=digest` | every distinct robots.txt revision | diff for removed Disallow paths |
| `https://web.archive.org/cdx/search/cdx?url=*.{domain}&matchType=domain&output=text&fl=original&collapse=urlkey&filter=original:.*(staging\|dev\|uat\|internal\|test)\.` | env subdomains ever archived | resolve, probe |
| `https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&filter=original:.*/(upload\|uploads\|files\|attachments)/.*[0-9a-f]{8}` | upload paths with id-like names | pattern for IDOR on own files |
| `https://index.commoncrawl.org/CC-MAIN-2026-51-index?url=*.{domain}/*&output=json&fl=url,status,mime&filter==status:200&filter=~url:.*(\.env\|\.git\|\.sql\|backup\|config)` | Common Crawl captured config and backups | fetch WARC range, stop |
| `https://index.commoncrawl.org/CC-MAIN-2026-51-index?url=*.{domain}/*&output=json&fl=url&filter=~url:.*[?&](token\|key\|secret\|password)=` | tokens in crawled URLs | validate once, stop |
| `https://index.commoncrawl.org/CC-MAIN-2026-51-index?url=*.{domain}&matchType=domain&output=json&fl=url&filter=mime:application/json` | crawled JSON APIs | read |
| `https://otx.alienvault.com/api/v1/indicators/hostname/{domain}/url_list?limit=500&page=1` | OTX URL list per hostname | grep with the patterns above |
| `https://urlscan.io/api/v1/search/?q=page.domain:{domain}%20AND%20page.url:*token*&size=100` | urlscan hits with tokens | validate once, stop |
| `https://urlscan.io/api/v1/search/?q=domain:{domain}%20AND%20(page.url:*reset*%20OR%20page.url:*invite*%20OR%20page.url:*magic*)&size=100` | live recovery links | test, report |
| `https://urlscan.io/api/v1/search/?q=page.domain:{domain}%20AND%20(page.url:*X-Amz-Signature*%20OR%20page.url:*GoogleAccessId*%20OR%20page.url:*sig=*)&size=100` | scanned signed URLs | check expiry |
| `https://urlscan.io/api/v1/search/?q=page.domain:{domain}%20AND%20page.url:*access_token*&size=100` | OAuth tokens in scanned URLs | validate once |
| `https://urlscan.io/api/v1/search/?q=page.domain:{domain}%20AND%20(page.url:*.env%20OR%20page.url:*.sql%20OR%20page.url:*.bak%20OR%20page.url:*.pem)&size=100` | sensitive files scanned | fetch once |
| `https://urlscan.io/api/v1/search/?q=domain:{domain}%20AND%20page.status:200%20AND%20page.title:(%22Swagger%20UI%22%20OR%20%22Jenkins%22%20OR%20%22Grafana%22%20OR%20%22Kibana%22)&size=100` | ops UIs scanned live | check auth |
| `https://urlscan.io/api/v1/search/?q=task.url:*{domain}*%20AND%20page.domain:(docs.google.com%20OR%20notion.site%20OR%20airtable.com%20OR%20app.box.com)&size=100` | scans where the target links to share sites | read |
| `https://urlscan.io/api/v1/search/?q=hash:<sha256>%20AND%20NOT%20page.domain:{domain}&size=100` | same page on other hosts | verify ownership |
| `https://urlscan.io/api/v1/search/?q=page.domain:{domain}%20AND%20date:>now-30d%20AND%20page.url:*admin*&size=100` | recent admin URLs | probe |
