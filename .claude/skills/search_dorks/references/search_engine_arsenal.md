# search_dorks: search engine arsenal

Reference material for the `search_dorks` skill, moved out of SKILL.md unchanged.

## 4. Search-engine arsenal (continued)
**Storage**

| Query | A hit means / next |
|---|---|
| `site:s3.amazonaws.com OR site:s3-external-1.amazonaws.com OR site:s3.dualstack.us-east-1.amazonaws.com "{domain}"` (and `"{brand}"`) | S3 objects: test listing, confirm ownership |
| `site:storage.googleapis.com OR site:googleapis.com "{domain}"` | GCS |
| `site:blob.core.windows.net "{domain}"` / `site:dev.azure.com "{domain}"` | Azure blobs (`?restype=container&comp=list`), Azure DevOps repos |
| `site:digitaloceanspaces.com OR site:r2.dev OR site:backblazeb2.com OR site:wasabisys.com "{brand}"` | other object stores |
| `site:firebaseio.com OR site:firebaseapp.com OR site:web.app "{brand}"` | Firebase: `GET /.json`, rules (`firebase` skill) |
| `site:jfrog.io "{domain}"` | Artifactory instances ($15,000 pattern): anonymous repos, credentials |
| `"blob.core.windows.net" "sig=" "{brand}"` | Azure SAS URLs left in pages and docs: check `sp`/`se`/`srt` permissions and expiry |
| `site:files.slack.com "{brand}"` | public Slack file links (paid pattern): confirm unauthenticated access |

**Panels and consoles**

| Query | A hit means / next |
|---|---|
| `site:{domain} (inurl:admin OR inurl:administrator OR inurl:dashboard OR inurl:cpanel OR inurl:portal OR inurl:manage OR inurl:backoffice)` | admin interfaces: check the auth boundary |
| `site:{domain} (intitle:"Grafana" OR intitle:"Kibana" OR intitle:"Jenkins" OR intitle:"Prometheus Time Series" OR intitle:"SonarQube" OR intitle:"Portainer" OR intitle:"Argo CD" OR intitle:"Airflow" OR intitle:"RabbitMQ Management" OR intitle:"Jupyter")` | ops dashboards: anonymous access is a finding |
| `site:{domain} (inurl:phpmyadmin OR inurl:adminer OR inurl:pgadmin OR inurl:mongo-express OR inurl:redis-commander)` | database consoles |
| `site:{domain} (inurl:"/actuator" OR inurl:"/heapdump" OR inurl:"/jolokia" OR intext:"activeProfiles")` | Spring actuators: `/actuator/env`, `/heapdump` |
| `site:{domain} (inurl:"/_debugbar" OR inurl:"/__debug__" OR inurl:"/debug/pprof" OR inurl:"/telescope" OR inurl:"/horizon" OR inurl:"/_profiler" OR inurl:"/_ignition" OR inurl:"/server-status" OR inurl:phpinfo OR inurl:elmah.axd OR inurl:trace.axd)` | debug and profiler endpoints |
| `site:{domain} (inurl:apidocs OR inurl:api-docs OR inurl:swagger OR inurl:api-explorer OR inurl:redoc OR inurl:openapi OR intitle:"Swagger UI" OR inurl:graphiql OR inurl:altair OR inurl:graphql)` | API docs and GraphQL consoles: pull the schema |
| `site:{domain} (inurl:"/manager/html" OR inurl:"/jmx-console" OR inurl:"/web-console" OR inurl:"/solr" OR inurl:"/_cat/indices" OR inurl:"/console/login")` | app-server consoles |
| `site:{domain} (inurl:/content/usergenerated OR inurl:/content/dam OR inurl:/jcr:content OR inurl:/libs/granite OR inurl:/etc/clientlibs OR inurl:/bin/wcm OR inurl:/crx/de)` | Adobe Experience Manager: known AEM bypasses (`aem` paths) |
| `site:{domain} (inurl:"/wp-admin" OR inurl:"/wp-login.php" OR inurl:"/xmlrpc.php" OR inurl:"/wp-json/wp/v2/users")` | WordPress (`wordpress` skill) |
| `site:{domain} inurl:login \| inurl:signin \| intitle:login \| intitle:signin \| inurl:secure` | login surfaces |
| `site:{domain} (inurl:/public/question/ OR inurl:/public/dashboard/)` | Metabase public links: read what data they expose |
| `site:{domain} inurl:/metrics intext:"# HELP"` | Prometheus exporters: internal hostnames and labels |

**Surface and parameters**

| Query | A hit means / next |
|---|---|
| `site:{domain} -www -shop -share -ir -mfa` (extend the exclusions as you go) | forgotten subdomains and pages: record and probe |
| `site:*.{domain} -site:www.{domain}` | indexed subdomains |
| `site:{domain} ext:php inurl:?` / `site:{domain} (ext:asp OR ext:aspx OR ext:jsp OR ext:cfm OR ext:do OR ext:action) inurl:?` | dynamic pages with parameters |
| `site:{domain} inurl:api \| inurl:/rest \| inurl:/v1 \| inurl:/v2 \| inurl:/v3` | API routes |
| `site:{domain} inurl:url= \| inurl:return= \| inurl:next= \| inurl:redirect= \| inurl:redir= \| inurl:ret= \| inurl:r2= \| inurl:page= inurl:&` | open redirect |
| `site:{domain} inurl:http \| inurl:url= \| inurl:path= \| inurl:dest= \| inurl:html= \| inurl:data= \| inurl:domain= \| inurl:page= inurl:&` | SSRF |
| `site:{domain} inurl:include \| inurl:dir \| inurl:detail= \| inurl:file= \| inurl:folder= \| inurl:inc= \| inurl:locate= \| inurl:doc= \| inurl:conf= inurl:&` | LFI |
| `site:{domain} inurl:id= \| inurl:pid= \| inurl:category= \| inurl:cat= \| inurl:action= \| inurl:sid= \| inurl:dir= inurl:&` | SQL injection and IDOR |
| `site:{domain} inurl:q= \| inurl:s= \| inurl:search= \| inurl:query= \| inurl:keyword= \| inurl:lang= inurl:&` | reflected XSS |
| `site:{domain} inurl:cmd \| inurl:exec= \| inurl:query= \| inurl:code= \| inurl:do= \| inurl:run= \| inurl:read= \| inurl:ping= inurl:&` | command injection |
| `site:{domain} inurl:email= \| inurl:phone= \| inurl:name= \| inurl:user= inurl:&` | personal data in URLs (leaks via Referer and logs) |
| `site:{domain} intext:"choose file" \| intext:"select file" \| intext:"upload PDF"` | upload forms |
| `site:{domain} (inurl:oauth OR inurl:authorize OR inurl:saml OR inurl:sso OR inurl:reset OR inurl:forgot OR inurl:register OR inurl:signup OR inurl:invite)` | auth and recovery flows |
| `site:{domain} (inurl:"callback=" OR inurl:"jsonp=" OR inurl:"cb=")` | JSONP |
| `site:{domain} inurl:test \| inurl:env \| inurl:dev \| inurl:staging \| inurl:sandbox \| inurl:debug \| inurl:temp \| inurl:internal \| inurl:demo` | pre-production: weaker controls, test accounts |
| `site:{domain} (ext:action OR ext:do OR ext:cgi OR inurl:"/cgi-bin/" OR ext:asmx OR ext:svc OR inurl:"/_layouts/")` | legacy handlers: version-match known RCEs |

**Errors and disclosure**

| Query | A hit means / next |
|---|---|
| `site:{domain} inurl:"error" \| intitle:"exception" \| intitle:"failure" \| intitle:"server at" \| "database error" \| "SQL syntax" \| "undefined index" \| "unhandled exception" \| "stack trace"` | errors in one query |
| `site:{domain} ("You have an error in your SQL syntax" OR "Warning: mysql_" OR "ORA-01756" OR "SQLSTATE[" OR "PG::SyntaxError" OR "Unclosed quotation mark")` | SQL errors: that parameter is the first SQLi candidate |
| `site:{domain} ("DEBUG = True" OR "Whoops! There was an error" OR "RuntimeError at /" OR "Symfony Exception" OR "Werkzeug Debugger" OR "Action Controller: Exception caught")` | debug mode: environment and secrets; Werkzeug console is RCE |
| `site:{domain} ("Traceback (most recent call last)" OR "Whitelabel Error Page" OR "Server Error in '/' Application" OR "at java.lang")` | stack traces: framework, versions, paths |
| `site:openbugbounty.org inurl:reports intext:"{domain}"` | XSS and redirects already found by others: check whether they are fixed |
| `site:{domain} inurl:token= (inurl:reset OR inurl:verify OR inurl:confirm OR inurl:invite_code=)` | reset, confirm and invite links indexed by Google (paid pattern): test whether still valid, report, never use |
| `site:{domain} ext:map intext:sourcesContent` | source maps with original source: download, mine for secrets and routes |
| `site:{domain} ext:har intext:"Authorization"` | HAR files with live tokens: validate once, stop |
| `site:{domain} (ext:tfstate OR ext:tfvars)` | Terraform state and variables: resource IDs and keys, stop at proof |

**Advanced chained (low noise; more in `dork_library` sections 1 and 6)**

| Query | A hit means / next |
|---|---|
| `site:{domain} inurl:"X-Amz-Signature=" OR inurl:"GoogleAccessId=" OR inurl:"sv=" inurl:"sig="` | signed storage URLs indexed: check expiry and permissions (`sp=`), stop |
| `site:{domain} inurl:"code=" inurl:"state=" inurl:callback -inurl:error` | OAuth callbacks with codes in the index: report only if still redeemable |
| `site:{domain} ext:env intext:"APP_ENV=production" intext:"DB_HOST=" -intext:"your_" -intext:"example"` | real production env file: validate reachability only, stop |
| `site:{domain} intext:"Werkzeug Debugger" OR intext:"You're seeing this error because you have DEBUG = True"` | live debug console or page: report, never use the console |
| `site:{domain} inurl:/actuator/env OR inurl:/actuator/heapdump OR inurl:/actuator/configprops` | Spring Actuator: read property names, never download a heap dump |
| `site:notion.site OR site:airtable.com/shr OR site:app.box.com/s "{brand}" internal` | SaaS share links of the target: read the first screen, stop |
| `site:{domain} ext:map intext:"sourcesContent" intext:"apiKey" OR intext:"secret"` | source maps embedding secrets: download once, grep |
| `https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&filter=original:.*\.(sql\|bak\|zip\|env\|pem)$&filter=statuscode:200` | archived backups and keys that once returned 200: check live copy |

**Exposure by IP**: `rip <IP>` for each origin IP (not a CDN) lists the other
sites it hosts (virtual hosts: confirm ownership before testing them).
`idb <IP>` for every resolved IP that is not a CDN: open
ports and known CVEs from Shodan, with no key. With a Shodan or Censys key the
strongest scoped queries are `ssl.cert.subject.cn:"{domain}"`, `ssl:"{brand}"`,
`org:"<Company>"`, `http.favicon.hash:<hash of the target favicon>` (finds
origin servers behind the CDN) and `http.title:"<login page title>"`.
