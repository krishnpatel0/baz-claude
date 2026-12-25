# dork_library: google bing

Reference material for the `dork_library` skill, moved out of SKILL.md unchanged.

## 1. Google / Bing

### Secrets and config files

| Query | Finds | Next |
|---|---|---|
| `site:{domain} ext:env intext:DB_PASSWORD` | Laravel/Node `.env` with DB password | validate reachability only, stop |
| `site:{domain} ext:env intext:APP_KEY` | Laravel app key (decrypt/RCE chain) | record key, stop |
| `site:{domain} ext:env intext:AWS_ACCESS_KEY_ID` | cloud keys in env files | validate with sts get-caller-identity, stop |
| `site:{domain} ext:yml intext:password inurl:database` | Rails/Symfony `database.yml` | confirm served now, stop |
| `site:{domain} inurl:config/secrets.yml` | Rails secrets | record secret_key_base, stop |
| `site:{domain} inurl:local_settings.py` | Django local overrides with DB creds | confirm, stop |
| `site:{domain} inurl:parameters.yml intext:secret` | Symfony parameters | record, stop |
| `site:{domain} inurl:wp-config.php.bak` | WordPress config backup (served as text) | confirm DB creds present, stop |
| `site:{domain} inurl:wp-config.php.old OR inurl:wp-config.php~ OR inurl:wp-config.txt` | WP config variants | same |
| `site:{domain} inurl:.env.bak OR inurl:.env.old OR inurl:.env.local OR inurl:.env.production` | env variants | fetch, stop |
| `site:{domain} inurl:config.php.bak OR inurl:config.inc.php OR inurl:configuration.php-dist` | PHP config backups | fetch, stop |
| `site:{domain} inurl:.htpasswd` | password hashes | confirm, stop |
| `site:{domain} ext:properties intext:password` | Java properties | confirm, stop |
| `site:{domain} ext:properties intext:aws.secret` | AWS secret in Java props | validate, stop |
| `site:{domain} ext:json intext:refresh_token` | OAuth refresh tokens | validate once, stop |
| `site:{domain} ext:json intext:"client_secret" intext:"redirect_uris"` | OAuth client file (Google `client_secret.json`) | record, stop |
| `site:{domain} ext:xml intext:"<password>"` | XML configs with passwords (Tomcat users, Maven settings) | confirm, stop |
| `site:{domain} inurl:settings.xml intext:"<server>" intext:password` | Maven `settings.xml` repo creds | validate, stop |
| `site:{domain} inurl:tomcat-users.xml` | Tomcat manager credentials | confirm, stop |
| `site:{domain} inurl:.pypirc intext:password` | PyPI upload credentials | confirm, stop |
| `site:{domain} inurl:.dockercfg OR inurl:.docker/config.json` | registry credentials | confirm, stop |
| `site:{domain} inurl:.git-credentials` | stored git creds | confirm, stop |
| `site:{domain} inurl:.netrc intext:password` | netrc creds | confirm, stop |
| `site:{domain} inurl:credentials intext:aws_access_key_id` | `~/.aws/credentials` copied to webroot | validate, stop |
| `site:{domain} inurl:id_rsa OR inurl:id_dsa OR inurl:id_ed25519` | SSH private keys | identify what it opens, stop |
| `site:{domain} intext:"BEGIN PGP PRIVATE KEY BLOCK"` | PGP private key | record, stop |
| `site:{domain} ext:ovpn intext:"auth-user-pass"` | VPN config (often with embedded key) | record, stop |
| `site:{domain} ext:rdp intext:"username:s:"` | saved RDP connection | record host, stop |
| `site:{domain} ext:kdbx OR ext:kdb` | KeePass databases | record, stop |
| `site:{domain} ext:tfstate OR inurl:terraform.tfstate` | Terraform state: keys, resource IDs | confirm, stop |
| `site:{domain} ext:tfvars intext:password` | Terraform variables | confirm, stop |
| `site:{domain} inurl:.terraform OR inurl:.terraformrc` | Terraform dir/CLI creds | confirm, stop |
| `site:{domain} inurl:serverless.yml OR inurl:.serverless` | serverless config with env | read, stop |
| `site:{domain} inurl:docker-compose.yml intext:environment` | compose files with env secrets | read, stop |
| `site:{domain} inurl:Dockerfile intext:ENV intext:KEY` | Dockerfile baked secrets | read, stop |
| `site:{domain} inurl:.gitlab-ci.yml OR inurl:.travis.yml OR inurl:Jenkinsfile` | CI config served by web server | read, stop |
| `site:{domain} inurl:.bash_history OR inurl:.zsh_history OR inurl:.mysql_history` | shell history with commands and passwords | read, stop |
| `site:{domain} inurl:.ssh/known_hosts OR inurl:.ssh/config` | SSH layout of internal hosts | record hosts, stop |
| `site:{domain} inurl:sftp-config.json OR inurl:.ftpconfig OR inurl:filezilla.xml` | SFTP/FTP creds from editors | read, stop |
| `site:{domain} inurl:.vscode/sftp.json` | VS Code SFTP plugin creds | read, stop |
| `site:{domain} inurl:.idea/workspace.xml` | JetBrains workspace, DB sources | read, stop |
| `site:{domain} inurl:.DS_Store` | directory listing leak | parse with ds_store reader, stop |
| `site:{domain} inurl:composer.json OR inurl:package.json OR inurl:Gemfile.lock` | dependency manifest served from webroot | map versions to CVEs |
| `site:{domain} inurl:swagger.json OR inurl:openapi.json OR inurl:openapi.yaml` | API definitions with servers and keys | pull full spec |
| `site:{domain} inurl:firebase.json OR inurl:.firebaserc` | Firebase project IDs | test project rules |
| `site:{domain} inurl:google-services.json OR inurl:GoogleService-Info.plist` | mobile Firebase config | test the keys' restrictions |
| `site:{domain} inurl:config.js intext:apiKey` | client config with keys | validate key scope |
| `site:{domain} ext:js intext:"AIza"` | Google API keys in scripts | test API restrictions, stop |
| `site:{domain} ext:js intext:"sk_live_"` | Stripe live secret in script | validate read-only, stop |
| `site:{domain} ext:js intext:"AKIA"` | AWS keys in script | validate, stop |
| `site:{domain} ext:js intext:"-----BEGIN"` | embedded private key | record, stop |
| `site:{domain} ext:js (intext:"client_secret" OR intext:"clientSecret")` | OAuth secrets shipped to browser | validate, stop |
| `site:{domain} ext:log intext:"Authorization: Bearer"` | logs with tokens | validate, stop |
| `site:{domain} ext:log intext:"exception" intext:"at com."` | Java app logs | read paths and hosts |
| `site:{domain} ext:log inurl:access OR inurl:error OR inurl:debug` | server logs with URLs and tokens | confirm, stop |
| `site:{domain} inurl:storage/logs/laravel.log` | Laravel log (stack traces, tokens) | read, stop |
| `site:{domain} inurl:wp-content/debug.log` | WordPress debug log | read, stop |
| `site:{domain} inurl:npm-debug.log OR inurl:yarn-error.log` | tooling logs with paths and tokens | read, stop |
| `site:{domain} ext:sh intext:password OR intext:curl intext:Authorization` | deploy scripts with creds | read, stop |
| `site:{domain} ext:ps1 intext:password OR intext:ConvertTo-SecureString` | PowerShell with creds | read, stop |
| `site:{domain} ext:py intext:password OR intext:api_key` | scripts served from webroot | read, stop |
| `site:{domain} ext:inc intext:password OR intext:mysql_connect` | PHP includes served as text | read, stop |
| `site:{domain} ext:conf intext:password OR inurl:nginx.conf OR inurl:httpd.conf` | server configs | read internal hosts, stop |
| `site:{domain} intext:"DOCUMENT_ROOT" intext:"SERVER_ADDR" ext:php` | phpinfo variants | same |

### Backups and dumps

| Query | Finds | Next |
|---|---|---|
| `site:{domain} intitle:"index of" "backup.sql"` | SQL dumps in a listing | confirm size, sample header only |
| `site:{domain} intitle:"index of" "dump.sql" OR "db.sql" OR "database.sql"` | named dumps | same |
| `site:{domain} intitle:"index of" "backup.zip" OR "backup.tar.gz" OR "site.zip" OR "www.zip"` | full-site archives | HEAD only, note size |
| `site:{domain} ext:sql intext:"INSERT INTO"` | dump contents indexed | confirm served, sample, stop |
| `site:{domain} ext:sql intext:"CREATE TABLE" intext:"users"` | schema dump with users table | same |
| `site:{domain} ext:sql intext:"phpMyAdmin SQL Dump"` | phpMyAdmin exports | same |
| `site:{domain} ext:sql intext:"mysqldump"` | mysqldump files | same |
| `site:{domain} ext:dump OR ext:dmp OR ext:bak intext:"PostgreSQL database dump"` | pg_dump files | same |
| `site:{domain} ext:csv intext:"password" intext:"email"` | user export CSV | field names and row count only |
| `site:{domain} inurl:backup ext:zip OR ext:tar OR ext:gz OR ext:rar` | backup archives by path | HEAD, note size |
| `site:{domain} inurl:/backup/ OR inurl:/backups/ OR inurl:/bak/ OR inurl:/old/` | backup directories | list, stop |
| `site:{domain} inurl:/db/ OR inurl:/database/ OR inurl:/dumps/ OR inurl:/export/` | database directories | list, stop |
| `site:{domain} inurl:site.tar OR inurl:site.zip OR inurl:www.tar.gz OR inurl:public_html.zip` | source archive | HEAD, white-box target |
| `site:{domain} inurl:web.zip OR inurl:src.zip OR inurl:source.zip OR inurl:code.zip` | source archives | same |
| `site:{domain} intitle:"index of" "wwwroot.zip" OR "html.tar.gz" OR "public.zip"` | webroot archives | same |
| `site:{domain} inurl:.sql.gz OR inurl:.sql.zip OR inurl:.sql.bz2` | compressed dumps | HEAD, stop |
| `site:{domain} inurl:.bak OR inurl:.old OR inurl:.orig OR inurl:.save OR inurl:~ ext:php` | source backups served as text | read once, stop |
| `site:{domain} ext:swp OR ext:swo` | vim swap files with source | fetch, stop |
| `site:{domain} inurl:.zip intitle:"index of" "export"` | exports | HEAD, stop |
| `site:{domain} ext:mdb OR ext:accdb` | Access databases | HEAD, stop |
| `site:{domain} ext:bson OR ext:ldif OR ext:dit` | Mongo, LDAP, AD dumps | HEAD, stop |
| `site:{domain} ext:pcap OR ext:har` | captures and HAR with tokens | confirm, stop |
| `site:{domain} ext:ica OR ext:vmdk OR ext:ova OR ext:iso inurl:backup` | VM and image backups | HEAD, stop |

### Documents and PII

| Query | Finds | Next |
|---|---|---|
| `site:{domain} ext:pdf intitle:FOUO` | For Official Use Only PDFs (public-sector programs) | report, do not redistribute |
| `site:{domain} ext:xlsx OR ext:xls intext:"ssn" OR intext:"date of birth"` | spreadsheets with identity data | field names and row count only |
| `site:{domain} ext:xlsx OR ext:csv intext:"password"` | credential sheets | sample 1 row, stop |
| `site:{domain} ext:xlsx OR ext:csv intext:"api key" OR intext:"secret"` | key inventories | same |
| `site:{domain} ext:xls OR ext:xlsx intext:"customer" intext:"email" intext:"phone"` | customer lists | counts only |
| `site:{domain} ext:csv intext:"first name" intext:"last name" intext:"email"` | people exports | counts only |
| `site:{domain} ext:csv OR ext:xlsx intext:"iban" OR intext:"card number"` | payment data | counts only |
| `site:{domain} ext:docx OR ext:doc intext:"username" intext:"password"` | credential docs | sample, stop |
| `site:{domain} ext:docx OR ext:pdf intext:"VPN" intext:"password"` | onboarding docs with VPN creds | sample, stop |
| `site:{domain} ext:pdf intext:"penetration test" OR intext:"vulnerability assessment"` | pentest reports (leaked findings) | note, report |
| `site:{domain} ext:pdf intext:"architecture" intext:"internal"` | internal design docs | record hostnames |
| `site:{domain} ext:pptx OR ext:ppt intext:"internal" intext:"roadmap"` | internal slides | record |
| `site:{domain} ext:pdf OR ext:docx intext:"invoice" intext:"bank"` | financial documents | counts only |
| `site:{domain} ext:pdf intext:"employee" intext:"salary"` | HR documents | counts only |
| `site:{domain} ext:pdf OR ext:docx intext:"contract" intext:"signed"` | contracts | record |
| `site:{domain} inurl:/uploads/ OR inurl:/upload/ ext:pdf intext:"passport"` | identity scans in upload dirs | confirm, stop |
| `site:{domain} inurl:/wp-content/uploads/ ext:xlsx OR ext:csv OR ext:sql` | non-media files in WP uploads | fetch, stop |
| `site:{domain} inurl:/wp-content/uploads/ ext:pdf intext:"confidential"` | WP uploads with confidential PDFs | same |
| `site:{domain} inurl:/sites/default/files/ ext:sql OR ext:xlsx OR ext:csv` | Drupal files directory | same |
| `site:{domain} inurl:/media/ ext:sql OR ext:csv OR ext:zip` | Magento/Django media with data | same |
| `site:{domain} inurl:/export OR inurl:/exports ext:csv` | export directories | counts only |
| `site:{domain} inurl:/reports/ ext:pdf OR ext:xlsx intext:"internal"` | internal reports | record |
| `site:{domain} inurl:/invoices/ OR inurl:/receipts/ ext:pdf` | guessable invoice storage (IDOR pivot) | pattern for IDOR test |
| `site:{domain} inurl:/documents/ OR inurl:/attachments/ OR inurl:/files/ ext:pdf` | attachment storage paths | note naming pattern |
| `site:{domain} ext:pdf inurl:token OR inurl:signature OR inurl:expires` | signed document URLs indexed | check expiry and reuse |
| `site:{domain} inurl:download.php?file= OR inurl:download?file= OR inurl:getfile?name=` | file-fetch endpoints | test traversal |
| `site:{domain} inurl:/proxy?url= OR inurl:/image?url= OR inurl:/fetch?url=` | proxy and fetch endpoints | SSRF candidates |

### Admin panels and dashboards

| Query | Finds | Next |
|---|---|---|
| `site:{domain} inurl:/dashboard/snapshot` | public Grafana snapshots | read, report data |
| `site:{domain} intitle:"Sign in [Jenkins]" OR inurl:/securityRealm/` | Jenkins login | version, anonymous jobs |
| `site:{domain} inurl:/jenkins/ intext:"Manage Jenkins"` | Jenkins with admin menus visible | confirm, stop |
| `site:{domain} intitle:"Alertmanager"` | Alertmanager | read alerts and silences |
| `site:{domain} intitle:"Rundeck" inurl:/user/login` | Rundeck | version, default creds documented |
| `site:{domain} intitle:"Rancher"` | Rancher | version |
| `site:{domain} intitle:"Kubernetes Dashboard"` | k8s dashboard | skip-login check |
| `site:{domain} intitle:"Traefik" intext:"Providers"` | Traefik dashboard | read routes |
| `site:{domain} intitle:"Consul by HashiCorp"` | Consul UI | read services, KV |
| `site:{domain} intitle:"Vault" inurl:/ui/vault` | HashiCorp Vault UI | seal state, stop |
| `site:{domain} intitle:"Nexus Repository Manager"` | Nexus | anonymous repos |
| `site:{domain} intitle:"Artifactory" inurl:/ui/` | Artifactory | anonymous repos |
| `site:{domain} intitle:"TeamCity" inurl:/login.html` | TeamCity | guest login |
| `site:{domain} intitle:"Bamboo" inurl:/userlogin` | Bamboo | anonymous plans |
| `site:{domain} intitle:"GitLab" inurl:/explore` | GitLab public projects | list projects, mine source |
| `site:{domain} intitle:"Gitea" intext:"Powered by Gitea"` | Gitea | public repos |
| `site:{domain} intitle:"Gerrit Code Review"` | Gerrit | public changes |
| `site:{domain} intitle:"Sentry" inurl:/auth/login` | self-hosted Sentry | anonymous org, DSNs |
| `site:{domain} intitle:"Metabase" inurl:/auth/login` | Metabase | public questions, setup |
| `site:{domain} inurl:/public/question/ OR inurl:/public/dashboard/` | Metabase public links | read data exposed |
| `site:{domain} intitle:"Redash" inurl:/login` | Redash | public dashboards |
| `site:{domain} intitle:"Apache Superset" inurl:/login` | Superset | default creds documented |
| `site:{domain} intitle:"Zabbix" inurl:zabbix.php` | Zabbix | guest access |
| `site:{domain} intitle:"Nagios" inurl:/nagios` | Nagios | host inventory |
| `site:{domain} intitle:"Netdata dashboard"` | Netdata | read metrics and hosts |
| `site:{domain} intitle:"Graylog" inurl:/search` | Graylog | read logs |
| `site:{domain} intitle:"Splunk" inurl:/en-US/account/login` | Splunk | version |
| `site:{domain} intitle:"Apache Kafka" OR intitle:"Kafdrop" OR intitle:"AKHQ" OR intitle:"Kafka UI"` | Kafka UIs | topic list |
| `site:{domain} intitle:"MLflow" OR intitle:"Streamlit" OR intitle:"Gradio"` | ML tooling | read, stop |
| `site:{domain} intitle:"Webmin" OR intitle:"Cockpit" OR intitle:"cPanel" inurl:2083 OR inurl:10000` | host panels | version |
| `site:{domain} intitle:"Kong Manager" OR intitle:"Konga"` | Kong admin | read routes |
| `site:{domain} intitle:"MinIO Console"` | MinIO | version, anonymous buckets |
| `site:{domain} intitle:"Mailpit" OR intitle:"MailHog" OR intitle:"smtp4dev"` | dev mail catchers (reset links inside) | read, stop |
| `site:{domain} intitle:"Keycloak" inurl:/auth/admin OR inurl:/admin/master` | Keycloak admin | realm list, open registration |
| `site:{domain} intitle:"Selenium Grid" OR inurl:/wd/hub` | Selenium Grid | session API reachable |
| `site:{domain} intitle:"Docker Registry" OR inurl:/v2/_catalog` | Docker registry | catalog, pull manifests |
| `site:{domain} inurl:/h2-console OR inurl:/console intitle:"H2 Console"` | H2 console (RCE class) | report, stop |
| `site:{domain} inurl:/nginx_status OR inurl:/stub_status` | nginx status | version, stop |
| `site:{domain} inurl:/php-fpm/status OR inurl:/fpm-status` | PHP-FPM status | read, stop |
| `site:{domain} inurl:/.well-known/jwks.json OR inurl:/.well-known/openid-configuration` | IdP metadata | map endpoints and issuers |
| `site:{domain} inurl:/admin/login OR inurl:/admin/login.php OR inurl:/administrator/index.php` | admin logins | check default creds documented |
| `site:{domain} inurl:/admin intext:"Dashboard" intext:"Logout" -intext:"Sign in"` | admin pages rendered without login | confirm unauth, stop |
| `site:{domain} inurl:/cms/ OR inurl:/backend/ OR inurl:/manage/ OR inurl:/control/ intitle:login` | CMS back ends | check auth |
| `site:{domain} intitle:"Control Panel" OR intitle:"Admin Console" OR intitle:"Management Console"` | generic consoles | check auth |
| `site:{domain} intitle:"Welcome to nginx!" OR intitle:"Apache2 Ubuntu Default Page"` | default pages (unconfigured or forgotten host) | probe vhost, record IP |
| `site:{domain} intitle:"IIS Windows Server" OR intitle:"Test Page for the Apache HTTP Server"` | default server pages | same |

### Errors and debug

| Query | Finds | Next |
|---|---|---|
| `site:{domain} intext:"Fatal error" intext:"on line" ext:php` | PHP fatals with paths | read paths |
| `site:{domain} intext:"Warning: include" OR intext:"Warning: require" intext:"failed to open stream"` | PHP include errors (LFI hint) | test file param |
| `site:{domain} intext:"Uncaught exception" intext:"Stack trace:" intext:"thrown in"` | PHP stack traces | read paths |
| `site:{domain} intext:"Request Method:" intext:"Request URL:" intext:"Django Version:"` | Django debug 404/500 | read settings |
| `site:{domain} intext:"Whoops, looks like something went wrong"` | Laravel debug | check `APP_DEBUG`, ignition |
| `site:{domain} intext:"Ignition" intext:"Laravel" intext:"stack"` | Laravel Ignition debug | `_ignition` RCE class if old |
| `site:{domain} intext:"Rails.root:" intext:"Application Trace"` | Rails dev error | read paths |
| `site:{domain} intext:"Symfony Exception" OR intext:"Symfony Profiler"` | Symfony debug | `_profiler` |
| `site:{domain} intext:"Express" intext:"at Layer.handle"` | Node stack traces | read paths and modules |
| `site:{domain} intext:"Cannot GET /" OR intext:"Cannot POST /"` | Express routes | note framework |
| `site:{domain} intext:"ORA-00933" OR intext:"ORA-01756" OR intext:"ORA-00921"` | Oracle errors | SQLi candidate |
| `site:{domain} intext:"Microsoft OLE DB Provider" OR intext:"ODBC SQL Server Driver"` | MSSQL errors | SQLi candidate |
| `site:{domain} intext:"pg_query()" OR intext:"PG::" OR intext:"PSQLException"` | PostgreSQL errors | SQLi candidate |
| `site:{domain} intext:"MongoError" OR intext:"MongoServerError"` | Mongo errors | NoSQLi candidate |
| `site:{domain} intext:"java.lang." intext:"at org.springframework"` | Java traces with Spring | read versions |
| `site:{domain} intext:"javax.servlet.ServletException" OR intext:"org.apache.jasper"` | servlet errors | read versions |
| `site:{domain} intext:"Powered by Tomcat" intext:"Apache Tomcat/"` | Tomcat version leak | version to CVE |
| `site:{domain} intext:"Index of /" intext:"Apache/" intext:"Server at"` | listings with server version | read |
| `site:{domain} intext:"mod_perl" OR intext:"mod_python" intext:"Error"` | module errors | version |
| `site:{domain} intext:"Call Stack" intext:"Microsoft.AspNetCore"` | ASP.NET Core dev exception | read paths, secrets |
| `site:{domain} intext:"ElmahHandler" OR inurl:elmah.axd` | ELMAH error log viewer | read session ids, stop |
| `site:{domain} inurl:trace.axd intext:"Application Trace"` | ASP.NET trace viewer | read requests and cookies, stop |
| `site:{domain} intext:"X-Powered-By" intext:"X-AspNet-Version" ext:txt` | header dumps | version |
| `site:{domain} intext:"mysqli_sql_exception" OR intext:"mysql_fetch_array() expects"` | MySQL runtime errors | SQLi candidate |
| `site:{domain} intext:"unterminated quoted string" OR intext:"unclosed quotation mark"` | injection error text | SQLi candidate |
| `site:{domain} intext:"XPathException" OR intext:"System.Xml.XPath"` | XPath errors | XPath injection |
| `site:{domain} intext:"Undefined variable" intext:"Notice:" ext:php` | PHP notices | read paths |

### Directory listings

| Query | Finds | Next |
|---|---|---|
| `site:{domain} intitle:"index of" "parent directory" "last modified"` | open listings | open each, note sensitive names |
| `site:{domain} intitle:"index of" "wp-content/uploads"` | WP uploads listing | sample names only |
| `site:{domain} intitle:"index of" "logs" OR "log" ".log"` | log listings | read names |
| `site:{domain} intitle:"index of" "ssh" OR ".ssh"` | SSH key dirs | confirm, stop |
| `site:{domain} intitle:"index of" ".aws" OR "credentials"` | AWS credential dir | confirm, stop |
| `site:{domain} intitle:"index of" "upload" OR "uploads" OR "files" ext:php` | upload dirs with scripts | note |
| `site:{domain} intitle:"index of" ".sql" OR ".bak" OR ".zip" "Size"` | archives with sizes | HEAD only |
| `site:{domain} intitle:"Directory listing for /"` | Python http.server listing | list, stop |
| `site:{domain} intitle:"Directory Listing For" intext:"Tomcat"` | Tomcat listing | list |
| `site:{domain} intext:"Directory Listing Denied" OR intext:"Directory Listing"` | IIS listing state | note |
| `site:{domain} intitle:"Index of" intext:"nginx" "autoindex"` | nginx autoindex | list |
| `site:{domain} intitle:"Browsing" intext:"Name" intext:"Last modified" ext:html` | lighttpd/other listings | list |

### Auth, SSO and parameters

| Query | Finds | Next |
|---|---|---|
| `site:{domain} inurl:oauth/authorize OR inurl:/authorize?client_id=` | OAuth authorize endpoints | note client_id, redirect handling |
| `site:{domain} inurl:redirect_uri= OR inurl:redirect_url= OR inurl:returnTo=` | redirect parameters on auth flows | open_redirect and token-leak test |
| `site:{domain} inurl:saml OR inurl:/sso/ OR inurl:/adfs/ls OR inurl:SAMLRequest=` | SAML/SSO endpoints | read metadata |
| `site:{domain} inurl:/.well-known/ OR inurl:/oauth2/ OR inurl:/connect/authorize` | OIDC endpoints | map IdP |
| `site:{domain} inurl:invite_code= OR inurl:invitation= OR inurl:invite_token=` | invite links indexed | check reuse and expiry, report |
| `site:{domain} inurl:token= inurl:reset OR inurl:verify OR inurl:confirm` | reset and confirm links indexed (paid pattern) | test if still valid, report, never use |
| `site:{domain} inurl:confirmation_token= OR inurl:reset_password_token=` | Devise-style tokens indexed | same |
| `site:{domain} inurl:access_token= OR inurl:api_key= OR inurl:apikey=` | tokens in URLs | validate once, stop |
| `site:{domain} inurl:session= OR inurl:sessionid= OR inurl:sid= OR inurl:jsessionid` | session ids in URLs | confirm live, report |
| `site:{domain} inurl:"magic" OR inurl:"login?token=" OR inurl:"signin?token="` | passwordless login links | same |
| `site:{domain} inurl:unsubscribe inurl:email= OR inurl:id=` | unsubscribe endpoints (IDOR, paid pattern) | test enumeration |
| `site:{domain} inurl:?email= OR inurl:&email=` | email in URL parameters | PII leak in logs/Referer |
| `site:{domain} inurl:/join/ OR inurl:/join? inurl:code=` | invite/join links with codes | enumerate pattern |
| `site:{domain} inurl:callback= OR inurl:cb= OR inurl:jsonp=` | JSONP endpoints | cross-origin read test |
| `site:{domain} inurl:/api/v1/users OR inurl:/api/users OR inurl:/users/me` | user API routes | IDOR/BOLA candidates |
| `site:{domain} inurl:/api/ ext:json intext:"email"` | JSON API responses indexed | read leaked fields |
| `site:{domain} inurl:/export?format= OR inurl:/download?id= OR inurl:/report?id=` | export endpoints | IDOR test |
| `site:{domain} inurl:/print?id= OR inurl:/pdf?id= OR inurl:/invoice?id=` | document render endpoints | IDOR and SSRF test |
| `site:{domain} inurl:template= OR inurl:view= OR inurl:layout= OR inurl:theme=` | template/include parameters | traversal and SSTI test |
| `site:{domain} inurl:xml= OR inurl:feed= OR inurl:rss= OR inurl:import=` | feed/import parameters | XXE and SSRF test |
| `site:{domain} inurl:webhook OR inurl:callback_url= OR inurl:notify_url=` | webhook params | SSRF test |
| `site:{domain} inurl:proxy= OR inurl:forward= OR inurl:target= OR inurl:uri=` | proxy-style params | SSRF test |
| `site:{domain} inurl:continue= OR inurl:goto= OR inurl:out= OR inurl:view= OR inurl:to= inurl:http` | more redirect params | open redirect test |
| `site:{domain} inurl:lang= OR inurl:locale= OR inurl:language= ext:php` | locale file parameters | LFI test |
| `site:{domain} inurl:sort= OR inurl:order= OR inurl:orderby= OR inurl:column=` | ordering params | SQLi test |
| `site:{domain} inurl:callback inurl:login ext:php` | PHP callback logins | review |
| `site:{domain} inurl:"/register" OR inurl:"/signup" intext:"invite only" OR intext:"admin"` | registration flows | role field tests |
| `site:{domain} inurl:?author=1 OR inurl:/author/admin` | WP author enumeration | note login names |

### Staging, dev and internal

| Query | Finds | Next |
|---|---|---|
| `site:*.{domain} inurl:staging OR inurl:stage OR inurl:uat OR inurl:preprod` | staging hosts | probe, compare auth |
| `site:staging.{domain} OR site:stage.{domain} OR site:dev.{domain} OR site:test.{domain} OR site:uat.{domain}` | conventional hostnames | probe, record |
| `site:qa.{domain} OR site:sandbox.{domain} OR site:demo.{domain} OR site:beta.{domain} OR site:preview.{domain}` | more pre-prod names | same |
| `site:internal.{domain} OR site:intranet.{domain} OR site:corp.{domain} OR site:vpn.{domain}` | internal-named hosts indexed | probe, record |
| `site:*.{domain} intitle:"staging" OR intitle:"development" OR intitle:"test environment"` | pages that say so | probe, record |
| `site:*.{domain} intext:"under construction" OR intext:"coming soon" OR intext:"maintenance"` | half-built hosts | probe paths |
| `site:*.{domain} intext:"lorem ipsum" OR intext:"test user" OR intext:"dummy"` | placeholder apps | probe |
| `site:*.{domain} inurl:jenkins OR inurl:gitlab OR inurl:jira OR inurl:confluence OR inurl:bitbucket` | tooling hosts | check auth |
| `site:*.{domain} inurl:grafana OR inurl:kibana OR inurl:prometheus OR inurl:sentry` | monitoring hosts | check auth |
| `site:*.{domain} inurl:vpn OR inurl:remote OR inurl:citrix OR inurl:rdweb OR inurl:owa` | remote-access gateways | version, CVE surface |
| `site:*.{domain} inurl:.herokuapp.com OR inurl:.azurewebsites.net OR inurl:.cloudfront.net` | cloud-origin references | record, check takeover |
| `site:*.{domain} intext:"There isn't a GitHub Pages site here" OR intext:"NoSuchBucket"` | dangling subdomain pages | takeover check |
| `site:*.{domain} intext:"Heroku \| No such app" OR intext:"The specified bucket does not exist"` | takeover fingerprints | takeover check |
| `site:*.{domain} intext:"Sorry, this shop is currently unavailable" OR intext:"Fastly error: unknown domain"` | more takeover fingerprints | takeover check |
| `site:{domain} intext:"test@" OR intext:"password: test" OR intext:"admin / admin"` | test credentials in pages | confirm only, stop |
| `site:{domain} inurl:/test/ OR inurl:/tests/ OR inurl:/phpunit OR inurl:/vendor/phpunit` | test dirs and exposed PHPUnit (RCE class) | report, stop |

### Cloud storage

| Query | Finds | Next |
|---|---|---|
| `site:s3.amazonaws.com "{brand}" filetype:sql OR filetype:csv OR filetype:xlsx` | S3 objects with data files | test listing, sample name only |
| `site:s3.amazonaws.com inurl:{brand} -inurl:github` | bucket paths containing brand | list, confirm owner |
| `site:storage.googleapis.com "{brand}" confidential OR backup OR internal` | GCS objects | list, confirm owner |
| `site:{brand}.blob.core.windows.net OR site:blob.core.windows.net "{brand}" sig=` | Azure blobs and SAS tokens | check `sp`/`se`/`srt`, stop |
| `"sv=20" "sig=" "{domain}"` | SAS tokens near the target | same |
| `site:cloudfront.net "{domain}" ext:pdf OR ext:xlsx OR ext:sql` | CDN-served private files | confirm owner |

### Third-party SaaS leaks

| Query | Finds | Next |
|---|---|---|
| `site:trello.com "{domain}" password OR credentials OR token` | public Trello cards with creds | read, validate, stop |
| `site:trello.com "{brand}" inurl:/b/` | public boards by brand | read |
| `site:{brand}.atlassian.net inurl:/wiki/spaces OR inurl:/browse/` | public Confluence and Jira | read for creds, hosts |
| `site:atlassian.net "{domain}" intext:"password" OR intext:"api key"` | Atlassian pages with secrets | read, stop |
| `site:jira.{domain} OR site:confluence.{domain} OR site:wiki.{domain}` | self-hosted Atlassian | check anonymous |
| `site:docs.google.com/spreadsheets "{brand}" OR "{domain}"` | public Google Sheets | counts only |
| `site:docs.google.com/document "{domain}" internal OR confidential` | public Google Docs | read, report |
| `site:sharepoint.com "{brand}" inurl:personal OR inurl:/:b:/ OR inurl:/:x:/` | anonymous-link SharePoint/OneDrive files | confirm owner, report |
| `site:{brand}.sharepoint.com inurl:_layouts OR inurl:/sites/` | tenant sites indexed | read |
| `site:docs.google.com/presentation OR site:slides.com "{brand}" internal` | decks | read |
| `site:{brand}.zendesk.com inurl:/attachments/ OR inurl:/hc/` | Zendesk help center and attachments | read attachment names |
| `site:{brand}.freshdesk.com OR site:{brand}.helpscoutdocs.com OR site:{brand}.intercom.help` | support portals | read |
| `site:{brand}.my.salesforce.com OR site:{brand}.force.com OR site:{brand}.lightning.force.com` | Salesforce and Experience Cloud | guest access test |
| `site:{brand}.service-now.com` | ServiceNow instance | public widgets |
| `site:{brand}.okta.com OR site:{brand}.oktapreview.com OR site:{brand}.auth0.com` | IdP tenants | map |
| `site:{brand}.my.site.com OR site:{brand}.secure.force.com` | Salesforce community | guest records |
| `site:pastebin.com "{domain}" password OR token OR key` | paste leaks | read, validate |
| `site:pastebin.com "{brand}" "BEGIN RSA PRIVATE KEY"` | pasted keys | validate, stop |
| `site:gist.github.com "{domain}" password OR token OR secret` | gist leaks | read, validate |
| `site:gitlab.com inurl:/snippets "{domain}"` | GitLab snippets | read |
| `site:bitbucket.org "{domain}" inurl:/snippets/` | Bitbucket snippets | read |
| `site:stackoverflow.com "{domain}" password OR token OR "api_key"` | developers pasting config | read, validate |
| `site:trello.com OR site:pastebin.com OR site:gist.github.com "{brand}" "internal"` | internal mentions on 3rd-party | read |
| `site:github.com "{domain}" inurl:/issues password OR token` | secrets pasted into issues | read, validate |
| `site:gitlab.com OR site:github.com "{brand}" filetype:env` | env files in public repos | validate, stop |
| `site:bugcrowd.com OR site:hackerone.com "{domain}" disclosed` | prior reports of this target | read, avoid duplicates |

### Advanced: secrets and leaks with tight signatures

Chained dorks: path or extension plus a value-shaped `intext` signature, with
negatives to drop docs, blogs and mirrors. Add `after:2023-01-01` to cut stale
cache. Treat `-site:github.io -inurl:docs -inurl:blog` as the default noise filter.

| Query | Finds | Next |
|---|---|---|
| `site:{domain} ext:env intext:"SECRET_KEY_BASE=" OR intext:"JWT_SECRET=" -intext:"changeme"` | signing secrets in env files | record, never forge tokens, stop |
| `site:{domain} ext:env intext:"STRIPE_SECRET=sk_live_" OR intext:"STRIPE_SECRET_KEY=sk_live_"` | live Stripe key in env | validate read-only, stop |
| `site:{domain} ext:env intext:"MAIL_PASSWORD=" intext:"MAIL_HOST=" -intext:"null"` | SMTP creds in env | validate login only if in scope, stop |
| `site:{domain} ext:env intext:"REDIS_PASSWORD=" OR intext:"MONGO_URI=" OR intext:"DATABASE_URL=postgres"` | datastore URLs with creds | confirm served now, stop |
| `site:{domain} ext:yml intext:"spring.datasource.password" OR intext:"spring.datasource.url=jdbc"` | Spring Boot datasource config | confirm, stop |
| `site:{domain} ext:yml OR ext:yaml intext:"secret_key_base:" -intext:"<%="` | Rails production secrets | record, stop |
| `site:{domain} ext:json intext:"mongodb+srv://" OR intext:"postgres://" intext:"@" -intext:"user:pass"` | connection strings with creds in JSON | confirm, stop |
| `site:{domain} ext:xml intext:"<connectionStrings>" intext:"Password="` | ASP.NET web.config connection strings | confirm, stop |
| `site:{domain} inurl:web.config intext:"machineKey" intext:"validationKey"` | machineKey (ViewState RCE class) | record, report, stop |
| `site:{domain} inurl:appsettings.json intext:"ConnectionStrings" intext:"Password="` | .NET Core settings | confirm, stop |
| `site:{domain} ext:json intext:"private_key_id" intext:"client_email" intext:"iam.gserviceaccount.com"` | GCP service-account key JSON | validate read-only, stop |
| `site:{domain} ext:json intext:"apiKey" intext:"authDomain" intext:"databaseURL" intext:"storageBucket"` | full Firebase web config | test rules read-only, stop |
| `site:{domain} ext:js intext:"AKIA" intext:"secretAccessKey" -intext:"EXAMPLE"` | AWS key pair in client JS | validate with sts, stop |
| `site:{domain} ext:js intext:"xoxb-" OR intext:"xoxp-" OR intext:"xapp-1-"` | Slack tokens in JS | auth.test once, stop |
| `site:{domain} ext:js intext:"ghp_" OR intext:"github_pat_" OR intext:"glpat-"` | Git host tokens in JS | validate scope, stop |
| `site:{domain} ext:js intext:"sk-ant-" OR intext:"sk-proj-" OR intext:"hf_"` | LLM provider keys in JS | validate once, stop |
| `site:{domain} ext:js intext:"SG." intext:"SENDGRID" OR intext:"key-" intext:"mailgun"` | email API keys in JS | validate scope, stop |
| `site:{domain} ext:log intext:"password=" intext:"INFO" OR intext:"DEBUG" -intext:"password=****"` | logs with unmasked passwords | read one line, stop |
| `site:{domain} ext:log intext:"GET /" intext:"token=" intext:" 200 "` | access logs holding tokens in query strings | validate token once, stop |
| `site:{domain} ext:log intext:"Traceback (most recent call last)" intext:"File \"/"` | Python logs with server paths | read paths, stop |
| `site:{domain} ext:txt intext:"username" intext:"password" -inurl:readme -inurl:robots` | credential lists in text files | confirm, count lines only |
| `site:{domain} ext:csv intext:"@{domain}" intext:"password" OR intext:"hash"` | user export with credential column | field names and row count only |
| `site:{domain} ext:xlsx OR ext:xls intext:"@{domain}" intitle:"passwords" OR intitle:"credentials" OR intitle:"accounts"` | credential spreadsheets | read header row only, stop |
| `site:{domain} ext:pdf intext:"internal use only" OR intext:"confidential" after:2023-01-01` | recent internal PDFs | read metadata, report if sensitive |
| `site:{domain} ext:pdf OR ext:docx intext:"VPN" intext:"password" intext:"username" -inurl:help` | onboarding docs with default creds | confirm, stop |
| `site:{domain} ext:ppt OR ext:pptx intext:"architecture" intext:"internal" intext:"10." OR intext:"192.168."` | slides with internal topology | read, stop |
| `site:{domain} ext:sql intext:"INSERT INTO" intext:"@{domain}" intext:"password"` | dumps with employee rows | row count only, stop |
| `site:{domain} ext:sql intext:"-- Dump completed" OR intext:"-- Server version" intext:"CREATE DATABASE"` | mysqldump footer/header signature | HEAD, stop |
| `site:{domain} ext:bak OR ext:old intext:"<?php" intext:"password"` | PHP backups served as text | read one line, stop |
| `site:{domain} inurl:phpinfo.php intext:"Environment" intext:"HTTP_COOKIE" OR intext:"AWS_"` | phpinfo with env secrets | record, stop |
| `site:{domain} intext:"APP_KEY=base64:" -inurl:docs` | Laravel key pasted in a page | record, stop |
| `site:{domain} intext:"BEGIN OPENSSH PRIVATE KEY" OR intext:"BEGIN EC PRIVATE KEY" OR intext:"BEGIN DSA PRIVATE KEY"` | private keys of other types | identify what it opens, stop |
| `site:{domain} ext:pem OR ext:key intext:"PRIVATE KEY" -intext:"PUBLIC"` | key files by extension | record, stop |
| `site:{domain} ext:pfx OR ext:p12 OR ext:jks` | keystores | HEAD, stop |
| `site:{domain} intext:"-----BEGIN CERTIFICATE-----" intext:"-----BEGIN PRIVATE KEY-----"` | cert plus key bundle | record, stop |
| `site:{domain} ext:har intext:"Authorization" OR intext:"Set-Cookie"` | HAR captures with live sessions | check token age, stop |
| `site:{domain} ext:cap OR ext:pcap OR ext:pcapng` | packet captures | HEAD, stop |
| `site:{domain} ext:ipynb intext:"api_key" OR intext:"password" OR intext:"token" intext:"outputs"` | notebooks with secrets in outputs | validate once, stop |
| `site:{domain} inurl:.git/config intext:"[remote" intext:"url ="` | exposed git config with remote URL | `/.git/HEAD` probe, stop |
| `site:{domain} inurl:.git/config intext:"https://" intext:"@github.com"` | git remote with embedded token | validate scope, stop |
| `site:{domain} inurl:.svn/entries OR inurl:.svn/wc.db OR inurl:.hg/hgrc` | SVN/Mercurial metadata | confirm, stop |
| `site:{domain} inurl:CVS/Root OR inurl:CVS/Entries` | CVS metadata | confirm, stop |
| `site:{domain} inurl:/.env intext:"=" -inurl:github -inurl:docs after:2024-01-01` | recent indexed env files | fetch once, stop |
| `site:{domain} ext:conf intext:"AuthUserFile" OR intext:"AuthType Basic" inurl:htaccess` | htaccess auth file locations | read, stop |
| `site:{domain} inurl:ftpsync.settings OR inurl:.ftpconfig OR inurl:deployment-config.json` | editor deploy config | read, stop |
| `site:{domain} ext:xml intext:"<key>" intext:"AWSAccessKeyId" OR intext:"<secretKey>"` | cloud keys in XML | validate, stop |
| `site:{domain} ext:plist intext:"API_KEY" OR intext:"CLIENT_ID" OR intext:"GOOGLE_APP_ID"` | iOS plist with keys | test restrictions, stop |

### Advanced: exposed internal tooling

Precise title and body fingerprints. Add `-inurl:docs -inurl:demo` and keep the
`site:` scope; unscoped these return vendor demo sites.

| Query | Finds | Next |
|---|---|---|
| `site:{domain} intitle:"Script Console [Jenkins]" OR intext:"Groovy script" inurl:/script` | Jenkins script console reachable | report as critical, do not execute, stop |
| `site:{domain} inurl:/computer/ intext:"Jenkins" intext:"Build Executor Status"` | Jenkins node list without login | read names, stop |
| `site:{domain} intext:"Dashboard [Jenkins]" intext:"New Item" intext:"People"` | Jenkins with anonymous read | job list, stop |
| `site:{domain} intitle:"Argo CD" intext:"Applications" -intext:"Sign in"` | Argo CD UI with anonymous view | read app list, stop |
| `site:{domain} intitle:"Argo Workflows" OR inurl:/workflows/argo` | Argo Workflows UI | read, stop |
| `site:{domain} intitle:"Airflow - DAGs" OR intext:"Apache Airflow" intext:"Recent Tasks"` | Airflow UI with DAGs list | read, stop |
| `site:{domain} intitle:"Airflow" inurl:/admin/airflow OR inurl:/home intext:"DAG Runs"` | Airflow without auth | read connections page exists, stop |
| `site:{domain} intitle:"Kubeflow Central Dashboard" OR intitle:"Kubeflow Pipelines"` | Kubeflow | note, stop |
| `site:{domain} intitle:"MLflow" intext:"Experiments" intext:"Models"` | MLflow tracking UI | read, stop |
| `site:{domain} intitle:"Jupyter Notebook" intext:"Files" intext:"Running" -intext:"Password"` | Jupyter without token | report, do not execute, stop |
| `site:{domain} intitle:"JupyterLab" OR inurl:/lab/workspaces OR inurl:/tree?token=` | JupyterLab, tokens in URL | report, stop |
| `site:{domain} intitle:"JupyterHub" intext:"Sign in with" OR inurl:/hub/login` | JupyterHub | open signup check, stop |
| `site:{domain} intitle:"Grafana" intext:"Home" intext:"Explore" -intext:"Welcome to Grafana Cloud"` | Grafana anonymous | datasources list, stop |
| `site:{domain} inurl:/api/datasources OR inurl:/api/search?query=` | Grafana anonymous API | read names, stop |
| `site:{domain} intitle:"Kibana" intext:"Discover" intext:"Visualize" -intext:"Log in"` | Kibana without auth | index patterns only, stop |
| `site:{domain} intitle:"OpenSearch Dashboards" OR inurl:/_dashboards/app/` | OpenSearch Dashboards | read, stop |
| `site:{domain} inurl:/app/kibana#/ OR inurl:/app/discover#/` | Kibana deep links indexed | read, stop |
| `site:{domain} intitle:"Prometheus Time Series Collection and Processing Server"` | Prometheus UI | read targets, stop |
| `site:{domain} inurl:/targets intext:"Prometheus" intext:"Endpoint" intext:"State"` | Prometheus targets (internal hosts) | record hosts, stop |
| `site:{domain} inurl:/api/v1/targets OR inurl:/api/v1/status/config` | Prometheus API leaking config | read, stop |
| `site:{domain} inurl:/federate?match` | Prometheus federation endpoint | note, stop |
| `site:{domain} intitle:"Consul" intext:"Services" intext:"Nodes" intext:"Key/Value"` | Consul UI | KV read check, stop |
| `site:{domain} inurl:/v1/catalog/services OR inurl:/v1/agent/self` | Consul HTTP API | read, stop |
| `site:{domain} intitle:"Nomad" intext:"Jobs" intext:"Clients" inurl:/ui/` | Nomad UI | note, stop |
| `site:{domain} inurl:/v1/sys/seal-status OR inurl:/v1/sys/health intext:"initialized"` | Vault API state | record seal state, stop |
| `site:{domain} intitle:"Traefik" intext:"HTTP Routers" OR inurl:/dashboard/#/` | Traefik dashboard | read routes, stop |
| `site:{domain} inurl:/api/rawdata OR inurl:/api/http/routers` | Traefik API | read, stop |
| `site:{domain} intitle:"HAProxy Statistics Report" OR intext:"Statistics Report for pid"` | HAProxy stats | read backends, stop |
| `site:{domain} intext:"Active connections:" intext:"server accepts handled requests"` | nginx stub_status | version, stop |
| `site:{domain} intitle:"Apache Status" intext:"Server Version" intext:"Total accesses"` | Apache server-status | read request URLs, stop |
| `site:{domain} intitle:"RabbitMQ Management" intext:"Overview" -intext:"Login"` | RabbitMQ management UI | check guest login, stop |
| `site:{domain} inurl:/api/overview intext:"rabbitmq_version"` | RabbitMQ API | version, stop |
| `site:{domain} inurl:/_cat/indices OR inurl:/_cat/nodes OR inurl:/_cluster/health` | Elasticsearch `_cat` | counts only, stop |
| `site:{domain} inurl:/_search?q= OR inurl:/_all/_search OR inurl:/_mapping` | Elasticsearch search endpoints | count only, stop |
| `site:{domain} inurl:/_security/user OR inurl:/_xpack OR inurl:/_license` | Elasticsearch security API | note auth state, stop |
| `site:{domain} intitle:"Solr Admin" OR inurl:/solr/#/ OR inurl:/solr/admin/cores` | Solr admin | core list, stop |
| `site:{domain} inurl:/solr/ inurl:/select?q= OR inurl:/admin/info/system` | Solr query and system info | version, stop |
| `site:{domain} inurl:/actuator/env OR inurl:/actuator/configprops` | Spring Boot env and configprops | read property names, stop |
| `site:{domain} inurl:/actuator/heapdump OR inurl:/heapdump` | Spring heap dump | HEAD only, do not download, stop |
| `site:{domain} inurl:/actuator/mappings OR inurl:/actuator/httptrace OR inurl:/actuator/loggers` | Actuator route and request trace | read, stop |
| `site:{domain} inurl:/actuator/gateway/routes OR inurl:/actuator/jolokia` | Spring Cloud Gateway and Jolokia | report, stop |
| `site:{domain} inurl:/jolokia/list OR inurl:/jolokia/read` | Jolokia JMX over HTTP | report, stop |
| `site:{domain} inurl:/api/v1/namespaces/default/pods OR inurl:/apis/apps/v1` | Kubernetes API anonymous | note, stop |
| `site:{domain} inurl:/metrics intext:"# HELP" intext:"# TYPE" intext:"go_goroutines" OR intext:"process_cpu_seconds_total"` | open Prometheus metrics | read labels for hosts, stop |
| `site:{domain} inurl:/debug/pprof OR inurl:/debug/vars intext:"cmdline"` | Go pprof and expvar | report, stop |
| `site:{domain} inurl:/server-status?auto OR inurl:/status?full` | Apache and PHP-FPM status | read, stop |
| `site:{domain} intitle:"phpMyAdmin" intext:"Server:" intext:"Databases" -intext:"Log in"` | phpMyAdmin without login | report, stop |
| `site:{domain} intitle:"Adminer" intext:"Login" intext:"System" intext:"Server"` | Adminer | check auth, stop |
| `site:{domain} intitle:"pgAdmin 4" OR intitle:"Mongo Express" OR intitle:"Redis Commander"` | DB web UIs | check auth, stop |
| `site:{domain} intitle:"Portainer" OR intitle:"Rancher" intext:"Initial setup"` | container UIs on first-run setup | report, stop |
| `site:{domain} intitle:"Harbor" intext:"Projects" OR inurl:/api/v2.0/projects` | Harbor registry public projects | list names, stop |
| `site:{domain} intitle:"SonarQube" inurl:/projects OR inurl:/api/components/search` | SonarQube anonymous | read project names, stop |
| `site:{domain} intitle:"Gitea" OR intitle:"Gogs" inurl:/explore/repos` | public Git forges | list repos, stop |
| `site:{domain} intitle:"phpPgAdmin" OR intitle:"Webmin" OR intitle:"Zabbix" intext:"Guest"` | admin panels with guest access | note, stop |
| `site:{domain} intitle:"Appsmith" OR intitle:"Retool" OR intitle:"Budibase" OR intitle:"Superblocks"` | internal app builders | public apps check, stop |
| `site:{domain} inurl:/app/ intext:"Retool" intext:"public"` | Retool public app | read, stop |
| `site:{domain} intitle:"n8n" OR intitle:"Node-RED" OR intitle:"Huginn" intext:"Workflows"` | automation tools | check owner setup, stop |
| `site:{domain} intitle:"Temporal Web UI" OR intitle:"Flower" intext:"Celery" OR intitle:"Bull Board"` | job queue dashboards | read job args, stop |
| `site:{domain} intitle:"Sidekiq" intext:"Busy" intext:"Scheduled" OR inurl:/sidekiq` | Sidekiq web | read, stop |
| `site:{domain} intitle:"Spark Master" OR intitle:"Hadoop" intext:"NameNode" OR intitle:"YARN"` | big-data UIs | note, stop |
| `site:{domain} intitle:"Dremio" OR intitle:"Trino" OR intitle:"Presto" intext:"Cluster Overview"` | query engines | note, stop |
| `site:{domain} intitle:"Swagger UI" intext:"Authorize" -inurl:petstore` | Swagger UI | pull spec, stop |
| `site:{domain} intitle:"ReDoc" OR inurl:/redoc OR inurl:/api-docs/redoc` | ReDoc | pull spec, stop |
| `site:{domain} intitle:"GraphQL Playground" OR intitle:"GraphiQL" OR intitle:"Apollo Sandbox" OR intitle:"Altair"` | GraphQL consoles | introspection check, stop |
| `site:{domain} inurl:/graphql OR inurl:/graphiql OR inurl:/v1/graphql intext:"query" ext:html` | GraphQL endpoint pages | introspection, stop |
| `site:{domain} inurl:/v3/api-docs OR inurl:/v2/api-docs OR inurl:/swagger-resources` | Springfox/springdoc specs | pull spec, stop |
| `site:{domain} inurl:/openapi.json intext:"paths" intext:"servers" -inurl:docs` | FastAPI/OpenAPI JSON | pull spec, stop |
| `site:{domain} inurl:/docs intext:"FastAPI" intext:"Swagger UI" OR inurl:/redoc` | FastAPI docs | pull spec, stop |
| `site:{domain} inurl:/_catalog OR inurl:/v2/_catalog intext:"repositories"` | Docker registry catalog | list names, stop |
| `site:{domain} inurl:/.well-known/ intext:"issuer" intext:"token_endpoint" intext:"jwks_uri"` | OIDC discovery doc | map IdP, stop |

### Advanced: framework debug pages and error signatures

| Query | Finds | Next |
|---|---|---|
| `site:{domain} intext:"APP_DEBUG" intext:"APP_KEY" intext:"Laravel" intext:"Environment variables"` | Laravel debug page with env dump | report, stop |
| `site:{domain} intext:"Ignition" intext:"vendor/laravel/framework" intext:"Stack trace"` | Laravel Ignition trace | report, stop |
| `site:{domain} intext:"vendor/symfony" intext:"Stack Trace" intext:"Symfony" -intext:"Documentation"` | Symfony exception page | report, stop |
| `site:{domain} intitle:"Symfony Profiler" OR inurl:/_profiler/ OR inurl:/_wdt/` | Symfony profiler | read tokens, stop |
| `site:{domain} intext:"Django" intext:"You're seeing this error because you have DEBUG = True"` | Django DEBUG=True | report, stop |
| `site:{domain} intext:"Using the URLconf defined in" intext:"Django tried these URL patterns"` | Django 404 route list | read routes, stop |
| `site:{domain} intext:"Werkzeug Debugger" OR intext:"The debugger caught an exception" OR inurl:console intext:"Interactive Console"` | Flask Werkzeug debugger | report as critical, do not use console, stop |
| `site:{domain} intext:"Action Controller: Exception caught" OR intext:"ActionController::RoutingError"` | Rails exception pages | report, stop |
| `site:{domain} intext:"Rails.root:" intext:"Framework Trace" intext:"Full Trace"` | Rails dev trace | report, stop |
| `site:{domain} intext:"Server Error in '/' Application" intext:"Stack Trace" intext:"Version Information"` | ASP.NET yellow screen | read versions, stop |
| `site:{domain} intext:"An unhandled exception occurred while processing the request" intext:"Microsoft.AspNetCore"` | ASP.NET Core dev page | report, stop |
| `site:{domain} intext:"Whitelabel Error Page" intext:"There was an unexpected error"` | Spring Boot default error | note framework, stop |
| `site:{domain} intext:"HTTP Status 500" intext:"Exception report" intext:"org.apache"` | Tomcat error with stack | read versions, stop |
| `site:{domain} intext:"Traceback (most recent call last)" intext:"site-packages" -inurl:docs` | Python tracebacks with paths | read paths, stop |
| `site:{domain} intext:"UnhandledPromiseRejection" OR intext:"at Object.<anonymous>" intext:"node_modules"` | Node traces | read paths, stop |
| `site:{domain} intext:"goroutine" intext:"panic:" intext:".go:"` | Go panic traces | read paths, stop |
| `site:{domain} intext:"Caused by:" intext:"at java.base" OR intext:"at com.mysql.cj"` | Java traces with DB driver | read, stop |
| `site:{domain} intext:"Fatal error: Uncaught" intext:"PDOException" OR intext:"mysqli_sql_exception"` | PHP DB exceptions | read DSN, stop |
| `site:{domain} intext:"SQLSTATE[" intext:"Access denied for user" OR intext:"Connection refused"` | PDO error exposing DB user and host | record host, stop |
| `site:{domain} intext:"SQLSTATE[HY000]" OR intext:"SQLSTATE[42S02]" intext:"/var/www"` | PDO errors with web root | read, stop |
| `site:{domain} intext:"DEBUG = True" OR intext:"debug: true" ext:py OR ext:yml intext:"SECRET"` | debug flags in served configs | confirm, stop |
| `site:{domain} intext:"X-Debug-Token" OR intext:"X-Debug-Token-Link" ext:txt OR ext:log` | Symfony debug headers captured | read, stop |
| `site:{domain} inurl:/_ignition/execute-solution OR inurl:/_ignition/health-check` | Ignition RCE-class endpoint | report only, no probe beyond GET, stop |
| `site:{domain} inurl:/__clockwork OR inurl:/clockwork/app OR inurl:/_debugbar` | Clockwork and Debugbar profilers | report, stop |
| `site:{domain} inurl:/wp-content/debug.log intext:"PHP Notice" OR intext:"PHP Fatal error"` | WP debug log with paths | read, stop |
