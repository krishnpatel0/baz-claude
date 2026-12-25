# dork_library: shodan censys fofa

Reference material for the `dork_library` skill, moved out of SKILL.md unchanged.

## 3. Shodan, Censys and FOFA

Scope everything: `org:"{org}"`, `ssl:"{domain}"`, `ssl.cert.subject.cn:"{domain}"`,
`hostname:"{domain}"`, or a proven `net:`/`asn:`. Without a scope these return
random third parties. `count` first (free), then one page; spend credits sparingly.
Shodan examples append a scope: `<query> ssl:"{domain}"`.

### Shodan: scoping and discovery

| Query | Finds | Next |
|---|---|---|
| `ssl:"{domain}" -tag:cdn` | cert-matching hosts not behind a CDN | origin candidates, test with `--resolve` |
| `ssl.cert.subject.o:"{org}"` | hosts whose cert O= is the organisation | map the org's assets |
| `ssl.cert.issuer.cn:"{brand}" OR ssl.cert.issuer.o:"{org}"` | internal-CA certs | record hosts |
| `ssl.cert.subject.cn:"*.{domain}" http.status:200` | wildcard cert hosts serving | probe |
| `org:"{org}" -tag:cdn port:22,3389,5900` | exposed remote access | version, stop |
| `org:"{org}" has_vuln:true` | version-matched CVEs | cve_lookup, verify live |
| `ssl:"{domain}" http.title:"Index of /"` | listings on cert-matched hosts | list, stop |
| `ssl:"{domain}" http.status:401` | auth-gated services | record, try documented defaults only if in scope |
| `ssl:"{domain}" http.html:"{brand}" -http.title:"{brand}"` | non-brand-titled hosts serving brand content | probe |
| `http.favicon.hash:<mmh3> -org:"{org}"` | origin servers outside the CDN/org | test with `--resolve` |
| `http.html_hash:<hash of homepage>` | origin copies of the same page | same |
| `http.title:"{brand}" -org:"{org}"` | clones and origin servers | verify ownership |
| `http.html:"{brand}" http.component:"{tech}"` | brand pages by stack | probe |
| `http.headers_hash:<hash>` | identical response headers | origin pivot |
| `hostname:"{domain}" port:8080,8443,8000,9000` | non-standard web ports | probe |

### Shodan: exposed services by product

Append `ssl:"{domain}"` or `org:"{org}"` to each.

| Query | Finds | Next |
|---|---|---|
| `"X-Jenkins" http.status:200` | Jenkins by header (version in `X-Jenkins`) | version to CVE |
| `http.favicon.hash:81586312` | Jenkins by favicon | same |
| `"cluster_name" "elasticsearch" port:9200` | Elasticsearch banner | same |
| `http.title:"Alertmanager"` | Alertmanager | read |
| `http.title:"Argo CD"` | Argo CD | anonymous apps |
| `http.title:"Airflow - DAGs"` | Airflow | anonymous |
| `http.title:"Kubernetes Dashboard"` | k8s dashboard | skip-login check |
| `"Docker-Distribution-Api-Version" http.status:200` | Docker registry | `/v2/_catalog` |
| `port:2379 product:"etcd"` | etcd | `/version`, stop |
| `product:"Consul" port:8500` | Consul | `/v1/catalog/services` |
| `http.title:"Vault" port:8200` | Vault | seal state |
| `"MongoDB Server Information" port:27017 -authentication` | Mongo without auth | confirm banner, stop |
| `"redis_version" -"NOAUTH"` | Redis without auth | stop |
| `product:"CouchDB" port:5984` | CouchDB | `/_all_dbs` count |
| `port:5432 product:"PostgreSQL"` | PostgreSQL | note, stop |
| `port:3306 product:"MySQL"` | MySQL | note, stop |
| `port:1433 product:"Microsoft SQL Server"` | MSSQL | note, stop |
| `port:9042 product:"Cassandra"` | Cassandra | note, stop |
| `port:11211 product:"Memcached"` | Memcached | note, stop |
| `product:"RabbitMQ" port:15672` | RabbitMQ management | default guest check |
| `product:"Kafka" port:9092` | Kafka broker | note, stop |
| `product:"Apache ZooKeeper" port:2181` | ZooKeeper | `ruok`/`stat` only |
| `product:"ActiveMQ" port:8161` | ActiveMQ console | version to CVE |
| `http.title:"Adminer"` | Adminer | note |
| `http.title:"pgAdmin"` | pgAdmin | note |
| `"Set-Cookie: mongo-express="` | Mongo Express | default creds documented |
| `http.title:"Jupyter" OR http.title:"JupyterLab"` | Jupyter | no-token RCE class: report, stop |
| `http.title:"Portainer"` | Portainer | setup state |
| `http.title:"Rancher"` | Rancher | version |
| `http.title:"Traefik"` | Traefik dashboard | read routes |
| `http.title:"Nexus Repository Manager"` | Nexus | anonymous repos |
| `http.title:"Artifactory"` | Artifactory | anonymous repos |
| `http.title:"SonarQube"` | SonarQube | anonymous projects |
| `http.title:"GitLab"` | GitLab | public projects, registration |
| `http.title:"Gitea" OR http.html:"Powered by Gitea"` | Gitea | public repos |
| `http.title:"TeamCity"` | TeamCity | guest login |
| `http.title:"Bamboo"` | Bamboo | anonymous |
| `http.title:"Gerrit Code Review"` | Gerrit | public changes |
| `http.title:"Sentry"` | Sentry | anonymous |
| `http.title:"Metabase"` | Metabase | setup/public |
| `http.title:"Graylog Web Interface"` | Graylog | read |
| `http.title:"Zabbix"` | Zabbix | guest |
| `http.title:"Rundeck"` | Rundeck | version |
| `http.title:"GraphQL Playground" OR http.title:"GraphiQL"` | GraphQL consoles | introspection |
| `http.title:"Index of /" http.html:".git"` | listing with git | prove with `/.git/HEAD` (`information_disclosure`) |
| `http.title:"Index of /" http.html:".env"` | listing with env | read, stop |
| `http.title:"Index of /" http.html:"backup"` | backup listings | HEAD only |
| `http.html:"phpinfo()"` | phpinfo pages | read env |
| `http.title:"MinIO Console"` | MinIO | note |
| `http.title:"Mailpit" OR http.title:"MailHog"` | dev mail catcher | read, stop |
| `http.title:"Keycloak"` | Keycloak | realms, registration |
| `http.title:"Nginx Proxy Manager"` | NPM admin | default creds documented |
| `http.title:"Webmin" port:10000` | Webmin | version |
| `http.title:"Selenium Grid" OR "/wd/hub"` | Selenium Grid | note |
| `http.title:"Weave Scope"` | Weave Scope | container shell: report, stop |
| `http.title:"Spark Master" OR http.title:"Hadoop" OR http.title:"YARN"` | big-data UIs | note |
| `http.title:"Apache Solr" OR http.title:"Solr Admin"` | Solr | cores |
| `http.title:"Kong Manager"` | Kong admin | read routes |
| `http.title:"Harbor"` | Harbor registry | public projects |
| `http.title:"Veeam" OR http.title:"Veritas"` | backup consoles | version |
| `http.title:"Jamf Pro" OR http.title:"Ivanti" OR http.title:"MobileIron"` | MDM consoles | version |
| `http.title:"Outlook" "X-OWA-Version"` | Exchange OWA | version to CVE |
| `http.title:"Citrix Gateway" OR http.title:"NetScaler"` | Citrix | version to CVE |
| `http.title:"Pulse Connect Secure" OR http.title:"GlobalProtect Portal"` | VPN portals | version to CVE |
| `http.html:"FortiGate" OR http.title:"FortiGate"` | Fortinet | version to CVE |
| `http.title:"SonicWall" OR http.title:"Cisco ASA"` | firewall portals | version to CVE |
| `port:445 "Authentication: disabled"` | SMB without auth | note, stop |
| `port:21 "230 Login successful"` | anonymous FTP | list top level only |
| `port:5900 "authentication disabled"` | VNC without auth | note, stop |
| `port:3389 "Remote Desktop"` | RDP exposed | note |
| `port:9100 OR port:631 http.title:"Printer"` | printers | note |
| `port:1883 "MQTT Connection Code: 0"` | open MQTT | read topics count, stop |
| `port:5672 OR port:5671 product:"AMQP"` | AMQP broker | note |

### Censys

The `services.…` rows below are Legacy Search syntax, which Censys is retiring.
In the Platform, fields are CenQL (`host.services.…`, certificates and web
properties have their own prefixes): paste a row into the Platform's query
converter and check the result before relying on an empty answer.

| Query | Finds | Next |
|---|---|---|
| `services.tls.certificates.leaf_data.subject.common_name: "{domain}"` | hosts with the target's cert | origin and forgotten hosts |
| `services.tls.certificates.leaf_data.names: "{domain}"` | cert SAN match | same |
| `services.tls.certificates.leaf_data.subject.organization: "{org}"` | org cert | map assets |
| `autonomous_system.name: "{org}"` | org-owned ASN | map ranges |
| `services.http.response.html_title: "Dashboard [Jenkins]" and autonomous_system.name: "{org}"` | Jenkins in org ASN | anonymous check |
| `services.http.response.html_title: "Index of /" and services.tls.certificates.leaf_data.names: "{domain}"` | listings on cert hosts | list, stop |
| `services.http.response.favicons.md5_hash: "<md5>"` | favicon pivot (Censys uses MD5) | origin hosts |
| `services.http.response.body: "{brand}" and not autonomous_system.name: "{org}"` | brand pages elsewhere | clones, origins |
| `services.service_name: "ELASTICSEARCH" and autonomous_system.name: "{org}"` | exposed Elasticsearch | count only |
| `services.service_name: "MONGODB" and autonomous_system.name: "{org}"` | exposed Mongo | note |
| `services.port: 2375 and autonomous_system.name: "{org}"` | Docker API | `/version` |
| `services.software.product: "Jenkins" and services.tls.certificates.leaf_data.names: "{domain}"` | Jenkins by software | version |

### FOFA and ZoomEye

| Query | Finds | Next |
|---|---|---|
| `domain="{domain}"` | hosts and subdomains FOFA knows | record |
| `cert="{domain}"` | certificate match | origin and forgotten hosts |
| `cert.subject.org="{org}"` | org certificate | map assets |
| `org="{org}"` | org-owned IPs | map assets |
| `host="{domain}" && title="Index of /"` | listings | list, stop |
| `host="{domain}" && (title="Dashboard [Jenkins]" \|\| title="Grafana" \|\| title="Kibana")` | ops dashboards | check auth |
| `host="{domain}" && body="phpinfo()"` | phpinfo | read env |
| `host="{domain}" && body=".git/config"` | git exposure hints | probe `/.git/HEAD` |
| `host="{domain}" && header="X-Jenkins"` | Jenkins | version |
| `host="{domain}" && port="9200"` | Elasticsearch | count only |
| `host="{domain}" && status_code="401"` | auth-gated hosts | record |
| `icon_hash="<mmh3>" && cert!="{domain}"` | origin by favicon outside the cert | `--resolve` test |
| `title="{brand}" && country!="<home country>"` | brand clones and mirrors | verify ownership |
| ZoomEye `hostname:"{domain}"` / `ssl:"{domain}"` / `app:"Jenkins" +hostname:"{domain}"` | ZoomEye equivalents | record |

### Advanced: Shodan certificate, hash and vuln pivots

Counts first (`shodan count`), then one page. Anchor each on `ssl:"{domain}"`
or `org:"{org}"`; where the row has no anchor, add one.

| Query | Finds | Next |
|---|---|---|
| `ssl.cert.subject.cn:"{domain}" -hostname:"{domain}"` | hosts presenting the cert with no matching hostname (origin, forgotten) | `--resolve` test, record |
| `ssl.cert.subject.cn:"{domain}" http.status:200 -http.title:"{brand}"` | cert-matched hosts serving something else (admin tools, defaults) | probe, record |
| `ssl.cert.issuer.cn:"{brand}" OR ssl.cert.issuer.o:"{org}" -ssl.cert.subject.cn:"{domain}"` | internal-CA certs naming other hosts | record SANs, stop |
| `ssl.cert.subject.cn:"{domain}" ssl.cert.expired:true` | expired-cert hosts (neglected) | probe, record |
| `ssl.cert.subject.cn:"{domain}" ssl.version:sslv3,tlsv1,tlsv1.1` | legacy TLS on target hosts | note, low value alone |
| `ssl.cert.fingerprint:<sha1>` | every host serving one cert (shared origin) | record, stop |
| `ssl.jarm:<fingerprint> org:"{org}"` | hosts with the same TLS stack as a known server | classify, stop |
| `ssl:"{domain}" ssl.cert.subject.cn:"localhost" OR ssl.cert.subject.cn:"*.local"` | default or dev certs on cert-matched hosts | probe, record |
| `http.html_hash:<hash> -ssl:"{domain}"` | unprotected origins serving the same HTML | verify ownership, `--resolve` |
| `http.headers_hash:<hash> -org:"{org}"` | servers with identical header set outside the org | verify ownership |
| `http.favicon.hash:<mmh3> ssl:"{domain}"` | other cert-matched hosts with the same app | record |
| `http.component:"Spring Boot" ssl:"{domain}" http.title:"Whitelabel Error Page"` | Spring apps (actuator candidates) | probe `/actuator`, stop |
| `http.component:"Jenkins" org:"{org}" -http.title:"Sign in"` | Jenkins past the login page | read, stop |
| `http.component:"Grafana" ssl:"{domain}"` | Grafana instances | anonymous check, stop |
| `http.component:"Kibana" OR http.title:"Kibana" org:"{org}" -http.status:401` | Kibana without basic auth | read, stop |
| `http.title:"Dashboard [Jenkins]" org:"{org}"` | Jenkins dashboard open | read, stop |
| `http.title:"Argo CD" ssl:"{domain}" -http.status:401` | Argo CD | anonymous apps, stop |
| `http.title:"Jupyter Notebook" OR http.title:"JupyterLab" org:"{org}" -http.status:403` | Jupyter without token | report, no execution |
| `http.title:"MLflow" OR http.title:"Kubeflow Central Dashboard" org:"{org}"` | ML platforms | note, stop |
| `http.title:"Consul by HashiCorp" OR http.title:"Nomad" org:"{org}"` | HashiCorp UIs | read, stop |
| `http.title:"Prometheus Time Series Collection and Processing Server" org:"{org}"` | Prometheus | read targets, stop |
| `http.title:"RabbitMQ Management" org:"{org}"` | RabbitMQ UI | guest login check, stop |
| `http.title:"Grafana" "Set-Cookie: grafana_session" ssl:"{domain}"` | Grafana login pages | version, stop |
| `http.html:"actuator" http.html:"_links" ssl:"{domain}"` | Actuator index in body | probe `/env`, stop |
| `"X-Powered-By: Express" http.title:"Error" ssl:"{domain}"` | Express error pages | note, stop |
| `http.title:"Swagger UI" OR http.title:"ReDoc" ssl:"{domain}"` | API consoles | pull spec, stop |
| `http.html:"graphql" http.html:"introspection" ssl:"{domain}"` | GraphQL consoles | introspection, stop |
| `"Docker Registry" http.title:"" port:5000 org:"{org}"` | open registries | catalog, stop |
| `port:2375 "Docker" org:"{org}"` | Docker API without TLS | `/version` GET only, stop |
| `port:6443 OR port:10250 "kubelet" org:"{org}"` | Kubernetes API and kubelet | anonymous GET only, stop |
| `port:2379 "etcd" org:"{org}"` | etcd | `/version`, stop |
| `port:6379 "redis_version" org:"{org}"` | Redis banner | `INFO` count only, stop |
| `port:27017 "mongodb" -"authentication" org:"{org}"` | Mongo without auth hints | count only, stop |
| `port:9200 "You Know, for Search" org:"{org}"` | Elasticsearch | count only, stop |
| `port:5984 "couchdb" org:"{org}"` | CouchDB | `/_all_dbs` count only, stop |
| `port:11211 "STAT pid" org:"{org}"` | memcached | note, stop |
| `port:9092 OR port:2181 "kafka" OR "zookeeper" org:"{org}"` | Kafka/ZooKeeper | note, stop |
| `port:445 OR port:139 "SMB Status: Authentication: disabled" org:"{org}"` | anonymous SMB | list share names, stop |
| `port:21 "230 Anonymous" org:"{org}"` | anonymous FTP | list, stop |
| `port:161 "public" org:"{org}"` | default SNMP community | note, stop |
| `vuln:CVE-2021-44228 org:"{org}"` | Log4Shell-flagged hosts | verify with a benign check, stop |
| `vuln:CVE-2023-22515 OR vuln:CVE-2023-22518 ssl:"{domain}"` | Confluence setup-bypass | version confirm, stop |
| `vuln:CVE-2024-3400 OR vuln:CVE-2024-21887 org:"{org}"` | PAN-OS/Ivanti | version confirm, stop |
| `has_vuln:true http.title:"{brand}" -org:"{org}"` | vulnerable hosts that look like the brand | verify ownership |
| `product:"nginx" "Server: nginx/1.1" ssl:"{domain}"` | ancient nginx | CVE map, stop |
| `"X-Jenkins-Session" OR "X-Hudson" org:"{org}"` | Jenkins via headers | version, stop |

### Advanced: Censys

| Query | Finds | Next |
|---|---|---|
| `services.tls.certificates.leaf_data.names: "{domain}" and not services.tls.certificates.leaf_data.names: "www.{domain}"` | hosts with non-www SAN sets | record |
| `services.tls.certificates.leaf_data.subject.common_name: "{domain}" and labels: "login-page"` | login pages on cert hosts | note, stop |
| `services.tls.certificates.leaf_data.names: "{domain}" and services.http.response.status_code: 401` | auth-gated hosts | record |
| `services.tls.certificates.leaf_data.issuer.common_name: "{brand}" and not services.tls.certificates.leaf_data.names: "{domain}"` | internal-CA hosts | record SANs |
| `services.tls.certificates.leaf_data.names: "{domain}" and services.http.response.html_title: {"Jenkins","Grafana","Kibana","Argo CD","Airflow","phpMyAdmin"}` | ops tooling on cert hosts | check auth, stop |
| `autonomous_system.name: "{org}" and services.http.response.html_title: "Swagger UI"` | API consoles in org ASN | pull spec |
| `autonomous_system.name: "{org}" and services.http.response.html_title: "Jupyter Notebook"` | Jupyter in org ASN | report, no execution |
| `autonomous_system.name: "{org}" and services.http.response.body: "actuator/health"` | Spring Actuator | probe, stop |
| `autonomous_system.name: "{org}" and services.http.response.headers.x_powered_by: "PHP/5"` | EOL PHP | CVE map, stop |
| `autonomous_system.name: "{org}" and labels: "open-dir"` | open directory hosts | list, stop |
| `autonomous_system.name: "{org}" and labels: {"database","remote-access"}` | databases and remote access | count only |
| `services.http.response.html_hash: "<sha1>" and not autonomous_system.name: "{org}"` | origin copies | verify ownership |
| `services.http.response.headers.server: "Jetty" and services.tls.certificates.leaf_data.names: "{domain}"` | Jetty-served cert hosts | version, stop |
| `services.service_name: "REDIS" and autonomous_system.name: "{org}"` | exposed Redis | count only |
| `services.service_name: "KUBERNETES" and autonomous_system.name: "{org}"` | exposed Kubernetes API | GET only, stop |
| `services.port: {9200,5601,3000,8080,8500} and services.tls.certificates.leaf_data.names: "{domain}"` | ops ports on cert hosts | probe, stop |
| `services.jarm.fingerprint: "<jarm>" and autonomous_system.name: "{org}"` | same TLS stack | classify |
| `services.http.response.favicons.md5_hash: "<md5>" and services.tls.certificates.leaf_data.names: "{domain}"` | same-app hosts | record |
| `web_entity.instances.hostname: "*.{domain}" and web_entity.instances.port: 8443` | web properties on odd ports | probe |

### Advanced: FOFA and ZoomEye

| Query | Finds | Next |
|---|---|---|
| `cert="{domain}" && is_domain=false` | cert-matched raw IPs (origins) | `--resolve`, record |
| `cert="{domain}" && header!="cloudflare" && header!="akamai"` | cert hosts outside CDNs | origin candidates |
| `cert.issuer="{brand}" \|\| cert.subject.org="{org}"` | internal CA and org certs | record |
| `icon_hash="<mmh3>" && cert="{domain}"` | same-app hosts on the cert | record |
| `icon_hash="<mmh3>" && cert!="{domain}" && org!="{org}"` | clones/origins outside | verify ownership |
| `body="{brand}" && title!="{brand}" && is_domain=false` | brand pages on bare IPs | probe |
| `domain="{domain}" && (title="Swagger UI" \|\| title="GraphiQL" \|\| title="ReDoc")` | API consoles | pull spec |
| `domain="{domain}" && (title="Jenkins" \|\| title="Argo CD" \|\| title="Airflow" \|\| title="Consul")` | DevOps tooling | check auth |
| `domain="{domain}" && (title="Grafana" \|\| title="Kibana" \|\| title="Prometheus")` | monitoring | check auth |
| `domain="{domain}" && title="Jupyter" && status_code="200"` | Jupyter open | report, stop |
| `domain="{domain}" && body="actuator" && body="_links"` | Actuator index | probe `/env`, stop |
| `domain="{domain}" && body="phpinfo()" && status_code="200"` | live phpinfo | read, stop |
| `domain="{domain}" && body="Index of /" && body="Parent Directory"` | open listings | list, stop |
| `domain="{domain}" && body=".env" && body="DB_PASSWORD"` | env content in pages | verify, stop |
| `domain="{domain}" && header="Set-Cookie: JSESSIONID" && title="Error"` | Java error pages | version, stop |
| `domain="{domain}" && protocol="redis" \|\| protocol="mongodb" \|\| protocol="elastic"` | datastores | count only |
| `ip="<proven cidr>" && port="2375" \|\| port="6443" \|\| port="10250"` | container APIs in proven ranges | GET only, stop |
| `asn="<AS number>" && (port="3389" \|\| port="5900" \|\| port="23")` | remote access in org ASN | note, stop |
| `host="{domain}" && after="2024-01-01" && status_code="200"` | recently seen hosts | probe |
| ZoomEye `ssl.cert.subject.cn:"{domain}" +app:"Spring Boot"` | Spring apps by cert | probe, stop |
| ZoomEye `hostname:"{domain}" +title:"Index of"` | listings | list, stop |
| ZoomEye `cidr:<proven range> +service:"redis"` | Redis in proven range | count only |
