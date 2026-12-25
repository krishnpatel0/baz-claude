# dork_library: technology specific

Reference material for the `dork_library` skill, moved out of SKILL.md unchanged.

## 5. Technology-specific surface

Match the product first (headers, cookies, title, favicon, paths), then run
the product's queries. Each row is a lead into the matching skill; version to
CVE through `cve_lookup`.

| Query | Finds | Next |
|---|---|---|
| `site:{domain} inurl:/wp-content/plugins/ inurl:readme.txt` | plugin versions via readme | version to CVE |
| `site:{domain} inurl:/wp-content/uploads/ intitle:"index of"` | open uploads | sample names, stop |
| `site:{domain} inurl:/xmlrpc.php intext:"XML-RPC server accepts POST"` | XML-RPC enabled | brute/SSRF class, note |
| `site:{domain} inurl:/wp-json/ OR inurl:/wp-json/wp/v2/` | WP REST API | enumerate users, posts, drafts |
| `site:{domain} inurl:/wp-admin/admin-ajax.php` | WP ajax actions | test unauth actions |
| `site:{domain} intext:"Powered by Drupal" inurl:/user/login` | Drupal | version, Drupalgeddon class |
| `site:{domain} inurl:/CHANGELOG.txt intext:"Drupal"` | Drupal version file | version to CVE |
| `site:{domain} inurl:/administrator/ intext:"Joomla"` | Joomla admin | version |
| `site:{domain} inurl:/administrator/manifests/files/joomla.xml` | Joomla version | version to CVE |
| `site:{domain} inurl:/downloader/ OR inurl:/magento_version` | Magento | version to CVE |
| `site:{domain} inurl:/app/etc/local.xml OR inurl:/app/etc/env.php` | Magento config | read, stop |
| `site:{domain} intext:"Powered by Confluence" OR inurl:/login.action` | Confluence | version, anonymous spaces |
| `site:{domain} inurl:/rest/api/content OR inurl:/rest/api/space` | Confluence REST anonymous | read page titles |
| `site:{domain} inurl:/secure/Dashboard.jspa OR inurl:/rest/api/2/serverInfo` | Jira | version, anonymous |
| `site:{domain} inurl:/rest/api/2/project OR inurl:/secure/ManageFilters.jspa` | Jira anonymous projects and filters | read |
| `site:{domain} inurl:/projects/ intext:"GitLab" intext:"Explore"` | GitLab public | list projects |
| `site:{domain} inurl:/users/sign_up intext:"GitLab"` | GitLab open registration | note, scope check |
| `site:{domain} inurl:/_layouts/15/ OR inurl:/_vti_bin/ OR inurl:/_api/web` | SharePoint | anonymous API, version |
| `site:{domain} inurl:/ecp/ OR inurl:/owa/auth/ OR inurl:/autodiscover/autodiscover.xml` | Exchange | version to CVE |
| `site:{domain} inurl:/remote/login OR inurl:/dana-na/ OR inurl:/vpn/index.html` | Fortinet, Pulse, Citrix VPN | version to CVE |
| `site:{domain} inurl:/+CSCOE+/ OR inurl:/global-protect/login.esp` | Cisco ASA, GlobalProtect | version to CVE |
| `site:{domain} inurl:/cgi-bin/ ext:cgi OR ext:pl OR ext:sh` | CGI scripts | Shellshock-class and param test |
| `site:{domain} inurl:/struts/ OR ext:action OR ext:do` | Struts | version, OGNL class |
| `site:{domain} inurl:/console/login/LoginForm.jsp` | WebLogic console | version to CVE |
| `site:{domain} inurl:/CFIDE/administrator OR inurl:/cf_scripts/` | ColdFusion | version to CVE |
| `site:{domain} inurl:/_plugin/head OR inurl:/_nodes OR inurl:/_cat/` | Elasticsearch | counts only |
| `site:{domain} inurl:/api/v1/pods OR inurl:/api/v1/namespaces` | Kubernetes API | anonymous read check |
| `site:{domain} inurl:/v2/_catalog OR inurl:/v2/ intext:"repositories"` | Docker registry | catalog |
| `site:{domain} inurl:/druid/index.html OR inurl:/druid/login.html` | Alibaba Druid monitor | read SQL and sessions, stop |
| `site:{domain} inurl:/nacos/ OR inurl:/nacos/v1/auth/users` | Nacos (auth bypass class) | version, stop |
| `site:{domain} inurl:/xxl-job-admin OR inurl:/ruoyi OR inurl:/jeecg-boot` | Java admin frameworks | default creds documented |
| `site:{domain} inurl:/ibm/console OR inurl:/wps/portal` | IBM WebSphere | version |
| `site:{domain} inurl:/sap/bc/ OR inurl:/irj/portal OR inurl:/sap/public/info` | SAP | version to CVE |
| `site:{domain} inurl:/sap/opu/odata OR inurl:/sap/bc/webdynpro` | SAP OData/WebDynpro | anonymous check |
| `site:{domain} inurl:/aura OR inurl:/s/sfsites/aura OR inurl:/webruntime` | Salesforce Aura | guest record access test |
| `site:{domain} inurl:/apex/ OR inurl:/lightning/` | Salesforce Visualforce | guest access test |
| `site:{domain} inurl:/now/nav/ui OR inurl:/sp?id= OR inurl:/api/now/table/` | ServiceNow | unauth table API test |
| `site:{domain} inurl:/umbraco OR inurl:/sitecore/login OR inurl:/kentico` | .NET CMS | version |
| `site:{domain} inurl:/typo3/ OR inurl:/typo3conf/` | TYPO3 | version, localconf |
| `site:{domain} inurl:/ghost/ OR inurl:/ghost/api/` | Ghost | content API key |
| `site:{domain} inurl:/strapi OR inurl:/admin/init OR inurl:/content-manager` | Strapi | registration, roles |
| `site:{domain} inurl:/directus OR inurl:/items/ OR inurl:/server/info` | Directus | public role |
| `site:{domain} inurl:/_next/data/ OR inurl:/_next/static/ ext:json` | Next.js data routes | read props, secrets |
| `site:{domain} inurl:/__nextjs OR inurl:/_next/image?url=` | Next.js image proxy | SSRF test |
| `site:{domain} inurl:/.nuxt/ OR inurl:/_nuxt/ ext:map` | Nuxt build maps | download, mine |
| `site:{domain} inurl:/static/js/ ext:map` | CRA source maps | download, mine |
| `site:{domain} inurl:/rails/info OR inurl:/rails/mailers` | Rails dev routes | read, stop |
| `site:{domain} inurl:/telescope OR inurl:/horizon OR inurl:/nova-api` | Laravel Telescope/Horizon/Nova | read requests, stop |
| `site:{domain} inurl:/_debugbar/open OR inurl:/_ignition/health-check` | Laravel debugbar and Ignition | report, stop |
| `site:{domain} inurl:/admin/ intext:"Django administration"` | Django admin | exposure, note |
| `site:{domain} inurl:/__debug__/ OR inurl:/silk/` | Django debug toolbar and Silk | read requests, stop |
| `site:{domain} inurl:/api/swagger OR inurl:/swagger/v1/swagger.json` | ASP.NET Swagger | pull spec |
| `site:{domain} inurl:/hangfire OR inurl:/elmah OR inurl:/glimpse.axd` | .NET ops dashboards | read, stop |
| `site:{domain} inurl:/umbraco/ OR inurl:/App_Data/ OR inurl:/bin/ ext:dll` | .NET artifacts | download, decompile |
| `site:{domain} inurl:/cgi-bin/luci OR inurl:/cgi-bin/webproc` | router UIs | note |
| `site:{domain} inurl:/appsettings.Development.json` | .NET dev config | read, stop |
| `site:{domain} inurl:/WEB-INF/web.xml OR inurl:/WEB-INF/classes/` | exposed Java WEB-INF | read, stop |
| `site:{domain} inurl:/META-INF/ ext:xml OR ext:MF` | Java manifests | read versions |
| `site:{domain} inurl:/crossdomain.xml OR inurl:/clientaccesspolicy.xml` | Flash/Silverlight policy (wildcards) | read |
| `site:{domain} inurl:/robots.txt intext:"Disallow: /admin" OR intext:"Disallow: /backup"` | sensitive paths disclosed in robots | probe each path |
| `site:{domain} inurl:/sitemap.xml intext:"/admin" OR intext:"/internal"` | internal paths in sitemap | probe |
| `site:{domain} inurl:/security.txt OR inurl:/.well-known/security.txt` | security contact and policy | record |
| `site:{domain} inurl:/.well-known/assetlinks.json OR inurl:/apple-app-site-association` | mobile app links (package names) | fetch the apps |
| `site:{domain} inurl:/version OR inurl:/health OR inurl:/info intext:"version"` | version endpoints | record versions |
