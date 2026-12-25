# dork_library: indexed tokens share links

Reference material for the `dork_library` skill, moved out of SKILL.md unchanged.

## 6. Indexed tokens and share links

Anything with a bearer value in the URL that a search engine indexed. Two
questions decide whether it is reportable: is the link still valid, and does it
expose the target's data or act as its credential. Test your own account's
links for expiry and reuse; for third-party hits confirm only that the page
loads, read one screen, and stop. Add `after:2023-01-01` to favour live links.

### Tokens and state in indexed URLs

| Query | Finds | Next |
|---|---|---|
| `site:{domain} inurl:"reset-password" OR inurl:"resetpassword" OR inurl:"password/reset" inurl:token= -inurl:request` | password reset links with tokens | test if still valid with own account class, report, never use |
| `site:{domain} inurl:"/reset/" inurl:uid= OR inurl:uidb64= inurl:token=` | Django reset links | same |
| `site:{domain} inurl:"verify" inurl:"email=" inurl:"token=" OR inurl:"code="` | email verification links bound to an address | check replay, report |
| `site:{domain} inurl:"magic-link" OR inurl:"magiclink" OR inurl:"auth/callback" inurl:token=` | passwordless login links | check expiry and single use, report |
| `site:{domain} inurl:"invite" inurl:token= OR inurl:key= -inurl:request after:2023-01-01` | team invite links | check expiry and role, report |
| `site:{domain} inurl:"accept-invite" OR inurl:"accept_invitation" OR inurl:"invitations/accept"` | invite acceptance pages | check role and reuse |
| `site:{domain} inurl:"access_token=" OR inurl:"id_token=" OR inurl:"refresh_token="` | implicit-flow tokens in URLs | validate once, stop |
| `site:{domain} inurl:"eyJ" inurl:token OR inurl:jwt OR inurl:auth` | JWT in URL | decode header and exp only, stop |
| `site:{domain} intext:"eyJhbGciOi" intext:"eyJzdWIiOi" -inurl:docs -inurl:jwt.io` | JWT bodies in pages | decode exp, never replay beyond one read call |
| `site:{domain} inurl:"sso_token=" OR inurl:"auth_token=" OR inurl:"login_token=" OR inurl:"ticket=ST-"` | SSO tickets and tokens | check validity, stop |
| `site:{domain} inurl:"SAMLResponse=" OR inurl:"RelayState=" -inurl:docs` | SAML artefacts in URLs | decode assertion fields, stop |
| `site:{domain} inurl:"api_key=" OR inurl:"apikey=" OR inurl:"client_secret=" inurl:http -inurl:docs` | keys in query strings | validate once, stop |
| `site:{domain} inurl:"signature=" inurl:"expires=" OR inurl:"expiry=" OR inurl:"exp="` | generic signed URLs | check expiry and scope |
| `site:{domain} inurl:"X-Amz-Signature=" inurl:"X-Amz-Credential="` | AWS presigned URLs | check `X-Amz-Expires` and object, stop |
| `site:{domain} inurl:"X-Amz-Security-Token=" OR inurl:"AWSAccessKeyId=" inurl:"Signature="` | SigV2/STS presigned links | same |
| `"storage.googleapis.com" "GoogleAccessId=" "Signature=" "{domain}" OR "{brand}"` | GCS signed URLs | check `Expires`, stop |
| `"X-Goog-Signature=" "X-Goog-Credential=" "{brand}"` | GCS V4 signed URLs | same |
| `site:blob.core.windows.net "{brand}" inurl:"sv=" inurl:"sig=" inurl:"se="` | Azure SAS URLs | check `sp`, `srt`, `se`; flag write or list permission, stop |
| `site:blob.core.windows.net "sp=racwdl" OR "sp=rwdl" OR "srt=sco" "{brand}"` | high-permission SAS tokens | report, stop |
| `site:{domain} inurl:"download" inurl:"token=" ext:pdf OR ext:zip OR ext:xlsx` | tokenised document downloads | check token entropy and expiry |
| `site:{domain} inurl:"/share/" OR inurl:"/shared/" OR inurl:"/s/" inurl:token= OR inurl:key=` | in-app share links | check guessability |
| `site:{domain} inurl:"/public/" intext:"shared by" OR intext:"Shared with you"` | public share pages in app | confirm data is intended-public |
| `site:{domain} inurl:"unsubscribe" inurl:"token=" OR inurl:"u=" intext:"@"` | unsubscribe links exposing address | enumeration test with own id, report |
| `site:{domain} inurl:"preview" inurl:"token=" OR inurl:"preview_id=" OR inurl:"draft"` | CMS preview tokens | check draft content, stop |
| `site:{domain} inurl:"session_id=cs_live_" OR inurl:"payment_intent=pi_" OR inurl:"client_secret=pi_"` | Stripe checkout and intent IDs in URLs | read-only status check, stop |
| `site:{domain} inurl:"order" inurl:"token=" OR inurl:"guest=" intext:"Order confirmation"` | guest order links | test IDOR with own order, stop |
| `site:{domain} inurl:"sessionid=" OR inurl:"PHPSESSID=" OR inurl:"JSESSIONID=" OR inurl:"ASP.NET_SessionId="` | session ids in URLs | confirm live, report |
| `site:{domain} inurl:"debug=true" OR inurl:"debug=1" OR inurl:"test=1" OR inurl:"admin=true" OR inurl:"role=admin"` | privilege and debug parameters | parameter test on own account |
| `site:{domain} inurl:"password=" OR inurl:"passwd=" OR inurl:"pwd=" -inurl:forgot -inurl:reset` | passwords in query strings | confirm, stop |

### Public share links of SaaS tools

Anchor on `{brand}` or `{domain}` plus a structural URL fragment so only real
shares match. A hit is reportable when the document is internal, not when it
is a marketing sheet. Read the title and first screen only.

| Query | Finds | Next |
|---|---|---|
| `site:docs.google.com/spreadsheets/d "{domain}" intext:"password" OR intext:"internal" -intext:"template"` | public Sheets with internal data | counts only, stop |
| `site:docs.google.com/document/d "{brand}" intext:"confidential" OR intext:"do not distribute"` | public Docs | read first screen, stop |
| `site:docs.google.com/forms "{brand}" inurl:viewform intext:"employee" OR intext:"internal"` | internal forms | note, stop |
| `site:drive.google.com/file/d OR site:drive.google.com/drive/folders "{brand}" OR "{domain}"` | public Drive files and folders | list names only, stop |
| `site:docs.google.com/presentation/d "{brand}" intext:"internal" OR intext:"roadmap"` | public decks | read, stop |
| `site:script.google.com/macros/s "{brand}" OR "{domain}"` | public Apps Script web apps | read endpoint behaviour, stop |
| `site:notion.site "{brand}" OR "{domain}" intext:"internal" OR intext:"credentials" OR intext:"runbook"` | public Notion pages | read, stop |
| `site:notion.so "{brand}" inurl:"?v=" OR inurl:"pvs=" intext:"password"` | shared Notion DBs | read, stop |
| `site:airtable.com/shr "{brand}" OR "{domain}"` | public Airtable shared views | field names and row count, stop |
| `site:airtable.com/embed "{brand}"` | embedded Airtable bases | same |
| `site:app.box.com/s "{brand}" OR "{domain}"` | Box shared links | list names, stop |
| `site:dropbox.com/s OR site:dropbox.com/scl "{brand}" OR "{domain}"` | Dropbox shared links | list names, stop |
| `site:1drv.ms OR site:onedrive.live.com "{brand}" OR "{domain}"` | OneDrive personal shares | list names, stop |
| `site:{brand}-my.sharepoint.com inurl:"/:x:/" OR inurl:"/:w:/" OR inurl:"/:b:/" OR inurl:"/:f:/"` | anonymous SharePoint/OneDrive links | read first screen, stop |
| `site:figma.com/file OR site:figma.com/proto OR site:figma.com/design "{brand}" internal` | public Figma files | note, stop |
| `site:miro.com/app/board "{brand}" OR "{domain}"` | public Miro boards | read, stop |
| `site:lucid.app/lucidchart OR site:lucid.app/documents "{brand}"` | public Lucid diagrams (architecture) | read, stop |
| `site:whimsical.com OR site:excalidraw.com "{brand}" architecture OR infra` | public diagrams | read, stop |
| `site:loom.com/share "{brand}" OR "{domain}"` | public Loom recordings | title only, stop |
| `site:calendly.com "{brand}" OR "{domain}" -inurl:/{brand}` | internal Calendly pages | note, stop |
| `site:typeform.com/to "{brand}" intext:"internal" OR intext:"employee"` | public Typeform | note, stop |
| `site:forms.gle OR site:jotform.com "{brand}" "{domain}"` | form links | note, stop |
| `site:{brand}.typeform.com OR site:{brand}.jotform.com OR site:form.jotform.com "{brand}"` | branded forms and responses | note, stop |
| `site:public.tableau.com "{brand}" OR "{domain}"` | Tableau Public workbooks | check data scope, stop |
| `site:lookerstudio.google.com/reporting OR site:datastudio.google.com/reporting "{brand}"` | public Looker Studio reports | check data scope, stop |
| `site:app.powerbi.com/view "{brand}" OR "{domain}"` | public Power BI reports | check data scope, stop |
| `site:{domain} inurl:"/public/dashboard/" OR inurl:"/public/question/" OR inurl:"/embed/question/"` | Metabase public and embed links | read columns, stop |
| `site:{domain} inurl:"/public/dashboard/" OR inurl:"/dashboard/snapshot/" OR inurl:"/d/" inurl:"orgId="` | Grafana public dashboards and snapshots | read, stop |
| `site:{domain} inurl:"/r/" intitle:"Redash" OR inurl:"/embed/query/"` | Redash public query embeds | read, stop |
| `site:{domain} inurl:"/superset/dashboard/" inurl:"standalone=" OR inurl:"/embedded/"` | Superset standalone dashboards | read, stop |
| `site:trello.com/b "{brand}" OR "{domain}" -inurl:/b/*/templates` | public Trello boards | read card titles, stop |
| `site:asana.com/0 OR site:app.asana.com "{brand}" inurl:"/list" OR inurl:"/board"` | public Asana projects | read, stop |
| `site:{brand}.monday.com OR site:view.monday.com "{brand}"` | public monday boards | read, stop |
| `site:clickup.com/t OR site:sharing.clickup.com "{brand}"` | public ClickUp tasks | read, stop |
| `site:linear.app "{brand}" inurl:"/issue/" OR inurl:"/share/"` | public Linear shares | read, stop |
| `site:{brand}.slack.com OR site:join.slack.com/t "{brand}"` | public Slack invites and archives | check open join, stop |
| `site:discord.gg OR site:discord.com/invite "{brand}" internal OR staff` | staff Discord invites | note, stop |
| `site:app.hubspot.com OR site:share.hsforms.com OR site:meetings.hubspot.com "{brand}"` | HubSpot shares | note, stop |
| `site:{brand}.docsend.com OR site:docsend.com/view "{brand}"` | DocSend decks | read, stop |
| `site:pitch.com/public OR site:canva.com/design "{brand}" internal` | public Pitch and Canva decks | read, stop |
| `site:scribd.com OR site:slideshare.net OR site:yumpu.com "{domain}" internal OR confidential` | document hosting leaks | read, stop |
| `site:postman.com/{brand} OR site:documenter.getpostman.com "{brand}" OR "{domain}"` | public Postman docs | pull collection, grep for tokens |
| `site:studio.apollographql.com/sandbox OR site:apollographql.com "{brand}"` | shared Apollo Studio sandboxes | read schema, stop |
| `site:codepen.io OR site:jsfiddle.net OR site:codesandbox.io OR site:stackblitz.com "{domain}" api_key OR token OR secret` | demo code with live keys | validate once, stop |
| `site:replit.com OR site:glitch.me OR site:vercel.app OR site:netlify.app "{brand}" ".env" OR "API_KEY"` | forgotten demo deployments with keys | validate once, stop |
| `site:hub.docker.com "{brand}" OR "{domain}" -inurl:/_/` | org Docker Hub repos | check image layers for env, stop |
| `site:npmjs.com OR site:pypi.org "{brand}" internal OR "@{brand}/"` | internal packages published publicly | check content, dependency-confusion note |
| `site:jfrog.io OR site:cloudsmith.io OR site:packagecloud.io "{brand}"` | hosted registries | check anonymous, stop |
| `site:{brand}.webhook.office.com OR site:hooks.slack.com/services "{brand}"` | webhook URLs | do not post, report, stop |
| `site:hooks.slack.com/services "{domain}" OR "{brand}"` | Slack webhook URLs indexed | report, never post, stop |
| `site:discord.com/api/webhooks "{brand}"` | Discord webhooks | report, never post, stop |
| `site:hub.zapier.com OR site:hooks.zapier.com OR site:maker.ifttt.com "{brand}"` | automation hooks | report, stop |
| `site:sheets.googleapis.com OR site:www.googleapis.com/drive "{domain}" key=AIza` | Google API URLs with keys | test restrictions, stop |
| `site:{domain} inurl:"/embed/" OR inurl:"/widget/" inurl:"api_key=" OR inurl:"public_key="` | embed URLs with keys | check key scope |
