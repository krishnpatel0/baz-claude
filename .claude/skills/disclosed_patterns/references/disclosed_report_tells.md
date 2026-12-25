# disclosed_patterns: disclosed report tells

Reference material for the `disclosed_patterns` skill, moved out of SKILL.md unchanged.

## Tells from disclosed reports

Cross-class moves from the long tail of reports that fit no single class. Each is a small tell plus the next probe.

### Identity and account state
- **Email-security scanners click links for you.** A corporate mail gateway that pre-fetches links will "verify" an address you don't control if you can get the link sent there, which can unlock domain-based SSO or org join (HackerOne, $2500).
- **A second API plane can change identity without the checks.** POS, staff, partner or admin GraphQL proxies sometimes update an email unverified, and an account-merge step that trusts the verified flag then hands over the account (Shopify #867513). Look for any "combine accounts" or "create ID" flow.
- **Pre-account hijack.** Sign up with the victim's email, enable 2FA or set a password before verifying, and the real owner stays locked out after reset (Omise #699200). Also check that a pending email-change link dies when a later change happens (Mattermost #1114347).
- **Deleted or recycled identifiers.** A freed username or user id that a new signup can claim may inherit old chats and shares (Nextcloud, $1000). Usernames `.`, `..` or with a trailing `%0a` have both spoofed users and made user deletion wipe the data directory (Nextcloud #220385, Phabricator #3921).
- **Enabling an alternate login silently weakens the first.** Turning on Google Apps login dropped 2FA (Shopify, $1500); the ROPC `/oauth/token` path skipped new-IP email verification (GitLab #2676025). Test every way to authenticate after changing one.
- **A one-time confirmation id stays valid.** Mobile-authenticator `request_id`s and project-addition requests worked again after use, minting several API keys or working for other users (Valve #2270633, Semrush #319480).
- **Device-code style flows are phishing primitives.** Start the flow yourself, then send the victim the approval URL labelled with a trusted client name (Nextcloud Login Flow v2 #1169033).
- **Login CSRF through OAuth.** Run the provider flow, drop the final redirect, and give the victim your callback URL so they land in your account (Mixmax #233379).
- **Revoking is rarely complete.** Check that sessions survive password change or MFA enable, that collaborator or staff access survives a partner's email change, that an uninstalled app's preview token still works, that tokens re-authorize after another collaborator acts (Vercel #3852102 $1026, Shopify #870001, #915940).

### Confused deputy and shared state
- **Point an integration at another tenant's id.** Creating a CASB or app integration with someone else's tenant or installation id (try uppercase UUIDs to defeat uniqueness checks) works when the server doesn't bind it to the caller (Cloudflare #1952124 $3300, #2094346). Reusing a connection id from any public doc let a Coda user fire another user's GitHub OAuth connection (#676581).
- **Drop the identifier and see what the server defaults to.** Removing the order id from a digital-download request returned the newest order of any shop (Shopify #1044285, $2900). Same for an empty order number, or an array of numbers, in order-lookup chats (#1017576).
- **Server-to-server endpoints trust the caller.** A federated share recipient could post `RESHARE_CHANGE_PERMISSION` to raise its own rights (ownCloud #1990443 $500). Federation, webhook and "add to my cloud" endpoints often skip the brute-force limits the main login has (Nextcloud #1192144).
- **A role object is writable in ways the UI doesn't allow.** Adding `"FULL"` to a limited role's permission array propagated full access to every member (Shopify Plus #1088159). A low-permission staff user could grant itself POS through a mutation the menu hides (#1018094). Hidden menu items still serve their URL (Rockset billing #946384).
- **Server-side automation skips per-object checks.** Commit-message autoclose, flows by removed staff, and "shortcut to a deleted file" all act on objects the user could not touch (Phabricator #220909, Shopify Flow #3628961, Lark #1463028).
- **Old clients overwrite new settings.** An outdated app saves the whole settings object and flips a privacy toggle back (Twitter #664038).
- **Alternate output paths apply a subset of the rules.** PDF and CSV export, payments pages, `/api/atv/clip/ID`-style TV clients and "valid vote count" shortcuts may ignore privacy or password gates (H1 exportReportPdf #3577216, Vimeo #145467).

### URL, host and redirect tricks
- **Trailing dot and invisible characters beat deny-lists.** `shop.example.com.` attached to another customer's CNAME served content on their domain (Shopify #1086108 $3100); a trailing dot beat Slack's blocked previews ($1000); U+3002, `%00` and U+180E slipped link or name filters (Twitter $560, #785243).
- **Host-parser differentials.** `http://[example.com]:80` bypassed Stripe's Smokescreen deny list; `%2F` in a host and `https://[ab.be%google.com]/` made curl connect elsewhere; `http://example.com#@evil.com/` fooled Ruby URI; `evil.c℀.victim.test` splits into another host in Node `url.parse` (#1528242, #1565619, #688048, #341634, #678487). Use these against any allowlist validator.
- **Redirect validators die on `\` and newline.** `authorize_callback=https://%0Agoogle.com\@x.twitter.com` redirected off-site (Twitter #294867).
- **Double slash or `;` reaches gateway-gated routes.** `POST //api/v2/…` skipped a regional restriction (Exness #1829170); a `;` separator in an embedded URL injected extra parameters (H1 #298265).
- **Header size and duplicate headers.** Reflecting a parameter into a header with 7000+ bytes made the server discard the response and rebuild one with your injected header (Twitter #53843). An image proxy that passes through a response with two `Content-Type` headers (image plus text/html) served attacker HTML on the proxy domain (Shopify #1267677). An app-proxy backend returning `X-Accel-Redirect` reaches nginx `internal` locations (#1027873).
- **Auto-routing exposes every public method.** CodeIgniter-style `/Class/method/arg` made helper methods an SSRF (data.gov #895696 $300).

### Takeovers and trust in third parties
- **Dangling targets.** Released EC2 IPs (cycle elastic IPs to claim), unclaimed S3 buckets, GitHub apps or social handles linked from docs, `*.mozaws.net`, `herokudns` CNAMEs. Shared-IP hosts such as GitLab Pages let anyone attach any domain whose A record points at them, so ~1950 domains were claimable (GitLab #296907, Zego #1180697, Khan #1777077). Custom-domain features that attach before zone verification gave r2.dev takeover (Cloudflare #1700276 $1125).
- **A company link redirecting to a third-party app** inherits that app's bugs (Twitter reverb #158148).
- **Config files processed in build environments.** Static-site `_redirects`/`_headers`, YAML-only validation with the value fed through a CI variable, and integration config fields like `sql_proxy_version: ../bucket/system?a=` all reached files or RCE (Cloudflare Pages #1570874, GitLab #409395, Airflow #1895277 $2400).
- **Fix bypass lives next to the fix.** Cosmos patched div-by-zero but exponent overflow still panicked ($15k, #3018307); a case change defeated a UUID uniqueness fix. After any "fixed" report, hit the same operation through another input.

### Business logic
- **Fractional or wrapped quantities.** `seats: 1.1` was ceiled for access and floored for price (Krisp #1446090); negative width wrapped to huge unsigned (Flickr #1755552); an illegal vote id counted as "has voted" and revealed hidden results (Phabricator #434116).
- **Limits enforced only in the UI.** Dev-store password page removal via GraphQL `PreferencesSave` (Shopify #965510); billing page for members; 2FA-required programs accepting a collaborator without 2FA (H1 #2575079).
- **Unbounded codes.** Coupon-check APIs, SMS/voice validate calls with a loosely formatted `sid` (`2fa_<id>_anything`), and lockout counters all turn into brute force, SMS bombing or targeted lockout (Infogram #288846, VK #64963, Reddit #1582778).

### Chains worth remembering
- **Sanitized HTML plus the app's own JS.** Markup that survives DOMPurify can still carry `data-*` attributes read by the app's event delegation, which then fires arbitrary POSTs as the victim (GitLab #1409788, #1533976).
- **Message markup spoofing.** Chat-link syntax `<http://evil|http://example.com>` through the API, client-supplied embeds on post create, and a hidden first message (`customClass`) to impersonate a user (Slack #481472, Mattermost #2541027, Rocket.Chat #1379645).
- **Browser extensions as bridges.** A page `postMessage` handled by a content script that forwards to the background page runs fetches with extension cookies (Grammarly #389108, #395729). Extension-internal URLs readable from a page (`moz-extension://UUID/…`) also fingerprint users (Bitwarden #337189).
- **Parallel API planes skip controls.** AWS bedrock-mantle and non-production endpoints skipped IAM deny and CloudTrail (#3702072, ~20 sibling reports), so enumerate every API host of a service, not just the documented one.
