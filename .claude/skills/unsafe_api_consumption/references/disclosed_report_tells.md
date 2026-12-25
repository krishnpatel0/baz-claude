# unsafe_api_consumption: disclosed report tells

Reference material for the `unsafe_api_consumption` skill, moved out of SKILL.md unchanged.

## Tells from disclosed reports

- **Source-instance responses are trusted.** GitLab BulkImports used `httpUrlToRepo` from the source instance's response and `UrlBlocker.validate!` allowed any scheme, so `file://` fetched local repositories (GitLab #1685822, 22k per the SSRF notes). The attacker plays the source GitLab.
- **Import archives as the hostile upstream.** GitLab project import JSON schema `$ref` handled by `open-uri` read local files (about 250 bytes of any file, and exposed the production DB connection information: #1132378); bulk-import `uploads.tar.gz` kept symlinks and allowed arbitrary file read (#1439593); an imported archive could replace other users' uploads (#534794); import created privileged service templates (#446585). Treat every importer tarball and JSON as attacker input.
- **GitHub import trusting provider-supplied namespace.** The import endpoint created a child group under an existing namespace and gave owner access (#301137); data coming through a provider flow still needs authorisation checks.
- **Second-hop fetches skip validation.** LINE's website preview validated the page URL but not `og:image`, so the image fetch reached internal resources (#1131608); Rocket.Chat oEmbed followed redirects unchecked (#3383079). Put the payload in the response, not the URL.
- **Signature verification that fetches first.** Nextcloud Circles fetched the attacker-provided `keyId` URL before trust was established, unauthenticated, with local addresses allowed (#3303283).
- **Webhook provider imitation.** WordCamp CampTix trusted a webhook whose invalid MAC still advanced the order, and whose `tix_payment_token` lived outside the signed bytes (#3941626); Shopify's official sample app deleted merchants on an unsigned `/uninstall` call (#3697491). See `webhooks`.
- **Malicious server attacks the client.** MySQL clients with `LOAD DATA LOCAL` sent chosen local files to a rogue server (#171593); Ruby's FTP client crashed on a 999,999,999-digit fraction from a malicious server (#1165748); curl reuse of Digest state leaked credentials to the next origin (#3793260). Libraries and SDKs inside the target can be the sink.
- **Embedded content runs in a privileged context.** Steam chat rendered whitelisted oEmbed (CodePen) inside a privileged client, and `steam://` links gave code execution (#411329).
- **Admin-plane chaining.** Managed Kubernetes features that call a user-supplied URL (admission webhook, StorageClass `resturl`) are upstream calls from the vendor control plane (Kubernetes reports in `ssrf`).
