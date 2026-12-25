# webhooks: disclosed report tells

Reference material for the `webhooks` skill, moved out of SKILL.md unchanged.

## Tells from disclosed reports

- **IPv6-mapped IPv4 beat the webhook SSRF filter.** HackerOne's organisation webhooks blocked private IPv4 but not `::ffff:` forms; a public PHP receiver confirmed the callbacks ($2,500, #2301565).
- **Rebinding passes a check-then-fetch.** Omise's dashboard rejected private IPs for webhooks, but an alternating-DNS name (`A.<public>.1time.127.0.0.1.1time.repeat.rebind.network`) reached localhost on the second resolution (#1379656).
- **Validators that talk back are oracles.** GitLab project integrations printed the response status and body for `127.0.0.1` ports (#301924); Mixmax emailed a failure only for closed targets, so a missing email confirmed the open metadata URL (#243277); Stripo's export-service `WEBHOOK` account `webhookUrl` and arbitrary headers array gave blind SSRF (#2932960).
- **Secret and header fields are injection points.** A GitLab webhook secret token with a newline wrote raw commands into a Redis stream, queueing a Sidekiq job for Ruby code execution (#299473). Test CRLF in every webhook header/secret/token field.
- **Management-plane IDOR leaks the webhook secret.** The GitLab v3 `/projects/:id/hooks/:hook_id` returned and deleted hooks belonging to other projects, exposing private URLs and tokens (#134292).
- **Signed bytes do not cover the whole request.** CampTix Instamojo verified a MAC over the POST body only; `tix_payment_token` came from the query string and a bad MAC still set orders pending (fail-open), letting attendees complete orders without payment (WordCamp, #3941626).
- **Official templates ship the bug.** Shopify's sample Django app `/uninstall` handler never checked `X-Shopify-Hmac-Sha256`, so anyone could delete a merchant record (#3697491). Check vendored sample/boilerplate code and plugin repositories for the same omission.
- **Timing and weak MACs in payment plugins.** WooCommerce Simplify Commerce return handler verified `md5(fields + private_key)` with a plain comparison (#239359); ShopifyAPI `validate_hmac` fell back to non-constant-time compare (#224096); Jetpack's XMLRPC verification used `==` (#107296); Node's HMAC verify used `memcmp` (#3533945). Report only with the real security consequence and measured data.
- **Admission and integration webhooks fail open.** Kubernetes validating/mutating webhooks with `failurePolicy: Ignore` or opt-in label selectors let a privileged pod skip policy when the backend is slow or unreachable (cloud notes on admission webhooks).
- **Neighbouring routes are unprotected.** A Teams bot's `/api/messages` rejected unsigned calls while `/api/sessions` and delete routes were open to the internet (#4020767). After you find the authenticated webhook route, enumerate its siblings.
- **Slash command and event verification SSRF.** Slack event-subscription verification and slash commands followed redirects to `http://[::]:22` and printed the response (#386292, #381129; see `ssrf`).
