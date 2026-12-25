# parameter_pollution: disclosed report tells

Reference material for the `parameter_pollution` skill, moved out of SKILL.md unchanged.

## Tells from disclosed reports

- **Validate-first, use-last on a login handoff.** Digits web authentication checked the first `host` against the registered domain and sent OAuth credentials to the last: `host=https://registered&host=https://attacker.com` (X/Digits #114169).
- **Embedded third-party forms honouring `;`.** A careers page copied `gh_jid` into a Greenhouse iframe URL; `?gh_jid=795069;for=airbnb` made the iframe load another company's form (HackerOne #298265, Slack #335339). HTML escaping did not stop it because `;` is a parameter separator on that backend. Test every iframe/embed/third-party URL that includes your parameter.
- **Reflected value split across two copies.** IRCCloud badges page: the same `hostname` twice let `/*` in one copy and `*/` in the other form an XSS payload that single-value filters missed (#150083).
- **Share buttons that rebuild URLs.** `?&u=https://vk.com/...` appended to a page URL changed the `u=` sent to Facebook's sharer (HackerOne #105953, $500; ownCloud #106024). Easy to find, low impact; do not expect more than a bonus unless the URL feeds auth or payment.
- **Server-side parameter pollution as an expert-lab class.** The standard chain is `%26` to add `field=reset_token`, `%23` to cut the trailing parameters, and `../` plus a path to reach an admin-only internal endpoint (PortSwigger API testing, "Exploiting server-side parameter pollution in a query string" and "in a REST URL"). Use that exact order of probing on gateways.
- **Prototype pollution is a different bug with a similar name.** `dot-prop` `set(obj,'__proto__.b',true)` (#719856) and Wistia `E-v1.js` parsing `location.href` (HackerOne #986386, $500) fall under `prototype_pollution`, not here. Do not file HPP for those.
- **Library-level query encoding inconsistency.** curl's `curl_url_set` encoded `=` differently on replace vs append of CURLUPART_QUERY, so the same input yielded two different query strings across code paths (curl #3403880, medium, no bounty). The same differential idea (same input, two serialisers) is worth checking in any SDK that builds query strings.
- **Signature coverage (own knowledge, not from a report I read).** The WooCommerce Simplify gateway signature was an MD5 over only some fields, and the CampTix Instamojo MAC covered the POST body but not the query-string `tix_payment_token` (see `webhooks`). Anything outside the signed bytes is a pollution point.
