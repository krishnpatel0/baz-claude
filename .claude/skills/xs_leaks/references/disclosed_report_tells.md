# xs_leaks: disclosed report tells

Reference material for the `xs_leaks` skill, moved out of SKILL.md unchanged.

## Tells from disclosed reports

- **Slack: team-member de-anonymisation (jub0bs, #1068153, $250).** A cross-site leak let an attacker's page tell whether the visitor belongs to a given workspace; closed informative at first and reclassified after the team found inconsistent documentation on the invitation settings. Even a "known-feature" leak gets paid when the product's own docs promise the opposite.
- **Imgur: events-fired leak (#723175, informational).** Researchers embedded `https://<USERNAME>.imgur.com/all` and `api.imgur.com/3/larynx/history` as `<script>` tags: `onload` fired for the owner / logged-in user, `onerror` for everyone else, because the endpoint returned 2xx vs 4xx by state. Result: login detection and profile-owner de-anonymisation in Chrome and Firefox.
- **GitLab: leaky resource attack, video/audio variants (#1089914).** An image/video/audio shared privately with a user loads only for that user. HTML-only variants with `<video>`/`<audio>` (not just `<object>`) worked where the earlier object-based attack was unreliable. High severity was proposed, no bounty.
- **Imgur: frame counting (#892289).** A researcher noticed the number of child frames differed per page (`>3` normally, `1` on the upload beta page) and read `iframe.contentWindow.frames.length` cross-origin to know which page the victim was on, then chained with a clickjacking and `javascript:` XSS in the embed.
- **HackerOne: resource-timing leak (#348168).** `performance.getEntriesByType('resource')` measured `responseEnd - responseStart` for `bugs.json?text_query=...` loaded as an `<img>` from an attacker page; a 200 gave a timing, a 4xx/5xx did not, which leaked login state and approximate counts. Rated low.
- **GitLab: existence of a private project (#605608).** The response status of `POST /<group>/<project>/toggle_star.json` differed (404 with empty body vs a different error) for existing vs non-existing private projects, an enumeration oracle (low). The same pattern is usable as an XS-Leak oracle when the endpoint accepts GET or a `<form>` GET.
