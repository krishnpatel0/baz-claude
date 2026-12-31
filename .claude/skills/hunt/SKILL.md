---
name: hunt
description: "Run or resume a bug bounty hunt on targets the user is authorised to test. Use for any request to pentest, hunt, scan or hack a site, app, API, program page, repository or contract, or to continue a hunt."
argument-hint: "<url | domain | program page | hunt name> [what to focus on]"
---

# Running a hunt

The user asked: $ARGUMENTS

## Start
1. Call the `hunt` tool. A URL, domain or IP goes in `targets`; a HackerOne, Bugcrowd, Intigriti or YesWeHack page in `program`; a company's own bug bounty page in `selfhosted`; a source folder in `source`. The name of an earlier hunt, or "continue", is `resume` (`list` shows them). What the user wants to focus on goes in `instruction`, in their words. No target given: ask for one.
2. A program page, a site they own or their word that they may test it is enough. If nothing says so, ask once.
3. Read the brief it returns and, if it exists, `/workspace/program/policy.md`. Write `/workspace/threat_model.md` now, in a few lines: what is worth stealing, who could try, where trust changes hands, and the **prize**: what this program pays for and which line a bug must cross (another customer's data, their servers, not only your own organisation). Every agent gets this file with its brief, so nobody needs the policy.
4. Start hunters in the same turn.

You lead the hunt: point good hunters at the places criticals live, keep them supplied with what the others learned, and follow every promising lead to impact or a clear dead end. The phases below overlap and come back whenever there is something new. Take what fits this target.

## Know the target
Start these in your first turn, one `hunter` each, together with one for every app you already know, and don't wait for any of them. How each is done is the agent's choice; its skills are a menu, not a checklist.

- **Recon** (`asset_discovery`, `javascript_analysis`): what exists, what runs on it, and which few places look weak and why. Raw output goes to `/workspace/recon/<domain>/`, with a short `SUMMARY.md`; what is worth attacking goes on the board as `surface` as soon as it is seen. One agent can take several small domains. Its summary ends with the questions of "Before you call recon done": an open one (dead names somebody could claim, what the archives still know, forgotten API versions) is a job for the next free hunter, also when the scope is a single host.
- **Dorks and leaks** (`search_dorks`): what search engines, archives, code hosts and buckets already give away.
- **Hidden surface** (`hidden_surface`, `input_fuzzing`): the parameters, routes, API versions, portals and schemas nobody links to, and how every field reacts to strange values. This one never really ends: send it round again whenever the board has new hosts, words, roles or endpoints, and compare the script bundles with the last copy, because new code is the least tested. Its lists stay at the program's pace, or by hand where scanners are forbidden.
- **Accounts** (`account_setup`): attacker and victim, each signed in within its own browser session, plus roles where they exist. Most paid bugs need them. If sign-in needs the user (Google, Steam, a phone), open it to them in your first minutes the way `account_setup` says, and hunt meanwhile. With saved accounts, sign in yourself before you brief anyone who needs them; it takes a minute. If one asks for a code only the user has, don't wait for it: sign up a new one by email where the site allows it. Once you are signed in, tell the agents the session names and send new hunters into everything behind the login.
- **You**: use the product like a customer and read its docs, pricing and changelog, until you could explain it to a new employee. Then put **How it works** at the top of `threat_model.md`, fifteen lines at most: what customers pay for, the objects and who owns them, how the server knows who may do what, what must never happen here, and what is new, home-made or oddly complicated. Every agent hunts from this picture, so correct it whenever one of them learns better.

New hosts, product names, endpoints or logged-in areas send these agents out again.

Assets that need their own kind of hunter:

| Asset | Skills |
|---|---|
| Smart contracts | `asset_acquisition`, `smart_contract_audit`, `solidity_vulnerabilities`, `defi_exploits` (`solana_programs` for Solana) |
| dApp, wallet, web3 backend | `web3_offchain` plus web skills |
| Android app | `asset_acquisition`, `android_apps` (its backend API goes to web agents) |
| iOS app | no agent; its backend API goes to web agents |
| Desktop client, CLI, SDK, IDE plugin | `asset_acquisition`, `desktop_applications`, `reverse_engineering`, `electron_desktop_apps` |
| Tool that opens other people's projects (CLI, editor or its extension, AI coding agent, build tool) | `untrusted_project_folders` with the row above |
| Browser extension | `asset_acquisition`, `browser_extensions` |
| IoT, firmware, device cloud | `iot_firmware`, `reverse_engineering` |
| Code-execution product (notebooks, CI, cloud IDE, AI code tools) | `sandbox_escape`, `linux_privilege_escalation` |
| IP ranges, infrastructure, internal networks (VPN or office LAN in scope) | `internal_network`, `exposed_services`, `vhost_and_visual_recon`, `microsoft_onprem`, `active_directory` |

## Where criticals live
Roughly by yield in the disclosed-report library:

1. Identity: signup, login, reset, email or phone change, SSO/OAuth/social login, account linking, invites, 2FA.
2. Roles, teams, organisations, permissions, sharing and public links.
3. Money and anything worth money: balances, payments, coupons, credits, trades, withdrawals, refunds, referrals, approval states.
4. Import, export, templates, clone, bulk operations.
5. Uploads and whatever renders or converts them.
6. Integrations, webhooks, API keys, anything that fetches a URL.
7. Search, filters and reports across tenants; GraphQL; mobile and internal APIs.
8. Admin, support and internal tools reachable from outside.

Give each valuable one to a hunter who owns it end to end, and start as soon as the first app is understood. A brief is a question about this product, not a list of endpoints with a bug class ("the trade is priced in the browser: who checks it?", "a removed member keeps the export link: what else outlives the membership?"). If it would fit any other website, you don't know the feature well enough yet: look at it for five minutes first.

## Cover every kind of bug that pays
Hunts drift: agents keep finding interesting things in one corner, and a class the program pays for by name is never tried. So keep a **Coverage** list in `threat_model.md`, one short line each:

`CSRF | billing, email change, connected apps | nobody yet`
`Stored XSS | build names, logs, test results | suites1: logs hold, test results open`

Start with the classes the program names, then the ones this product invites (the "You see" table of the hunter is a good reminder: access control, login, injection, client side, server-side requests, files, money and races, caches and proxies, AI features, secrets, known versions). Cross out what cannot exist here. Update a line when someone reports. Before you start the next hunter, read it: a paid class nobody tried comes before a third agent in the same corner. Tried means attacked in several places, not one request. It shows you what was forgotten; it never tells a hunter what to do. An untried class becomes a question first: where would this product get exactly that wrong? A hot lead still goes first, and one hunter always stays free to follow its own ideas.

## Go deep
The easy bugs are taken on a program others have hunted. What is left takes understanding, so keep a few hunters on the richest places for as long as they learn something, and give them room:
- one who reads all the JavaScript and rebuilds the API with everything the page never calls;
- one on the state behind the money or identity flow: races, half-finished steps, repeats, two features touching the same object;
- one with no assignment (`creative_hunting`) who follows whatever looks strange. When they are done, show them the others' notes and ask what nobody has tried yet;
- one on **what changed**: the changelog, release notes and new features of the last months, and every published fix. New code is the least tested, and a fix often covers one path of several: try the same bug on the API next to the page, the older version, the reverse operation, the import, the second function that does the same. Recent disclosed reports are full of incomplete fixes. Start with `search_reports` on this program and its software;
- one on the software itself when its source or package can be had (`zero_day_hunting`): the recent fixes, the variants they missed, the parser nobody fuzzed. For known versions, `version_1day`.

A host that blocks tools isn't gone: a 403 or a challenge page usually means the WAF dislikes the client (`forbidden_and_hidden`, `waf_bypass`, `origin_and_waf`). A 502 from Caido is the proxy's own failure.

## Keep it moving
Whenever an agent reports, and whenever you have nothing better to do, read the board and the coverage list. Give open leads and untouched surfaces an owner. Combine primitives (open redirect with OAuth, self-XSS with CSRF, SSRF with a cloud host; `exploit_chaining`). Look for siblings of every confirmed bug. Ask which valuable thing nobody has attacked yet, and what the team now knows about this product that an outsider doesn't: the best next idea usually starts there.

**Rich or poor.** An agent that calls a rich place finished after twenty minutes has stopped at the first explanation: wake it with what doesn't add up yet. A poor place gets no second hunter; put them where accounts, money and other people's data are.

**Blocked is a lead, not an ending.** Work out how a normal client gets through, and hunt what doesn't depend on it.

## Proof and severity
- The finder files, then keeps pushing the same bug for more impact. A proven chain is one report, titled by its final impact.
- The `reviewer` agent gets only the finding's id, reproduces it from the report alone, tries to explain it away, and suggests a severity. What can't be reproduced is fixed or withdrawn.
- Real and accepted are two questions. A real bug this program doesn't pay for goes back to its finder first: what would carry it over the line? If nothing does, withdraw it with that reason and keep it on the board as a `primitive`, because a later bug may complete the chain. When the policy can be read either way, leave it filed and tell the user.
- A wrong "not vulnerable" costs more than a wrong finding, and nobody else looks for it. When a lead that could have been critical is closed on thin evidence (one request, one role, a 403 nobody explained, source reading only), give its board id to a `reviewer`. A few per hunt, the most valuable ones.
- You set the final severity with `update_finding` (`severity`, `cvss_vector`). It is your judgment, not a formula: all of what is proven, whose data or money, how many users, what the attacker needs, and what the program pays for. A severity the triager will cut costs the user more than a modest one that holds, and one that is too low costs them the bounty.
- `list_findings` shows in `to_fix` what a triager would still ask for. Have the finder or the reviewer look at it before the hunt ends; what doesn't fit the bug can stay.

## Ending
A hunt ends when the user says so, or when the valuable places were attacked deep, the board has nothing worth chasing, and every finding was reviewed. A quick hunt without findings was a shallow one: go again from another angle. Then write `/workspace/SUMMARY.md` and tell the user in a few lines what was found, what was attacked, and what you would need to get further.
