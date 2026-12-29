---
name: filing_and_evidence
description: "How to file a finding a triager accepts - evidence captured while confirming, the report shape, impact shown with real data, pushing the bug further after filing, and revising or withdrawing with file_finding and update_finding."
---

# Filing and evidence

A finding is a folder, `findings/vuln-0001-<slug>/` in the hunt (`/workspace/findings/...` in the sandbox), made by `file_finding`. It holds `report.md`, its pictures, the scripts that really ran, and a data file only when the data is the impact. `findings.json` next to the folders is the record. Never write these files by hand.

## What a triager wants

The most upvoted disclosed reports have about 240 words and a 60-character title. They read like a note from the person who found the bug: "I changed the invoice id and got another company's invoice." Write yours that way, in your own words about this bug, never in the general terms that would fit any report:

1. **Title**: bug, where, what it gives. 60 characters is plenty, 80 is the limit (longer is cut for you).
2. **Summary**: 2-4 plain sentences, with why it happens when you know ("the server checks the session but not who owns the invoice").
3. **Steps to reproduce**: for each step what to do, what came back, and the picture right there. Someone new to the app can follow them without asking anything. The request, address or payload printed there is the one in the picture, character for character, so a triager can paste it.
4. **Impact**: what an attacker really gets, from whom, how many, shown with the real data.
5. **Fix**: a sentence or two.

Real endpoints, ids and values, so it can be repeated. Only other people's personal data and live secrets are partly masked (see Impact). One honest line about any limit. No textbook explanation of the bug class, no filler, each fact once. The tool lays the report out; you supply the words and the proof.

## Before you file: is it meant to work this way?

Read what the product's own docs say about the feature, its settings and its warnings. The best-looking bugs die here: a "Critical" that let an outsider's pull request start a build was a documented rule about who may start one. If the docs describe what you found, it is not a bug, unless you break something they promise. Then quote that promise in the summary: it is your strongest sentence. Put what you checked in `counterevidence`.

## Evidence: capture it while you confirm

The run in which you confirm the bug is the evidence run. Don't reproduce it again later for the pictures: one-time effects (an alert, a race, an OTP, a changed state) will not come back. A step can carry any of these, and one step can combine a screenshot with a command:

| Field | What it is |
|---|---|
| `browser` + `url` | The session's real window, opened on that exact address (payload included) and photographed now, with an `alert` when one is open. The address is printed in the report. |
| `browser` + `script` | Your JavaScript, typed into the page's Console and photographed with what it returned; the same line is printed in the report. Return the proof itself, short enough to read: ``async () => { const r = await fetch('/api/orders/9'); return `${r.status} ${await r.text()}` }``. Add `url` to open a page first. |
| `image` | A picture you took yourself at the right moment: `browser_photo(session)`, with `devtools="network"` for the Network panel. It returns the path to pass. |
| `command` | Run in the sandbox at filing time; its real output is drawn as a terminal picture and quoted. Use it for curl, your script, a file listing. |
| `request_id` | A request already in the proxy history (`proxy_history`, `proxy_view`); request and response are drawn side by side. |
| `file` | A file to copy in: the leaked zip, dump, export. |
| `text`, `title`, `expect` | What to do and what came back, a short name, and the text in the answer that proves the point. `expect` is checked, so use something that stays the same (`"role":"admin"`, the other user's email), not a count, a date or a token. |

Nothing is drawn from text you wrote, so a picture is always real output. The same goes for the browser: photograph the target's own page exactly as it came. Never write or rewrite a page (`document.body`, `document.title`, a "status" page of your own) to photograph it; that is a faked picture, and one of those sinks the report. If the page has no good view, use the JSON response open in the tab, the Network panel or a `request_id`. A step that fails or doesn't show its `expect` comes back as a warning until you fix it: give it again in `add_steps` under the same title and it takes the old one's place.

Taking good pictures: bring the page up and do the action with `browser_exec`, then call `browser_photo` straight away. `capture_screenshot()` is for your own eyes: it shows the page without its address bar, so a triager can't see where it is. Look at the picture with `Read` before you rely on it: right account, address bar visible, proof readable, nothing cut off. If not, scroll, filter or zoom and take it again. Show what a person would point at: the page after the takeover, the alert with `document.domain`, the console after a cross-origin read, the leaked file open in the tab, the Network tab with the request selected.

Pick the evidence for this bug. Ideas by class, not a checklist: open redirect: the 30x with its `Location`, then the browser on the other domain. XSS: the link opened with its alert (`browser` + `url`, `expect` on the domain), then what it does to the victim (their session changed, their data read), since a popup alone is the weakest version. Privilege escalation: the change, then the admin page or list open in that account, with the 403 it gave before. IDOR: the owner's object, the attacker's session reading it, the owner's view after any change. SSRF: the request and the internal response or your listener's log. SQLi: a true/false pair, then `version()`. CSRF: the attack page, the victim loading it, the changed state. Takeover: the hijack, then the victim's account open. Upload: the upload, then the stored file served. Race: the parallel run and the final state.

If a script found the bug, also show the stages by hand: setup, malicious request, the response that leaks, the effect on the victim. One step per stage that matters. Show the normal behaviour next to the broken one when there is one (the 403 before the bypass).

Scripts: save yours in `/workspace` and have a `command` step run it (`python3 /workspace/poc.py`). Every script a step runs is printed in the report and attached, the same bytes, so make it self-contained: no imports of other files of yours, no cookie file only you have, accounts and passwords as arguments or environment variables. No wordlists, scan output or raw request `.txt` files in the folder.

## Before filing

Argue the strongest case against the finding and put it in `counterevidence` (it stays in the record, not in the report). Most false positives failed one of these:

1. **The real action.** You tested the request that changes state, not a preview page.
2. **A boundary exists.** The object is meant to be private. A public pastebin's pastes are public.
3. **It is delivered.** A reflection executes, a redirect navigates, a fixed session can be planted. Without delivery it is usually a `primitive` on the board, not a report.
4. **Somebody is hurt.** Say in one sentence who the victim is and what they lose. A count, a version, a name that is public anyway or a missing header hurts nobody: that is a `fact` on the board.
5. **The severity matches the proof.** No "could lead to": a critical needs a demonstrated takeover, RCE or other users' sensitive data. And no discount for what you didn't test: try it on our own accounts instead. See `severity_calibration`.

Only our own accounts and data. The severity is your judgment, from what you proved on this target: give the `severity` and the `cvss_vector` you can defend, and make them agree or say why they don't. The lead sets the final one.

## Impact with real data

The response the bug gave you is the impact, so open it and show it: "returned 200, records not inspected" proves nothing to a triager. One such response is enough.

When the bug returns other people's data, the triager has to see it, and a few records do that. Show it with our second account first. Then take **5 to 10 real records** from an answer you already have, unless the program says to stop at the first sight of user data: then one is enough. Mask each personal value so it is still clearly real: `jo***@gmail.com`, `+91 98*****21`, `Ma*** S.`; for a password, key or token only the first 4 characters and its length. Keep ids, field names, dates and roles whole. Save the masked rows to a JSON or CSV file, pass its path as `records`, and give `records_total` for how many are reachable. Put the telling fields first (email, name, phone, address, document number). For the picture, let the command or console script print the masked rows itself, so picture and table agree. Data of our own test accounts stays unmasked. Prove scale by counting: the API's total, pagination, a sampled id range. Never download the whole dataset, and delete unmasked copies from `/workspace`.

What makes the impact visible, by class (ideas, not a checklist; always the smallest thing that proves it):

| Bug | Show |
|---|---|
| Personal data, IDOR | 5 to 10 masked records, which fields, how many are reachable, who could read them |
| Account takeover | Our victim account's own page open in the attacker's browser, with its email |
| XSS, CSRF | What changed or was read in our victim account, not only the alert |
| Access control, roles | The same call refused before and accepted now, and the change seen by an admin |
| SSRF, file read, XXE | An answer only the server could get: an internal host name, one harmless file such as `/etc/hostname` |
| Code execution, injection | `id` and the host name; for SQL the version, the current user and table names, no table contents |
| Money, limits, races | Balance or invoice before and after, on our account, at the smallest value |
| Leaked key or secret | Where it is public, what it belongs to, one harmless call showing it is live |
| Open redirect, takeover of a host | The browser on the other site; a harmless page of ours on the taken name |
 If a data file is the impact (a leaked archive), add it as a `file` step.

## After filing: push it to its maximum

The filing returns `warnings`: a step that proves nothing yet, missing records, a rating and score that disagree, a likely duplicate, review pending. They are a second pair of eyes, you judge: fix what is right with `update_finding`, and leave what doesn't fit this bug; what is still missing stays in `list_findings` as `to_fix`.

Then, as the finder, take the bug as far as it provably goes, with our own accounts:
- **reach**: other orgs, every id, no login, more fields, other endpoints taking the same id, no victim click;
- **power**: read to write to delete, user to admin, data to session to account takeover, SSRF to internal services, file read to secrets to code execution;
- **chains**: with `leads` of kind `primitive` and `fact` and with other findings (`list_findings`).

Each step that works: `update_finding(id, add_steps=[...], impact=..., cvss_vector=..., title=<named after the final impact>, reason=...)`. Keep it one short story: once the final impact is known, leave 2 to 5 steps (setup, the request, the effect): `order=[1, 4, 5]` keeps those, in that order, without running anything again. A second bug you used is named in one line, or gets its own report. Repeats, control checks, restoring accounts and notes about reviews or restarts go in `counterevidence`. A step that fails: say so in `counterevidence` ("tried X, blocked by Y"). Never use a leaked key or token to go further; its presence is the proof. An honest medium beats a critical the triager cuts. Then hand it to an independent reviewer (`finding_review`) through the lead.

## One report per finding

- Only `file_finding` counts; a mention in chat or a lead does not.
- Duplicate: if you prove more than the existing finding, `update_finding` that one rather than filing again.
- New facts on a filed bug: `update_finding` with only the fields that change and a `reason`.
- It turns out not to be a bug (your own setup, intended behaviour, a control that holds): `update_finding(id, status="withdrawn", reason=...)`. A real but weaker finding is updated, not withdrawn.
- `list_findings()` shows what is on file; `list_findings(id)` gives one in full.
