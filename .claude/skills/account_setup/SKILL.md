---
name: account_setup
description: "Get an attacker, a victim and one account per role on each main app through the program's own route, sign up in the browser, confirm by mail, hand human-only steps to the user, and save everything in test_accounts."
---

# Account setup

Testing access control, auth, logic and most client-side bugs needs logged-in accounts. The goal: an **attacker**, a **victim** and one account per extra role (seller, admin of an org you create, ...) on each main app, saved with `test_accounts`, so every agent logs in from `test_accounts(list)` and nobody signs up twice. Only our own accounts, only the program's own routes.

**Look at the sign-in page first,** and at the buttons the app's code offers. An email sign-up needs nobody, so prefer it. If the only way in is an account the user has (Google, Steam, Apple), open it to them in your first minutes: what pays usually sits behind that login.

## When the login is Google, Steam or Apple

Google refuses to sign anyone in inside your browser, because software controls it. Don't try, and don't disguise the browser. The user signs in with their own Chrome, and the site's login moves over to your session:

1. `own_browser_login(session="attacker", url="https://app.example.com/", signed_in=true)` first. The window's profile is kept between hunts, so an earlier login may still work, and then nobody has to do anything.
2. No login there? Call it with `signed_in=false`, for `attacker` and for `victim`. Each opens a window on the user's computer.
3. Tell the user in one plain message which account goes in which window, to leave the windows open, and to write "done". Then go on hunting; one account is enough to start.
4. After "done", call it again with `signed_in=true` for each one and check that the page shows the account. Save it with `test_accounts` (role, how it signs in, account id in the notes) and tell the others the session name.

Only the target's own cookies and storage move, nothing of Google's. When the login dies later, step 1 usually brings it back. A sub-agent leaves steps 2 and 3 to the lead.

## Before signing up

1. `test_accounts(list, site=<host>)`. Reuse saved accounts that still log in. Logins given by the user or the task and not saved yet: save them first (status `active`, notes "given by the user"). Create only what is missing.
2. If the task or program names a route that skips public signup (a provided test account, a sandbox or staging signup, a researcher form), use it first.
3. `test_accounts(new_identity)` gives the email to use (the program's alias or the research mailbox, with a `+N` tag), an alternate email for a second identity or a site that rejects the first, and a strong password. Use only these for signups, logins, API keys and tokens on the target.

## Sign up like a person, in the browser

Use `browser_exec`, not scripted POSTs to the signup API: bot protection scores the whole session, and a direct POST is what gets blocked. Give each role its own named session (`session="attacker"`, `"victim"`, `"admin"`), so cookies stay apart and the same name finds the same login later.

- Open the page with `new_tab(url)` and `wait_for_load()`, read it with `page_info()` and `js(...)`, fill fields with `fill_input(selector, text)`, press buttons with `js` or `click_at_xy`, tick the terms box, submit, then wait for the next page. Wizards reveal fields one step at a time: look again after every step.
- Go at a human pace: one action at a time, a few seconds between pages, no rapid retries.
- **Automatic checks** ("Just a moment...", a Cloudflare interstitial, a Turnstile spinner that clears itself) are not CAPTCHAs. The real browser passes them: wait 5-15 s, look again, continue in the same tab so the clearance is kept. Still there? Reload once and wait again. Only one that never clears, or turns into a box or puzzle, is human-only.
- **When a submit fails, find out why before trying again.** Read the page's error text, then the signup response (`cdp` network events, or the proxy: `proxy_history`, `proxy_view`). It usually names the field and rule (`422 {"email": ["domain not allowed"]}`, password policy, username taken, a hidden required field, date of birth, phone format, an unserved country). Fix that one thing and submit again.
  - Email refused (the `+` tag, the alias domain, "disposable"): use the alternate email.
  - Username taken: add a short random suffix.
  - An optional phone field: leave it empty. A required one means SMS: human-only.
- A fussy signup may have other legitimate entries: the mobile web signup, an invite sent from inside the app (create an org with the attacker, invite the victim), a free trial or developer signup, another locale.
- Signup closed, invite-only, waitlist, business email or payment required: use the invite flow if one account exists, otherwise ask the user (below) with exactly what the site wants.

## Confirm

- Email links and codes: `read_mail` (filter on the site's sender or the `+N` address). Open the link in the **same** browser session.
- No mail after a wait: widen the time window, drop the `to` filter and filter on the site's domain, use the page's resend once. Still nothing: sign the second identity up with the alternate email.
- OTP by email at login: read, then submit straight away; codes expire.
- An app that forces authenticator (TOTP) setup: keep the secret in the account's `notes` in `test_accounts` and compute codes with a few lines of Python (RFC 6238, 30 s, 6 digits).
- Log in once as the new account to prove it works, then `test_accounts(save, site, email, password, username, role, status="active", notes=<how it was confirmed, org or team ids, 2FA state>)`.

## Challenges: try like a user, then ask the user

The user's time is the scarcest thing, so make a real attempt first. In the browser, as a person would:

1. **Checkbox challenges** ("I'm not a robot", an interactive Turnstile): click the box once, wait a few seconds, look. At a normal pace it often passes without a puzzle.
2. **Slow self-clearing checks**: wait up to 30 s, reload once.
3. **Another legitimate way in**: provided test accounts, a sandbox signup, an invite from an account you have, a regional or mobile signup, a developer portal.
4. **A submit that fails after the challenge passed**: read the error and fix the form; don't re-solve.
5. **Is it checked server-side?** Where the rules allow, look once at the signup request: if it succeeds with the CAPTCHA token missing, empty or reused, the CAPTCHA is only client-side. That gets you the account and is a `leads` item of its own (check the program's exclusions before filing it). One careful try.

Two honest attempts at one step are enough. What stays with the user: image or audio puzzles, a challenge that keeps returning, SMS or phone verification, the password page of Google, Apple, Steam or another outside account, ID or KYC checks. Never use CAPTCHA-solving services or scripts, never spoof fingerprints, never hammer retries: that breaks program rules and gets the IP banned.

**The user does it in the same browser.** Fill in everything else first (identity, password, terms) so only the human part is left, and leave the blocking page open in that session. As a sub-agent you can't ask the user: report the session name, the page and what is needed, and the lead does the rest. The lead opens the window to them with `browser_window(session, show=true)`, then writes exactly what to do and the link that call returned, and goes on hunting: "Solve the hCaptcha in the window that just opened (session attacker, https://app.example.com/signup; or open <link>) and press Create account, then write done here. For an SMS code, tell me the code or type it into the page yourself." When they answer, close the window to them (`show=false`), look at the page again (`page_info()`), then carry on: `read_mail`, log in, `test_accounts(save, status="active")`.

Ask once per blocked step, not once per account. If several apps are blocked, put them in one message, listing for each the URL, the email and username, and the role. If nobody answers (an unattended hunt), save the credentials with `status="unverified"`, add a `leads` fact "accounts needed: <host>" (no password in it), and move on; the testers continue with unauthenticated and pre-auth work. When two different fixes for the same step have failed, that step is blocked: hand it off, don't loop.

## Done means

Every main app has an active attacker and victim (plus role accounts), each logged in once and saved in `test_accounts`, and a `leads` fact `accounts ready: <host>` lists roles, emails and session names (no passwords). Report that to the lead and finish.

## Log in once, reuse the session

Every extra login is a risk: sites flag repeated logins from a new device as suspicious and answer with lockouts, forced CAPTCHAs or "new sign-in" mails, and one locked account can stall a hunt.

- An account from an earlier hunt may have a `saved_login` file. Try it before logging in: open the site in the role's session, set its `cookies` with `cdp("Network.setCookies", cookies=[...])`, put its `storage` into `localStorage` and `sessionStorage` with `js`, and reload.
- Before any login, `test_accounts(list)` and open the role's named `browser_exec` session: if it is still logged in, carry on. The same session name works across agents.
- Scripts and API work (curl, Python, `proxy_replay`) take the cookie or bearer token from that logged-in session (read it with `js` or from `proxy_view`) and put it in `test_accounts` notes after a login; scripts never log in themselves.
- Only when the session lands on the login page is it dead: log in once, one agent, in that session, and update the notes. Two agents never log in as the same account at the same time.
- After any successful login, save at once, including the bearer token or CSRF header the app sends.
- Lockout, cooldown, "unusual activity", a forced challenge or a new-device check: stop logging in as that account. Mark it `locked` in `test_accounts` with what the site said and until when, switch to another account, and ask the user about a forced challenge. Never retry in a loop.
- Tests that kill sessions (logout, "log out everywhere", password or email change, session revocation, MFA reset, account deletion) run on a throwaway account made for that test, never on the shared attacker or victim. If you had to, mark the account `revoked` so the next agent logs in fresh.
- Cookies in reports: the vault is for testing. Never paste a session cookie or token into a report or a lead; a report shows how to log in, not the session.
