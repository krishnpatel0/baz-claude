# webauthn_passkeys: sandbox tooling

Reference material for the `webauthn_passkeys` skill, moved out of SKILL.md unchanged.

## Tooling in the sandbox (continued)
### B. Real browser ceremony with a virtual authenticator

Chromium implements `WebAuthn.*` over CDP. `browser_exec` exposes raw CDP through `cdp('Domain.method', **kwargs)`, so there are three routes:
1. **Page-level shim (install with `cdp("Page.addScriptToEvaluateOnNewDocument", source=...)` and reload, or run it with `js(...)`):** wrap `navigator.credentials.create/get` to log `options` and responses, and let your Python code consume what the browser produced. Captures `challenge`, `rpId`, `allowCredentials`, `userVerification`, and the full response for replay. Minimal logger:
   ```js
   (()=>{const b=x=>btoa(String.fromCharCode(...new Uint8Array(x.buffer||x)));const c=navigator.credentials;window.__wa=[];
   for(const k of ['create','get']){const f=c[k].bind(c);c[k]=async o=>{const p=o.publicKey||{};
     __wa.push({k,o:{ch:b(p.challenge),rp:p.rpId||(p.rp&&p.rp.id),uv:p.userVerification,att:p.attestation,allow:(p.allowCredentials||[]).length,user:p.user&&b(p.user.id),med:o.mediation}});
     const r=await f(o);__wa.push({k:k+'.resp',id:r.id,cd:b(r.response.clientDataJSON)});return r;}}})()
   ```
   Read it with `js("JSON.stringify(window.__wa)")`.
2. **A real virtual authenticator** uses raw CDP, which `browser_exec` already gives you for the page you are logged in on (traffic still goes through the proxy). Run these with `cdp(...)` in the same `browser_exec` session, then do the registration/login in that tab. (Only if you need a clean profile, use a fresh named session.) Send
   ```python
   cdp("WebAuthn.enable", enableUI=False)
   cdp("WebAuthn.addVirtualAuthenticator", options={"protocol":"ctap2","transport":"internal","hasResidentKey":True,"hasUserVerification":True,"isUserVerified":True,"automaticPresenceSimulation":True})
   ```
   `WebAuthn.getCredentials`, `WebAuthn.addCredential`, `WebAuthn.setUserVerified`, `WebAuthn.setAutomaticPresenceSimulation` (set `isUserVerified:false` to test UV enforcement; `hasUserVerification:false` and `hasResidentKey:false` to emulate a plain U2F key). Use `Page.navigate`, `Runtime.evaluate` (`awaitPromise=True`) via `cdp(...)` to run `navigator.credentials.create/get` and fetch the target's verify endpoints yourself. Credentials created this way can be exported with `getCredentials` (private key bytes), then fed into the soft-authenticator code to re-sign mutated assertions.
3. Alternative without CDP: develop and test against the local PoC page only: `python3 -m http.server 8088 -d /workspace/pocs` shows attacker-page flows (iframe/permissions-policy, cross-origin `get`); remember a real RP ID needs a matching origin, so you cannot run an attacker page for `target.com` from `127.0.0.1`.

Everything else: `curl -s -H 'Content-Type: application/json' -d @body.json`, `interactsh-client` for any URL-fetching fields in metadata (`attestation` metadata services, logo URLs), the proxy history for diffing real vs mutated verify requests, `search_reports(query="webauthn")`. White-box: grep the code for `verifyRegistrationResponse|verifyAuthenticationResponse|expectedOrigin|expectedRPID|requireUserVerification|credentialID|userHandle|counter|signCount|authenticatorData`, then check each argument is set from server state, not from the request.
