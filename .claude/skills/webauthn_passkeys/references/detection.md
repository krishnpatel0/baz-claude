# webauthn_passkeys: detection

Reference material for the `webauthn_passkeys` skill, moved out of SKILL.md unchanged.

## Detection: probe -> signal (continued)
| Probe | Vulnerable signal |
|---|---|
| **Origin:** `clientDataJSON.origin` = `https://evil.example`, `https://target.com.evil.example`, `http://target.com`, a sibling subdomain, `null`, `android:apk-key-hash:...`; `crossOrigin:true`; extra `topOrigin` | accepted = no/loose origin check (substring, `endsWith`, `startsWith`). Cannot be done through a real browser against a real RP: use the soft authenticator |
| **rpIdHash:** hash of `evil.example`, of the parent domain, of empty string | accepted = RP ID not enforced (credential for any site would work, or a registered-for-another-site credential works) |
| **Flags:** clear UP (0x01), clear UV (0x04), set only BE/BS; send `flags=0` | login works with no user presence/verification even though `userVerification:"required"` was requested (Nextcloud #924393: UV flag never checked, so a stolen key unlocked without its PIN) |
| **signCount:** reuse the same counter; send 0 always; send a lower value than stored | accepted. Real clone detection is "counter must increase when both are non-zero"; many RPs ignore or hard-fail wrongly. Passkeys synced across devices often return 0 always, so rejecting `0` is a bug the other way; report only the case you can exploit |
| **Credential ID not unique / not bound to user:** register the same credential ID (or same public key) on two accounts; log in with victim username but attacker's assertion | login as victim, or wrong-user lookup by credential ID alone |
| **userHandle confusion (discoverable login):** in the verify body set `response.userHandle` to the victim's user id (base64url) while signing with your own credential | server logs you in as the `userHandle` user instead of the credential's owner. Also try omitted, empty, other user's, and duplicate handles; and the registration option `user.id`: a client-chosen `user.id` that is another account's id (account takeover during add-passkey), or a `user.id` that is an email or sequential integer |
| `allowCredentials` in login options | list returned for real users, empty/random for unknown users = username enumeration. Different timing, different credential count, different `transports` |
| **Algorithm:** `alg: -65535` (RS1), `alg: 0`, unsupported alg ids, unsigned/`none` signature if the library accepts attestation-style `none` | accepted = weak algorithm path or verifier crash (500) |
| **Attestation:** register with `fmt:"none"`, `fmt:"packed"` self-attestation, `fmt:"fido-u2f"`, forged `x5c` chain, when the RP says it requires a particular authenticator class/vendor (AAGUID allow-list) | accepted = attestation or AAGUID allow-list not enforced (relevant only where the product claims hardware-only or enterprise-device-only passkeys) |
| **Delete and disable:** delete the only passkey with a stale session; delete someone else's by credential id (IDOR); delete without MFA/re-auth | removal with no step-up lets an attacker strip protections and force a fallback; IDOR on `/credentials/{id}` (see `idor`) |
| User deleted, deactivated, e-mail changed, or org-removed, then the passkey tries to log in | still accepted (Nextcloud #1202590: after user deletion the same user id was re-issued and the old key logged into the new user's account) |

Run baseline negatives first (valid assertion works, mutated one fails) so you know the verify endpoint is really what you are testing, not a WAF or a generic 400.
