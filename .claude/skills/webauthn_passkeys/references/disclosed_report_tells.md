# webauthn_passkeys: disclosed report tells

Reference material for the `webauthn_passkeys` skill, moved out of SKILL.md unchanged.

## Tells from disclosed reports

(The library holds only a handful of passkey-specific reports; the rest are the credential lifecycle bugs they sit next to.)

- **UV not enforced:** Nextcloud passwordless WebAuthn asked for a PIN but never set `userVerification` nor checked the UV flag, so a stolen NFC key logged in without its PIN (#924393, medium, same bug as Microsoft's). Always test `flags` with UV cleared.
- **Credential outlives the user:** WebAuthn credentials were not removed on user deletion; a new user given the same id could be logged into by the old key (Nextcloud #1202590, medium). Combine with registrations that let you choose a username/id you can recycle; also test the same for org/seat removal.
- **Enrolment-related notifications and recovery:** Legal Robot added emails for U2F enable/disable and recovery-code use after a report (#251526); another showed U2F users offered TOTP and recovery fallbacks while TOTP-only users had no recovery link (#249346), and a mail wrongly claimed 2FA stayed active because a security key existed (#259416). Fallback and messaging logic is where assumptions about "which factors exist" go wrong.
- **CSRF on adjacent credential endpoints:** Login.gov personal-key regeneration (the recovery factor next to security keys) via a GET link (#263498). Check every credential-changing GET/POST (rename, delete, regenerate recovery) for token and re-auth requirements.
- **Sessions, tokens and cookies around passkey login:** the sessions a passkey login mints are ordinary sessions; all lifecycle bugs in `session_management` apply (no rotation at login, survive credential removal, refresh tokens that outlive passkey deletion).
- **SSO account merging:** unverified-email IdP claims and OAuth account linking bypass whatever passkey the victim added (see `oauth`, `account_takeover`).
- **Spec-level detail seen in public research, not the report library:** Proofpoint's 2025 AiTM downgrade of passkey-enabled sign-in by spoofing an unsupported browser; SquareX's 2025 browser-extension hijack of `navigator.credentials`; both are about forcing or replacing the ceremony, not breaking the crypto.
