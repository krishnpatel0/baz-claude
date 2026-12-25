# signature_replay: tells from real findings

Reference material for the `signature_replay` skill, moved out of SKILL.md unchanged.

## Tells from real findings (continued)
- **Permit nonce can be burned by anyone.** A deposit-with-permit path where "front-runners can cancel any permit deposit" was rated High by the auditor because the flow had no fallback (Zellic, ether.fi liquifier). The same pattern in SushiSwap RouteProcessor3's `safePermit` was Informational because the user could just retry (Zellic). Severity turns on whether a fallback exists.
- **Contest judges split on permit DoS.** Immunefi competitions on ZeroLend and Puffer received many "permit inside the function can DoS" reports, mostly closed as Informational or Medium with `try/catch` plus an allowance check as the fix, and with the warning that a bare empty `catch` hides expired-signature errors.
- **1271 replay across accounts.** Alchemy disclosed that many smart accounts' `isValidSignature` validates only an owner's signature over a hash, so one owner's signature is valid on all their accounts; Permit2-style and some order-signing flows were affected (Disclosure: Alchemy ERC-1271 signature replay, 2023-10).
- **Academic base rate.** An analysis of 1,419 audit reports found 108 with signature replay descriptions in five classes, so "missing chain/contract/nonce binding" is among the most reported crypto bugs (arXiv 2511.09134).
- **Order-book fills with partial amounts or user-chosen validators** are not in a source I read in detail; treat the Seaport rows above as audit-checklist items, not cited findings.
