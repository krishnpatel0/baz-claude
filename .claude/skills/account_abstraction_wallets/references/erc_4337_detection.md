# account_abstraction_wallets: erc 4337 detection

Reference material for the `account_abstraction_wallets` skill, moved out of SKILL.md unchanged.

## ERC-4337 detection (continued)
### Paymaster
| Mechanism | Bug |
|---|---|
| Post-execution ERC-20 charge in `postOp` | user revokes allowance between simulation and `handleOps`; `postOp` reverts, EntryPoint still pays the bundler from the paymaster deposit → deposit drained (griefing/theft by a malicious bundler) |
| Prefund based on declared gas limits | EntryPoint charges a 10% penalty on unused execution gas; inflated gas limits drain the paymaster beyond what it charges the user |
| Shared deposit pool, no per-user cap | one sponsored sender burns the pool; add per-sender limits/escrow |
| Sponsorship signature without `chainid`/`paymaster address`/`validUntil` | replay across chains or time; or the opposite — account hash replayable across chains while paymaster signature is chain-bound |
| Price oracle for token→ETH stale/manipulable | pay in worthless token |
| `postOp` refund `actualGasCost` mismatch vs validation estimate | refund > charged (owner-exploitable mismatch) |
| EntryPoint version changes (0.6 → 0.7/0.8) | patterns safe on 0.6 (post-op charging) are unsafe on 0.7 — check `PackedUserOperation` and `postOp` semantics |
| `withdrawTo`/`withdrawStake` unprotected | anyone drains the deposit/stake |

### Signature aggregation and ERC-1271
- `isValidSignature(hash, sig)` over a raw hash not bound to the account → replay across accounts of the same owner and across chains.
  Wrap in EIP-712 (`verifyingContract`, `chainId`) or `hash = keccak(accountAddr, chainid, hash)` (the Solady/Coinbase "replay-safe hash").
- Return exactly `0x1626ba7e`; do not return truthy on empty/short signature; handle ERC-6492 (counterfactual) wrappers carefully:
  an attacker-supplied factory call inside a 6492 signature is arbitrary code execution in the verifier context.
- Multisig/aggregated signatures: signer-sort/dup checks as in `signature_replay`.
