# oracle_manipulation: pyth and redstone pull oracles

Reference material for the `oracle_manipulation` skill, moved out of SKILL.md unchanged.

## Pyth and Redstone (pull oracles) (continued)
- `price.expo` is negative (e.g. -8): `price * 10**uint32(-expo)` conversions, expo can differ per feed.
- Feed id passed by the user: attacker supplies a different (cheap) feed id; or `updateData` for one id used for another action. Check the id is whitelisted or hard-coded.
- **Front-run the update / pick which update**: since any user can submit any valid signed update within the window, the attacker chooses the best price in [now-age, now] for their trade (latency arbitrage). Deep concern for perps/options with a long accepted window. Argue by comparing prices of consecutive updates in the allowed age.
- Redstone (and Chainlink Data Streams): data is appended to calldata and verified by a signer set. Bugs: wrong `uniqueSignersThreshold`; accepting signatures from one signer; `block.timestamp` vs `dataPackage.timestamp` checks too loose (default 3 min); calldata manipulation when the contract is called through a proxy/multicall that doesn't append the payload; a `multicall` that reuses one price payload for many actions.
- Stale on-chain fallback: protocol stores last pulled price and uses it when no update is provided.
