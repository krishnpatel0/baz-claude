# amm_dex_math: swap routers and aggregator call

Reference material for the `amm_dex_math` skill, moved out of SKILL.md unchanged.

## Swap routers and aggregator calldata injection (continued)
Attacks:
1. `target = USDC`, `data = transferFrom(victim, attacker, X)`: router is the spender of anyone who previously approved it (users who did `approve(router, max)` to zap earlier). Immunefi-class "arbitrary call from router" (Li.Fi, Jul 2022 ~$600k, `swapData` arbitrary call; Socket/Bungee gateway, Jan 2024, ~$3.3M; Transit Swap, Oct 2022; Dexible Feb 2023; Seneca Feb 2024 — all pass-through call bugs).
2. `target = token`, `data = approve(attacker, max)` from the router's own balance (router holds dust or fees).
3. `target = protocol vault`: call arbitrary protocol functions *as the router* (which may be whitelisted/privileged, e.g. an `onlyRouter` hook).
4. Reentrancy via `target` into the same router before accounting finishes.
5. Return-data mismatch: router measures `balanceOf(this)` delta instead of trusting the aggregator; if it trusts `swapTarget` returned amount, attacker lies.

Fixes: whitelist `target` and function selectors; do not allow `target` = any token the router has allowances on; never use `msg.sender` approvals pulled by the router for arbitrary callers (`from` must be `msg.sender`); measure balance deltas; `nonReentrant`.

Detection: grep `\.call\(`/`functionCall` where target or data comes from calldata; list tokens the contract holds approvals for; check for `approve(target, ...)` that survive after the call.
