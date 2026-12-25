# amm_dex_math: uniswap v4 and hooks

Reference material for the `amm_dex_math` skill, moved out of SKILL.md unchanged.

## Uniswap v4 and hooks (continued)
- **Hook callable by anyone**: hook functions must check `msg.sender == address(poolManager)`; missing → arbitrary state changes (e.g. `afterAddLiquidity` reward crediting) from a non-pool caller.
- **Dynamic fees**: `updateDynamicLPFee` callable; a fee set to `LPFeeLibrary.OVERRIDE_FEE_FLAG` per swap; `fee >= 1_000_000` reverts; denial-of-swap when a hook reverts (pool bricked, LP funds stuck unless `withdraw` possible).
- **Reentrancy through hooks**: hook calling back into `PoolManager` (allowed via `unlock` context) while the hook's own invariants are half-updated; hook that makes an external call to an arbitrary token (ERC777/ERC1363).
- **Flash accounting**: currency delta must be zero at the end of `unlock`; in custom routers, a path that `take`s without `settle`... `CurrencyNotSettled` reverts, but wrappers that bypass by `sync`-ing the same currency twice or settle with `msg.value` in a `multicall` (msg.value reuse; same class as v3 multicall `msg.value` reuse) can double-spend ETH.
- **TWAP**: no built-in oracle; an "oracle hook" must be audited like the old oracle: window, cardinality, manipulation.
- **Position keys and salts**: hook-managed positions keyed by `(owner, ticks, salt)`; a hook that pools users' liquidity under one position must account per-user (share inflation; see `vault_share_accounting`).
- **Native ETH**: `address(0)` currency `transfer` with 2300 gas / contract recipients rejecting ETH locks funds on `take`.
