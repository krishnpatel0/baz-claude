# amm_dex_math: balancer rate providers and roun

Reference material for the `amm_dex_math` skill, moved out of SKILL.md unchanged.

## Balancer (rate providers and rounding) (continued)
- **Rate providers** (`IRateProvider.getRate()`) return 1e18-scaled rates for yield-bearing assets (wstETH, rETH, sDAI). Pool math depends on it: stale/manipulable provider, provider returning an unscaled rate, or a rate that changes mid-batch.
- **`batchSwap` transient balances**: the Vault settles net deltas at the end of a batch; swaps between pool tokens (BPT included in composable pools) can be chained in one tx so pool invariant `D` is recomputed on states the designers didn't test: (i) push balances to boundary (tiny balance via exact-out of almost everything), (ii) do swaps where rounding error is non-negligible relative to balance, (iii) repeat to ratchet BPT/rate down, (iv) buy back. Final profit = extracted value across pool tokens.
- **Join/exit callbacks and `getRate`** (BPT price): read-only reentrancy via `Vault.exitPool` ETH transfer before updates; guard by `VaultReentrancyLib.ensureNotInVaultContext(vault)` (Balancer) in consumers.
- **Linear/boosted pools**: wrapped token rates, `setTargets`, `unwrap` loss; main token unwrapped via external call during swap.
- **Weighted pools**: pow approximations (`LogExpMath`) with `MAX_IN_RATIO`/`MAX_OUT_RATIO` 30% limits; rounding in `_calcOutGivenIn` flagged `mulDown/divUp` per call.

Review recipe for any Balancer-style fork: list every `mulDown/mulUp/divDown/divUp` in swap paths and ask "who loses if this rounds the wrong way?"; fuzz `exactOut` swaps with tiny balances.
