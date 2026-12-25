# amm_dex_math: concentrated liquidity uniswap v

Reference material for the `amm_dex_math` skill, moved out of SKILL.md unchanged.

## Concentrated liquidity (Uniswap v3 / forks) (continued)
- **Liquidity math**: `getAmount0Delta/getAmount1Delta` rounding flags (`roundUp` when pool receives, down when pays out). Fork changes the flag → drain by tiny mint/burn cycles; each `mint` should round up amounts owed, `burn` round down.
- **Out-of-range minting**: single-sided deposit amount computation when `sqrtP` ≤ `sqrtLower` or ≥ `sqrtUpper`; wrapper assumes both tokens needed.
- **`sqrtPriceLimitX96`**: must be strictly between current price and `MIN/MAX_SQRT_RATIO`. Passing the min/max or zero from user input: swap goes to infinity with `amountOutMin` the only protection. Protocols that pass `0` for "no limit" must rely on `amountOutMinimum`.
- **`exactOutput` path order reversed**: path encoded `tokenOut→...→tokenIn`; wrapper encoding mistakes cost funds.
- **Callbacks**: `uniswapV3SwapCallback` must verify `msg.sender` is the canonical pool (computed via `PoolAddress.computeAddress(factory, key)` with `fee`); missing → anyone calls the callback to pull tokens from a payer encoded in `data` (arbitrary `transferFrom` with approvals). Same for `uniswapV3MintCallback`, `uniswapV2Call`, `pancakeCall`.
- **LP vault wrappers** (Gamma, Arrakis forks): share price uses spot `slot0` for token ratio → deposit/withdraw sandwiching; a `rebalance` that swaps through the pool with `sqrtPriceLimit` = anything; TWAP check absent. Real losses came from this class (Gamma Strategy Jan 2024, ~$3.4M; Visor, Dec 2021, ~$8.2M on `deposit` via fake token contract). Treat deposit using an attacker-chosen "pool" or "token0" as arbitrary-call.
- **Positions NFT `approve`/`operator`**: `collect` recipient, `decreaseLiquidity` with owner-or-approved check; `permit` replay.
