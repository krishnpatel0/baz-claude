# amm_dex_math: constant product and k invariant

Reference material for the `amm_dex_math` skill, moved out of SKILL.md unchanged.

## Constant-product and k-invariant (continued)
- **Rounding direction**: out rounded **up**, in rounded **down** (missing `+1`). Each swap leaks ≤ 1 wei, but with large `reserveIn/reserveOut` ratio (tiny-priced tokens) 1 wei out of the cheap token is large value; plus repeated calls in a loop.
- **Mint rounding**: LP mint using `a0*S/r0` w/o `min` → deposit one-sided to get LP for free; `MINIMUM_LIQUIDITY` removed → LP inflation attack identical to ERC4626 (see `vault_share_accounting`).
- **Burn rounding**: `amount = liquidity * balance / S` uses `balance` (including donations): donate right before `burn` to raise others' withdrawal — benign; but a pair that mints fee-LP on `kLast` can be gamed via `sync` after donation.
- **`skim`/`sync`**: donation + `sync` to move price without paying fees; wrappers that trust `getReserves` after a `sync`.
- **Fee-on-transfer/rebasing tokens** in a pair that assumes amounts: swap supporting-fee variants must use balance deltas. A pair that doesn't can be drained by a deflationary token (classic BSC fork loss).
- **Flash-swap callback with no reentrancy guard where `lock` modifier missing**: reentering `swap`/`mint`/`burn` from `uniswapV2Call`.
- **Overflow in `uint112` reserves**: `balance <= uint112(-1)` require removed; or cast to uint112 truncating.
- **Custom curves**: invariant `x*y = k` not preserved after fees or with `withdraw`; non-monotonic region (e.g. `x^a y^b` weights not summing to 1); price at boundaries; zero reserve division. Always write the invariant down and assert it after random ops (below).
