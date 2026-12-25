# vault_share_accounting: rounding direction rules

Reference material for the `vault_share_accounting` skill, moved out of SKILL.md unchanged.

## Rounding direction rules (continued)
| Operation | Round | Reason |
|---|---|---|
| Debt owed / interest due | up | |
| Collateral value credited | down | |
| Fees charged | up (or exact) | |

Bug shapes:
- Single helper `mulDiv` used for both directions. Check every call site's rounding, not the helper.
- `withdraw` computing `shares = assets * supply / total` (down) → user burns *fewer* shares than needed; repeated `withdraw(1)` calls extract free assets when `price > 1`. Worth a PoC with a loop at a high price.
- Rounding to zero lets a user execute an operation for free: `if (shares == 0) shares = 1` hides it; absent check lets deposit of dust receive nothing. Needs a `require(shares != 0)`.
- Rounding in **liquidations**: seized collateral rounded down for a tiny repay, repeated to leave a borrower with debt but no collateral; or rounding up so a 1-wei repay seizes 1 wei of collateral (profit from rounding).
- Rounding in **per-block interest** (`rate * dt / 365 days`) to 0 for small positions: loans accrue no interest → free borrowing of dust; the real attack is on high-frequency accrual `accrue()` calls that floor each time (call it every block to suppress interest). Precision per step must not lose the accrual.
