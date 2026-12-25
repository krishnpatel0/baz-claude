# vault_share_accounting: erc4626 inflation first deposito

Reference material for the `vault_share_accounting` skill, moved out of SKILL.md unchanged.

## ERC4626 inflation (first-depositor) attack (continued)
Defences, in order of strength:
- **Virtual shares/assets (OZ ≥ 4.9)**: `shares = assets * (supply + 10**offset) / (totalAssets + 1)`. With offset `_decimalsOffset() = 6..18`, the attacker must donate ≈ `10**offset` times the victim's deposit to cause a given loss. Check the override: a default `_decimalsOffset() = 0` means *no* protection beyond +1. (Zellic flagged missing override as High in the Mitosis vault — see Tells.)
- **Dead shares**: mint `1000` shares to `address(0xdead)` at deployment/initial deposit (Uniswap v2 `MINIMUM_LIQUIDITY`). The deployer must do it in the same tx as creation.
- **Internal asset accounting** (track `totalAssets` in storage; ignore donations). Beware: rebasing tokens, rewards, and `sync` paths.
- **Minimum first deposit** to be large enough that rounding is meaningful; note locked funds.
- **Slippage-protected entry**: `deposit(assets, minShares)` wrapper; routers that revert if `shares == 0`. OZ: `require(shares > 0)` on mint is a mitigation but not complete (still lets 1-wei victim shares at a bad rate).

Cross-protocol forms:
- **Compound v2 forks**: new `cToken` market with `totalSupply == 0`. Attacker mints `2` cTokens (`exchangeRate` initial), donates underlying to inflate `exchangeRate`, then enters as collateral, borrows from *other* markets (Hundred/Sonne/Onyx: see Tells). Mitigation: mint-and-burn dead cTokens atomically on list, and set collateral factor 0 until seeded.
- **Rounding of `redeemUnderlying`**: `cTokens = underlying * 1e18 / exchangeRate` rounding down lets redeem `X` underlying for 0 cTokens burned (precision loss exploits where the exchange rate is huge) → repeat to drain.
- **Collateral vault shares** (Morpho/Euler-style vaults used as collateral): donation inflates collateral value; sees `oracle_manipulation`.
- **Strategy "harvest" donation**: yield sent to the vault before the share-price update, then sandwiched by a deposit/withdraw (reward theft).
