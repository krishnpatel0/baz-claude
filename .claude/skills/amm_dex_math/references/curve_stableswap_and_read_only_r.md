# amm_dex_math: curve stableswap and read only r

Reference material for the `amm_dex_math` skill, moved out of SKILL.md unchanged.

## Curve (stableswap) and read-only reentrancy (continued)
- **Precision/rate multipliers**: `PRECISION_MUL` for decimals; ERC20 with 6-decimal / non-18 decimals → one coin treated as 1e12× larger = free value. Rate-providing tokens (cTokens, wstETH `rates()`): rate changes mid-tx.
- **`remove_liquidity_one_coin`** fee/rounding: `dy = ... - 1`; "−1" rounding protects pool; forks remove it.
- **Read-only reentrancy**: Curve ETH pools call the recipient (via raw `send`/`call` in `remove_liquidity`) *before* updating `balances/totalSupply`; during that callback `get_virtual_price()` returns a temporarily inflated value. Any protocol (lender, vault) that reads `get_virtual_price()` in a `view` or a non-`nonReentrant` function can be tricked: attacker calls `remove_liquidity` with a malicious receiver, and in the receive hook calls the victim protocol (borrow against inflated LP). Mitigation: call a state-changing pool function first (`remove_liquidity(0,[0,0])` / `withdraw_admin_fees`) to trigger the lock, or use pool-specific reentrancy-check (`vault.manageUserBalance` empty for Balancer). Affected: Conic (Jul 2023, ~$3M, the ETH omnipool), plus many integrations. The Vyper reentrancy-lock compiler bug (0.2.15/16/0.3.0) broke `nonReentrant` itself on Curve pools (Jul 2023, ~$70M+ across alETH/msETH/pETH/CRV-ETH pools).
- **Metapool/base-pool**: `get_virtual_price` of base used inside meta; stale `base_cache_updated`.
- **Trusted pool list**: protocol that accepts any Curve-style pool address from a registry/user (factory pools are permissionless); attacker deploys fake pool returning crafted `get_virtual_price`/`coins`.
