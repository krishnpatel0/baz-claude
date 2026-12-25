# reentrancy: detection

Reference material for the `reentrancy` skill, moved out of SKILL.md unchanged.

## 4. Detection (continued)
| Signal | Meaning |
|---|---|
| State write after `.call`/`safeTransfer`/`_safeMint` in the same function | classic CEI break; confirm callee is attacker-reachable |
| `nonReentrant` on `withdraw` but not on `deposit`/`transfer`/`borrow`/`liquidate`/`claim` | cross-function candidate |
| `view` returning ratio from two vars (`a/b`), pool moves ETH/callback tokens | read-only reentrancy for integrators |
| Integration reads `get_virtual_price`, `getRate`, `pricePerShare`, `getPoolTokens` of an external pool without guard check | integrator-side read-only reentrancy |
| Token whitelist includes ERC777/hook tokens, or arbitrary tokens permitted | callback tokens in scope |
| `_safeMint` before counters/limits update | mint-cap/limit bypass |
| Balance-diff accounting around external calls | donation/reentry inflates credit |
| `receive()` does work | ETH-callback re-entry on the contract itself |

**False-positive checks:** (1) Is the callee attacker-reachable? A hard-coded trusted token (USDC, WETH) has no hook; USDC/USDT have none. (2) Does the stale state actually let the attacker gain? Model the invariant: reenter and compute balances. (3) Is it admin-only? (4) Does the revert of the whole tx protect it (e.g. the final `require` re-checks the invariant)? (5) Is the "reentrant" call blocked by a guard in a *different path* you missed (shared lock)? Prove with a test, not by reading.

Invariant fuzz (Foundry/echidna/medusa): attacker handler contract implementing hooks that randomly call every external function of the target inside callbacks; invariant `totalAssets >= totalLiabilities`, `sum(balances) == totalSupply`, `protocolBalance >= sum(claims)`.
