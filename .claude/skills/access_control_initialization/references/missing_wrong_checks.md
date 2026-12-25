# access_control_initialization: missing wrong checks

Reference material for the `access_control_initialization` skill, moved out of SKILL.md unchanged.

## 2. Missing / wrong checks (continued)
| Pattern | Why it is broken |
|---|---|
| Authentication by `tx.origin` | phishing contract relays the call (`tx.origin == owner`); also breaks with account abstraction |
| `msg.sender` in a function reachable via `delegatecall`/`multicall` | sender remains the original in delegatecall, but with ERC-2771 it is read from calldata (spoofable, see §5) |
| Role check on the wrong thing: `hasRole(role, _account)` where `_account` is a parameter instead of `msg.sender` | caller supplies an authorized address |
| `require(isAdmin[x])` where `isAdmin` can be written by an unprotected function | transitive missing auth |
| Check on `_msgSender()` but state reads/writes use `msg.sender` (or vice versa) | mismatched identity |
| Contract-account check `extcodesize(msg.sender) == 0` / `isContract` as "EOA only" | bypassed from a constructor (code size 0 during construction); also invalid after EIP-7702 delegated EOAs (code present) |
| `msg.sender == address(pool)` where `pool` is user-supplied/settable | attacker passes themselves |
| Signature "permissions" without nonce/domain/deadline (see `solidity_vulnerabilities` Signatures) | replay |
| Default visibility (pre-0.5) / `public` on internal helpers (`_mint`, `_burn`, `_transfer` exposed as `public`) | direct call |
| `selfdestruct` or `delegatecall` to user-controlled target in an unguarded function | takeover/wipe |
| `onlyOwner` where owner is `address(0)` after `renounceOwnership` mistakes, or the owner is a contract with no way to call | lock (freeze) — only a finding if funds depend on it and it is reachable by attacker or happens by design |
| Pausing: `unpause` or `emergencyWithdraw` callable by a role the attacker can obtain | fund redirection |

Compare each privileged function against the contract's **access matrix** (below). Any state-changing function
that the matrix lacks is suspect.
