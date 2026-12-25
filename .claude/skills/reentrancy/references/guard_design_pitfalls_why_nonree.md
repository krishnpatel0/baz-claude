# reentrancy: guard design pitfalls why nonree

Reference material for the `reentrancy` skill, moved out of SKILL.md unchanged.

## 3. Guard design pitfalls (why `nonReentrant` on one function is not enough) (continued)
### Transient storage (EIP-1153, Cancun, Solidity ≥ 0.8.24 / OZ `ReentrancyGuardTransient`)
- Cleared only at **transaction end**, not call end. A guard that sets `tstore(slot,1)` and returns without clearing blocks later legitimate calls in the same tx (multicall, router sequences) → DoS; one that clears unconditionally on exit can erase an *outer* frame's lock (sibling call in a `multicall` batch) → reopen reentry.
- Writes by a `delegatecall`ed library/facet go to the caller's transient namespace: slot collisions between modules (a facet using slot `0x1` as a lock and another using `0x1` for a flag) silently overwrite with no storage-layout tool to catch it. Use hashed namespaced slots.
- Mixed migration: some functions on the old storage guard, some on the transient guard → an attacker enters via the one and calls the other, neither lock is checked.
- TSTORE is ~100 gas (warm), so a transient guard can run inside the 2300-gas stipend, unlike an SSTORE guard — code that relied on "an SSTORE-based lock would revert under stipend, so `transfer` is safe" changes meaning post-Cancun. Pre-Cancun chains/L2s lacking Cancun: opcode reverts (`invalid`), the contract is undeployable or bricked — check chain support.
- Transient-based flash accounting (v4 deltas, Euler-style) must verify "all deltas zero" at the end; an unsettled delta left by a reverted-and-caught call is the bug.

### CEI violations hidden in libraries/modifiers
The call is not in the function body: `SafeERC20.safeTransfer*` to a callback token, `Address.sendValue`, `Address.functionCall`, `_safeMint`, `ERC721._checkOnERC721Received`, `IERC3156FlashBorrower.onFlashLoan`, `Multicall` (delegatecall self), OZ `Governor.execute`, `Math` is pure. Slither's `reentrancy-*` detectors follow internal/library calls; manual review must too. Also **modifiers** that call out (`onlyWhitelisted` calling a registry whose function the attacker can influence) and **getters that are not pure** (a `view` that is actually `staticcall`ing an upgradeable oracle).
