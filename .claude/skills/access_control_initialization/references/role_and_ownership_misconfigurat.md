# access_control_initialization: role and ownership misconfigurat

Reference material for the `access_control_initialization` skill, moved out of SKILL.md unchanged.

## 4. Role and ownership misconfiguration (continued)
- **Role escalation**: a lower role (`MINTER_ROLE`) can call `grantRole` because `_setRoleAdmin(MINTER_ROLE, MINTER_ROLE)` was set; or `operator` can call `setOperator`.
- **Ownable2Step**: `transferOwnership` only proposes; `acceptOwnership` must be called by the pending owner. Bugs: `transferOwnership` overridden to skip the two-step; `acceptOwnership` not checking `pendingOwner == msg.sender`; `renounceOwnership` callable during pending transfer; owner set to an address that cannot call `acceptOwnership` (contract without the function) → stuck. Old `Ownable` has single-step: mistyped address = permanent loss of admin.
- **Timelock/guardian**: `PROPOSER`/`EXECUTOR` roles misaligned (anyone can execute — fine; anyone can propose — not); `CANCELLER`; min delay `0` at launch; admin of the timelock is the deployer.
- **Multisig/Safe modules**: a module enabled with `execTransactionFromModule` has full control; check who can enable modules (`onlyOwner` of Safe = multisig, fine) and whether a guard can be bypassed.
- **Registries/allowlists**: `isOperator[operator][user]` for `transferFrom` on behalf; `setApprovalForAll`-style approvals granted to attacker through unprotected function.
- **Pausing**: `whenNotPaused` missing on one entry point (exit path bypass is a usually a finding if it lets attacker act while paused; missing pause on withdraw is by design).
