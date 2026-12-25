# access_control_initialization: initialization bugs

Reference material for the `access_control_initialization` skill, moved out of SKILL.md unchanged.

## 3. Initialization bugs (continued)
### 3.3 Uninitialized implementation contract behind a proxy
The proxy is initialized; the implementation (logic) contract at its own address is not. Anyone can call
`initialize` **on the implementation**, become `owner`/`admin`, and:
- **UUPS**: call `upgradeToAndCall(evil, data)` on the implementation (it owns the upgrade logic). Pre-Cancun, `evil` can `delegatecall`/`selfdestruct` — the implementation is destroyed and every proxy bricks (all funds frozen), or if `upgradeToAndCall` is permitted to `delegatecall` into attacker code, `selfdestruct` runs in the implementation's context. Post-Dencun (EIP-6780) `SELFDESTRUCT` no longer deletes code unless in the creation tx — the brick vector is mostly gone, but the attacker still *owns* the implementation: if anything trusts the implementation's state (a registry, `delegatecall` from another contract, bytecode relied upon by Beacon) it is still takeover; and `upgradeToAndCall` to an arbitrary contract on the implementation address matters when other proxies delegate **through the implementation** as a library.
- **Transparent/Beacon/cloned**: the implementation is the target of delegatecall from many proxies/clones; owning it often has no effect on the proxies' storage, but if the implementation holds funds, uses `selfdestruct`, or exposes `delegatecall` helpers (`multicall`, `execute`, `call(target,data)` gated by owner), the attacker uses *the implementation's own balance and approvals* and any state kept in the implementation.
- Check on-chain: `cast call $IMPL "owner()(address)"` / `cast storage $IMPL 0x0` (see `upgradeable_proxies` for the Initializable slot `0xf0c57e16840df040f15088dc2f81fe391c3923bec73e23a9662efc9c229c6a00`).
Fix: `constructor() { _disableInitializers(); }` (OZ ≥ 4.3.2/4.6). OZ issued an advisory in Sept 2021 for UUPS (versions 4.1.0–4.3.1) and manually initialized 150+ implementations; Immunefi's Harvest Finance bugfix review covers uninitialized Uniswap V3 vault implementations ($200k).

### 3.4 Init logic traps
- **Storage not written because of proxy**: a constructor sets `owner`; the proxy never ran it → owner is 0 in proxy storage (`constructor` code does not execute under delegatecall; `immutable`/constants do survive, plain variables do not). Reverse: owner is zero, `onlyOwner` can never pass (freeze), or `owner == address(0)` is treated as "no check" (`if (owner != address(0)) require(msg.sender == owner)`).
- **Trusted root initialized to zero**: Nomad (Aug 2022) set `confirmAt[0x00] = 1` during an upgrade/initialization so default-zero messages were "proven" → arbitrary withdrawals (~$190M). Pattern: uninitialized/zero default treated as valid in a mapping check.
- **Re-initialization via storage collision**: the `initialized` flag shares a slot with another variable (`proxyAdmin` in slot 0, Audius), so a write flips it back (see `upgradeable_proxies`).
- **Multiple initializer inheritance**: `__A_init` and `__B_init` both call `__Ownable_init` with different owners; the order decides; missing `onlyInitializing` calls leave a parent un-initialized (e.g. `__AccessControl_init` is empty, `__Ownable_init` is not; `__ReentrancyGuard_init` must run or `_status == 0`).
- **`initializer` vs. nested/`reinitializer`**: `initializer` allows being called inside a constructor-time context; `reinitializer(2)` after `initializer` can be called again by anyone unless the function is access-controlled; a version reinitializer left callable on a live proxy.
