# access_control_initialization: detection

Reference material for the `access_control_initialization` skill, moved out of SKILL.md unchanged.

## 7. Detection (continued)
Slither's `arbitrary-send-erc20` finds `transferFrom(from=param)`; `unprotected-upgrade` finds uninitialized UUPS impl. Auth libraries: Solmate `Auth`/`requiresAuth`, OZ `Ownable/AccessControl`, Solady `Ownable`, Dss/`wards` (`auth` modifier) — recognise each.

| Signal | Meaning |
|---|---|
| Function in `slither --print function-summary` marked external with no modifiers and writes `owner`/`implementation`/`oracle` | candidate takeover |
| `initializer` missing in a contract used behind a proxy, and `_disableInitializers` absent in constructor | uninitialized implementation |
| `cast storage $IMPL 0x0` shows 0 / `owner()` returns `0x0` | implementation uninitialized right now |
| `transferFrom(x, …)` with `x` from calldata | arbitrary-from approval drain |
| Callback without `msg.sender` check | direct invocation |
| Trusted forwarder + `multicall` in the same contract | ERC-2771 spoof |
| Payable `multicall` + `msg.value`-based credit | value reuse |
| Role admin is `DEFAULT_ADMIN_ROLE` held by an EOA | centralization (note only) |

False positives: function is `internal`/`private`; "unprotected" call is intended permissionless (`poke`, `harvest` with no user-controlled funds, `liquidate` by design, `sync`); the privilege check is in a called internal function Slither does not model; the modifier is in a parent contract; the contract is a mock/test file out of scope; the function is not reachable because the proxy admin function selector shadows it (transparent proxy).
