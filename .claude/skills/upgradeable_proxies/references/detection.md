# upgradeable_proxies: detection

Reference material for the `upgradeable_proxies` skill, moved out of SKILL.md unchanged.

## 5. Detection (continued)

| Signal | Meaning |
|---|---|
| `_authorizeUpgrade` empty / no modifier | anyone upgrades → Critical |
| UUPS contract without `_disableInitializers` in constructor and live implementation `owner()==0` | uninitialized implementation takeover |
| v2 does not inherit `UUPSUpgradeable` | proxy freeze on upgrade |
| `forge inspect` diff shows inserted/reordered variable | corruption on upgrade; exploitable if a user-controlled value lands in `owner`/`paused`/`implementation` |
| `constructor` assigns non-`immutable` state in an implementation | empty in proxy |
| Facets share a plain slot or the same namespace string | collision |
| `selfdestruct`/`delegatecall(user-supplied)` anywhere in logic | proxy/implementation destruction |
| `__gap` missing in upgradeable parent with later additions | child collision on parent change |
| `create2` + mutable `implementation()` used in init code | metamorphic |
| Selector of an implementation function equals an admin function | clash (transparent) |

False positives: layout change is *append-only*; `owner` can only be a trusted multisig (admin-only, centralization); the "unprotected" `upgradeTo` is in the implementation but `onlyProxy` blocks direct calls and the proxy's `_authorizeUpgrade` is guarded; the program excludes upgrade authority; the contract is not actually used behind a proxy (verify with `cast storage` slot 1967 non-zero).
