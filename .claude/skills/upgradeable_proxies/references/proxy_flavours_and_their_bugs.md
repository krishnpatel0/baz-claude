# upgradeable_proxies: proxy flavours and their bugs

Reference material for the `upgradeable_proxies` skill, moved out of SKILL.md unchanged.

## 4. Proxy flavours and their bugs (continued)
### 4.3 Beacon proxies
Many proxies read implementation from a beacon (`UpgradeableBeacon.implementation()`): one `upgradeTo` on the beacon changes **all** proxies. Bugs: beacon owner/`upgradeTo` unprotected; beacon address settable (`setBeacon` unprotected); per-proxy `initialize` front-run; migration state (immutable in the implementation) applied to all at once; `BeaconProxy` uses the beacon slot, and `ERC1967Utils.upgradeBeaconToAndCall` data-delegatecall.

### 4.4 Minimal proxies (EIP-1167 clones)
`Clones.clone(impl)` then `initialize`: front-run risk (see §access skill); immutable args clones (`ClonesWithImmutableArgs`) read args from **calldata tail** → any caller that appends bytes can corrupt them when the clone is reached through other proxies/multicall. Clones cannot be upgraded; the implementation contains the logic forever; `selfdestruct` in implementation (pre-Dencun) kills all clones.

### 4.5 Diamonds (EIP-2535)
Selector → facet lookup in `DiamondStorage` (`facetAddressAndSelectorPosition`). Bugs:
- **Selector clash** between facets: `diamondCut` accepts duplicates only if `Replace`; but two functions with different names/args sharing a selector (`cast sig` collisions) in different facets mean one shadows the other; in diamonds the loupe shows the wrong facet.
- `diamondCut` access control (owner) and `LibDiamond.enforceIsContractOwner()` missing on `diamondCut`/`ownershipFacet.transferOwnership`; `init` `delegatecall` payload executed in the diamond's storage by whoever can call `diamondCut` — admin only, but a facet's `init` function **callable by anyone** because it is public in the facet.
- **Facet storage**: each facet's `AppStorage` struct must be identical across all facets (AppStorage pattern) — adding a field to one copy in one facet breaks all; Diamond Storage namespaces must be unique per library; struct changes upgrade-inserted fields shift data.
- A facet that is a **plain contract with `selfdestruct` or `delegatecall`** (callable via diamond and destructs the diamond's code — only with pre-Dencun semantics and when delegatecall into a destructible facet: the diamond keeps code, but the facet's code disappears → calls succeed returning nothing).
- Facet `fallback`/`receive` shadowing; `facets()` loupe spoof.
- Reentrancy lock per facet (see `reentrancy`).
- Removing selectors for `diamondCut` itself = frozen upgradeability (by design for immutability; a finding if unintended).
- Diamond-based protocols to check: `Aavegotchi`, `Gains Network`, `GMX`-style (`Router`), Perpetual protocols.

### 4.6 Metamorphic contracts (CREATE2 + selfdestruct)
A factory `CREATE2`-deploys a contract whose init code *fetches its runtime from a mutable source*; `selfdestruct` then redeploy at the **same address** with different code. Attack: protocol whitelists or trusts an address after auditing its code, then the owner/attacker swaps it (governance proposals that point to a "safe" contract that later morphs — Tornado Cash governance 2023, ~$1M, attacker used a self-destructable proposal contract deployed via CREATE2 and replaced it with malicious code to gain 1.2M votes).
Post-Cancun/Dencun (EIP-6780, Mar 2024): `SELFDESTRUCT` removes code **only if called in the same transaction as the contract's creation**; otherwise it just sends ETH. So metamorphism requires create + destruct + (CREATE2 redeploy) all in one transaction, which is far less useful against trusted-address registries. Still check: pre-Dencun chains/forks (some L2s/sidechains adopted late — verify per chain), same-tx create-and-swap tricks (`CREATE2` deployer + `CREATE`-based nonce derivation) against allowlists of **codehash** pinned at registration.
Look for: `selfdestruct` in any implementation, factory `create2(salt)` where init code is built from a mutable `implementation()` call, protocols that check `extcodehash` at admission time but not at call time.

### 4.7 Immutables and constructors in implementations
- Immutables are in the implementation's runtime code; sharing across proxies (a single implementation per chain) is fine, but setting `immutable token = X` assumes all proxies use X.
- `immutable` read in an `initializer` — fine; mutable `address public x = SOME` initial values are **not set** in proxies (constructor/field initializers don't run): `bool public paused = false` fine, `uint public fee = 30;` is `0` in the proxy → fee zero or missing cap.
- `constructor` used to set `owner`; works for non-proxy, broken for proxy (see §1).
- `selfdestruct`/`delegatecall` in implementation: `address(this)` problem (above).
- `UUPS` `__self = address(this)` immutable used by `onlyProxy` — if the implementation is itself deployed behind another proxy, `__self` mismatch.

### 4.8 Upgrade process hazards (in scope for contests that review upgrade code)
- `upgradeToAndCall(newImpl, "")` with new initializer expecting `reinitializer(2)` → forget to call → v2 not initialized, state zero (e.g. `maxLTV = 0` → all liquidatable).
- New implementation changes selector set → integrators calling old selectors revert (silent DoS); `fallback` behaviour changes.
- Upgrade tx is front-runnable if the init data is public: someone calls `initialize` on the new implementation first when both `upgradeTo` and `initialize` are separate txs.
- Timelocks: upgrade queued, then implementation contents changed via metamorphic/proxy-of-proxy after review.
- Proxies of proxies (`TransparentUpgradeableProxy` → `ERC1967Proxy`): admin slots overlap in unusual setups.
