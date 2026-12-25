# upgradeable_proxies: storage layout collisions

Reference material for the `upgradeable_proxies` skill, moved out of SKILL.md unchanged.

## 3. Storage layout collisions (continued)
### 3.2 Between proxy and implementation (non-1967)
Proxy admin in slot 0 vs implementation `bool initialized`/`address owner` in slot 0 → writes collide. **Audius (2022)**:
`proxyAdmin` stored at slot 0 shared with `Initializable`'s flags; the flag read as "not initialized"
because admin address bytes made `initializing` look true → anyone re-ran `initialize` on the governance contract.

### 3.3 Between delegatecalled modules/libraries/diamonds
Facets/libraries that declare their own `uint256 x;` at slot 0 write over each other. Diamond Storage
(`keccak256("diamond.storage.x")` struct) avoids it, but two facets using the *same* namespace string with different structs collide.

### 3.4 Namespaced storage / ERC-7201
Namespace slot is `keccak256(abi.encode(uint256(keccak256("ns")) - 1)) & ~bytes32(uint256(0xff))`. A mistyped or reused namespace, or a struct re-layout in an upgrade, silently shifts fields. Upgrading from OZ 4.x (`Ownable` `_owner` slot 0, `Initializable` slot 0) to 5.x (namespaced) without migration resets owner/initializer reads → admin 0 or re-initializable.

### 3.5 Detecting with tools
```bash
# Layouts of both versions (compile each as its own project/commit)
forge inspect src/V1.sol:Token storageLayout --json > v1.json
forge inspect src/V2.sol:Token storageLayout --json > v2.json
diff <(jq -r '.storage[]|"\(.slot) \(.offset) \(.label) \(.type)"' v1.json) <(jq -r '.storage[]|"\(.slot) \(.offset) \(.label) \(.type)"' v2.json)
# Slither
slither-check-upgradeability . V1 --new-contract-name V2 --proxy-name Proxy --proxy-filename src/Proxy.sol
slither . --print variable-order        # layout; also `slither-read-storage`
slither-read-storage . $ADDR --rpc-url $RPC --contract-name Token --json layout.json --value   # actual on-chain values
# solc directly
solc --storage-layout --pretty-json src/V1.sol -o out
# OZ Upgrades plugin (if node in sandbox) validates: npx @openzeppelin/upgrades-core validate
```
Verified on chain: rebuild V_old from Sourcify at the old implementation address (history via `cast logs`
`Upgraded(address)` events `0xbc7cd75a20ee27fd9adebab32041f755214dbc6bffa90cc0225b39da2e5c2d3b`) and diff against the newest.
Slots in v2 for which the proxy has **non-zero data under a different label** are the exploit surface.
