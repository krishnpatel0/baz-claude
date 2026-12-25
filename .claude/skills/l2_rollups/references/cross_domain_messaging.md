# l2_rollups: cross domain messaging

Reference material for the `l2_rollups` skill, moved out of SKILL.md unchanged.

## Cross-domain messaging (continued)
### OP Stack
- Cross-domain messenger: `xDomainMessageSender()` is only valid *during* a relayed call (reverts/`DEFAULT_L2_SENDER` otherwise). Receivers must check `msg.sender == messenger && messenger.xDomainMessageSender() == expectedRemote`.
- Failed relays are stored and replayable by anyone via `relayMessage` replay (`failedMessages`); receivers not idempotent under replay or gas-underprovisioned (`minGasLimit`) can be griefed or executed twice-with-partial-state. Gas griefing: caller forcing insufficient gas — fixed in the messenger through `RELAY_*` gas reservations; still check custom wrappers.
- Withdrawals (Bedrock/fault proofs): `proveWithdrawalTransaction` → wait challenge window (≈7 days; pre-Bedrock legacy withdrawals had their own timing) → `finalizeWithdrawalTransaction`. Integrators that credit L1 balance at *prove* time or before finalisation, treat a proven-but-not-finalised withdrawal as final, or ignore that the dispute game can be invalidated/blacklisted, can be double-credited or paid early.
- Custom bridges: `finalizeBridgeETH/ERC20` must check `msg.sender == messenger` and remote `xDomainMessageSender`; `OptimismMintableERC20` mapping (`remoteToken`) assumptions; deposit amount credited vs actually transferred.
- `depositTransaction` from contracts is aliased; EOAs are not.

### zkSync Era (EraVM)
- **CREATE/CREATE2 address derivation differs** (bytecode hash based, system `ContractDeployer`, prefix constants). Counterfactual addresses computed with the Ethereum formula (`keccak(0xff, deployer, salt, keccak(initcode))`) don't match → factories, CREATE2-based predictions, clones and AA account prediction break. Use `L2ContractHelper.computeCreate2Address`/zkSync-aware libraries. Minimal proxies/Solady `LibClone` need chain-aware variants.
- **msg.value is simulated** through the `MsgValueSimulator` system contract; sending value to a contract is a call to the simulator. Low-level `call{value:}` works but gas accounting and `extcodesize` checks in the simulator path differ; a Code4rena zkSync contest found a High where a call to MsgValueSimulator with non-zero value could call back to the sender itself with `msg.data`.
- No `selfdestruct`; `delegatecall` into non-system code restrictions; `transfer`/`send` 2300 gas fails; compiler `zksolc` needs `isSystem` flag for some system calls; precompile addresses differ; native account abstraction (all accounts may be contracts → `tx.origin`/`extcodesize` EOA checks fail, `ecrecover` on `msg.sender` is not a valid signature check).
- ERC-4337 EntryPoint is not canonical on zkSync; native AA paymasters have their own flow (`account_abstraction_wallets`).
- `block.number`/`block.timestamp`/`gasleft()` values differ; L1->L2 messages use `requestL2Transaction` with `l2GasLimit`/`l2GasPerPubdataByteLimit` and a `refundRecipient`.

### Other chains (quick map)
| Chain | Gotchas |
|---|---|
| Arbitrum | `block.number` = L1 sync, `ArbSys`, retryables, aliasing, `prevrandao` constant, 7-day withdrawal |
| OP Mainnet/Base | messenger, aliasing, 7-day finalisation, L1 data fee precompile `GasPriceOracle`, sequencer feed |
| Blast | native yield/gas modes: rebasing ETH/USDB, contracts must configure claimable yield/gas (`blast.configure…`) — funds locked if not set |
| Polygon zkEVM / Scroll / Linea | opcode/precompile gaps (`ecrecover` ok, `PUSH0`, `modexp` limits), different gas for `SSTORE/KECCAK`, bridge message semantics |
| Mantle | native gas token is MNT (`msg.value`/`address.balance` is MNT, not ETH) |
| Any "ETH-like" L2 with custom gas token | `msg.value` units/decimals differ |
