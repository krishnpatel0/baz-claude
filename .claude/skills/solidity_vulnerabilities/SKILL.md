---
name: solidity_vulnerabilities
description: "Start here for EVM/Solidity code review: maps what you see in the code to the specific skill (reentrancy, access, proxies, signatures, tokens, oracle, vault, AMM, MEV, bridges) and the compiler facts that decide if it is real."
---

# Solidity / EVM: which skill to open

Workflow, source retrieval and fork PoCs: `smart_contract_audit`. Economic attacks: `defi_exploits`.

## What you see → where to go

| In the code | Open |
|---|---|
| External call, token hook or callback before state is final; `get_virtual_price`/`getRate` read by another protocol | `reentrancy` |
| State-changing function with no auth; `initialize`; roles; `tx.origin`; forwarder/`multicall`; flash-loan or swap callback that does not check `msg.sender` and initiator; arbitrary `from` in `transferFrom` | `access_control_initialization` |
| Proxy, `delegatecall`, upgrade functions, diamond, storage layout | `upgradeable_proxies` |
| `ecrecover`, `permit`, Permit2, ERC-1271, meta-transactions, `abi.encodePacked` of signed data | `signature_replay` |
| Third-party ERC20/721, `balanceOf(this)` accounting, Merkle claim, vesting | `token_integration` |
| Shares, `totalSupply`, rounding, reward index, ERC4626 | `vault_share_accounting` |
| Price from a pool, feed or vault | `oracle_manipulation` |
| Swap, curve, hook, router `target.call(data)` | `amm_dex_math` |
| Borrow, health factor, liquidation | `lending_liquidation` |
| Stake, withdraw queue, slashing | `staking_restaking` |
| Voting, timelock, proposal execution | `governance_attacks` |
| `lzReceive`, `ccipReceive`, proofs, mint on message | `cross_chain_bridges` |
| Deployed on an L2 | `l2_rollups` |
| 4337, Safe modules, session keys, EIP-7702 | `account_abstraction_wallets` |
| Loops, push payments, `minOut = 0`, randomness | `mev_frontrunning_dos` |

## Version facts that decide whether it is real

Read the pragma, `evmVersion` and `viaIR` from the verified metadata, and the chain.

- **Checked math (>= 0.8)** covers `+ - *` only. Explicit casts (`uint128(x)`), shifts and anything in `unchecked` or assembly still wrap or truncate silently.
- **selfdestruct after Cancun (EIP-6780)** still sends the balance (force-fed ETH still breaks `balance ==` checks) but deletes code and storage only in the transaction that created the contract. No more bricking implementations or metamorphic redeploys on chains that have Cancun; check the chain.
- **Transient storage**: `tstore`/`tload` in assembly from 0.8.24, `transient` value-type variables from 0.8.28. It lasts for the whole transaction, so a flag not cleared by hand is visible to the next call in the same transaction. A 2300-gas stipend is enough for `tstore`.
- **via-IR, 0.8.28 to 0.8.33**: `delete` on a transient variable can emit the wrong store opcode when the contract also deletes a persistent variable of the same type (fixed in 0.8.34). Confirm in the bytecode or with a test.
- **PUSH0 (0.8.20+)** needs Shanghai on the target chain.
- **EIP-7702**: an EOA can have code. "Caller is an EOA" via `tx.origin` or `extcodesize` is not a safe assumption.
- **Ethereum per-transaction gas cap (EIP-7825, since December 2025)**: 16,777,216. A loop only has to exceed that, not the block limit. Other chains differ.

## Before writing it up

- The proof is a fork test with the block number, balances before and after, and a control run (same test with the attack step removed or the flaw patched) that shows no gain.
- Not findings: gas tips, floating pragma, missing events, centralization notes, overflow that checked math reverts, reentrancy through a trusted callee with no hooks.
- Past incidents: DeFiHackLabs (Foundry PoCs) and rekt.news.
