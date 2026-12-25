---
name: cross_chain_bridges
description: "Cross-chain bridges and messaging: message verification, replay across chains, finality assumptions, lock-mint accounting, LayerZero/Wormhole/CCIP/Axelar/Hyperlane mistakes, relayer trust; Foundry fork PoCs."
---

# Cross-Chain Bridges and Messaging

A bridge is two contracts that must agree on one fact: "this happened on the other chain".
Every bug is a way to make one side believe something the other side never did, or to make
the two sides' books disagree. Bridges hold pooled liquidity, so one verification bug is
usually total loss (Critical). Integrations that sit on top of a messaging layer (OFT-style
tokens, cross-chain vaults, governance relayers) rarely lose the pool but often freeze funds.

Real vs noise: real = forged/replayed/duplicated message accepted, unbacked mint, release
without burn, permanent lock of user funds, or a channel any user can block. Noise =
"the validator set is trusted/centralised" (a design choice, usually out of scope), admin
mis-set remotes, a relayer that can merely delay.

## Where it hides

| Layer | What to read |
|---|---|
| Verification | `verify*`, `process`, `execute`, `lzReceive`, `_nonblockingLzReceive`, `ccipReceive`, `_execute(commandId…)`, `handle(origin,…)`, Merkle `prove`, signature-set checks |
| Sender side | `deposit`, `lock`, `burn`, `send`, `bridge`, `_debit`, `quote*` (what exactly is committed to the message) |
| Receiver side | `mint`, `unlock`, `release`, `_credit`, the token-address / decimals mapping |
| Config | trusted remotes / peers, `setPeer`, `setTrustedRemote`, DVN/ISM/verifier sets, thresholds, enforced options |
| Failure paths | `retryMessage`, `forceResumeReceive`, refund addresses, `failedMessages`, `storedPayload` |
| Governance relayers | cross-chain `execute` of timelock actions: who can be the source, what sender is checked |

## Detection: the checklist

1. **What is authenticated?** The receiver must check (a) caller is the endpoint/mailbox/router,
   (b) source chain id/domain, (c) source *sender address* on that chain, (d) message id not yet consumed.
   Missing any one is the bug. Grep: `onlyEndpoint|msg.sender == endpoint|trustedRemote|_srcAddress|origin.sender|sourceAddress|isTrustedSender`.
2. **Is the message hash bound to everything?** token, amount, recipient, source chain, destination chain,
   destination contract, nonce. Missing destination chain/contract → replay on a sibling chain/deployment.
3. **Zero/default values.** Any mapping lookup that returns 0 for unknown keys and is compared to a
   "trusted" 0: `confirmAt[root]`, `messages[hash]`, `validators[addr]`, `threshold == 0`, `bytes32(0)` roots,
   `address(0)` signer from a failing `ecrecover`. Initializers that set a "committed root" to `0x0`.
4. **Consumed-flag ordering.** `processed[id] = true` must be set before the external call and must be keyed on
   the *full* message (not an attacker-editable sub-field).
5. **Threshold math.** `signatures.length >= threshold` with duplicate signers allowed, unsorted/unchecked
   signer lists, signer set rotated without invalidating pending messages, threshold changeable by the message itself.
6. **Accounting identity.** `locked_on_A >= minted_on_B` at all times. Check fee-on-transfer/rebasing tokens
   (amount credited = amount requested, not amount received), `address(0)`/native sentinel paths, legacy
   `deposit` functions left in after a newer one shipped.
7. **Decimals.** Amount is encoded in source decimals; receiver scales to its own. Look for hard-coded `1e18`,
   shared-decimals truncation ("dust" removal), and tokens with different decimals per chain (USDT 6 vs BSC 18).
8. **Finality.** Message emitted after N confirmations? Optimistic rollups and PoS chains reorg or are
   re-orged by the L1; relayer acting on `latest` credits funds for a deposit that later disappears.

| Signal | Meaning |
|---|---|
| Receiver checks `msg.sender == endpoint` only | any remote contract on any chain can send; need `_srcAddress`/peer check |
| `trustedRemote` set per chain but message data decoded blindly | check the payload commits to token + dest chain |
| `lzReceive` reverts on bad payload and is not wrapped in try/catch | blocking channel (see below) |
| `mapping(bytes32=>uint256) confirmAt` read with unknown key | default-zero accepted (Nomad class) |
| `ecrecover` result compared with stored signer without `!= address(0)` | invalid sig returns 0 → matches unset signer |
| Mint on receive using `amount` from message, burn/lock done with `transferFrom` return unchecked | unbacked mint |
| Same contract deployed on several chains, same signer set, hash lacks `block.chainid` | cross-chain replay |
| `refundAddress` / `callbackAddress` = `msg.sender` of a contract that cannot receive ETH | refund path bricks send or loses fees |
| Rate limit / daily cap only on one direction | drain through the unmetered direction |

False positives: the "forged" source is itself admin-set; the missing check is enforced by the
endpoint library (read the library, e.g. LayerZero v2 `OApp._getPeerOrRevert` enforces peers in
`lzReceive`, v1 `LzApp` checks `trustedRemoteLookup`); the replay needs a signer key.

## Exploitation shapes

### 1. Default/zero root accepted
```solidity
// vulnerable (Nomad Replica)
function acceptableRoot(bytes32 _root) public view returns (bool) {
    uint256 _time = confirmAt[_root];
    if (_time == 0) return false;
    return block.timestamp >= _time;
}
// initialize(...,_committedRoot) set confirmAt[_committedRoot] = 1 with _committedRoot == 0x0,
// and messages[unknownHash] == 0x0  =>  every unproven message looked "proven".
```
Attack: take any successful `process()` calldata, swap the recipient/amount, resend. Test for it
generically: call `process`/`execute` with a never-seen message and see if it passes.

### 2. Signature / validator-set verification
- Duplicate signers counted twice; signer array not required ascending (`require(signer > last)`).
- Threshold applied to the wrong quorum after a rotation; old set still valid.
- Verification result trusted from a caller-supplied account/contract (Solana: unchecked sysvar/program
  account, see Wormhole in Tells; EVM: verifier address passed as argument or read from message).
- The cross-chain handler can call any function including the one that replaces the keeper set
  (Poly Network) — restrict `to`/selector; watch 4-byte selector collisions with `putCurEpoch…`-style admin functions.

### 3. Replay
- Same message twice: `processed` flag missing, set after external call, or keyed on a mutable field.
- Across chains: hash lacks destination chain id/contract, or contract is cloned on a fork/new L2 with the same keys.
- Across forks: post-fork `chainid` differs but signatures built without it.
- Cancelled/refunded message later executed anyway (retry and refund both succeed).

## Foundry fork PoC template

```solidity
// forge test --fork-url $RPC_DEST --fork-block-number N -vvv
import "forge-std/Test.sol";
interface IBridge { function process(bytes calldata) external returns (bool); }
contract ForgedMessage is Test {
    IBridge bridge = IBridge(0x...);     // replica / receiver on the destination chain
    address token  = 0x...;
    function test_unprovenMessageAccepted() public {
        address attacker = makeAddr("attacker");
        uint256 before = IERC20(token).balanceOf(attacker);
        // build a message the source chain never emitted; use the real message struct/encoding
        bytes memory forged = abi.encodePacked(/* origin, nonce, sender, dest, recipient, body */);
        vm.prank(attacker);                // anyone may call process()
        bridge.process(forged);
        assertGt(IERC20(token).balanceOf(attacker), before);
    }
}
```
Endpoint-gated receivers: `vm.prank(address(endpoint))` and call `lzReceive(srcChainId, abi.encodePacked(remote, local), nonce, payload)` with a
payload that reverts, then assert a second honest message from the same source is rejected (`StoredPayload`/`NO_STORED_MESSAGE`). To prove
accounting breaks, assert `totalSupplyWrapped > lockedBalance` after the sequence. Never relay anything on a live chain.

## Chains and escalation
- Zero-root/forged message → unbacked mint → drain pool liquidity on every chain the token exists on.
- Channel-block griefing → turns "Medium DoS" into High if it freezes funds (pending withdrawals) permanently with no admin escape.
- Governance relay forgery → full protocol takeover (timelock execute).
- Decimals mismatch + any mint path → arbitrage between chains to drain the pool.

## Variants and edge cases
- LayerZero v1 → v2 differ (peers, `lzReceive` signature, DVN security stack, enforced options); check which one is deployed (`endpoint.version`).
- Upgradeable bridge implementations: initializer values at upgrade time (zero root), uninitialized receiver implementations.
- L2s: `block.number`/timestamps on the source differ (see `l2_rollups`); gas on destination is priced differently.
- Non-EVM destinations (Solana, Aptos, Sui): account/object validation is the verification (`solana_programs`).
- Token standards: bridged "USDC.e" vs native USDC; wrapped tokens with callbacks (reentrancy on mint/credit, see `reentrancy`).

## Tooling in the sandbox
```bash
slither . --detect reentrancy-eth,unchecked-lowlevel,controlled-delegatecall,arbitrary-send-erc20
slither . --print function-summary   # list external entrypoints, find who calls process/lzReceive
grep -rnE "lzReceive|ccipReceive|_execute\(|handle\(|trustedRemote|setPeer|confirmAt|processed\[|consumed" src/
forge test --fork-url $RPC --fork-block-number N --match-test test_forged -vvv
echidna . --contract BridgeInvariant --config echidna.yaml   # invariant: wrapped supply <= locked
halmos --function check_noDoubleProcess                      # symbolic: process(m) twice never pays twice
cast call $ENDPOINT "storedPayload(...)" --rpc-url $RPC       # read-only state inspection
```
Invariants to encode: `wrappedSupply <= locked`, `processed[id]` monotonic, `process(m)` succeeds at most once,
unknown message hash never `acceptable`, no function reachable with `msg.sender != endpoint` mutates balances.

## Proof standard and triage reality
- Immunefi bridges: Critical = direct theft/unbacked mint/permanent freeze of funds; show a local-fork PoC with
  balance deltas. Do not execute on mainnet; mocking the validator set is invalid, but forging with a documented
  config gap (zero root, missing peer check) is valid.
- C4/Sherlock: channel-blocking is accepted as Medium; High needs funds permanently stuck or theft. "Admin can set a
  wrong peer" is invalid; "anyone can block the channel" is valid. Compromised-validator-set scenarios are usually out of scope.
- Common invalid reasons: trusted relayer/guardian, requires owner mistake, known issue in README, fee-on-transfer
  tokens explicitly unsupported, reorg risk on a chain the protocol does not support.
- Always state the source chain behaviour (finality, reorg depth) and the destination endpoint version you tested.

## Tells from real findings

- Nomad bridge: an upgrade initialised the trusted root to `0x00`, and unknown messages also map to `0x00`, so any unproven message passed `acceptableRoot`; attackers re-sent copied calldata with their own recipient — test unknown-key lookups against "trusted" defaults (Incident: Nomad, 2022-08-01, ~$190M; Immunefi bug-fix review).
- Wormhole (Solana): `verify_signatures` used an instruction-sysvar account supplied by the caller without checking it was the real sysvar, so forged guardian signatures verified and wETH was minted unbacked — verify every account used for authentication (Incident: Wormhole, 2022-02-02, ~120k wETH minted; Kudelski/CertiK analyses).
- Qubit bridge: a legacy `deposit` stayed live; with `token == address(0)` `safeTransferFrom` to an address with no code does not revert, so a resource id mapped to ETH minted collateral on BSC for nothing (Incident: Qubit, 2022-01-27, ~$80M; Qubit post-mortem via REKT).
- Poly Network: `verifyHeaderAndExecuteTx` could call the function that replaces the keeper set via a selector collision, then the attacker authorised unlocks themselves (Incident: Poly Network, 2021-08, >$610M; BlockSec analysis; some write-ups blame a leaked key — sources conflict).
- Ronin: 5 of 9 validator keys compromised (4 Sky Mavis + 1 Axie DAO via a stale allowlist) — key concentration and un-revoked access, not a contract bug (Incident: Ronin, 2022-03-23, ~$625M; Sky Mavis post-mortem coverage).
- Velodrome RedemptionReceiver: no non-blocking pattern and no way to clear a stuck message, so a rejected message could jam the FTM–Optimism LayerZero channel; severity disputed because redemptions had already completed (Code4rena 2022-05 Velodrome #83).
- Orderly Network: `lzReceive` implemented with LayerZero's default blocking behaviour, rated High by the auditors (Zellic, Orderly Network, "LayerZero has default blocking behavior"); Y2K Finance got the same recommendation (Zellic, Y2K Finance, "Use Non-blocking pattern instead of blocking pattern in lzReceive").
- Temple Gold: `lzReceive` lacks a non-blocking path; underpriced delivery gas leaves assets in limbo (Codehawks 2024-07 TempleGold #415, #433 — severity varied across submissions).
- Morpheus: "incorrect non-blocking implementation" allowing in-message blocking, plus arbitrary gas passed to `lzReceive` (Codehawks 2024-01 Morpheus #261, #107; validity mixed — one blocking claim marked invalid).
- Hyperlane Radix warp payload assumed 18 decimals for every token (Zellic, Hyperlane Radix, High, "Warp Payload doesn't support custom divisibility"); ChainLight's Hyperlane CCIP warp-route audit had one High, a message replay that could temporarily freeze funds, risk accepted by the client.
- LayerZero OVault: failed-message send params stored, then refund ran with zeroed values and either reverted forever or refunded nothing (Cantina, LayerZero OVault, High, "Permanent loss of user funds due to logical error in refunds").

## Reference files

Longer material moved out of this file word for word. Load one when you need it, e.g. `references/exploitation_shapes.md`:

- `references/exploitation_shapes.md` — the rest of "Exploitation shapes": 4. Lock/mint accounting mismatch; 5. Messaging-layer integration mistakes; 6. Finality and reorg; 7. Governance and admin relays.
