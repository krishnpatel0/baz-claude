---
name: mev_frontrunning_dos
description: "Ordering and liveness bugs in EVM protocols: front-running and sandwiching, commit-reveal flaws, griefing and DoS (loops, push payments, 63/64 gas), insecure randomness, and honest MEV severity."
---

# MEV, Front-running, Griefing and DoS

Two families: **ordering** (someone sees your transaction, or the pending state, and
acts first or around it) and **liveness** (someone makes a function revert, run out of gas,
or never finish). Both are only as severe as the money and users behind them. Related:
`defi_exploits` (oracle and AMM manipulation that uses ordering), `signature_replay`
(permit front-run), `token_integration` (blocklist/hook reverts), `solidity_vulnerabilities`.

Real when: a **third party** can extract user/protocol value that the code could have protected
(sandwich of a protocol-owned swap with `minOut = 0`), or can freeze funds or a core flow
cheaply and persistently (unbounded array, push payment, forced ether). Noise when: the loss is
bounded by the caller's own chosen slippage, the "victim" is the attacker, only an admin can
trigger it, the DoS costs more than it blocks, or the program excludes MEV/griefing (read scope first).

## Where it hides

Protocol-owned swaps (`harvest`, `compound`, `rebalance`, `sellProfits`, `liquidate`, zap/deposit
helpers, fee conversion) callable by anyone or a keeper; user swaps through an aggregator wrapper
that sets its own `amountOutMin`; auctions, mints and reveals; lotteries/raffles/NFT traits;
loops over user-growable arrays (reward distributors, payout splits, validator sets, order queues);
refund and withdrawal loops; anything that sends ETH/tokens to many addresses in one tx.

## Part A: Front-running and sandwiching

### Detection

```
rg -n "amountOutMin|minAmountOut|minOut|amountOutMinimum|sqrtPriceLimitX96|deadline|block\.timestamp" src/
rg -n "swapExactTokensForTokens|exactInput|exactInputSingle|swap\(|exchange\(|remove_liquidity" src/
rg -n "slippage|MIN_AMOUNT|0\)\s*;" src/                   # hard-coded zeros near swaps
```

| Signal | Meaning |
|---|---|
| `amountOutMinimum: 0` / `minOut = 0` / `1` in a router call | 100% slippage tolerance: sandwich takes essentially the whole trade value |
| `deadline = block.timestamp` or `type(uint256).max` | no expiry; a validator can hold the tx and execute late at a worse price |
| `sqrtPriceLimitX96 = 0` on Uniswap V3 with `minOut = 0` | no price bound |
| slippage computed on-chain from the **same pool** (`getAmountsOut`, spot reserves, `slot0`) | attacker moves the pool first, so the "minimum" moves too: no protection |
| `minOut` taken from caller but the function is `external` and callable by a bot with `minOut = 0` on **protocol funds** | attacker is caller, so they pick zero; protocol funds are the victim |
| Slippage set as a **percent of an oracle** that is itself stale/manipulable | partial protection only |
| Deposits/withdrawals to vaults with no `minShares`/`minAssets` | share-price manipulation sandwiches the user (ERC4626 `deposit` without a min-out wrapper) |
| Liquidity add/remove with min set to desired amounts (zero slack) | any price move reverts: griefing |
| Governance/parameter change tx with no timelock, exploitable by pre/post actions | front-run admin parameter changes (e.g. fee set, oracle swap), only counts if unprivileged users profit |
| Approve race, `initialize` front-run, first-depositor race | ordering on deployment/setup, see below |

False-positive filters before reporting a sandwich:
1. Who sets the minimum? **If the end user chooses it in the call, it is their parameter**: not a protocol bug (unless the wrapper hides/overrides it or the UI default is 0).
2. Is the swap protocol-owned and **who bears the loss**? Protocol-owned and permissionless-to-trigger is the strong case.
3. Is the pool deep? Value extractable = f(trade size, pool depth, fee). Compute it on the fork; a $200 swap through a deep pool is dust.
4. Is the chain/builder environment private-mempool by design (Flashbots Protect, sequencer-ordered L2 with no public mempool)? Sandwiches are harder on L2 sequencers with FCFS ordering, but not impossible via sequencer-side or L1-origin ordering.

## Part B: Griefing and Denial of Service

### Detection

```
rg -n "for \(.*\.length|while \(|\.push\(|delete .*\[" src/                   # loops over growable storage
rg -n "\.call\{value|\.transfer\(|\.send\(|safeTransfer\(.*\)" src/            # push payments in loops
rg -n "address\(this\)\.balance\s*(==|!=)" src/                                # forced-ether strict equality
rg -n "try .* catch|\.call\(|staticcall\(|returndatacopy|returndatasize" src/  # untrusted external calls
slither . --detect calls-loop,costly-loop,locked-ether,incorrect-equality,low-level-calls,return-bomb
```

| Signal | Meaning |
|---|---|
| loop over `users[]`/`orders[]`/`validators[]` that anyone can append to | unbounded gas: once one call needs more than a transaction may use (16,777,216 on Ethereum, EIP-7825) it can never run. Cost to attacker: one array push per entry |
| in-loop `payable(user).transfer/call` where one reverting recipient aborts all | push-payment DoS (use pull) |
| `require(token.transfer(...))` in a loop with blocklist-able recipients | one blocked address freezes payout |
| `address(this).balance == x` or `balanceOf(this) == x` as invariant/state gate | forced ether/donation bricks it (SELFDESTRUCT/coinbase/pre-send still force-send ETH; EIP-6780 only removed code deletion, not the balance transfer) |
| `if (!success) revert` on call to a user-chosen address in a critical path (auction outbid refund, liquidation payout, reward claim for one user in a global flow) | one malicious contract halts the state machine |
| `address.call(data)` with no returndata cap, target attacker-controlled | returndata bomb: `bytes memory` decode copies huge returndata, OOG in the caller |
| relayer/executor with `gasleft()` check missing, forwards gas to untrusted target | 63/64 rule: callee burns 63/64 of gas, 1/64 left cannot finish; or caller sets low gas so inner call fails but outer succeeds (griefing: meta-tx marked "executed" with the inner failed) |
| `require(x > 0)` / `amount != 0` on pathways triggered by attacker-sent dust | zero/dust transfers revert queue processing (e.g. `claim` with 1-wei rewards that revert on fee rounding to 0) |
| state keyed by user-controlled id with unbounded growth, then read in `view` used by other contracts | read DoS: `getAll()` exceeds gas for integrators |
| auction/bid: refund loop, `highestBidder` payout, `bid` requires contract-receivable refund | bidder contract with reverting `receive()` locks the auction (King-of-the-Ether pattern) |
| withdraw queue / epoch processing that must clear `N` entries in one call | attacker spams `N` tiny entries |
| `transfer`/`send` (2300 gas) to contracts/smart wallets (Safe, 4337) | legitimate recipients cannot receive: self-DoS; real if it traps user funds |
| ERC721 `safeTransferFrom` to arbitrary recipient inside a loop | a recipient's `onERC721Received` reverts |
| `selfdestruct` receiver assumed empty / `extcodesize` check as caller-is-EOA | bypass via constructor-time calls and EIP-7702 |
| permit in a flow with no fallback | permit front-run DoS (`signature_replay`) |

Severity filters: DoS must be **persistent or high-impact** — funds locked for all users, a
protocol function (withdraw/liquidate/settle) permanently unusable, or a liveness break with
bad-debt consequence. A single user can grief themselves = invalid. Temporary DoS the owner can
undo (`skip` a bad entry, `emergencyWithdraw`) is Low/Medium depending on duration. State the
**attacker cost** (gas to push 10,000 entries vs value locked).

## Part C: Randomness and timestamps

| Smell | Exploit |
|---|---|
| `block.timestamp`, `block.number`, `blockhash(block.number - 1)`, `block.coinbase`, `block.difficulty`/`prevrandao` as the seed | miner/validator influence, or **simulate and abort**: a contract caller computes the outcome in the same transaction and reverts on a bad result. Make the roll in the attacker's tx and revert if lose (works because it is atomic) |
| `msg.sender`/`tx.origin` in the seed | attacker iterates over addresses off-chain and submits only winning ones (Puppy-Raffle-style rarity gaming) |
| `blockhash(n)` for `n` older than 256 blocks returns 0 | a late reveal gets hash = 0, deterministic result |
| `prevrandao` post-Merge: proposer can bias one bit by skipping a slot | only for high-value, single-shot outcomes |
| `block.timestamp` ± ~12s, `<`/`>` conditions on narrow windows (auction end, rate accrual, vesting cliffs) | proposer shifts by seconds; matters only when value hinges on exact second |
| Randomness derived from **revealed metadata** before mint is final | mint, check traits, cancel/reroll (Meebits-class: attacker simulated the token ID in the mempool and cancelled unwanted ones) |
| Chainlink VRF: `requestRandomWords` result used in the same tx path as `fulfillRandomWords` with user able to react (e.g. user can cancel/withdraw after the request but before fulfillment) | selective abort: user withdraws bet when the request is pending and they can guess; fix with state lock until fulfillment |
| VRF `requestConfirmations` too low for the value (reorg risk); callback reverts (fulfillment gas too low → the request is lost forever, funds locked) | DoS/fairness |
| VRF subscription underfunded or consumer removable | liveness: game stuck |
| `fulfillRandomWords` reads state the user can change after requesting (bet size, entries) | post-request manipulation |
| Using the same random word for multiple unrelated draws without `keccak256(word, i)` | correlated outcomes |

PoC for "simulate and abort": attacker contract calls the game, checks balance/trait, `revert` if
not a winner, loops across blocks until it wins; prove expected profit vs honest odds.
Timestamp: use `vm.warp(block.timestamp + 12)` to show the boundary condition changes the outcome.

## Variants and edge cases

- **Private mempools and builders:** Flashbots Protect / MEV Blocker make public-mempool sandwiching of *their users* harder, so a protocol-owned swap from a public keeper is the stronger claim. L2s with a centralized sequencer are mostly FCFS; sandwiches there need sequencer cooperation or gossip, so programs often downgrade L2 MEV findings.
- **Solidity/EVM:** `block.prevrandao` replaced `difficulty` at the Merge (value is a RANDAO mix, not unpredictable-for-the-proposer); Dencun (EIP-4844) changed L2 data cost; Pectra (EIP-7702) breaks "caller is EOA" assumptions; EIP-6780 as above.
- **OpenZeppelin:** `Address.sendValue` forwards all gas and reverts on failure (push-payment DoS if used in loops); `SafeERC20` does not cap returndata; v5 `ReentrancyGuardTransient` uses transient storage (not on every L2).
- **Uniswap V3/V4 hooks:** hooks can revert or consume gas to DoS pools/hooks integrators; `beforeSwap` hooks that read spot price enable manipulation.
- **L2 reorg/delay semantics:** sequencer downtime means `block.timestamp` jumps; Chainlink L2 feeds need a sequencer-uptime check (grace period). Missing sequencer check is a recognized Medium, not MEV.

## Tooling in the sandbox

```bash
slither . --detect calls-loop,costly-loop,incorrect-equality,locked-ether,timestamp,weak-prng,low-level-calls
forge test --match-test test_sandwich --fork-url $RPC --fork-block-number N -vvvv --gas-report
forge test --match-test test_dos -vvvv                  # call the victim with {gas: 16_777_216} inside the test
echidna . --contract Harness --test-mode property      # property: critical function never reverts under attacker-controlled state growth
medusa fuzz --target-contracts Harness --test-limit 100000
halmos --loop 4 --function check_never_reverts          # bounded model check of "withdraw always succeeds when funded"
cast block latest --rpc-url $RPC --field gasLimit
cast call 0xBA12222222228d8Ba445958a75a0704d566BF2C8 "getPoolTokens(bytes32)" $ID --rpc-url $RPC   # depth/liquidity facts
anvil --fork-url $RPC --fork-block-number N --no-mining   # hold txs in the local mempool, then `cast rpc evm_mine`
```
Order-dependent PoCs: `anvil --no-mining` plus `cast send --async` (higher `--priority-gas-price` goes
first) places victim and attacker txs in one block locally. Read-only RPC and local forks only; never broadcast to
a live network or sandwich real mempool transactions.

## Proof standard and triage reality

- **Ordering findings**: show the three steps and the numbers: fair-price outcome vs sandwiched outcome,
  loss in USD, attacker profit net of fees (and a flash loan if needed). "Could be sandwiched" with
  no number is closed Informational.
- **DoS findings**: show the revert/out-of-gas on a fork, the cost to the attacker, and what is
  locked and for how long. Funds permanently frozen = High; core function broken persistently = Medium;
  one-shot/recoverable = Low.
- **Randomness**: show a profitable exploit loop or the deterministic precomputation. Statistical bias
  alone is Low unless the prize is large.
- **How to judge MEV honestly:** classify as (1) user chose weak slippage: not a bug; (2) protocol
  swap with no minOut and permissionless trigger: Medium/High scaled by amounts; (3) frontrun that steals
  a named user's funds without their consent: High; (4) market-structure MEV (arbitrage, liquidation
  races): out of scope.
- Common invalid reasons: "MEV/frontrunning" excluded in scope; admin/keeper-only call with trusted keeper;
  slippage set by the user; theoretical gas limit exceed with a cap present elsewhere; attacker cost
  exceeds profit; chain with a private/FCFS mempool; known issue in README.
- Many contest judges rate missing-slippage on protocol-owned swaps High only when funds loss is direct and
  quantified; borderline cases are Medium. Rating differs across contests; read the contest's
  severity doc.

## Tells from real findings

- **Zero minOut on a permissionless protocol swap is routinely High.** Many submissions flagged `amountOutMinimum: 0` in `Fees.sellProfits()` and were judged valid High (CodeHawks 2023-07 Beedle, 20,000 USDC pot).
- **The same pattern is not always High.** A zero `minAmountOut` report on The Standard was argued High but rated Medium and marked invalid on that issue (CodeHawks 2023-12 The Standard).
- **No slippage and no deadline on router and pool** was High (Code4rena 2021-07 Spartan); LaunchEvent `createPair` with min == desired amounts was Medium for revert-griefing (Code4rena 2022-01 Trader Joe); `addLiquidity` using whole contract balance with fixed 95% minimums let an attacker unbalance the ratio and block users (Code4rena 2021-11 Malt, Medium).
- **Permit front-run DoS** received Medium or Insight in competitions (Immunefi audit competitions, ZeroLend and Puffer Finance) and High when the deposit path had no fallback (Zellic ether.fi liquifier, High).
- **Push-payment/refund loop lock:** an NFT sale's refund loop could be stalled by a bidder contract, and a wrong progress check froze the team's ~$34M in proceeds (Incident: Akutars, 2022-04, ~11,539 ETH locked).
- **Return-data bombs and gas theft by implementation** were raised as Insight against a relayer-style contract and recommended `ExcessivelySafeCall` (Immunefi audit competition: DeGate).
- **Forced ether with strict equality** bricked `withdrawFees()` with one wei sent via selfdestruct; many valid duplicates (CodeHawks 2023-10 Puppy Raffle).
- **Randomness:** `block.difficulty` + `msg.sender` rarity was gamed off-chain by submitting only winning rolls, validated H-03 (CodeHawks 2023-10 Puppy Raffle); Meebits' mint metadata was visible pre-mint so an attacker rerolled until a rare ID (Incident: Meebits, 2021-05); MechMaster's puzzle rarity from blockhash/coinbase/difficulty let an attacker mint chosen high-value items (Verichains write-up).

## Reference files

Longer material moved out of this file word for word. Load one when you need it, e.g. `references/part_a_front_running_and_sandwic.md`:

- `references/part_a_front_running_and_sandwic.md` — the rest of "Part A: Front-running and sandwiching": Exploitation shapes; Foundry sandwich PoC template.
- `references/part_b_griefing_and_denial_of_se.md` — the rest of "Part B: Griefing and Denial of Service": Exploitation shapes; Foundry PoC (DoS).
