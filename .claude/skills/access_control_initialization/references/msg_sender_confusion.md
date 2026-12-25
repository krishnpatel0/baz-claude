# access_control_initialization: msg sender confusion

Reference material for the `access_control_initialization` skill, moved out of SKILL.md unchanged.

## 5. msg.sender confusion (continued)
### 5.2 `delegatecall` and `multicall`
- `multicall(bytes[])` implemented by `delegatecall(address(this), data[i])`: `msg.sender` is preserved, so access control still works, but **`msg.value` is reused for each sub-call** (pay once, credit N times — the "multicall msg.value" bug, e.g. Opyn 2020, Sushi MISO 2021 batch auction). Look for payable multicall + functions that credit `msg.value`.
- A function guarded by `onlyOwner` called through `multicall` as `delegatecall(this)` keeps the sender; but if `multicall` is implemented with `call` to `this`, `msg.sender` becomes the contract → passes `msg.sender == address(this)` self-checks. Test both.
- User-controlled `delegatecall(target, data)` in a privileged-looking `execute`: if `target` is attacker-chosen the attacker runs code in the contract's storage context (set owner, sweep).
- Contract "wallet" modules and Safe `Fallback` handler: calls through handler have `msg.sender` equal to the Safe; the handler appends the original caller (ERC-2771-like, for Safe: `_msgSender()` from trailing 20 bytes) — same spoof class if the handler is used with arbitrary calldata.
- Flash-loan/swap **callbacks**: `uniswapV3SwapCallback(amount0, amount1, data)` must verify `msg.sender == factory.getPool(token0,token1,fee)` (derived from `data`, not trusting it); `onFlashLoan(initiator, ...)` must check `msg.sender == lender` and `initiator == address(this)`. Missing → anyone triggers `transferFrom(victim, ...)` for any user who has approved the contract.
- Approvals: functions that do `token.transferFrom(from, to, amt)` with attacker-chosen `from` (arbitrary `from` drains every approving user — Sushi RouteProcessor, Dec 2021–2023 router bugs, Furucombo 2021 `delegatecall` handler, Poly). Look for `from` as parameter instead of `msg.sender`.

### 5.3 Cross-contract confusion
- `msg.sender` seen by an inner call is the intermediary contract: routers/aggregators passing user funds acting with their own approvals (Dexible/Furucombo style arbitrary external call with the router's approvals).
- Trusting `tx.origin` for fee-exemption/whitelist: attacker contract gets the benefit if a whitelisted EOA is tricked into calling it. In 2023–24 many bots exploit `tx.origin` auth via proxy contracts.
- `isContract(msg.sender)` in "no-contracts" mints: bypass from constructor; 7702 EOAs now carry code.
