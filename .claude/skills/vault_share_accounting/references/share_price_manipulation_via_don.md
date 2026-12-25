# vault_share_accounting: share price manipulation via don

Reference material for the `vault_share_accounting` skill, moved out of SKILL.md unchanged.

## Share price manipulation via donation and withdrawal queues (continued)
- **Withdrawal queue / epoch accounting**: (i) `requestWithdraw` locks shares but price keeps moving: slashed/lossy periods — requester should bear loss; check `claimWithdraw` pays at request-time price (free put option) or claim-time price; (ii) queue entries not decremented from `totalAssets` → price distorted; (iii) first-in-first-out vs share price: users exit before a known loss is reported (`reportLoss` front-run) — check for withdrawal delay and loss socialisation; (iv) fulfilment via `transfer` to a contract that reverts blocks the queue (DoS on head of queue); (v) fee shares minted on claim vs on request.
- **Share transfer during pending state**: NFT or share token transferable while locked; accounting checks `msg.sender` instead of owner.
- **Strategy accounting**: `totalAssets = idle + sum(strategy.estimatedTotalAssets())` — if a strategy reports an unrealised mark-to-market the attacker can move (LP value, oracle), the vault inherits that manipulation (see `oracle_manipulation`).
- **Deposit/withdraw in the same tx**: sandwich around a `harvest` that raises price; fix with deposit lock/fee/withdraw delay or profit streaming.
