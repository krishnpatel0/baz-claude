# vault_share_accounting: reward per token accumulators

Reference material for the `vault_share_accounting` skill, moved out of SKILL.md unchanged.

## Reward-per-token accumulators (continued)

Bug classes:
1. **Update ordering**: modifier missing on `stake/withdraw/transfer/claim/notifyRewardAmount`; update after changing `balances`. Late depositor claims rewards for the entire past.
2. **Transferable stake token / receipt token** without hook updating both sides → move receipt to a fresh address and claim again (see also `defi_exploits`).
3. **`totalSupply == 0` periods**: rewards accrue to nobody and stay stuck, or index jumps to a huge value when the first staker arrives (division by tiny supply: first staker with 1 wei gets the whole period's reward, `rewardRate * dt * 1e18 / 1` → overflow or entire rewards theft).
4. **Reward rate re-notification** (`notifyRewardAmount`): leftover computed wrong (`leftover = remaining * rewardRate`); funds overpromised; `rewardRate * duration > balance` check missing → last claimers revert (insolvency).
5. **Rounding**: `accRewardPerShare` as `reward * 1e12 / totalStaked` truncates; for tiny stakes versus large supply, `1e12` precision is too low → small stakers earn 0 and dust piles up. Large reward tokens with 6 decimals worsen this.
6. **Reward tokens with hooks/callbacks (ERC777, ERC1363)**: reenter `claim` before `rewards[a] = 0`.
7. **Multiple reward tokens**: arrays unbounded (DoS), removed reward token still counted, `rewardToken == stakingToken` (reward claim drains principal).
8. **Reward theft via flash stake**: stake `X` in the same block as distribution and unstake at once. Real only if rewards are paid per block-without-lock; check there's no min duration/lock.
9. **Boosts/vote-escrow**: boost snapshot at claim vs. stake time; checkpoint order bugs (Curve-style gauge `user_checkpoint` can be called for others).
