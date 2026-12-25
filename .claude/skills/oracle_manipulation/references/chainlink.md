# oracle_manipulation: chainlink

Reference material for the `oracle_manipulation` skill, moved out of SKILL.md unchanged.

## Chainlink (continued)
- **`answeredInRound`**: ignored return values are a classic Slither `unused-return` finding. Low/Medium on its own; real when combined with stale feed argument.
- **Min/max circuit breaker**: the aggregator clamps `answer` to `minAnswer` when the real price falls below it (LUNA 2022, Venus/Blizz). Protocol then values collateral at the clamp price, borrower drains. Needs the asset to actually crash below the clamp, so argue historical precedent and check the current `minAnswer()`; many modern feeds have no clamp set.
- **Decimals**: `decimals()` per feed (USD pairs 8, ETH pairs 18, some 6/10). Mixed: price of asset in ETH × ETH/USD. Hard-coded `1e8` fails on ETH-denominated feeds.
- **Zero/negative** and `int256 → uint256` cast.
- **Feed address validity**: feed set by admin to a deprecated aggregator; proxy `phaseId` changes; `getRoundData` with a user-supplied round.
- **L2 sequencer uptime feed** (Arbitrum, Optimism, Base, Scroll, zkSync…): when the sequencer is down, prices are stale and users can't act; when it restarts, positions get liquidated before borrowers can top up. Required: read the sequencer feed (`answer == 0` means up), `startedAt` nonzero, `block.timestamp - startedAt > GRACE_PERIOD` (≥ 1 h). Missing on an L2 deployment is a standard Medium in Code4rena/Sherlock.
- **Depegged or wrapped assets**: a WBTC/wstETH/USDC position priced by the BTC/ETH/USD feed ignores depeg (USDC Mar 2023, stETH Jun 2022). Only a finding when the protocol claims to handle depeg or lists the asset as stable at $1 hard-coded.
- **Fallback oracle** that silently takes over when Chainlink reverts: an attacker who can make Chainlink revert (not generally possible) or a try/catch that falls back to a manipulable spot oracle. The fallback is the real attack surface.
