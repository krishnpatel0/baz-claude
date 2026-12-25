# oracle_manipulation: detection

Reference material for the `oracle_manipulation` skill, moved out of SKILL.md unchanged.

## Detection (continued)
Real vs false positive:
- Compute the cost: liquidity depth of the pool at the fork block, flash-loan fee, swap fees both ways, price impact needed for the profitable move. If cost > profit at max realistic pool size, it's not Critical; if TWAP window ≥ 30 min on a deep pool, it is multi-block MEV and usually not accepted.
- Check the feed list: a "bad" feed for an asset the protocol never lists, or only an admin can add, is admin-trust.
- Check mitigation elsewhere: a deviation check against a second oracle, a circuit breaker, a per-block borrow cap, or `nonReentrant` on a Curve read.
- Staleness bugs need an event (feed halted, market gap). Argue concretely: Chainlink's heartbeat vs the protocol's accepted age; the min/max answer was hit in a real incident (LUNA, 2022).
