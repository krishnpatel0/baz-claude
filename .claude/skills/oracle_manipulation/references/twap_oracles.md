# oracle_manipulation: twap oracles

Reference material for the `oracle_manipulation` skill, moved out of SKILL.md unchanged.

## TWAP oracles (continued)
- **Uniswap v2 TWAP**: `price0CumulativeLast` must be updated by someone and the consumer must compute `(cumulativeNow - cumulativeThen)/dt`. Bugs: reading `price0CumulativeLast` without `currentCumulativePrices` (stale since last `sync`), not enforcing a min elapsed time, FixedPoint overflow (uint224/ uint32 time wrap is intended).
- **Uniswap v3 `observe`**:
  - Needs `observationCardinality` ≥ window/blocktime; if the pool's cardinality is 1 an attacker can read/overwrite and `observe` reverts with `OLD`. Protocols should call `increaseObservationCardinalityNext` and check.
  - `secondsAgo` array order; `tickCumulatives[1]-tickCumulatives[0]` divided by dt must be rounded toward negative infinity for negative ticks (`if (delta < 0 && delta % dt != 0) tick--`) — the OracleLibrary `consult` does this; copied code often doesn't.
  - Tick is the geometric mean; a TWAP in tick space ≠ TWAP in price space (Jensen). Use `getQuoteAtTick`.
  - The pool can be created by an attacker for any pair and any fee tier: a protocol that picks the pool address from user input or from `factory.getPool` for an arbitrary fee tier can be pointed at a fake pool.
  - A manipulated price is only held for ~1 block in the observation, so check whether the last observation is included (`secondsAgo=0`) — including `slot0` spot or `observe([0])` collapses the TWAP to spot.
- **Time-weighted via a protocol's own history** (e.g. `lastPrice` updated on user actions, push model with `updatePrice()` callable by anyone): attacker updates it at the manipulated instant.
