# vault_share_accounting: invariants fuzzing

Reference material for the `vault_share_accounting` skill, moved out of SKILL.md unchanged.

## Invariants (fuzzing) (continued)
```bash
forge test --match-contract VaultInvariants -vv     # foundry.toml: [invariant] runs=256 depth=200 fail_on_revert=false
echidna . --contract EchidnaVault --config echidna.yaml --test-mode property    # properties: echidna_*() returns bool
medusa fuzz                                        # medusa.json: fuzzing.targetContracts; property_*() returns bool
halmos --function check_ --solver-timeout-assertion 0   # symbolic: prove convertToShares(convertToAssets(s)) <= s
```

Core invariants: (1) `totalAssets ≥ Σ convertToAssets(balances)` (solvency); (2) round-trip never profits: `redeem(deposit(x)) ≤ x`; `deposit(redeem(s)) ≤ s`; (3) `previewX == X` on an unchanged state; (4) price non-decreasing absent loss events; (5) per-user rewards: `Σ earned ≤ funded`; (6) `totalSupply == Σ balanceOf`; (7) donation cannot change another user's `maxWithdraw` by more than 1 wei... Add a `donate` handler action: it's the one most fuzzers forget. The standard property suite `a16z/erc4626-tests` and `crytic/properties` (ERC4626 section) cover (3)/(round-trip) — use if available offline; do not install anything in sandbox.
