# upgradeable_proxies: tells from real findings

Reference material for the `upgradeable_proxies` skill, moved out of SKILL.md unchanged.

## Tells from real findings (continued)
- Audius: proxy admin kept in slot 0 collided with OZ `Initializable` flags so the governance `initialize` could be re-called; attacker took governance and moved ~18.5M AUDIO (Incident: Audius, 2022-07-23, ~$6M).
- Tornado Cash governance: attacker got a proposal approved whose contract was `CREATE2` + `selfdestruct` capable, then replaced code at the same address with malicious logic granting 1.2M votes (Incident: Tornado Cash governance, May 2023, ~$1M) — metamorphic trust break; post-EIP-6780 this requires same-tx creation.
- Parity multisig library: an unprotected initializer on the shared wallet library let a user take ownership and `selfdestruct` the library, freezing ~$150M in dependent wallets (Incident: Parity, 2017-11-06) — the original "don't leave the implementation unprotected / don't allow selfdestruct in delegatecall target".
- Nomad bridge: upgrade initialized the trusted root to `0x00`, so any unproven message validated (Incident: Nomad, 2022-08-01, ~$190M) — an upgrade-time initialization value that changes a security default.
- Compound-style `Unitroller` admin/implementation in plain slots 0/1: a Comptroller implementation variable at the same slot as `admin`/`pendingImplementation` collides if layout not preserved — a plausible pattern in Compound forks (not tied to a specific report I read); check `slither-check-upgradeability` output on any Compound/cToken fork.
