---
name: move_contracts
description: "Sui and Aptos Move auditing: capability and object-ownership leaks, public(package) exposure, shared vs owned objects, missing signer checks, type confusion, hot-potato misuse, UpgradeCap; move test PoCs."
---

# Move Contracts (Sui and Aptos)

Move's type system gives resource safety (no copying or dropping a coin by accident), but it does
**not** give authorization or economic correctness. Bugs concentrate in four places: who can obtain
a capability or `&mut`, whether generic type parameters and object IDs are tied to stored config,
arithmetic the VM does not guard (shifts, truncation, rounding), and upgrade/admin handover.
Related: `amm_dex_math` (rounding, invariants), `oracle_manipulation`,
`access_control_initialization` (EVM analogues), `solana_programs` (account-validation mindset).

Real when: funds can be drained, minted, or frozen by an unprivileged caller, or admin power can be
reached by a non-admin. Noise when: the function is `entry`/`public` but only mutates the caller's own
owned object, the "missing" check is enforced by Move's type system (e.g. a hot-potato must be consumed),
or the issue needs the publisher/AdminCap holder to misbehave.

## Where it hides

- AMMs/CLMMs and their math libraries (shared `Pool<A,B>`), lending markets (per-asset config + type), vaults.
- Flash loans / flash swaps using hot-potato receipts; limit-order books; staking and reward farms.
- Oracle update functions, admin/config modules, token issuers (`TreasuryCap`, `Coin<T>` wrappers).
- Library packages the protocol imports (fixed-point/integer math) — a bug there hits every user pool.
- Upgrade paths: `UpgradeCap` custody (Sui), `upgrade_policy`/`resource account` signer caps (Aptos).

## Platform model cheat sheet

| Concept | Sui | Aptos |
|---|---|---|
| State | objects with `UID`; owned, shared, immutable, wrapped | resources stored under accounts (`move_to`/`borrow_global`), objects via `object::` |
| Auth | holding the owned object / a capability object; `ctx.sender()` | `&signer` param, capability resources, `signer::address_of` |
| Ordering | shared objects go through consensus; owned objects fast-path | all txs sequenced |
| Visibility | `public`, `public(package)`, `entry`, private | `public`, `public(friend)` / `friend`, `entry`, private |
| Admin handover | `UpgradeCap`, `AdminCap` transfer | resource-account `SignerCapability`, `ConstructorRef` / `ExtendRef` |
| Tests | `sui move test` (`test_scenario`) | `aptos move test` (`#[test(...)] signer args`) |

## Detection

Read every `public` and `entry` function and ask: *what can a hostile module or caller do with this?*
On Sui anyone can publish a module and call any `public` function with any objects it can name;
only `public(package)` or private is internal.

### Code smells (grep / semgrep-style cues)

```
rg -n "public fun .*&mut" sources/        # exposed &mut to inner state
rg -n "public fun .*Cap\b|-> .*Cap" sources/   # functions returning capabilities
rg -n "<<|>>" sources/                    # shifts do NOT abort on overflow
rg -n "public entry fun|entry fun" sources/   # entry vs public: composability / auth surface
rg -n "friend |public\(friend\)|public\(package\)" sources/
rg -n "type_name::|TypeInfo|type_of<" sources/  # are generic types actually checked?
rg -n "share_object|public_share_object|transfer::public_transfer" sources/
rg -n "UpgradeCap|upgrade::|make_immutable|SignerCapability|ConstructorRef|ExtendRef" sources/
rg -n "T: drop|: drop>" sources/          # loose witness bounds
rg -n "dynamic_field|dynamic_object_field|table::|bag::" sources/
rg -n "as u64|as u128|as u8" sources/     # truncating casts abort in Move; check intent
```

### Signal -> meaning

| Signal | Meaning |
|---|---|
| `public fun x(v: &mut Vault): &mut Account` | any module can mutate the account; drain/edit (Aftermath-style) |
| `public fun mint_cap(..): TreasuryCap/AdminCap` or cap stored in a shared object | capability leak: anyone reaches admin |
| Generic `<T>` function with no `type_name::get<T>() == config.coin_type` and no ID binding | type/config confusion: wrong pool, wrong asset index |
| Receipt struct with no abilities but consumer discards its `pool_id`/`order_id` field | hot potato forces *a* repay, not *the right* repay |
| Admin check inside one `if` branch, or sibling fn (`update`) lacks the check `insert` has | role drift from copy-paste |
| `x << n` or `x >> n` on `u128/u256` with hand-written overflow guard | shifts truncate silently; guard must be exact |
| `*left = *limit` vs `left = limit` destructuring `&mut` struct | reference rebinding; write lands in the wrong field |
| `assert!` missing in an oracle/price update `public fun` | anyone sets the price |
| `&signer` accepted but not compared to resource owner (Aptos) | signer proves *a* signature, not ownership |
| Single-step transfer of `UpgradeCap`/admin | typo or wrong address freezes upgrades/admin forever |
| `public(package)` helper but `entry`/`public` wrapper unchecked | visibility mistakes expose the helper |
| Loop over a global `vector`/`Table` keyed by user count | gas-bomb DoS (Aptos: unbounded execution) |
| Test-only module (`#[test_only]`) left as friend | only matters if it compiles into the published package |

### Invariants to check

- Every `Coin<T>` / `Balance<T>` entering a pool matches the pool's `T`; every config lookup is keyed by `T`, never by a caller-supplied index.
- Every receipt (hot potato) carries the ID of what it came from and the consumer asserts it.
- Only the intended modules/addresses can obtain `&mut` to accounting state.
- Share-price / liquidity math is monotone and rounds against the user; no path mints value without a matching deposit.
- Admin power can only change through an auditable, two-step handover.

### Real vs false positive

- **Admin-only**: a function guarded by `&AdminCap` where the cap is held by the team is out of scope unless the cap itself leaks.
- **Aborts are safe**: Move aborts on `+ - *` overflow and on division by zero; a user-triggerable abort is a DoS only when it blocks *other* users' funds (liquidation, withdraw), not just the caller.
- **Unreachable**: `public(package)` and private functions are not callable externally; confirm visibility, not just the name.
- **Mitigated elsewhere**: check wrappers, `friend` modules, and whether another module validates the same invariant.

## Exploitation

### 1. Capability and `&mut` leaks

```move
// VULNERABLE (Sui): any module can call this and rewrite balances
public fun account_mut(vault: &mut Vault): &mut Account { &mut vault.account }

// FIXED: internal only, or gated by a capability
public(package) fun account_mut(vault: &mut Vault): &mut Account { &mut vault.account }
public fun set_fee(_: &AdminCap, vault: &mut Vault, fee: u64) { vault.fee = fee; }
```

Attack: publish a module that takes the shared `Vault`, calls the leaked getter, and withdraws. Also look for
caps returned from `public` constructors, `T: drop` witness bounds (`Cap<T>` mintable from your own type),
caps embedded in shared objects, and on Aptos a stored or returned `ConstructorRef` (root over the object).

### 2. Type and config confusion

```move
// VULNERABLE: asset index supplied by caller; T and index are never tied
public fun withdraw<T>(pool: &mut Pool<T>, storage: &mut Storage, asset: u8, amt: u64, ctx: &mut TxContext) { .. }

// FIXED: derive from the type, or assert the binding
assert!(type_name::get<T>() == config.coin_type, EWrongType);
assert!(object::id(pool) == position.pool_id, EWrongPool);
```

Attack: deposit a worthless `Coin<Junk>` into the generic path, or pair a BTC pool with a USDC asset index, then withdraw the
valuable asset. Move proves `Pool<T>` holds `T`; it does not prove the *other* argument corresponds to `T`.
Aptos form: a generic `cancel_order<BaseCoin>` that never compares `BaseCoin` to the type stored on the `Order`.
Also check order of operations: validate type **before** irreversible state changes (popping an order, burning).

## Variants and edge cases

- Sui Move 2024 edition: `public(package)` replaces `friend`; `mut` keyword and method syntax change reading, not semantics.
- Move compiler versions differ in overflow-check behavior only for shifts; verify on the deployed toolchain.
- `entry` functions cannot return values to other modules in some versions; composability bugs arise when logic is split `entry`/`public`.
- Coin/`Balance` `split` aborts on insufficient balance; `Coin::zero` and `destroy_zero` paths need explicit handling.
- Time: `clock::timestamp_ms` (Sui), `timestamp::now_seconds` (Aptos); units differ, and mixing them is a classic cooldown bug.
- Randomness: Sui `random` and Aptos on-chain randomness require the "no abort after read" discipline (`public(friend)` / `#[randomness]`); test-and-abort on a reveal is an exploit.

## Tooling in the sandbox

The Move CLIs are **not installed**. Install the one you need:

```bash
curl -sSfL https://raw.githubusercontent.com/MystenLabs/suiup/main/install.sh | sh && suiup install sui   # Sui
curl -fsSL https://aptos.dev/scripts/install_cli.py | python3                                             # Aptos
```

```bash
sui move build && sui move test                       # Sui
sui move test --filter test_flash_loan_repay_wrong_pool
aptos move compile --named-addresses protocol=default
aptos move test --named-addresses protocol=0xcafe
aptos move prove --named-addresses protocol=0xcafe     # Move Prover (needs boogie + z3)
```

Without the CLIs, audit statically: `rg` cues above, read `Move.toml` for dependency pins (git revs of math libs),
diff vendored libraries against upstream (`integer-mate`, `move-stdlib`), and record the missing-tool limitation in the finding.

### Local test harness (equivalent of the Foundry PoC)

Sui `test_scenario` PoC skeleton: attacker module publishes in a test and calls the leaked function.

```move
#[test_only]
module attacker::poc {
    use sui::test_scenario as ts;
    use protocol::pool::{Self, Pool};
    #[test]
    fun drain_via_account_mut() {
        let attacker = @0xBAD;
        let mut sc = ts::begin(@0xA11CE);
        pool::init_for_testing(sc.ctx());            // provided by #[test_only] fn in the target
        sc.next_tx(attacker);
        let mut p = sc.take_shared<Pool<SUI>>();
        let acct = pool::account_mut(&mut p);        // leaked &mut: this is the bug
        acct.balance = 0; /* or withdraw */
        assert!(p.total_value() == 0, 0);
        ts::return_shared(p);
        sc.end();
    }
}
```

Aptos: `#[test(admin = @protocol, attacker = @0xBAD)] fun poc(admin: &signer, attacker: &signer)`, set the timestamp with
`timestamp::set_time_has_started_for_testing`, create coins with `coin::create_coin_conversion_map` / test mint caps, and assert balances afterwards.
Never publish or call against live Sui/Aptos mainnet; PoCs run only in the local test VM or localnet (`sui start`, `aptos node run-localnet`).

## Proof standard and triage

- Show the exploit **test** that passes on the vulnerable version and fails on the patch, with before/after balances.
- Immunefi/Sherlock/C4 treat attacker-controlled funds loss/mint as Critical/High; permanent freeze Critical/High on Immunefi; griefing/DoS needing self-harm is Low/Medium.
- Common invalid reasons: admin/cap holder trust, test-only code, requires user mistake, library already patched/known (check `Move.toml` pins and repo issues), out-of-scope module (Typus' oracle module was outside audit scope — scope matters for payout too).
- Quote the exact package/module/function and the commit or on-chain package ID audited.

## Tells from real findings

- Cetus (Sui), May 2025, ~$223M: `checked_shlw` in `integer-mate` used a wrong overflow threshold so a left shift wrapped silently and add-liquidity credited huge liquidity for tiny deposits; validators froze ~$162M. Trick: check every hand-rolled shift guard at the exact 2^k boundary. (Incident: Cetus, 2025-05-22, ~$223M; Dedaub/SlowMist/Cyfrin analyses)
- Cetus Limit Order flash-loan receipt: receipt's `order_id` destructured into `_`, so an attacker repays a victim's loan into their own order. Trick: always assert receipt ID == object being repaid. (OpenZeppelin, "Critical Bug Patterns in Sui Move")
- Navi Protocol: a BTC pool could be paired with a USDC asset index in `withdraw`; Kuna Labs `liquidate_col_y` accepted a `SupplyPool` different from the one the position was opened against. Trick: derive index from `type_name::get<T>()`; store `pool_id` in positions. (OpenZeppelin, "Critical Bug Patterns in Sui Move")
- Aftermath MarketMaker: `public fun account_mut(vault: &mut Vault): &mut Account` let anyone drain collateral; SuiFrens `suifren_update_last_epoch_mixed` was `public`, letting anyone reset a cooldown. Trick: grep `public fun .*&mut` and `public fun set_`. (OpenZeppelin, "Critical Bug Patterns in Sui Move")
- Lombard Finance: `left = limit` rebinding a reference instead of `*left = *limit` left the minting budget orphaned at 0 and minting permanently broken; compiles and runs. Trick: review reference assignment on destructured `&mut` structs. (OpenZeppelin, "Critical Bug Patterns in Sui Move")
- Typus Finance (Sui), Oct 2025, ~$3.44M: the authority check in public oracle update `update_v2` never aborted (missing `assert!`; one analysis says it used a boolean-returning check), so anyone could set the price, reportedly to near zero, then swap against it; the contract was reported as unaudited. Trick: enumerate all `public` functions in the whole package, including unaudited modules. (Incident: Typus Finance, Oct 2025, ~$3.44M; HackenProof, "Move Smart Contract Access Control")
- Nemo Protocol (Sui), Sept 2025, ~$2.6M: an internal flash-loan function accidentally became public in unaudited code deployed via single-key upgrade; used to manipulate the SY/PT pool and mint. Trick: diff audited vs deployed bytecode/source and check visibility. (Incident: Nemo Protocol, 2025-09-07/08, ~$2.6M; The Block, Cointelegraph)
- Thala Labs (Aptos), Nov 2024, ~$25.5M: v1 farming contract failed to validate that a requested stake withdrawal was <= the staked amount; funds returned for a $300k bounty. Trick: review legacy/v1 contracts still holding funds, not just the current version. (Incident: Thala Labs, 2024-11-15, ~$25.5M; Halborn explained)
- Matrixdock XAUm (Sui, Zellic audit): a revoke function used an operator-level check after copy-paste from a sibling; `UpgradeCap` transferred in one step so a typo could burn upgrade power. Trick: compare sibling functions' checks side by side. (HackenProof, "Move Smart Contract Access Control", citing Zellic)
- Aptos DonkeySwap-style example: generic `cancel_order` never compared its type parameter to the stored order's type, and `OrderStore` as one global vector enabled gas-bomb DoS. Trick: every generic function needs a stored-type check; avoid global growing vectors. (Zellic, "Top 10 Aptos Move Bugs", illustrative example rather than a named live protocol)

## Reference files

Longer material moved out of this file word for word. Load one when you need it, e.g. `references/exploitation.md`:

- `references/exploitation.md` — the rest of "Exploitation": 3. Hot-potato receipts and flash loans; 4. Arithmetic: shifts, precision, truncation; 5. Access control: `&signer` and ownership (Aptos), `ctx.sen; 6. Shared vs owned objects; 7. Upgrade policies and admin handover; 8. Dynamic fields, tables, unbounded growth; 9. Aptos-specific; Escalation.
