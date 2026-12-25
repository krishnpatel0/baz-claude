# reentrancy: reentrancy shapes

Reference material for the `reentrancy` skill, moved out of SKILL.md unchanged.

## 2. Reentrancy shapes (continued)
### 2.4 Read-only reentrancy
The vulnerable function is a `view` that an **integrator** trusts, and it is read while its own contract is
mid-update. The victim contract may itself be perfectly guarded; it is the *consumer* that is broken.

- Curve: `remove_liquidity` sends ETH (raw call) after updating pool balances but **before** burning LP tokens.
  In the callback `get_virtual_price()` = `D / totalSupply` is read with `D` already reduced and `totalSupply` not,
  so it is deflated (and for other orderings, inflated). A lender valuing LP collateral with it can be
  made to over-borrow or to liquidate healthy positions. Affects any pool that moves native ETH or an ERC777/callback
  token (stETH/ETH, ankrETH, etc.).
- Balancer v2: `exitPool` with ETH — BPT is burned before the Vault updates balances, so `getRate()` /
  `getPoolTokens()` read in the callback gives an **inflated** BPT price. Fix in Balancer: `VaultReentrancyLib.ensureNotInVaultContext(vault)` (calls a Vault function that reverts if the Vault is locked).
- Generic: any `view` function computed from two or more state variables that are updated non-atomically across an external call (`pricePerShare`, `exchangeRate`, `getReserves` before `_update`, `totalAssets`, `getVirtualPrice`, `collateralValue`).

Consumers at risk: lending markets, vaults, stablecoin minters, wrapper/LP oracles, staking pools that price LP tokens — anything that `staticcall`s a pool's view during its own transaction logic.

### 2.5 Callback-driven (ERC721/1155/777, hooks)
- `_safeMint(to, id)` in a mint function: the callback runs before the mint function finishes (e.g. before `minted[msg.sender]++`, supply cap check, or payment accounting) → mint past the cap, bypass per-wallet limit, or claim twice.
- ERC721 `safeTransferFrom` inside `claim`/`stake`/`liquidate`/`auction settle`: callback before the NFT/state is marked claimed.
- ERC1155 batch mints: `onERC1155BatchReceived` sees partial batch state.
- ERC777: `tokensToSend` runs *before* the balance decrement — a deposit that does `token.transferFrom(user, this, amt)` then credits shares can be re-entered with the contract's balance not yet increased (sBTC/imBTC Uniswap V1 and Lendf.me).
- Flash-loan callbacks: in the callback the attacker holds the pool's liquidity but the loan is not yet repaid. Any function that reads pool balance vs. accounting (`balanceOf(this)` as truth) is manipulable here (see 2.6).
- Uniswap v4: the hook address is part of the pool key and is chosen by whoever creates the pool; a protocol that integrates with *arbitrary* v4 pools treats hook callbacks as untrusted. Hooks run inside the `PoolManager.unlock` context; flash accounting means balances are settled at the end, so read-before-settle assumptions break.

### 2.6 Balance-based accounting + reentry
Vaults that compute received amount as `balanceOf(this)` after − before, or `shares = assets * supply / balanceOf(this)`, can be inflated via a reentrant `donate`/deposit in the middle of another user-triggered operation (also donation attacks, see `defi_exploits`).
