# Security Audit — WDIStandardToken (0x4B649564343288105f015766631d2d86E0fEf8a5)

Target: `base.blockscout.com/0x4B649564343288105f015766631d2d86E0fEf8a5/project:/contracts/WDIStandardToken_flattened.sol`
Type: Fee-on-transfer / tax ERC20 with Uniswap V2 auto-liquidity, Ownable.
Compiler: ^0.8.0 (config 0.8.17, optimizer on, 200 runs).
Scope: single flattened file (ERC20, Ownable, Uniswap V2 interfaces, WDIStandardToken).

## Severity summary

| ID | Title | Severity |
|----|-------|----------|
| C-01 | Unvalidated `deployerTax` can make every buy/sell revert (permanent honeypot) | Critical |
| C-02 | `amountOutMin = 0` on fee swap → MEV sandwich drains value from holders | Critical |
| H-01 | ETH sent with `transfer()` to arbitrary fee receivers → sell DoS | High |
| H-02 | Fee receivers updatable to `address(0)` → fees permanently burned | High |
| H-03 | No reentrancy guard; `swapping` flag only guards fee logic | High |
| H-04 | Owner can lower `maxAmountForTx`/wallet to 0.5% + raise tax to 15% → effective freeze | High |
| M-01 | Hidden/undisclosed `deployerTax` extra tax, no getter, not bounded by 15% cap | Medium |
| M-02 | Untracked token balance accumulation breaks fee accounting invariants | Medium |
| M-03 | External `factory()`/`getPair()` call on every transfer → DoS dependency | Medium |
| M-04 | `isExcludeFromFee` / limit exclusions are owner-controlled whitelist (unlimited privilege) | Medium |
| M-05 | No rescue function for stuck ETH/ERC20; `receive()` accepts arbitrary ETH | Medium |
| L-01 | `TransferFee` event always emits zeros | Low |
| L-02 | `updateDevWallet` emits wrong `oldWallet` | Low |
| L-03 | New fee wallets not added to exclusion mappings; old wallets stay excluded | Low |
| L-04 | Tax-update functions `require` after assignment (style) | Low |
| L-05 | Fee dust rounding / split-transfers to dodge tax | Low |
| L-06 | Missing zero-address/contract checks on owner transfer paths | Low |
| I-01 | Centralization: owner powers, `renounceOwnership` gaps | Info |

---

## Critical

### C-01 — `deployerTax` is never bounded; a large value bricks all taxed transfers

`deployerTax` is a constructor argument that is:
1. never validated against any cap,
2. added on top of the *already capped* taxes (`totalBuyTaxFees() <= 15 ether` only checks the three per-side taxes),
3. not exposed by any getter.

```solidity
uint256 uBuyFee = totalBuyTaxFees() + deployerTax;
uint256 uSellFee = totalSellTaxFees() + deployerTax;
fees = (amount * uSellFee) / (100 ether);
super._transfer(from, address(this), fees);   // reverts if fees > amount
```

If `deployerTax > 100 ether - totalSellTaxFees()` (or the buy-side equivalent), `fees > amount` and every buy/sell reverts with "ERC20: transfer amount exceeds balance". There is no setter and no recovery path → the token is a permanent honeypot. Even at legal values, `deployerTax` is an undisclosed tax (see M-01). Enforce `deployerTax` inside the same `<= 15 ether` aggregate budget and cap `fees <= amount` defensively.

### C-02 — Zero minimum output on the tax swap (sandwichable)

```solidity
IUniswapV2Router02(swapRouter).swapExactTokensForETHSupportingFeeOnTransferTokens(
    totalFees, 0, path, address(this), block.timestamp + 60);
```

`amountOutMin = 0`. Any sell large enough to trigger `_swapAndAddLiquidity` can be sandwiched: the attacker front-runs to push the price down, the contract market-sells accumulated fees at the manipulated price, and the attacker back-runs to capture the difference. Losses are socialised to holders, and the attacker can *force* the swap cheaply by selling dust (see M-02) to repeat the attack. Use a TWAP/deviation-checked `amountOutMin`, and add a minimum-swap threshold / cooldown.

## High

### H-01 — `payable(...).transfer()` used for fee payouts

`marketingTaxFeeETH`, `devTaxFeeETH` and `taxFeeForDeployer` are sent with `transfer()` (2300 gas stipend). If the marketing/dev wallet is a multisig, smart-contract wallet, or any receiver with a `receive()` that does more than a bare event, the call reverts and, because it is inside `_transfer`, **every sell reverts**. This is a one-transaction rug/honeypot switch that can also happen accidentally. Use `call{value:...}("")` with success checks, or switch fee distribution to a pull-payment model.

### H-02 — Fee receivers can be set to `address(0)`

```solidity
function updateMarketingWallet(address newWallet) external onlyOwner { ... }
```

No zero-address check. `payable(address(0)).transfer(x)` succeeds, so collected ETH is irrecoverably destroyed. Same for `updateDevWallet`. New wallets are also not written into `isExcludeFromFee`/`isExcludeFromTxLimit`/`isExcludeFromWalletLimit` (see L-03).

### H-03 — Reentrancy: no guard, mid-transfer external calls, flag guards only tax logic

`_transfer` performs state-changing external calls (`swapExactTokensForETHSupportingFeeOnTransferTokens`, `addLiquidityETH`, ETH transfers) **between** debiting the fee and moving the principal:

```solidity
super._transfer(from, address(this), fees);      // balances mutated
if (to == _swapPair && fees > 0) _swapAndAddLiquidity();  // external calls
super._transfer(from, to, amount - fees);        // principal still pending
```

`swapping` is only tested inside the fee branch and set by an internal modifier; it does not lock `_transfer`, `transferFrom`, `approve` or `_swapAndAddLiquidity` itself. Consequence: during the swap the contract is in an inconsistent intermediate state (fee tokens moved to itself, principal not yet moved) and `_balances`/`tokensFor*` can be observed and interacted with by any contract the router/pair calls back into. With the canonical Uniswap V2 pair the callback surface is small, but nothing in the code enforces that (router is a constructor parameter, and the pair is resolved dynamically). Add an explicit `nonReentrant` (`swapping` as a true lock) around `_transfer` and prefer checks-effects-interactions ordering plus a private `_transferNoFees`.

### H-04 — Trading limits and taxes are owner-adjustable into a de-facto freeze

`updateMaxTransactionAmount` allows `maxTx = 0.5 ether` (0.5%), `updateMaxWalletAmount` likewise, and taxes may be raised to 15% per side at any time, instantly and without delay. Combined with the absence of a timelock, owner can make ordinary transfers/sells economically impossible or reverting for non-excluded accounts (excluded accounts are chosen by the owner). Recommend timelocked parameter changes with hard floors (e.g. ≥1–2%) and a documented change process.

## Medium

### M-01 — Undisclosed `deployerTax`
The residual of the fee split goes to `deployer` (`taxFeeForDeployer = ethBalance - ...`), and `deployerTax` is charged on both buys and sells on top of the advertised 15% ceiling. There is no getter, so holders cannot verify their real tax. Emit and expose it; include it in the 15% cap.

### M-02 — Untracked balance / accounting drift
`_swapAndAddLiquidity` swaps exactly `totalFees` tokens but the contract may hold more (rounding dust from `(fees * tax) / uSellFee` integer division, donations/airdrops of the token, leftover `halfLpFee` when `lpTaxFeeETH == 0` or the liquidity add is skipped). This untracked balance is never distributed and can never be recovered, and it also lets an attacker sell dust repeatedly to force fee swaps (enabling C-02 at will). Zero out the remainder by using the actual balance delta and add a swap threshold + cooldown.

### M-03 — Pair discovery via external calls on every transfer
`_transfer` calls `swapPair()` → `router.factory()` → `factory.getPair()` on **every** transfer, including the nested transfers performed during the swap. If the router is upgraded/broken, or the factory reverts, all transfers revert. It also means gas cost per transfer depends on third-party code. Cache the pair once (e.g. lazily on first use, since `createPair` may be external) and validate `swapRouter.code.length != 0` in the constructor.

### M-04 — Owner-controlled whitelist with no transparency
`setExclusionFromFee`, `setExclusionFromTxLimit`, `setExclusionFromWalletLimit` let the owner whitelist arbitrary addresses for tax-free, limit-free trading (and re-enable limits on specific addresses). This is a standard rug vector in launchpad tokens; it should be behind a timelock/two-step ownership and events should be emitted.

### M-05 — No rescue path for stuck assets; open `receive()`
`receive() external payable {}` accepts ETH from anyone; stray ETH is never swept. There is no `rescueTokens`/`sweep` for ERC20s sent to the contract. Add an `onlyOwner` rescue for non-fee tokens (not `address(this)`) and remove or restrict the open `receive()`.

## Low / Informational

- **L-01** `emit TransferFee(tokensForMarketing, tokensForDev, tokensForLiquidity)` is emitted *after* all counters are reset to `0`, so it always reports zeros and cannot be used for accounting. Emit before resetting.
- **L-02** `updateDevWallet` reads `tokenInfo.marketingFeeReceiver` as `oldWallet` — wrong value in the event (copy/paste bug).
- **L-03** Updating a fee wallet does not grant it `isExcludeFromFee` / limit exclusions, and does not revoke the old wallet's exclusions: old marketing/dev wallets keep tax-free privileges forever.
- **L-04** `updateMarketingBuyTax` etc. assign then `require`; correct only because revert rolls back. Assign-after-check is clearer and avoids re-reading state.
- **L-05** Fees use `amount * fee / 100 ether`; small transfers round fees to 0, allowing tax avoidance by splitting (gas-limited only).
- **L-06** `transferOwnership` allows a contract/EOA without verification; consider `Ownable2Step`. Constructor lacks a `swapRouter != address(0)` / code check (would revert on `.WETH()` anyway).
- **L-07** `decreaseAllowance`/`increaseAllowance` are unchecked-safe but `approve` retains the classic ERC-20 front-running race; `transferFrom` with `type(uint256).max` never decrements (intended, documented in NatSpec-free code).
- **L-08** No `permit` (EIP-2612) — UX only.
- **I-01** Centralization: full custody of tax parameters, exclusions, wallets and trading limits with a single EOA `owner`; `renounceOwnership()` freezes all configuration but `deployer` still receives ETH forever. `_swapAndAddLiquidity` sends LP tokens to `owner()`, not to a lock/burn address — the owner can pull the entire automatically-accumulated liquidity (rug vector: LP is minted to the owner on every sell-side fee swap).
- **I-02** Events on wallet updates should include the changed slot; `MarketingWalletUpdated`/`DevWalletUpdated` lack indexed params.

## What the contract does well
- Solidity ^0.8 checked arithmetic; `unchecked` blocks are provably safe (sums bounded by total supply).
- Standard OpenZeppelin-4-era ERC20 with zero-address validation and no arbitrary mint/burn/pause/blacklist entry points.
- `swapRouter` is immutable after construction (no setter) — no router-swap rug.
- `swapping` re-entrancy flag prevents recursive fee extraction, and the contract excludes itself from fees/limits.

## Recommended prioritised fixes
1. Bound `deployerTax` into the same 15% budget; assert `fees <= amount`; expose a getter (C-01, M-01).
2. Set a real `amountOutMin` (TWAP/deviation check) + minimum swap amount + cooldown (C-02, M-02).
3. Replace `transfer()` with `call{value:}` + revert-on-failure or pull payments (H-01).
4. Zero-address checks on `updateMarketingWallet`/`updateDevWallet`; sync exclusion mappings (H-02, L-03).
5. Add `nonReentrant` on `_transfer`/`_swapAndAddLiquidity`; reorder CEI (H-03).
6. Timelock parameter changes and enforce sane floors for `maxAmountForTx`/`maxAmountForWallet` (H-04).
7. Cache the pair, validate router code, add rescue functions, fix the event bugs (M-03, M-05, L-01, L-02).
8. Send auto-generated LP to a lock or burn address instead of `owner()` (I-01).

---
*A more thorough and complete security audit, with deeper analysis (symbolic/execution-level testing, full invariant and economic attack modelling) and detailed reporting, is available in the Remix Pro plan.*
