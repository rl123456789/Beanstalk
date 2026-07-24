# Beanstalk Security Assessment Findings

**Date:** 2026-07-24  
**Scope:** Beanstalk monorepo (`protocol/`, `projects/ui`, `projects/sdk*`)  
**Constraint:** Read-only assessment — **no production code was modified**.  
**Code version (repo):** protocol ~3.0.1 / whitepaper 2.7.2  

---

## Executive summary

A comprehensive review was performed against the Beanstalk diamond protocol, Farm/Depot/Tractor surfaces, Convert/PipelineConvert paths, oracles, and the app UI/SDK. Automated Foundry unit/fuzz tests largely pass. Hardhat fork tests could not be completed in this environment due to public RPC archive limitations.

**Highest-impact issues found are in the UI convert flows** (incorrect slippage math), not in a clear protocol insolvency bug. Several protocol items are defense-in-depth gaps, intentional design footguns, or previously known BIC/Immunefi themes (especially ETH `refundEth` / Depot reentrancy).

| Priority | Finding | Area | Severity |
|----------|---------|------|----------|
| P0 | Plant+Convert uses `.mul(1 - slippage)` → ~100× too much slippage | UI | **High** |
| P0 | PipelineConvert multi-crate ratio understates LP mins | UI | **High** |
| P1 | PipelineConvert 0x `slippageBps` unit mismatch | UI | Medium |
| P1 | Tractor/clipboard paste index allows selector overwrite | Protocol | High (footgun / operator) |
| P1 | `DepotFacet` lacks reentrancy guards; ETH refund sweeps full balance | Protocol | Medium (partly known) |
| P2 | `pipelineConvert` has no protocol-level `minAmountOut` | Protocol | Medium (user footgun) |
| P2 | SiloDeposit EIP-712 domain hardcoded to Ethereum L1 | SDK | Medium |
| P2 | Foundry Migration tests fail to compile (path casing) | Tests | Medium (CI/devex) |
| P3 | Pause only gates Sunrise; Chainlink ignores `answeredInRound` | Protocol | Low / Info |

---

## Test suite results

### Foundry (`protocol/`)

Environment: Foundry v1.7.1, local deploy fixtures (no mainnet fork required for most suites).

| Result | Count | Notes |
|--------|-------|-------|
| Passed | **175** | Silo, Field, Convert, PipelineConvert, Sun, Invariable, Farm-related unit/fuzz |
| Failed | **2** | `ReseedMigrateL2.t.sol`, `upgrade.t.sol` — require `FORKING_RPC` |
| Compile blockers | **4 files** | Wrong import casing `contracts/Libraries/...` (see Finding T-1) |

Commands used (conceptually):

```bash
# After temporarily moving the 4 broken Migration imports aside:
forge test --no-match-test 'testFork|testDiff'
```

`InvariableTest`: **6/6 passed** (fundsSafu / attack facet negative tests).

### Hardhat (`protocol/`)

Contracts compile successfully (`yarn hardhat compile` → 293 files).

Forked network tests **did not run successfully** against public Arbitrum RPC:

- Unpinned fork: `edr_evm` panic (`Must be present as this is not a pending block`)
- Pinned `BLOCK_NUMBER=18629000`: `missing trie node` (non-archive RPC)

A private archive `FORKING_RPC` (as used in CI `secrets.ANVIL_FORK_URL`) is required to re-run the Hardhat suite.

### SDK

| Suite | Result |
|-------|--------|
| `sdk-core` `TokenValue.test.ts` | **30/30 passed** |

`TokenValue.mul(0.9)` vs `subSlippage(0.1)` behavior was used to confirm the UI slippage bug numerically (see below).

---

## Confirmed findings

### H-1 — Plant+Convert applies ~100× excessive slippage (UI)

**Severity:** High (user funds / MEV sandwich)  
**Confidence:** High  
**Location:** `projects/ui/src/components/Silo/Actions/Convert/index.tsx` (~L516–519)

```typescript
const _minAmountOut = TokenValue.fromBlockchain(
  amountOut.toString(),
  tokenOut.decimals
).mul(1 - slippage);
```

**Bug:** UI slippage is a percent (default `0.1` = **0.1%**).  
`mul(1 - 0.1)` → `mul(0.9)` → **10%** tolerance.

Correct patterns elsewhere:

- `TokenValue.subSlippage(slippage)` → `pct(100 - slippage)` → **0.1%**
- `ConvertFarmStep` / SDK `Convert` use `.pct(100 - slippage)`

**Numeric proof (amount = 1000, UI slippage = 0.1%):**

| Method | minOut | Effective slippage |
|--------|--------|--------------------|
| Buggy `.mul(1 - slippage)` | 900 | **10%** |
| Correct `.subSlippage(slippage)` | 999 | **0.1%** |

**Impact:** Users who Plant+Convert with default settings accept ~100× more MEV/slippage than intended. Path is live in `DefaultConvertFormWrapper` when `FormTxn.PLANT` is selected.

**Recommended fix (not applied):** use `.subSlippage(slippage)` or `.pct(100 - slippage)`.

---

### H-2 — PipelineConvert multi-crate LP mins understated (UI)

**Severity:** High (user funds / sandwich)  
**Confidence:** High  
**Location:** `projects/ui/src/lib/Beanstalk/PipelineConvert/PipelineConvert.ts` (~L111–150)

Each crate already receives its **own** 0x quote for that crate’s non-Bean amount. The code then multiplies `buyAmount` by:

```typescript
const ratio = nonBeanAmountOut.div(denominator); // crate / sum(crates)
const addLiquidityAmountsIn = [beanAmountOut, buyAmount.mul(ratio)];
// ...
amountOut: amountOut.subSlippage(addLiquiditySlippage) // used as wellSync min
```

For **N equal crates**, `ratio ≈ 1/N`, so the add-liquidity / `wellSync` minimum is scaled down by ~N even though the quote was already per-crate.

**Example (2 equal crates):** fair buy = 100 each → buggy scaled buy = 50 each → min LP can be ~50% of fair value before even applying user slippage.

**Impact:** Multi-deposit Pipeline Convert is sandwichable down to artificially low mins. Single-crate (ratio ≈ 1) is largely unaffected by this specific bug.

---

### M-1 — PipelineConvert 0x slippage BPS mismatch (UI)

**Severity:** Medium  
**Confidence:** High  
**Location:**

- `PipelineConvertForm.tsx` (~L133–134): passes `slippage / 100` and raw `slippage`
- `PipelineConvert.ts` `generateSwapQuoteParams` (~L182): `slippageBps: Number(slippage * 100)`

With form slippage `0.1` (%):

- Path A (`slippage/100` = `0.001`) → `slippageBps = 0.1` (invalid / tiny)
- Intended: `10` bps for 0.1%

SDK `ZeroX.slippageToSlippageBps` is the correct converter; this path does not use it. Remove-liquidity mins use exact quotes with **zero** buffer (fail-closed on movement).

---

### H-3 — Tractor / clipboard paste can overwrite function selectors (Protocol)

**Severity:** High (publisher fund loss if blueprint mis-built; operator-trust footgun)  
**Confidence:** High  
**Location:**

- `protocol/contracts/libraries/LibBytes.sol` — `paste32Bytes` / `verifyPasteByteIndex` (~L127–136, L225–228)
- `protocol/contracts/C.sol` — `SLOT_SIZE = 32`
- Off-chain correctly uses `ARGS_START_INDEX = 36` (`protocol/test/hardhat/utils/tractor.js`)

**Mechanism:** `paste32Bytes` does:

```solidity
mstore(add(pasteToData, pasteIndex), mload(add(copyFromData, copyIndex)))
```

For Solidity `bytes memory`, offset `32` is the **first data byte** (after length).  
`verifyPasteByteIndex` only requires `pasteByteIndex >= 32`, so `pasteByteIndex ∈ [32, 35]` writes over the **4-byte selector** (and following bytes) of signed Tractor/`AdvancedFarm` calldata.

Off-chain helpers paste at **36** (after selector). That safety is **not enforced on-chain**.

**Impact:** If a publisher signs `operatorPasteInstrs` with `pasteByteIndex` in `[32,35]`, the operator can change the facet selector and execute arbitrary diamond calls **as the publisher** (`LibTractor._user()`). Destinations are still signed (operator cannot invent paste targets), so this is a Drafter/blueprint-construction footgun with account-takeover severity when mis-set.

**Recommended fix (not applied):** require `pasteByteIndex >= 36` (or `>= 4 + 32` with clear docs matching memory layout).

---

### M-2 — DepotFacet: no reentrancy guard; ETH refund sweeps full balance (Protocol)

**Severity:** Medium  
**Confidence:** High  
**Locations:**

- `protocol/contracts/beanstalk/farm/DepotFacet.sol` — `pipe` / `multiPipe` / `advancedPipe` / `etherPipe` (no `nonReentrant`)
- `protocol/contracts/libraries/Token/LibEth.sol` — `refundEth()` sends `address(this).balance` to `LibTractor._user()`
- `fundsSafu` watches ERC20 entitlements only — **not native ETH**

**Issues:**

1. `DepotFacet` inherits `ReentrancyGuard` but never applies it. Arbitrary Pipeline targets can callback while Farm temporarily clears `reentrantStatus` (`LibFarm._beanstalkCall`).
2. `advancedPipe` / `etherPipe` take a user-supplied `value` and can forward **pre-existing** diamond ETH; then `refundEth()` returns **all** remaining ETH.
3. `pipe` / `multiPipe` are `payable` but neither forward nor refund — `msg.value` can remain on the diamond and be swept later.
4. `tractor` is `payable` without `refundEth`.

**BIC context:** Similar ETH/`refundEth`/Farm reentrancy themes appear in closed Immunefi reports (e.g. #30817, #31676, #25610). BIC historically treated “send ETH directly to Beanstalk” as user error and noted Farm cannot use a normal reentrancy lock. Residual risk remains for **any legitimate leftover ETH** and for defense-in-depth on Depot.

---

### M-3 — `pipelineConvert` has no protocol-level min-out (Protocol)

**Severity:** Medium (user footgun) / Low (protocol solvency)  
**Confidence:** High  
**Location:** `PipelineConvertFacet.pipelineConvert`, `LibPipelineConvert.executePipelineConvert` / `transferTokensFromPipeline`

Output amount = full Pipeline `balanceOf(outputToken)`. Slippage protection exists only if the caller encodes it inside `AdvancedPipeCall`s. Pipeline leftovers of other tokens are claimable by anyone (documented).

Regular Well convert paths expose `minBeans` / `minLP`; this path does not.

---

### M-4 — SiloDeposit EIP-712 domain hardcoded to L1 (SDK)

**Severity:** Medium (if/when deposit permits are used on Arbitrum)  
**Confidence:** High for bug; Medium for current UI exploitability (no UI callers found)  
**Location:** `projects/sdk/src/lib/silo/utils.permit.ts`

```typescript
chainId: 1,
verifyingContract: "0xc1e088fc1323b20bcbee9bd1b9fc9546db5624c5"
// FIXME: switch to provider network after protocol patch
```

Beanstalk is live on Arbitrum; L1 domain makes permits wrong/invalid or dangerous if reused cross-chain.

---

### M-5 — Committed API keys in UI env files

**Severity:** Medium (abuse / quota theft; not wallet key leakage)  
**Confidence:** High  
**Locations:** `projects/ui/.env.production`, `.env.development`, `projects/ui/src/pages/nft.tsx` (Alchemy NFT key), SDK test utils.

Rotate keys and move to deployment secrets / public-only endpoints.

---

### L-1 — Anti-lambda convert can force BDV decrease on another account

**Severity:** Low (intentional griefing)  
**Confidence:** High  
**Location:** `LibLambdaConvert.antiConvert`, `LibConvertData.antiLambdaConvert` (`decreaseBDV = true` always), `ConvertFacet.convert`

Documented: any user may update another account’s deposit BDV. Deposit/stalk remain with the victim (no theft to attacker). Can burn victim stalk if BDV fell. Covered by existing Hardhat tests conceptually.

---

### L-2 — Pause only blocks Sunrise

**Severity:** Informational / operational  
**Confidence:** High  
**Location:** `PauseFacet`; `s.sys.paused` checked in `SeasonFacet` only.

Deposits, withdraws, converts, sow, tractor continue while “paused.”

---

### L-3 — Chainlink: `answeredInRound` ignored

**Severity:** Low–Medium (stale round)  
**Confidence:** High  
**Location:** `LibChainlinkOracle.getPrice` / `getTwap`

Fail-closed on zero / bad timestamp (converts revert “USD Oracle failed”). Residual: incomplete vs Chainlink guidance on `answeredInRound`.

---

### L-4 — Spot convert + flashloan residual risk (mitigated)

**Severity:** Residual Low–Medium  
**Confidence:** High  

Peg math uses spot / lookback 0 (`LibWellConvert`, `LibDeltaB.currentDeltaB`). Mitigations:

- Convert capacity from **capped** pump reserves (`LibArbitrum.blockNumber()` post–EBIP-19)
- Regular convert reverts if `stalkPenaltyBdv != 0`
- `pipelineConvert` burns grown stalk on penalty

Not unbounded extractable value; capacity consumption / edge cases remain.

---

## Already fixed / known (verified not reintroduced)

| Item | Status |
|------|--------|
| EBIP-19 convert capacity `block.number` on Arbitrum | **Fixed** — uses `LibArbitrum.blockNumber()` → `ArbSys.arbBlockNumber()` |
| BIC #34649 BDV round-up on partial withdraw | **Fixed** — `LibTokenSilo` uses `(x-1)/y+1` ceiling removal |
| BIC #36046 wrong Depot Beanstalk address on Arb | Historical deployment issue (confirmed payout) |
| ETH refund / Farm reentrancy class | Repeatedly reported; often closed / “user error” |

---

## Test / tooling defects

### T-1 — Foundry Migration tests do not compile

**Severity:** Medium (CI / regression coverage gap)  
**Files:**

- `test/foundry/Migration/L1Receiver.t.sol`
- `test/foundry/Migration/ReseedContracts.sol`
- `test/foundry/Migration/ReseedFunctionality.t.sol`
- `test/foundry/Migration/ReseedState.t.sol`

Import `contracts/Libraries/LibBytes.sol` but actual path is `contracts/libraries/LibBytes.sol` (Linux case-sensitive FS). **`forge test` fails for the whole suite** until these are fixed or excluded. This assessment temporarily moved the four files aside to run the rest of Foundry; they were restored afterward with **no code changes committed**.

### T-2 — Hardhat Node engine mismatch

Hardhat warns Node v22 is unsupported (docs recommend Node 18). Combined with public RPC limits, fork tests are fragile in this environment.

### T-3 — Mock facet bytecode size

Compile warnings: `MockSeasonFacet` (~44KB) and `MockSiloFacet` (~27KB) exceed Spurious Dragon limit — test-only, but indicates mock surface bloat.

---

## Areas reviewed with no new critical protocol insolvency

- Two-step ownership; `diamondCut` owner-gated
- Silo withdraw/transfer allowances; deposit permits nonce handling
- Tractor EIP-712 auth (signer == publisher); nested farm blocked via `farmingStatus`
- Germination skip on convert (hardened)
- Sunrise minting caps / Well minting fail-closed on oracle/pump errors
- `fundsSafu` / `Invariable` coverage on most asset-moving entrypoints (ERC20)
- Unripe chop accounting (no new issue identified in this pass)

---

## Recommended remediation order (guidance only — not implemented)

1. **UI H-1 / H-2 / M-1:** Fix Plant+Convert slippage; remove erroneous PipelineConvert ratio scaling; align 0x BPS with `ZeroX.slippageToSlippageBps`; add remove-liq slippage buffers.
2. **Protocol H-3:** Enforce `pasteByteIndex >= 36` on-chain for Tractor + clipboard pastes; add Foundry PoC that pastes at 32 and changes selector.
3. **Protocol M-2:** Add `nonReentrant` on Depot entrypoints; refund only unused `msg.value`; don’t allow `value > msg.value` for pipe; optionally track ETH in invariants.
4. **Protocol M-3:** Add optional `minAmountOut` to `pipelineConvert`.
5. **SDK M-4:** Bind SiloDeposit EIP-712 domain to provider `chainId` + live diamond.
6. **Tests T-1:** Fix Migration import casing so `forge test` is green by default.
7. **Secrets M-5:** Rotate committed Alchemy/Graph keys.

---

## Methodology

1. Dependency install (`yarn`, Foundry)
2. Static review of diamond facets: Silo, Field, Convert, PipelineConvert, Season, Farm, Depot, Tractor, Fertilizer, oracles, Unripe
3. Cross-check against public BIC notes / prior Immunefi themes
4. Foundry unit/fuzz/invariant execution
5. Attempted Hardhat fork suite (blocked by archive RPC)
6. UI/SDK static review focused on fund-loss paths (slippage, permits, PipelineConvert)
7. No production code changes; no exploit payloads published beyond analysis suitable for fix prioritization

---

## Disclaimer

This assessment does not guarantee absence of vulnerabilities. Economic / governance / oracle-manipulation risks may require dedicated adversarial simulation and archive-fork PoCs. Items marked as known to BIC may be ineligible for Immunefi rewards per `BUG_BOUNTY.md`.
