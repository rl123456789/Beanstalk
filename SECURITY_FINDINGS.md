# Beanstalk Security & Test Findings Report

**Date:** 2026-07-24  
**Code version:** 3.0.1 (repo `master` @ `535cdb2f8`)  
**Scope:** Protocol smart contracts (`protocol/contracts/**`), Foundry/Hardhat test suites, SDK unit tests, and repository secret hygiene  
**Constraint:** Read-only analysis — **no protocol code was modified**

---

## Executive Summary

A comprehensive test run plus adversarial review of Beanstalk (EIP-2535 Diamond on Arbitrum) identified **one High-severity live accounting bug** in Flood / Season-of-Plenty proceeds, **two Low-severity live issues**, and several **Informational / operational** findings.

| ID | Severity | Live? | Finding |
|----|----------|:-----:|---------|
| **F-01** | **High** | Yes | Flood plenty over-allocation via germinating roots (`LibFlood.balanceOfPlenty`) |
| **F-02** | Low | Yes | Convert-capacity “used” double-counted (`LibConvert.applyStalkPenalty`) |
| **F-03** | Low | Yes | No Arbitrum sequencer-uptime check on Chainlink feeds (`LibChainlinkOracle`) |
| **F-04** | Medium (ops) | Yes | API keys committed in UI env files |
| **F-05** | Informational | Yes | Enroot mints BDV-delta as active stalk without germination (by design / dust risk) |
| **F-06** | Informational | N/A | Test infrastructure: Migration suite fails to compile; fork tests need RPC |
| **F-07** | Informational | N/A | System-wide invariant fuzzing is deprecated and coverage is deposit/withdraw only |

**Bottom line:** F-01 is a confirmed, PoC-backed theft/redistribution of Flood (SOP) WETH/wstETH from legitimate rain-root holders. Existing Flood tests assert `rainRoots == 0` for the attacker scenario but never assert `balanceOfPlenty == 0`, so the suite currently **passes while the bug remains**.

---

## Test Suite Results

### Foundry (`protocol/`)

Command (representative):

```bash
cd protocol
forge test --skip "test/foundry/Migration/*" --skip "test/foundry/upgrade.t.sol" --skip "test/foundry/invariantTesting/*" --summary
```

| Result | Count |
|--------|------:|
| Passed | **174** |
| Failed | 0 (with Migration + fork suite excluded) |
| Suites covered | Invariable, Convert, Farm, AdvancedFarm, PipelineConvert, Field, Marketplace/Listing, Oracle, Silo, Whitelist, Cases, Flood, Gauge, Germination, Sun, Sunrise |

Notable suite: **FloodTest — 26/26 passed**, including `testGerminationRainRoots` / `testSecondGerminationRainRoots`, which miss the F-01 assertion gap (see below).

### Known test blockers (environment / infra)

| Suite | Status | Cause |
|-------|--------|-------|
| `test/foundry/Migration/*` | **Does not compile** | Imports `contracts/Libraries/LibBytes.sol` (wrong casing); actual path is `contracts/libraries/LibBytes.sol` |
| `test/foundry/upgrade.t.sol` | **Fails without valid fork** | Requires `FORKING_RPC`; public Arbitrum RPC rejected the pinned historical block |
| Hardhat (`yarn test` in protocol) | **Not fully executed** | Requires `FORKING_RPC` / mainnet-style fork config |
| SDK (`yarn sdk:test`) | **Partial** | Missing generated GraphQL artifacts / workspace build (`@beanstalk/sdk-wells`, `@beanstalk/sdk-core`); pure unit tests that compile (clipboard, interpolate, sdk-core TokenValue) passed |
| Invariant testing | **Deprecated** | See `protocol/test/foundry/invariantTesting/README.md` — only deposit/withdraw ghosts remain |

### SDK unit tests executed

- `sdk-core` TokenValue: **30 passed**
- `sdk` clipboard + interpolate: **passed**
- `sdk` math/permit: failed to load (missing codegen / workspace builds — tooling issue, not a protocol vuln)

---

## Findings

### F-01 — [HIGH] Flood plenty over-allocation via germinating roots

**Category:** Accounting / theft + claim DoS  
**Confidence:** High (source-verified + Foundry PoC executed)  
**Live on Arbitrum:** Yes (Flood / SOP path is live)

#### Location

- `protocol/contracts/libraries/Silo/LibFlood.sol` — `balanceOfPlenty` (lines ~221–225), `handleRainAndSops` (lines ~134–166)
- `protocol/contracts/libraries/Silo/LibSilo.sol` — `_mow` ordering (germination ends before SOP accounting, ~451–471)
- `protocol/contracts/beanstalk/silo/SiloFacet/ClaimFacet.sol` — `_claimPlenty` (line ~104)
- Gap in `protocol/test/foundry/sun/Flood.t.sol` — `testGerminationRainRoots` asserts rain roots only

#### Root cause

1. At rain start, `s.sys.rain.roots` snapshots **non-germinating** silo roots. Flood proceeds are sized to that snapshot (`sopWell` → `plentyPerSopToken`, `sops[rainStart][well]`).
2. On first post-SOP `mow`, `_mow` calls `LibGerminate.endAccountGermination` **before** `LibFlood.handleRainAndSops`, so `account.roots` already includes newly finished germinating roots.
3. `handleRainAndSops` **books plenty first** via `balanceOfPlenty`, then (only if still raining) sets `rainRoots` and correctly subtracts `firstGerminatingRoots`.
4. When `lastRain == 0` (account never mowed during rain), `balanceOfPlenty` falls into the fallback branch and credits:

```solidity
plenty = plenty.add(plentyPerRoot.mul(s.accts[account].roots).div(C.SOP_PRECISION));
```

with **raw** `account.roots` — no germinating deduction. The parallel `rainRoots` path *does* deduct germinating roots; the developers documented this hazard (comment at `LibFlood.sol` ~169–170) and patched only one branch.

#### Attack sketch

1. Deposit large amount in season **N−1** (ordinary deposit; reversible if rain never comes).
2. Rain starts season **N**; deposit still germinating → excluded from `rain.roots`.
3. SOP at season **N+1** mints WETH/wstETH sized to snapshot holders.
4. Attacker does **not** mow during rain (`lastRain` stays 0).
5. After SOP, attacker mows → books unbacked plenty → `claimPlenty` drains SOP token from honest holders.
6. Later honest claimants may revert when `plentyPerSopToken -= plenty` underflows (Solidity 0.8 checked math) or when ERC20 balance is insufficient.

`fundsSafu` tracks aggregate `plentyPerSopToken`, not Σ(per-account plenty), so over-booking is not caught at mow time. The attacker’s own claim keeps the aggregate and token balance consistent for *their* withdrawal; insolvency appears for remaining claimants.

#### PoC results (executed locally, then removed — protocol tree left unchanged)

Harness: extended `Flood.t.sol` setUp (honest `users[1]`/`users[2]`; attacker `users[3]`).

**Test A — over-allocation**

| Metric | Value |
|--------|------:|
| Attacker rain roots | **0** |
| Attacker booked plenty | **1,279.267…e18** |
| WETH minted by Flood | **51.191…e18** |
| Total booked plenty (all accounts) | **1,330.458…e18** ≫ pool |

**Test B — realized theft**

| Metric | Value |
|--------|------:|
| WETH stolen by attacker (0 rain roots) | **~25.585e18** |
| WETH remaining in Beanstalk | **~25.606e18** |
| WETH still owed to honest holders | **~51.191e18** |

#### Recommended fix (not applied)

When booking plenty for `lastRain == 0` accounts that finished germinating on this mow (`rainStart - 1 == lastUpdate` and `firstGerminatingRoots > 0`), credit `account.roots - firstGerminatingRoots` (or book after applying the same deduction used for `rainRoots`). Add assertions to `testGerminationRainRoots` / `testSecondGerminationRainRoots`:

- `assertEq(balanceOfPlenty(user, well), 0)`
- Invariant: Σ booked plenty ≤ `plentyPerSopToken` per SOP token

#### Immunefi notes

- Requires PoC + fix for top-of-band reward eligibility ([BUG_BOUNTY.md](./BUG_BOUNTY.md)).
- Cross-check Halborn / Trail of Bits / Beanstalk-Audits for prior disclosure of this exact germination×Flood interaction before submission.

---

### F-02 — [LOW] Convert-capacity used is double-counted

**Location:** `protocol/contracts/libraries/Convert/LibConvert.sol` — `applyStalkPenalty` (~239–248), `calculateConvertCapacityPenalty` (~336–339), `calculatePerWellCapacity` (~371–377)

**Issue:** Calculators return **cumulative** `existingUsed + amount`, but `applyStalkPenalty` **adds** that return value onto the same storage slot again → `used := used + (used + delta) = 2·used + delta`.

**Impact:** Convert capacity is over-consumed within a block → earlier / larger stalk penalties and possible griefing of subsequent converts. Not a direct fund-theft path. Existing PipelineConvert tests exercise capacity math but do not assert storage accumulation across multiple converts in one block against the double-add.

**Fix direction:** Store the returned cumulative value (`=`), or return only the delta from the calculators.

---

### F-03 — [LOW] Missing Arbitrum sequencer-uptime feed check

**Location:** `protocol/contracts/libraries/Oracle/LibChainlinkOracle.sol` — `getPrice` / TWAP paths

**Issue:** Reads Chainlink `latestRoundData` with timeout / roundId / answer validation, but does **not** consult the Arbitrum sequencer uptime feed. After a sequencer outage, stale prices can look “fresh” relative to L2 `block.timestamp` depending on feed update patterns.

**Impact:** Oracle mispricing during/after sequencer downtime; mitigated somewhat by Well TWA / minting caps and “return 0 on failure” patterns, but still a standard L2 hardening gap. Often already flagged in audits — confirm bounty eligibility.

---

### F-04 — [MEDIUM / operational] API keys committed to git

**Locations:**

- `projects/ui/.env.production` — Alchemy, The Graph, Snapshot keys
- `projects/ui/.env.development` — Alchemy, The Graph, WalletConnect, Snapshot keys  
- `projects/dex-ui/.env.production` — template only (empty values; comment says Netlify)

Root `.gitignore` lists `.env` but **not** `.env.production` / `.env.development`, so these remain tracked.

**Impact:** Abuse of rate limits / billing; traffic observation. UI comments claim Alchemy domain restriction for prod. Keys are in git history permanently until rotated.

**Recommendation:** Rotate keys; stop tracking env files; inject secrets at build time; tighten `.gitignore`.

---

### F-05 — [INFORMATIONAL] Enroot mints active stalk for BDV delta

**Location:** `protocol/contracts/beanstalk/silo/EnrootFacet.sol` (~116–122, ~214–225)

Comment states enrooted BDV/stalk “does not germinate” because unripe assets have been in-system ≥1 season. Intentional, but any edge where BDV can increase on non-germinated deposits would skip the germination flash-loan defense. Treated as design note / dust risk unless a concrete BDV inflation vector is shown.

---

### F-06 — [INFORMATIONAL] Test infrastructure defects

1. **Migration Foundry tests** import wrong path casing (`Libraries` vs `libraries`) — suite never compiles on case-sensitive filesystems (CI Linux).
2. **Fork / upgrade tests** require a provider that serves the configured historical block; public RPCs often prune it.
3. **SDK test bootstrap** needs `yarn bootstrap` / generate steps; without codegen, many SDK suites fail to load.

These are quality/coverage gaps, not on-chain vulnerabilities, but they reduce regression detection (notably around L1→L2 migration and upgrades).

---

### F-07 — [INFORMATIONAL] Deprecated system invariant fuzzing

`protocol/test/foundry/invariantTesting/README.md` states system-wide invariant testing was discontinued. Remaining handler only exercises deposit/withdraw. Runtime `Invariable` modifiers remain the primary production defense; Pipeline/Tractor/Convert are largely outside fuzz coverage.

---

## Reviewed & Rejected Hypotheses

| Hypothesis | Verdict | Reason |
|------------|---------|--------|
| Anti-lambda permissionless BDV decrease = theft | **Reject** | Tokens stay with `cp.account`; intentional stale-BDV correction / griefing at most |
| DepotFacet pipes missing `nonReentrant` = drain | **Reject** | Still `fundsSafu` + `noSupplyIncrease`; nested Beanstalk writes generally re-lock; no concrete callback theft found |
| Tractor operator steals beyond blueprint | **Reject** | Signature binds publisher; paste limited to signed sites; `_user()` = publisher only while active |
| Missing liability in `fundsSafu` entitlements | **Reject** (no concrete gap found) | Deposits, germinating, internal balances, fert, harvestable pods, orderLockedBeans, unripe underlying, SOP aggregate covered |
| `verifyOracleImplementation` non-static `call` | **Low/Info only** | Owner-gated; live reads use `staticcall` |
| Marketplace `orderLockedBeans` desync | **Reject** | Create/fill/cancel accounting consistent with `fundsSafu` |
| Live L1Receiver merkle TODO exploit | **Reject** | Claims require approved receiver + proof + one-time flags; residual risk is privileged/ops |

**Notably robust:** Single-tx flash-loan manipulation of seasonal mint ΔB is heavily constrained by Well pump TWAs and mint caps (covered by PipelineConvert flashloan tests, which passed).

---

## Architecture Notes (attack surface)

Beanstalk is an AppStorage Diamond with strong runtime guards (`Invariable`, dual `ReentrancyGuard` for farm). Highest residual risk remains:

1. Flood / germination / SOP accounting (F-01)  
2. PipelineConvert + stalk penalties + convert capacity (F-02 adjacent)  
3. Tractor / Farm nested execution model  
4. Owner-controlled diamondCut / whitelist / oracle updates  
5. Oracle failure modes (return 0) and L2 sequencer behavior (F-03)

---

## Reproduction Guide (F-01)

Without modifying the permanent tree, the PoC can be reconstructed by extending `FloodTest`:

1. Mint/approve/deposit for `users[3]` **one season before rain**.
2. `setReserves` / `setInstantaneousReserves` above peg; `rainSunrise()` twice.
3. `mow(users[3], BEAN)` without any prior mow during rain.
4. Assert `balanceOfRainRoots(users[3]) == 0` **and** `balanceOfPlenty(users[3], BEAN_ETH_WELL) > 0` (second assert fails on fixed code / passes on buggy code when inverted for detection).
5. Optionally `claimPlenty` as attacker, then compare remaining WETH vs honest `balanceOfPlenty` sum.

Expected buggy outcome: attacker with zero rain roots extracts positive WETH; honest claims underfunded.

---

## Recommendations (priority)

1. **Patch F-01 immediately** and add the missing Flood assertions + Σ plenty ≤ pool invariant.  
2. Fix F-02 capacity storage update (assign cumulative or add delta only).  
3. Add sequencer-uptime gating for Chainlink on Arbitrum (F-03), if not already known to BIC.  
4. Rotate and untrack UI API keys (F-04).  
5. Fix Migration import casing and document required `FORKING_RPC` so CI covers migration/upgrade paths.  
6. Before any Immunefi submission: confirm bytecode match vs live diamond facets and prior-audit exclusion list.

---

## Methodology

1. Installed dependencies (`yarn`) and Foundry; initialized `forge-std` submodule.  
2. Compiled and ran Foundry unit/fuzz suites (Migration/fork suites isolated due to infra issues).  
3. Architecture + pattern review of Diamond, Silo, Flood, Convert, Farm/Pipeline/Tractor, Oracle, Marketplace, Migration.  
4. Independent control-flow verification of F-01/F-02 and adversarial rejection of several high-noise hypotheses.  
5. Temporary Foundry PoC for F-01 executed successfully; **removed afterward so this report introduces no protocol code changes**.

---

*This document is a security assessment write-up only. It does not implement fixes or modify Beanstalk contracts.*
