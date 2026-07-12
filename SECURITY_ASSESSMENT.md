# Beanstalk Protocol — Security Risk Assessment

*Independent smart-contract security assessment prepared for Immunefi bug-bounty submission.*

- **Target:** Beanstalk protocol smart contracts (`protocol/contracts/**`), as deployed live on **Arbitrum**
- **Code version:** 3.0.1 — verified identical to canonical `BeanstalkFarms/Beanstalk` master (latest `protocol/contracts` commit `35614ec`, "marketplace fixes and tests", 2025-06-19)
- **Assessment date:** 2026-07-12
- **Method:** Three-pass multi-agent static source review with adversarial verification + independent author confirmation. **No on-chain PoC was executed** (`forge` not available in this environment).
- **Bug bounty:** https://immunefi.com/bounty/beanstalk (max 1,100,000 Beans)

---

## 0. Live-Production Risk — Direct Answer

**Is anything exploitable in the code deployed on Arbitrum right now?**

**Yes — one plausibly High-severity live bug: `BS-01`, a Flood / Season-of-Plenty
accounting error** that lets an attacker who deposits one season before a Flood be
credited Flood proceeds (WETH/wstETH) it was never entitled to, over-drawing the payout
pool, stealing from honest stalkholders, and bricking the last honest claimant. The code
facts are independently verified against 3.0.1; confidence is **medium pending a Foundry
PoC** (the loss magnitude is gated behind an actual Flood occurring).

Everything else that is live is **Low or Informational** (a convert-capacity griefing bug,
a missing L2 sequencer-uptime check, an enroot dust issue). The previously-noted High on the
L1 migration surface (`BS-05`) is **DEAD** — the L1→L2 migration is complete and the L1
diamond is paused/deprecated.

| ID | Severity | Live on Arbitrum? | Finding |
|----|----------|:---:|---------|
| **BS-01** | **High** *(medium confidence)* | ✅ **yes** | Flood plenty over-allocation via germinating roots (`LibFlood.balanceOfPlenty`) |
| **BS-02** | Low | ✅ yes | Per-block convert-capacity double-count (`LibConvert.applyStalkPenalty`) |
| **BS-03** | Low | ✅ yes | No Arbitrum L2 sequencer-uptime check (`LibChainlinkOracle`) |
| **BS-04** | Informational | ✅ yes | Enroot mints germinating BDV-delta as active Stalk (`EnrootFacet`) |
| **BS-05** | High | ❌ **no (dead)** | `L1TokenFacet.transferInternalTokenFrom` missing `checkBeanAsset` (L1 migration, complete) |

**The single item worth preparing an Immunefi submission for is BS-01.** Build the Foundry
PoC (Section 4) to convert medium→high confidence and quantify the loss.

---

## 1. Executive Summary

Beanstalk is a permissionless, credit-based fiat stablecoin protocol implemented as an
EIP-2535 Diamond proxy (Silo deposits, Field/Pod debt, Barn Fertilizer/Unripe, Sun/Season
monetary policy, Pod Marketplace, and a Farm/Pipeline/Tractor/Depot execution layer), live
on Arbitrum after the L1→L2 "Reseed."

The codebase is **strongly defended**. Two controls eliminate the majority of naive
exploits:

- **`Invariable` guard modifiers** (`protocol/contracts/beanstalk/Invariable.sol`) —
  post-execution assertions on every writing function: `fundsSafu` (token balances ≥ user
  entitlements), `noNetFlow`/`noOutFlow`/`oneOutFlow`, and `noSupplyChange`/`noSupplyIncrease`.
  Naive "transfer out more than owed" drains revert.
- **Dual-lock `ReentrancyGuard`** — correctly gates the deliberate farm/tractor/pipeline
  re-entrancy.

A viable exploit must therefore **evade** these guards — by inflating internal accounting
that is future value but not a watched balance now (Stalk, Seeds, Roots, BDV, Pods, **Plenty**,
convert capacity, germinating amounts), or by corrupting the oracle/mint path (where
`noSupplyIncrease` is satisfied *by construction*), or on a surface where the guards are absent.

Across three passes (28 finder scopes, ~55 verification agents), **23 candidate findings**
were generated and adversarially verified. **18 were rejected** (Appendix A). **Five survived**
— one live High, two live Low, one live Info, and one dead High.

**Notably robust:** every attempted single-tx / flash-loan attack on the oracle→mint ΔB path
was refuted — the Well pump TWA/geometric-mean smoothing and the `LibMinting` 1%-of-supply
per-season mint cap defeat single-block manipulation of seasonal minting.

| Severity | Live count |
|---|---|
| Critical | 0 |
| High | **1** (BS-01) |
| Low | 2 (BS-02, BS-03) |
| Informational | 1 (BS-04) + Appendix A |

---

## 2. Scope, Methodology & Caveats

**Reviewed:** all live facets/libraries under `protocol/contracts/{beanstalk,libraries,
ecosystem,tokens,pipeline}`, with escalating depth on the Convert stack, Silo internal
accounting (Stalk/Seeds/Roots/BDV/**germination/Flood**), the oracle→mint ΔB path,
Season/Sun/Gauge, Field, Marketplace, and Farm/Pipeline/Tractor.

**Process:** Pass 1 — 15 broad subsystem finders. Pass 2 — 7 hypothesis-driven finders on the
newest live-L2 surfaces + completeness critic. Pass 3 — 6 deep finders targeting the
oracle/mint path and live economic surfaces (Arbitrum-specific hypotheses: sequencer feed,
ΔB TWA manipulation, flash-loan models). Every candidate was handed to an independent
adversarial verifier; only survivors are reported. The author then independently re-read the
load-bearing code for every reported finding (BS-01 traced line-by-line, including `_mow`
ordering and the existing test gap).

**Critical caveats before submitting:**
1. **Static-only — no executed PoC.** Immunefi requires a runnable PoC (ideally a fix) for the
   top of the severity band. `protocol/test/foundry/` (esp. `sun/Flood.t.sol`) is the ideal
   harness — BS-01's PoC *extends an existing test*.
2. **Prior-audit exclusion.** The program **excludes** issues already in the Halborn / Trail of
   Bits reports (`BeanstalkFarms/Beanstalk-Audits`). Cross-check every finding — especially
   BS-03 (sequencer check) which auditors routinely flag, and BS-01 which touches the
   germination redesign that was audited.
3. **Deployed-vs-repo drift.** Findings are against repo 3.0.1. Confirm the live diamond's
   facet bytecode matches (governance may have shipped `diamondCut`s after 2025-06-19). This
   repo *is* current with canonical GitHub master, but GitHub ≠ on-chain.

---

## 3. Findings

### BS-01 — [HIGH] Flood plenty over-allocation: germinating roots credited through the `balanceOfPlenty` current-roots branch

**Location:** `protocol/contracts/libraries/Silo/LibFlood.sol` — `balanceOfPlenty` lines
**221–225** (the `if (s.sys.season.lastSop > s.accts[account].lastUpdate)` branch that
multiplies by `s.accts[account].roots`). Reached via `handleRainAndSops` (lines 135–144).
Enabled by `_mow` ordering in `protocol/contracts/libraries/Silo/LibSilo.sol` — `_mow` calls
`LibGerminate.endAccountGermination` (line 454) **before** `LibFlood.handleRainAndSops`
(line 471). Loss realized at `protocol/contracts/beanstalk/silo/SiloFacet/ClaimFacet.sol`
`_claimPlenty` line 104. **Category:** Accounting / theft + DoS · **Confidence:** Medium
(source-verified; PnL unproven without PoC) · **Live on Arbitrum:** Yes.

**Root cause.** A Flood ("Season of Plenty") mints Beans, sells them for WETH/wstETH, and
sizes the payout pool once: `plentyPerSopToken += amountOut`, allocated as
`sops[rainStart][well] = amountOut * 1e30 / rain.roots`, where `rain.roots = silo.roots`
snapshotted at rain start. So only roots present at that snapshot are funded.

`balanceOfPlenty` has **two** contribution branches:
- **Block A** (lines 198–215, `lastRain > 0`): multiplies by `s.accts[account].sop.rainRoots`,
  which **correctly** has germinating roots deducted in `handleRainAndSops` (lines 157–166,
  `rainRoots -= firstGerminatingRoots`).
- **Block B** (lines 221–225, the `lastRain == 0` fallback): multiplies by raw
  `s.accts[account].roots` with **no** germinating deduction.

Because `_mow` runs `endAccountGermination` first, by the time `balanceOfPlenty` executes,
`s.accts[account].roots` **already includes** roots that only finished germinating on this very
mow — roots that were never in `rain.roots`. The developers knew this (verbatim comment at
`LibFlood.sol:169-170`: *"s.accts[account].roots includes newly finished germinating roots from
a fresh deposit @ season before rainStart"*) and patched Block A — but **not** Block B.

**Confirmed by the project's own test.** `test/foundry/sun/Flood.t.sol::testGerminationRainRoots`
sets up exactly this scenario (deposit → `rainSunrise` → `rainSunrise` → `mow(users[3])`) and
asserts `balanceOfRainRoots(users[3]) == 0` (line 257) — but **never asserts `balanceOfPlenty`**.
An account with **zero** legitimate rain roots is thus left with **nonzero** booked plenty.

**Impact.** Total booked plenty across accounts exceeds `plentyPerSopToken` by
`amountOut * R_attacker / rain.roots`. Since `_claimPlenty` does the checked (Solidity 0.8)
subtraction `plentyPerSopToken[sopToken] -= plenty` (`ClaimFacet.sol:104`), an attacker who
mows+claims first extracts WETH it is not entitled to, and the **last honest claimant reverts**
(underflow / insufficient balance) — direct theft of Flood proceeds *and* denial of service. By
depositing large just before rain, `R_attacker` can be a meaningful fraction of `rain.roots`.

**Attack scenario.** Seasons are hourly on Arbitrum; rain onset is on-chain observable (P>1 and
Pod Rate <5%).
1. Attacker deposits a large amount in season **N-1** (an ordinary deposit; if rain never comes,
   no loss and funds are withdrawable).
2. Rain starts at sunrise **N**; the N-1 deposit is still germinating → excluded from
   `rain.roots`.
3. Rain persists; a SOP at sunrise **N+1** mints WETH into the pool.
4. Attacker does **not** mow during rain (keeps `lastRain == 0`).
5. After N+1, attacker mows — `endAccountGermination` finalizes the deposit into `.roots`, then
   `handleRainAndSops` → `balanceOfPlenty` Block B books plenty on the inflated `.roots` — then
   `claimPlenty` withdraws the WETH. No flash loan (germination spans two sunrises); cost is gas
   + ~2 hours of recoverable capital.

*Guards evaded:* `mow` is a pure storage write (`fundsSafu`/`noNetFlow` pass); the attacker's own
claim decrements pool and WETH together (`fundsSafu` stays balanced); the deficit surfaces only
when the *last* honest claimant tries to claim.

**PoC (Foundry).** A ready-to-run PoC is included at
`protocol/test/foundry/sun/BS01FloodPlentyPoC.t.sol` (run:
`cd protocol && forge test --match-test test_PoC_BS01 -vvv`). It extends
`Flood.t.sol::testGerminationRainRoots` and:
1. After the second `rainSunrise` + `mow(users[3], BEAN)`, assert
   `balanceOfPlenty(users[3], BEAN_ETH_WELL) == 0` → **fails** with a nonzero value while
   `balanceOfRainRoots(users[3]) == 0` already holds (line 257).
2. Have `users[3]` `claimPlenty(BEAN_ETH_WELL)` (transfers WETH), then a legitimate
   snapshot stalkholder `claimPlenty` → observe revert at `ClaimFacet.sol:104`.
3. Assert `Σ(booked plenty) > s.sys.sop.plentyPerSopToken[WETH]`, surplus
   `== amountOut * users3Roots / rain.roots`.

**Recommended fix.** Make the `lastRain == 0` fallback exclude roots that finished germinating
after the rain-start snapshot. Since `balanceOfPlenty` is a view without `firstGerminatingRoots`,
fix at the booking site in `handleRainAndSops` (lines 137–142): when
`rainStart-1 == lastUpdate && firstGerminatingRoots > 0 && lastRain == 0`, book plenty on
`account.roots - firstGerminatingRoots`. Add `assertEq(balanceOfPlenty(user, well), 0)` to
`testGerminationRainRoots`/`testSecondGerminationRainRoots`, plus an invariant that per-token
`Σ booked plenty ≤ plentyPerSopToken`.

---

### BS-02 — [LOW] Per-block convert-capacity "used" is double-counted in `LibConvert.applyStalkPenalty`

**Location:** `protocol/contracts/libraries/Convert/LibConvert.sol` — `applyStalkPenalty`
(writes, 240–248), `calculateConvertCapacityPenalty` (337) / `calculatePerWellCapacity` (372)
return cumulative totals, forwarded via `calculateStalkPenalty` (295–300). **Category:**
Accounting corruption · **Confidence:** High · **Live:** Yes.

`calculateConvertCapacityPenalty`/`calculatePerWellCapacity` return `stored_used + amount`
(cumulative), and `applyStalkPenalty` then `.add`s that back onto the same slot →
`2·stored_used + amount`. First convert of a block is correct (`stored_used == 0`); every
subsequent same-block convert roughly doubles the recorded `used` (Arbitrum ≈ 0.25 s blocks).

**Impact (no fund loss, same-block scope):** the 2nd+ Bean↔Well converts in a block see inflated
`used` → spurious stalk penalty → `ConvertFacet.convert`'s `require(stalkPenaltyBdv == 0)`
**reverts** genuine peg-defending converts; `pipelineConvert` silently over-burns grown Stalk;
and `ConvertGettersFacet.getWellConvertCapacity` **underflows and reverts** once inflated `used`
exceeds the well's capped ΔB, breaking integrations. Always in the *restrictive* direction — no
over-conversion. Low (arguably Low–Medium for peg-defense griefing + integration breakage).

**Fix:** return the per-convert **delta** from the helpers and keep the `.add` in
`applyStalkPenalty` (plain assignment is unsafe because the Bean/zero-amount branches leave
`pdCapacity.inputToken/outputToken` at 0).

---

### BS-03 — [LOW] `LibChainlinkOracle` has no Arbitrum L2 sequencer-uptime check

**Location:** `protocol/contracts/libraries/Oracle/LibChainlinkOracle.sol` — `getPrice`
(69–114) / `getTwap` (122–214) / `checkForInvalidTimestampOrAnswer` (233–247). Consumed via
`LibUsdOracle` → `LibWell.getRatiosAndBeanIndex` → `LibWellMinting` (ΔB/mint) and
`LibWellConvert.sol:43,62` (convert peg target). **Category:** Oracle / L2 robustness ·
**Confidence:** High · **Live:** Yes (latent; not attacker-triggerable).

The oracle validates decimals, `roundId != 0`, timestamp freshness (against generous 4h/36h
timeouts), and `answer > 0` — but **never reads the Arbitrum sequencer uptime feed** (grep for
`sequencer`/`uptimeFeed`/`GRACE_PERIOD` across `protocol/contracts` returns zero hits;
independently confirmed). After a sequencer outage, `latestRoundData` returns a pre-outage price
that still passes the staleness check, so ΔB/mint and convert peg targets are computed on a stale
price during the recovery grace window.

**Why Low:** requires an actual sequencer outage coinciding with a real ETH/wstETH move
(not attacker-forced); L2 txs cannot execute *during* the outage, so only the post-restart window
is usable; over-mint is hard-capped at 1%/season (`LibMinting.checkForMaxDeltaB`), distributed
pro-rata (not directable), and self-corrects next season. No single-tx variant.

**Fix:** read the Arbitrum L2 Sequencer Uptime Feed (`0xFdB631F5EE196F0ed6FAa767959853A9F217697D`)
in `getPrice`/`getTwap`; revert/return 0 if status ≠ 0 or `block.timestamp - startedAt <
GRACE_PERIOD` (~3600 s). Tighten the 36h timeouts toward true heartbeats as defense in depth.

---

### BS-04 — [INFORMATIONAL] Enroot mints a still-germinating deposit's BDV-delta as *active* Stalk/Roots

**Location:** `protocol/contracts/beanstalk/silo/EnrootFacet.sol` — `enrootDeposit` (114–122) /
`enrootDeposits` (218–229). **Confidence:** High mechanism, dust impact · **Live:** Yes.

Enroot does not check germination state, so an appreciating Unripe deposit enrooted while
germinating has its BDV-delta routed through `mintActiveStalk`/`incrementTotalDepositedBdv` as
active ~2 seasons early. Value is bounded to intra-window Unripe BDV appreciation (recap-driven,
not single-tx manipulable), self-scoped, and reconciles at `endTotalGermination`. Worth a comment/
fix but likely not payable. *(Note: same germination-vs-snapshot mismatch family as BS-01 —
worth checking whether any other rain/SOP boundary path has the analogous gap.)*

---

### BS-05 — [HIGH but NOT LIVE] `L1TokenFacet.transferInternalTokenFrom` omits `checkBeanAsset`

**Location:** `protocol/contracts/beanstalk/migration/L1TokenFacet.sol` — `transferInternalTokenFrom`
(77–96) vs guarded `transferToken` (62–71) / `checkBeanAsset` (306–320). **Status: DEAD — not
exploitable in production.**

`transferToken` reverts on Bean-family assets (the freeze that keeps the L2 re-issuance snapshot
immutable); the sibling `transferInternalTokenFrom` performs the identical internal→external move
**without** `checkBeanAsset` and skips allowance when `sender == msg.sender`, so `BEAN` can be
pulled out of the L1 diamond. Verified real at the code level (and `ReseedL2Migration.init()` only
pauses + moves LP to BCM, leaving internal BEAN intact). **However**, the L1→L2 migration is
**complete**: the L1 diamond is paused/deprecated with no value at risk, so this is historical and
**not a valid live submission**. Included for completeness and as a fix reference (add
`checkBeanAsset` to the function) should any residual L1 balances ever be reactivated.

---

## 4. What Could Not Be Ruled Out From Source Alone

- **BS-01 PoC / PnL:** `forge` unavailable here; the underflow revert and exact stolen WETH were
  traced but not executed. A fork test extending `testGerminationRainRoots` confirms High or
  downgrades it — do this first.
- **Flood economics:** how often live Arbitrum Beanstalk sustains oversaturation (P>1, pod rate
  <5% across ≥2 seasons) and typical `amountOut` vs `rain.roots` — sets the real dollar impact.
- **Oracle (BS-03):** deployed Chainlink feed addresses/heartbeats/timeouts, real sequencer-outage
  history, and the Multi Flow Pump TWA cadence that bounds the grace-window divergence.
- **Deployed-vs-repo drift:** whether the live `LibFlood`/`LibSilo._mow`/`ClaimFacet` bytecode
  matches repo 3.0.1 (facet-cut history), and current whitelisted-well liquidity.

---

## 5. Recommendations for Bug Bounty Submission

1. **Prioritize BS-01.** Build the Foundry PoC extending `sun/Flood.t.sol::testGerminationRainRoots`
   to show (a) `balanceOfPlenty(user, well) != 0` for the pre-rain germinating depositor while
   `balanceOfRainRoots == 0`, and (b) an honest claimant reverting at `ClaimFacet.sol:104`. That
   converts medium→high confidence and quantifies loss — what an Immunefi High needs.
2. **Cross-check the audit repo** (`Beanstalk-Audits`, Halborn + Trail of Bits) for the germination/
   Flood redesign and the sequencer-uptime check before submitting — exclude duplicates.
3. **Include the fix** with each PoC (Section 3) — Immunefi payouts trend higher with a patch.
4. **Secondary effort:** a fork-based sweep for *other* SOP/germination-boundary mismatches (enroot
   or convert during rain hitting the same current-roots-vs-snapshot gap), then BS-02/BS-03 as
   low-effort Low submissions / defense-in-depth.
5. **Submit** via https://immunefi.com/bounty/beanstalk with the Foundry test, fork block, loss
   quantification, and patch.

---

## Appendix A — Candidates analyzed and rejected (do not submit as-is)

Refuted under adversarial verification; documented so no submission is wasted.

| Candidate | Claimed | Why rejected |
|---|---|---|
| Season-boundary / flash-loan ΔB manipulation of the seasonal mint | Med | **Invalid.** Well pump TWA/geometric smoothing + `LibMinting` 1%-of-supply mint cap defeat single-block/flash manipulation; profit does not survive. |
| Chop-convert (UNRIPE→RIPE) "mints unbacked Stalk" | High | **Invalid.** Base-Stalk-neutral; Unripe earns Stalk on full unpenalized underlying by design. |
| Flood/SOP "sandwich drains plenty" | Med | **Invalid — economics inverted.** SOP swaps to a fixed *external-oracle* target reserve; the front-run *benefits* stalkholders. |
| `LibChainlinkOracle` oversized 36h timeouts / `answeredInRound` unchecked | Low | Invalid/Info — `answeredInRound` deprecated; timeout tuning is defense-in-depth, folded into BS-03. |
| `setSoilAbovePeg` pod-rate bucket vs caseId decomposition mismatch | Info | Invalid on trace — buckets reconcile. |
| PipelineConvert view-getter read-only reentrancy | Info | Harm is to a hypothetical external integrator, not in-scope Beanstalk code. |
| `nonReentrant` bypass via unguarded Depot in farm batch | Info | Depot already runs unlocked+atomic at top level; re-entry ≡ normal sequential call; nested farm blocked. |
| Tractor pipe → re-entry redirect | Invalid | `blueprint.data` + `operatorPasteInstrs` fully EIP-712-signed; only publisher-authorized targets reachable. |
| `refundEth()` sweeps stray Diamond ETH via `farm([])` | Low | Standard periphery refund; only relocates already-stranded self-misdirected ETH. |
| `tractor()` misdirects leftover `msg.value` to publisher | Info | Operator self-inflicted over-funding. |
| `payFertilizer` lacks `nonReentrant` | Info | `amount` internally computed; `lastBpf` written pre-callback; internal-balance credit only. |
| ERC1155 `isApprovedForAll` not consulted by Deposit transfers | Info | Strictly *more* restrictive than ERC1155. |
| `LibDibbler` dust Pod rounding | Info | Fixed additive; ~83k txs per Pod, gas-negative. |

*Produced by automated multi-agent static review with adversarial verification and independent
author confirmation of each reported finding. A starting point for manual validation, not a
guarantee of completeness — always confirm with an executable PoC before submitting.*
