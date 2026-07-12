# Beanstalk Protocol — Security Risk Assessment

*Independent smart-contract security assessment prepared for Immunefi bug-bounty submission.*

- **Target:** Beanstalk protocol smart contracts (`protocol/contracts/**`)
- **Code version:** 3.0.1 (post L1→L2 / Arbitrum "Reseed")
- **Assessment date:** 2026-07-12
- **Method:** Two-pass multi-agent static source review with adversarial verification. **No on-chain PoC was executed.**
- **Bug bounty:** https://immunefi.com/bounty/beanstalk (max 1,100,000 Beans)

---

## 1. Executive Summary

Beanstalk is a permissionless, credit-based fiat stablecoin protocol implemented as an
EIP-2535 Diamond proxy, with subsystems for the Silo (deposits earning Stalk/Seeds),
Field (Pod debt), Barn (Fertilizer/Unripe), Sun/Season (monetary policy & minting),
the Pod Marketplace, and a composable Farm/Pipeline/Tractor/Depot execution layer. The
protocol has completed an Ethereum (L1) → Arbitrum (L2) migration.

The codebase is **well defended**. Two architectural controls eliminate the large
majority of naive value-extraction paths:

- **`Invariable` guard modifiers** (`protocol/contracts/beanstalk/Invariable.sol`) —
  post-execution assertions on every writing function: `fundsSafu` (protocol token
  balances ≥ all user entitlements), `noNetFlow`/`noOutFlow`/`oneOutFlow` (watched-token
  balance deltas), and `noSupplyChange`/`noSupplyIncrease` (Bean supply). Consequence:
  "transfer out more than owed" style drains simply revert.
- **Dual-lock `ReentrancyGuard`** (`protocol/contracts/beanstalk/ReentrancyGuard.sol`) —
  `nonReentrant` + `nonReentrantFarm`, correctly gating the deliberate farm/tractor/
  pipeline re-entrancy.

Because of these controls, a viable exploit must **evade** them — by inflating internal
accounting that represents future value but not a watched balance now (Stalk, Seeds,
Roots, BDV, Pods, convert capacity), by corrupting the oracle/minting path (where
`noSupplyIncrease` is satisfied *by construction*), or by operating on a surface where
the guards are simply **absent** (the L1 migration diamond).

Across two passes covering 22 finder scopes and ~40 verification agents, **15 candidate
findings** were generated and adversarially verified. **12 were rejected** as
non-exploitable (see Appendix A — several were sound-looking but collapsed under
tracing). **Three findings survived.**

| ID | Severity | Title | Surface |
|----|----------|-------|---------|
| **BS-01** | **High** *(context-dependent — see note)* | `L1TokenFacet.transferInternalTokenFrom` omits the `checkBeanAsset` freeze | L1 migration |
| **BS-02** | **Low** | Convert-capacity used is double-counted per block in `LibConvert.applyStalkPenalty` | Live L2 (Convert) |
| **BS-03** | **Low / Informational** | Enroot mints a still-germinating deposit's BDV-delta as *active* Stalk/Roots | Live L2 (Silo) |

| Severity | Count |
|---|---|
| Critical | 0 |
| High | 1 (see BS-01 eligibility note) |
| Medium | 0 |
| Low | 2 |
| Informational | (several, Appendix A) |

> **Honest bottom line.** This is a deliberately thin, high-precision result. The
> single High-severity finding is on the L1 migration surface, whose **live
> exploitability depends on current on-chain state that must be checked before
> submitting** (see BS-01). The two live-L2 findings are Low-severity
> (griefing/timing, no fund loss). The most important output of this review may be
> **Section 4** — the oracle/mint deltaB path, which the guard architecture cannot
> protect and which warrants a dedicated human + fuzzing pass.

---

## 2. Scope & Methodology

**Reviewed:** all live facets and libraries under
`protocol/contracts/{beanstalk,libraries,ecosystem,tokens,pipeline}`. Particular depth
on the Convert stack, Silo internal accounting (Stalk/Seeds/Roots/BDV/germination),
oracle/minting, Season/Sun/Gauge, Field, Marketplace, Farm/Pipeline/Tractor, token/
internal-balance/permit handling, Diamond/access-control, and the L1↔L2 migration
paths.

**Excluded / lower priority:** `protocol/contracts/mocks/**` and `protocol/test/**`
(test-only, not deployed). One-time `init`/`reseed` scripts were evaluated only for
post-deploy re-callability. Basin/Well/Pump and Pipeline are partly external
repositories; only their vendored interfaces were in view here.

**Process:** Pass 1 fanned out 15 subsystem + cross-cutting finders; Pass 2 ran 7
deeper, hypothesis-driven finders on the highest-value live-L2 surfaces plus a
completeness critic. Every candidate finding was handed to an independent adversarial
verifier instructed to *refute* it against the real code and the guard model. Only
findings that survived refutation are reported here. The lead author then independently
re-read the load-bearing code for each surviving finding.

### Critical caveats for the researcher (read before submitting)

1. **Static-only — no executed PoC.** Immunefi's Beanstalk program requires a runnable
   PoC (and ideally a fix) for the top of the severity band. Treat every finding as a
   hypothesis to confirm in a fork test first. The repo ships a Foundry harness
   (`protocol/test/foundry/`, incl. `Migration/L1Receiver.t.sol`, `Convert*`,
   `sun/Sun.t.sol`) — ideal for PoCs.
2. **Prior-audit exclusion.** The program **excludes** issues already noted in the
   Halborn and Trail of Bits reports (`BeanstalkFarms/Beanstalk-Audits`). Cross-check
   every finding against that repo — a duplicate is ineligible regardless of PoC
   quality.
3. **Live-deployment requirement.** Bounties reward bugs exploitable against a *current*
   deployment with funds at risk. BS-01 in particular hinges on the present state of the
   L1 Beanstalk diamond (below).

---

## 3. Findings

### BS-01 — [HIGH*] `L1TokenFacet.transferInternalTokenFrom` omits `checkBeanAsset`, allowing migrated internal Bean to be extracted on L1 (double-spend of Beans re-issued on L2)

**Location:** `protocol/contracts/beanstalk/migration/L1TokenFacet.sol` ::
`transferInternalTokenFrom` (lines 77–96). Compare guarded sibling `transferToken`
(lines 62–71) and the guard `checkBeanAsset` (lines 306–320).
**Category:** Cross-chain migration / double-spend · **Confidence:** Medium

**\*Eligibility note (decisive):** This is a genuine code-level defect, verified against
source. Its bounty value depends entirely on the **current on-chain state of the L1
Beanstalk diamond**: it is only exploitable if (a) `L1TokenFacet` is still a live facet
with this selector, (b) internal (Farm-balance) BEAN balances still exist on L1 and were
*also* re-credited on L2, (c) the raw BEAN backing them is still held by the L1 diamond,
and (d) residual L1 Bean liquidity remains to monetize extracted BEAN. Because the
L1→L2 migration is **historical/likely complete**, this may now be non-exploitable
(no value at risk) and thus reduced to informational for the bounty. **Verify L1 state
on-chain before submitting.**

**Description.** On the post-migration L1 Beanstalk, `transferToken()` calls
`checkBeanAsset(address(token))`, which reverts for `BEAN`, `BEAN_ETH_WELL`,
`BEAN_WSTETH_WELL`, and `CURVE_BEAN_METAPOOL`. That guard exists specifically to
**freeze** Bean-family assets on L1 so the paused snapshot used to re-issue balances on
L2 stays immutable. The sibling `transferInternalTokenFrom()` performs the identical
internal→external operation but **never calls `checkBeanAsset`**; it hardcodes
`fromMode = INTERNAL` and accepts an arbitrary `toMode`.

Calling it with `token = BEAN`, `toMode = To.EXTERNAL` routes through
`LibTransfer.transferToken` → `receiveToken` (`decreaseInternalBalance`, fully covered
internally so no external pull) → `sendToken` → `token.safeTransfer(recipient, amount)`,
moving **real BEAN ERC-20 out of the L1 diamond**. When `sender == msg.sender` the
`spendAllowance` branch is skipped, so no allowance is required.

Independent verification confirmed the two load-bearing facts:
`ReseedL2Migration.init()` only **pauses** L1 and moves **Well LP tokens** to the BCM —
it does **not** zero internal balances or move the raw BEAN backing them; and the
internal→external path does move real BEAN out of the diamond. The reduced L1 diamond
carries **no `Invariable` modifiers** and `L1TokenFacet` has **no `whenNotPaused`**
gate, so nothing reverts the extraction.

**Impact.** Any account with an internal BEAN balance on L1 at the snapshot receives the
equivalent Beans on L2 **and** can additionally extract the same Beans as real L1 BEAN —
a double-spend of the migrated internal-Bean supply, defeating the `checkBeanAsset`
freeze that `transferToken` enforces.

**Attack scenario.**
1. Attacker receives their `X` Beans on L2 (automatic reseed for an EOA, or
   `L1ReceiverFacet` merkle claim for a contract).
2. On L1: `transferInternalTokenFrom(BEAN, attacker, attacker, X, To.EXTERNAL)` —
   `checkBeanAsset` is never invoked; `X` real BEAN is transferred out.
3. Attacker now holds `X` L2 BEAN **and** `X` L1 BEAN, and swaps the L1 BEAN into
   residual L1 Well/Curve liquidity before the BCM redeems its LP.

**PoC outline (Foundry, mainnet fork at post-`reseedL1` state).**
1. Confirm the account's L2 credit (reseed or merkle).
2. Call `transferInternalTokenFrom(BEAN, attacker, attacker, X, To.EXTERNAL)`; assert
   external BEAN increases by `X`.
3. **Control:** `transferToken(BEAN, attacker, X, 1, 0)` reverts with
   `"TokenFacet: Beans cannot be transferred."` — proving the intended freeze that
   `transferInternalTokenFrom` bypasses.

**Recommended fix.** Add `checkBeanAsset(address(token));` as the first statement of
`transferInternalTokenFrom` (and any other `L1TokenFacet` transfer/wrap entrypoint that
can touch Bean-family assets), mirroring `transferToken`. Defense-in-depth:
`ReseedL2Migration.init()` should zero/burn all Bean-family internal balances on L1 at
migration time so no extractable L1 copy remains.

---

### BS-02 — [LOW] Convert-capacity "used" is double-counted per block in `LibConvert.applyStalkPenalty`

**Location:** `protocol/contracts/libraries/Convert/LibConvert.sol` —
`applyStalkPenalty` (writes, lines 240–248), `calculateStalkPenalty` (returns, lines
295–300), `calculateConvertCapacityPenalty` (line 337), `calculatePerWellCapacity`
(line 372). **Category:** Accounting corruption · **Confidence:** High (independently
re-traced)

**Description.** The per-block convert-capacity tracker is updated with a value that
already includes the pre-existing stored usage, so it is added twice.

`calculateConvertCapacityPenalty` and `calculatePerWellCapacity` return **cumulative**
figures, not deltas:
```solidity
// line 337
pdCapacity.overall = convertCap.overallConvertCapacityUsed.add(overallAmountInDirectionOfPeg); // stored_used + amount
// line 372
pdCapacityToken = convertCap.wellConvertCapacityUsed[wellToken].add(amountInDirectionOfPeg);     // stored_used + amount
```
`calculateStalkPenalty` forwards these (lines 295–300), and `applyStalkPenalty` then
`.add`s them back onto the **same** storage slots (lines 240–248):
```solidity
convertCap.overallConvertCapacityUsed = convertCap.overallConvertCapacityUsed.add(overallConvertCapacityUsed);
```
So the new stored value becomes `2 * stored_used + amount`. On the **first** convert of a
block `stored_used == 0` → correct; on every **subsequent** same-block convert (Arbitrum
blocks are ~0.25 s) the stored `used` roughly doubles: `a₁ → 2a₁+a₂ → 4a₁+2a₂+a₃ …`
(exponential). The penalty for the *current* convert is computed correctly (it reads the
pre-write value at lines 325–333); only *later* converts in the same block see the
inflated `used`.

**Impact (no fund loss; same-L2-block scope).**
- **Convert griefing / liveness:** the 2nd+ Bean↔Well converts in a block see an inflated
  `overallConvertCapacityUsed`, producing a spurious stalk penalty. Since
  `ConvertFacet.convert` enforces `require(stalkPenaltyBdv == 0)`
  (`LibPipelineConvert.checkForValidConvertAndUpdateConvertCapacity`), those converts
  **revert** even though real capacity remains — an attacker can land a few tiny at-peg
  converts to exhaust the *reported* capacity and block peg-defending arbitrage for the
  rest of the block, at only gas + dust cost.
- **Over-penalty:** in `pipelineConvert` (no `require`), the inflated `used` silently
  over-burns the victim's grown Stalk.
- **View DoS:** `ConvertGettersFacet.getWellConvertCapacity` computes
  `abs(cappedReservesDeltaB(well)).sub(wellConvertCapacityUsed[well])`; once inflated
  `used` exceeds the well's capped deltaB, the checked `.sub` **underflows and reverts**,
  breaking frontends/integrations.

The error is always in the **restrictive** direction — capacity can never be *exceeded*,
so there is no over-conversion, drain, or mint abuse. This bounds it to Low, though the
peg-defense griefing + integration breakage could be argued Low–Medium.

**PoC outline.** With overall deltaB > 0 and `cap = abs(overallCappedDeltaB())`, in one
L2 block: convert `cap/2` (stores `cap/2`), convert `cap/2` again (stores
`0.5cap + (0.5cap+0.5cap) = 1.5cap > cap`); a third honest convert now hits a full
penalty and reverts on `require(stalkPenaltyBdv == 0)`, and `getWellConvertCapacity`
reverts on underflow. Add a Foundry regression test doing two converts in one block.

**Recommended fix.** Return the per-convert **delta** from
`calculateConvertCapacityPenalty`/`calculatePerWellCapacity` (i.e.
`overallAmountInDirectionOfPeg` / `amountInDirectionOfPeg`) and keep the `.add` in
`applyStalkPenalty`. (A plain assignment is unsafe because `pdCapacity.inputToken/
outputToken` stay 0 when the token is Bean or the amount is 0 — see the guarded branches
at lines 343/353 — so unconditional assignment would wrongly zero an already-accumulated
well's `used`.)

---

### BS-03 — [LOW / INFORMATIONAL] Enroot mints a still-germinating deposit's BDV-delta as *active* Stalk/Roots

**Location:** `protocol/contracts/beanstalk/silo/EnrootFacet.sol` — `enrootDeposit`
(lines 114–122) and `enrootDeposits` (lines 218–229); via `LibSilo.mintActiveStalk`
(`LibSilo.sol:180`) and `LibTokenSilo.incrementTotalDepositedBdv` (`LibTokenSilo.sol:220`).
**Category:** Germination bypass / accounting · **Confidence:** High mechanism, low
impact

**Description.** The enroot paths do not check the germination state of the crate being
enrooted. When an Unripe deposit whose BDV has appreciated is enrooted while still
germinating, the BDV-delta is routed through `mintActiveStalk` /
`incrementTotalDepositedBdv` as **active** Stalk/Roots rather than germinating — granting
a share of `earnedBeans` and future mints up to ~2 seasons early.

**Impact.** Bounded and small: extractable value is the intra-window (≤2-season) Unripe
BDV appreciation, which is driven by protocol recapitalization (not single-tx
manipulable), and Unripe deposits are an edge case on L2. Totals reconcile at
`endTotalGermination` (no permanent inflation); all `Invariable` modifiers still pass
(it inflates internal Stalk/Roots, not a watched balance). Access is limited to the
caller's own deposits (no griefing of others). The completeness critic recommends
**Informational**; it overlaps a Pass-1 candidate already judged dust. Worth a code
comment / fix but likely not a payable finding on its own.

**Recommended fix.** In enroot, branch on `LibGerminate.getGerminationState(token, stem)`
and, for a still-germinating crate, route the BDV-delta via
`LibTokenSilo.incrementTotalGerminating` + `LibSilo.mintGerminatingStalk` (bumping
`unclaimedGerminating` for the correct season) instead of the active paths.

---

## 4. Areas Requiring Further Manual Validation (highest-value next steps)

The guard architecture (`Invariable` + dual reentrancy lock) is effective against
drain/reentry classes but is **blind** on one surface: the **oracle → mint (deltaB)
path**, where `noSupplyIncrease` is satisfied *by construction* — a corrupted or
manipulable deltaB mints Beans "legitimately." This is where a real Critical/High is
most likely to hide and where automated static review is weakest. Prioritize a dedicated
human + differential-fuzzing pass on:

- **`LibWellMinting` / `LibWell.getRatiosAndBeanIndex` + Chainlink failover + `LibDeltaB`.**
  The time-weighted deltaB snapshot at the season boundary, the try/catch oracle-failure
  fallback, `WELL_MINIMUM_BEAN_BALANCE` handling, and multi-well aggregation — verify
  none is biasable by pump-reserve manipulation or a manipulable/newly-whitelisted well.
- **`Season/Sun.sol` mint distribution + `LibEvaluate`/`LibGauge`/`LibCases`.** The
  seed-gauge (`BeanToMaxLpGpPerBdvRatio`), temperature/caseId inputs (podRate, L2SR from
  Well reserves/supply), and mint shipping — check single-block manipulability of each
  snapshot input and caseId bounds. (Pass-2 flagged, but did not confirm, a possible
  mismatch between `setSoilAbovePeg` pod-rate bucket boundaries and the caseId pod-rate
  decomposition — worth a manual look at `Weather.sol`/`LibEvaluate.sol`.)
- **`LibTractor` blueprint auth.** EIP-712 hash field coverage, nonce/`maxNonce` replay
  (incl. chainId), and `operatorPasteInstrs` / `PUBLISHER_COPY_INDEX` substitution bounds
  — replay/auth bugs sidestep every balance/supply invariant.
- **Marketplace** (`fillPodOrder`/`fillPodListing`, listing/order hashing, `orderLockedBeans`)
  — a recently-changed area ("marketplace fixes and tests"); audit fill/price rounding and
  locked-Bean accounting desync.

---

## 5. Recommendations for Bug Bounty Submission

1. **Confirm BS-01's live state first.** Query the L1 Beanstalk diamond on-chain:
   is `transferInternalTokenFrom` still a live selector, do internal BEAN balances still
   exist, and is there residual L1 liquidity? If yes → strong High submission with the
   Foundry fork PoC above. If the migration is fully unwound → likely informational.
2. **Write Foundry PoCs.** BS-02 is the cleanest live-L2 PoC: two converts in one block →
   assert the third reverts and `getWellConvertCapacity` underflows. This is a concrete,
   reproducible, in-scope bug even if only Low.
3. **Cross-check the audit repo.** Search `BeanstalkFarms/Beanstalk-Audits` (Halborn,
   Trail of Bits) for the migration transfer paths, convert-capacity accounting, and
   enroot/germination before submitting — exclude any duplicate.
4. **Prioritize by expected payout:** (a) BS-01 *if* live; (b) invest manual effort in the
   Section-4 oracle/mint path, which offers the highest upside; (c) BS-02 as a solid,
   low-effort Low submission.
5. **Include a fix with each PoC** — Immunefi payouts trend higher with a concrete patch.
   Submit via https://immunefi.com/bounty/beanstalk with the Foundry test, fork block, and
   patch attached.

---

## Appendix A — Candidates analyzed and rejected (do not submit as-is)

These were generated and then refuted under adversarial verification. Documented so the
researcher does not waste a submission on them.

| Candidate | Claimed | Verdict — why rejected |
|---|---|---|
| Chop-convert (UNRIPE→RIPE) "mints unbacked Stalk/Seeds" | High | **Invalid.** Base-Stalk-neutral: `_withdrawTokens` burns `fromBdv` stalk, `_depositTokensForConvert` mints `toBdv==fromBdv`; Unripe already earns Stalk on full unpenalized underlying **by design**. No extra Stalk, no token extraction. |
| Flood/SOP "sandwich drains plenty / forces inflation" | Medium | **Invalid — economics inverted.** SOP swaps the pool to a **fixed target reserve** set by an *external USD oracle* (`LibWell`), invariant to pool manipulation; the described front-run *benefits* stalkholders and *loses* money for the attacker. |
| PipelineConvert view-getter read-only reentrancy | Info | Rejected. `nonReentrant` blocks all Beanstalk state writes; harm is purely to a hypothetical unnamed external integrator, not in-scope Beanstalk code. |
| `nonReentrant` bypass via unguarded Depot in farm batch | Info | Rejected. Depot already runs unlocked at top level; each `nonReentrant` fn is atomic and holds its own lock during external calls — re-entry from a clean state ≡ a normal sequential call. Nested farm/tractor stay blocked (`farmingStatus`). |
| Tractor pipe → re-entry redirect | Invalid | Rejected. `blueprint.data` + `operatorPasteInstrs` are fully covered by the publisher's EIP-712 signature; operator can only redirect a target the publisher explicitly signed a paste instruction for — self-inflicted authoring error. |
| `refundEth()` sweeps stray Diamond ETH via `farm([])` | Low | Rejected. Standard periphery "refund leftover msg.value" pattern; only sweeps *already-stranded* self-misdirected ETH; no protocol/entitled funds at risk. |
| `tractor()` misdirects leftover `msg.value` to publisher | Info | Rejected. Requires the operator to voluntarily over-fund; self-inflicted, no third-party loss. |
| `payFertilizer` lacks `nonReentrant` | Info | Rejected. `amount` is internally computed and not attacker-controllable; `lastBpf` is written before the callback (deltaBpf=0 on re-entry); credits internal balance (no ERC20 move). |
| ERC1155 `isApprovedForAll` not consulted by Deposit transfers | Info | Rejected. Divergence is strictly **more** restrictive than ERC1155; grants no unintended authority. |
| `LibDibbler` dust Pod rounding on tiny sows | Info | Rejected. Fixed additive (~12 micro-Pods/sow, non-scaling); ~83k txs per whole Pod, gas-negative. |
| `setSoilAbovePeg` pod-rate bucket vs caseId decomposition mismatch | Info | **Invalid** on trace — boundaries reconcile. (Flagged in §4 for a manual second look.) |

*Assessment produced by automated multi-agent static review with adversarial
verification and independent author confirmation of each reported finding. It is a
starting point for manual validation, not a guarantee of completeness or of exploit
viability — always confirm with an executable PoC before submitting.*
