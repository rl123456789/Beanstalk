# Beanstalk Security & Test Findings

**Date:** 2026-07-24  
**Scope:** Beanstalk monorepo (`protocol/`, `projects/ui`, `projects/sdk*`, `projects/dex-ui`) — code version 3.0.1 (`master` @ `535cdb2`)  
**Constraint:** No application code was modified. Findings are from running test suites + static analysis + temporary local PoCs that were discarded after verification.  
**Bug bounty reference:** Immunefi Beanstalk program (up to 1.1M Beans). Issues already covered by Halborn / Trail of Bits / known BIC findings are ineligible.

---

## Executive summary

Comprehensive Foundry + Hardhat testing and adversarial review of the live Arbitrum diamond surface found **one High-severity live smart-contract bug** that enables theft of Season-of-Plenty (Flood) proceeds, plus a **Medium convert-capacity accounting bug**, a **Medium missing L2 sequencer oracle guard**, and several **Medium credential-exposure / frontend issues**.

| ID | Severity | Live? | Finding |
|----|----------|:-----:|---------|
| **BS-01** | **High** | Yes | Flood plenty over-allocation via germinating roots (`LibFlood.balanceOfPlenty`) |
| **BS-02** | **Medium** | Yes | Per-block convert capacity double-counted (`LibConvert.applyStalkPenalty`) |
| **BS-03** | **Medium** | Yes | No Arbitrum sequencer-uptime check (`LibChainlinkOracle`) |
| **SEC-01** | **High** (ops) | Yes | Unrestricted Alchemy API keys committed in repo |
| **SEC-02** | **Medium** (ops) | Yes | Frontend `.env.production` / `.env.development` tracked in git |
| **SEC-03** | **Medium** | Yes | Governance proposal markdown can render raw HTML (`mui-markdown`) |
| **TEST-01** | Low | N/A | Foundry Migration tests break Linux builds (`Libraries` vs `libraries`) |
| **TEST-02** | Low | N/A | Misplaced Marketplace Hardhat assertion; `upgrade.t.sol` needs `FORKING_RPC` |

**Critical:** 0 **High (protocol):** 1 **Medium (protocol):** 2 **Ops/frontend High/Medium:** 3

---

## Test suite results

### Foundry (`protocol/`)

Environment: Foundry 1.7.1, Solc 0.8.25, local mock diamond (no mainnet fork for unit suite).

| Result | Count / notes |
|--------|----------------|
| Passed | **175** tests across Silo, Flood, Convert, PipelineConvert, Field, Marketplace listing, Gauge, Germination, Sun, Sunrise, Farm, Invariable, Invariants, Oracle, Whitelist |
| Failed | **1** — `UpgradeDiamond.setUp` requires `FORKING_RPC` (environment gap, not a product bug) |
| Compile blocker | Migration tests import `contracts/Libraries/LibBytes.sol` (wrong case); on Linux this prevents compiling the whole Foundry project unless those files are excluded |

Notable: existing `Flood.t.sol::testGerminationRainRoots` asserts `balanceOfRainRoots == 0` for a pre-rain germinating depositor but **never asserts `balanceOfPlenty == 0`**, which is exactly the BS-01 gap.

### Hardhat (`protocol/`)

Ran without fork against the in-process Hardhat network:

| Suite | Result |
|-------|--------|
| Ownership | 10/10 pass |
| Marketplace | 155 pass, 3 pending, **1 fail** (see TEST-02) |
| Silo + Season (+ Convert overlap) | 83 pass, 7 pending |
| Fertilizer + Tractor | 100 pass |

### SDK / UI

- SDK Jest: partially blocked — missing generated GraphQL artifacts / built `@beanstalk/sdk-core` & `@beanstalk/sdk-wells` (needs `yarn bootstrap` generate/build). `Workflow.test.ts` passed.
- UI / dex-ui automated suites were not fully bootstrapped; secrets and XSS review were static.

---

## Confirmed findings

### BS-01 — [HIGH] Flood plenty over-allocation (germinating roots)

**Location:**  
- `protocol/contracts/libraries/Silo/LibFlood.sol` — `balanceOfPlenty` (fallback branch ~221–225), `handleRainAndSops` (~135–166)  
- `protocol/contracts/libraries/Silo/LibSilo.sol` — `_mow` ends germination **before** Flood handling (~451–471)  
- `protocol/contracts/beanstalk/silo/SiloFacet/ClaimFacet.sol` — `_claimPlenty` (~95–104)

**Root cause:**  
Flood payouts are sized once using `rain.roots` (roots present at rain start). Accounts that deposited one season before rain are correctly **excluded** from that snapshot and from `rainRoots` (with an explicit germinating deduction).  

However, if the account never mows during rain (`lastRain == 0`), `balanceOfPlenty`’s fallback multiplies plenty-per-root by **current** `account.roots`. Because `_mow` finalizes germination first, those roots already include the just-finished germinating deposit — roots that were never funded in the WETH pool. Plenty is booked before `rainRoots` is ever set/corrected.

`fundsSafu` tracks system `plentyPerSopToken`, not Σ per-account plenty, so overbooking is invisible until claim time.

**Impact (executed PoC, discarded after run):**  
- Attacker with **0 rain roots** booked **~1279e18** plenty units while the Flood minted only **~51e18** WETH.  
- Attacker `claimPlenty` stole **~25.6 WETH**; remaining Beanstalk WETH (**~25.6**) was less than still-owed honest plenty (**~51.2**) → later honest claims revert (theft + DoS).

**Attack conditions:** Deposit in season N−1 → rain at N (deposit germinating) → Flood at N+1 → first mow after Flood → `claimPlenty` before honest holders. No flash loan; ~2 season window; capital recoverable if Flood never occurs.

**Confidence:** High (source + Foundry PoC).  
**Live on Arbitrum:** Yes.

**Recommended fix direction:** When booking plenty for `lastRain == 0`, exclude roots that finished germinating after the rain-start snapshot (mirror the `firstGerminatingRoots` deduction). Add `assertEq(balanceOfPlenty(...), 0)` to `testGerminationRainRoots` / `testSecondGerminationRainRoots`, plus an invariant `Σ booked plenty ≤ plentyPerSopToken`.

---

### BS-02 — [MEDIUM] Convert capacity double-count

**Location:** `protocol/contracts/libraries/Convert/LibConvert.sol`  
- `calculateConvertCapacityPenalty` / `calculatePerWellCapacity` return **cumulative** used (`stored + thisAmount`)  
- `applyStalkPenalty` then `.add`s that cumulative value onto the same storage slot again (~239–248)

**Impact:** Same-block converts after the first write `2U+A` instead of `U+A`. Capacity depletes ~3× as fast for equal-sized converts → premature grown-stalk penalties and earlier blocking of zero-penalty converts (peg-defense / UX griefing; not direct token theft).

**PoC measurement (discarded after run):**  
`used1 = 480740699`, `used2 = 1444796173`, ratio `used2/used1 * 1000 = 3005` (≈3×; correct additive accounting would be ≈2×).

**Confidence:** High. **Live:** Yes (`ConvertFacet` / `PipelineConvertFacet`).

**Fix:** Return **delta** (this convert’s amount) from the calculate helpers, or assign (do not add) the cumulative value in `applyStalkPenalty`.

---

### BS-03 — [MEDIUM] Missing Arbitrum sequencer uptime check

**Location:** `protocol/contracts/libraries/Oracle/LibChainlinkOracle.sol` (all `latestRoundData` / TWAP paths). No sequencer feed usage under `protocol/contracts`.

**Impact:** After sequencer downtime, stale Chainlink answers within `maxTimeout` can still be accepted for USD / Well BDV / convert ratio paths. Not attacker-triggerable alone; severity depends on outage coinciding with a real price move. Common L2 hardening gap — confirm against prior audit exclusions before Immunefi submission.

**Confidence:** High (control missing). **Live:** Yes.

---

### SEC-01 — [HIGH / operational] Unrestricted Alchemy keys in git

Verified live `eth_blockNumber` success (HTTP 200) with **no Origin**:

| Key (prefix) | Location |
|--------------|----------|
| `Kk7ktCQL…` | Root `package.json` → `anvil4tests` |
| `f6piiDvM…` | `projects/sdk/.../BlockchainUtils.ts`, `projects/sdk-wells/.../BlockchainUtils.ts`, **and** `projects/ui/src/pages/nft.tsx` (ships in client bundle) |

`5ubn94zT…` / prod UI Alchemy keys are origin-whitelisted (rejected here) — lower urgency but still should not live in git long-term.

**Impact:** Quota burn / cost abuse against project Alchemy accounts.

---

### SEC-02 — [MEDIUM / operational] Env files tracked; ignore gap

Tracked: `projects/ui/.env.production`, `projects/ui/.env.development`.  
`.gitignore` patterns cover `.env` / `.env.local` / `.env.*.local` but **not** `.env.production` / `.env.development`.

Contains Alchemy, The Graph, Snapshot, WalletConnect values. Domain-restricted Alchemy keys failed from this host (as documented). The Graph key returned `auth error: API key not found` at assessment time (possibly revoked) but the pattern remains unsafe.

---

### SEC-03 — [MEDIUM] Governance markdown HTML

`projects/ui` Snapshot proposal bodies → `MarkdownWrapper` / `mui-markdown` / `markdown-to-jsx` without `disableParsingRawHTML`. No `dangerouslySetInnerHTML` elsewhere found. Residual XSS risk for users viewing proposals (requires Snapshot space posting rights).

---

### TEST-01 — [LOW] Migration Foundry path casing

Imports `contracts/Libraries/LibBytes.sol` but file is `contracts/libraries/LibBytes.sol`. Breaks Foundry compile on case-sensitive filesystems (CI Linux).

### TEST-02 — [LOW] Marketplace Hardhat test quality

`Marketplace.test.js` → Pod Order → Fill → `"Fill Listing zero payment fails"` calls `fillPodListing(this.podListing, …)` where `this.podListing` is unset in that `beforeEach`. Production still enforces `"Marketplace: Zero payment."` in `Listing.sol`. Failure is a **bad test**, not a missing require.

`upgrade.t.sol` fails without `FORKING_RPC`.

---

## Reviewed and not reported as exploitable

| Topic | Verdict |
|-------|---------|
| Enroot active stalk for unripe BDV delta | By design (comments + long-lived unripe) |
| `L1TokenFacet` missing checks | L1 migration surface; not live Arbitrum diamond risk |
| Farm / Tractor / Marketplace reentrancy | Dual-lock + Invariable; intentional nested unlock under farm |
| DepotFacet without outer `nonReentrant` | Nested Beanstalk calls still guarded |
| GraphQL string building in UI | Whitelisted token addresses only — no user injection path found |
| Hardhat/Anvil private keys in SDK tests | Public Anvil defaults only |
| Diamond owner / pause centralization | Governance design risk, not a code bug |

---

## Methodology

1. Install toolchain (Yarn 4.1, Foundry 1.7.1); compile protocol contracts.  
2. Run Foundry suite (exclude Migration to work around casing); Hardhat Ownership / Marketplace / Silo / Season / Fertilizer / Tractor.  
3. Adversarial review of Flood, Convert capacity, Chainlink, Enroot, Marketplace, Farm/Tractor, Invariable gaps.  
4. Execute temporary Foundry PoCs for BS-01 and BS-02; remove PoCs (no code changes retained).  
5. Probe committed API keys against Alchemy / The Graph endpoints.  
6. Static review of UI markdown / env / SDK secret patterns.

---

## Recommendations (priority)

1. **Patch BS-01 immediately** and ship via diamondCut; add plenty assertions to existing Flood germination tests and a Σ-plenty ≤ pool invariant.  
2. **Fix BS-02** capacity write (delta vs assign) and add a same-block multi-convert regression.  
3. **Rotate and remove** unrestricted Alchemy keys from git; stop committing `.env.production` / `.env.development`; inject via CI secrets only.  
4. Add Chainlink L2 sequencer uptime + grace period (BS-03) if not already accepted as known residual risk.  
5. Disable raw HTML in governance markdown or sanitize with a strict allowlist.  
6. Fix Migration import casing so Foundry CI compiles on Linux; fix the misplaced Marketplace zero-payment test.

---

## Appendix — PoC log excerpts (verification only)

**BS-01**

```
attacker rain roots (should fund plenty): 0
attacker booked plenty (unbacked)      : 1279267088906859906000
WETH minted by flood (payout pool)     : 51191151829696906017
total booked plenty (all accounts)     : 1330458240736556811998
WETH stolen by attacker (0 rain roots) : 25585341778137198120
WETH remaining in Beanstalk            : 25605810051559707897
WETH still owed to honest holders      : 51191151829696905998
```

**BS-02**

```
used after 1st convert: 480740699
used after 2nd convert: 1444796173
used2/used1 * 1000 (buggy ~3000): 3005
```
