# Beanstalk System Test & Vulnerability Assessment

**Date:** 2026-07-24  
**Code version:** 3.0.1 (repo `master` @ assessment time)  
**Scope:** Protocol smart contracts (`protocol/`), SDK/UI/CI (cross-cutting), existing Foundry/Hardhat/Jest/Vitest suites  
**Constraint:** Read-only — **no production code was modified**  
**Bug bounty:** [Immunefi — Beanstalk](https://immunefi.com/bounty/beanstalk) (max 1,100,000 Beans)

---

## Executive summary

A comprehensive test pass plus adversarial review of Beanstalk identified **one High-severity live accounting bug** in Flood / Season of Plenty (SOP) plenty distribution, confirmed with a Foundry PoC that demonstrates both **theft of WETH Flood proceeds** and **denial-of-service on honest claimants**. Additional High/Medium findings affect **secrets management**, **governance UI XSS surface**, and **SDK permit defaults**. Existing protocol defenses (`Invariable` fund guards, dual reentrancy locks, Well whitelist checks) remain strong against naive drains.

| Severity | Count | Live protocol impact |
|----------|------:|----------------------|
| Critical (ops) | 1 class | Committed third-party API keys (not on-chain fund theft) |
| High | 1 confirmed on-chain + several off-chain | **BS-01 Flood plenty over-allocation** |
| Medium | Several | Anti-Lambda griefing, Flood MEV design, CI/deps |
| Low / Info | Several | Sequencer check gap, `claimPlenty` UX, build/test gaps |

**Top action:** Treat **BS-01** as Immunefi-ready (PoC executed in this assessment). Rotate all exposed API keys. Do not ship Snapshot markdown without HTML sanitization.

---

## Methodology

1. **Static review** of Silo/Flood/Convert/Farm/Tractor/Oracle/Diamond paths and UI/SDK/CI configs.
2. **Test execution**
   - Foundry (protocol): Flood, Silo, Convert, Sun, Cases, PipelineConvert subsets, etc.
   - Jest: `@beanstalk/sdk-core` (30/30 pass).
   - Vitest: UI util tests (blocked for most suites by unbuilt SDK packages).
   - Hardhat: contracts compiled successfully; full HH suite not completed in this environment (fork/RPC constraints).
3. **Adversarial PoC** (temporary, not committed): Foundry tests extending `FloodTest` to prove BS-01 theft + claim DoS.
4. **Caveats**
   - Prior Halborn / Trail of Bits / BIC-known issues are out of Immunefi scope — cross-check before submission.
   - Confirm live Arbitrum diamond facet bytecode matches this repo revision before production claims.
   - Flood rarity gates practical $ impact of Flood-only bugs; severity still meets Immunefi “theft / freezing of unclaimed yield.”

---

## Test results

### Protocol — Foundry

| Suite / area | Result | Notes |
|--------------|--------|-------|
| `Flood.t.sol` | **26/26 PASS** | Includes germination rain-roots tests; **does not assert `balanceOfPlenty` for zero-rainRoots accounts** (gap that hid BS-01) |
| Broad suite (excl. Migration compile breakage) | **175 PASS / 1 FAIL** | Fail: `upgrade.t.sol` — forks `FORKING_RPC`; with Arbitrum RPC, L1 diamond `0xC1E0…` is not a contract |
| Silo (`Silo.t.sol`, `Whitelist.t.sol`, oracles) | **22/22 PASS** | |
| Convert / PipelineConvert / Sun / Cases | PASS (included in broad run) | |
| Migration tests | **Do not compile on Linux** | Imports `contracts/Libraries/...` (capital L); real path is `contracts/libraries/` — case-sensitivity bug in tests |

### Protocol — Hardhat

- `yarn hardhat compile`: **success** (293 Solidity files; mock facet size warnings only).
- Full `yarn test` not fully executed here (long fork-dependent suite).

### SDK / UI

| Project | Result | Notes |
|---------|--------|-------|
| `sdk-core` | **30/30 PASS** | `TokenValue.test.ts` |
| `sdk` | Many suites **fail to compile** | TS2339: `BeanstalkToken` missing `.amount` / `.fromBlockchain` in silo tests — test/SDK API drift |
| `ui` vitest | 1 PASS / 3 FAIL | Failures: unresolved `@beanstalk/sdk` / `@beanstalk/sdk-core` package entrypoints (workspace not built for UI) |

### Tooling defects discovered while testing

1. **Foundry Migration import path case** — `contracts/Libraries` vs `contracts/libraries` breaks compile on case-sensitive filesystems.
2. **`foundry.toml` remapping** references `@wells/=node_modules/@beanstalk/wells1.1/` but installed packages are `wells` / `wells1.2`.
3. **`upgrade.t.sol`** assumes Ethereum mainnet diamond at `0xC1E088…`; fails against Arbitrum fork URL.
4. **Existing Flood tests** assert `rainRoots == 0` for germinating depositors but never check plenty balances — regression gap for BS-01.

---

## Findings

### BS-01 — [HIGH] Flood plenty over-allocation via germinating roots (`LibFlood.balanceOfPlenty`)

**Status:** Confirmed with executable PoC (theft + DoS).  
**Live:** Yes (logic present in current `LibFlood.sol`).  
**Category:** Accounting — theft of unclaimed Flood yield + freezing of unclaimed yield.

#### Affected code

- `protocol/contracts/libraries/Silo/LibFlood.sol` — `balanceOfPlenty` fallback branch (~221–225) multiplies by **current** `s.accts[account].roots` with **no** germination deduction.
- Contrast rain-tracking branch (~157–166, ~209–214): correctly uses `rainRoots` after deducting `firstGerminatingRoots`.
- Ordering enabler: `protocol/contracts/libraries/Silo/LibSilo.sol` `_mow` runs `endAccountGermination` **before** `LibFlood.handleRainAndSops`, so current roots already include just-finished germinating roots when plenty is booked.
- Loss site: `protocol/contracts/beanstalk/silo/SiloFacet/ClaimFacet.sol` `_claimPlenty` — checked `plentyPerSopToken[sopToken] -= plenty` / ERC20 transfer.

#### Root cause

SOP payout pool is sized once: `sops[rainStart][well] = amountOut * SOP_PRECISION / rain.roots`, where `rain.roots` excludes germinating deposits.

An account that deposits **one season before rain**, never mows during rain (`lastRain == 0`), then mows after the Flood takes the fallback branch and is credited:

```text
plenty += plentyPerRoot * account.roots / SOP_PRECISION
```

with `account.roots` inflated by roots that were **never** in `rain.roots`. Total booked plenty across accounts can exceed `plentyPerSopToken` / physical WETH.

#### PoC results (Foundry, extending `FloodTest`; not committed)

| Scenario | Outcome |
|----------|---------|
| Deposit 500 BEAN one season before rain; Flood; mow after SOP; `claimPlenty` | **PASS:** `rainRoots == 0`, `plenty > 0`, **stolen WETH > 0**; at least one honest `claimPlenty` **reverts** (DoS) |
| Deposit 100k BEAN (oversized) | Booked attacker plenty **>** Beanstalk WETH balance (`assertGt` PASS); claim would fail with `ERC20InsufficientBalance` (e.g. booked ~127.9 ETH vs ~51.2 ETH on hand for mid-size case) |

Attack requires observing rain onset (oversaturation + pod rate conditions) and holding Silo capital across ~2 seasons — no flash loan required; capital remains withdrawable if Flood never occurs.

#### Impact

- Theft of Flood WETH/wstETH from the fixed pool.
- Last honest claimants revert (underflow / insufficient balance) → freezing of unclaimed yield.
- Evades `Invariable` on the attacker’s own claim (pool accounting and balance decrement together); deficit surfaces for subsequent claimants.

#### Suggested fix direction (not implemented)

Align the `lastSop > lastUpdate` branch with the rain path: use germination-adjusted roots (or require rain-roots snapshot) instead of raw `account.roots`. Add Foundry assertions that `rainRoots == 0 ⇒ plenty == 0` for the germinating-before-rain scenario.

#### Known-issue note

BIC #32092 / #32373 addressed **different** Flood/germination ordering and `roots == 0` early-return bugs. Those appear mitigated in-tree; **BS-01 is a residual inconsistency in the non-rain (`lastRain == 0`) plenty branch** and was not covered by `testGerminationRainRoots` (asserts roots only).

---

### BS-02 — [HIGH / Design] Flood SOP swap uses instantaneous `deltaB` with `minAmountOut = 0`

**Location:** `LibFlood.sopWell` — `IWell.swapFrom(..., 0, ...)` after `LibDeltaB.currentDeltaB`.

**Impact:** During Rain/Flood, MEV/searchers can manipulate spot Well reserves around `sunrise` and extract value from the unprotected Bean→token sale; loss socialized onto Stalkholders via reduced Plenty.

**Exploitability:** Gated by Flood rarity; Sunrise intentionally must not revert on slippage. Treat as known design tension / economic risk rather than a novel logic bug, but material when Flooding.

---

### BS-03 — [MEDIUM] Permissionless Anti-Lambda-Lambda BDV decrease

**Location:** `ConvertFacet.convert` + `LibLambdaConvert` / `LibConvertData.antiLambdaConvert` (`decreaseBDV = true`, third-party `account`).

**Impact:** Any address can force-update another account’s deposit BDV downward when underlying BDV has fallen, burning victim Stalk/Roots share. Documented as intentional (“any user can convert on behalf of an account”) but enables **griefing / relative dilution**.

---

### BS-04 — [CRITICAL — Operational] Third-party API keys committed to git

Tracked files contain live-looking credentials (domain-restricted notes do **not** prevent repo clone abuse):

| Location | Keys |
|----------|------|
| `projects/ui/.env.production` | Alchemy, The Graph, Snapshot |
| `projects/ui/.env.development` | Alchemy, The Graph, Snapshot, WalletConnect project id |
| Root `package.json` `anvil` / `anvil4tests` scripts | Alchemy Arbitrum URLs with embedded keys |
| `projects/ui/src/constants/links.ts`, `nft.tsx`, SDK test utils | Hardcoded Alchemy / The Graph path segments |

`.gitignore` ignores `.env` but **not** `.env.production` / `.env.development`.

**Recommendation:** Rotate all exposed keys immediately; stop tracking env files; load fork URLs from local `.env` only (CLI `anvil.sh` pattern is better).

---

### BS-05 — [HIGH — Web] Snapshot proposal markdown rendered without disabling raw HTML

**Location:** `projects/ui/src/components/Governance/Proposal/index.tsx` → `MarkdownWrapper` (`mui-markdown` / `markdown-to-jsx`) without `disableParsingRawHTML` / DOMPurify.

**Impact:** A malicious Snapshot proposal body can attempt XSS against users of `app.bean.money` viewing governance content.

---

### BS-06 — [HIGH — SDK] Permit defaults and wrong EIP-712 domain

1. `projects/sdk/src/lib/tokens.ts` / `silo.ts` — permit `_deadline` defaults to `MAX_UINT256` (effectively immortal signatures).
2. `projects/sdk/src/lib/silo/utils.permit.ts` — Silo EIP-712 `chainId: 1` and L1 verifying contract hardcoded (FIXME comments remain) after L2 migration — broken/confusing permits on Arbitrum.

---

### BS-07 — [HIGH — CI] Protocol workflow auto-commits to PR branches

`.github/workflows/ci.protocol.yaml` checks out `github.head_ref` and uses `stefanzweifel/git-auto-commit-action` after unpinned `yarn add prettier`. Mutates contributor branches; supply-chain risk from unpinned CI installs; Actions pinned to mutable tags not SHAs.

---

### BS-08 — [LOW] `calculateSopPerWell` ungarded `/(i - 1)`

`LibFlood.calculateSopPerWell` (~429): when `i == 1` and `shaveToLevel > wellDeltaBs[0].deltaB`, division by zero can revert Sunrise. Duplicate unreachable branch (~416–421). Low practical likelihood given sorting/ΔB constraints; still unsafe.

---

### BS-09 — [LOW] `claimPlenty` does not mow / accrue

`ClaimFacet.claimPlenty` reads stored plenty only; view `balanceOfPlenty` can be nonzero until the user mows. Integration/UX footgun, not direct theft.

---

### BS-10 — [LOW] No Arbitrum sequencer-uptime check in Chainlink path

`LibChainlinkOracle` has no L2 sequencer uptime feed check. Common L2 finding; often known to auditors — verify exclusion list before bounty claim.

---

### BS-11 — [MEDIUM] Dependency / frontend toolchain signals

- UI `axios@0.27.2` (SSRF/credential-leak CVE class on older axios).
- Vite 5.1.x pins; ethers v5 across packages.
- UI infinite ERC-20 approvals (`SmartSubmitButton` → `MAX_UINT256`) — intentional UX, residual wallet risk.

---

### Areas reviewed with no new Critical on-chain drain

- Diamond two-step ownership; `diamondCut` / pause owner-gated.
- Tractor EIP-712 domain includes chainId/verifyingContract; nonce windows enforced; operator cannot escalate to owner cuts via `msg.sender`.
- Farm `delegatecall` preserves `msg.sender`; intentional temporary reentrancy unlock for Pipeline nested calls.
- Well converts gated by `LibWell.isWell`; Pipeline leftover assets intentionally public (integrator risk).
- Convert capacity uses `LibArbitrum.blockNumber()` (prior L1 `block.number` issue appears addressed).

---

## Prioritization

| Priority | ID | Action |
|----------|-----|--------|
| P0 | BS-01 | Prepare Immunefi submission with PoC + fix; ship facet cut |
| P0 | BS-04 | Rotate & purge committed API keys; rewrite git history or accept burn |
| P1 | BS-05 | Sanitize Snapshot markdown in UI |
| P1 | BS-06 | Fix Silo permit domain; default finite deadlines |
| P2 | BS-02 | Document / consider SOP slippage or TWA sizing policy |
| P2 | BS-03 | Revisit Anti-Lambda permission model or opt-in |
| P2 | BS-07 | Lock down CI permissions; pin Actions; drop unpinned `yarn add` |
| P3 | BS-08–11 | Hardening, deps, UX |

---

## Immunefi checklist (for BS-01)

- [x] Root cause identified with file/line evidence  
- [x] Impact maps to in-scope: theft + freezing of unclaimed yield  
- [x] Runnable PoC executed (Foundry on `FloodTest` harness)  
- [ ] Fix patch prepared (out of scope for this write-up — no code changes)  
- [ ] Confirm not listed in [Beanstalk Audits](https://github.com/BeanstalkFarms/Beanstalk-Audits) / BIC known set  
- [ ] Confirm live Arbitrum facet bytecode matches assessed `LibFlood`  

---

## Appendix A — Commands used (representative)

```bash
# Foundry Flood suite
cd protocol && forge test --match-path 'test/foundry/sun/Flood.t.sol'

# Broad Foundry (Migration tests break compile on Linux case paths)
forge test --no-match-contract 'Reseed|L1Receiver|Migration'

# SDK-core
yarn sdk-core:test

# Hardhat compile
cd protocol && yarn hardhat compile
```

Temporary BS-01 PoC files were created under `protocol/test/foundry/sun/` during assessment and **removed before commit** so this PR contains documentation only.

---

## Appendix B — Defense observations

Beanstalk’s `Invariable` modifiers (`fundsSafu`, flow/supply guards) and Silo mow-before-mutate patterns defeat many “transfer more than owed” exploits. Successful attacks must corrupt **internal entitlement accounting** that is not yet a watched external balance (Roots, Plenty, Stalk, convert capacity) or abuse economic surfaces around oracles/SOP. BS-01 fits that pattern: it inflates booked Plenty beyond the funded pool.
