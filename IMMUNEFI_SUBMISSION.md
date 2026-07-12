# Immunefi Submission — Beanstalk

> Copy-paste-ready write-up for https://immunefi.com/bounty/beanstalk
> Prepared 2026-07-12 · Code version 3.0.1 · Finding ID (internal): BS-01

---

## Field-by-field for the Immunefi form

| Immunefi field | Value |
|---|---|
| **Project** | Beanstalk |
| **Severity** | **High** |
| **Impact (in-scope)** | Theft of unclaimed yield **and** permanent freezing of unclaimed yield (Season-of-Plenty WETH/wstETH proceeds) |
| **Target / Asset** | Beanstalk Diamond (Arbitrum) — `LibFlood` (Silo) logic. Affected source: `protocol/contracts/libraries/Silo/LibFlood.sol` |
| **Bug type** | Accounting error / broken invariant in Flood (Season of Plenty) plenty distribution |
| **Has PoC?** | Yes — Foundry test (below) |
| **Has fix?** | Yes — patch (below) |

---

## Title

Flood (Season of Plenty) over-allocates plenty to germinating roots — `LibFlood.balanceOfPlenty` credits Flood proceeds on current roots without the germination deduction, enabling theft of other stalkholders' WETH/wstETH and a claim denial-of-service.

## Summary

When Beanstalk becomes oversaturated (price above peg, Pod Rate < 5%), a **Flood / Season of Plenty (SOP)** mints Beans, sells them into the Bean:ETH / Bean:wstETH Wells, and distributes the resulting **WETH/wstETH proceeds** to Silo stalkholders in proportion to their *roots at the moment rain started* (`rain.roots`). The payout pool (`plentyPerSopToken`) is a **fixed** amount sized to that snapshot.

`LibFlood.balanceOfPlenty` computes an account's share in two branches. The rain-tracking branch correctly excludes roots that were still **germinating** at the snapshot (via `firstGerminatingRoots`). The fallback branch (used when an account did not mow during rain) does **not** — it multiplies by the account's **current** roots, which `LibSilo._mow` has *already* inflated with roots that finished germinating on this very mow. As a result, a depositor who enters the Silo **one season before rain starts** — and is therefore excluded from `rain.roots` — is nonetheless credited a full share of the Flood pool.

Because the pool is fixed, this over-allocation is **stolen from honest stalkholders**: the attacker claims WETH it is not entitled to, and the last honest `claimPlenty` reverts on a checked underflow — a denial of service on other users' funds.

## Affected code

**`protocol/contracts/libraries/Silo/LibFlood.sol` — `balanceOfPlenty` (lines 221–225):**

```solidity
// Handle and SOPs that started + ended before after last Silo update.
if (s.sys.season.lastSop > s.accts[account].lastUpdate) {
    uint256 plentyPerRoot = s.sys.sop.sops[s.sys.season.lastSop][well].sub(previousPPR);
    plenty = plenty.add(plentyPerRoot.mul(s.accts[account].roots).div(C.SOP_PRECISION));
    //                                    ^^^^^^^^^^^^^^^^^^^^^^^ current roots, NOT germination-adjusted
}
```

Contrast the rain-tracking path, which **does** deduct germinating roots
(`LibFlood.sol` lines 157–166):

```solidity
if (s.sys.season.rainStart - 1 == lastUpdate) {
    if (firstGerminatingRoots > 0) {
        // ...Beanstalk will not allocate plenty to this deposit, and thus the roots
        // needs to be deducted from the sop roots.
        s.accts[account].sop.rainRoots = s.accts[account].sop.rainRoots.sub(firstGerminatingRoots);
    }
}
```

The two are inconsistent, and the developers were aware that current roots are
inflated at this point — verbatim comment at `LibFlood.sol:169-170`:
*"s.accts[account].roots includes newly finished germinating roots from a fresh deposit @ season before rainStart."*

**Ordering that makes it exploitable — `protocol/contracts/libraries/Silo/LibSilo.sol` `_mow`:** `endAccountGermination` (line 454) runs **before** `LibFlood.handleRainAndSops` (line 471), so the just-germinated roots are already live in `s.accts[account].roots` when plenty is computed.

**Loss realized — `protocol/contracts/beanstalk/silo/SiloFacet/ClaimFacet.sol` `_claimPlenty` (line ~104):**

```solidity
s.sys.sop.plentyPerSopToken[address(sopToken)] -= plenty; // checked; underflows for the last honest claimant
```

## Impact

- **Theft of unclaimed yield.** An attacker with **zero** legitimate rain-roots claims WETH/wstETH from the fixed Flood pool that belongs to honest stalkholders. Magnitude ≈ `amountOut × R_attacker / rain.roots`; by depositing large just before rain, `R_attacker` can be a significant fraction of `rain.roots`.
- **Permanent/temporary freezing of unclaimed yield (claim DoS).** Total booked plenty exceeds `plentyPerSopToken`, so once enough is claimed the checked subtraction in `_claimPlenty` underflows and the last honest claimant's `claimPlenty` **reverts** — their earned Flood proceeds are unclaimable.
- No `Invariable` guard prevents it: `mow` is a pure storage write; the attacker's own claim keeps the pool and the WETH balance decremented together (so `fundsSafu`/`oneOutFlow` pass); the deficit only surfaces for the *next* claimant.

## Attack scenario

Seasons are hourly on Arbitrum and rain onset is on-chain observable (`P > 1` and Pod Rate < 5%). No flash loan is required; the attacker's capital is fully recoverable afterward.

1. **Season N-1:** attacker deposits a large amount of BEAN into the Silo. (Ordinary deposit; if rain never comes there is no loss and the deposit is withdrawable.)
2. **Season N (sunrise):** rain starts. The N-1 deposit is still germinating, so it is **excluded** from `rain.roots = silo.roots`.
3. **Season N+1 (sunrise):** rain persists → a Season of Plenty mints Beans, sells them for WETH, and stores `sops[N][well] = amountOut · 1e30 / rain.roots`.
4. Attacker **does not mow during rain** (keeps `lastRain == 0`).
5. **After N+1:** attacker mows. `_mow` runs `endAccountGermination` (finalizing the deposit into `roots`), then `handleRainAndSops` → `balanceOfPlenty` takes the `lastRain == 0` fallback branch and books plenty on the inflated `roots`. Attacker calls `claimPlenty` and withdraws WETH it was never entitled to.
6. Honest snapshot stalkholders find the pool short; the last to claim reverts.

## Proof of Concept

A self-contained Foundry PoC is provided:
**`protocol/test/foundry/sun/BS01FloodPlentyPoC.t.sol`**

Run:
```bash
cd protocol
forge test --match-test test_PoC_BS01 -vvv
```

It inherits the project's own `FloodTest` harness and mirrors the existing
`FloodTest.testGerminationRainRoots` (which already asserts
`balanceOfRainRoots(users[3]) == 0` for this exact scenario but never checks
`balanceOfPlenty`).

- `test_PoC_BS01_germinatingRootsBookPlentyWithoutRainRoots` asserts, after the Flood, that the attacker has `balanceOfRainRoots == 0` **yet** `balanceOfPlenty > 0`, and that the sum of all accounts' booked plenty **exceeds** the WETH the Flood actually minted (insolvency by construction).
- `test_PoC_BS01_realizedTheftAndClaimDoS` has the attacker (0 rain-roots) claim WETH, then asserts the WETH remaining in Beanstalk is **less** than what honest holders are still owed (theft realized / claim DoS).

## Recommended fix

Bring the fallback branch to parity with the rain-roots deduction: exclude roots that finished germinating on this mow but postdate the rain-start snapshot. Because `balanceOfPlenty` is a view without `firstGerminatingRoots`, fix at the booking site in `handleRainAndSops` and thread the corrected root count through.

**`protocol/contracts/libraries/Silo/LibFlood.sol`**

*1) Add a 3-arg overload and delegate the existing signature (preserves the external `SiloGettersFacet.balanceOfPlenty` getter unchanged):*

```solidity
function balanceOfPlenty(address account, address well) internal view returns (uint256 plenty) {
    AppStorage storage s = LibAppStorage.diamondStorage();
    return balanceOfPlenty(account, well, s.accts[account].roots);
}

function balanceOfPlenty(
    address account,
    address well,
    uint256 accountRoots
) internal view returns (uint256 plenty) {
    AppStorage storage s = LibAppStorage.diamondStorage();
    Account storage a = s.accts[account];
    plenty = a.sop.perWellPlenty[well].plenty;
    uint256 previousPPR;

    // ... Block A unchanged (uses a.sop.rainRoots) ...

    // Handle any SOPs that started + ended before/after last Silo update.
    if (s.sys.season.lastSop > s.accts[account].lastUpdate) {
        uint256 plentyPerRoot = s.sys.sop.sops[s.sys.season.lastSop][well].sub(previousPPR);
        plenty = plenty.add(plentyPerRoot.mul(accountRoots).div(C.SOP_PRECISION)); // was s.accts[account].roots
    }
}
```

*2) In `handleRainAndSops`, compute germination-adjusted roots and pass them in:*

```solidity
if (s.sys.season.lastSopSeason > lastUpdate) {
    // Roots that finished germinating on THIS mow but were deposited the season before
    // rain started postdate the rain.roots snapshot and must not receive plenty —
    // mirror the rainRoots deduction below (lines ~157-166).
    uint256 plentyRoots = s.accts[account].roots;
    if (s.sys.season.rainStart - 1 == lastUpdate && firstGerminatingRoots > 0) {
        plentyRoots = plentyRoots.sub(firstGerminatingRoots);
    }
    address[] memory tokens = LibWhitelistedTokens.getSoppableWellLpTokens();
    for (uint i; i < tokens.length; i++) {
        s.accts[account].sop.perWellPlenty[tokens[i]].plenty = balanceOfPlenty(
            account,
            tokens[i],
            plentyRoots
        );
    }
    s.accts[account].lastSop = s.sys.season.lastSop;
}
```

**Regression tests:** add `assertEq(balanceOfPlenty(user, well), 0)` to
`FloodTest.testGerminationRainRoots` / `testSecondGerminationRainRoots`, and add an
invariant that per-token `Σ booked plenty ≤ plentyPerSopToken`. After applying the
fix, the PoC's bug assertions flip: `balanceOfPlenty(attacker) == 0` and the honest
claims all succeed.

## Notes on severity

This maps to Immunefi **High** — "Theft of unclaimed yield" and "Permanent freezing of unclaimed yield." It is gated on a Flood actually occurring (an on-chain, observable but not attacker-forced condition), which is why it is High rather than Critical. The stolen value is other stalkholders' Flood proceeds (real WETH/wstETH), and the claim DoS freezes honest holders' earned yield.

## References

- `protocol/contracts/libraries/Silo/LibFlood.sol` — `balanceOfPlenty` (191–226), `handleRainAndSops` (127–186)
- `protocol/contracts/libraries/Silo/LibSilo.sol` — `_mow` (443–475; `endAccountGermination` @454 before `handleRainAndSops` @471)
- `protocol/contracts/beanstalk/silo/SiloFacet/ClaimFacet.sol` — `_claimPlenty` (~96–108)
- PoC: `protocol/test/foundry/sun/BS01FloodPlentyPoC.t.sol`
- Existing test that reveals the gap: `protocol/test/foundry/sun/Flood.t.sol::testGerminationRainRoots`

---

# Pre-submission checklist (do these before you submit)

1. **[Required] Run the PoC.** `cd protocol && forge test --match-test test_PoC_BS01 -vvv`. Confirm the assertions pass and capture the console logs (attacker rain-roots = 0, booked plenty > 0, total booked > WETH pool). If the season sequence needs a minor tweak (an extra `rainSunrise`/`mow`), the `assertGt(wethPool, 0, "precondition...")` guard will pinpoint it. **A passing PoC is what earns the top of the reward band — do not submit without it.**
2. **[Required] Check the exclusion list.** Search `github.com/BeanstalkFarms/Beanstalk-Audits` (Halborn + Trail of Bits) for any note on Flood / Season of Plenty / germination / `balanceOfPlenty` / rain roots. The program **excludes** issues already reported there. This finding touches the germination redesign, which was audited — confirm it is not a duplicate.
3. **[Recommended] Confirm it affects the live deployment.** Verify the deployed Beanstalk Diamond on Arbitrum still routes `mow`/`claimPlenty` through this `LibFlood` bytecode (i.e., no post-2025-06-19 governance `diamondCut` changed it). The repo is current with GitHub master, but on-chain state is authoritative.
4. **[Recommended] Attach the fix.** Include the patch above; the Beanstalk program pays up to the max only *with* code implementing the fix. Optionally apply it locally and show the PoC assertions flip (bug → fixed).
5. **[Logistics] Immunefi account + KYC.** Register at immunefi.com, complete any KYC/KYB the program requires for payout, and have an Arbitrum address ready to receive Beans (the bounty pays in Beans).
6. **[Submit]** Open the report at https://immunefi.com/bounty/beanstalk with: this write-up, the PoC file (and the exact `forge` command + console output), the fix patch, and the fork/commit you tested against (repo `35614ec`).
7. **[Etiquette]** Do not publicly disclose (keep your fork branch private) until the Beanstalk Immunefi Committee has processed the report.
