//! SDK parity fixture binary for percolator-prog.
//!
//! Emits the JSON that `percolator-sdk/scripts/check-parity-fixtures.mjs`
//! compares against `percolator-sdk/specs/wrapper-tags.json`.
//!
//!   cargo run --quiet --bin sdk_parity_fixtures
//!
//! #375: this binary did not exist, so the Parity Gate's `percolator-prog` target
//! failed with `cargo run failed` on every run since at least 2026-08-23 — with a
//! second cause on top, since the job did not check out the `percolator` engine
//! this crate depends on by path. ABI drift in the wrapper had NO automated
//! detection at all.
//!
//! ── WHY THIS PROBES `decode` RATHER THAN READING THE SOURCE ──────────────────
//!
//! The obvious implementation is to parse the `match tag` arms. Do not: while
//! writing this fixture, a regex over `N => Self::Variant` reported 69 tags and
//! concluded that `BatchTradeNoCpi`/`BatchTradeCpi` (66/67) did not exist and that
//! the SDK spec had invented them. Both DO exist — they are dispatched in block
//! form (`66 => { ... }`), which the pattern silently skipped. A parser that is
//! wrong about the dispatcher produces a spec that is confidently wrong, which is
//! worse than no gate at all.
//!
//! Asking `Instruction::decode` cannot make that mistake. Every tag byte is probed
//! with candidate payload lengths and we record which variant comes back, so the
//! answer comes from the same code path the runtime uses.
//!
//! The variant NAMES below are the one hand-written part, and deliberately not the
//! part that drifts: the tag->variant binding is discovered at runtime, so
//! renumbering is caught even though the names are spelled out. A renamed variant
//! fails to compile, which is its own alarm.
//!
//! No serde: this crate builds an on-chain program, so the JSON is emitted
//! directly rather than adding a dependency to the program's graph for a dev-only
//! binary.

use percolator_prog::ix::Instruction;

/// Highest tag byte probed: derived from the program's own `ALL_NAMED_TAGS` (the
/// compile-time distinct list every new tag is added to), never below the old fixed
/// probe range. Council 2026-12-07 finding 7: the old fixed `127` silently missed tag
/// 130 (`CloseRecoveryLegAtMark`).
const MAX_TAG: u8 = {
    let tags = percolator_prog::constants::ALL_NAMED_TAGS;
    let mut max = 127u8;
    let mut i = 0;
    while i < tags.len() {
        if tags[i] > max {
            max = tags[i];
        }
        i += 1;
    }
    max
};
/// Payload lengths tried per tag, in bytes.
///
/// This MUST exceed the largest instruction body or a live tag is silently
/// reported as a gap. `InitMarket` is the largest at 218 bytes
/// (1 u16 + 15 u64 + 6 u128), and a first draft of this file capped the probe at
/// 200 and duly reported tag 0 as unallocated. The canary in `main` now makes
/// that specific mistake impossible to ship.
const MAX_PAYLOAD: usize = 512;

/// FOUR NAMES ARE DELIBERATELY THE SDK'S, NOT THE PROGRAM'S.
///
///   tag 3  Deposit             -> "DepositCollateral"
///   tag 4  Withdraw            -> "WithdrawCollateral"
///   tag 5  PermissionlessCrank -> "KeeperCrank"
///   tag 8  ClosePortfolio      -> "CloseAccount"
///
/// These are NOT drift. `DepositCollateral`, `WithdrawCollateral` and
/// `KeeperCrank` have never appeared in this crate's source at any commit; they
/// are the SDK's own vocabulary, declared as such (`@alias DepositCollateral
/// @since v12.x alias` in `src/abi/instructions.ts`) and keyed on by
/// `test/parity-fixtures.test.ts`.
///
/// Emitting the program names here would rename four entries of the SDK's public
/// surface to fix nothing: this gate exists to catch a TAG being renumbered or an
/// instruction appearing/disappearing, and the tag binding below is discovered by
/// probing `decode`, so it is caught either way. Renaming a variant in the program
/// still breaks the build at the match arm.
fn variant_name(ix: &Instruction) -> &'static str {
    match ix {
        // growth-v19: the optional-trailer forms are the SAME tags (0 / 94), same names.
        // v2.2: tag 0 growth / lot / rent / band trailer forms are all the same tag.
        Instruction::InitMarket { .. }
        | Instruction::InitMarketV19 { .. }
        | Instruction::InitMarketLotV22 { .. }
        | Instruction::InitMarketV22 { .. } => "InitMarket",
        Instruction::InitPortfolio { .. } => "InitPortfolio",
        Instruction::Deposit { .. } => "DepositCollateral",
        Instruction::Withdraw { .. } => "WithdrawCollateral",
        // inv045r2: the catch-up flag byte is the same tag 5, same name.
        Instruction::PermissionlessCrank { .. } | Instruction::PermissionlessCrankCatchup { .. } => "KeeperCrank",
        Instruction::TradeNoCpi { .. } => "TradeNoCpi",
        Instruction::TradeCpi { .. } => "TradeCpi",
        Instruction::BatchTradeNoCpi { .. } => "BatchTradeNoCpi",
        Instruction::BatchTradeCpi { .. } => "BatchTradeCpi",
        Instruction::SetMatcherConfig { .. } => "SetMatcherConfig",
        Instruction::ClosePortfolio { .. } => "CloseAccount",
        Instruction::TopUpInsurance { .. } => "TopUpInsurance",
        Instruction::TopUpInsuranceDomain { .. } => "TopUpInsuranceDomain",
        Instruction::CloseSlab { .. } => "CloseSlab",
        Instruction::ResolveMarket { .. } => "ResolveMarket",
        Instruction::TopUpBackingBucket { .. } => "TopUpBackingBucket",
        Instruction::WithdrawBackingBucket { .. } => "WithdrawBackingBucket",
        Instruction::ConvertReleasedPnl { .. } => "ConvertReleasedPnl",
        Instruction::CloseResolved { .. } => "CloseResolved",
        Instruction::UpdateAuthority { .. } => "UpdateAuthority",
        Instruction::UpdateAssetAuthority { .. } => "UpdateAssetAuthority",
        Instruction::UpdateLiquidationFeePolicy { .. } => "UpdateLiquidationFeePolicy",
        Instruction::UpdateMaintenanceFeePolicy { .. } => "UpdateMaintenanceFeePolicy",
        Instruction::UpdateBackingFeePolicy { .. } => "UpdateBackingFeePolicy",
        Instruction::UpdateTradeFeePolicy { .. } => "UpdateTradeFeePolicy",
        Instruction::UpdateFeeRedirectPolicy { .. } => "UpdateFeeRedirectPolicy",
        Instruction::UpdateInsuranceWithdrawPolicy { .. } => "UpdateInsuranceWithdrawPolicy",
        Instruction::UpdateMarketInitFeePolicy { .. } => "UpdateMarketInitFeePolicy",
        Instruction::WithdrawBackingBucketEarnings { .. } => "WithdrawBackingBucketEarnings",
        Instruction::SyncBackingDomainLedger { .. } => "SyncBackingDomainLedger",
        Instruction::SyncInsuranceLedger { .. } => "SyncInsuranceLedger",
        Instruction::ConfigurePermissionlessResolve { .. } => "ConfigurePermissionlessResolve",
        Instruction::ResolveStalePermissionless { .. } => "ResolveStalePermissionless",
        Instruction::ConfigureHybridOracle { .. } => "ConfigureHybridOracle",
        Instruction::ConfigureEwmaMark { .. } => "ConfigureEwmaMark",
        Instruction::PushEwmaMark { .. } => "PushEwmaMark",
        Instruction::ConfigureAuthMark { .. } => "ConfigureAuthMark",
        // G8: the 44-byte depth form is the same tag 63, same name.
        // D8: the trailing HELD flag byte is the same tag 63, same name.
        Instruction::PushAuthMark { .. }
        | Instruction::PushAuthMarkDepth { .. }
        | Instruction::PushAuthMarkFlagged { .. } => "PushAuthMark",
        Instruction::ForceCloseAbandonedAsset { .. } => "ForceCloseAbandonedAsset",
        Instruction::CloseRecoveryLegAtMark { .. } => "CloseRecoveryLegAtMark",
        Instruction::RestartAssetOracle { .. } => "RestartAssetOracle",
        Instruction::UpdateAssetLifecycle { .. } => "UpdateAssetLifecycle",
        Instruction::WithdrawInsurance { .. } => "WithdrawInsurance",
        Instruction::WithdrawInsuranceAsset { .. } => "WithdrawInsuranceAsset",
        Instruction::CureAndCancelClose { .. } => "CureAndCancelClose",
        Instruction::ForfeitRecoveryLeg { .. } => "ForfeitRecoveryLeg",
        Instruction::RebalanceReduce { .. } => "RebalanceReduce",
        Instruction::FinalizeResetSide { .. } => "FinalizeResetSide",
        Instruction::ClaimResolvedPayoutTopup { .. } => "ClaimResolvedPayoutTopup",
        Instruction::RefineResolvedUnreceiptedBound { .. } => "RefineResolvedUnreceiptedBound",
        Instruction::SyncMaintenanceFee { .. } => "SyncMaintenanceFee",
        Instruction::UpdateBaseUnitMints { .. } => "UpdateBaseUnitMints",
        Instruction::SwapSecondaryForPrimary { .. } => "SwapSecondaryForPrimary",
        Instruction::CreateLpVault { .. } => "CreateLpVault",
        Instruction::DepositToLpVault { .. } => "DepositToLpVault",
        Instruction::RebalanceLpVaultBacking { .. } => "RebalanceLpVaultBacking",
        Instruction::RequestRedeemLpShares { .. }
        | Instruction::RequestRedeemLpSharesV22 { .. } => "RequestRedeemLpShares",
        Instruction::ExecuteRedemption { .. }
        | Instruction::ExecuteRedemptionV22 { .. } => "ExecuteRedemption",
        Instruction::LpVaultCrankFees { .. } => "LpVaultCrankFees",
        Instruction::SetLpVaultPaused { .. } => "SetLpVaultPaused",
        Instruction::CloseLpVault { .. } => "CloseLpVault",
        Instruction::CancelRedemption { .. } => "CancelRedemption",
        Instruction::TransferPortfolioOwnership { .. } => "TransferPortfolioOwnership",
        Instruction::SetNftProgramId { .. } => "SetNftProgramId",
        Instruction::UnwrapEscrowedPortfolio { .. } => "UnwrapEscrowedPortfolio",
        Instruction::InitMatcherCtx { .. } => "InitMatcherCtx",
        Instruction::WithdrawProtocolFee { .. } => "WithdrawProtocolFee",
        Instruction::SetProtocolFeeAuthority { .. } => "SetProtocolFeeAuthority",
        Instruction::UpdateFeeSplit { .. } => "UpdateFeeSplit",
        Instruction::WithdrawInsuranceReserveToStake { .. } => "WithdrawInsuranceReserveToStake",
        Instruction::UpdateMaintenanceFeePerSlot { .. } => "UpdateMaintenanceFeePerSlot",
        Instruction::ExpireBackingBucket { .. } => "ExpireBackingBucket",
        Instruction::WithdrawCreatorFee { .. } => "WithdrawCreatorFee",
        Instruction::SetCreatorFeePayee { .. } => "SetCreatorFeePayee",
        Instruction::MigrateMarketLayout => "MigrateMarketLayout",
        Instruction::SetAssetRiskLimits { .. }
        | Instruction::SetAssetRiskLimitsV19 { .. }
        | Instruction::SetAssetRiskLimitsV22Tiers { .. } => {
            "SetAssetRiskLimits"
        }
        // P3 vault-owned LP (2026-09-29), tags 94..=102.
        Instruction::InitVaultLp { .. }
        | Instruction::InitVaultLpV19 { .. }
        | Instruction::InitVaultLpV22Tiers { .. } => "InitVaultLp",
        Instruction::VaultLpSetMatcher { .. } => "VaultLpSetMatcher",
        Instruction::DepositJuniorTranche { .. } => "DepositJuniorTranche",
        Instruction::WithdrawJuniorTranche { .. } => "WithdrawJuniorTranche",
        Instruction::VaultLpRecall { .. } => "VaultLpRecall",
        Instruction::SetVaultLpRisk { .. } | Instruction::SetVaultLpRiskV19 { .. } => "SetVaultLpRisk",
        Instruction::VaultLpConvertPnl { .. } => "VaultLpConvertPnl",
        Instruction::VaultLpSettleResolved { .. } => "VaultLpSettleResolved",
        Instruction::VaultLpReleaseSurplus { .. } => "VaultLpReleaseSurplus",
        Instruction::AdlWindDown { .. } => "AdlWindDown",
        Instruction::SetAdlWindDownMaxSlots { .. } => "SetAdlWindDownMaxSlots",
        // Phase 2b (2026-10-05), tag 103.
        Instruction::VaultLpAllocate { .. } => "VaultLpAllocate",
        // Phase 4 item 3 (v22 Wave C), tags 107-110: capacity bonds.
        Instruction::InitBondTranche { .. } => "InitBondTranche",
        Instruction::BondDeposit { .. } => "BondDeposit",
        Instruction::BondRequestWithdraw { .. } => "BondRequestWithdraw",
        Instruction::BondExecuteWithdraw { .. } => "BondExecuteWithdraw",
        Instruction::InsuranceBackstopDraw { .. } => "InsuranceBackstopDraw",
        Instruction::RescueDeposit { .. } => "RescueDeposit",
        Instruction::InitInsuranceUnits => "InitInsuranceUnits",
        Instruction::SetG9FeedAllowlist { .. } => "SetG9FeedAllowlist",
        // v2.2 Phase 4 item 2, tag 106.
        Instruction::SettleHoldingRent { .. } => "SettleHoldingRent",
        Instruction::SweepBandDustLeg { .. } => "SweepBandDustLeg",
        Instruction::EvictAndTradeCpi { .. } => "EvictAndTradeCpi",
        Instruction::ProposeG9FeedAllowlist { .. } => "ProposeG9FeedAllowlist",
        Instruction::CommitG9FeedAllowlist => "CommitG9FeedAllowlist",
        // prog#542, tag 122.
        Instruction::InitLpShareMetadata { .. } => "InitLpShareMetadata",
        // v2.2 growth round 2 (R2.1 item 4), tag 123.
        Instruction::SetDepthSource { .. } => "SetDepthSource",
        Instruction::LevGuard { .. } => "LevGuard",
        // fix832: tag 127 ops 4 (SET_LAUNCH), 5 (SYNC), 6 (RELEASE, round 3), 7 (EVICT, round 4) are the same
        // tag and name.
        Instruction::BetaGate { .. }
        | Instruction::BetaGateSetLaunch { .. }
        | Instruction::BetaGateSync
        | Instruction::BetaGateRelease
        | Instruction::BetaGateEvict => "BetaGate",
        Instruction::BetaAllowlist { .. } => "BetaAllowlist",
    }
}

fn main() {
    let mut live: Vec<(u8, &'static str)> = Vec::new();
    let mut gaps: Vec<u8> = Vec::new();

    for tag in 0..=MAX_TAG {
        let mut found: Option<&'static str> = None;
        for len in 0..=MAX_PAYLOAD {
            let mut data = vec![0u8; len + 1];
            data[0] = tag;
            if let Ok(ix) = Instruction::decode(&data) {
                found = Some(variant_name(&ix));
                break;
            }
        }
        match found {
            Some(name) => live.push((tag, name)),
            None => gaps.push(tag),
        }
    }

    // Only holes BELOW the highest live tag are GAPS; everything past the tail is
    // unallocated and would otherwise report dozens of meaningless entries.
    let highest_live = live.last().map(|(t, _)| *t).unwrap_or(0);
    gaps.retain(|t| *t < highest_live);

    // ── Proof of life ────────────────────────────────────────────────────────
    // A silent empty emit, or one missing the tags nobody would look twice at,
    // reads as "parity OK" forever.
    assert!(
        !live.is_empty(),
        "no live tags decoded — the probe is broken"
    );
    // Tag 0 is InitMarket, the LARGEST instruction body in the program. If
    // MAX_PAYLOAD ever falls below it, this is the first thing that breaks — and
    // it breaks loudly, rather than quietly moving tag 0 into `gaps`.
    // The tail must be probed: the highest named tag and tag 130 (`CloseRecoveryLegAtMark`)
    // decode. (Not every named tag decodes from a zero body -- e.g. 76 is an extended wire form
    // with its own discriminator -- so only the tail is asserted.)
    for tag in [MAX_TAG, percolator_prog::constants::TAG_CLOSE_RECOVERY_LEG_AT_MARK] {
        assert!(
            live.iter().any(|(t, _)| *t == tag),
            "tail tag {tag} did not decode -- MAX_TAG ({MAX_TAG}) or MAX_PAYLOAD too small"
        );
    }
    assert!(
        live.iter().any(|(t, _)| *t == 0),
        "tag 0 (InitMarket) did not decode — MAX_PAYLOAD ({MAX_PAYLOAD}) is \
         smaller than the largest instruction body"
    );

    let mut out = String::from("{\n  \"gaps\": [\n");
    for (i, tag) in gaps.iter().enumerate() {
        let comma = if i + 1 == gaps.len() { "" } else { "," };
        out.push_str(&format!("    {tag}{comma}\n"));
    }
    out.push_str("  ],\n");
    out.push_str("  \"program\": \"percolator-prog\",\n");
    out.push_str("  \"tags\": [\n");
    for (i, (tag, name)) in live.iter().enumerate() {
        let comma = if i + 1 == live.len() { "" } else { "," };
        // One line per tag, matching the format the committed spec already used.
        // The checker compares the files byte-for-byte, so the emitted shape IS
        // the spec's shape; keeping it means the review diff shows the twelve new
        // instructions rather than 350 lines of reflow.
        out.push_str(&format!(
            "    {{ \"name\": \"{name}\", \"tag\": {tag} }}{comma}\n"
        ));
    }
    out.push_str("  ],\n");
    out.push_str("  \"version\": \"v17\"\n}\n");
    print!("{out}");
}
