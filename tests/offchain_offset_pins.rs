//! Offset pins for the byte offsets the OFF-CHAIN readers hardcode instead of decoding the struct.
//!
//! The keeper, SDK and indexer read wrapper market accounts by absolute byte offset. A program or
//! engine layout change would silently break them with no prog CI failure, so every such offset is
//! pinned here against the real struct (`core::mem::offset_of!` / `size_of`). A failure here means:
//! update the named off-chain file in lockstep, or the reader mis-decodes live markets.
//!
//! Expected values are the v2.2 "variant D" layout: engine 3b26c0cc (ci/deployed-refs.env
//! ENGINE_CI_SIBLING), 790-byte group header, 2,725-byte asset slot, 4,107-byte one-slot market
//! (src/migrate_market_4107.rs). They were derived by summing the field sizes of the struct
//! definitions in engine src/v16.rs and wrapper src/v16_program.rs / src/lev_guard_v22.rs, then
//! checked against the off-chain tables cited below.
//!
//! Every test checks ALL of its pins and reports every mismatch at once (`Pins::finish`), so one
//! stale value does not hide the next.
//!
//! Consumer cites are `repo@sha path:line`:
//!   SDK     = dcccrypto/percolator-sdk           feat/v22-sdk-growth   @e1e7fa03
//!   keeper  = dcccrypto/percolator-oracle-keeper feat/v22-keeper-growth @ae98efd6
//!   indexer = dcccrypto/percolator-indexer       feat/v22-indexer      @3edf9749
//!
//! KNOWN CONSUMER BUG (not fixed by editing a pin): keeper@ae98efd6 src/cross-cluster/market-state.ts:46-54
//! (`GROUP_V19`: groupLen 806, mode 674, materialized 565, c_tot 365, resolved_slot 675, budget 509)
//! and its SDK pin 9aff57df (LAYOUT_V22 = variant B, 806 / 2,661) still describe the pre-4107
//! layout, so the keeper reads 4,107-byte markets 16 bytes (header) / 64 bytes per slot off. The
//! pins below hold the program's values; the keeper fix is percolator-oracle-keeper#533.

use core::mem::{offset_of, size_of};
use percolator::{
    AssetStateV16Account, EngineAssetSlotV16Account, MarketGroupV16HeaderAccount, V16ConfigAccount,
};
use percolator_prog::constants::{
    ASSET_CONTROL_SEQUENCES_OFF, ASSET_GROWTH_OFF, ASSET_ORACLE_PROFILE_LEN,
    ASSET_ORACLE_WRAPPER_LEN, ASSET_RISK_LIMITS_OFF, ASSET_VAULT_LP_DRAW_OFF, ASSET_VAULT_LP_OFF,
    HEADER_LEN, MARKET_ASSET_SLOT_LEN, MARKET_GROUP_LEN, MARKET_GROUP_OFF, PROFILE_LOT_EXP_IDX,
    PROFILE_P4_FLAGS_IDX, WRAPPER_CONFIG_LEN,
};
use percolator_prog::lev_guard_v22::{LevGuardV22, LEV_GUARD_BODY_LEN, LEV_GUARD_REC_LEN};
use percolator_prog::state::{AssetOracleProfileV16, AssetVaultLpV18, WrapperConfigV16};

/// Collects every mismatch so one failing pin does not hide the rest.
struct Pins(Vec<String>);

impl Pins {
    fn new() -> Self {
        Pins(Vec::new())
    }
    fn eq(&mut self, what: &str, got: usize, want: usize) {
        if got != want {
            self.0
                .push(format!("{what}: program has {got}, pin says {want}"));
        }
    }
    fn finish(self) {
        assert!(
            self.0.is_empty(),
            "{} offset pin(s) wrong:\n  {}",
            self.0.len(),
            self.0.join("\n  ")
        );
    }
}

/// `p.off(Struct, field = expected, ...)`: pins `offset_of!(Struct, field)` for each field.
macro_rules! off {
    ($p:expr, $t:ty, $($f:ident = $o:expr),* $(,)?) => {$(
        $p.eq(concat!(stringify!($t), ".", stringify!($f)), offset_of!($t, $f), $o);
    )*};
}

#[test]
fn account_header_and_config_geometry() {
    let mut p = Pins::new();
    // keeper auth-mark-pusher.ts:89 (V17_HEADER_LEN = 16, MARKET_GROUP_OFF = HEADER + CONFIG);
    // keeper market-state.ts:168 (CONFIG_OFF = 16);
    // SDK src/abi/layout.ts:271-273 (headerLen 16, wrapperConfigLen 576, marketGroupOff 592).
    p.eq("HEADER_LEN", HEADER_LEN, 16);
    p.eq("WRAPPER_CONFIG_LEN", WRAPPER_CONFIG_LEN, 576);
    p.eq(
        "size_of WrapperConfigV16",
        size_of::<WrapperConfigV16>(),
        576,
    );
    p.eq("MARKET_GROUP_OFF", MARKET_GROUP_OFF, 592);
    p.finish();
}

#[test]
fn wrapper_config_fields_read_by_keeper_and_indexer() {
    let mut p = Pins::new();
    off!(
        p,
        WrapperConfigV16,
        // keeper p2b-wind-down.ts:80 (CFG_COLLATERAL_MINT_OFF = 16 + 32)
        collateral_mint = 32,
        // keeper market-state.ts:165 comment: trade fee 30 bps @16+128
        trade_fee_base_bps = 128,
        // keeper market-state.ts:169 CFG_PERMISSIONLESS_RESOLVE_STALE_SLOTS = 136
        permissionless_resolve_stale_slots = 136,
        // keeper resolved-loser-force-close.ts:18 (force_close_delay_slots u64 @ +144)
        force_close_delay_slots = 144,
        // keeper market-state.ts:170 CFG_LAST_GOOD_ORACLE_SLOT = 152, read at :180
        last_good_oracle_slot = 152,
        // indexer src/layout/resolve.ts:174 ("config mark_ewma_e6, account offset 248" = 16 + 232)
        mark_ewma_e6 = 232,
        // SDK V17_CREATOR_FEE_CLAIMABLE_OFF = 568 (src/abi/instructions.ts); also tests/v16_fee_split.rs
        creator_fee_claimable_atoms = 568,
    );
    p.finish();
}

#[test]
fn asset_slot_wrapper_prefix_and_profile_bytes() {
    let mut p = Pins::new();
    // SDK src/abi/layout.ts:240-247 wrapper-slot table: oracleProfile 0, controlSequences 512,
    // riskLimits 608, growth 672, vaultLpDraw 832, vaultLp 896; wrapperSlotLen 1024 (:276).
    p.eq(
        "ASSET_CONTROL_SEQUENCES_OFF",
        ASSET_CONTROL_SEQUENCES_OFF,
        512,
    );
    p.eq("ASSET_RISK_LIMITS_OFF", ASSET_RISK_LIMITS_OFF, 608);
    // SDK src/abi/growth-v19.ts ASSET_GROWTH_SLOT_OFF = 672
    p.eq("ASSET_GROWTH_OFF", ASSET_GROWTH_OFF, 672);
    p.eq("ASSET_VAULT_LP_DRAW_OFF", ASSET_VAULT_LP_DRAW_OFF, 832);
    p.eq("ASSET_VAULT_LP_OFF", ASSET_VAULT_LP_OFF, 896);
    p.eq("ASSET_ORACLE_WRAPPER_LEN", ASSET_ORACLE_WRAPPER_LEN, 1024);
    p.eq("ASSET_ORACLE_PROFILE_LEN", ASSET_ORACLE_PROFILE_LEN, 512);
    p.eq(
        "size_of AssetOracleProfileV16",
        size_of::<AssetOracleProfileV16>(),
        512,
    );

    // SDK v22-lot.ts (profileLotExp = 19) and keeper auth-mark-pusher.ts:295
    // (PROFILE_LOT_EXP_OFF = 19): lot_exp is `_padding0[PROFILE_LOT_EXP_IDX]`.
    let pad0 = offset_of!(AssetOracleProfileV16, _padding0);
    p.eq("PROFILE_LOT_EXP_IDX", PROFILE_LOT_EXP_IDX, 0);
    p.eq("profile lot_exp byte", pad0 + PROFILE_LOT_EXP_IDX, 19);
    // SDK layout.ts profileP4Flags = 20
    p.eq("profile p4_flags byte", pad0 + PROFILE_P4_FLAGS_IDX, 20);

    off!(
        p,
        AssetOracleProfileV16,
        // keeper auth-mark-pusher.ts:185 comment "oracleAuthority (offset 120-152)"
        oracle_authority = 120,
        // keeper auth-mark-pusher.ts:297 PROFILE_ORACLE_TARGET_PRICE_OFF = 200, read at :271
        oracle_target_price_e6 = 200,
        asset_admin = 368,
    );
    p.finish();
}

#[test]
fn market_group_and_slot_strides() {
    let mut p = Pins::new();
    // SDK src/abi/layout.ts:478-501 LAYOUT_V22 = variant D: header 790, slot 2,725 = 1,024 + 1,701,
    // one-slot market 4,107; indexer src/layout/resolve.ts:6 (same numbers).
    // NOT the keeper: keeper market-state.ts:48 (groupLen 806) is stale, see the module doc.
    p.eq("MARKET_GROUP_LEN", MARKET_GROUP_LEN, 790);
    p.eq(
        "size_of MarketGroupV16HeaderAccount",
        size_of::<MarketGroupV16HeaderAccount>(),
        790,
    );
    p.eq(
        "size_of EngineAssetSlotV16Account",
        size_of::<EngineAssetSlotV16Account>(),
        1701,
    );
    p.eq("MARKET_ASSET_SLOT_LEN", MARKET_ASSET_SLOT_LEN, 1024 + 1701);
    p.eq(
        "one-slot market len",
        MARKET_GROUP_OFF + MARKET_GROUP_LEN + MARKET_ASSET_SLOT_LEN,
        4107,
    );
    p.finish();
}

#[test]
fn market_group_header_fields_read_by_keeper_and_sdk() {
    let mut p = Pins::new();
    // Offsets inside MarketGroupV16HeaderAccount (add MARKET_GROUP_OFF = 592 for the account).
    // SDK src/abi/layout.ts:390-394 (`group` row, variant D = the 806-era value - 16).
    // keeper market-state.ts:46-54 GROUP_V19 reads mode / budget / materialized / resolved_slot /
    // c_tot by hand and still has the 806-era values (674 / 509 / 565 / 675 / 365): stale.
    off!(
        p,
        MarketGroupV16HeaderAccount,
        config = 32,
        asset_slot_capacity = 313,
        vault = 317,
        insurance = 333,
        c_tot = 349,
        source_insurance_credit_reserved_total_atoms = 477,
        insurance_domain_budget_remaining_total = 493,
        materialized_portfolio_count = 549,
        current_slot = 645,
        mode = 658,
        resolved_slot = 659,
    );
    // SDK maxMarketSlotsInConfig = 2
    off!(p, V16ConfigAccount, max_market_slots = 2);
    p.finish();
}

#[test]
fn engine_config_and_band_offsets_read_by_sdk() {
    let mut p = Pins::new();
    // SDK src/abi/layout.ts:346-350 BAND_RENT_V22_C (used by variant D): configLen 281,
    // config offsets inside V16ConfigAccount.
    p.eq(
        "size_of V16ConfigAccount",
        size_of::<V16ConfigAccount>(),
        281,
    );
    off!(
        p,
        V16ConfigAccount,
        max_accrual_dt_slots = 118,
        max_price_move_bps_per_slot = 142,
        band_bps = 233,
        band_max_epoch_slots = 241,
        band_max_pin_slots = 249,
        rent_max_e9_per_slot = 257,
        band_max_positions_per_side = 265,
        band_min_leg_notional = 273,
    );

    // SDK src/abi/layout.ts:357-365 BAND_RENT_V22_D.assetState and :292 assetState row
    // (offsets inside AssetStateV16Account; the engine slot starts with the asset state).
    p.eq(
        "size_of AssetStateV16Account",
        size_of::<AssetStateV16Account>(),
        659,
    );
    off!(
        p,
        AssetStateV16Account,
        raw_oracle_target_price = 17,
        effective_price = 25,
        oi_eff_long_q = 289,
        oi_eff_short_q = 305,
        stored_pos_count_long = 353,
        stored_pos_count_short = 361,
        band_anchor_price = 547,
        band_anchor_slot = 555,
        band_epoch = 563,
        band_uncertified_long = 571,
        band_uncertified_short = 579,
        band_liq_pending_long = 587,
        band_liq_pending_short = 595,
        band_pin_since_slot = 603,
        rent_index_long_num = 611,
        rent_index_short_num = 627,
        rent_unrouted_atoms = 643,
    );
    p.finish();
}

#[test]
fn engine_slot_fields_read_by_sdk() {
    let mut p = Pins::new();
    // SDK src/abi/layout.ts:396-399 `engineSlot` row (variant D = 806-era value + 32).
    off!(
        p,
        EngineAssetSlotV16Account,
        insurance_domain_budget_long = 659,
        insurance_domain_budget_short = 675,
        insurance_domain_spent_long = 691,
        insurance_domain_spent_short = 707,
        source_credit_long = 739,
        source_credit_short = 923,
        backing_long = 1107,
        backing_short = 1204,
        insurance_reservation_long = 1301,
        insurance_reservation_short = 1373,
    );
    p.finish();
}

#[test]
fn asset_vault_lp_record_read_by_sdk() {
    let mut p = Pins::new();
    // SDK src/solana/p3-vault-lp.ts:99-102 ASSET_VAULT_LP_FIELD_OFF_P3, src/abi/v22-funding.ts:73-76
    // (V_LP_NET_Q 32, V_SKEW_SLOPE 72, V_SKEW_MAX 80, V_FLAGS 90), layout.ts:338 vaultLp row.
    p.eq("size_of AssetVaultLpV18", size_of::<AssetVaultLpV18>(), 128);
    off!(
        p,
        AssetVaultLpV18,
        vault_lp_portfolio = 0,
        lp_net_q = 32,
        lev_cap_q = 48,
        lp_net_slot = 64,
        skew_slope_e9 = 72,
        skew_max_e9 = 80,
        lev_max_imr_bps = 88,
        flags = 90,
        p2b_flags = 91,
        vault_lp_max_lev_bps = 92,
        approved_matcher_program = 96,
    );
    p.finish();
}

#[test]
fn lev_guard_record_offsets_read_by_sdk_and_keeper() {
    let mut p = Pins::new();
    // SDK lev-guard-v22.ts LEV_GUARD_FIELD_OFF_V22 ("rustc offset_of!; add 16 for the account") and
    // keeper v22/lev-guard.ts (16 + 360 + 4096).
    p.eq("size_of LevGuardV22", size_of::<LevGuardV22>(), 360);
    p.eq("LEV_GUARD_REC_LEN", LEV_GUARD_REC_LEN, 360);
    p.eq("LEV_GUARD_BODY_LEN", LEV_GUARD_BODY_LEN, 360 + 4096);
    off!(
        p,
        LevGuardV22,
        market = 0,
        risk_key = 32,
        t0_slot = 64,
        asset_index = 72,
        version = 74,
        bump = 75,
        flags = 76,
        round_active = 77,
        round_lp_long = 78,
        _pad0 = 79,
        rep_j_dump_bps = 80,
        rep_m_ind_bps = 82,
        rep_l_cap_x100 = 84,
        rep_n_mult_bps = 86,
        rep_slot = 88,
        holder_dump_bps = 96,
        round_keep_bps = 98,
        touched_n = 100,
        _pad1 = 102,
        holder_dump_slot = 104,
        pb_last_px = 112,
        pb_last_slot = 120,
        pb_ref_px = 128,
        pb_ref_slot = 136,
        pb_freeze_until = 144,
        pb_oracle_until = 152,
        frozen_l_x100 = 160,
        _pad2 = 162,
        frozen_n_q = 168,
        navps = 184,
        nav_last_equity = 200,
        nav_last_in = 216,
        nav_last_out = 232,
        nav_peak_cur = 248,
        nav_peak_prev = 264,
        nav_ref = 280,
        nav_bucket_start = 296,
        nav_last_slot = 304,
        round_id = 312,
        round_target_q = 320,
        round_open_slot = 336,
        burst_var_peak_x100 = 344,
        _pad3 = 348,
        burst_peak_slot = 352,
    );
    p.finish();
}
