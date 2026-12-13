#![cfg(not(kani))]
//! Regression for gaudit-1213 cover-C-3: `UpdateBaseUnitMints` (tag 60) must refuse a primary
//! mint whose decimals differ from the growth record's stored `collateral_decimals_p1`
//! (`InvalidMint`), and leave the market unchanged. Same-decimals swaps and no-op re-asserts
//! still succeed. Adapted from the reviewer's
//! `gaudit-1213/repro/cover-C-3/.../tests/cover_c3_base_unit_mints_decimals.rs`.
//!
//! Fixtures: real instructions only, plus planted SPL mints / token accounts and (beta-gate test)
//! a mocked ProgramData for BetaGate OP_INIT. No market-state pokes.
//!
//! Binaries:
//! - MINTFIX_WRAPPER_SO       (default <manifest>/target/deploy/percolator_prog.so), devnet build
//! - MINTFIX_BETA_WRAPPER_SO  (default <manifest>/target/deploy/percolator_prog_beta_gate.so), devnet,beta-gate build
//! - MINTFIX_MATCHER_SO       (default <manifest>/../percolator-match/target/deploy/percolator_match.so)

use litesvm::LiteSVM;
use percolator_prog::{
    beta_gate_v22 as bg,
    error::PercolatorError,
    ix::{InitMarketPhase4, Instruction as ProgInstruction},
    state::{
        self, derive_lev_guard, derive_lp_backing_ledger, derive_lp_vault_mint,
        derive_lp_vault_registry, derive_vault_lp_ext, derive_vault_lp_state,
    },
};
use solana_sdk::{
    account::Account,
    compute_budget::ComputeBudgetInstruction,
    instruction::{AccountMeta, Instruction},
    program_option::COption,
    program_pack::Pack,
    pubkey::Pubkey,
    signature::{Keypair, Signer},
    transaction::Transaction,
};
use spl_token::state::{Account as TokenAccount, AccountState, Mint};
use std::path::PathBuf;

const CANONICAL_MATCHER: Pubkey = percolator_prog::constants::CANONICAL_VAULT_LP_MATCHER_PROGRAM;
const GPRICE: u64 = 10_000_000;
const IM_BPS: u64 = 1_000;
const MM_BPS: u64 = 500;
const BAND_BPS_SAFE: u16 = 100;
const RENT_MAX: u32 = 23;

fn wrapper_so() -> PathBuf {
    std::env::var_os("MINTFIX_WRAPPER_SO")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/deploy/percolator_prog.so")
        })
}

fn beta_wrapper_so() -> PathBuf {
    // CI (scripts/ci-test.sh) copies the `--features devnet,beta-gate` build to this name.
    std::env::var_os("MINTFIX_BETA_WRAPPER_SO")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/deploy/percolator_prog_beta_gate.so")
        })
}

fn matcher_so() -> PathBuf {
    std::env::var_os("MINTFIX_MATCHER_SO")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../percolator-match/target/deploy/percolator_match.so")
        })
}

fn spl_token_so() -> PathBuf {
    let cargo_home = std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(std::env::var_os("HOME").expect("HOME")).join(".cargo"));
    for reg in std::fs::read_dir(cargo_home.join("registry/src")).expect("registry/src") {
        let cand = reg
            .expect("entry")
            .path()
            .join("litesvm-0.1.0/src/spl/programs/spl_token-3.5.0.so");
        if cand.exists() {
            return cand;
        }
    }
    panic!("spl_token BPF not found");
}

fn custom(e: PercolatorError) -> String {
    format!("Custom({})", e as u32)
}

fn make_mint(decimals: u8) -> Vec<u8> {
    let mut d = vec![0u8; Mint::LEN];
    Mint::pack(
        Mint {
            mint_authority: COption::None,
            supply: 0,
            decimals,
            is_initialized: true,
            freeze_authority: COption::None,
        },
        &mut d,
    )
    .unwrap();
    d
}

fn make_tok(mint: Pubkey, owner: Pubkey, amount: u64) -> Vec<u8> {
    let mut d = vec![0u8; TokenAccount::LEN];
    TokenAccount::pack(
        TokenAccount {
            mint,
            owner,
            amount,
            delegate: COption::None,
            state: AccountState::Initialized,
            is_native: COption::None,
            delegated_amount: 0,
            close_authority: COption::None,
        },
        &mut d,
    )
    .unwrap();
    d
}

fn canonical_vault_ata(vault_authority: &Pubkey, mint: &Pubkey) -> Pubkey {
    let ata_program: Pubkey = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"
        .parse()
        .unwrap();
    Pubkey::find_program_address(
        &[vault_authority.as_ref(), spl_token::ID.as_ref(), mint.as_ref()],
        &ata_program,
    )
    .0
}

fn plant(svm: &mut LiteSVM, key: Pubkey, data: Vec<u8>, owner: Pubkey) {
    svm.set_account(
        key,
        Account {
            lamports: 1_000_000_000,
            data,
            owner,
            executable: false,
            rent_epoch: 0,
        },
    )
    .unwrap();
}

fn new_mint(svm: &mut LiteSVM, decimals: u8) -> Pubkey {
    let k = Pubkey::new_unique();
    plant(svm, k, make_mint(decimals), spl_token::ID);
    k
}

fn send(
    svm: &mut LiteSVM,
    pid: Pubkey,
    payer: &Keypair,
    ix: ProgInstruction,
    accounts: Vec<AccountMeta>,
    signers: &[&Keypair],
) -> Result<u64, String> {
    svm.expire_blockhash();
    let ixs = vec![
        ComputeBudgetInstruction::request_heap_frame(128 * 1024),
        ComputeBudgetInstruction::set_compute_unit_limit(1_400_000),
        Instruction {
            program_id: pid,
            accounts,
            data: ix.encode(),
        },
    ];
    let mut all_signers = vec![payer];
    for s in signers {
        if s.pubkey() != payer.pubkey() {
            all_signers.push(*s);
        }
    }
    let tx = Transaction::new_signed_with_payer(
        &ixs,
        Some(&payer.pubkey()),
        &all_signers,
        svm.latest_blockhash(),
    );
    svm.send_transaction(tx)
        .map(|m| m.compute_units_consumed)
        .map_err(|e| format!("{e:?}"))
}

fn base_init_market(mm_bps: u64, im_bps: u64) -> ProgInstruction {
    ProgInstruction::InitMarket {
        max_portfolio_assets: 1,
        h_min: 0,
        h_max: 10,
        initial_price: GPRICE,
        min_nonzero_mm_req: 1,
        min_nonzero_im_req: 2,
        maintenance_margin_bps: mm_bps,
        initial_margin_bps: im_bps,
        max_trading_fee_bps: 1_000,
        trade_fee_base_bps: 0,
        liquidation_fee_bps: 0,
        liquidation_fee_cap: 0,
        min_liquidation_abs: 0,
        max_price_move_bps_per_slot: 4,
        max_accrual_dt_slots: 1,
        max_abs_funding_e9_per_slot: 1,
        min_funding_lifetime_slots: 1,
        max_account_b_settlement_chunks: 1,
        max_bankrupt_close_chunks: 1,
        max_bankrupt_close_lifetime_slots: 1_000_000,
        maintenance_fee_per_slot: 0,
    }
}

fn phase4_band(band_min_leg: u64) -> InitMarketPhase4 {
    InitMarketPhase4 {
        rent_max_e9_per_slot: RENT_MAX,
        rent_kink_bps: 5_000,
        band_bps: BAND_BPS_SAFE,
        band_max_epoch_slots: 600,
        band_max_pin_slots: 9_000,
        band_min_leg_notional: band_min_leg,
    }
}

fn setup_svm(wrapper_so: PathBuf) -> (LiteSVM, Pubkey, Keypair, Keypair) {
    let mut svm = LiteSVM::new();
    let pid = percolator_prog::id();
    svm.add_program(
        pid,
        &std::fs::read(&wrapper_so)
            .unwrap_or_else(|e| panic!("read wrapper .so {}: {e}", wrapper_so.display())),
    );
    svm.add_program(spl_token::ID, &std::fs::read(spl_token_so()).expect("read spl_token .so"));
    let m = matcher_so();
    svm.add_program(
        CANONICAL_MATCHER,
        &std::fs::read(&m).unwrap_or_else(|e| panic!("read matcher .so {}: {e}", m.display())),
    );
    svm.warp_to_slot(10);
    let payer = Keypair::new();
    let admin = Keypair::new();
    svm.airdrop(&payer.pubkey(), 100_000_000_000).unwrap();
    svm.airdrop(&admin.pubkey(), 100_000_000_000).unwrap();
    (svm, pid, payer, admin)
}

fn auth_epoch_0(svm: &LiteSVM, market: &Pubkey) -> u64 {
    state::read_asset_control_sequences(&svm.get_account(market).unwrap().data, 0)
        .unwrap()
        .authority_epoch
}

fn read_growth(svm: &LiteSVM, market: &Pubkey, imr: u64) -> state::AssetGrowthV19 {
    state::read_asset_growth(&svm.get_account(market).unwrap().data, 0, imr)
        .unwrap()
        .expect("growth present")
}

fn market_bytes(svm: &LiteSVM, market: &Pubkey) -> Vec<u8> {
    svm.get_account(market).unwrap().data
}

fn cfg_mints(svm: &LiteSVM, market: &Pubkey) -> ([u8; 32], [u8; 32]) {
    let d = market_bytes(svm, market);
    let (cfg, _, _, _) = state::read_market_config_mode_and_capacity(&d).unwrap();
    (cfg.collateral_mint, cfg.secondary_collateral_mint)
}

fn band_min_leg(svm: &LiteSVM, market: &Pubkey) -> u64 {
    let mut d = market_bytes(svm, market);
    let (_, group) = state::market_view_mut(&mut d).unwrap();
    group.header.config.band_min_leg_notional.get()
}

/// Tag 60 sent by `authority`. `old_vaults` are the old-mint vault ATAs the handler requires
/// for each mint that changes (empty for a no-op re-assert); `extra` follows them (beta gate).
#[allow(clippy::too_many_arguments)]
fn update_base_unit_mints(
    svm: &mut LiteSVM,
    pid: Pubkey,
    payer: &Keypair,
    authority: &Keypair,
    market: Pubkey,
    primary: Pubkey,
    secondary: Pubkey,
    old_vaults: &[Pubkey],
    extra: &[Pubkey],
) -> Result<u64, String> {
    let ep = auth_epoch_0(svm, &market);
    let mut metas = vec![
        AccountMeta::new_readonly(authority.pubkey(), true),
        AccountMeta::new(market, false),
        AccountMeta::new_readonly(primary, false),
        AccountMeta::new_readonly(secondary, false),
    ];
    for v in old_vaults {
        metas.push(AccountMeta::new_readonly(*v, false));
    }
    for x in extra {
        metas.push(AccountMeta::new(*x, false));
    }
    send(
        svm,
        pid,
        payer,
        ProgInstruction::UpdateBaseUnitMints {
            primary_mint: primary.to_bytes(),
            secondary_mint: secondary.to_bytes(),
            authority_epoch: ep,
        },
        metas,
        &[authority],
    )
}

/// The refusal predicate: exact `InvalidMint`, and the market account byte-identical afterwards
/// (collateral mint, stored decimals, band floor spelled out as well).
fn assert_refused_unchanged(
    svm: &LiteSVM,
    market: &Pubkey,
    before: &[u8],
    r: Result<u64, String>,
    what: &str,
) {
    let e = r.expect_err(&format!("{what}: tag 60 must be REFUSED (decimals change)"));
    assert!(
        e.contains(&custom(PercolatorError::InvalidMint)),
        "{what}: expected {} (InvalidMint), got {e}",
        custom(PercolatorError::InvalidMint)
    );
    let after = market_bytes(svm, market);
    assert!(after == before, "{what}: market account bytes changed by a refused tx");
}

/// InitMarketV22 band + growth market on `mint` (decimals per the mint) with CreateLpVault done,
/// as in the reviewer's c3_a fixture. Returns (market, old primary vault ATA, lp share mint).
fn band_lp_market(
    svm: &mut LiteSVM,
    pid: Pubkey,
    payer: &Keypair,
    admin: &Keypair,
    mint: Pubkey,
    band_min: u64,
) -> (Pubkey, Pubkey, Pubkey) {
    let market_kp = Keypair::new();
    let market = market_kp.pubkey();
    let vault_auth = Pubkey::find_program_address(&[b"vault", market.as_ref()], &pid).0;
    let vault_old = canonical_vault_ata(&vault_auth, &mint);
    plant(svm, vault_old, make_tok(mint, vault_auth, 0), spl_token::ID);
    plant(svm, market, vec![0u8; state::market_account_len_for_capacity(1).unwrap()], pid);
    send(
        svm,
        pid,
        payer,
        ProgInstruction::InitMarketV22 {
            market: Box::new(base_init_market(MM_BPS, IM_BPS)),
            growth_r_gap_bps: 0,
            growth_l_launch_x100: 500,
            lot_exp: 0,
            phase4: phase4_band(band_min),
        },
        vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(market, true),
            AccountMeta::new_readonly(mint, false),
        ],
        &[admin, &market_kp],
    )
    .expect("InitMarketV22");
    let (registry, _) = derive_lp_vault_registry(&pid, &market);
    let (lp_mint, _) = derive_lp_vault_mint(&pid, &market);
    send(
        svm,
        pid,
        payer,
        ProgInstruction::CreateLpVault {
            fee_share_bps: 5_000,
            redemption_cooldown_slots: 150,
            oi_reservation_threshold_bps: 0,
            domain: 0,
        },
        vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(market, false),
            AccountMeta::new(registry, false),
            AccountMeta::new(lp_mint, false),
            AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
            AccountMeta::new_readonly(spl_token::ID, false),
            AccountMeta::new_readonly(mint, false),
        ],
        &[admin],
    )
    .expect("CreateLpVault");
    (market, vault_old, lp_mint)
}

/// InitMarketV19 growth market on `mint`. Returns (market, old primary vault ATA).
fn v19_market(
    svm: &mut LiteSVM,
    pid: Pubkey,
    payer: &Keypair,
    admin: &Keypair,
    mint: Pubkey,
) -> (Pubkey, Pubkey) {
    let m_kp = Keypair::new();
    let m = m_kp.pubkey();
    let va = Pubkey::find_program_address(&[b"vault", m.as_ref()], &pid).0;
    let v_old = canonical_vault_ata(&va, &mint);
    plant(svm, v_old, make_tok(mint, va, 0), spl_token::ID);
    plant(svm, m, vec![0u8; state::market_account_len_for_capacity(1).unwrap()], pid);
    send(
        svm,
        pid,
        payer,
        ProgInstruction::InitMarketV19 {
            market: Box::new(base_init_market(MM_BPS, IM_BPS)),
            growth_r_gap_bps: 400,
            growth_l_launch_x100: 500,
        },
        vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(m, true),
            AccountMeta::new_readonly(mint, false),
        ],
        &[admin, &m_kp],
    )
    .expect("InitMarketV19");
    (m, v_old)
}

// ---------------------------------------------------------------------------------------------
// Exploit flips: every decimals-changing swap is refused with InvalidMint, market unchanged.
// ---------------------------------------------------------------------------------------------

/// Reviewer's c3_a: 0-dec band+growth market (band_min_leg=10, LP vault created on the 0-dec
/// mint) -> 6-dec USDC/USDT. Must be refused; the stale 0-decimal scaling stays bound to the
/// 0-dec mint it was computed for.
#[test]
fn mintfix_c3_a_zero_dec_to_usdc6_refused() {
    let (mut svm, pid, payer, admin) = setup_svm(wrapper_so());
    let mint0 = new_mint(&mut svm, 0);
    let usdc6 = new_mint(&mut svm, 6);
    let usdt6 = new_mint(&mut svm, 6);
    let (market, vault0, lp_mint) = band_lp_market(&mut svm, pid, &payer, &admin, mint0, 10);
    // New-mint vault ATA planted exactly as in the reviewer's fixture.
    let vault_auth = Pubkey::find_program_address(&[b"vault", market.as_ref()], &pid).0;
    plant(
        &mut svm,
        canonical_vault_ata(&vault_auth, &usdc6),
        make_tok(usdc6, vault_auth, 0),
        spl_token::ID,
    );
    let g0 = read_growth(&svm, &market, IM_BPS);
    assert_eq!(g0.collateral_decimals_p1, 1, "fixture: 0-dec growth record");
    assert_eq!(band_min_leg(&svm, &market), 10, "fixture: 0-dec band floor");

    let before = market_bytes(&svm, &market);
    let r = update_base_unit_mints(
        &mut svm, pid, &payer, &admin, market, usdc6, usdt6, &[vault0], &[],
    );
    assert_refused_unchanged(&svm, &market, &before, r, "0-dec -> 6-dec USDC");

    assert_eq!(cfg_mints(&svm, &market).0, mint0.to_bytes(), "collateral_mint still the 0-dec mint");
    assert_eq!(read_growth(&svm, &market, IM_BPS).collateral_decimals_p1, 1);
    assert_eq!(band_min_leg(&svm, &market), 10);
    let lp_mint_state = Mint::unpack(&svm.get_account(&lp_mint).unwrap().data).unwrap();
    assert_eq!(lp_mint_state.decimals, 0, "LP share mint still matches the 0-dec collateral");
}

/// 0-dec -> 12-dec (raising by 10^12; within D-L1 so only the new check stops it).
#[test]
fn mintfix_c3_a_zero_dec_to_12dec_refused() {
    let (mut svm, pid, payer, admin) = setup_svm(wrapper_so());
    let mint0 = new_mint(&mut svm, 0);
    let m12a = new_mint(&mut svm, 12);
    let m12b = new_mint(&mut svm, 12);
    let (market, vault0, _) = band_lp_market(&mut svm, pid, &payer, &admin, mint0, 10);
    let before = market_bytes(&svm, &market);
    let r = update_base_unit_mints(
        &mut svm, pid, &payer, &admin, market, m12a, m12b, &[vault0], &[],
    );
    assert_refused_unchanged(&svm, &market, &before, r, "0-dec -> 12-dec");
    assert_eq!(cfg_mints(&svm, &market).0, mint0.to_bytes());
    assert_eq!(read_growth(&svm, &market, IM_BPS).collateral_decimals_p1, 1);
    assert_eq!(band_min_leg(&svm, &market), 10);
}

/// Reviewer's c3_a2 part 1: 6-dec V19 growth market -> 18-dec (D-L1 bound is 12).
#[test]
fn mintfix_c3_a2_6dec_to_18dec_refused() {
    let (mut svm, pid, payer, admin) = setup_svm(wrapper_so());
    let mint6 = new_mint(&mut svm, 6);
    let m18 = new_mint(&mut svm, 18);
    let m18s = new_mint(&mut svm, 18);
    let (m, v_old) = v19_market(&mut svm, pid, &payer, &admin, mint6);
    assert_eq!(read_growth(&svm, &m, IM_BPS).collateral_decimals_p1, 7);
    let before = market_bytes(&svm, &m);
    let r = update_base_unit_mints(&mut svm, pid, &payer, &admin, m, m18, m18s, &[v_old], &[]);
    assert_refused_unchanged(&svm, &m, &before, r, "6-dec -> 18-dec");
    assert_eq!(cfg_mints(&svm, &m).0, mint6.to_bytes());
    assert_eq!(read_growth(&svm, &m, IM_BPS).collateral_decimals_p1, 7);
}

/// Reviewer's c3_a2 part 2: 12-dec V19 growth market -> 6-dec USDC/USDT.
#[test]
fn mintfix_c3_a2_12dec_to_6dec_refused() {
    let (mut svm, pid, payer, admin) = setup_svm(wrapper_so());
    let mint12 = new_mint(&mut svm, 12);
    let usdc6 = new_mint(&mut svm, 6);
    let usdt6 = new_mint(&mut svm, 6);
    let (m, v_old) = v19_market(&mut svm, pid, &payer, &admin, mint12);
    assert_eq!(read_growth(&svm, &m, IM_BPS).collateral_decimals_p1, 13);
    let before = market_bytes(&svm, &m);
    let r = update_base_unit_mints(&mut svm, pid, &payer, &admin, m, usdc6, usdt6, &[v_old], &[]);
    assert_refused_unchanged(&svm, &m, &before, r, "12-dec -> 6-dec");
    assert_eq!(cfg_mints(&svm, &m).0, mint12.to_bytes());
    assert_eq!(read_growth(&svm, &m, IM_BPS).collateral_decimals_p1, 13);
}

// ---------------------------------------------------------------------------------------------
// Controls: honest gates, and the fix is not over-broad.
// ---------------------------------------------------------------------------------------------

/// Reviewer's control, unchanged: an honest 6-dec USDC InitMarketV22 refuses band_min_leg=10
/// (PriceBandConfigInvalid) and a 500-atom junior stake (CreatorStakeBelowMinimum).
#[test]
fn mintfix_c3_control_honest_usdc6_enforces_creator_stake_and_band_floor() {
    let (mut svm, pid, payer, admin) = setup_svm(wrapper_so());
    let usdc6 = new_mint(&mut svm, 6);

    let bad_mkt = Keypair::new();
    plant(
        &mut svm,
        bad_mkt.pubkey(),
        vec![0u8; state::market_account_len_for_capacity(1).unwrap()],
        pid,
    );
    let r = send(
        &mut svm,
        pid,
        &payer,
        ProgInstruction::InitMarketV22 {
            market: Box::new(base_init_market(MM_BPS, IM_BPS)),
            growth_r_gap_bps: 0,
            growth_l_launch_x100: 500,
            lot_exp: 0,
            phase4: phase4_band(10),
        },
        vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(bad_mkt.pubkey(), true),
            AccountMeta::new_readonly(usdc6, false),
        ],
        &[&admin, &bad_mkt],
    );
    let e = r.expect_err("honest 6-dec InitMarketV22 refuses band_min_leg=10");
    assert!(
        e.contains(&custom(PercolatorError::PriceBandConfigInvalid)),
        "expected PriceBandConfigInvalid, got {e}"
    );

    let (market, vault_usdc, _lp_mint) =
        band_lp_market(&mut svm, pid, &payer, &admin, usdc6, 10_000_000);
    let g = read_growth(&svm, &market, IM_BPS);
    assert_eq!(g.collateral_decimals_p1, 7);
    assert_eq!(g.tier_thresholds_e6(), [25_000_000_000, 100_000_000_000, 500_000_000_000]);

    let (registry, _) = derive_lp_vault_registry(&pid, &market);
    let (ledger0, _) = derive_lp_backing_ledger(&pid, &market, 0);
    let (ledger1, _) = derive_lp_backing_ledger(&pid, &market, 1);
    let (vault_lp, _) = derive_vault_lp_state(&pid, &market);
    let lp_kp = Keypair::new();
    let lp = lp_kp.pubkey();
    plant(
        &mut svm,
        lp,
        vec![0u8; state::portfolio_account_len_for_market_slots(1).unwrap()],
        pid,
    );
    let ctx = Pubkey::new_unique();
    plant(&mut svm, ctx, vec![0u8; 320], CANONICAL_MATCHER);
    let delegate = Pubkey::find_program_address(
        &[
            b"matcher",
            market.as_ref(),
            lp.as_ref(),
            registry.as_ref(),
            CANONICAL_MATCHER.as_ref(),
            ctx.as_ref(),
        ],
        &pid,
    )
    .0;
    send(
        &mut svm,
        pid,
        &payer,
        ProgInstruction::InitVaultLp {
            junior_floor_bps: 2_000,
        },
        vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(market, false),
            AccountMeta::new(registry, false),
            AccountMeta::new(vault_lp, false),
            AccountMeta::new(lp, true),
            AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
            AccountMeta::new_readonly(ledger0, false),
            AccountMeta::new_readonly(ledger1, false),
            AccountMeta::new_readonly(CANONICAL_MATCHER, false),
            AccountMeta::new(ctx, false),
            AccountMeta::new_readonly(delegate, false),
        ],
        &[&admin, &lp_kp],
    )
    .expect("InitVaultLp");
    let creator_usdc = Pubkey::new_unique();
    plant(&mut svm, creator_usdc, make_tok(usdc6, admin.pubkey(), 1_000), spl_token::ID);
    let (lev_guard, _) = derive_lev_guard(&pid, &market);
    let (vault_ext, _) = derive_vault_lp_ext(&pid, &market);
    let r = send(
        &mut svm,
        pid,
        &payer,
        ProgInstruction::DepositJuniorTranche { amount: 500 },
        vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(market, false),
            AccountMeta::new(vault_lp, false),
            AccountMeta::new(lp, false),
            AccountMeta::new(creator_usdc, false),
            AccountMeta::new(vault_usdc, false),
            AccountMeta::new_readonly(spl_token::ID, false),
            AccountMeta::new(lev_guard, false),
            AccountMeta::new(vault_ext, false),
        ],
        &[&admin],
    );
    let e = r.expect_err("honest 6-dec USDC rejects 500 atoms junior stake");
    assert!(
        e.contains(&custom(PercolatorError::CreatorStakeBelowMinimum)),
        "expected CreatorStakeBelowMinimum, got {e}"
    );
}

/// Not over-broad: 6-dec mint A -> different 6-dec mint B (secondary S, 6-dec) on a V19 growth
/// market succeeds and updates cfg.collateral_mint; a no-op re-assert (B, S) then succeeds too.
#[test]
fn mintfix_c3_control_same_decimals_6_to_6_swap_and_noop_reassert() {
    let (mut svm, pid, payer, admin) = setup_svm(wrapper_so());
    let a6 = new_mint(&mut svm, 6);
    let b6 = new_mint(&mut svm, 6);
    let s6 = new_mint(&mut svm, 6);
    let (m, v_old) = v19_market(&mut svm, pid, &payer, &admin, a6);
    let vault_auth = Pubkey::find_program_address(&[b"vault", m.as_ref()], &pid).0;
    plant(&mut svm, canonical_vault_ata(&vault_auth, &b6), make_tok(b6, vault_auth, 0), spl_token::ID);

    update_base_unit_mints(&mut svm, pid, &payer, &admin, m, b6, s6, &[v_old], &[])
        .expect("same-decimals swap 6 -> 6 still succeeds");
    assert_eq!(cfg_mints(&svm, &m), (b6.to_bytes(), s6.to_bytes()), "cfg mints updated");
    assert_eq!(read_growth(&svm, &m, IM_BPS).collateral_decimals_p1, 7);

    let before = market_bytes(&svm, &m);
    update_base_unit_mints(&mut svm, pid, &payer, &admin, m, b6, s6, &[], &[])
        .expect("no-op re-assert (same mints, no old-vault accounts) still succeeds");
    assert_eq!(cfg_mints(&svm, &m), (b6.to_bytes(), s6.to_bytes()));
    assert!(market_bytes(&svm, &m) == before, "no-op re-assert leaves the market unchanged");
}

/// Not over-broad: 12-dec -> different 12-dec mint on a V19 growth market succeeds.
#[test]
fn mintfix_c3_control_same_decimals_12_to_12_swap() {
    let (mut svm, pid, payer, admin) = setup_svm(wrapper_so());
    let a12 = new_mint(&mut svm, 12);
    let b12 = new_mint(&mut svm, 12);
    let s12 = new_mint(&mut svm, 12);
    let (m, v_old) = v19_market(&mut svm, pid, &payer, &admin, a12);
    let vault_auth = Pubkey::find_program_address(&[b"vault", m.as_ref()], &pid).0;
    plant(&mut svm, canonical_vault_ata(&vault_auth, &b12), make_tok(b12, vault_auth, 0), spl_token::ID);
    update_base_unit_mints(&mut svm, pid, &payer, &admin, m, b12, s12, &[v_old], &[])
        .expect("same-decimals swap 12 -> 12 still succeeds");
    assert_eq!(cfg_mints(&svm, &m), (b12.to_bytes(), s12.to_bytes()));
    assert_eq!(read_growth(&svm, &m, IM_BPS).collateral_decimals_p1, 13);
}

/// Not over-broad, on the reviewer's c3_a fixture shape (V22 band + growth + LP vault on a 0-dec
/// mint): 0-dec -> different 0-dec mint succeeds, then a no-op re-assert succeeds.
#[test]
fn mintfix_c3_control_same_decimals_0_to_0_on_band_lp_market() {
    let (mut svm, pid, payer, admin) = setup_svm(wrapper_so());
    let mint0 = new_mint(&mut svm, 0);
    let b0 = new_mint(&mut svm, 0);
    let s0 = new_mint(&mut svm, 0);
    let (market, vault0, _) = band_lp_market(&mut svm, pid, &payer, &admin, mint0, 10);
    let vault_auth = Pubkey::find_program_address(&[b"vault", market.as_ref()], &pid).0;
    plant(&mut svm, canonical_vault_ata(&vault_auth, &b0), make_tok(b0, vault_auth, 0), spl_token::ID);
    update_base_unit_mints(&mut svm, pid, &payer, &admin, market, b0, s0, &[vault0], &[])
        .expect("same-decimals swap 0 -> 0 still succeeds");
    assert_eq!(cfg_mints(&svm, &market), (b0.to_bytes(), s0.to_bytes()));
    assert_eq!(read_growth(&svm, &market, IM_BPS).collateral_decimals_p1, 1);
    assert_eq!(band_min_leg(&svm, &market), 10);
    update_base_unit_mints(&mut svm, pid, &payer, &admin, market, b0, s0, &[], &[])
        .expect("no-op re-assert still succeeds");
    assert_eq!(cfg_mints(&svm, &market), (b0.to_bytes(), s0.to_bytes()));
}

// ---------------------------------------------------------------------------------------------
// Beta-gate build (MINTFIX_BETA_WRAPPER_SO required).
// ---------------------------------------------------------------------------------------------

struct BetaFx {
    svm: LiteSVM,
    pid: Pubkey,
    payer: Keypair,
    gate_pda: Pubkey,
    creator: Keypair,
    creator_rec: Pubkey,
    usdc6: Pubkey,
    usdc6b: Pubkey,
    wsol9: Pubkey,
    wsol9_sec: Pubkey,
}

/// BetaGate OP_INIT (mocked ProgramData) + BetaGateSetLaunch with collateral_decimals=6 and the
/// reviewer's mixed allowlist (USDC-6, WSOL-9 x2) plus a second 6-dec mint for the control.
fn beta_setup() -> BetaFx {
    let (mut svm, pid, payer, admin) = setup_svm(beta_wrapper_so());
    let ua = Keypair::new();
    svm.airdrop(&ua.pubkey(), 100_000_000_000).unwrap();
    let (program_data, _) =
        Pubkey::find_program_address(&[pid.as_ref()], &solana_sdk::bpf_loader_upgradeable::ID);
    let mut pd = vec![0u8; 45];
    pd[0..4].copy_from_slice(&3u32.to_le_bytes());
    pd[12] = 1;
    pd[13..45].copy_from_slice(ua.pubkey().as_ref());
    plant(&mut svm, program_data, pd, solana_sdk::bpf_loader_upgradeable::ID);

    let gate_pda = Pubkey::find_program_address(&[bg::GATE_SEED], &pid).0;
    let keeper = Keypair::new();
    let treasury = Pubkey::new_unique();
    send(
        &mut svm,
        pid,
        &payer,
        ProgInstruction::BetaGate {
            op: bg::OP_INIT,
            admin: admin.pubkey().to_bytes(),
            allowlist_authority: admin.pubkey().to_bytes(),
            guardian: admin.pubkey().to_bytes(),
            flags: 0,
            market_tvl_cap_atoms: 1_000_000_000_000,
            default_wallet_cap_atoms: 1_000_000_000_000,
            max_open_oracle_age_slots: 0,
        },
        vec![
            AccountMeta::new(ua.pubkey(), true),
            AccountMeta::new_readonly(program_data, false),
            AccountMeta::new(gate_pda, false),
            AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
        ],
        &[&ua],
    )
    .expect("BetaGate OP_INIT");

    let usdc6 = new_mint(&mut svm, 6);
    let usdc6b = new_mint(&mut svm, 6);
    let wsol9 = new_mint(&mut svm, 9);
    let wsol9_sec = new_mint(&mut svm, 9);
    let mut mints = [[0u8; 32]; bg::MAX_COLLATERAL_MINTS];
    mints[0] = usdc6.to_bytes();
    mints[1] = wsol9.to_bytes();
    mints[2] = wsol9_sec.to_bytes();
    mints[3] = usdc6b.to_bytes();
    let rules = bg::LaunchRules {
        collateral_decimals: 6,
        mark_pusher: keeper.pubkey().to_bytes(),
        collateral_mint_count: 4,
        collateral_mints: mints,
        bond_treasury: treasury.to_bytes(),
        ..bg::LaunchRules::default()
    };
    send(
        &mut svm,
        pid,
        &payer,
        ProgInstruction::BetaGateSetLaunch {
            rules: Box::new(rules),
        },
        vec![
            AccountMeta::new_readonly(admin.pubkey(), true),
            AccountMeta::new(gate_pda, false),
        ],
        &[&admin],
    )
    .expect("BetaGateSetLaunch");

    let creator = Keypair::new();
    svm.airdrop(&creator.pubkey(), 100_000_000_000).unwrap();
    let creator_rec =
        Pubkey::find_program_address(&[bg::CREATOR_SEED, creator.pubkey().as_ref()], &pid).0;
    BetaFx {
        svm,
        pid,
        payer,
        gate_pda,
        creator,
        creator_rec,
        usdc6,
        usdc6b,
        wsol9,
        wsol9_sec,
    }
}

/// Creator's InitMarketV19 through the gate on `mint`. Returns (market, old vault ATA).
fn beta_market(fx: &mut BetaFx, mint: Pubkey) -> Result<(Pubkey, Pubkey), String> {
    let mkt = Keypair::new();
    let mkt_rec =
        Pubkey::find_program_address(&[bg::MARKET_SEED, mkt.pubkey().as_ref()], &fx.pid).0;
    let va = Pubkey::find_program_address(&[b"vault", mkt.pubkey().as_ref()], &fx.pid).0;
    let v_old = canonical_vault_ata(&va, &mint);
    plant(&mut fx.svm, v_old, make_tok(mint, va, 0), spl_token::ID);
    plant(
        &mut fx.svm,
        mkt.pubkey(),
        vec![0u8; state::market_account_len_for_capacity(1).unwrap()],
        fx.pid,
    );
    let creator = fx.creator.insecure_clone();
    send(
        &mut fx.svm,
        fx.pid,
        &fx.payer,
        ProgInstruction::InitMarketV19 {
            market: Box::new(base_init_market(MM_BPS, IM_BPS)),
            growth_r_gap_bps: 400,
            growth_l_launch_x100: 500,
        },
        vec![
            AccountMeta::new(creator.pubkey(), true),
            AccountMeta::new(mkt.pubkey(), true),
            AccountMeta::new_readonly(mint, false),
            AccountMeta::new(fx.gate_pda, false),
            AccountMeta::new(fx.creator_rec, false),
            AccountMeta::new(mkt_rec, false),
            AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
        ],
        &[&creator, &mkt],
    )
    .map(|_| (mkt.pubkey(), v_old))
}

/// Reviewer's c3_b: under beta-gate, InitMarket refuses WSOL-9 (BetaLaunchRule) when
/// launch.collateral_decimals=6, and tag 60 USDC-6 -> WSOL-9 must now be refused too.
#[test]
fn mintfix_c3_b_beta_gate_usdc6_to_wsol9_refused() {
    let mut fx = beta_setup();
    let w9 = fx.wsol9;
    let e = beta_market(&mut fx, w9)
        .expect_err("beta-gate InitMarketV19 refuses 9-dec WSOL when launch.collateral_decimals=6");
    assert!(
        e.contains(&custom(PercolatorError::BetaLaunchRule)),
        "expected BetaLaunchRule, got {e}"
    );

    let u6 = fx.usdc6;
    let (mkt, v_old) = beta_market(&mut fx, u6).expect("InitMarketV19 with 6-dec USDC");
    assert_eq!(read_growth(&fx.svm, &mkt, IM_BPS).collateral_decimals_p1, 7);
    let before = market_bytes(&fx.svm, &mkt);
    let creator = fx.creator.insecure_clone();
    let (pid, gate) = (fx.pid, fx.gate_pda);
    let w9s = fx.wsol9_sec;
    let r = update_base_unit_mints(
        &mut fx.svm, pid, &fx.payer, &creator, mkt, w9, w9s, &[v_old], &[gate],
    );
    assert_refused_unchanged(&fx.svm, &mkt, &before, r, "beta-gate USDC-6 -> WSOL-9");
    assert_eq!(cfg_mints(&fx.svm, &mkt).0, fx.usdc6.to_bytes());
    assert_eq!(read_growth(&fx.svm, &mkt, IM_BPS).collateral_decimals_p1, 7);
}

/// Beta-gate control: USDC-6 -> allowlisted USDC-6b (secondary USDC-6) still succeeds through
/// the gate, then a no-op re-assert succeeds.
#[test]
fn mintfix_c3_b_control_beta_gate_same_decimals_swap_allowed() {
    let mut fx = beta_setup();
    let u6 = fx.usdc6;
    let (mkt, v_old) = beta_market(&mut fx, u6).expect("InitMarketV19 with 6-dec USDC");
    let va = Pubkey::find_program_address(&[b"vault", mkt.as_ref()], &fx.pid).0;
    let new_vault = canonical_vault_ata(&va, &fx.usdc6b);
    let usdc6b = fx.usdc6b;
    plant(&mut fx.svm, new_vault, make_tok(usdc6b, va, 0), spl_token::ID);
    let creator = fx.creator.insecure_clone();
    let (pid, gate, u6b) = (fx.pid, fx.gate_pda, fx.usdc6b);
    update_base_unit_mints(&mut fx.svm, pid, &fx.payer, &creator, mkt, u6b, u6, &[v_old], &[gate])
        .expect("beta-gate same-decimals swap USDC-6 -> USDC-6b succeeds");
    assert_eq!(cfg_mints(&fx.svm, &mkt), (u6b.to_bytes(), u6.to_bytes()));
    assert_eq!(read_growth(&fx.svm, &mkt, IM_BPS).collateral_decimals_p1, 7);
    update_base_unit_mints(&mut fx.svm, pid, &fx.payer, &creator, mkt, u6b, u6, &[], &[gate])
        .expect("beta-gate no-op re-assert succeeds");
    assert_eq!(cfg_mints(&fx.svm, &mkt), (u6b.to_bytes(), u6.to_bytes()));
}
