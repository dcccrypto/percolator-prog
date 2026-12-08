//! v22(d5d3ee7) fronting round 4 — A1-05 (findings-vs-v22.md §4; council fronting-es-r2 finding 2,
//! LP seat probe "+25,640 on a 1M entry"): the insurance-unit MINT reading must count the
//! outstanding front `F` of asset 0, as it counts the G9 receivable. Otherwise a tag-9 top-up of
//! `x` while `F > 0` mints `x·U / (gross + G9)` instead of `x·U / (gross + G9 + F)` and the
//! entrant captures part of the later senior repayment of `F` (creator class takes from stake
//! class; stake's W-5 guard stays silent because mint == free).
//!
//! Toly InsuranceModule (percolator-lean 08abab6, `Percolator/InsuranceModule.lean`): Deposit
//! mints at combined NAV `I + F`; Withdraw pays cash only, `shares·I / total`, so a holder who
//! leaves while `F > 0` forfeits its share of `F` to the holders who stay. Our burn reading
//! (`free`) is cash only too (unchanged).
//!
//! Every value-moving step is a real wrapper instruction run through `processor::process_instruction`
//! (InitMarket, TopUpInsurance tag 9, Deposit, ConfigureAuthMark / PushAuthMark, TradeNoCpi,
//! PermissionlessCrank tag 5, InitInsuranceUnits tag 116 snapshot refresh). Isolation devices,
//! stated (a third, the account settle, is documented at `crank_until_settled`): (1) the birth-frozen `max_front_bps` is written into engine state the way InitMarketV22
//! writes it (`set_front_max_bps_not_atomic`), as tests/v16_wrapper.rs `front_set_bps` does; (2) the
//! units ledger is planted with the incumbents' units (tag 116 creation needs the system-program
//! CPI and a pinned stake program, neither available to a host test). SPL transfers are no-ops in
//! this harness (as in tests/v16_wrapper.rs); the engine ledger is what is asserted.
//!
//! Run: cargo test --test v22_fronting_units_a105
#![cfg(not(kani))]
#![allow(dead_code)]

use percolator::POS_SCALE;
use percolator_prog::{
    ix::{CrankObservationHint, Instruction},
    processor, state,
};
use solana_program::{
    account_info::AccountInfo, program_error::ProgramError, program_option::COption,
    program_pack::Pack, pubkey::Pubkey,
};
use spl_token::state::{Account as TokenAccount, AccountState, Mint};
use std::sync::atomic::{AtomicU64, Ordering};

static CLOCK_SLOT: AtomicU64 = AtomicU64::new(0);
/// The clock stub is process-global: the tests of this binary run one at a time.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

fn program_id() -> Pubkey {
    percolator_prog::id()
}

fn next_intent_id() -> u64 {
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    COUNTER.fetch_add(1, Ordering::Relaxed)
}

struct TestAccount {
    key: Pubkey,
    owner: Pubkey,
    lamports: u64,
    data: Vec<u8>,
    is_signer: bool,
    is_writable: bool,
    executable: bool,
}

impl TestAccount {
    fn new(key: Pubkey, owner: Pubkey, data_len: usize) -> Self {
        Self {
            key,
            owner,
            lamports: 1_000_000_000,
            data: vec![0u8; data_len],
            is_signer: false,
            is_writable: false,
            executable: false,
        }
    }
    fn new_with_data(key: Pubkey, owner: Pubkey, data: Vec<u8>) -> Self {
        let mut a = Self::new(key, owner, 0);
        a.data = data;
        a
    }
    fn signer(mut self) -> Self {
        self.is_signer = true;
        self
    }
    fn writable(mut self) -> Self {
        self.is_writable = true;
        self
    }
    fn executable(mut self) -> Self {
        self.executable = true;
        self
    }
    fn to_info<'a>(&'a mut self) -> AccountInfo<'a> {
        AccountInfo::new(
            &self.key,
            self.is_signer,
            self.is_writable,
            &mut self.lamports,
            &mut self.data,
            &self.owner,
            self.executable,
            0,
        )
    }
}

/// Rent (InitPortfolio's rent-exempt check) and Clock (the units snapshot stamps `snap_slot`).
fn install_stubs() {
    struct HostStubs;
    impl solana_program::program_stubs::SyscallStubs for HostStubs {
        fn sol_get_rent_sysvar(&self, var_addr: *mut u8) -> u64 {
            unsafe { *(var_addr as *mut solana_program::rent::Rent) = Default::default() };
            solana_program::entrypoint::SUCCESS
        }
        fn sol_get_clock_sysvar(&self, var_addr: *mut u8) -> u64 {
            let mut c = solana_program::clock::Clock::default();
            c.slot = CLOCK_SLOT.load(Ordering::Relaxed);
            unsafe { *(var_addr as *mut solana_program::clock::Clock) = c };
            solana_program::entrypoint::SUCCESS
        }
    }
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        solana_program::program_stubs::set_syscall_stubs(Box::new(HostStubs));
    });
}

fn run_ix(ix: Instruction, accounts: &mut [&mut TestAccount]) -> Result<(), ProgramError> {
    install_stubs();
    // D26: InitMarket's market (index 1) and InitPortfolio's portfolio (index 2) sign, as the
    // real client's createAccount keypair does; the portfolio is funded rent-exempt.
    let idx = match ix {
        Instruction::InitMarket { .. } => Some(1),
        Instruction::InitPortfolio => Some(2),
        _ => None,
    };
    let mut was = false;
    if let Some(i) = idx {
        if matches!(ix, Instruction::InitPortfolio) {
            let rent =
                solana_program::rent::Rent::default().minimum_balance(accounts[i].data.len());
            accounts[i].lamports = accounts[i].lamports.max(rent);
        }
        was = accounts[i].is_signer;
        accounts[i].is_signer = true;
    }
    let data = ix.encode();
    let snapshots: Vec<(u64, Vec<u8>)> = accounts
        .iter()
        .map(|a| (a.lamports, a.data.clone()))
        .collect();
    let res = {
        let infos: Vec<AccountInfo> = accounts.iter_mut().map(|a| a.to_info()).collect();
        processor::process_instruction(&program_id(), &infos, &data)
    };
    if res.is_err() {
        for (a, (lamports, data)) in accounts.iter_mut().zip(snapshots) {
            a.lamports = lamports;
            a.data = data;
        }
    }
    if let Some(i) = idx {
        accounts[i].is_signer = was;
    }
    res
}

fn signer() -> TestAccount {
    TestAccount::new(Pubkey::new_unique(), Pubkey::new_unique(), 0).signer()
}

fn market_account() -> TestAccount {
    let cap = percolator_prog::constants::WRAPPER_MAX_PORTFOLIO_ASSETS as usize;
    TestAccount::new(
        Pubkey::new_unique(),
        program_id(),
        state::market_account_len_for_capacity(cap).unwrap(),
    )
    .writable()
}

fn portfolio_account() -> TestAccount {
    let cap = percolator_prog::constants::WRAPPER_MAX_PORTFOLIO_ASSETS as usize;
    TestAccount::new(
        Pubkey::new_unique(),
        program_id(),
        state::portfolio_account_len_for_market_slots(cap).unwrap(),
    )
    .writable()
}

fn mint_data() -> Vec<u8> {
    let mut data = vec![0u8; Mint::LEN];
    Mint::pack(
        Mint {
            mint_authority: COption::None,
            supply: 0,
            decimals: 0,
            is_initialized: true,
            freeze_authority: COption::None,
        },
        &mut data,
    )
    .unwrap();
    data
}

fn token_data(mint: Pubkey, owner: Pubkey, amount: u64) -> Vec<u8> {
    let mut data = vec![0u8; TokenAccount::LEN];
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
        &mut data,
    )
    .unwrap();
    data
}

fn user_token_account(owner: Pubkey, mint: Pubkey, amount: u64) -> TestAccount {
    TestAccount::new_with_data(
        Pubkey::new_unique(),
        spl_token::ID,
        token_data(mint, owner, amount),
    )
    .writable()
}

fn vault_authority(market: &TestAccount) -> Pubkey {
    Pubkey::find_program_address(&[b"vault", market.key.as_ref()], &program_id()).0
}

fn canonical_vault_ata(vault_authority: &Pubkey, mint: &Pubkey) -> Pubkey {
    let ata_program: Pubkey = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"
        .parse()
        .unwrap();
    Pubkey::find_program_address(
        &[
            vault_authority.as_ref(),
            spl_token::ID.as_ref(),
            mint.as_ref(),
        ],
        &ata_program,
    )
    .0
}

fn vault_token_account(market: &TestAccount, mint: Pubkey, amount: u64) -> TestAccount {
    TestAccount::new_with_data(
        canonical_vault_ata(&vault_authority(market), &mint),
        spl_token::ID,
        token_data(mint, vault_authority(market), amount),
    )
    .writable()
}

fn token_program_account() -> TestAccount {
    TestAccount::new(spl_token::ID, Pubkey::default(), 0).executable()
}

fn collateral_mint(market: &TestAccount) -> Pubkey {
    Pubkey::new_from_array(state::read_market(&market.data).unwrap().0.collateral_mint)
}

fn portfolio_identity(portfolio: &TestAccount) -> (u64, u64, u64) {
    (
        state::read_portfolio_id(&portfolio.data).unwrap(),
        state::read_portfolio_matcher_sequence(&portfolio.data).unwrap(),
        state::read_portfolio_position_epoch(&portfolio.data).unwrap(),
    )
}

// ── market fixture ──────────────────────────────────────────────────────────────────────────

/// The default host InitMarket (tests/v16_wrapper.rs `default_init_market_ix`): price 100,
/// IM = MM = 100%, max move 10_000 bps/slot, accrual dt 1.
fn init_market(admin: &mut TestAccount, market: &mut TestAccount) {
    let mut mint = TestAccount::new_with_data(Pubkey::new_unique(), spl_token::ID, mint_data());
    run_ix(
        Instruction::InitMarket {
            max_portfolio_assets: 1,
            h_min: 0,
            h_max: 10,
            initial_price: 100,
            min_nonzero_mm_req: 1,
            min_nonzero_im_req: 2,
            maintenance_margin_bps: 10_000,
            initial_margin_bps: 10_000,
            max_trading_fee_bps: 10_000,
            trade_fee_base_bps: 0,
            liquidation_fee_bps: 0,
            liquidation_fee_cap: 0,
            min_liquidation_abs: 0,
            max_price_move_bps_per_slot: 10_000,
            max_accrual_dt_slots: 1,
            max_abs_funding_e9_per_slot: 0,
            min_funding_lifetime_slots: 1,
            max_account_b_settlement_chunks: 1,
            max_bankrupt_close_chunks: 1,
            max_bankrupt_close_lifetime_slots: 100,
            maintenance_fee_per_slot: 0,
        },
        &mut [admin, market, &mut mint],
    )
    .unwrap();
}

/// Isolation device (1): the birth-frozen `max_front_bps` in engine state, exactly the word
/// InitMarketV22 writes (tests/v16_wrapper.rs `front_set_bps`).
fn front_set_bps(market: &mut TestAccount, bps: u16) {
    let (_cfg, mut group) = state::market_view_mut(&mut market.data).unwrap();
    group.set_front_max_bps_not_atomic(bps).unwrap();
}

fn fronted(market: &mut TestAccount) -> u128 {
    let (_cfg, group) = state::market_view_mut(&mut market.data).unwrap();
    group.asset_fronted_insurance_atoms(0).unwrap()
}

fn insurance(market: &TestAccount) -> u128 {
    state::read_market(&market.data).unwrap().1.insurance
}

fn units_pda(market: &TestAccount) -> Pubkey {
    state::derive_insurance_units(&program_id(), &market.key).0
}

fn top_up(
    admin: &mut TestAccount,
    market: &mut TestAccount,
    amount: u64,
    units: Option<&mut TestAccount>,
) -> Result<(), ProgramError> {
    let mint = collateral_mint(market);
    let mut src = user_token_account(admin.key, mint, amount);
    let mut vault = vault_token_account(market, mint, 0);
    let mut token_program = token_program_account();
    let ix = Instruction::TopUpInsurance {
        market_id: 1,
        intent_id: next_intent_id(),
        amount: amount as u128,
        authority_epoch: state::read_asset_control_sequences(&market.data, 0)
            .unwrap()
            .authority_epoch,
    };
    match units {
        Some(u) => run_ix(
            ix,
            &mut [admin, market, &mut src, &mut vault, &mut token_program, u],
        ),
        None => run_ix(
            ix,
            &mut [admin, market, &mut src, &mut vault, &mut token_program],
        ),
    }
}

fn new_portfolio(market: &mut TestAccount, amount: u64) -> (TestAccount, TestAccount) {
    let mut owner = signer();
    let mut p = portfolio_account();
    run_ix(
        Instruction::InitPortfolio,
        &mut [&mut owner, market, &mut p],
    )
    .unwrap();
    let mint = collateral_mint(market);
    let mut src = user_token_account(owner.key, mint, amount);
    let mut vault = vault_token_account(market, mint, 0);
    let mut token_program = token_program_account();
    let (portfolio_id, expected_sequence, _) = portfolio_identity(&p);
    run_ix(
        Instruction::Deposit {
            portfolio_id,
            expected_sequence,
            amount: amount as u128,
        },
        &mut [
            &mut owner,
            market,
            &mut p,
            &mut src,
            &mut vault,
            &mut token_program,
        ],
    )
    .unwrap();
    (owner, p)
}

fn auth_mark(
    admin: &mut TestAccount,
    market: &mut TestAccount,
    now_slot: u64,
    mark: u64,
    configure: bool,
) {
    let observation_sequence = state::read_asset_control_sequences(&market.data, 0)
        .unwrap()
        .oracle_observation
        + 1;
    let ix = if configure {
        Instruction::ConfigureAuthMark {
            market_id: 1,
            asset_index: 0,
            now_slot,
            initial_mark_e6: mark,
            observation_sequence,
        }
    } else {
        Instruction::PushAuthMark {
            market_id: 1,
            asset_index: 0,
            now_slot,
            mark_e6: mark,
            observation_sequence,
        }
    };
    run_ix(ix, &mut [admin, market]).unwrap();
}

/// Isolation device (3): the account's certifying settle, `full_account_refresh_with_s10_budget_not_atomic`
/// (the engine refresh behind tag 5's Refresh step, which runs `front_at_settle_not_atomic` before
/// the certificate), called on the wrapper's own market and portfolio bytes. The host auto-crank
/// planner does not pick a Refresh step for these accounts here; the accrual itself is a real tag 5.
fn crank_until_settled(
    _owner: &mut TestAccount,
    market: &mut TestAccount,
    portfolio: &mut TestAccount,
    _slot: &mut u64,
) {
    let (_cfg, mut group) = state::market_view_mut(&mut market.data).unwrap();
    let mut pv = state::portfolio_view_mut_for_market_slots(&mut portfolio.data, 1).unwrap();
    let mut budget = percolator::S10_MAX_MOVES_PER_INSTRUCTION;
    group
        .full_account_refresh_with_s10_budget_not_atomic(&mut pv, &mut budget)
        .expect("certifying settle");
}

fn crank(
    owner: &mut TestAccount,
    market: &mut TestAccount,
    portfolio: &mut TestAccount,
    now_slot: u64,
) {
    CLOCK_SLOT.store(now_slot, Ordering::Relaxed);
    run_ix(
        Instruction::PermissionlessCrank {
            now_slot,
            observations: vec![CrankObservationHint {
                asset_index: 0,
                oracle_accounts: 0,
            }],
        },
        &mut [owner, market, portfolio],
    )
    .expect("crank");
}

/// Isolation device (2): the units ledger, planted with `stake` stake-class and `creator`
/// creator-class units, and the asset-0 `INS_UNITS_REQUIRED` flag (what tag 116 writes).
fn plant_units(market: &mut TestAccount, stake: u128, creator: u128) -> TestAccount {
    let mut acct = TestAccount::new(
        units_pda(market),
        program_id(),
        state::insurance_units_account_len(),
    )
    .writable();
    let (pda, bump) = state::derive_insurance_units(&program_id(), &market.key);
    assert_eq!(pda, acct.key);
    let u = state::InsuranceUnitsV20 {
        market_group: market.key.to_bytes(),
        units_total: stake + creator,
        units_stake: stake,
        units_creator: creator,
        version: percolator_prog::constants::INS_UNITS_VERSION,
        bump,
        ..state::InsuranceUnitsV20::default()
    };
    state::init_insurance_units(&mut acct.data, &u).unwrap();
    let mut profile = state::read_asset_oracle_profile(&market.data, 0).unwrap();
    profile._padding0[percolator_prog::constants::PROFILE_P4_FLAGS_IDX] |=
        percolator_prog::constants::P4_FLAG_INS_UNITS_REQUIRED;
    state::write_asset_oracle_profile(&mut market.data, 0, &profile).unwrap();
    acct
}

/// Tag 116 on an existing ledger: refreshes `snap_*` (permissionless; what stake CPIs).
fn refresh_units_snapshot(
    market: &mut TestAccount,
    units: &mut TestAccount,
) -> state::InsuranceUnitsV20 {
    let mut payer = signer().writable();
    let mut system =
        TestAccount::new(solana_program::system_program::ID, Pubkey::default(), 0).executable();
    run_ix(
        Instruction::InitInsuranceUnits,
        &mut [&mut payer, market, units, &mut system],
    )
    .expect("tag 116 snapshot");
    state::read_insurance_units(&units.data).unwrap()
}

fn units(units: &TestAccount) -> state::InsuranceUnitsV20 {
    state::read_insurance_units(&units.data).unwrap()
}

const I0: u64 = 5_000_000;
const DEP: u64 = 20_000_000;
/// 50_000 units at price 100: notional 5_000_000; a 100 -> 103 move wins / loses 150_000.
const SIZE_UNITS: i128 = 50_000;

struct FrontedWorld {
    admin: TestAccount,
    market: TestAccount,
    w_owner: TestAccount,
    winner: TestAccount,
    l_owner: TestAccount,
    loser: TestAccount,
    slot: u64,
}

/// Fronting market (`bps`), I0 insurance, winner long / loser short SIZE_UNITS at 100, mark to
/// 103, ONLY the winner cranked: its 150_000 gain is fronted from insurance (the loser has not
/// paid). Returns with `F > 0` asserted (non-vacuous).
fn fronted_world(bps: u16) -> FrontedWorld {
    CLOCK_SLOT.store(1, Ordering::Relaxed);
    let mut admin = signer();
    let mut market = market_account();
    init_market(&mut admin, &mut market);
    front_set_bps(&mut market, bps);
    top_up(&mut admin, &mut market, I0, None).expect("I0 top-up (no units yet)");
    let (mut w_owner, mut winner) = new_portfolio(&mut market, DEP);
    let (mut l_owner, mut loser) = new_portfolio(&mut market, DEP);
    auth_mark(&mut admin, &mut market, 1, 100, true);
    CLOCK_SLOT.store(1, Ordering::Relaxed);
    run_ix(
        Instruction::TradeNoCpi {
            account_a_portfolio_id: portfolio_identity(&winner).0,
            account_a_position_epoch: portfolio_identity(&winner).2,
            account_b_portfolio_id: portfolio_identity(&loser).0,
            account_b_position_epoch: portfolio_identity(&loser).2,
            market_id: 1,
            asset_index: 0,
            size_q: SIZE_UNITS * POS_SCALE as i128,
            exec_price: 100,
            fee_bps: 0,
            backing_fee_cap_bps: 10_000,
        },
        &mut [
            &mut w_owner,
            &mut l_owner,
            &mut market,
            &mut winner,
            &mut loser,
        ],
    )
    .expect("winner long / loser short");
    auth_mark(&mut admin, &mut market, 10, 103, false);
    // A real tag-5 crank accrues the move (K to the 103 mark); the winner then settles.
    crank(&mut w_owner, &mut market, &mut winner, 10);
    let mut slot = 11u64;
    crank_until_settled(&mut w_owner, &mut market, &mut winner, &mut slot);
    {
        let (_c, g) = state::read_market(&market.data).unwrap();
        let wp = state::read_portfolio(&winner.data).unwrap();
        let lp = state::read_portfolio(&loser.data).unwrap();
        eprintln!(
            "fixture: ins={} slot={} eff={} target={} w.cap={} w.pnl={} w.reserved={} l.cap={} l.pnl={} F={}",
            g.insurance, g.current_slot, g.assets[0].effective_price, g.assets[0].raw_oracle_target_price,
            wp.capital, wp.pnl, wp.reserved_pnl, lp.capital, lp.pnl, fronted(&mut market)
        );
        eprintln!(
            "fixture: w.leg={:?} k_long={} k_short={} oi_l={}",
            wp.legs
                .iter()
                .find(|l| l.active)
                .map(|l| (l.basis_pos_q, l.k_snap, l.side)),
            g.assets[0].k_long,
            g.assets[0].k_short,
            g.assets[0].oi_eff_long_q
        );
    }
    FrontedWorld {
        admin,
        market,
        w_owner,
        winner,
        l_owner,
        loser,
        slot,
    }
}

/// FAIL-FIRST (RED at 8d846d2f): a creator top-up of `x` while the front is outstanding, then the
/// loser repays in full and the snapshot is refreshed. The creator's units must be worth at most
/// `x` (+1 atom rounding), and the stake class (the incumbents) must keep its claim on the repay:
/// at least `I0 - 1`. At 8d846d2f the entrant was minted at `gross` (= I0 - F), not `I0`, and
/// captured about `F·x / (I0 + x)` of the repayment.
#[test]
fn pr820_units_topup_while_fronted_does_not_dilute_on_repay() {
    let _g = serial();
    let mut w = fronted_world(10_000);
    let f = fronted(&mut w.market);
    assert!(
        f > 0,
        "VACUOUS: no front outstanding (winner's gain was not fronted)"
    );
    assert_eq!(
        insurance(&w.market),
        I0 as u128 - f,
        "fixture: the front left insurance"
    );
    // The incumbents: 1 unit per atom of the PRE-front fund, all stake class.
    let mut ledger = plant_units(&mut w.market, I0 as u128, 0);
    let x: u64 = 1_000_000;
    top_up(&mut w.admin, &mut w.market, x, Some(&mut ledger)).expect("creator top-up with units");
    let after_mint = units(&ledger);
    assert_eq!(after_mint.units_stake, I0 as u128);
    let minted = after_mint.units_creator;
    // The loser settles: its payment repays the front senior (engine `creditMarketFromLoser`).
    crank_until_settled(&mut w.l_owner, &mut w.market, &mut w.loser, &mut w.slot);
    assert_eq!(
        fronted(&mut w.market),
        0,
        "fixture: the loser repaid the front in full"
    );
    assert_eq!(
        insurance(&w.market),
        I0 as u128 + x as u128,
        "fixture: insurance whole + x"
    );
    let u = refresh_units_snapshot(&mut w.market, &mut ledger);
    let free = u.snap_insurance_free_atoms;
    assert_eq!(
        u.snap_insurance_mint_atoms, free,
        "no receivable left: readings agree again"
    );
    let creator_value = minted * free / u.units_total;
    let stake_value = u.units_stake * free / u.units_total;
    eprintln!(
        "A1-05: F={f} x={x} minted={minted} U={} free={free} creator_value={creator_value} stake_value={stake_value}",
        u.units_total
    );
    assert!(
        creator_value <= x as u128 + 1,
        "A1-05: entrant during an outstanding front captured {} of the repay (minted {minted} units for {x})",
        creator_value.saturating_sub(x as u128)
    );
    assert!(
        stake_value + 1 >= I0 as u128,
        "A1-05: stake class lost {} of its senior repay to the entrant",
        (I0 as u128).saturating_sub(stake_value)
    );
}

/// The mint reading while `F > 0` is `gross + F` and the exit reading stays cash only: the tag-116
/// snapshot shows `mint - free == F` (no G9), which is what holds stake's W-5 guard (deposits and
/// syncs wait while the readings diverge). Back to equal once F is repaid.
#[test]
fn pr820_units_readings_count_front_in_mint_only() {
    let _g = serial();
    let mut w = fronted_world(10_000);
    let f = fronted(&mut w.market);
    assert!(f > 0, "VACUOUS: no front outstanding");
    let mut ledger = plant_units(&mut w.market, I0 as u128, 0);
    let u = refresh_units_snapshot(&mut w.market, &mut ledger);
    // mint = gross + F = the pre-front NAV; free (cash, also net of the unsettled loser's
    // reserved loss) is at least F below it, so stake's W-5 guard sees the divergence.
    assert_eq!(
        u.snap_insurance_mint_atoms, I0 as u128,
        "mint reading = gross + F = pre-front NAV"
    );
    assert!(
        u.snap_insurance_mint_atoms >= u.snap_insurance_free_atoms + f,
        "mint - free >= F while fronted (mint {} free {} F {f})",
        u.snap_insurance_mint_atoms,
        u.snap_insurance_free_atoms
    );
    crank_until_settled(&mut w.l_owner, &mut w.market, &mut w.loser, &mut w.slot);
    let u = refresh_units_snapshot(&mut w.market, &mut ledger);
    assert_eq!(u.snap_insurance_mint_atoms, u.snap_insurance_free_atoms);
}

/// Control: fronting off (bps 0). Nothing is fronted, the same top-up mints exactly 1:1 against
/// the fund and is worth exactly `x` afterwards (the LP probe's "transfer 0 at bps 0").
#[test]
fn pr820_units_topup_bps0_control() {
    let _g = serial();
    let mut w = fronted_world(0);
    assert_eq!(fronted(&mut w.market), 0);
    let mut ledger = plant_units(&mut w.market, I0 as u128, 0);
    let x: u64 = 1_000_000;
    top_up(&mut w.admin, &mut w.market, x, Some(&mut ledger)).expect("top-up");
    let minted = units(&ledger).units_creator;
    crank_until_settled(&mut w.l_owner, &mut w.market, &mut w.loser, &mut w.slot);
    let u = refresh_units_snapshot(&mut w.market, &mut ledger);
    let creator_value = minted * u.snap_insurance_free_atoms / u.units_total;
    assert!(
        creator_value <= x as u128 + 1 && creator_value + 1 >= x as u128,
        "bps 0: {creator_value} vs {x}"
    );
}
