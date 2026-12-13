#![cfg(not(kani))]
//! fundfix (oracle C-1) regression: on an AUTH_MARK market, `PermissionlessCrank` (tag 5)
//! accrues funding in `crank_accrue_asset_view`. The same elapsed interval must accrue the same
//! funding (`f_long_num`, `f_short_num`), reach the same `effective_price` and leave the same
//! equities whether it is settled by per-slot cranks, by fewer cranks, or by the trade-time
//! zero-move path (`canonical_accrual_path_for_target_view`, one-slot steps). This is the
//! W3C-accrual invariant (tests/v16_cu.rs ~8575) extended to the crank route.
//!
//! Defects covered:
//!  (a) a pending funding mark strictly inside the crank segment is ignored (old mark's rate for
//!      the whole segment);
//!  (b) while a mark is pending the crank's counterfactual funding index is moved `segment_dt`
//!      slots toward the old mark instead of one slot per step, so the total depends on the split.
//!
//! A "single caller" cranks at slot N repeatedly until the asset's `slot_last` is N: a crank may
//! stop at the pending slot (bounded catch-up). The call count is exact per scenario (2, 2, 2, 2,
//! 1 in fundfix_1..5; 3 for two pushes in fundfix_7) and is asserted, not capped; one call more
//! than needed is refused with Custom(22) (fundfix_6). Every world is cloned from one setup and
//! compared only once every world is at the same slot.
//!
//! Harness copied from the gaudit-1213 C-1 finder/repro tests (native processor, stubbed clock).

use percolator::POS_SCALE;
use percolator_prog::{
    ix::{CrankObservationHint, Instruction},
    processor, state,
};
use solana_program::{
    account_info::AccountInfo,
    clock::Clock,
    program_error::ProgramError,
    program_option::COption,
    program_pack::Pack,
    program_stubs,
    pubkey::Pubkey,
    rent::Rent,
};
use spl_token::state::{Account as TokenAccount, AccountState, Mint};
use std::cell::Cell;

// Per test thread: the suite runs tests in parallel (scripts/ci-test.sh), and the clock stub is
// called on the test's own thread, so a shared slot would let one test move another's clock.
thread_local! {
    static CURRENT_SLOT: Cell<u64> = const { Cell::new(0) };
}

struct ClockAndRentStubs;

impl program_stubs::SyscallStubs for ClockAndRentStubs {
    fn sol_get_clock_sysvar(&self, var_addr: *mut u8) -> u64 {
        let slot = CURRENT_SLOT.with(Cell::get);
        let clock = Clock {
            slot,
            epoch_start_timestamp: 0,
            epoch: 0,
            leader_schedule_epoch: 0,
            unix_timestamp: (slot / 2) as i64 + 1_700_000_000,
        };
        unsafe {
            *(var_addr as *mut Clock) = clock;
        }
        solana_program::entrypoint::SUCCESS
    }

    fn sol_get_rent_sysvar(&self, var_addr: *mut u8) -> u64 {
        unsafe {
            *(var_addr as *mut Rent) = Rent::default();
        }
        solana_program::entrypoint::SUCCESS
    }
}

fn install_stubs() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        program_stubs::set_syscall_stubs(Box::new(ClockAndRentStubs));
    });
}

fn set_slot(slot: u64) {
    CURRENT_SLOT.with(|c| c.set(slot));
}

#[derive(Clone)]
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
        Self::new_with_data(key, owner, vec![0u8; data_len])
    }
    fn new_with_data(key: Pubkey, owner: Pubkey, data: Vec<u8>) -> Self {
        Self {
            key,
            owner,
            lamports: 10_000_000_000,
            data,
            is_signer: false,
            is_writable: false,
            executable: false,
        }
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
        self.is_writable = false;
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

fn program_id() -> Pubkey {
    percolator_prog::id()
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

fn mint_account() -> TestAccount {
    let mut data = vec![0u8; Mint::LEN];
    Mint::pack(
        Mint {
            mint_authority: COption::None,
            supply: 0,
            decimals: 6,
            is_initialized: true,
            freeze_authority: COption::None,
        },
        &mut data,
    )
    .unwrap();
    TestAccount::new_with_data(Pubkey::new_unique(), spl_token::ID, data)
}

fn make_token_data(mint: Pubkey, owner: Pubkey, amount: u64) -> Vec<u8> {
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

fn vault_authority(market: &TestAccount) -> Pubkey {
    Pubkey::find_program_address(&[b"vault", market.key.as_ref()], &program_id()).0
}

fn canonical_vault_ata(vault_auth: &Pubkey, mint: &Pubkey) -> Pubkey {
    let ata_prog: Pubkey = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"
        .parse()
        .unwrap();
    Pubkey::find_program_address(
        &[vault_auth.as_ref(), spl_token::ID.as_ref(), mint.as_ref()],
        &ata_prog,
    )
    .0
}

fn run_ix(ix: Instruction, accounts: &mut [&mut TestAccount]) -> Result<(), ProgramError> {
    let data = ix.encode();
    let idx = match ix {
        Instruction::InitMarket { .. } => Some(1),
        Instruction::InitPortfolio => Some(2),
        _ => None,
    };
    let was = idx.map(|i| {
        let prev = accounts[i].is_signer;
        accounts[i].is_signer = true;
        (i, prev)
    });
    let infos: Vec<AccountInfo> = accounts.iter_mut().map(|a| a.to_info()).collect();
    let res = processor::process_instruction(&program_id(), &infos, &data);
    if let Some((i, prev)) = was {
        accounts[i].is_signer = prev;
    }
    res
}

fn portfolio_identity(p: &TestAccount) -> (u64, u64, u64) {
    (
        state::read_portfolio_id(&p.data).unwrap(),
        state::read_portfolio_matcher_sequence(&p.data).unwrap(),
        state::read_portfolio_position_epoch(&p.data).unwrap(),
    )
}

fn deposit(
    owner: &mut TestAccount,
    market: &mut TestAccount,
    portfolio: &mut TestAccount,
    amount: u128,
) {
    let mint = Pubkey::new_from_array(state::read_market(&market.data).unwrap().0.collateral_mint);
    let mut src = TestAccount::new_with_data(
        Pubkey::new_unique(),
        spl_token::ID,
        make_token_data(mint, owner.key, amount as u64),
    )
    .writable();
    let va = vault_authority(market);
    let mut vault = TestAccount::new_with_data(
        canonical_vault_ata(&va, &mint),
        spl_token::ID,
        make_token_data(mint, va, 0),
    )
    .writable();
    let mut tp = TestAccount::new(spl_token::ID, Pubkey::new_unique(), 0).executable();
    let (portfolio_id, expected_sequence, _) = portfolio_identity(portfolio);
    run_ix(
        Instruction::Deposit {
            portfolio_id,
            expected_sequence,
            amount,
        },
        &mut [owner, market, portfolio, &mut src, &mut vault, &mut tp],
    )
    .unwrap();
}

fn push_auth_mark(admin: &mut TestAccount, market: &mut TestAccount, slot: u64, mark_e6: u64) {
    set_slot(slot);
    let seq = state::read_asset_control_sequences(&market.data, 0)
        .unwrap()
        .oracle_observation
        + 1;
    run_ix(
        Instruction::PushAuthMark {
            market_id: 1,
            asset_index: 0,
            now_slot: slot,
            mark_e6,
            observation_sequence: seq,
        },
        &mut [admin, market],
    )
    .unwrap();
}

fn crank_asset0(
    caller: &mut TestAccount,
    market: &mut TestAccount,
    target_pf: &mut TestAccount,
    slot: u64,
) {
    set_slot(slot);
    run_ix(
        Instruction::PermissionlessCrank {
            now_slot: slot,
            observations: vec![CrankObservationHint {
                asset_index: 0,
                oracle_accounts: 0,
            }],
        },
        &mut [caller, market, target_pf],
    )
    .unwrap();
}

fn trade_nocpi(
    a_owner: &mut TestAccount,
    b_owner: &mut TestAccount,
    market: &mut TestAccount,
    a_pf: &mut TestAccount,
    b_pf: &mut TestAccount,
    size_q: i128,
    exec_price: u64,
    slot: u64,
) {
    set_slot(slot);
    let (id_a, _, ep_a) = portfolio_identity(a_pf);
    let (id_b, _, ep_b) = portfolio_identity(b_pf);
    run_ix(
        Instruction::TradeNoCpi {
            account_a_portfolio_id: id_a,
            account_a_position_epoch: ep_a,
            account_b_portfolio_id: id_b,
            account_b_position_epoch: ep_b,
            asset_index: 0,
            market_id: 1,
            size_q,
            exec_price,
            fee_bps: 0,
            backing_fee_cap_bps: 10_000,
        },
        &mut [a_owner, b_owner, market, a_pf, b_pf],
    )
    .unwrap();
}

fn portfolio_equity(market: &TestAccount, pf: &TestAccount) -> i128 {
    let (_, _, max_slots, _) = state::read_market_config_mode_and_capacity(&market.data).unwrap();
    let p = state::read_portfolio_boxed_for_market_slots(&pf.data, max_slots).unwrap();
    p.capital as i128 + p.pnl
}

#[derive(Clone)]
struct World {
    admin: TestAccount,
    market: TestAccount,
    alice_owner: TestAccount,
    alice_pf: TestAccount,
    bob_owner: TestAccount,
    bob_pf: TestAccount,
}

fn setup_world(
    initial_price: u64,
    cap_bps: u64,
    max_accrual_dt_slots: u64,
    max_abs_funding_e9_per_slot: u64,
    size_lots: i128,
    deposit_atoms: u128,
) -> World {
    install_stubs();
    set_slot(0);
    let mut admin = signer();
    let mut market = market_account();
    let mut mint = mint_account();
    run_ix(
        Instruction::InitMarket {
            max_portfolio_assets: 1,
            h_min: 0,
            h_max: 10,
            initial_price,
            min_nonzero_mm_req: 1,
            min_nonzero_im_req: 2,
            maintenance_margin_bps: 1_000,
            initial_margin_bps: 2_000,
            max_trading_fee_bps: 10_000,
            trade_fee_base_bps: 0,
            liquidation_fee_bps: 0,
            liquidation_fee_cap: 0,
            min_liquidation_abs: 0,
            max_price_move_bps_per_slot: cap_bps,
            max_accrual_dt_slots,
            max_abs_funding_e9_per_slot,
            min_funding_lifetime_slots: max_accrual_dt_slots.saturating_mul(10),
            max_account_b_settlement_chunks: 1,
            max_bankrupt_close_chunks: 1,
            max_bankrupt_close_lifetime_slots: max_accrual_dt_slots.saturating_mul(2).max(100),
            maintenance_fee_per_slot: 0,
        },
        &mut [&mut admin, &mut market, &mut mint],
    )
    .unwrap();

    let seq = state::read_asset_control_sequences(&market.data, 0)
        .unwrap()
        .oracle_observation
        + 1;
    run_ix(
        Instruction::ConfigureAuthMark {
            market_id: 1,
            asset_index: 0,
            now_slot: 0,
            initial_mark_e6: initial_price,
            observation_sequence: seq,
        },
        &mut [&mut admin, &mut market],
    )
    .unwrap();

    let mut alice_owner = signer();
    let mut alice_pf = portfolio_account();
    run_ix(
        Instruction::InitPortfolio,
        &mut [&mut alice_owner, &mut market, &mut alice_pf],
    )
    .unwrap();
    deposit(&mut alice_owner, &mut market, &mut alice_pf, deposit_atoms);

    let mut bob_owner = signer();
    let mut bob_pf = portfolio_account();
    run_ix(
        Instruction::InitPortfolio,
        &mut [&mut bob_owner, &mut market, &mut bob_pf],
    )
    .unwrap();
    deposit(&mut bob_owner, &mut market, &mut bob_pf, deposit_atoms);

    trade_nocpi(
        &mut alice_owner,
        &mut bob_owner,
        &mut market,
        &mut alice_pf,
        &mut bob_pf,
        size_lots * POS_SCALE as i128,
        initial_price,
        0,
    );

    World {
        admin,
        market,
        alice_owner,
        alice_pf,
        bob_owner,
        bob_pf,
    }
}

// ---------------------------------------------------------------------------------------------
// fundfix helpers
// ---------------------------------------------------------------------------------------------

const MAX_CATCH_UP_CALLS: u32 = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Snap {
    slot_last: u64,
    effective_price: u64,
    f_long_num: i128,
    f_short_num: i128,
    funding_mark_e6: u64,
    pending_e6: u64,
    pending_slot: u64,
}

fn snap(w: &World) -> Snap {
    let (_, g) = state::read_market(&w.market.data).unwrap();
    let p = state::read_asset_oracle_profile(&w.market.data, 0).unwrap();
    Snap {
        slot_last: g.assets[0].slot_last,
        effective_price: g.assets[0].effective_price,
        f_long_num: g.assets[0].f_long_num,
        f_short_num: g.assets[0].f_short_num,
        funding_mark_e6: p.funding_mark_e6,
        pending_e6: p.funding_mark_pending_e6,
        pending_slot: p.funding_mark_pending_slot,
    }
}

fn slot_last(w: &World) -> u64 {
    state::read_market(&w.market.data).unwrap().1.assets[0].slot_last
}

/// One caller cranking at `slot` until the asset has caught up to `slot`. `MAX_CATCH_UP_CALLS`
/// is only a runaway guard, not the expected count.
/// Returns the number of crank calls made.
fn crank_to(w: &mut World, slot: u64) -> u32 {
    let mut calls = 0;
    while slot_last(w) < slot && calls < MAX_CATCH_UP_CALLS {
        crank_asset0(&mut w.bob_owner, &mut w.market, &mut w.bob_pf, slot);
        calls += 1;
    }
    assert_eq!(
        slot_last(w),
        slot,
        "crank schedule could not bring the asset to slot {slot} within {MAX_CATCH_UP_CALLS} calls"
    );
    calls
}

/// Alice (long) sells `lots` to Bob (short) at `price`, slot `slot`.
fn reduce(w: &mut World, lots: i128, price: u64, slot: u64) {
    trade_nocpi(
        &mut w.alice_owner,
        &mut w.bob_owner,
        &mut w.market,
        &mut w.alice_pf,
        &mut w.bob_pf,
        -(lots * POS_SCALE as i128),
        price,
        slot,
    );
}

fn equities(w: &World) -> (i128, i128) {
    (
        portfolio_equity(&w.market, &w.alice_pf),
        portfolio_equity(&w.market, &w.bob_pf),
    )
}

/// The funding state every schedule must agree on once at the same slot.
fn assert_same_accrual(name: &str, reference: &Snap, other: &Snap) {
    assert_eq!(other.slot_last, reference.slot_last, "{name}: slot_last differs");
    assert_eq!(
        other.f_long_num, reference.f_long_num,
        "{name}: f_long_num differs from the reference schedule (ref {reference:?}, got {other:?})"
    );
    assert_eq!(
        other.f_short_num, reference.f_short_num,
        "{name}: f_short_num differs from the reference schedule (ref {reference:?}, got {other:?})"
    );
    assert_eq!(
        other.effective_price, reference.effective_price,
        "{name}: effective_price differs from the reference schedule (ref {reference:?}, got {other:?})"
    );
}

// ---------------------------------------------------------------------------------------------
// 1. Overcharge, dt = 30 (finder's parameters).
// ---------------------------------------------------------------------------------------------

/// Mark +20% committed at slot 1, pushed back to par at slot 2 (pending, strictly inside
/// [1, 31]). Per-slot cranks 2..=31, a single caller at 31, and the trade-time zero-move path at
/// 31 must all accrue the same funding (1 slot at the old mark, then 0), and after the same
/// close the equities must match and sum to the deposits.
#[test]
fn fundfix_1_overcharge_dt30_crank_matches_per_slot_and_trade_path() {
    let size_lots = 100i128;
    let dep = 50_000_000u128;
    let mut w = setup_world(1_000_000, 10, 50, 10_000, size_lots, dep);

    push_auth_mark(&mut w.admin, &mut w.market, 1, 1_200_000);
    crank_to(&mut w, 1);
    let s1 = snap(&w);
    let par = s1.effective_price;
    eprintln!("T1 setup @1: {s1:?}");
    assert_eq!(par, 1_001_000);
    assert_eq!(s1.funding_mark_e6, 1_200_000);
    assert_eq!(s1.pending_e6, 0);

    push_auth_mark(&mut w.admin, &mut w.market, 2, par);
    let s2 = snap(&w);
    eprintln!("T1 after push par @2: {s2:?}");
    assert_eq!((s2.pending_e6, s2.pending_slot), (par, 2));

    let mut per_slot = w.clone();
    let mut single = w.clone();
    let mut trade = w;

    for s in 2..=31u64 {
        crank_to(&mut per_slot, s);
    }
    let single_calls = crank_to(&mut single, 31);
    // ceil(lag / max_accrual_dt) is 1 here; the pending-mark stop makes it exactly 2 calls.
    assert_eq!(single_calls, 2, "single caller must need exactly 2 cranks across the pending mark");
    // Trade-time zero-move path: a 1-lot reduce at 31 settles [1, 31] (all worlds do the same
    // reduce, so positions stay identical; in the crank worlds it accrues nothing).
    reduce(&mut per_slot, 1, par, 31);
    reduce(&mut single, 1, par, 31);
    reduce(&mut trade, 1, par, 31);

    let (a, b, c) = (snap(&per_slot), snap(&single), snap(&trade));
    eprintln!("T1 per-slot cranks 2..=31: {a:?}");
    eprintln!("T1 single caller @31 ({single_calls} calls): {b:?}");
    eprintln!("T1 trade-time path @31: {c:?}");
    eprintln!(
        "T1 f_long_num ratio single/per-slot = {:.3}, trade/per-slot = {:.3}",
        b.f_long_num as f64 / a.f_long_num as f64,
        c.f_long_num as f64 / a.f_long_num as f64
    );

    // Close the remaining position at par in every world.
    for x in [&mut per_slot, &mut single, &mut trade] {
        reduce(x, size_lots - 1, par, 31);
    }
    let (ea, eb, ec) = (equities(&per_slot), equities(&single), equities(&trade));
    eprintln!("T1 equities (alice, bob): per-slot={ea:?} single={eb:?} trade={ec:?}");

    assert_ne!(a.f_long_num, 0, "reference must accrue the slot-1->2 funding (non-vacuous)");
    assert_same_accrual("T1 trade-time path vs per-slot cranks", &a, &c);
    assert_same_accrual("T1 single caller vs per-slot cranks", &a, &b);
    for (name, (al, bo)) in [("per-slot", ea), ("single", eb), ("trade", ec)] {
        assert_eq!(al + bo, (2 * dep) as i128, "T1 {name}: alice+bob equity not conserved");
    }
    assert_eq!(eb, ea, "T1 single caller equities differ from per-slot cranks");
    assert_eq!(ec, ea, "T1 trade-time path equities differ from per-slot cranks");
}

// ---------------------------------------------------------------------------------------------
// 2. Overcharge at devnet scale: dt = 500 = max_accrual_dt_slots, cap 10_000 e9/slot.
// ---------------------------------------------------------------------------------------------

#[test]
fn fundfix_2_overcharge_dt500_single_caller_matches_stepped() {
    let size_lots = 1_000i128;
    let dep = 500_000_000u128;
    let mut w = setup_world(1_000_000, 1, 500, 10_000, size_lots, dep);

    push_auth_mark(&mut w.admin, &mut w.market, 1, 1_200_000);
    crank_to(&mut w, 1);
    let s1 = snap(&w);
    let par = s1.effective_price;
    eprintln!("T2 setup @1: {s1:?}");
    assert_eq!(par, 1_000_100);
    assert_eq!(s1.funding_mark_e6, 1_200_000);

    push_auth_mark(&mut w.admin, &mut w.market, 2, par);
    let s2 = snap(&w);
    eprintln!("T2 after push par @2: {s2:?}");
    assert_eq!((s2.pending_e6, s2.pending_slot), (par, 2));

    let mut stepped = w.clone();
    let mut single = w;
    crank_to(&mut stepped, 2);
    crank_to(&mut stepped, 501);
    let single_calls = crank_to(&mut single, 501);
    // ceil(lag / max_accrual_dt) is 1 here; the pending-mark stop makes it exactly 2 calls.
    assert_eq!(single_calls, 2, "single caller must need exactly 2 cranks across the pending mark");

    let (a, b) = (snap(&stepped), snap(&single));
    eprintln!("T2 stepped (2 then 501): {a:?}");
    eprintln!("T2 single caller @501 ({single_calls} calls): {b:?}");
    eprintln!(
        "T2 f_long_num ratio single/stepped = {:.3}",
        b.f_long_num as f64 / a.f_long_num as f64
    );

    for x in [&mut stepped, &mut single] {
        reduce(x, size_lots, par, 501);
    }
    let (ea, eb) = (equities(&stepped), equities(&single));
    eprintln!(
        "T2 equities (alice, bob): stepped={ea:?} single={eb:?} diff alice={}",
        eb.0 - ea.0
    );

    assert_ne!(a.f_long_num, 0, "reference must accrue the slot-1->2 funding (non-vacuous)");
    assert_same_accrual("T2 single caller vs stepped cranks", &a, &b);
    for (name, (al, bo)) in [("stepped", ea), ("single", eb)] {
        assert_eq!(al + bo, (2 * dep) as i128, "T2 {name}: alice+bob equity not conserved");
    }
    assert_eq!(eb, ea, "T2 single caller equities differ from stepped cranks");
}

// ---------------------------------------------------------------------------------------------
// 3. Erasure 2b: par committed, +20% pushed at slot 2 (pending inside [1, 31]), no revert.
// ---------------------------------------------------------------------------------------------

#[test]
fn fundfix_3_erasure_single_caller_matches_stepped() {
    let size_lots = 100i128;
    let dep = 50_000_000u128;
    let mut w = setup_world(1_000_000, 10, 50, 10_000, size_lots, dep);

    crank_to(&mut w, 1);
    let s1 = snap(&w);
    eprintln!("T3 setup @1: {s1:?}");
    assert_eq!(s1.effective_price, 1_000_000);
    assert_eq!(s1.funding_mark_e6, 1_000_000);

    push_auth_mark(&mut w.admin, &mut w.market, 2, 1_200_000);
    let s2 = snap(&w);
    eprintln!("T3 after push +20% @2: {s2:?}");
    assert_eq!((s2.pending_e6, s2.pending_slot), (1_200_000, 2));

    let mut stepped = w.clone();
    let mut single = w;
    crank_to(&mut stepped, 2);
    crank_to(&mut stepped, 31);
    let single_calls = crank_to(&mut single, 31);
    // ceil(lag / max_accrual_dt) is 1 here; the pending-mark stop makes it exactly 2 calls.
    assert_eq!(single_calls, 2, "single caller must need exactly 2 cranks across the pending mark");

    let (a, b) = (snap(&stepped), snap(&single));
    eprintln!("T3 stepped (2 then 31): {a:?}");
    eprintln!("T3 single caller @31 ({single_calls} calls): {b:?}");

    // Mark above the index for slots 2..31: longs pay (spec sign, non-vacuous reference).
    assert!(a.f_long_num < 0, "stepped reference must charge longs (non-vacuous)");
    assert_same_accrual("T3 single caller vs stepped cranks", &a, &b);
}

// ---------------------------------------------------------------------------------------------
// 4. Independent control r1: dt = 10, +0.5% gap, cap 1_000 e9/slot, max_dt 20.
// ---------------------------------------------------------------------------------------------

#[test]
fn fundfix_4_control_r1_every_slot_two_step_single_agree() {
    let size_lots = 100i128;
    let dep = 50_000_000u128;
    let mut w = setup_world(1_000_000, 10, 20, 1_000, size_lots, dep);

    push_auth_mark(&mut w.admin, &mut w.market, 1, 1_005_000);
    crank_to(&mut w, 1);
    let s1 = snap(&w);
    let par = s1.effective_price;
    eprintln!("T4 setup @1: {s1:?}");
    assert_eq!(s1.funding_mark_e6, 1_005_000);

    push_auth_mark(&mut w.admin, &mut w.market, 2, par);
    let s2 = snap(&w);
    eprintln!("T4 after push par @2: {s2:?}");
    assert_eq!((s2.pending_e6, s2.pending_slot), (par, 2));

    let mut every = w.clone();
    let mut two = w.clone();
    let mut single = w;
    for s in 2..=11u64 {
        crank_to(&mut every, s);
    }
    crank_to(&mut two, 2);
    crank_to(&mut two, 11);
    let single_calls = crank_to(&mut single, 11);
    // ceil(lag / max_accrual_dt) is 1 here; the pending-mark stop makes it exactly 2 calls.
    assert_eq!(single_calls, 2, "single caller must need exactly 2 cranks across the pending mark");

    let (a, b, c) = (snap(&every), snap(&two), snap(&single));
    eprintln!("T4 every-slot 2..=11: {a:?}");
    eprintln!("T4 two-step (2 then 11): {b:?}");
    eprintln!("T4 single caller @11 ({single_calls} calls): {c:?}");

    assert_ne!(a.f_long_num, 0, "reference must accrue the slot-1->2 funding (non-vacuous)");
    assert_same_accrual("T4 two-step vs every-slot", &a, &b);
    assert_same_accrual("T4 single caller vs every-slot", &a, &c);
}

// ---------------------------------------------------------------------------------------------
// 5. Pending mark at the END of the segment (keeper commit-on-push: push then crank, same slot).
// ---------------------------------------------------------------------------------------------

/// Committed funding mark 1_005_000, effective price 1_001_000 (asset at slot 1). At slot 11 the
/// keeper pushes the current effective price (price stationary) and cranks in the same slot.
/// The pending slot equals the segment end, so only defect (b) can act. The crank must accrue
/// what the trade-time zero-move path accrues for the same push at slot 11: ten one-slot steps
/// at the committed mark.
#[test]
fn fundfix_5_push_then_crank_same_slot_matches_trade_path() {
    let size_lots = 100i128;
    let dep = 50_000_000u128;
    let mut w = setup_world(1_000_000, 10, 20, 1_000, size_lots, dep);

    push_auth_mark(&mut w.admin, &mut w.market, 1, 1_005_000);
    crank_to(&mut w, 1);
    let s1 = snap(&w);
    let eff = s1.effective_price;
    eprintln!("T5 setup @1: {s1:?}");
    assert_eq!(s1.funding_mark_e6, 1_005_000);
    assert_eq!(s1.pending_e6, 0);
    assert_ne!(s1.funding_mark_e6, eff, "committed funding mark must differ from the price");

    let n = 11u64;
    push_auth_mark(&mut w.admin, &mut w.market, n, eff);
    let sn = snap(&w);
    eprintln!("T5 after push eff @{n}: {sn:?}");
    assert_eq!((sn.pending_e6, sn.pending_slot), (eff, n));
    assert_eq!(sn.slot_last, 1);

    let mut crank_w = w.clone();
    let mut trade_w = w;
    let calls = crank_to(&mut crank_w, n);
    // The pending mark activates AT the crank slot (not strictly inside the segment), so no stop: exactly 1 call.
    assert_eq!(calls, 1, "push+crank in one slot must need exactly 1 crank");
    reduce(&mut crank_w, 1, eff, n);
    reduce(&mut trade_w, 1, eff, n);

    let (a, b) = (snap(&trade_w), snap(&crank_w));
    eprintln!("T5 trade-time path @{n}: {a:?}");
    eprintln!("T5 push+crank @{n} ({calls} calls): {b:?}");

    for x in [&mut crank_w, &mut trade_w] {
        reduce(x, size_lots - 1, eff, n);
    }
    let (ea, eb) = (equities(&trade_w), equities(&crank_w));
    eprintln!("T5 equities (alice, bob): trade={ea:?} crank={eb:?}");

    assert_ne!(a.f_long_num, 0, "trade-path reference must accrue funding (non-vacuous)");
    assert_same_accrual("T5 push+crank vs trade-time path", &a, &b);
    for (name, (al, bo)) in [("trade", ea), ("crank", eb)] {
        assert_eq!(al + bo, (2 * dep) as i128, "T5 {name}: alice+bob equity not conserved");
    }
    assert_eq!(eb, ea, "T5 crank equities differ from the trade-time path");
}

// ---------------------------------------------------------------------------------------------
// 6. Client catch-up plan: the exact call count, and why a blind "+2" is NOT safe.
// ---------------------------------------------------------------------------------------------

fn try_crank_asset0(w: &mut World, slot: u64) -> Result<(), ProgramError> {
    set_slot(slot);
    run_ix(
        Instruction::PermissionlessCrank {
            now_slot: slot,
            observations: vec![CrankObservationHint {
                asset_index: 0,
                oracle_accounts: 0,
            }],
        },
        &mut [&mut w.bob_owner, &mut w.market, &mut w.bob_pf],
    )
}

/// The client-side model of the crank schedule (app self-heal.ts `catchUpCranksFor`, SDK
/// `buildCatchUpAndRefreshIxsV22`, keeper `catchupCranksFor`): one call per `max_dt` window, and a
/// call ends early at the first pending mark strictly inside its segment.
fn model_calls(slot_last: u64, now: u64, dt: u64, stops: &[u64]) -> u32 {
    let (mut slot, mut calls, mut i) = (slot_last, 0u32, 0usize);
    while slot < now {
        while i < stops.len() && stops[i] <= slot {
            i += 1;
        }
        let end = (slot + dt).min(now);
        slot = match stops.get(i) {
            Some(&p) if p > slot && p < end => p,
            _ => end,
        };
        calls += 1;
    }
    calls
}

/// A crank at `slot_last == now` is refused (EngineNonProgress, 22), so a client must not pad
/// `ceil(lag / dt)` cranks blindly inside one transaction: the first surplus crank reverts it.
/// The exact count comes from the model above, which matches the program for every pending-mark
/// scenario in this file (T1/T2/T3/T4: 2 calls, T5: 1 call).
#[test]
fn fundfix_6_surplus_crank_is_refused_and_the_model_matches_the_program() {
    let size_lots = 100i128;
    let dep = 50_000_000u128;
    let mut w = setup_world(1_000_000, 10, 50, 10_000, size_lots, dep);
    crank_to(&mut w, 1);
    push_auth_mark(&mut w.admin, &mut w.market, 2, 1_200_000);

    assert_eq!(model_calls(1, 31, 50, &[2]), 2);
    assert_eq!(model_calls(1, 31, 50, &[]), 1, "no pending mark: ceil(lag/dt)");
    assert_eq!(model_calls(1, 11, 20, &[11]), 1, "mark activating AT now is not inside the segment");
    let mut ceil_only = w.clone();
    try_crank_asset0(&mut ceil_only, 31).unwrap();
    assert!(slot_last(&ceil_only) < 31, "ceil(lag/dt) = 1 crank falls short across the pending mark");

    let calls = crank_to(&mut w, 31);
    assert_eq!(calls, model_calls(1, 31, 50, &[2]));
    let before = snap(&w);
    let err = try_crank_asset0(&mut w, 31).expect_err("a crank with nothing to accrue must be refused");
    assert_eq!(err, ProgramError::Custom(22), "surplus crank: EngineNonProgress");
    assert_eq!(snap(&w), before, "the refused crank changed nothing");
}

/// A second push while the first mark is still pending keeps the first boundary and re-arms a
/// second one at promotion (`advance_funding_mark_checkpoint_view`), so a lag with two pushes
/// costs 2 extra calls: the bound named in the doc comment on `crank_single_segment_end_slot_view`.
#[test]
fn fundfix_7_two_pushes_in_the_lag_cost_two_extra_calls() {
    let size_lots = 100i128;
    let dep = 50_000_000u128;
    let mut w = setup_world(1_000_000, 10, 50, 10_000, size_lots, dep);
    crank_to(&mut w, 1);
    push_auth_mark(&mut w.admin, &mut w.market, 2, 1_200_000);
    push_auth_mark(&mut w.admin, &mut w.market, 5, 1_100_000);
    let s = snap(&w);
    eprintln!("T7 after pushes @2,@5: {s:?}");
    assert_eq!((s.pending_e6, s.pending_slot), (1_200_000, 2), "first boundary retained");

    let expected = model_calls(1, 31, 50, &[2, 5]);
    assert_eq!(expected, 3, "ceil(lag/dt) = 1, plus 2 stops");
    let mut stepped = w.clone();
    let calls = crank_to(&mut w, 31);
    assert_eq!(calls, expected, "program call count must match the client model");

    crank_to(&mut stepped, 2);
    crank_to(&mut stepped, 5);
    crank_to(&mut stepped, 31);
    assert_same_accrual("T7 single caller vs stepped", &snap(&stepped), &snap(&w));
}

// ---------------------------------------------------------------------------------------------
// 8. Two hinted assets with different schedules (sdk#903 note: client takes the MAXIMUM over
//    assets of the per-asset schedules; a faster asset then sees surplus calls).
// ---------------------------------------------------------------------------------------------

fn crank_hints(w: &mut World, slot: u64, assets: &[u16]) -> Result<(), ProgramError> {
    set_slot(slot);
    run_ix(
        Instruction::PermissionlessCrank {
            now_slot: slot,
            observations: assets
                .iter()
                .map(|&asset_index| CrankObservationHint { asset_index, oracle_accounts: 0 })
                .collect(),
        },
        &mut [&mut w.bob_owner, &mut w.market, &mut w.bob_pf],
    )
}

fn slot_last_of(w: &World, asset: usize) -> u64 {
    state::read_market(&w.market.data).unwrap().1.assets[asset].slot_last
}

/// Asset 0 has a mark pending at slot 2 (needs 2 calls to reach 31); asset 1 has none (reaches 31
/// in the first call). One caller hinting both assets: the second call has nothing to accrue for
/// asset 1 but still moves asset 0, so it is ACCEPTED (`market_accrual_performed |=` per hinted
/// asset); only a call where NO hinted asset moves is refused 22. So the client count (maximum over
/// assets of the per-asset schedules, sdk `buildCatchUpAndRefreshIxsV22`) never reverts on the
/// faster asset; a call beyond the maximum does (fundfix_6).
#[test]
fn fundfix_8_faster_asset_surplus_call_is_accepted_while_a_slower_asset_moves() {
    let size_lots = 100i128;
    let dep = 50_000_000u128;
    let mut w = setup_world(1_000_000, 10, 50, 10_000, size_lots, dep);
    crank_to(&mut w, 1);

    // asset 1: activated and auth-mark configured at slot 1 (slot_last 1)
    set_slot(1);
    let (_, next_market_id) = state::read_asset_lifecycle_generation_preflight(&w.market.data, 1, true).unwrap();
    let authority_epoch = state::read_asset_control_sequences(&w.market.data, 0).unwrap().authority_epoch;
    let admin_key = w.admin.key.to_bytes();
    run_ix(
        Instruction::UpdateAssetLifecycle {
            market_id: next_market_id,
            action: processor::ASSET_ACTION_ACTIVATE,
            asset_index: 1,
            authority_epoch,
            now_slot: 1,
            initial_price: 1_000_000,
            max_init_fee: u128::MAX,
            insurance_authority: admin_key,
            insurance_operator: admin_key,
            backing_bucket_authority: admin_key,
            oracle_authority: admin_key,
        },
        &mut [&mut w.admin, &mut w.market],
    )
    .unwrap();
    let market_id_1 = state::read_market_trade_preflight(&w.market.data, 1).map(|t| t.3).unwrap();
    let seq = state::read_asset_control_sequences(&w.market.data, 1).unwrap().oracle_observation + 1;
    run_ix(
        Instruction::ConfigureAuthMark {
            market_id: market_id_1,
            asset_index: 1,
            now_slot: 1,
            initial_mark_e6: 1_000_000,
            observation_sequence: seq,
        },
        &mut [&mut w.admin, &mut w.market],
    )
    .unwrap();
    assert_eq!(slot_last_of(&w, 1), 1);

    push_auth_mark(&mut w.admin, &mut w.market, 2, 1_200_000); // asset 0: mark pending at 2
    let p0 = state::read_asset_oracle_profile(&w.market.data, 0).unwrap();
    assert_eq!((p0.funding_mark_pending_e6, p0.funding_mark_pending_slot), (1_200_000, 2));
    let p1 = state::read_asset_oracle_profile(&w.market.data, 1).unwrap();
    assert_eq!(p1.funding_mark_pending_e6, 0, "asset 1 has no pending mark");

    // per-asset schedules (model): asset 0 = 2 calls, asset 1 = 1 call; the client takes the maximum
    assert_eq!(model_calls(1, 31, 50, &[2]), 2);
    assert_eq!(model_calls(1, 31, 50, &[]), 1);

    // call 1 (both hinted): asset 0 stops at its pending mark, asset 1 reaches the clock
    crank_hints(&mut w, 31, &[0, 1]).unwrap();
    assert_eq!((slot_last_of(&w, 0), slot_last_of(&w, 1)), (2, 31));
    // asset 1 alone is now current: a crank hinting only it has nothing to accrue
    let mut only_fast = w.clone();
    assert_eq!(
        crank_hints(&mut only_fast, 31, &[1]).expect_err("nothing moves"),
        ProgramError::Custom(22),
        "a call where no hinted asset moves is refused"
    );
    // call 2 (both hinted): asset 1 is surplus, asset 0 still moves: accepted, the clock is reached
    let fast_before = state::read_market(&w.market.data).unwrap().1.assets[1];
    crank_hints(&mut w, 31, &[0, 1]).expect("the faster asset's surplus call must not revert while asset 0 moves");
    assert_eq!((slot_last_of(&w, 0), slot_last_of(&w, 1)), (31, 31));
    assert_eq!(state::read_market(&w.market.data).unwrap().1.assets[1], fast_before, "asset 1 is untouched by its surplus call");
    // call 3: nothing moves any more: refused
    assert_eq!(
        crank_hints(&mut w, 31, &[0, 1]).expect_err("beyond the maximum"),
        ProgramError::Custom(22)
    );
}
