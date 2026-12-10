//! audit2/money (hunt D): RETIRE of a non-zero asset erases that asset's unclaimed
//! creator-fee pot (`AssetOracleProfileV16::creator_fee_claimable_atoms`) without paying
//! it or re-booking it to another fee leg. Harness copied verbatim from
//! tests/v16_creator_fee_authority_guard.rs (lines 55-458).
#![cfg(not(kani))]

use percolator::AssetLifecycleV16;
use percolator_prog::{ix::Instruction, processor, state};
use solana_program::{
    account_info::AccountInfo, program_error::ProgramError, program_option::COption,
    program_pack::Pack, pubkey::Pubkey,
};
use spl_token::state::{Account as TokenAccount, AccountState, Mint};

/// `PercolatorError::AssetSlotAlreadyConfigured`. Pinned as a literal so this
/// file also fails if the ordinal shifts (ordinals are wire-visible).
const ERR_ASSET_SLOT_ALREADY_CONFIGURED: ProgramError = ProgramError::Custom(61);
/// `PercolatorError::Unauthorized`.
const ERR_UNAUTHORIZED: ProgramError = ProgramError::Custom(8);
/// `PercolatorError::InvalidInstruction`.
const ERR_INVALID_INSTRUCTION: ProgramError = ProgramError::Custom(9);

// ── Minimal harness (mirrors tests/v16_wrapper.rs) ──────────────────────────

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
            lamports: 1_000_000,
            data: vec![0u8; data_len],
            is_signer: false,
            is_writable: false,
            executable: false,
        }
    }

    fn new_with_data(key: Pubkey, owner: Pubkey, data: Vec<u8>) -> Self {
        Self {
            key,
            owner,
            lamports: 1_000_000,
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

    // Kept byte-identical to the harness in `tests/v16_wrapper.rs` /
    // `tests/v16_creator_fee_isolation.rs` (a `to_*` that takes `&mut self`) so
    // the three copies stay diffable; silenced locally so this new file adds no
    // clippy warning of its own.
    #[allow(clippy::wrong_self_convention)]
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
    let capacity = percolator_prog::constants::WRAPPER_MAX_PORTFOLIO_ASSETS as usize;
    TestAccount::new(
        Pubkey::new_unique(),
        program_id(),
        state::market_account_len_for_capacity(capacity).unwrap(),
    )
    .writable()
}

fn make_mint_data() -> Vec<u8> {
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

fn mint_account() -> TestAccount {
    TestAccount::new_with_data(Pubkey::new_unique(), spl_token::ID, make_mint_data())
}

fn user_token_account(owner: Pubkey, mint: Pubkey, amount: u64) -> TestAccount {
    TestAccount::new_with_data(
        Pubkey::new_unique(),
        spl_token::ID,
        make_token_data(mint, owner, amount),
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
        make_token_data(mint, vault_authority(market), amount),
    )
    .writable()
}

fn vault_authority_account(market: &TestAccount) -> TestAccount {
    TestAccount::new(vault_authority(market), Pubkey::new_unique(), 0)
}

fn token_program_account() -> TestAccount {
    TestAccount::new(spl_token::ID, Pubkey::new_unique(), 0).executable()
}

fn run_ix(ix: Instruction, accounts: &mut [&mut TestAccount]) -> Result<(), ProgramError> {
    let data = ix.encode();
    let snapshots: Vec<(u64, Vec<u8>)> = accounts
        .iter()
        .map(|a| (a.lamports, a.data.clone()))
        .collect();
    // D26 (S1-30): InitMarket requires the market account (index 1) to sign. This harness's
    // accounts are plain pubkeys, so grant the signature for the call (the real client's
    // createAccount keypair signs) and restore it afterwards.
    let grant_market_signature = matches!(ix, Instruction::InitMarket { .. }) && accounts.len() > 1;
    let market_was_signer = grant_market_signature && accounts[1].is_signer;
    if grant_market_signature {
        accounts[1].is_signer = true;
    }
    let result = {
        let infos: Vec<AccountInfo> = accounts.iter_mut().map(|a| a.to_info()).collect();
        processor::process_instruction(&program_id(), &infos, &data)
    };
    if grant_market_signature {
        accounts[1].is_signer = market_was_signer;
    }
    if result.is_err() {
        for (account, (lamports, data)) in accounts.iter_mut().zip(snapshots) {
            account.lamports = lamports;
            account.data = data;
        }
    }
    result
}

/// Two asset slots, so index 1 exists as a re-activation target and index 0 is
/// strictly below `max_market_slots` (i.e. the append path cannot be taken for
/// it — every ACTIVATE at index 0 lands in the privileged re-activation branch
/// that carries the guard).
fn init_two_asset_market(admin: &mut TestAccount, market: &mut TestAccount) -> Pubkey {
    let mut mint = mint_account();
    let mint_key = mint.key;
    run_ix(
        Instruction::InitMarket {
            max_portfolio_assets: 2,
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
    // Fixture assumption, asserted rather than assumed: asset 0's profile is
    // stored per-slot and is only regenerated from the config by the host-side
    // `state::write_market` when the oracle mode is NOT manual. Every seeding
    // helper below relies on manual mode to leave asset 0's authorities alone.
    let (cfg, _) = state::read_market(&market.data).unwrap();
    assert_eq!(
        cfg.oracle_mode,
        percolator_prog::constants::ORACLE_MODE_MANUAL,
        "fixture precondition: manual oracle mode, so state::write_market does \
         not rewrite asset 0's profile from the config"
    );
    mint_key
}

/// Drives an asset slot to `Retired` directly, simulating the future in which a
/// lifecycle change lets asset 0 out of service (see the file header). Mirrors
/// the shape the engine requires of a re-activatable retired slot: a nonzero
/// `market_id` (already true for every slot `InitMarket` configures) and a
/// nonzero `retired_slot`.
fn seed_asset_slot_retired(market: &mut TestAccount, asset_index: usize, retired_slot: u64) {
    let (cfg, mut group) = state::read_market(&market.data).unwrap();
    assert_ne!(
        group.assets[asset_index].market_id, 0,
        "a retired slot the engine will re-activate must carry a market_id"
    );
    group.assets[asset_index].lifecycle = AssetLifecycleV16::Retired;
    group.assets[asset_index].retired_slot = retired_slot;
    state::write_market(&mut market.data, &cfg, &group).unwrap();
}

/// Simulates `StakeInitPool`'s `cfg.marketauth = <stake pool PDA>` rotation.
/// Writes ONLY the wrapper config, exactly as the on-chain handler does, so
/// asset 0's stored profile (and therefore its `asset_admin`, the tag-90 claim
/// gate) is untouched — which is the whole point of the property under test.
fn rotate_marketauth(market: &mut TestAccount, new_marketauth: [u8; 32]) {
    let (mut cfg, _) = state::read_market(&market.data).unwrap();
    cfg.marketauth = new_marketauth;
    state::write_wrapper_config(&mut market.data, &cfg).unwrap();
}

/// Gives the market a claimable creator balance plus enough unbudgeted surplus
/// in `insurance`/`vault` for tag 90 to actually pay it out.
fn seed_creator_claim(market: &mut TestAccount, claimable: u64) {
    let (mut cfg, mut group) = state::read_market(&market.data).unwrap();
    cfg.creator_fee_claimable_atoms = claimable;
    group.insurance = 10_000;
    group.vault = 10_000;
    group.c_tot = 0;
    state::write_market(&mut market.data, &cfg, &group).unwrap();
}

/// Reads asset `asset_index`'s `asset_admin` -- the key tag 90
/// `WithdrawCreatorFee` gates on. The re-activation branch under test rewrites
/// this field (`profile.asset_admin = authority.key`), so it is the field whose
/// integrity the `if asset_index == 0` guard protects.
fn asset_admin_of(market: &TestAccount, asset_index: usize) -> [u8; 32] {
    state::read_asset_oracle_profile(&market.data, asset_index)
        .unwrap()
        .asset_admin
}

// Wave-2 TB-4: `market_id` is read live from the market account rather than
// hardcoded, because this file's own tests exercise retire-then-reactivate
// cycles (the generation bumps on every activation, consuming
// `next_market_id`) and directly-seeded lifecycle states, so no static
// formula (e.g. `asset_index + 1`) holds in general.
fn activate_ix(
    market: &TestAccount,
    asset_index: u16,
    now_slot: u64,
    initial_price: u64,
    authority: [u8; 32],
) -> Instruction {
    let (_current, next_market_id) =
        state::read_asset_lifecycle_generation_preflight(&market.data, asset_index as usize, true)
            .unwrap_or((0, 0));
    Instruction::UpdateAssetLifecycle {
        market_id: next_market_id,
        action: processor::ASSET_ACTION_ACTIVATE,
        asset_index,
        // W3A-2: no `UpdateAssetAuthority` rotation occurs anywhere in this file, so
        // asset-0's `AssetControlSequencesV16.authority_epoch` stays at its genesis
        // value (0) for every call this helper builds -- the correct LIVE value, not
        // a hardcode.
        authority_epoch: 0,
        now_slot,
        initial_price,
        max_init_fee: u128::MAX,
        insurance_authority: authority,
        insurance_operator: authority,
        backing_bucket_authority: authority,
        oracle_authority: authority,
    }
}

fn retire_ix(market: &TestAccount, asset_index: u16, now_slot: u64) -> Instruction {
    let (current_market_id, _next) =
        state::read_asset_lifecycle_generation_preflight(&market.data, asset_index as usize, false)
            .unwrap_or((0, 0));
    Instruction::UpdateAssetLifecycle {
        market_id: current_market_id,
        action: processor::ASSET_ACTION_RETIRE,
        asset_index,
        // W3A-2: see `activate_ix`'s comment -- LIVE value, not a hardcode.
        authority_epoch: 0,
        now_slot,
        initial_price: 0,
        max_init_fee: u128::MAX,
        insurance_authority: [0u8; 32],
        insurance_operator: [0u8; 32],
        backing_bucket_authority: [0u8; 32],
        oracle_authority: [0u8; 32],
    }
}

/// Runs tag 90 for `authority` against a freshly built account set.
fn withdraw_creator_fee(
    authority: &mut TestAccount,
    market: &mut TestAccount,
    mint: Pubkey,
    asset_index: u16,
    amount: u128,
) -> Result<(), ProgramError> {
    let mut dest = user_token_account(authority.key, mint, 0);
    let mut vault = vault_token_account(market, mint, 10_000);
    let mut vault_auth = vault_authority_account(market);
    let mut token_program = token_program_account();
    run_ix(
        Instruction::WithdrawCreatorFee {
            amount,
            asset_index,
            authority_epoch: state::read_asset_control_sequences(
                &market.data,
                asset_index as usize,
            )
            .unwrap()
            .authority_epoch,
        },
        &mut [
            authority,
            market,
            &mut dest,
            &mut vault,
            &mut vault_auth,
            &mut token_program,
        ],
    )
}

/// Total of every fee claim the wrapper still owes out of insurance (the same sum
/// `outstanding_fee_legs_view` / CloseSlab's F4 rule counts).
fn owed_fee_legs(market: &TestAccount) -> u128 {
    let (cfg, _) = state::read_market(&market.data).unwrap();
    let mut creator = cfg.creator_fee_claimable_atoms as u128;
    for a in 0..2 {
        creator += state::read_asset_oracle_profile(&market.data, a)
            .unwrap()
            .creator_fee_claimable_atoms as u128;
    }
    (cfg.protocol_fee_accrued_atoms - cfg.protocol_fee_withdrawn_atoms)
        + (cfg.lp_fee_accrued_atoms - cfg.lp_fee_withdrawn_atoms)
        + (cfg.insurance_reserve_accrued_atoms - cfg.insurance_reserve_withdrawn_atoms)
        + creator
}

/// Seeds Carol as asset 1's admin with a 100-atom creator pot backed by unbudgeted insurance
/// (what a trade's creator cut leaves in `header.insurance`).
fn seed_carol_pot(market: &mut TestAccount, carol: Pubkey, admin: [u8; 32]) {
    let _ = carol;
    let mut p1 = state::read_asset_oracle_profile(&market.data, 1).unwrap();
    p1.asset_admin = admin;
    p1.creator_fee_claimable_atoms = 100;
    state::write_asset_oracle_profile(&mut market.data, 1, &p1).unwrap();
    let (cfg, mut group) = state::read_market(&market.data).unwrap();
    group.insurance = 10_000;
    group.vault = 10_000;
    group.c_tot = 0;
    state::write_market(&mut market.data, &cfg, &group).unwrap();
}

/// audit3 D1. Carol is asset 1's `asset_admin` and her asset earned 100 atoms of creator fees,
/// still in unbudgeted insurance. RETIRE would rewrite the slot's profile (pot 0) and a retired
/// slot is re-activatable with a new admin, so the pot cannot ride through RETIRE. Required:
/// RETIRE is refused (Custom(160)) while a claimable pot exists, nothing moves, the owed legs are
/// unchanged; Carol then claims via tag 90 and receives exactly 100; the owed legs drop to 0 in
/// step with insurance (conservation); and only then RETIRE succeeds.
#[test]
fn retire_nonzero_asset_keeps_creator_fee_pot_owed() {
    let mut alice = signer();
    let mut market = market_account();
    let mint = init_two_asset_market(&mut alice, &mut market);
    let mut carol = TestAccount::new(Pubkey::new_unique(), Pubkey::new_unique(), 0).signer();
    seed_carol_pot(&mut market, carol.key, carol.key.to_bytes());
    let owed_before = owed_fee_legs(&market);
    assert_eq!(
        owed_before, 100,
        "fixture: Carol's pot is the only owed leg"
    );

    // 1. RETIRE with a claimable pot is refused and changes nothing.
    let snapshot = market.data.clone();
    assert_eq!(
        run_ix(retire_ix(&market, 1, 2), &mut [&mut alice, &mut market]),
        Err(ProgramError::Custom(160)),
        "RETIRE must refuse while the asset's creator pot is claimable"
    );
    assert_eq!(
        market.data, snapshot,
        "a refused RETIRE must not touch the market"
    );
    assert_eq!(owed_fee_legs(&market), owed_before);

    // 2. Carol's tag 90 claim pays the whole pot out of insurance and the vault.
    let (_, g0) = state::read_market(&market.data).unwrap();
    //    (This host harness stubs the SPL transfer CPI, so the payout is observed through the
    //    wrapper-side debits below, which are committed before the CPI.)
    withdraw_creator_fee(&mut carol, &mut market, mint, 1, 100)
        .expect("Carol claims her asset-1 creator pot");
    assert_eq!(
        state::read_asset_oracle_profile(&market.data, 1)
            .unwrap()
            .creator_fee_claimable_atoms,
        0,
        "the pot is fully debited"
    );
    let (_, g1) = state::read_market(&market.data).unwrap();
    assert_eq!(
        g1.insurance,
        g0.insurance - 100,
        "claim debits insurance by the pot"
    );
    assert_eq!(
        g1.vault,
        g0.vault - 100,
        "claim debits the vault by the pot"
    );
    assert_eq!(
        owed_fee_legs(&market),
        0,
        "owed legs fall by exactly what was paid"
    );

    // 3. With the pot claimed RETIRE succeeds; nothing owed is erased (owed legs stay 0 and
    //    insurance still covers them).
    run_ix(retire_ix(&market, 1, 2), &mut [&mut alice, &mut market])
        .expect("marketauth may retire the empty asset 1 once the pot is claimed");
    let (_, g2) = state::read_market(&market.data).unwrap();
    assert_eq!(g2.assets[1].lifecycle, AssetLifecycleV16::Retired);
    assert_eq!(g2.insurance, g1.insurance);
    assert_eq!(owed_fee_legs(&market), 0);
}

/// audit3 D1, orphaned branch: the admin was burned and no payee was recorded, so tag 90 is
/// Refused for everyone and nobody can ever claim the pot. Refusing RETIRE would wedge the slot
/// for ever, so RETIRE succeeds and re-books the pot to the protocol fee leg (the same move
/// CloseSlab's rebook makes): the owed-legs sum (the F4 sum CloseSlab refuses on) is unchanged,
/// so CloseSlab still accounts for the atoms instead of burning them.
#[test]
fn retire_orphaned_creator_pot_rebooks_to_protocol_leg() {
    let mut alice = signer();
    let mut market = market_account();
    init_two_asset_market(&mut alice, &mut market);
    seed_carol_pot(&mut market, Pubkey::new_unique(), [0u8; 32]);
    let (cfg0, _) = state::read_market(&market.data).unwrap();
    let owed_before = owed_fee_legs(&market);
    assert_eq!(owed_before, 100);

    run_ix(retire_ix(&market, 1, 2), &mut [&mut alice, &mut market])
        .expect("an orphaned pot must not block RETIRE");
    let (cfg1, g1) = state::read_market(&market.data).unwrap();
    assert_eq!(g1.assets[1].lifecycle, AssetLifecycleV16::Retired);
    assert_eq!(
        g1.insurance, 10_000,
        "the 100 atoms are still inside insurance"
    );
    assert_eq!(
        state::read_asset_oracle_profile(&market.data, 1)
            .unwrap()
            .creator_fee_claimable_atoms,
        0
    );
    assert_eq!(
        cfg1.protocol_fee_accrued_atoms,
        cfg0.protocol_fee_accrued_atoms + 100
    );
    assert_eq!(
        owed_fee_legs(&market),
        owed_before,
        "owed legs unchanged: nothing erased"
    );
}

/// council a3-wrap-r2 (prover seat's killer for mutant M1, src :29741 payee flag -> false): a burned
/// admin WITH a recorded payee.
/// The payee can still claim via tag 90 (grace not over in Live), so RETIRE must refuse (160)
/// rather than re-book the payee's pot to the protocol leg.
#[test]
fn retire_burned_admin_with_payee_is_refused() {
    let mut alice = signer();
    let mut market = market_account();
    init_two_asset_market(&mut alice, &mut market);
    seed_carol_pot(&mut market, Pubkey::new_unique(), [0u8; 32]);
    let mut p1 = state::read_asset_oracle_profile(&market.data, 1).unwrap();
    p1._padding0[percolator_prog::constants::PROFILE_P4_FLAGS_IDX] |=
        percolator_prog::constants::P4_FLAG_CREATOR_FEE_PAYEE;
    state::write_asset_oracle_profile(&mut market.data, 1, &p1).unwrap();
    assert!(state::profile_has_creator_fee_payee(
        &state::read_asset_oracle_profile(&market.data, 1).unwrap()
    ));
    let (cfg0, _) = state::read_market(&market.data).unwrap();
    assert_eq!(
        run_ix(retire_ix(&market, 1, 2), &mut [&mut alice, &mut market]),
        Err(ProgramError::Custom(160)),
        "payee-backed pot must block RETIRE"
    );
    let (cfg1, _) = state::read_market(&market.data).unwrap();
    assert_eq!(
        cfg1.protocol_fee_accrued_atoms,
        cfg0.protocol_fee_accrued_atoms
    );
}
