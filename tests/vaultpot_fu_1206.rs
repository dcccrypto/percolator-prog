//! vaultpot-fu-1206: follow-ups to #809 for the two gaps its builder left open (verify-1205-1):
//! C-01 stray RELEASE on a NON-bound vault (the loser-paid stray in non-bound registry pots is
//! never released to an open short receipt at Resolved terminal-flat) and C-04 restamp of a
//! non-bound registry pot whose vault-owned counter is 0 while it still backs LP-vault ledger
//! principal (A3 relabel / fee-crank principal), which tag 89 could still forfeit.
//!
//! Host-side, direct `processor::process_instruction`, same harness as
//! `tests/vaultpot_fix_1205.rs` (copied: integration-test files cannot share modules without a
//! `tests/common` dir). States are built by surgery as in #809; each test asserts the CORRECT
//! behaviour and failed on 85d464e8.
#![cfg(not(kani))]
#![allow(dead_code, unused_imports)]

use percolator::{
    BackingBucketStatusV16, BackingBucketV16, BackingBucketV16Account, MarketModeV16,
    ResolvedPayoutLedgerV16, ResolvedPayoutLedgerV16Account, ResolvedPayoutReceiptV16,
    ResolvedPayoutReceiptV16Account, SourceCreditStateV16, SourceCreditStateV16Account, V16PodU128,
    V16PodU64, BOUND_SCALE, CREDIT_RATE_SCALE,
};
use percolator_prog::{
    constants::{
        LP_VAULT_BACKING_EXPIRY_SLOT, LP_VAULT_VERSION, MARKET_ACCOUNT_LEN,
        MARKET_RESOLVED_RECEIPT_ONLY_OFF, PORTFOLIO_ACCOUNT_LEN, VAULT_LP_MIN_JUNIOR_FLOOR_BPS,
        VAULT_LP_SENIOR_FEE_SHARE_BPS, VAULT_LP_STATE_VERSION,
    },
    ix::Instruction,
    processor, state,
};
use solana_program::{
    account_info::AccountInfo, program_error::ProgramError, program_option::COption,
    program_pack::Pack, pubkey::Pubkey,
};
use spl_token::state::{Account as TokenAccount, AccountState, Mint};

/// Market group offset inside the market account (wrapper config 16 + 576), as the auditor's
/// `set_asset0_backing_auth` uses it.
const MARKET_GROUP_OFF: usize = 16 + 576;

fn program_id() -> Pubkey {
    percolator_prog::id()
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
            lamports: 10_000_000_000,
            data: vec![0u8; data_len],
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

fn install_stubs() {
    struct HostStubs;
    impl solana_program::program_stubs::SyscallStubs for HostStubs {
        fn sol_get_rent_sysvar(&self, var_addr: *mut u8) -> u64 {
            unsafe { *(var_addr as *mut solana_program::rent::Rent) = Default::default() };
            solana_program::entrypoint::SUCCESS
        }
        fn sol_get_clock_sysvar(&self, var_addr: *mut u8) -> u64 {
            let mut c = solana_program::clock::Clock::default();
            c.slot = 1_000;
            unsafe { *(var_addr as *mut solana_program::clock::Clock) = c };
            solana_program::entrypoint::SUCCESS
        }
        fn sol_invoke_signed(
            &self,
            _instruction: &solana_program::instruction::Instruction,
            _account_infos: &[AccountInfo],
            _signers_seeds: &[&[&[u8]]],
        ) -> solana_program::entrypoint::ProgramResult {
            Ok(())
        }
    }
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        solana_program::program_stubs::set_syscall_stubs(Box::new(HostStubs));
    });
}

fn run_ix(ix: Instruction, accounts: &mut [&mut TestAccount]) -> Result<(), ProgramError> {
    install_stubs();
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
    res
}

fn make_mint(key: Pubkey, supply: u64, mint_authority: Pubkey) -> TestAccount {
    let mut acc = TestAccount::new(key, spl_token::id(), Mint::LEN);
    let m = Mint {
        mint_authority: COption::Some(mint_authority),
        supply,
        decimals: 6,
        is_initialized: true,
        freeze_authority: COption::None,
    };
    Mint::pack(m, &mut acc.data).unwrap();
    acc
}

fn canonical_vault_key(vault_auth: Pubkey, mint: Pubkey) -> Pubkey {
    let ata_prog = Pubkey::new_from_array([
        0x8c, 0x97, 0x25, 0x8f, 0x4e, 0x24, 0x89, 0xf1, 0xbb, 0x3d, 0x10, 0x29, 0x14, 0x8e, 0x0d,
        0x83, 0x0b, 0x5a, 0x13, 0x99, 0xda, 0xff, 0x10, 0x84, 0x04, 0x8e, 0x7b, 0xd8, 0xdb, 0xe9,
        0xf8, 0x59,
    ]);
    Pubkey::find_program_address(&[vault_auth.as_ref(), spl_token::id().as_ref(), mint.as_ref()], &ata_prog).0
}

fn make_token_account(key: Pubkey, mint: Pubkey, owner: Pubkey, amount: u64) -> TestAccount {
    let mut acc = TestAccount::new(key, spl_token::id(), TokenAccount::LEN);
    let t = TokenAccount {
        mint,
        owner,
        amount,
        delegate: COption::None,
        state: AccountState::Initialized,
        is_native: COption::None,
        delegated_amount: 0,
        close_authority: COption::None,
    };
    TokenAccount::pack(t, &mut acc.data).unwrap();
    acc
}

fn init_single_slot_market(
    admin: &mut TestAccount,
    market: &mut TestAccount,
    collateral_mint: &mut TestAccount,
    _vault_token: &mut TestAccount,
    _vault_authority: &mut TestAccount,
    _token_program: &mut TestAccount,
) {
    let ix = Instruction::InitMarket {
        max_portfolio_assets: 1,
        h_min: 0,
        h_max: 10,
        initial_price: 1_000_000,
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
    };
    let prev_signer = market.is_signer;
    market.is_signer = true;
    run_ix(ix, &mut [admin, market, collateral_mint]).expect("InitMarket");
    market.is_signer = prev_signer;
}

fn init_portfolio(
    owner: &mut TestAccount,
    market: &mut TestAccount,
    portfolio: &mut TestAccount,
) {
    let prev = portfolio.is_signer;
    portfolio.is_signer = true;
    run_ix(Instruction::InitPortfolio, &mut [owner, market, portfolio]).expect("InitPortfolio");
    portfolio.is_signer = prev;
}

fn set_receipt_only_count(market_data: &mut [u8], n: u64) {
    let (_, mut g) = state::market_view_mut(market_data).unwrap();
    g.markets[0].wrapper[MARKET_RESOLVED_RECEIPT_ONLY_OFF..MARKET_RESOLVED_RECEIPT_ONLY_OFF + 8]
        .copy_from_slice(&n.to_le_bytes());
}

fn read_receipt_only_count(market_data: &mut [u8]) -> u64 {
    let (_, g) = state::market_view_mut(market_data).unwrap();
    let mut b = [0u8; 8];
    b.copy_from_slice(
        &g.markets[0].wrapper
            [MARKET_RESOLVED_RECEIPT_ONLY_OFF..MARKET_RESOLVED_RECEIPT_ONLY_OFF + 8],
    );
    u64::from_le_bytes(b)
}

fn set_pot_fresh(
    market_data: &mut [u8],
    domain: usize,
    fresh_atoms: u128,
    owned_atoms: u128,
    expiry_slot: u64,
) {
    let (_, mut g) = state::market_view_mut(market_data).unwrap();
    let fresh_num = fresh_atoms * BOUND_SCALE;
    let slot = &mut g.markets[0];
    let (src_acc, bkt_acc) = if domain == 0 {
        (&mut slot.engine.source_credit_long, &mut slot.engine.backing_long)
    } else {
        (&mut slot.engine.source_credit_short, &mut slot.engine.backing_short)
    };
    let mut src = src_acc.try_to_runtime().unwrap();
    let mut bkt = bkt_acc.try_to_runtime().unwrap();
    let prev_fresh = src.fresh_reserved_backing_num;
    src.fresh_reserved_backing_num = fresh_num;
    src.credit_rate_num = CREDIT_RATE_SCALE;
    bkt.fresh_unliened_backing_num = fresh_num;
    bkt.status = if fresh_num > 0 {
        BackingBucketStatusV16::Fresh
    } else {
        BackingBucketStatusV16::Empty
    };
    bkt.expiry_slot = if fresh_num > 0 { expiry_slot } else { 0 };
    *src_acc = SourceCreditStateV16Account::from_runtime(&src);
    *bkt_acc = BackingBucketV16Account::from_runtime(&bkt);
    let owned_num = owned_atoms * BOUND_SCALE;
    if domain == 0 {
        slot.engine.provider_principal_long = V16PodU128::new(owned_num);
    } else {
        slot.engine.provider_principal_short = V16PodU128::new(owned_num);
    }
    state::vault_pot_owned_to_wrapper_bytes(&mut slot.wrapper[..], domain, owned_atoms).unwrap();
    let total = g
        .header
        .source_fresh_backing_total_num
        .get()
        .saturating_sub(prev_fresh)
        + fresh_num;
    g.header.source_fresh_backing_total_num = V16PodU128::new(total);
}

fn read_pot_state(market_data: &mut [u8], domain: usize) -> (u128, u128, u128) {
    let (_, g) = state::market_view_mut(market_data).unwrap();
    let slot = &g.markets[0];
    let (bkt, pp) = if domain == 0 {
        (
            slot.engine.backing_long.try_to_runtime().unwrap(),
            slot.engine.provider_principal_long.get() / BOUND_SCALE,
        )
    } else {
        (
            slot.engine.backing_short.try_to_runtime().unwrap(),
            slot.engine.provider_principal_short.get() / BOUND_SCALE,
        )
    };
    let owned = state::vault_pot_owned_from_wrapper_bytes(&slot.wrapper[..], domain).unwrap();
    (bkt.fresh_unliened_backing_num / BOUND_SCALE, owned, pp)
}

fn set_asset0_backing_auth(market_data: &mut [u8], auth: Pubkey) {
    let off = MARKET_GROUP_OFF + 790;
    let mut profile: state::AssetOracleProfileV16 =
        bytemuck::pod_read_unaligned(&market_data[off..off + core::mem::size_of::<state::AssetOracleProfileV16>()]);
    profile.backing_bucket_authority = auth.to_bytes();
    market_data[off..off + core::mem::size_of::<state::AssetOracleProfileV16>()]
        .copy_from_slice(bytemuck::bytes_of(&profile));
}

fn make_ledger(
    market_key: Pubkey,
    registry_pda: Pubkey,
    domain: u16,
    principal: u128,
) -> TestAccount {
    let (pda, _) = state::derive_lp_backing_ledger(&program_id(), &market_key, domain);
    let mut acc = TestAccount::new(pda, program_id(), state::backing_domain_ledger_account_len()).writable();
    let l = state::BackingDomainLedgerAccountV16 {
        market_group: market_key.to_bytes(),
        authority: registry_pda.to_bytes(),
        total_principal_atoms: principal,
        total_deposited_atoms: principal,
        domain,
        ..Default::default()
    };
    state::init_backing_domain_ledger(&mut acc.data, &l).unwrap();
    acc
}


/// Pot state `(fresh, owned, provider_principal)` of both pots, and `header.vault`.
type Pots = ((u128, u128, u128), (u128, u128, u128), u128);

fn pots(market_data: &mut [u8]) -> Pots {
    let v = state::market_view_mut(market_data).unwrap().1.header.vault.get();
    (read_pot_state(market_data, 0), read_pot_state(market_data, 1), v)
}

fn payout_ledger(market_data: &mut [u8]) -> ResolvedPayoutLedgerV16 {
    let (_, g) = state::market_view_mut(market_data).unwrap();
    g.header.resolved_payout_ledger.try_to_runtime().unwrap()
}

/// Claim-free residual: `vault - c_tot - insurance - provider earnings - fresh backing`.
fn residual_atoms(market_data: &mut [u8]) -> u128 {
    let (_, g) = state::market_view_mut(market_data).unwrap();
    let h = &g.header;
    h.vault.get()
        - h.c_tot.get()
        - h.insurance.get()
        - h.backing_provider_earnings_total.get()
        - h.source_fresh_backing_total_num.get() / BOUND_SCALE
}

fn ledger_principal(acc: &TestAccount) -> u128 {
    state::read_backing_domain_ledger(&acc.data).unwrap().total_principal_atoms
}

/// What a C-01 release run leaves behind.
#[derive(Debug)]
struct C01Out {
    r77: Result<(), ProgramError>,
    withdrawn: u128,
    /// (fresh, owned, provider principal) per pot, after.
    pot0: (u128, u128, u128),
    pot1: (u128, u128, u128),
    ledger_p: (u128, u128),
    snapshot_residual: u128,
    rate: (u128, u128),
    payout_snapshot: u128,
    residual: u128,
}

/// The #809 C-01 world (auditor repro 1): Resolved terminal-flat, NON-bound vault (no tag 94),
/// asset-0 backing authority = the LP-vault registry PDA, ONE open short receipt of face 500_000
/// (100_000 already paid from the 100_000 claim-free residual, so the payout ledger's need is
/// 400_000). Pot 0: fresh 600_000 / owned 1_000_000 / ledger principal 1_000_000 (consumed). Pot 1:
/// fresh 1_400_000 / owned 1_000_000 / ledger principal `ledger1_p`: everything beyond
/// max(owned, ledger principal) is loser-paid stray. A redeemer then runs tag 77 for `shares` of
/// 2_000_000 from `domain` (77 is one of the 77/78/91/102/110 exits whose dispatcher hook runs the
/// release first, with both pot ledgers among its accounts).
fn c01_release_run(ledger1_p: u128, halted: bool, shares: u128, domain: u16) -> C01Out {
    let pid = program_id();
    let mut admin = TestAccount::new(Pubkey::new_unique(), solana_program::system_program::id(), 0)
        .signer()
        .writable();
    let market_key = Pubkey::new_unique();
    let mut market = TestAccount::new(market_key, pid, MARKET_ACCOUNT_LEN).writable();
    let mint_key = Pubkey::new_unique();
    let mut mint = make_mint(mint_key, 100_000_000, admin.key);
    let (vault_auth_key, _) = Pubkey::find_program_address(&[b"vault", market_key.as_ref()], &pid);
    let mut vault_auth = TestAccount::new(vault_auth_key, solana_program::system_program::id(), 0);
    let mut vault_token = make_token_account(canonical_vault_key(vault_auth_key, mint_key), mint_key, vault_auth_key, 2_100_000).writable();
    let mut token_program = TestAccount::new(spl_token::id(), solana_program::bpf_loader::id(), 0).executable();
    init_single_slot_market(&mut admin, &mut market, &mut mint, &mut vault_token, &mut vault_auth, &mut token_program);

    let mut winner_owner = TestAccount::new(Pubkey::new_unique(), solana_program::system_program::id(), 0).signer();
    let mut winner_pf = TestAccount::new(Pubkey::new_unique(), pid, PORTFOLIO_ACCOUNT_LEN).writable();
    init_portfolio(&mut winner_owner, &mut market, &mut winner_pf);

    let (reg_pda, reg_bump) = state::derive_lp_vault_registry(&pid, &market_key);
    let (lp_mint_key, lp_mint_bump) =
        Pubkey::find_program_address(&[b"lp_mint", market_key.as_ref()], &pid);
    let (escrow_pda, _) = state::derive_lp_escrow(&pid, &market_key);
    let mut reg_acc = TestAccount::new(reg_pda, pid, state::lp_vault_registry_account_len()).writable();
    let reg = state::LpVaultRegistryV16 {
        market_group: market_key.to_bytes(),
        lp_mint: lp_mint_key.to_bytes(),
        total_lp_shares_outstanding: 2_000_000,
        redemption_cooldown_slots: 0,
        fee_share_bps: 10_000,
        oi_reservation_threshold_bps: 0,
        domain: 0,
        paused: 0,
        version: LP_VAULT_VERSION,
        bump: reg_bump,
        mint_bump: lp_mint_bump,
        ..Default::default()
    };
    state::init_lp_vault_registry(&mut reg_acc.data, &reg).unwrap();
    set_asset0_backing_auth(&mut market.data, reg_pda);

    set_pot_fresh(&mut market.data, 0, 600_000, 1_000_000, LP_VAULT_BACKING_EXPIRY_SLOT);
    set_pot_fresh(&mut market.data, 1, 1_400_000, 1_000_000, LP_VAULT_BACKING_EXPIRY_SLOT);
    {
        let (_, mut g) = state::market_view_mut(&mut market.data).unwrap();
        g.header.mode = 1; // Resolved
        g.header.resolved_slot = V16PodU64::new(1_000);
        g.header.current_slot = V16PodU64::new(1_000);
        g.header.vault = V16PodU128::new(2_100_000);
        g.header.payout_snapshot_captured = 1;
        g.header.payout_snapshot = V16PodU128::new(100_000);
        let ledger = ResolvedPayoutLedgerV16 {
            snapshot_residual: 100_000,
            terminal_claim_exact_receipts_num: 500_000 * BOUND_SCALE,
            terminal_claim_bound_unreceipted_num: 0,
            current_payout_rate_num: 100_000 * BOUND_SCALE,
            current_payout_rate_den: 500_000 * BOUND_SCALE,
            payout_halted: halted,
            ..Default::default()
        };
        g.header.resolved_payout_ledger = ResolvedPayoutLedgerV16Account::from_runtime(&ledger);
        g.validate_shape().expect("valid market shape");
    }
    set_receipt_only_count(&mut market.data, 1);
    {
        let mut pf = state::portfolio_view_mut_for_market_slots(&mut winner_pf.data, 1).unwrap();
        let rc = ResolvedPayoutReceiptV16 {
            present: true,
            finalized: false,
            terminal_positive_claim_face: 500_000,
            prior_bound_contribution_num: 500_000 * BOUND_SCALE,
            paid_effective: 100_000,
            ..Default::default()
        };
        pf.header.resolved_payout_receipt = ResolvedPayoutReceiptV16Account::from_runtime(&rc);
    }

    let mut redeemer = TestAccount::new(Pubkey::new_unique(), solana_program::system_program::id(), 0)
        .signer()
        .writable();
    let (red_pda, red_bump) = state::derive_lp_redemption(&pid, &reg_pda, &redeemer.key);
    let mut red_acc = TestAccount::new(red_pda, pid, state::lp_redemption_account_len()).writable();
    state::init_lp_redemption(
        &mut red_acc.data,
        &state::LpRedemptionV16 {
            registry: reg_pda.to_bytes(),
            redeemer: redeemer.key.to_bytes(),
            shares,
            request_slot: 100,
            version: LP_VAULT_VERSION,
            bump: red_bump,
            _padding: [0u8; 6],
        },
    )
    .unwrap();
    let mut lp_mint = make_mint(lp_mint_key, 2_000_000, reg_pda).writable();
    let mut escrow = make_token_account(escrow_pda, lp_mint_key, reg_pda, shares as u64).writable();
    let mut redeemer_dest = make_token_account(Pubkey::new_unique(), mint_key, redeemer.key, 0).writable();
    let mut ledger0 = make_ledger(market_key, reg_pda, 0, 1_000_000);
    let mut ledger1 = make_ledger(market_key, reg_pda, 1, ledger1_p);
    let (mut own_ledger, mut sib_ledger) = if domain == 0 { (ledger0, ledger1) } else { (ledger1, ledger0) };

    let vault_before = state::market_view_mut(&mut market.data).unwrap().1.header.vault.get();
    let r77 = run_ix(
        Instruction::ExecuteRedemption { domain },
        &mut [
            &mut admin,
            &mut market,
            &mut reg_acc,
            &mut red_acc,
            &mut lp_mint,
            &mut escrow,
            &mut vault_token,
            &mut vault_auth,
            &mut own_ledger,
            &mut redeemer_dest,
            &mut token_program,
            &mut sib_ledger,
            &mut redeemer,
        ],
    );
    let (l0, l1) = if domain == 0 { (&own_ledger, &sib_ledger) } else { (&sib_ledger, &own_ledger) };
    let pl = payout_ledger(&mut market.data);
    let vault_after = state::market_view_mut(&mut market.data).unwrap().1.header.vault.get();
    let payout_snapshot = state::market_view_mut(&mut market.data).unwrap().1.header.payout_snapshot.get();
    C01Out {
        withdrawn: vault_before - vault_after,
        pot0: read_pot_state(&mut market.data, 0),
        pot1: read_pot_state(&mut market.data, 1),
        ledger_p: (ledger_principal(l0), ledger_principal(l1)),
        snapshot_residual: pl.snapshot_residual,
        rate: (pl.current_payout_rate_num, pl.current_payout_rate_den),
        payout_snapshot,
        residual: residual_atoms(&mut market.data),
        r77,
    }
}

/// C-01 release: before ANY Resolved vault-pot exit, the 400_000 of loser-paid stray in non-bound
/// registry pot 1 (fresh 1_400_000 beyond its 1_000_000 of owned AND ledger principal) is released
/// into the claim-free residual and credited to the payout ledger, exactly as the bound path does:
/// snapshot residual 100_000 -> 500_000 (the whole need), rate raised to 1, `header.vault`
/// unchanged by the release, pot 1's owned counter / principal mirror and BOTH ledgers' principal
/// untouched. The exit (1_000 shares from pot 0) then runs on the per-pot E3 reading as before.
/// On 85d464e8 the release returned Ok(0) for a non-bound market: the stray stayed in pot 1 and
/// the receipt stayed short (rate 0.2).
#[test]
fn c01_nonbound_stray_released_to_short_receipt() {
    let o = c01_release_run(1_000_000, false, 1_000, 0);
    eprintln!("C-01 release: {:?}", o);
    o.r77.as_ref().expect("the exit itself still pays");
    assert_eq!(o.snapshot_residual, 500_000, "stray released up to the receipt need (400_000)");
    assert_eq!(o.rate, (500_000 * BOUND_SCALE, 500_000 * BOUND_SCALE), "short receipt now paid at rate 1");
    assert_eq!(o.payout_snapshot, 500_000);
    assert_eq!(o.pot1, (1_000_000, 1_000_000, 1_000_000), "only pot 1's stray left it; owned / principal mirror untouched");
    assert_eq!(o.ledger_p.1, 1_000_000, "pot 1 ledger principal untouched");
    // Conservation: the released stray is claim-free residual reserved for the receipt; the exit
    // only took vault value from pot 0.
    assert_eq!(o.residual, 500_000, "residual = 100_000 + 400_000 released");
    assert!(o.withdrawn > 0 && o.withdrawn <= 1_000);
    assert!(o.pot0.0 < 600_000 && o.pot0.0 >= 599_000, "pot 0 paid the exit");
}

/// C-01 release cap: ledger principal can exceed the owned counter on a non-bound pot (A3
/// relabel, fee-crank principal). Pot 1 keeps ledger principal 1_300_000 against owned 1_000_000,
/// so only 1_400_000 - 1_300_000 = 100_000 is stray: the release takes exactly that (need 400_000
/// notwithstanding) and never touches LP principal.
#[test]
fn c01_nonbound_release_capped_at_ledger_principal() {
    let o = c01_release_run(1_300_000, false, 1_000, 0);
    eprintln!("C-01 release cap: {:?}", o);
    o.r77.as_ref().expect("the exit itself still pays");
    assert_eq!(o.snapshot_residual, 200_000, "only the 100_000 beyond ledger principal is released");
    assert_eq!(o.rate, (200_000 * BOUND_SCALE, 500_000 * BOUND_SCALE));
    assert_eq!(o.pot1, (1_300_000, 1_000_000, 1_000_000), "ledger principal 1_300_000 stays backed in pot 1");
    assert_eq!(o.ledger_p.1, 1_300_000);
    assert_eq!(o.residual, 200_000);
}

/// C-01 release, P2-1: a halted payout ledger fails closed (RecoveryRequired) whenever there is
/// non-bound stray the release would otherwise move, as on the bound path; nothing moves.
#[test]
fn c01_nonbound_release_halted_ledger_fails_closed() {
    let o = c01_release_run(1_000_000, true, 1_000, 0);
    eprintln!("C-01 release halted: {:?}", o);
    assert!(o.r77.is_err(), "halted payout ledger must fail the exit closed");
    assert_eq!(o.snapshot_residual, 100_000);
    assert_eq!(o.pot1, (1_400_000, 1_000_000, 1_000_000));
    assert_eq!(o.withdrawn, 0);
}

// ---- testgaps-1207 (#810 / #809 C-01): non-bound stray release, branches the PR left untested ----
//
// `c01_release_run` fixes the stray in pot 1 only, the need at 400_000, the snapshot captured, one
// open receipt and a created sibling ledger. `tg_release_run` makes those knobs: stray in both
// pots (the loop's `need - released` cap and its early break), a need already met, a halted ledger with NO stray (P2-1 must not fail an exit that has nothing to
// release), no open receipt (terminal-flat without receipts), and a never-created sibling ledger
// (`data_is_empty` -> principal 0).

#[derive(Clone, Copy)]
struct TgCfg {
    pot0: (u128, u128),
    pot1: (u128, u128),
    ledger0_p: u128,
    /// `None`: the pot-1 ledger PDA is passed but was never created (empty, system-owned).
    ledger1_p: Option<u128>,
    snapshot_residual: u128,
    halted: bool,
    /// Create the winner portfolio holding the open receipt (else no portfolio is materialized).
    receipt_open: bool,
    shares: u128,
}

impl Default for TgCfg {
    fn default() -> Self {
        Self {
            pot0: (600_000, 1_000_000),
            pot1: (1_400_000, 1_000_000),
            ledger0_p: 1_000_000,
            ledger1_p: Some(1_000_000),
            snapshot_residual: 100_000,
            halted: false,
            receipt_open: true,
            shares: 1_000,
        }
    }
}

/// The `c01_release_run` world with `TgCfg`'s knobs; tag 77 always exits pot 0 (domain 0).
/// `header.vault` = snapshot residual + both pots' fresh backing (so the claim-free residual
/// equals `snapshot_residual`).
fn tg_release_run(c: TgCfg) -> C01Out {
    let pid = program_id();
    let mut admin = TestAccount::new(Pubkey::new_unique(), solana_program::system_program::id(), 0)
        .signer()
        .writable();
    let market_key = Pubkey::new_unique();
    let mut market = TestAccount::new(market_key, pid, MARKET_ACCOUNT_LEN).writable();
    let mint_key = Pubkey::new_unique();
    let mut mint = make_mint(mint_key, 100_000_000, admin.key);
    let vault_total = c.snapshot_residual + c.pot0.0 + c.pot1.0;
    let (vault_auth_key, _) = Pubkey::find_program_address(&[b"vault", market_key.as_ref()], &pid);
    let mut vault_auth = TestAccount::new(vault_auth_key, solana_program::system_program::id(), 0);
    let mut vault_token = make_token_account(
        canonical_vault_key(vault_auth_key, mint_key),
        mint_key,
        vault_auth_key,
        vault_total as u64,
    )
    .writable();
    let mut token_program = TestAccount::new(spl_token::id(), solana_program::bpf_loader::id(), 0).executable();
    init_single_slot_market(&mut admin, &mut market, &mut mint, &mut vault_token, &mut vault_auth, &mut token_program);

    let mut winner_owner = TestAccount::new(Pubkey::new_unique(), solana_program::system_program::id(), 0).signer();
    let mut winner_pf = TestAccount::new(Pubkey::new_unique(), pid, PORTFOLIO_ACCOUNT_LEN).writable();
    if c.receipt_open {
        init_portfolio(&mut winner_owner, &mut market, &mut winner_pf);
    }

    let (reg_pda, reg_bump) = state::derive_lp_vault_registry(&pid, &market_key);
    let (lp_mint_key, lp_mint_bump) = Pubkey::find_program_address(&[b"lp_mint", market_key.as_ref()], &pid);
    let (escrow_pda, _) = state::derive_lp_escrow(&pid, &market_key);
    let mut reg_acc = TestAccount::new(reg_pda, pid, state::lp_vault_registry_account_len()).writable();
    let reg = state::LpVaultRegistryV16 {
        market_group: market_key.to_bytes(),
        lp_mint: lp_mint_key.to_bytes(),
        total_lp_shares_outstanding: 2_000_000,
        redemption_cooldown_slots: 0,
        fee_share_bps: 10_000,
        oi_reservation_threshold_bps: 0,
        domain: 0,
        paused: 0,
        version: LP_VAULT_VERSION,
        bump: reg_bump,
        mint_bump: lp_mint_bump,
        ..Default::default()
    };
    state::init_lp_vault_registry(&mut reg_acc.data, &reg).unwrap();
    set_asset0_backing_auth(&mut market.data, reg_pda);

    set_pot_fresh(&mut market.data, 0, c.pot0.0, c.pot0.1, LP_VAULT_BACKING_EXPIRY_SLOT);
    set_pot_fresh(&mut market.data, 1, c.pot1.0, c.pot1.1, LP_VAULT_BACKING_EXPIRY_SLOT);
    {
        let (_, mut g) = state::market_view_mut(&mut market.data).unwrap();
        g.header.mode = 1; // Resolved
        g.header.resolved_slot = V16PodU64::new(1_000);
        g.header.current_slot = V16PodU64::new(1_000);
        g.header.vault = V16PodU128::new(vault_total);
        g.header.payout_snapshot_captured = 1;
        g.header.payout_snapshot = V16PodU128::new(c.snapshot_residual);
        let ledger = ResolvedPayoutLedgerV16 {
            snapshot_residual: c.snapshot_residual,
            terminal_claim_exact_receipts_num: 500_000 * BOUND_SCALE,
            terminal_claim_bound_unreceipted_num: 0,
            current_payout_rate_num: c.snapshot_residual.min(500_000) * BOUND_SCALE,
            current_payout_rate_den: 500_000 * BOUND_SCALE,
            payout_halted: c.halted,
            ..Default::default()
        };
        g.header.resolved_payout_ledger = ResolvedPayoutLedgerV16Account::from_runtime(&ledger);
        g.validate_shape().expect("valid market shape");
    }
    if c.receipt_open {
        set_receipt_only_count(&mut market.data, 1);
        let mut pf = state::portfolio_view_mut_for_market_slots(&mut winner_pf.data, 1).unwrap();
        let rc = ResolvedPayoutReceiptV16 {
            present: true,
            finalized: false,
            terminal_positive_claim_face: 500_000,
            prior_bound_contribution_num: 500_000 * BOUND_SCALE,
            paid_effective: c.snapshot_residual.min(500_000),
            ..Default::default()
        };
        pf.header.resolved_payout_receipt = ResolvedPayoutReceiptV16Account::from_runtime(&rc);
    }

    let mut redeemer = TestAccount::new(Pubkey::new_unique(), solana_program::system_program::id(), 0)
        .signer()
        .writable();
    let (red_pda, red_bump) = state::derive_lp_redemption(&pid, &reg_pda, &redeemer.key);
    let mut red_acc = TestAccount::new(red_pda, pid, state::lp_redemption_account_len()).writable();
    state::init_lp_redemption(
        &mut red_acc.data,
        &state::LpRedemptionV16 {
            registry: reg_pda.to_bytes(),
            redeemer: redeemer.key.to_bytes(),
            shares: c.shares,
            request_slot: 100,
            version: LP_VAULT_VERSION,
            bump: red_bump,
            _padding: [0u8; 6],
        },
    )
    .unwrap();
    let mut lp_mint = make_mint(lp_mint_key, 2_000_000, reg_pda).writable();
    let mut escrow = make_token_account(escrow_pda, lp_mint_key, reg_pda, c.shares as u64).writable();
    let mut redeemer_dest = make_token_account(Pubkey::new_unique(), mint_key, redeemer.key, 0).writable();
    let mut ledger0 = make_ledger(market_key, reg_pda, 0, c.ledger0_p);
    let mut ledger1 = match c.ledger1_p {
        Some(p) => make_ledger(market_key, reg_pda, 1, p),
        None => {
            let (pda, _) = state::derive_lp_backing_ledger(&pid, &market_key, 1);
            TestAccount::new(pda, solana_program::system_program::id(), 0).writable()
        }
    };

    let vault_before = state::market_view_mut(&mut market.data).unwrap().1.header.vault.get();
    let r77 = run_ix(
        Instruction::ExecuteRedemption { domain: 0 },
        &mut [
            &mut admin,
            &mut market,
            &mut reg_acc,
            &mut red_acc,
            &mut lp_mint,
            &mut escrow,
            &mut vault_token,
            &mut vault_auth,
            &mut ledger0,
            &mut redeemer_dest,
            &mut token_program,
            &mut ledger1,
            &mut redeemer,
        ],
    );
    let pl = payout_ledger(&mut market.data);
    let vault_after = state::market_view_mut(&mut market.data).unwrap().1.header.vault.get();
    let payout_snapshot = state::market_view_mut(&mut market.data).unwrap().1.header.payout_snapshot.get();
    let l1p = if ledger1.data.is_empty() { 0 } else { ledger_principal(&ledger1) };
    C01Out {
        withdrawn: vault_before - vault_after,
        pot0: read_pot_state(&mut market.data, 0),
        pot1: read_pot_state(&mut market.data, 1),
        ledger_p: (ledger_principal(&ledger0), l1p),
        snapshot_residual: pl.snapshot_residual,
        rate: (pl.current_payout_rate_num, pl.current_payout_rate_den),
        payout_snapshot,
        residual: residual_atoms(&mut market.data),
        r77,
    }
}

/// Stray in BOTH pots (pot 0: 1_300_000 fresh vs 1_000_000 owned/principal = 300_000; pot 1:
/// 400_000), need 400_000: the release takes all of pot 0's 300_000, then only the remaining
/// 100_000 from pot 1, and stops at the need. Ledgers, owned counters and principal mirrors are
/// untouched; `header.vault` moves only by the exit.
#[test]
fn tg_c01_release_spans_two_pots_and_stops_at_need() {
    let o = tg_release_run(TgCfg { pot0: (1_300_000, 1_000_000), ..TgCfg::default() });
    eprintln!("tg two-pot release: {:?}", o);
    o.r77.as_ref().expect("the exit still pays");
    assert_eq!(o.snapshot_residual, 500_000, "released exactly the 400_000 need");
    assert_eq!(o.payout_snapshot, 500_000);
    assert_eq!(o.rate, (500_000 * BOUND_SCALE, 500_000 * BOUND_SCALE));
    assert_eq!(o.pot1, (1_300_000, 1_000_000, 1_000_000), "pot 1 gave only need - pot 0's 300_000");
    // Pot 0: its 300_000 stray released, then the exit paid from owned principal only. With
    // both pots' principal backed (1_000_000 + 1_000_000 for 2_000_000 shares) 1_000 shares pay
    // exactly 1_000.
    assert_eq!(o.withdrawn, 1_000, "1_000 shares at NAV 1.0");
    let w = o.withdrawn;
    assert_eq!(o.pot0, (1_000_000 - w, 1_000_000 - w, 1_000_000 - w), "release took only pot 0's stray");
    assert_eq!(o.ledger_p, (1_000_000 - w, 1_000_000), "LP ledger principal moved only by the exit");
    assert_eq!(o.residual, 500_000);
}

/// Need already met (snapshot residual 500_000 = the receipt face): nothing is released, the
/// ledger and the stray are left exactly as they were.
#[test]
fn tg_c01_release_noop_when_need_already_met() {
    let o = tg_release_run(TgCfg { snapshot_residual: 500_000, ..TgCfg::default() });
    eprintln!("tg need met: {:?}", o);
    o.r77.as_ref().expect("the exit still pays");
    assert_eq!(o.snapshot_residual, 500_000);
    assert_eq!(o.payout_snapshot, 500_000, "payout snapshot not double-credited");
    assert_eq!(o.rate, (500_000 * BOUND_SCALE, 500_000 * BOUND_SCALE), "rate unchanged");
    assert_eq!(o.residual, 500_000, "residual unchanged");
    assert_eq!(o.pot1, (1_400_000, 1_000_000, 1_000_000), "stray stays in pot 1");
    // Per-pot E3 (receipts open): min(P, phys) = 600_000 + 1_000_000 over 2_000_000 shares, so
    // 1_000 shares pay 800, all from pot 0's owned principal; pot 1's ledger is untouched.
    assert_eq!(o.withdrawn, 800);
    assert_eq!(o.pot0, (600_000 - 800, 1_000_000 - 800, 1_000_000 - 800));
    assert_eq!(o.ledger_p, (1_000_000 - 800, 1_000_000));
}

/// P2-1 boundary: a halted payout ledger fails the exit closed ONLY when there is stray to
/// release. With pot 1 holding no stray (fresh == owned == principal) the halted ledger is not a
/// reason to refuse the LP's exit.
#[test]
fn tg_c01_halted_ledger_without_stray_does_not_block_the_exit() {
    let o = tg_release_run(TgCfg { pot1: (1_000_000, 1_000_000), halted: true, ..TgCfg::default() });
    eprintln!("tg halted, no stray: {:?}", o);
    o.r77.as_ref().expect("no stray: the halted ledger does not fail the exit");
    assert_eq!(o.snapshot_residual, 100_000, "nothing released");
    assert_eq!(o.payout_snapshot, 100_000);
    assert_eq!(o.rate, (100_000 * BOUND_SCALE, 500_000 * BOUND_SCALE), "halted rate untouched");
    assert_eq!(o.residual, 100_000);
    // Same per-pot E3 price as the need-met case: 800 for 1_000 shares, from pot 0 only.
    assert_eq!(o.withdrawn, 800);
    assert_eq!(o.pot0, (600_000 - 800, 1_000_000 - 800, 1_000_000 - 800));
    assert_eq!(o.pot1, (1_000_000, 1_000_000, 1_000_000));
    assert_eq!(o.ledger_p, (1_000_000 - 800, 1_000_000));
}

/// No open receipt (no materialized portfolio: terminal-flat WITHOUT receipts): nothing is owed to
/// a receipt, so nothing is released into the payout snapshot. Instead the terminal absorb
/// (`nonbound_terminal_absorb`, tag 77's "absorbs both pots first") gives the LP what no account
/// owns: the 100_000 claim-free residual becomes sentinel fresh backing of the target pot 0, and
/// claim-free pot 1's whole physical backing (1_400_000) becomes its ledger's principal. The exit
/// then prices 2_100_000 over 2_000_000 shares: 1_050 for 1_000.
#[test]
fn tg_c01_release_noop_without_open_receipts() {
    let o = tg_release_run(TgCfg { receipt_open: false, ..TgCfg::default() });
    eprintln!("tg no receipts: {:?}", o);
    o.r77.as_ref().expect("the exit pays");
    assert_eq!(o.snapshot_residual, 100_000, "no release into the snapshot");
    assert_eq!(o.payout_snapshot, 100_000);
    assert_eq!(o.pot1, (1_400_000, 1_000_000, 1_000_000), "stray stays physically in pot 1");
    assert_eq!(o.residual, 0, "claim-free residual absorbed into pot 0");
    // Pot 0's ledger is not raised (its physical 700_000 is below its 1_000_000 principal; the
    // absorb never lowers or over-raises) and pays the exit; pot 1's is raised to 1_400_000.
    assert_eq!(o.ledger_p, (1_000_000 - 1_050, 1_400_000), "pot 1 ledger raised to its physical backing");
    assert_eq!(o.withdrawn, 1_050);
    assert_eq!(o.pot0, (700_000 - 1_050, 1_100_000 - 1_050, 1_100_000 - 1_050));
}

/// The pot-1 ledger PDA is passed but was never created (empty): its principal reads as 0, so the
/// stray is `fresh - owned` (400_000) and is released; nothing creates or writes the ledger.
#[test]
fn tg_c01_release_with_never_created_sibling_ledger() {
    let o = tg_release_run(TgCfg { ledger1_p: None, ..TgCfg::default() });
    eprintln!("tg empty sibling ledger: {:?}", o);
    o.r77.as_ref().expect("the exit still pays");
    assert_eq!(o.snapshot_residual, 500_000);
    assert_eq!(o.pot1, (1_000_000, 1_000_000, 1_000_000));
    assert_eq!(o.ledger_p.1, 0, "the never-created ledger stays empty");
    assert_eq!(o.residual, 500_000);
    // With pot 1's principal read as 0, per-pot E3 prices only pot 0's 600_000: 300 for 1_000.
    assert_eq!(o.withdrawn, 300);
    assert_eq!(o.pot0, (600_000 - 300, 1_000_000 - 300, 1_000_000 - 300));
    assert_eq!(o.ledger_p.0, 1_000_000 - 300);
}
