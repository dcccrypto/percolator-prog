//! vaultpot-fix-1205: regressions for the #806-area findings an adversarial verifier confirmed
//! (audit-1205 seat C, verify-1205-1): C-03 (tag-77 sibling top-up launders unowned stray into
//! vault-owned / provider principal on a bound vault), C-04 (a non-bound registry pot re-opened by
//! a loser refill keeps an engine horizon and is forfeited by permissionless tag 89) and C-01
//! (tag-77 non-bound cross-pot netting moves a short receipt's stray into LP principal at Resolved
//! terminal-flat with receipts open).
//!
//! Host-side, direct `processor::process_instruction`. The states are built by surgery (the
//! verifier found no surgery-free sequence for any of them; see VERIFIER-VERDICTS.md); each test
//! asserts the CORRECT behaviour and failed before its fix.
//! Harness helpers adapted from the auditor's repro file (seat audit-1205-c).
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

/// C-03 world (the auditor's repro 3 state, bound Live vault): pot 0 fresh 1_000_000 / owned
/// 1_000_000 with 900_000 of registered winner claims (only 100_000 free); pot 1 fresh 1_500_000 /
/// owned 500_000, i.e. 1_000_000 of UNOWNED loser-paid backing for untouched winners. A senior
/// redeems `shares` from pot 0, so the sibling top-up must cover `shares - 100_000`.
fn c03_run(shares: u128) -> (Result<(), ProgramError>, Pots, Pots) {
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
    let mut vault_token = make_token_account(canonical_vault_key(vault_auth_key, mint_key), mint_key, vault_auth_key, 3_000_000).writable();
    let mut token_program = TestAccount::new(spl_token::id(), solana_program::bpf_loader::id(), 0).executable();

    init_single_slot_market(
        &mut admin,
        &mut market,
        &mut mint,
        &mut vault_token,
        &mut vault_auth,
        &mut token_program,
    );

    let (reg_pda, reg_bump) = state::derive_lp_vault_registry(&pid, &market_key);
    let (lp_mint_key, lp_mint_bump) =
        Pubkey::find_program_address(&[b"lp_mint", market_key.as_ref()], &pid);
    let (escrow_pda, _) = state::derive_lp_escrow(&pid, &market_key);
    let mut reg_acc = TestAccount::new(reg_pda, pid, state::lp_vault_registry_account_len()).writable();
    let mut reg = state::LpVaultRegistryV16 {
        market_group: market_key.to_bytes(),
        lp_mint: lp_mint_key.to_bytes(),
        total_lp_shares_outstanding: 1_500_000,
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
    state::set_registry_vault_lp_bound(&mut reg);
    state::init_lp_vault_registry(&mut reg_acc.data, &reg).unwrap();
    set_asset0_backing_auth(&mut market.data, reg_pda);

    let mut reg_signer = TestAccount::new(reg_pda, pid, 0).signer();
    let lp_pf_key = Pubkey::new_unique();
    let mut lp_pf = TestAccount::new(lp_pf_key, pid, PORTFOLIO_ACCOUNT_LEN).writable();
    init_portfolio(&mut reg_signer, &mut market, &mut lp_pf);

    let (vlp_pda, vlp_bump) = state::derive_vault_lp_state(&pid, &market_key);
    let mut vlp_acc = TestAccount::new(vlp_pda, pid, state::vault_lp_state_account_len()).writable();
    state::init_vault_lp_state(
        &mut vlp_acc.data,
        &state::VaultLpStateV18 {
            market_group: market_key.to_bytes(),
            registry: reg_pda.to_bytes(),
            lp_portfolio: lp_pf_key.to_bytes(),
            junior_owner: admin.key.to_bytes(),
            senior_claim_atoms: 1_500_000,
            junior_deposited_atoms: 500_000,
            asset_index: 0,
            junior_floor_bps: VAULT_LP_MIN_JUNIOR_FLOOR_BPS,
            senior_fee_share_bps: VAULT_LP_SENIOR_FEE_SHARE_BPS,
            version: VAULT_LP_STATE_VERSION,
            bump: vlp_bump,
            ..Default::default()
        },
    )
    .unwrap();
    {
        let (_, mut g) = state::market_view_mut(&mut market.data).unwrap();
        let av = state::AssetVaultLpV18 {
            flags: state::ASSET_VAULT_LP_FLAG_BOUND,
            vault_lp_portfolio: lp_pf_key.to_bytes(),
            ..Default::default()
        };
        state::asset_vault_lp_to_wrapper_bytes(&mut g.markets[0].wrapper[..], &av).unwrap();
    }

    // Live bound market:
    // Pot 0: fresh = 1_000_000 (with 900_000 reserved by live claims, so only 100_000 free), owned = 1_000_000
    // Pot 1: fresh = 1_500_000, owned = 500_000 -> 1_000_000 UNOWNED loser-paid STRAY!
    // lp_pf capital = 500_000 (flat, covers C = 1_500_000 via nav=1_500_000 + lp_value=500_000).
    set_pot_fresh(&mut market.data, 0, 1_000_000, 1_000_000, LP_VAULT_BACKING_EXPIRY_SLOT);
    set_pot_fresh(&mut market.data, 1, 1_500_000, 500_000, LP_VAULT_BACKING_EXPIRY_SLOT);
    {
        let (_, mut g) = state::market_view_mut(&mut market.data).unwrap();
        // Register 900_000 of live winner claims on domain 0 so only 100_000 is free on domain 0.
        let mut s0 = g.markets[0].engine.source_credit_long.try_to_runtime().unwrap();
        s0.positive_claim_bound_num = 900_000 * BOUND_SCALE;
        s0.exact_positive_claim_num = 900_000 * BOUND_SCALE;
        g.markets[0].engine.source_credit_long = SourceCreditStateV16Account::from_runtime(&s0);
        g.header.source_claim_bound_total_num = V16PodU128::new(900_000 * BOUND_SCALE);
        g.header.pnl_pos_bound_tot = V16PodU128::new(900_000);
        g.header.pnl_pos_bound_tot_num = V16PodU128::new(900_000 * BOUND_SCALE);
        g.header.c_tot = V16PodU128::new(500_000);
        g.header.vault = V16PodU128::new(3_000_000);
        g.validate_shape().expect("valid live shape");
    }
    {
        let mut pf = state::portfolio_view_mut_for_market_slots(&mut lp_pf.data, 1).unwrap();
        pf.header.capital = V16PodU128::new(500_000);
    }
    vault_token = make_token_account(vault_token.key, mint_key, vault_auth_key, 3_000_000).writable();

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
            // M-U1b: the host clock stub is slot 1_000 and the cooldown is 0, so a request at slot 0 would be
            // stale (past the bound execute window); file it at the clock slot so 77 lands at maturity.
            request_slot: 1_000,
            version: LP_VAULT_VERSION,
            bump: red_bump,
            _padding: [0u8; 6],
        },
    )
    .unwrap();
    let mut lp_mint = make_mint(lp_mint_key, 1_500_000, reg_pda).writable();
    let mut escrow = make_token_account(escrow_pda, lp_mint_key, reg_pda, 1_000_000).writable();
    let mut redeemer_dest = make_token_account(Pubkey::new_unique(), mint_key, redeemer.key, 0).writable();
    let mut ledger0 = make_ledger(market_key, reg_pda, 0, 1_000_000);
    let mut ledger1 = make_ledger(market_key, reg_pda, 1, 500_000);

    let pre = pots(&mut market.data);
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
            &mut vlp_acc,
            &mut lp_pf,
        ],
    );
    let post = pots(&mut market.data);
    (r77, pre, post)
}

/// C-03: the top-up may move only VAULT-OWNED atoms of the sibling pot. A 1_000_000 redemption
/// needs 900_000 from pot 1, which owns only 500_000; before the fix the top-up moved 900_000
/// (400_000 of untouched winners' loss backing) and credited all of it as owned principal at pot 0
/// (owned / provider principal sum 900_000 after paying out 1_000_000 of a 1_500_000 total).
/// After the fix the redemption cannot be funded from owned atoms and refuses with no mutation.
#[test]
fn c03_bound_sibling_top_up_never_launders_unowned_stray() {
    let (r, pre, post) = c03_run(1_000_000);
    eprintln!("C-03 tag77={:?} pre={:?} post={:?}", r, pre, post);
    let ((f0, o0, pp0), (f1, o1, pp1), vault) = post;
    let paid = pre.2 - vault;
    // Whatever the outcome: owned / principal mirror drop by exactly what left the vault, and pot
    // 1's unowned backing (1_000_000) is still in pot 1.
    assert_eq!(o0 + o1, pre.0 .1 + pre.1 .1 - paid, "vault-owned inflated by moved stray");
    assert_eq!(pp0 + pp1, pre.0 .2 + pre.1 .2 - paid, "provider principal inflated by moved stray");
    assert!(f1 - o1 >= 1_000_000, "pot 1 unowned backing left its pot: fresh {} owned {}", f1, o1);
    assert!(f0 >= o0.min(f0));
    assert!(r.is_err(), "1_000_000 is not fundable from owned atoms (pot 0 free 100_000 + pot 1 owned 500_000)");
    assert_eq!(post, pre, "a refused redemption mutates nothing");
}

/// C-03 control: a redemption the sibling's OWNED atoms can fund (600_000 = 100_000 free at pot 0
/// + 500_000 owned at pot 1) still tops up and pays exactly as before.
#[test]
fn c03_bound_sibling_top_up_within_owned_still_pays() {
    let (r, pre, post) = c03_run(600_000);
    eprintln!("C-03 control tag77={:?} pre={:?} post={:?}", r, pre, post);
    r.expect("600_000 is fundable from owned atoms");
    let ((_, o0, pp0), (f1, o1, pp1), vault) = post;
    assert_eq!(pre.2 - vault, 600_000);
    assert_eq!(o0 + o1, 900_000);
    assert_eq!(pp0 + pp1, 900_000);
    assert_eq!((f1, o1), (1_000_000, 0), "only pot 1's owned 500_000 moved; its 1_000_000 unowned stayed");
}

/// `(status, expiry_slot)` of pot `domain` on asset 0.
fn pot_status(market_data: &mut [u8], domain: usize) -> (BackingBucketStatusV16, u64) {
    let (_, g) = state::market_view_mut(market_data).unwrap();
    let e = &g.markets[0].engine;
    let b = if domain == 0 { e.backing_long.try_to_runtime().unwrap() } else { e.backing_short.try_to_runtime().unwrap() };
    (b.status, b.expiry_slot)
}

/// C-04 world: single-slot market, asset 0 backing authority = this market's LP-vault registry
/// PDA, NO bound vault LP (tag 94 never ran). Pot 0 is a non-bound vault pot holding 1_000_000 of
/// vault-owned principal at `pot0_expiry` (the engine horizon a loser refill stamps on a pot it
/// re-opens after full consumption, `fresh_counterparty_backing_expiry_slot`). Pot 1 is a
/// registry-authority pot with 200_000 of loss backing and NO vault-owned atoms, lapsed at slot
/// 500. Clock (host stub) and market slot are 1_000.
fn c04_market(pot0_expiry: u64) -> TestAccount {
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
    let mut vault_token = make_token_account(canonical_vault_key(vault_auth_key, mint_key), mint_key, vault_auth_key, 1_200_000).writable();
    let mut token_program = TestAccount::new(spl_token::id(), solana_program::bpf_loader::id(), 0).executable();
    init_single_slot_market(&mut admin, &mut market, &mut mint, &mut vault_token, &mut vault_auth, &mut token_program);
    let (reg_pda, _) = state::derive_lp_vault_registry(&pid, &market_key);
    set_asset0_backing_auth(&mut market.data, reg_pda);
    set_pot_fresh(&mut market.data, 0, 1_000_000, 1_000_000, pot0_expiry);
    set_pot_fresh(&mut market.data, 1, 200_000, 0, 500);
    {
        let (_, mut g) = state::market_view_mut(&mut market.data).unwrap();
        g.header.vault = V16PodU128::new(1_200_000);
        g.header.current_slot = V16PodU64::new(1_000);
        g.validate_shape().expect("valid shape");
    }
    market
}

/// C-04: a non-bound vault pot re-opened at an engine horizon is re-stamped to the sentinel by the
/// first instruction that is handed the market writable, exactly like a bound vault pot, so it can
/// never lapse and be forfeited by permissionless tag 89. Here that instruction is tag 89 itself
/// on the OTHER pot (pot 1: registry authority but no vault-owned atoms, already lapsed), which is
/// still expired as before: a pot with no vault principal keeps the pre-bind tag-89 behaviour.
/// Before the fix pot 0 kept expiry 1_500 and tag 89 could forfeit its 1_000_000 at slot 1_500.
#[test]
fn c04_nonbound_reopened_vault_pot_is_restamped_to_sentinel() {
    let mut market = c04_market(1_500);
    let r89 = run_ix(Instruction::ExpireBackingBucket { domain: 1 }, &mut [&mut market]);
    let p0 = pot_status(&mut market.data, 0);
    let p1 = pot_status(&mut market.data, 1);
    let s0 = read_pot_state(&mut market.data, 0);
    eprintln!("C-04 tag89(domain 1)={:?} pot0={:?} {:?} pot1={:?}", r89, p0, s0, p1);
    r89.expect("tag 89 on the lapsed loss-only pot 1");
    assert_ne!(p1.0, BackingBucketStatusV16::Fresh, "pot 1 (no vault-owned atoms) still lapses and expires");
    assert_eq!(p0, (BackingBucketStatusV16::Fresh, LP_VAULT_BACKING_EXPIRY_SLOT), "pot 0 re-stamped to the sentinel");
    assert_eq!(s0, (1_000_000, 1_000_000, 1_000_000), "pot 0 principal untouched");
    // And tag 89 on pot 0 now has nothing to forfeit.
    let again = run_ix(Instruction::ExpireBackingBucket { domain: 0 }, &mut [&mut market]);
    assert!(again.is_err(), "a sentinel pot is not expirable");
    assert_eq!(read_pot_state(&mut market.data, 0), (1_000_000, 1_000_000, 1_000_000));
}

/// C-04 boundary (unchanged behaviour): a non-bound pot that has ALREADY lapsed (by the same W-21
/// predicate tag 50 / 77 / 91 use) is not re-stamped; its principal is tag 89's to forfeit, so
/// expire-first and exit-first keep converging (`nonbound_77_refuses_a_lapsed_source_pot`).
#[test]
fn c04_nonbound_already_lapsed_pot_is_not_rescued() {
    let mut market = c04_market(1_000);
    let r89 = run_ix(Instruction::ExpireBackingBucket { domain: 0 }, &mut [&mut market]);
    eprintln!("C-04 boundary tag89(domain 0)={:?} pot0={:?}", r89, pot_status(&mut market.data, 0));
    r89.expect("a lapsed pot is expirable");
    assert_ne!(pot_status(&mut market.data, 0).0, BackingBucketStatusV16::Fresh);
}

/// C-01 (netting part): Resolved terminal-flat with ONE open short receipt on a NON-bound vault
/// (the auditor's repro 1 state). Ledger principal 1_000_000 / 1_000_000; pot 0 physically holds
/// 600_000 (consumed), pot 1 holds 1_400_000 (400_000 of loser-paid stray beyond its principal,
/// owed to the short receipt: need = 500_000 - 100_000 residual). A senior redeems 1_999_000 of
/// 2_000_000 shares from pot 1. Before the fix tag 77's A3 cross-pot netting relabelled pot 0's
/// unbacked principal onto pot 1, E3 then priced the stray as redeemable and the exit took
/// 1_999_000 (leaving 1_000 in the pots). With receipts open the netting is skipped: the vault's
/// exit reading is per-pot E3 (min(P, phys) = 600_000 + 1_000_000), and the stray stays put.
#[test]
fn c01_nonbound_77_netting_skipped_while_receipts_open() {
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

    init_single_slot_market(
        &mut admin,
        &mut market,
        &mut mint,
        &mut vault_token,
        &mut vault_auth,
        &mut token_program,
    );

    // Create a winner portfolio that holds a short open resolved receipt.
    let mut winner_owner = TestAccount::new(Pubkey::new_unique(), solana_program::system_program::id(), 0).signer();
    let mut winner_pf = TestAccount::new(Pubkey::new_unique(), pid, PORTFOLIO_ACCOUNT_LEN).writable();
    init_portfolio(&mut winner_owner, &mut market, &mut winner_pf);
    let mut winner_dest = make_token_account(Pubkey::new_unique(), mint_key, winner_owner.key, 0).writable();

    // Configure non-bound LP vault registry (bound flag = 0).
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

    // Put market in Resolved terminal-flat with 1 short open receipt (need = 400_000):
    // Pot 0: owned = 1_000_000, fresh = 600_000 (400_000 loss)
    // Pot 1: owned = 1_000_000, fresh = 1_400_000 (400_000 loser-paid STRAY with sentinel expiry!)
    // Residual = 100_000 (vault = 2_100_000, fresh_total = 2_000_000).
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
            payout_halted: false,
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

    // (b) LP redeems 1_999_000 / 2_000_000 shares via Tag 77 (source_domain = 1):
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
            shares: 1_999_000,
            request_slot: 100,
            version: LP_VAULT_VERSION,
            bump: red_bump,
            _padding: [0u8; 6],
        },
    )
    .unwrap();
    let mut lp_mint = make_mint(lp_mint_key, 2_000_000, reg_pda).writable();
    let mut escrow = make_token_account(escrow_pda, lp_mint_key, reg_pda, 1_999_000).writable();
    let mut redeemer_dest = make_token_account(Pubkey::new_unique(), mint_key, redeemer.key, 0).writable();
    let mut ledger0 = make_ledger(market_key, reg_pda, 0, 1_000_000);
    let mut ledger1 = make_ledger(market_key, reg_pda, 1, 1_000_000);

    let vault_before_77 = state::market_view_mut(&mut market.data).unwrap().1.header.vault.get();
    let r77 = run_ix(
        Instruction::ExecuteRedemption { domain: 1 },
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
    let vault_after_77 = state::market_view_mut(&mut market.data).unwrap().1.header.vault.get();
    let withdrawn = vault_before_77 - vault_after_77;
    let (f0, o0, _) = read_pot_state(&mut market.data, 0);
    let (f1, o1, _) = read_pot_state(&mut market.data, 1);
    eprintln!(
        "C-01 tag77={:?} withdrawn={} pots after: d0=(fresh {}, owned {}) d1=(fresh {}, owned {})",
        r77, withdrawn, f0, o0, f1, o1
    );
    // Either outcome is acceptable for the exit itself; what it may never do is take the stray
    // owed to the open short receipt: at most the per-pot E3 total (600_000 + 1_000_000) leaves,
    // and the 400_000 stray is still in the vault, either in the pots or (vaultpot-fu-1206, the
    // non-bound C-01 release) released into the claim-free residual reserved for the receipt.
    assert!(withdrawn <= 1_600_000, "exit took {} > per-pot E3 1_600_000 (short receipt's stray)", withdrawn);
    let residual_after = {
        let (_, g) = state::market_view_mut(&mut market.data).unwrap();
        g.header.vault.get() - g.header.source_fresh_backing_total_num.get() / BOUND_SCALE
    };
    assert!(
        f0 + f1 + (residual_after - 100_000) >= 400_000,
        "pots {} + released residual {} < the 400_000 stray owed to the short receipt",
        f0 + f1,
        residual_after - 100_000
    );
    r77.expect("the exit itself (per-pot E3, sibling top-up) still pays");
    assert!(withdrawn > 0);
}

// ---- testgaps-1207 (#809): boundaries the PR's tests left open ----

/// C-03 exact boundary: the sibling's OWNED atoms fund up to 600_000 (100_000 free at pot 0 +
/// 500_000 owned at pot 1, the control above). One atom more must refuse with the C-03 cap error
/// itself (`EarnExitWouldUnderBackClaims`, Custom 122), not some earlier or unrelated refusal: the
/// cap is `min(free, owned)`, not "owned + a little stray".
///
/// No "nothing moved" assert here: the handler writes its partial top-up and THEN fails, and a
/// failed Solana instruction is rolled back by the runtime (this harness's `run_ix` mirrors that).
/// A post-state check through `run_ix` could never fail, so it would be decoration, not a test.
#[test]
fn tg_c03_one_atom_past_owned_refuses_with_the_cap_error() {
    let (r, pre, post) = c03_run(600_001);
    eprintln!("tg C-03 600_001 tag77={:?} pre={:?} post={:?}", r, pre, post);
    assert_eq!(
        r,
        Err(ProgramError::Custom(122)),
        "600_001 needs 1 unowned atom from pot 1: EarnExitWouldUnderBackClaims"
    );
    // The exact boundary: the same world one atom lower pays (mirrors the control above, so a cap
    // that is off by one in either direction fails one of the two halves).
    let (ok, pre_ok, post_ok) = c03_run(600_000);
    ok.expect("600_000 is exactly fundable from owned atoms");
    assert_eq!(pre_ok.2 - post_ok.2, 600_000, "the boundary redemption pays exactly 600_000");
}

/// C-04 authority gate: the non-bound re-stamp is ONLY for pots whose backing authority is this
/// market's LP-vault registry PDA. The same pot (vault-owned atoms, Fresh, engine horizon not yet
/// lapsed) under a foreign backing authority keeps its horizon: the normalisation never rewrites
/// a pot the vault does not control.
#[test]
fn tg_c04_foreign_authority_pot_is_not_restamped() {
    let mut market = c04_market(1_500);
    set_asset0_backing_auth(&mut market.data, Pubkey::new_unique());
    let r = run_ix(Instruction::ExpireBackingBucket { domain: 1 }, &mut [&mut market]);
    eprintln!("tg C-04 foreign auth tag89(domain 1)={:?} pot0={:?}", r, pot_status(&mut market.data, 0));
    r.expect("tag 89 on the lapsed pot 1 still runs (so the re-stamp hook ran)");
    assert_eq!(
        pot_status(&mut market.data, 0),
        (BackingBucketStatusV16::Fresh, 1_500),
        "foreign-authority pot keeps its engine horizon"
    );
}

/// C-04 repeat: once re-stamped, a later SUCCESSFUL instruction on the same market runs the
/// re-stamp hook again and must leave the sentinel pot exactly as it is (no drift, no second
/// write), with its principal in place. Pot 1 is re-armed as a lapsed loss-only pot between the
/// two calls so the second tag 89 succeeds (the hook only persists on success; a refused call
/// would be rolled back and prove nothing).
#[test]
fn tg_c04_restamp_is_idempotent() {
    let mut market = c04_market(1_500);
    run_ix(Instruction::ExpireBackingBucket { domain: 1 }, &mut [&mut market]).expect("first instruction");
    assert_eq!(pot_status(&mut market.data, 0), (BackingBucketStatusV16::Fresh, LP_VAULT_BACKING_EXPIRY_SLOT));
    let state0 = read_pot_state(&mut market.data, 0);
    assert_eq!(state0, (1_000_000, 1_000_000, 1_000_000));

    // Re-arm pot 1 (registry authority, no vault-owned atoms, lapsed at 500) and run tag 89 on it
    // again: a second instruction that SUCCEEDS with pot 0 already at the sentinel.
    set_pot_fresh(&mut market.data, 1, 200_000, 0, 500);
    {
        let (_, mut g) = state::market_view_mut(&mut market.data).unwrap();
        g.header.vault = V16PodU128::new(g.header.vault.get() + 200_000);
        g.validate_shape().expect("valid shape after re-arming pot 1");
    }
    run_ix(Instruction::ExpireBackingBucket { domain: 1 }, &mut [&mut market])
        .expect("second tag 89 (on the re-armed pot 1) succeeds, so the hook's writes persist");
    assert_ne!(pot_status(&mut market.data, 1).0, BackingBucketStatusV16::Fresh, "vacuity: pot 1 expired again");
    assert_eq!(
        pot_status(&mut market.data, 0),
        (BackingBucketStatusV16::Fresh, LP_VAULT_BACKING_EXPIRY_SLOT),
        "an already re-stamped pot is left exactly at the sentinel"
    );
    assert_eq!(read_pot_state(&mut market.data, 0), state0, "pot 0 principal untouched by the repeat");
}
