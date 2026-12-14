// Skip this integration-test binary when Kani builds the test suite.
#![cfg(not(kani))]
//! v2.2 Phase 4 items 1 + 2 (design `phase4-design-2026-10-05.md`): the per-epoch price band
//! and holding-fee rent, driven through the REAL wrapper BPF (`target/deploy/percolator_prog.so`,
//! `--features devnet`) and the REAL matcher BPF in LiteSVM.
//!
//! Harness = `tests/growth_v19.rs` (the same InitMarket / InitPortfolio / Deposit /
//! SetMatcherConfig / InitMatcherCtx / TradeCpi / PermissionlessCrank wiring, a bound vault LP
//! by state poke) plus AuthMark pushes (`tests/p3_vault_lp.rs`) so the price can move.
//!
//! Market: $1, IMR 1_000 (10x), MMR 500, liquidation fee 100 bps, cap 4 bps/slot over 1 slot,
//! funding 1 e9/slot; band d = 100 bps (G = 304: 304 + ~104 + ~1 <= 500), E = 600, Pmax =
//! 9_000; rent max 23 e9/slot (~50 bps/day) above a 50% kink.
//!
//! Every test carries a negative control (the band-off / rent-off market, or the refused
//! variant next to the accepted one).
use litesvm::LiteSVM;
use percolator::{SideV16, POS_SCALE};
use percolator_prog::{
    error::PercolatorError,
    ix::{CrankObservationHint, InitMarketPhase4, Instruction as ProgInstruction},
    state,
    state::PortfolioAccountV16,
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

#[path = "support/fill_events.rs"]
mod fill_events;

thread_local! {
    /// v2.2 fill events: logs of the last transaction (success or failure) sent by this thread.
    static LAST_LOGS: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

const MATCHER_CONTEXT_LEN: usize = 320;
// v2.2 combined release: Wave A's 1e7 launch floor binds every growth (and so every band) market.
const PRICE: u64 = 10_000_000;
// one test "unit" = 1/10 token so every notional (and so every rent / margin figure) equals the pre-merge
// $1-per-unit fixtures at the 1e7 launch price.
const Q: i128 = POS_SCALE as i128 / 10;
const USD: u128 = 1_000_000;
const ENGINE_IMR: u64 = 1_000;
const MMR: u64 = 500;
const LIQ_FEE: u64 = 100;
const BAND_BPS: u16 = 100;
const BAND_E: u32 = 600;
const BAND_PMAX: u32 = 9_000;
const RENT_MAX: u32 = 23;
const RENT_KINK: u16 = 5_000;
/// Re-review N-1: the program floor for a 6-decimal collateral (10 whole tokens).
const BAND_MIN_LEG: u64 = 10_000_000;

thread_local! {
    /// Genesis price of the next `Env::new` on this thread (E-L1 tests override it).
    static INIT_PRICE: std::cell::Cell<u64> = const { std::cell::Cell::new(PRICE) };
    /// G8 tests: the growth block's `l_launch` of the next `Env::new` on this thread.
    static L_LAUNCH: std::cell::Cell<u16> = const { std::cell::Cell::new(1_000) };
    /// R2 tier tests: `(engine IMR, MMR, liquidation fee, min_nonzero_mm_req)` of the next
    /// `Env::new` on this thread (default: the 10x market of the module doc); the IM floor is
    /// twice the MM floor.
    /// R2-L2 tests: the collateral mint's decimals of the next `Env::new` on this thread.
    static MINT_DECIMALS: std::cell::Cell<u8> = const { std::cell::Cell::new(6) };
    static MKT: std::cell::Cell<(u64, u64, u64, u128)> = const { std::cell::Cell::new((ENGINE_IMR, MMR, LIQ_FEE, 10)) };
    /// v2.2 F1 tests: `max_abs_funding_e9_per_slot` of the next `Env::new` on this thread.
    static FUNDING_E9: std::cell::Cell<u64> = const { std::cell::Cell::new(1) };
}

#[allow(dead_code)]
pub fn cu_rec(data: &[u8], cu: u64) {
    if let Ok(path) = std::env::var("CU_LOG") {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
            let _ = f.write_all(format!("CUREC {} {}\n", data.first().copied().unwrap_or(255), cu).as_bytes());
        }
    }
}

fn code(e: PercolatorError) -> String {
    format!("Custom({})", e as u32)
}

thread_local! {
    /// v2.2 F1 differential tests: the wrapper binary of the next `Env::new` on this thread
    /// (None = the usual `GROWTH_WRAPPER_SO` / `target/deploy` choice).
    static PROG_SO: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

fn program_path() -> PathBuf {
    if let Some(p) = PROG_SO.with(|p| p.borrow().clone()) {
        return p;
    }
    if let Some(p) = std::env::var_os("GROWTH_WRAPPER_SO") {
        return PathBuf::from(p);
    }
    let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.push("target/deploy/percolator_prog.so");
    assert!(path.exists(), "BPF not found at {path:?}; run cargo build-sbf --features devnet");
    path
}

fn matcher_program_path() -> PathBuf {
    let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.pop();
    path.push("percolator-match/target/deploy/percolator_match.so");
    assert!(path.exists(), "matcher BPF not found at {path:?}");
    path
}

fn spl_token_program_path() -> PathBuf {
    let cargo_home = std::env::var_os("CARGO_HOME").map(PathBuf::from).unwrap_or_else(|| {
        let mut home = PathBuf::from(std::env::var_os("HOME").expect("HOME"));
        home.push(".cargo");
        home
    });
    let registry_src = cargo_home.join("registry/src");
    for registry in std::fs::read_dir(&registry_src).expect("registry/src") {
        let registry = registry.expect("registry entry").path();
        let candidate = registry.join("litesvm-0.1.0/src/spl/programs/spl_token-3.5.0.so");
        if candidate.exists() {
            return candidate;
        }
    }
    panic!("could not find LiteSVM SPL Token BPF under {registry_src:?}");
}

fn canonical_vault_ata(vault_authority: &Pubkey, mint: &Pubkey) -> Pubkey {
    let ata_program: Pubkey = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL".parse().unwrap();
    Pubkey::find_program_address(
        &[vault_authority.as_ref(), spl_token::ID.as_ref(), mint.as_ref()],
        &ata_program,
    )
    .0
}

fn make_mint_data() -> Vec<u8> {
    let mut data = vec![0u8; Mint::LEN];
    Mint::pack(
        Mint {
            mint_authority: COption::None,
            supply: 0,
            decimals: MINT_DECIMALS.with(|d| d.get()),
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

fn seeded_keypair(tag: u8) -> Keypair {
    solana_sdk::signer::keypair::keypair_from_seed(&[tag; 32]).unwrap()
}

fn assert_err(r: &Result<u64, String>, code: &str, what: &str) {
    match r {
        Err(e) => assert!(e.contains(code), "{what}: expected {code}, got {e}"),
        Ok(_) => panic!("{what}: expected {code}, got Ok"),
    }
}

fn matcher_delegate_key(
    program_id: &Pubkey,
    market: &Pubkey,
    maker: &Pubkey,
    maker_owner: &Pubkey,
    matcher_program: &Pubkey,
    matcher_context: &Pubkey,
) -> Pubkey {
    Pubkey::find_program_address(
        &[
            b"matcher",
            market.as_ref(),
            maker.as_ref(),
            maker_owner.as_ref(),
            matcher_program.as_ref(),
            matcher_context.as_ref(),
        ],
        program_id,
    )
    .0
}

#[derive(Clone, Copy)]
struct Cfg {
    slots: usize,
    phase4: Option<InitMarketPhase4>,
    r_gap: u16,
}

fn phase4(band_bps: u16, rent_max: u32) -> InitMarketPhase4 {
    InitMarketPhase4 {
        rent_max_e9_per_slot: rent_max,
        rent_kink_bps: RENT_KINK,
        band_bps,
        band_max_epoch_slots: if band_bps != 0 { BAND_E } else { 0 },
        band_max_pin_slots: if band_bps != 0 { BAND_PMAX } else { 0 },
        band_min_leg_notional: if band_bps != 0 { BAND_MIN_LEG } else { 0 },
    }
}

fn init_market_ix(c: &Cfg) -> ProgInstruction {
    let base = ProgInstruction::InitMarket {
        max_portfolio_assets: c.slots as u16,
        h_min: 0,
        h_max: 10,
        initial_price: INIT_PRICE.with(|p| p.get()),
        min_nonzero_mm_req: MKT.with(|m| m.get().3),
        min_nonzero_im_req: 2 * MKT.with(|m| m.get().3),
        maintenance_margin_bps: MKT.with(|m| m.get().1),
        initial_margin_bps: MKT.with(|m| m.get().0),
        max_trading_fee_bps: 10_000,
        trade_fee_base_bps: 0,
        liquidation_fee_bps: MKT.with(|m| m.get().2),
        liquidation_fee_cap: 1_000_000_000_000_000,
        min_liquidation_abs: 0,
        max_price_move_bps_per_slot: 4,
        max_accrual_dt_slots: 1,
        max_abs_funding_e9_per_slot: FUNDING_E9.with(|f| f.get()),
        min_funding_lifetime_slots: 1,
        max_account_b_settlement_chunks: 1,
        max_bankrupt_close_chunks: 1,
        // Long freshness horizon so winners' claims stay backed through the long tests.
        max_bankrupt_close_lifetime_slots: 1_000_000,
        maintenance_fee_per_slot: 0,
    };
    match c.phase4 {
        None => ProgInstruction::InitMarketV19 {
            market: Box::new(base),
            growth_r_gap_bps: c.r_gap,
            growth_l_launch_x100: L_LAUNCH.with(|l| l.get()),
        },
        Some(p) => ProgInstruction::InitMarketV22 {
            market: Box::new(base),
            growth_r_gap_bps: c.r_gap,
            growth_l_launch_x100: L_LAUNCH.with(|l| l.get()),
            lot_exp: 0,
            phase4: p,
        },
    }
}

struct Lp {
    #[allow(dead_code)]
    owner: Keypair,
    account: Pubkey,
    ctx: Pubkey,
    delegate: Pubkey,
}

thread_local! {
    /// v2.2 lev build: the slot `Env::try_new` starts at (1 = the historical default, no warp).
    static LEV_START_SLOT: std::cell::Cell<u64> = const { std::cell::Cell::new(1) };
}

struct Env {
    svm: LiteSVM,
    program_id: Pubkey,
    payer: Keypair,
    admin: Keypair,
    market: Pubkey,
    mint: Pubkey,
    vault: Pubkey,
    matcher_program: Pubkey,
    portfolio_account_len: usize,
    next_key: u8,
    slot: u64,
    upgrade_authority: Keypair,
    program_data: Pubkey,
    /// The engine IMR this market was created with (`MKT`).
    engine_imr: u64,
}

impl Env {
    fn try_new(cfg: Cfg) -> Result<Self, String> {
        let mut svm = LiteSVM::new();
        // v2.2 lev build: an opt-in start slot (age tests need a clock far past T0); the default
        // (1) leaves every other test exactly as before (no warp).
        let start_slot = LEV_START_SLOT.with(|c| c.get());
        if start_slot != 1 {
            svm.warp_to_slot(start_slot);
        }
        let program_id = percolator_prog::id();
        svm.add_program(program_id, &std::fs::read(program_path()).expect("read wrapper BPF"));
        svm.add_program(spl_token::ID, &std::fs::read(spl_token_program_path()).unwrap());
        let matcher_program = Pubkey::new_from_array([0xF0; 32]);
        svm.add_program(matcher_program, &std::fs::read(matcher_program_path()).unwrap());
        let payer = seeded_keypair(1);
        let admin = seeded_keypair(2);
        // D26: InitMarket requires the market account's signature, so the market is a seeded keypair.
        let market_kp = seeded_keypair(0x11);
        let market = market_kp.pubkey();
        let mint = Pubkey::new_from_array([0x12; 32]);
        let vault_authority =
            Pubkey::find_program_address(&[b"vault", market.as_ref()], &program_id).0;
        let vault = canonical_vault_ata(&vault_authority, &mint);
        svm.airdrop(&payer.pubkey(), 100_000_000_000).unwrap();
        svm.airdrop(&admin.pubkey(), 1_000_000_000).unwrap();
        let acct = |data: Vec<u8>, owner: Pubkey| Account {
            lamports: 1_000_000_000,
            data,
            owner,
            executable: false,
            rent_epoch: 0,
        };
        svm.set_account(mint, acct(make_mint_data(), spl_token::ID)).unwrap();
        svm.set_account(vault, acct(make_token_data(mint, vault_authority, 0), spl_token::ID))
            .unwrap();
        svm.set_account(
            market,
            acct(vec![0u8; state::market_account_len_for_capacity(cfg.slots).unwrap()], program_id),
        )
        .unwrap();
        let mut env = Self {
            svm,
            program_id,
            payer,
            admin,
            market,
            mint,
            vault,
            matcher_program,
            portfolio_account_len: state::portfolio_account_len_for_market_slots(cfg.slots)
                .unwrap(),
            next_key: 0x40,
            slot: start_slot,
            engine_imr: MKT.with(|m| m.get().0),
            upgrade_authority: seeded_keypair(3),
            program_data: Pubkey::find_program_address(
                &[program_id.as_ref()],
                &solana_sdk::bpf_loader_upgradeable::id(),
            )
            .0,
        };
        // ProgramData mock for the tag-93 upgrade-authority gate (as tests/growth_v19.rs).
        {
            let ua = env.upgrade_authority.pubkey();
            env.svm.airdrop(&ua, 1_000_000_000).unwrap();
            let mut pd = vec![0u8; 45];
            pd[0..4].copy_from_slice(&3u32.to_le_bytes());
            pd[12] = 1;
            pd[13..45].copy_from_slice(ua.as_ref());
            let pdk = env.program_data;
            env.svm
                .set_account(
                    pdk,
                    Account {
                        lamports: 1_000_000_000,
                        data: pd,
                        owner: solana_sdk::bpf_loader_upgradeable::id(),
                        executable: false,
                        rent_epoch: 0,
                    },
                )
                .unwrap();
        }
        let admin = env.admin.insecure_clone();
        env.send(
            init_market_ix(&cfg),
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(market, true),
                AccountMeta::new_readonly(mint, false),
            ],
            &[&admin, &market_kp],
        )?;
        Ok(env)
    }

    fn new(cfg: Cfg) -> Self {
        Self::try_new(cfg).expect("init market")
    }

    /// An AuthMark asset so tests can push the price.
    fn auth_mark(&mut self) {
        let admin = self.admin.insecure_clone();
        let seq = self.oracle_seq() + 1;
        let m = self.market;
        self.send(
            ProgInstruction::ConfigureAuthMark {
                market_id: 1,
                asset_index: 0,
                now_slot: self.slot,
                initial_mark_e6: PRICE,
                observation_sequence: seq,
            },
            vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(m, false)],
            &[&admin],
        )
        .expect("configure auth mark");
    }

    fn oracle_seq(&self) -> u64 {
        let data = self.svm.get_account(&self.market).unwrap().data;
        state::read_asset_control_sequences(&data, 0).unwrap().oracle_observation
    }

    fn push(&mut self, mark_e6: u64) {
        let admin = self.admin.insecure_clone();
        let seq = self.oracle_seq() + 1;
        let (m, slot) = (self.market, self.slot);
        self.send(
            ProgInstruction::PushAuthMark {
                market_id: 1,
                asset_index: 0,
                now_slot: slot,
                mark_e6,
                observation_sequence: seq,
            },
            vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(m, false)],
            &[&admin],
        )
        .expect("push auth mark");
    }

    fn key(&mut self) -> Pubkey {
        self.next_key = self.next_key.wrapping_add(1);
        assert!(self.next_key < 0xF0);
        Pubkey::new_from_array([self.next_key; 32])
    }

    fn signer(&mut self) -> Keypair {
        self.next_key = self.next_key.wrapping_add(1);
        assert!(self.next_key < 0xF0);
        seeded_keypair(self.next_key)
    }

    fn send(
        &mut self,
        ix: ProgInstruction,
        accounts: Vec<AccountMeta>,
        signers: &[&Keypair],
    ) -> Result<u64, String> {
        let instruction = Instruction { program_id: self.program_id, accounts, data: ix.encode() };
        let __d = instruction.data.clone();
        let mut all = vec![&self.payer];
        all.extend_from_slice(signers);
        self.svm.expire_blockhash();
        let tx = Transaction::new_signed_with_payer(
            &[
                ComputeBudgetInstruction::request_heap_frame(128 * 1024),
                ComputeBudgetInstruction::set_compute_unit_limit(1_400_000),
                instruction,
            ],
            Some(&self.payer.pubkey()),
            &all,
            self.svm.latest_blockhash(),
        );
        match self.svm.send_transaction(tx) {
            Ok(m) => {
                LAST_LOGS.with(|l| *l.borrow_mut() = m.logs.clone());
                cu_rec(&__d, m.compute_units_consumed);
                Ok(m.compute_units_consumed)
            }
            Err(e) => {
                LAST_LOGS.with(|l| *l.borrow_mut() = e.meta.logs.clone());
                Err(format!("{e:?}"))
            }
        }
    }

    /// v2.2 fill events the wrapper emitted in the last transaction (frame-attributed).
    fn events(&self) -> Vec<fill_events::Event> {
        fill_events::wrapper_events(&LAST_LOGS.with(|l| l.borrow().clone()), &self.program_id)
    }

    fn portfolio(&mut self, owner: &Keypair, deposit: u128) -> Pubkey {
        // D26: InitPortfolio requires the portfolio account's signature (seeded keypair).
        let portfolio_kp = self.signer();
        let portfolio = portfolio_kp.pubkey();
        if self.svm.get_balance(&owner.pubkey()).unwrap_or(0) == 0 {
            self.svm.airdrop(&owner.pubkey(), 1_000_000_000).unwrap();
        }
        self.svm
            .set_account(
                portfolio,
                Account {
                    lamports: 1_000_000_000,
                    data: vec![0u8; self.portfolio_account_len],
                    owner: self.program_id,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        let m = self.market;
        self.send(
            ProgInstruction::InitPortfolio,
            vec![
                AccountMeta::new(owner.pubkey(), true),
                AccountMeta::new(m, false),
                AccountMeta::new(portfolio, true),
            ],
            &[owner, &portfolio_kp],
        )
        .expect("init portfolio");
        if deposit > 0 {
            let source = self.key();
            let mint = self.mint;
            self.svm
                .set_account(
                    source,
                    Account {
                        lamports: 1_000_000_000,
                        data: make_token_data(mint, owner.pubkey(), deposit as u64),
                        owner: spl_token::ID,
                        executable: false,
                        rent_epoch: 0,
                    },
                )
                .unwrap();
            let (portfolio_id, expected_sequence, _) = self.identity(portfolio);
            let (m, v) = (self.market, self.vault);
            self.send(
                ProgInstruction::Deposit { portfolio_id, expected_sequence, amount: deposit },
                vec![
                    AccountMeta::new(owner.pubkey(), true),
                    AccountMeta::new(m, false),
                    AccountMeta::new(portfolio, false),
                    AccountMeta::new(source, false),
                    AccountMeta::new(v, false),
                    AccountMeta::new_readonly(spl_token::ID, false),
                ],
                &[owner],
            )
            .expect("deposit");
        }
        portfolio
    }

    fn trader(&mut self, deposit: u128) -> (Keypair, Pubkey) {
        let k = self.signer();
        let p = self.portfolio(&k, deposit);
        (k, p)
    }

    fn identity(&self, portfolio: Pubkey) -> (u64, u64, u64) {
        let data = self.svm.get_account(&portfolio).unwrap().data;
        (
            state::read_portfolio_id(&data).unwrap(),
            state::read_portfolio_matcher_sequence(&data).unwrap(),
            state::read_portfolio_position_epoch(&data).unwrap(),
        )
    }

    fn market_id(&self) -> u64 {
        state::read_market_trade_preflight(&self.svm.get_account(&self.market).unwrap().data, 0)
            .unwrap()
            .3
    }

    /// port135 (upstream 0c5d4f4f): a forced close against the vault LP (tag 118 sweep, tag 119
    /// eviction) happens outside the LP's matcher, so a NON-position-synced matcher capability
    /// (this file's test matcher) is invalidated. Assert that, then have the LP owner re-sign
    /// tag 68 (fresh, sequence-bound consent), as a real LP would.
    fn reauth_lp_matcher(&mut self, lp: &Lp) {
        let cfg = state::read_portfolio_matcher_config(&self.svm.get_account(&lp.account).unwrap().data).unwrap();
        assert_eq!(cfg.enabled(), 0, "port135: the out-of-matcher forced close invalidated the LP's matcher capability");
        assert_eq!(
            state::read_portfolio_matcher_expiry(&self.svm.get_account(&lp.account).unwrap().data).unwrap(),
            0,
            "port135 (0b838425): the invalidation clears the expiry"
        );
        let (portfolio_id, expected_sequence, _) = self.identity(lp.account);
        let asset_generation_frontier = state::read_market_asset_generation_frontier(
            &self.svm.get_account(&self.market).unwrap().data,
        )
        .unwrap();
        let (m, mp) = (self.market, self.matcher_program);
        let owner = lp.owner.insecure_clone();
        self.send(
            ProgInstruction::SetMatcherConfig {
                portfolio_id,
                expected_sequence,
                asset_generation_frontier,
                enabled: 1,
                trade_fee_cap_bps: 10_000,
                expiry_slot: u64::MAX,
            },
            vec![
                AccountMeta::new(owner.pubkey(), true),
                AccountMeta::new_readonly(m, false),
                AccountMeta::new(lp.account, false),
                AccountMeta::new_readonly(mp, false),
                AccountMeta::new_readonly(lp.ctx, false),
                AccountMeta::new_readonly(lp.delegate, false),
            ],
            &[&owner],
        )
        .expect("port135: LP owner re-authorizes its matcher");
    }

    /// LP with a passive kind-0 unlimited matcher, bound as asset 0's vault LP (state poke,
    /// as `tests/growth_v19.rs::bind_vault_lp_poke`).
    fn lp(&mut self, deposit: u128) -> Lp {
        let owner = self.signer();
        let account = self.portfolio(&owner, deposit);
        let ctx = self.key();
        let delegate = matcher_delegate_key(
            &self.program_id,
            &self.market,
            &account,
            &owner.pubkey(),
            &self.matcher_program,
            &ctx,
        );
        self.svm
            .set_account(
                delegate,
                Account {
                    lamports: 1_000_000_000,
                    data: vec![],
                    owner: Pubkey::default(),
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        let mp = self.matcher_program;
        self.svm
            .set_account(
                ctx,
                Account {
                    lamports: 1_000_000_000,
                    data: vec![0u8; MATCHER_CONTEXT_LEN],
                    owner: mp,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        let (portfolio_id, expected_sequence, _) = self.identity(account);
        let asset_generation_frontier = state::read_market_asset_generation_frontier(
            &self.svm.get_account(&self.market).unwrap().data,
        )
        .unwrap();
        let m = self.market;
        self.send(
            ProgInstruction::SetMatcherConfig {
                portfolio_id,
                expected_sequence,
                asset_generation_frontier,
                enabled: 1,
                trade_fee_cap_bps: 10_000,
                expiry_slot: u64::MAX,
            },
            vec![
                AccountMeta::new(owner.pubkey(), true),
                AccountMeta::new_readonly(m, false),
                AccountMeta::new(account, false),
                AccountMeta::new_readonly(mp, false),
                AccountMeta::new_readonly(ctx, false),
                AccountMeta::new_readonly(delegate, false),
            ],
            &[&owner],
        )
        .expect("set matcher config");
        self.send(
            ProgInstruction::InitMatcherCtx {
                kind: 0,
                trading_fee_bps: 0,
                base_spread_bps: 0,
                max_total_bps: 100,
                impact_k_bps: 0,
                liquidity_notional_e6: 0,
                max_fill_abs: u128::MAX,
                max_inventory_abs: 0,
                fee_to_insurance_bps: 0,
                skew_spread_mult_bps: 0,
            },
            vec![
                AccountMeta::new(owner.pubkey(), true),
                AccountMeta::new_readonly(m, false),
                AccountMeta::new(account, false),
                AccountMeta::new(ctx, false),
                AccountMeta::new_readonly(mp, false),
                AccountMeta::new_readonly(delegate, false),
            ],
            &[&owner],
        )
        .expect("init matcher ctx");
        let mut mk = self.svm.get_account(&self.market).unwrap();
        let r = state::asset_growth_range(&mk.data, 0).unwrap();
        let slot0 = r.start - percolator_prog::constants::ASSET_GROWTH_OFF;
        let rec = state::AssetVaultLpV18 {
            vault_lp_portfolio: account.to_bytes(),
            flags: state::ASSET_VAULT_LP_FLAG_BOUND,
            ..Default::default()
        };
        state::asset_vault_lp_to_wrapper_bytes(
            &mut mk.data[slot0..slot0 + percolator_prog::constants::ASSET_ORACLE_WRAPPER_LEN],
            &rec,
        )
        .unwrap();
        self.svm.set_account(self.market, mk).unwrap();
        Lp { owner, account, ctx, delegate }
    }

    fn trade_cpi(&mut self, taker: &Keypair, taker_account: Pubkey, lp: &Lp, size_q: i128) -> Result<u64, String> {
        let (a_id, _, a_epoch) = self.identity(taker_account);
        let (b_id, b_seq, b_epoch) = self.identity(lp.account);
        let market_id = self.market_id();
        let (m, mp) = (self.market, self.matcher_program);
        self.send(
            ProgInstruction::TradeCpi {
                account_a_portfolio_id: a_id,
                account_a_position_epoch: a_epoch,
                account_b_portfolio_id: b_id,
                account_b_position_epoch: b_epoch,
                market_id,
                account_b_matcher_sequence: b_seq,
                asset_index: 0,
                size_q,
                fee_bps: 10_000,
                limit_price: 0,
                backing_fee_cap_bps: 10_000,
            },
            vec![
                AccountMeta::new(taker.pubkey(), true),
                AccountMeta::new(m, false),
                AccountMeta::new(taker_account, false),
                AccountMeta::new(lp.account, false),
                AccountMeta::new_readonly(mp, false),
                AccountMeta::new(lp.ctx, false),
                AccountMeta::new_readonly(lp.delegate, false),
            ],
            &[taker],
        )
    }

    /// Advance `n` slots (warp) without any transaction.
    fn warp(&mut self, n: u64) {
        self.slot += n;
        self.svm.warp_to_slot(self.slot);
    }

    /// One permissionless crank of `portfolio` at the current slot.
    /// GH#552: the owner-signed exit (tag 44) -- the close the app actually sends.
    fn rebalance_reduce(
        &mut self,
        owner: &Keypair,
        portfolio: Pubkey,
        reduce_q: u128,
    ) -> Result<u64, String> {
        let data = self.svm.get_account(&portfolio).unwrap().data;
        let portfolio_id = state::read_portfolio_id(&data).unwrap();
        let position_epoch = state::read_portfolio_position_epoch(&data).unwrap();
        let m = self.market;
        self.send(
            ProgInstruction::RebalanceReduce {
                portfolio_id,
                position_epoch,
                asset_index: 0,
                reduce_q,
            },
            vec![
                AccountMeta::new(owner.pubkey(), true),
                AccountMeta::new(m, false),
                AccountMeta::new(portfolio, false),
            ],
            &[owner],
        )
    }

    fn crank(&mut self, portfolio: Pubkey) -> Result<u64, String> {
        let (payer, m, slot) = (self.payer.pubkey(), self.market, self.slot);
        self.send(
            ProgInstruction::PermissionlessCrank {
                now_slot: slot,
                observations: vec![CrankObservationHint { asset_index: 0, oracle_accounts: 0 }],
            },
            vec![
                AccountMeta::new(payer, true),
                AccountMeta::new(m, false),
                AccountMeta::new(portfolio, false),
            ],
            &[],
        )
    }

    /// A keeper crank: repeat until the asset clock reaches the wall clock (the bounded
    /// catch-up returns early while it lags) and the portfolio has been refreshed. An
    /// already-current portfolio answers NonProgress, which is not a failure here.
    fn crank_current(&mut self, portfolio: Pubkey) {
        for _ in 0..4 {
            let r = self.crank(portfolio);
            if let Err(e) = &r {
                assert!(e.contains(&code(PercolatorError::EngineNonProgress)), "crank failed: {e}");
            }
            if self.engine_asset().slot_last >= self.slot && r.is_ok() {
                break;
            }
        }
    }

    fn settle_rent(&mut self, portfolio: Pubkey, vault_lp: Pubkey) -> Result<u64, String> {
        let (payer, m, slot) = (self.payer.pubkey(), self.market, self.slot);
        self.send(
            ProgInstruction::SettleHoldingRent { asset_index: 0, now_slot: slot },
            vec![
                AccountMeta::new(payer, true),
                AccountMeta::new(m, false),
                AccountMeta::new(portfolio, false),
                AccountMeta::new(vault_lp, false),
            ],
            &[],
        )
    }

    /// Tag 93 with the growth dial trailer (8-byte form when `util != 0`), signed by the UA.
    fn set_growth_dials(&mut self, lambda_bps: u32, kink_bps: u16, util: u16) -> Result<u64, String> {
        let ua = self.upgrade_authority.insecure_clone();
        let (pd, market) = (self.program_data, self.market);
        self.send(
            ProgInstruction::SetAssetRiskLimitsV19 {
                limits: Box::new(ProgInstruction::SetAssetRiskLimits {
                    asset_index: 0,
                    exec_band_bps: 0,
                    lp_exposure_k_bps: 0,
                    lp_floor_atoms: 0,
                    side_oi_cap_q: 0,
                    matcher_ext_mode: 0,
                    max_requested_fee_bps: 0,
                }),
                growth_lambda_bps: lambda_bps,
                growth_kink_bps: kink_bps,
                growth_util_fee_max_bps: util,
            },
            vec![
                AccountMeta::new(ua.pubkey(), true),
                AccountMeta::new_readonly(pd, false),
                AccountMeta::new(market, false),
            ],
            &[&ua],
        )
    }

    fn engine_asset(&self) -> percolator::AssetStateV16 {
        let mut data = self.svm.get_account(&self.market).unwrap().data;
        let (_, g) = state::market_view_mut(&mut data).unwrap();
        g.markets[0].engine.asset.try_to_runtime().unwrap()
    }

    fn engine_header(&self) -> (u128, u128, u128, u64, u64, u64, u64) {
        let mut data = self.svm.get_account(&self.market).unwrap().data;
        let (_, g) = state::market_view_mut(&mut data).unwrap();
        let c = g.header.config.try_to_runtime_shape().unwrap();
        (
            g.header.vault.get(),
            g.header.c_tot.get(),
            g.header.insurance.get(),
            c.band_bps,
            c.band_max_epoch_slots,
            c.band_max_pin_slots,
            c.rent_max_e9_per_slot,
        )
    }

    fn wrapper_cfg(&self) -> state::WrapperConfigV16 {
        state::read_market(&self.svm.get_account(&self.market).unwrap().data).unwrap().0
    }

    fn growth(&self) -> state::AssetGrowthV19 {
        state::read_asset_growth(&self.svm.get_account(&self.market).unwrap().data, 0, self.engine_imr)
            .unwrap()
            .expect("growth on")
    }

    fn portfolio_state(&self, p: Pubkey) -> PortfolioAccountV16 {
        state::read_portfolio(&self.svm.get_account(&p).unwrap().data).unwrap()
    }

    fn pos(&self, p: Pubkey) -> i128 {
        self.portfolio_state(p)
            .legs
            .iter()
            .find(|l| l.active && l.asset_index == 0)
            .map(|l| match l.side {
                SideV16::Long => l.basis_pos_q.unsigned_abs() as i128,
                SideV16::Short => -(l.basis_pos_q.unsigned_abs() as i128),
            })
            .unwrap_or(0)
    }

    fn assert_conservation(&self) {
        let (v, c, i, ..) = self.engine_header();
        assert!(v >= c + i, "V >= C_tot + I violated: {v} < {c} + {i}");
    }
}

fn band_cfg() -> Cfg {
    Cfg { slots: 1, phase4: Some(phase4(BAND_BPS, RENT_MAX)), r_gap: 0 }
}

// ---------------------------------------------------------------------------
// Wire + InitMarket
// ---------------------------------------------------------------------------

#[test]
fn v22_init_market_wire_roundtrip_and_strictness() {
    let base = init_market_ix(&Cfg { slots: 1, phase4: None, r_gap: 400 });
    let ProgInstruction::InitMarketV19 { market, .. } = base.clone() else { panic!() };
    for p in [phase4(0, RENT_MAX), phase4(BAND_BPS, RENT_MAX), phase4(BAND_BPS, 0)] {
        let ix = ProgInstruction::InitMarketV22 {
            market: market.clone(),
            growth_r_gap_bps: if p.band_bps == 0 { 400 } else { 0 },
            growth_l_launch_x100: 1_000,
            lot_exp: 0,
            phase4: p,
        };
        let bytes = ix.encode();
        let legacy_len = market.encode().len();
        assert_eq!(bytes.len(), legacy_len + if p.band_bps == 0 { 10 } else { 28 });
        assert_eq!(ProgInstruction::decode(&bytes).unwrap(), ix, "roundtrip");
    }
    // The 4-byte growth-1 form is unchanged.
    assert_eq!(ProgInstruction::decode(&base.encode()).unwrap(), base);
    let legacy = market.encode();
    let mut bad = legacy.clone();
    bad.extend_from_slice(&[0, 0, 0xE8, 0x03]); // r_gap 0 without a band block: refused
    assert!(ProgInstruction::decode(&bad).is_err());
    let mut bad = legacy.clone();
    bad.extend_from_slice(&[1; 7]); // 7-byte trailer (growth + 3): refused
    assert!(ProgInstruction::decode(&bad).is_err());
    let mut bad = legacy.clone();
    bad.extend_from_slice(&[1; 15]); // growth + rent + 5 of the band block: refused
    assert!(ProgInstruction::decode(&bad).is_err());
    let tag106 = ProgInstruction::SettleHoldingRent { asset_index: 3, now_slot: 77 };
    assert_eq!(tag106.encode().len(), 11);
    assert_eq!(tag106.encode()[0], 106);
    assert_eq!(ProgInstruction::decode(&tag106.encode()).unwrap(), tag106);
}

#[test]
fn v22_init_market_writes_band_rent_and_derived_growth() {
    let env = Env::new(band_cfg());
    let (_, _, _, d, e, pmax, rent) = env.engine_header();
    assert_eq!((d, e, pmax, rent), (BAND_BPS as u64, BAND_E as u64, BAND_PMAX as u64, RENT_MAX as u64));
    let a = env.engine_asset();
    assert_eq!((a.band_epoch, a.band_anchor_price), (1, PRICE), "band armed at activation");
    let g = env.growth();
    let g_bps = percolator::band_rent::band_worst_adverse_bps(BAND_BPS as u64).unwrap();
    assert_eq!(g.r_gap_bps as u64, g_bps, "r_gap derived = G(d), not declared");
    assert_eq!(g.rent_kink_bps, RENT_KINK);
    assert_eq!(g.util_fee_max_bps, percolator_prog::growth_v19::RENT_ENTRY_FLOOR_BPS, "toll = entry floor");
    assert_eq!(env.wrapper_cfg().liquidation_cranker_fee_share_bps, 2_000, "band markets pay liquidators");
    // Negative control: a growth-1 market (no phase-4 block) keeps the v2.1 shape.
    let legacy = Env::new(Cfg { slots: 1, phase4: None, r_gap: 400 });
    let (_, _, _, d0, e0, p0, r0) = legacy.engine_header();
    assert_eq!((d0, e0, p0, r0), (0, 0, 0, 0));
    assert_eq!(legacy.engine_asset().band_epoch, 0, "I-B7: band off");
    assert_eq!(legacy.growth().util_fee_max_bps, 0, "growth-1 toll default unchanged");
    assert_eq!(legacy.wrapper_cfg().liquidation_cranker_fee_share_bps, 0);
}

#[test]
fn v22_init_market_refusals_are_named() {
    // Band too wide for MMR 500 (G(300) = 938): Band Safety Law -> 105.
    let mut c = band_cfg();
    c.phase4 = Some(phase4(300, RENT_MAX));
    assert_err(&Env::try_new(c).map(|_| 0), &code(PercolatorError::PriceBandConfigInvalid), "BSL");
    // Rent above the engine ceiling -> 106.
    let mut c = band_cfg();
    c.phase4 = Some(phase4(BAND_BPS, 10_001));
    assert_err(&Env::try_new(c).map(|_| 0), &code(PercolatorError::HoldingRentConfigInvalid), "rent max");
    // Rent kink above 100% -> 106.
    let mut c = band_cfg();
    let mut p = phase4(BAND_BPS, RENT_MAX);
    p.rent_kink_bps = 10_001;
    c.phase4 = Some(p);
    assert_err(&Env::try_new(c).map(|_| 0), &code(PercolatorError::HoldingRentConfigInvalid), "rent kink");
    // A band on a two-asset market (the law is per single-asset account) -> 105.
    let mut c = band_cfg();
    c.slots = 2;
    assert_err(&Env::try_new(c).map(|_| 0), &code(PercolatorError::PriceBandConfigInvalid), "multi-asset band");
    // Pmax < E -> 105.
    let mut c = band_cfg();
    let mut p = phase4(BAND_BPS, RENT_MAX);
    p.band_max_pin_slots = BAND_E - 1;
    c.phase4 = Some(p);
    assert_err(&Env::try_new(c).map(|_| 0), &code(PercolatorError::PriceBandConfigInvalid), "Pmax < E");
    // Positive control: the preset is accepted.
    assert!(Env::try_new(band_cfg()).is_ok());
}

#[test]
fn v22_band_market_refuses_a_maintenance_fee() {
    // The per-slot maintenance fee is unpriced by the Band Safety Law: refused at init...
    let mut env = Env::new(band_cfg());
    let admin = env.admin.insecure_clone();
    let m = env.market;
    let r = env.send(
        ProgInstruction::UpdateMaintenanceFeePerSlot { maintenance_fee_per_slot: 1 },
        vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(m, false)],
        &[&admin],
    );
    assert_err(&r, &code(PercolatorError::PriceBandConfigInvalid), "maintenance fee on a band market");
    // ...while a band-off growth market accepts it (control).
    let mut legacy = Env::new(Cfg { slots: 1, phase4: None, r_gap: 400 });
    let m = legacy.market;
    let r = legacy.send(
        ProgInstruction::UpdateMaintenanceFeePerSlot { maintenance_fee_per_slot: 1 },
        vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(m, false)],
        &[&admin],
    );
    assert!(r.is_ok(), "control: {r:?}");
}

// ---------------------------------------------------------------------------
// Band on BPF: staircase, edge pin, favourable close, re-anchor
// ---------------------------------------------------------------------------

/// Book: a long taker and a smaller short taker against the bound vault LP (the LP holds the
/// net short, as in a real crowd), price at $1.
fn band_book(env: &mut Env) -> (Lp, (Keypair, Pubkey), (Keypair, Pubkey)) {
    env.auth_mark();
    let lp = env.lp(10_000 * USD);
    let long = env.trader(1_000 * USD);
    let short = env.trader(1_000 * USD);
    env.trade_cpi(&long.0, long.1, &lp, 200 * Q).expect("open long");
    env.trade_cpi(&short.0, short.1, &lp, -100 * Q).expect("open short");
    assert_eq!(env.pos(lp.account), -100 * Q, "the LP holds the net short");
    (lp, long, short)
}

#[test]
fn v22_band_staircase_pins_at_the_edge_and_refuses_the_favourable_close() {
    let mut env = Env::new(band_cfg());
    let (lp, long, short) = band_book(&mut env);
    // Target +30%. The keeper cranks every slot but the LONG is never certified: the epoch
    // cannot advance, so the price stops at hi(A) and pins.
    let target = PRICE * 13 / 10;
    let (_, hi) = percolator::band_rent::band_bounds(PRICE, BAND_BPS as u64).unwrap();
    for _ in 0..60 {
        env.warp(1);
        env.push(target);
        env.crank(short.1).expect("crank short");
        env.crank(lp.account).expect("crank lp");
    }
    let a = env.engine_asset();
    assert!(a.effective_price <= hi, "never beyond the band: {} > {hi}", a.effective_price);
    assert!(a.band_pin_since_slot != 0, "pin clock running at the edge");
    // While pinned (target above P_last): the SHORT's close is the favourable side -> 104.
    let r = env.trade_cpi(&short.0, short.1, &lp, 50 * Q);
    assert_err(&r, &code(PercolatorError::PriceBandPinned), "favourable-side close while pinned");
    // The LONG's close is the worse side for it -> allowed. Its counterparty, the vault LP,
    // reduces its short at the same stale price (favourable to the LP, the protected party).
    env.crank(long.1).expect("crank long");
    let r = env.trade_cpi(&long.0, long.1, &lp, -50 * Q);
    assert!(r.is_ok(), "worse-side close while pinned must land: {r:?}");
    assert_eq!(env.pos(long.1), 150 * Q);
    env.assert_conservation();
}

#[test]
fn v22_band_certified_book_advances_the_anchor_and_catches_up() {
    let mut env = Env::new(band_cfg());
    let (lp, long, short) = band_book(&mut env);
    let target = PRICE * 103 / 100;
    let e0 = env.engine_asset().band_epoch;
    let mut epochs = 0;
    for _ in 0..400 {
        env.warp(1);
        env.push(target);
        for p in [long.1, short.1, lp.account] {
            // An already-current portfolio may answer NonProgress; that is not a failure.
            let _ = env.crank(p);
        }
        let a = env.engine_asset();
        epochs = a.band_epoch - e0;
        if a.effective_price == target {
            break;
        }
    }
    let a = env.engine_asset();
    assert_eq!(a.effective_price, target, "a fully certified book catches up to the target");
    assert!(epochs >= 3, "a 3% move needs >= 3 band epochs at d = 1% (saw {epochs})");
    env.assert_conservation();
}

// ---------------------------------------------------------------------------
// Rent on BPF: accrual, routing, tag 106
// ---------------------------------------------------------------------------

#[test]
fn v22_rent_accrues_above_the_kink_routes_to_the_vault_lp_and_tag_106_settles() {
    let mut env = Env::new(band_cfg());
    env.auth_mark();
    let lp = env.lp(1_000 * USD);
    // A crowd long at u = 80% of N_cap (1,000 units at lambda 1x), above the 50% kink.
    let taker = env.trader(1_000 * USD);
    env.trade_cpi(&taker.0, taker.1, &lp, 800 * Q).expect("crowd open");
    let g = env.growth();
    assert!(g.rent_n_cap_q > 0, "the fill measured the LP's N_cap for rent");
    let cap0 = env.portfolio_state(taker.1).capital;
    for _ in 0..100 {
        env.warp(1);
        env.push(PRICE);
        env.crank_current(taker.1);
    }
    let a = env.engine_asset();
    assert!(a.rent_index_long_num > 0, "the crowd side pays rent above the kink");
    assert_eq!(a.rent_index_short_num, 0, "the empty short side pays nothing");
    let paid = cap0 - env.portfolio_state(taker.1).capital;
    assert!(paid > 0, "rent charged to the taker");
    let unrouted = env.engine_asset().rent_unrouted_atoms;
    assert_eq!(unrouted, paid, "every charged atom is an LP claim until routed");
    env.assert_conservation();
    // Tag 106 against a portfolio that is NOT the bound vault LP: refused.
    let r = env.settle_rent(taker.1, taker.1);
    assert_err(&r, &code(PercolatorError::VaultLpNotBound), "tag 106 requires the bound vault LP");
    // Tag 106 routes the claim to the vault LP (and settles the taker's newest rent).
    let lp_cap0 = env.portfolio_state(lp.account).capital;
    let taker_cap1 = env.portfolio_state(taker.1).capital;
    env.warp(1);
    env.push(PRICE);
    env.settle_rent(taker.1, lp.account).expect("tag 106");
    let newest = taker_cap1 - env.portfolio_state(taker.1).capital;
    let lp_gain = env.portfolio_state(lp.account).capital - lp_cap0;
    assert_eq!(lp_gain, unrouted + newest, "the vault LP receives every unrouted atom");
    // v2.2 fill events: the MOVE event states exactly the atoms routed to the vault LP.
    assert_eq!(
        env.events(),
        vec![fill_events::Event::Move {
            ix_tag: 106,
            market: env.market,
            sub: 3,
            asset_index: 0,
            a: lp_gain as u64,
            b: 0,
            c: 0,
        }]
    );
    assert_eq!(env.engine_asset().rent_unrouted_atoms, 0);
    env.assert_conservation();
}

#[test]
fn v22_rent_is_zero_at_or_below_the_kink_and_off_without_rent() {
    // Below the kink: u = 40% -> rate 0.
    let mut env = Env::new(band_cfg());
    env.auth_mark();
    let lp = env.lp(1_000 * USD);
    let taker = env.trader(1_000 * USD);
    env.trade_cpi(&taker.0, taker.1, &lp, 400 * Q).expect("open below kink");
    for _ in 0..20 {
        env.warp(1);
        env.push(PRICE);
        env.crank_current(taker.1);
    }
    assert_eq!(env.engine_asset().rent_index_long_num, 0, "I-R1: 0 at u <= kink");
    // Rent off (rent max 0): the same crowd at u = 80% pays nothing.
    let mut c = band_cfg();
    c.phase4 = Some(phase4(BAND_BPS, 0));
    let mut env = Env::new(c);
    env.auth_mark();
    let lp = env.lp(1_000 * USD);
    let taker = env.trader(1_000 * USD);
    env.trade_cpi(&taker.0, taker.1, &lp, 800 * Q).expect("crowd open");
    for _ in 0..20 {
        env.warp(1);
        env.push(PRICE);
        env.crank_current(taker.1);
    }
    assert_eq!(env.engine_asset().rent_index_long_num, 0, "no rent ceiling, no rent");
}

// ---------------------------------------------------------------------------
// growth-v19 interaction: the leverage ceiling, lambda, alpha and toll dials vs the band
// ---------------------------------------------------------------------------

#[test]
fn v22_growth_dials_unlock_only_on_a_band_market() {
    use percolator_prog::growth_v19 as gv;
    // Band market (MMR 500, G(100) = 304): lambda may exceed 1x (up to band_lambda_max, capped
    // at MAX_LAMBDA_BPS), kink up to 100%, toll down to 0.
    let mut env = Env::new(band_cfg());
    assert!(env.set_growth_dials(50_000, 9_000, 0).is_ok(), "band: lambda 5x, kink 90%");
    assert_eq!(env.growth().lambda_bps, 50_000);
    assert!(env.set_growth_dials(50_000, 9_000, 1).is_ok(), "band: toll down to 1 bps");
    assert_eq!(env.growth().util_fee_max_bps, 1);
    // Off-band growth market (v2.1 growth-1): tighten-only, lambda <= 1x, toll >= 500 bps.
    let mut legacy = Env::new(Cfg { slots: 1, phase4: None, r_gap: 400 });
    assert_err(&legacy.set_growth_dials(50_000, 5_000, 0), &code(PercolatorError::GrowthInvalidConfig), "off-band lambda > 1x");
    assert_err(&legacy.set_growth_dials(10_000, 9_000, 0), &code(PercolatorError::GrowthInvalidConfig), "off-band kink > 50%");
    assert_err(&legacy.set_growth_dials(10_000, 5_000, 100), &code(PercolatorError::GrowthInvalidConfig), "off-band toll < 500");
    assert!(legacy.set_growth_dials(10_000, 5_000, 0).is_ok(), "control: the growth-1 box");
    // Rent-only market (no band): toll down to the 25 bps entry floor, never below.
    let mut c = band_cfg();
    c.phase4 = Some(phase4(0, RENT_MAX));
    c.r_gap = 400;
    let mut rent_only = Env::new(c);
    assert!(rent_only.set_growth_dials(10_000, 5_000, gv::RENT_ENTRY_FLOOR_BPS).is_ok());
    assert_err(&rent_only.set_growth_dials(10_000, 5_000, gv::RENT_ENTRY_FLOOR_BPS - 1), &code(PercolatorError::GrowthInvalidConfig), "rent market toll < floor");
    assert_err(&rent_only.set_growth_dials(20_000, 5_000, 0), &code(PercolatorError::GrowthInvalidConfig), "no band, no lambda > 1x");
}

#[test]
fn v22_growth_pure_band_gates() {
    use percolator_prog::growth_v19 as gv;
    // Graduation: band AND an on-chain depth tier (item 4 supplies the tier; 0 until then).
    assert!(!gv::graduation_allowed(0, 0) && !gv::graduation_allowed(130, 0) && !gv::graduation_allowed(0, 2));
    assert!(gv::graduation_allowed(130, 1));
    // r_gap derived = G(d).
    assert_eq!(gv::band_r_gap_bps(130), Some(397));
    assert_eq!(gv::band_r_gap_bps(0), None);
    // lambda ceiling: floor(1e4 * 9_500 / (MMR + G)), capped.
    assert_eq!(gv::band_lambda_max_bps(1_000, 938), Some(10_000 * 9_500 / 1_938));
    assert_eq!(gv::band_lambda_max_bps(500, 397), Some(gv::MAX_LAMBDA_BPS), "capped at 10x");
    assert!(gv::growth_dials_ok_for(Some((1_000, 938)), 49_019, 10_000));
    assert!(!gv::growth_dials_ok_for(Some((1_000, 938)), 49_020, 10_000), "above band_lambda_max");
    assert!(!gv::growth_dials_ok_for(None, 10_001, 0), "off-band box unchanged");
    // alpha: 50% off-band, 70% on a band market ONCE F3 IS PROVEN (round 3, GAP-8); until then
    // 50% on every market.
    assert_eq!(gv::alloc_alpha_max_bps(false), 5_000);
    assert_eq!(gv::alloc_alpha_max_bps_for(true, true), 7_000);
    assert_eq!(gv::alloc_alpha_max_bps_for(false, true), 5_000);
    assert_eq!(gv::alloc_alpha_max_bps(true), if gv::F3_PROVEN { 7_000 } else { 5_000 });
    // I-1: c_launch never below $1,000.
    assert_eq!(gv::c_launch_atoms_for(1), gv::MIN_C_LAUNCH_ATOMS);
    assert_eq!(gv::c_launch_atoms_for(5 * gv::MIN_C_LAUNCH_ATOMS), 5 * gv::MIN_C_LAUNCH_ATOMS);
    // The toll in force: stored, else 25 bps on a rent market, else the growth-1 500 bps.
    assert_eq!(gv::util_fee_max_effective_bps_for(0, true), gv::RENT_ENTRY_FLOOR_BPS);
    assert_eq!(gv::util_fee_max_effective_bps_for(0, false), gv::GROWTH_UTIL_FEE_DEFAULT_BPS);
    assert_eq!(gv::util_fee_max_effective_bps_for(77, true), 77);
}

#[test]
fn v22_rent_rate_kink_cap_monotone_exhaustive() {
    use percolator_prog::growth_v19::rent_rate_e9;
    // I-R1 on a small exhaustive domain (the Kani twin bounds the same function).
    for n in [1u128, 7, 100, 1_000] {
        for kink in [0u16, 1, 5_000, 9_999, 10_000] {
            for max in [0u64, 1, 23, 10_000] {
                let mut prev = 0u64;
                for users in 0..=(2 * n) {
                    let r = rent_rate_e9(users, n, kink, max).unwrap();
                    assert!(r <= max);
                    assert!(r >= prev, "monotone in users");
                    if users * 10_000 <= kink as u128 * n {
                        assert_eq!(r, 0, "zero at or below the kink");
                    }
                    if users >= n && users * 10_000 > kink as u128 * n {
                        assert_eq!(r, max, "max at u >= 1");
                    }
                    prev = r;
                }
            }
        }
    }
    assert_eq!(rent_rate_e9(5, 0, 5_000, 23), None, "no capacity measured -> no rate");
    assert_eq!(rent_rate_e9(5, 10, 10_001, 23), None, "kink above 100%");
}

// ===========================================================================
// SENTINEL adversarial additions (review of PR #533). Tests named sec_*.
// ===========================================================================

impl Env {
    /// AUD-S1-4: tag 106 accrues at most one capped segment (`max_accrual_dt_slots`) per call, so
    /// after a gap it is repeated until the asset is caught up (the keeper's catch-up sequence).
    fn settle_rent_caught_up(&mut self, portfolio: Pubkey, vault_lp: Pubkey) {
        for _ in 0..64 {
            self.settle_rent(portfolio, vault_lp).expect("tag 106 (catch-up)");
            if self.engine_asset().slot_last >= self.slot {
                return;
            }
        }
        panic!("tag 106 catch-up did not converge: slot_last {} clock {} env.slot {}", self.engine_asset().slot_last, self.clock_slot(), self.slot);
    }

    fn settle_rent_at(&mut self, portfolio: Pubkey, vault_lp: Pubkey, now_slot: u64) -> Result<u64, String> {
        let (payer, m) = (self.payer.pubkey(), self.market);
        self.send(
            ProgInstruction::SettleHoldingRent { asset_index: 0, now_slot },
            vec![
                AccountMeta::new(payer, true),
                AccountMeta::new(m, false),
                AccountMeta::new(portfolio, false),
                AccountMeta::new(vault_lp, false),
            ],
            &[],
        )
    }
    fn total_capital(&self, ps: &[Pubkey]) -> u128 {
        ps.iter().map(|p| self.portfolio_state(*p).capital).sum()
    }
}

#[test]
fn sec_tag106_cannot_be_spoofed_double_charged_or_redirected() {
    let mut env = Env::new(band_cfg());
    env.auth_mark();
    let lp = env.lp(1_000 * USD);
    let taker = env.trader(1_000 * USD);
    let attacker = env.trader(1_000 * USD);
    env.trade_cpi(&taker.0, taker.1, &lp, 800 * Q).expect("crowd open");
    for _ in 0..100 {
        env.warp(1);
        env.push(PRICE);
        env.crank_current(taker.1);
    }
    // (a) redirect: the attacker's own portfolio as the "vault LP" is refused; nothing moves.
    let before = (env.engine_asset(), env.total_capital(&[taker.1, lp.account, attacker.1]));
    let r = env.settle_rent(taker.1, attacker.1);
    assert_err(&r, &code(PercolatorError::VaultLpNotBound), "redirect to attacker portfolio");
    let r = env.settle_rent(attacker.1, attacker.1);
    assert_err(&r, &code(PercolatorError::VaultLpNotBound), "attacker settles itself as LP");
    assert_eq!(before.0.rent_unrouted_atoms, env.engine_asset().rent_unrouted_atoms);
    assert_eq!(before.1, env.total_capital(&[taker.1, lp.account, attacker.1]));
    let attacker_cap = env.portfolio_state(attacker.1).capital;

    // (b) now_slot spoof: the program takes the slot from Clock, never from the argument.
    env.warp(3);
    env.push(PRICE);
    for spoof in [u64::MAX, 0, env.slot + 1_000_000] {
        let _ = env.settle_rent_at(taker.1, lp.account, spoof);
        let a = env.engine_asset();
        assert!(a.slot_last <= env.slot, "asset clock ran ahead of Clock: {} > {}", a.slot_last, env.slot);
        env.assert_conservation();
    }
    let honest_slot_last = env.engine_asset().slot_last;
    assert!(honest_slot_last <= env.slot);

    // (c) double charge: once caught up, a second tag 106 in the same slot charges nothing more.
    // AUD-S1-4: a 2-slot gap is two capped segments (max_accrual_dt_slots = 1); both are
    // rent-bearing, so the catch-up takes two calls (before the fix the second slot was accrued
    // rent-free inside the first call, which is what this step used to rely on).
    env.warp(2);
    env.push(PRICE);
    env.settle_rent_caught_up(taker.1, lp.account);
    let cap1 = env.portfolio_state(taker.1).capital;
    let idx1 = env.engine_asset().rent_index_long_num;
    let r2 = env.settle_rent(taker.1, lp.account);
    let cap2 = env.portfolio_state(taker.1).capital;
    eprintln!("SEC tag106 second call same slot: {r2:?}, taker capital {cap1} -> {cap2}, idx {idx1}");
    assert_eq!(cap1, cap2, "double charge in one slot");
    assert_eq!(idx1, env.engine_asset().rent_index_long_num);

    // (d) settling the SAME elapsed time in many small calls == one call (no rounding drift in the
    // charged total beyond the carried sub-atom): compare against rent_due math.
    let cap_before = env.portfolio_state(taker.1).capital;
    let idx_before = env.engine_asset().rent_index_long_num;
    for _ in 0..10 {
        env.warp(1);
        env.push(PRICE);
        env.settle_rent(taker.1, lp.account).expect("tag 106");
    }
    let charged = cap_before - env.portfolio_state(taker.1).capital;
    let idx_after = env.engine_asset().rent_index_long_num;
    let q = 800 * POS_SCALE / 10;
    let one_shot = percolator::band_rent::rent_due_atoms(q, idx_after, idx_before).unwrap();
    eprintln!("SEC rent 10 settles charged {charged}, one-shot floor {one_shot}");
    assert!(charged <= one_shot + 1 && charged + 1 >= one_shot, "split settles drift: {charged} vs {one_shot}");
    // a third party never gains or loses: the attacker's capital is untouched throughout
    assert_eq!(attacker_cap, env.portfolio_state(attacker.1).capital);
    env.assert_conservation();
}

/// AUD-S1-4 (fix-all 2026-10-18): after a gap longer than `max_accrual_dt_slots` (1 in this
/// env), every slot that tag 106 accrues must be rent-bearing, and one call must process at most
/// one capped segment. Before the fix the engine Refresh inside tag 106 accrued a SECOND capped
/// segment with rent 0, so a catch-up driven by tag 106 alone charged rent for about half of the
/// gap (the vault LP lost the rest) and advanced the asset two segments per instruction.
#[test]
fn s1_4_tag106_catch_up_accrues_rent_on_every_slot_one_segment_per_call() {
    let mut env = Env::new(band_cfg());
    env.auth_mark();
    let lp = env.lp(1_000 * USD);
    let taker = env.trader(1_000 * USD);
    env.trade_cpi(&taker.0, taker.1, &lp, 800 * Q).expect("crowd open");
    for _ in 0..100 {
        env.warp(1);
        env.push(PRICE);
        env.crank_current(taker.1);
    }
    // Caught up: one slot of rent through tag 106 is the per-slot rate.
    env.warp(1);
    env.push(PRICE);
    let i0 = env.engine_asset().rent_index_long_num;
    env.settle_rent(taker.1, lp.account).expect("tag 106, one slot");
    assert_eq!(env.engine_asset().slot_last, env.slot, "a one-slot gap is caught up in one call");
    let i1 = env.engine_asset().rent_index_long_num;
    let per_slot = i1 - i0;
    assert!(per_slot > 0, "the crowd side pays rent above the kink");
    // A 10-slot gap (10x the accrual cap), caught up by tag 106 calls only.
    const GAP: u64 = 10;
    env.warp(GAP);
    env.push(PRICE);
    let cap0 = env.portfolio_state(taker.1).capital;
    let mut calls = 0u64;
    while env.engine_asset().slot_last < env.slot {
        let before = env.engine_asset().slot_last;
        env.settle_rent(taker.1, lp.account).expect("tag 106 during catch-up");
        calls += 1;
        let after = env.engine_asset().slot_last;
        assert!(after > before, "every call makes progress");
        assert!(after - before <= 1, "one capped segment per call: {before} -> {after}");
        assert!(calls <= 2 * GAP, "catch-up did not converge");
    }
    assert_eq!(calls, GAP, "one call per capped segment");
    let i2 = env.engine_asset().rent_index_long_num;
    let accrued = i2 - i1;
    // The rate is constant here (same price, same OI, same N_cap): allow one slot of drift for
    // the per-slot rounding of the index and nothing more. Before the fix: about GAP/2 slots.
    assert!(
        accrued + per_slot >= GAP as u128 * per_slot,
        "rent accrued on {} of {GAP} slots (index +{accrued}, per slot {per_slot})",
        accrued / per_slot
    );
    // The taker's capital moved by exactly the rent the index says it owes over the gap.
    let charged = cap0 - env.portfolio_state(taker.1).capital;
    let q = 800 * POS_SCALE / 10;
    let due = percolator::band_rent::rent_due_atoms(q, i2, i1).unwrap();
    assert!(charged <= due + 1 && charged + 1 >= due, "charged {charged} vs due {due}");
    // Caught up: a further call in the same slot charges nothing.
    env.settle_rent(taker.1, lp.account).expect("tag 106, same slot");
    assert_eq!(charged, cap0 - env.portfolio_state(taker.1).capital, "no double charge");
    assert_eq!(i2, env.engine_asset().rent_index_long_num);
    env.assert_conservation();
}

/// AUD-FC-A follow-up (fix-all 2026-10-18): a refresh/liquidation crank refused with
/// EngineNonProgress (22) because a held asset lags the clock now says so in a distinct log line
/// (the error code is unchanged), so a third-party liquidator can tell why and run the catch-up.
#[test]
fn fca_lagging_asset_refusal_logs_a_distinct_line() {
    let mut env = Env::new(band_cfg());
    env.auth_mark();
    let lp = env.lp(1_000 * USD);
    let taker = env.trader(1_000 * USD);
    env.trade_cpi(&taker.0, taker.1, &lp, 100 * Q).expect("open");
    env.warp(5);
    env.push(PRICE);
    // A crank with NO observation hint: nothing can accrue the asset, so the engine refuses.
    let (payer, m, slot) = (env.payer.pubkey(), env.market, env.slot);
    let r = env.send(
        ProgInstruction::PermissionlessCrank { now_slot: slot, observations: vec![] },
        vec![
            AccountMeta::new(payer, true),
            AccountMeta::new(m, false),
            AccountMeta::new(taker.1, false),
        ],
        &[],
    );
    assert_err(&r, &code(PercolatorError::EngineNonProgress), "lagging asset, no observation");
    let e = r.unwrap_err();
    assert!(
        e.contains("percolator: refresh_refused_asset_lags asset=0 cause="),
        "the refusal names the lagging asset: {e}"
    );
    assert!(e.contains(&format!("now={}", env.clock_slot())), "and the clock: {e}");
    // The documented catch-up (observe-cranks, one capped segment each) then succeeds.
    for _ in 0..20 {
        if env.engine_asset().slot_last >= env.slot {
            break;
        }
        env.crank(taker.1).expect("observe-crank (one capped segment)");
    }
    assert_eq!(env.engine_asset().slot_last, env.slot);
}

#[test]
fn sec_pinned_close_flip_and_open_variants() {
    let mut env = Env::new(band_cfg());
    let (lp, long, short) = band_book(&mut env);
    let target = PRICE * 13 / 10;
    for _ in 0..60 {
        env.warp(1);
        env.push(target);
        env.crank(short.1).expect("crank short");
        env.crank(lp.account).expect("crank lp");
    }
    assert!(env.engine_asset().band_pin_since_slot != 0, "pinned");
    let pin = code(PercolatorError::PriceBandPinned);
    // short = -100. Full close, partial, and FLIP (close + open long at the stale-low price) are all
    // favourable for the short side (target above P_last): refused.
    for q in [100 * Q, 50 * Q, 150 * Q, 1 * Q] {
        let r = env.trade_cpi(&short.0, short.1, &lp, q);
        eprintln!("SEC pinned short buys {q}: {r:?}");
        assert!(r.is_err(), "favourable-side exit/flip landed at the stale price: q={q}");
    }
    assert_eq!(env.pos(short.1), -100 * Q);
    // a fresh long OPEN at the stale-low price (the dangerous one) is refused by the lag gate.
    let newbie = env.trader(1_000 * USD);
    let r = env.trade_cpi(&newbie.0, newbie.1, &lp, 10 * Q);
    eprintln!("SEC pinned fresh long open: {r:?}");
    // v2.2 lev build: the +30 % pushes above are a real volatility burst, so λ_vol =
    // 0.95/(2·σ_72h) now leaves the LP no headroom and the open is clipped to a ZERO fill before
    // it reaches the lag gate. Either way nothing may land at the stale price.
    assert!(r.is_err() || env.pos(newbie.1) == 0, "open at the pinned stale price must not land");
    assert_eq!(env.pos(newbie.1), 0);
    // The original control, with capacity restored (calm variance written back): the open now
    // reaches the engine and the lag gate refuses it.
    let mut acct = env.svm.get_account(&env.market).unwrap();
    let rg = state::asset_growth_range(&acct.data, 0).unwrap();
    acct.data[rg.start..rg.start + 4]
        .copy_from_slice(&percolator_prog::growth_v19::VOL_VAR_SEED_X100.to_le_bytes());
    env.svm.set_account(env.market, acct).unwrap();
    let r = env.trade_cpi(&newbie.0, newbie.1, &lp, 10 * Q);
    eprintln!("SEC pinned fresh long open (calm variance): {r:?}");
    assert!(r.is_err(), "open at the pinned stale price must be refused");
    assert_eq!(env.pos(newbie.1), 0);
    let _ = (pin, &long);
}

/// GH#552: the band's favourable-side close rule must bind the OWNER-SIGNED reduce (tag 44),
/// not only the trade executors. Tag 44 is the exit the app sends, and the owner picks its
/// size and its moment, so it is a user-chosen close in exactly the sense the rule governs —
/// it was classified `MarkDriven` ("engine-driven reduction") and so escaped the gate.
///
/// Same world as `sec_pinned_close_flip_and_open_variants` above: pinned, target ABOVE
/// P_last, so the SHORT is the favourable side. Without the fix every reduce below lands and
/// takes `(P_last - target) x q` from the opposite side and the bound vault LP.
#[test]
fn sec_pinned_close_refused_for_the_owner_signed_rebalance_reduce() {
    let mut env = Env::new(band_cfg());
    let (lp, long, short) = band_book(&mut env);
    let target = PRICE * 13 / 10;
    for _ in 0..60 {
        env.warp(1);
        env.push(target);
        env.crank(short.1).expect("crank short");
        env.crank(lp.account).expect("crank lp");
    }
    assert!(env.engine_asset().band_pin_since_slot != 0, "pinned");
    let pin = code(PercolatorError::PriceBandPinned);

    // The short (-100) buys back at the stale-low P_last while the true target is above it:
    // favourable. Full, partial and dust reduces are all refused, as on the trade path.
    for q in [100 * Q, 50 * Q, Q] {
        let r = env.rebalance_reduce(&short.0, short.1, q as u128);
        eprintln!("GH#552 pinned short tag-44 reduce {q}: {r:?}");
        assert!(
            r.is_err() && r.as_ref().unwrap_err().contains(&pin),
            "tag 44 must refuse the favourable-side exit at the pinned price: q={q}, {r:?}"
        );
    }
    assert_eq!(env.pos(short.1), -100 * Q, "the refused reduces left the position untouched");

    // Control: the LONG is the UNFAVOURABLE side here, so the rule must not touch it. Assert
    // only that it is not refused BY THE BAND — an unrelated engine refusal is not this gate.
    let r = env.rebalance_reduce(&long.0, long.1, (10 * Q) as u128);
    eprintln!("GH#552 pinned long tag-44 reduce (control): {r:?}");
    assert!(
        r.is_ok() || !r.as_ref().unwrap_err().contains(&pin),
        "the unfavourable side must not be refused by the band rule: {r:?}"
    );
}

#[test]
fn sec_v21_stamped_accounts_are_refused() {
    let mut env = Env::new(band_cfg());
    env.auth_mark();
    let lp = env.lp(1_000 * USD);
    let t = env.trader(1_000 * USD);
    env.trade_cpi(&t.0, t.1, &lp, 10 * Q).expect("open");
    let invalid = code(PercolatorError::InvalidVersion);
    for (name, pk) in [("market", env.market), ("portfolio", t.1)] {
        let mut acc = env.svm.get_account(&pk).unwrap();
        let orig = acc.data[8..10].to_vec();
        acc.data[8..10].copy_from_slice(&18u16.to_le_bytes());
        env.svm.set_account(pk, acc.clone()).unwrap();
        env.warp(1);
        let r = env.crank(t.1);
        eprintln!("SEC v18-stamped {name}: {r:?}");
        assert!(r.is_err() && r.as_ref().unwrap_err().contains(&invalid), "{name}: {r:?}");
        let r = env.settle_rent(t.1, lp.account);
        assert!(r.is_err(), "{name}: tag 106 must refuse a v2.1 image");
        acc.data[8..10].copy_from_slice(&orig);
        env.svm.set_account(pk, acc).unwrap();
    }
}


// ===========================================================================
// v2.2 Wave B security-review fixes (E-M1, E-L1, E-L2, W-M1, W-M2, D-1, rent overflow).
// Every refusal sits next to its accepted control.
// ===========================================================================

impl Env {
    fn trade_nocpi(
        &mut self,
        owner_a: &Keypair,
        account_a: Pubkey,
        owner_b: &Keypair,
        account_b: Pubkey,
        size_q: i128,
    ) -> Result<u64, String> {
        let (a_id, _, a_epoch) = self.identity(account_a);
        let (b_id, _, b_epoch) = self.identity(account_b);
        let market_id = self.market_id();
        let exec_price = self.engine_asset().effective_price;
        let m = self.market;
        self.send(
            ProgInstruction::TradeNoCpi {
                account_a_portfolio_id: a_id,
                account_a_position_epoch: a_epoch,
                account_b_portfolio_id: b_id,
                account_b_position_epoch: b_epoch,
                market_id,
                asset_index: 0,
                size_q,
                exec_price,
                fee_bps: 0,
                backing_fee_cap_bps: 10_000,
            },
            vec![
                AccountMeta::new(owner_a.pubkey(), true),
                AccountMeta::new(owner_b.pubkey(), true),
                AccountMeta::new(m, false),
                AccountMeta::new(account_a, false),
                AccountMeta::new(account_b, false),
            ],
            &[owner_a, owner_b],
        )
    }

    fn batch_trade_cpi(&mut self, taker: &Keypair, taker_account: Pubkey, lp: &Lp, size_q: i128) -> Result<u64, String> {
        let (a_id, _, a_epoch) = self.identity(taker_account);
        let (b_id, b_seq, b_epoch) = self.identity(lp.account);
        let market_id = self.market_id();
        let (m, mp) = (self.market, self.matcher_program);
        self.send(
            ProgInstruction::BatchTradeCpi {
                account_a_portfolio_id: a_id,
                account_a_position_epoch: a_epoch,
                account_b_portfolio_id: b_id,
                account_b_position_epoch: b_epoch,
                account_b_matcher_sequence: b_seq,
                max_slippage_atoms: u128::MAX,
                max_fee_atoms: u128::MAX,
                legs: vec![percolator_prog::ix::BatchTradeCpiLeg {
                    asset_index: 0,
                    market_id,
                    size_q,
                    fee_bps: 10_000,
                    limit_price: 0,
                }],
            },
            vec![
                AccountMeta::new(taker.pubkey(), true),
                AccountMeta::new(m, false),
                AccountMeta::new(taker_account, false),
                AccountMeta::new(lp.account, false),
                AccountMeta::new_readonly(mp, false),
                AccountMeta::new(lp.ctx, false),
                AccountMeta::new_readonly(lp.delegate, false),
            ],
            &[taker],
        )
    }

    fn withdraw(&mut self, owner: &Keypair, portfolio: Pubkey, amount: u128) -> Result<u64, String> {
        let dest = self.key();
        let mint = self.mint;
        self.svm
            .set_account(
                dest,
                Account {
                    lamports: 1_000_000_000,
                    data: make_token_data(mint, owner.pubkey(), 0),
                    owner: spl_token::ID,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        let (portfolio_id, expected_sequence, _) = self.identity(portfolio);
        let (m, v) = (self.market, self.vault);
        let authority = Pubkey::find_program_address(&[b"vault", m.as_ref()], &self.program_id).0;
        self.send(
            ProgInstruction::Withdraw { portfolio_id, expected_sequence, amount },
            vec![
                AccountMeta::new(owner.pubkey(), true),
                AccountMeta::new(m, false),
                AccountMeta::new(portfolio, false),
                AccountMeta::new(dest, false),
                AccountMeta::new(v, false),
                AccountMeta::new_readonly(authority, false),
                AccountMeta::new_readonly(spl_token::ID, false),
            ],
            &[owner],
        )
    }
}

/// A band market whose mark LAGS its target by plain cap-law lag (NOT pinned): the target is
/// pushed +0.5% (inside the 1% band); one crank moves the price only the 4 bps the cap allows.
fn lagged_not_pinned(env: &mut Env, short: Pubkey, lp: Pubkey) {
    env.warp(1);
    env.push(PRICE * 1_005 / 1_000);
    env.crank(short).expect("crank short");
    env.crank(lp).expect("crank lp");
    let a = env.engine_asset();
    assert!(a.raw_oracle_target_price > a.effective_price, "lagged: target above P_last");
    assert_eq!(a.band_pin_since_slot, 0, "NOT pinned: inside the band, inside the window");
}

/// Review E-L2 + D-1, per payout-bearing tag: while the mark lags (no pin), the favourable-side
/// close is refused on TradeCpi, BatchTradeCpi and TradeNoCpi (104); the worse-side close and
/// the no-lag control land. (Before the fix the rule fired only while pinned: these landed.)
#[test]
fn v22_lag_without_pin_refuses_the_favourable_close_on_every_trade_tag() {
    // TradeCpi (tag 10) + BatchTradeCpi.
    let mut env = Env::new(band_cfg());
    let (lp, long, short) = band_book(&mut env);
    lagged_not_pinned(&mut env, short.1, lp.account);
    let r = env.trade_cpi(&short.0, short.1, &lp, 50 * Q);
    assert_err(&r, &code(PercolatorError::PriceBandPinned), "TradeCpi favourable close while lagged");
    let r = env.batch_trade_cpi(&short.0, short.1, &lp, 50 * Q);
    assert_err(&r, &code(PercolatorError::PriceBandPinned), "BatchTradeCpi favourable close while lagged");
    env.crank(long.1).expect("crank long");
    let r = env.trade_cpi(&long.0, long.1, &lp, -50 * Q);
    assert!(r.is_ok(), "worse-side close while lagged lands: {r:?}");
    // No lag: the same favourable close lands once the staircase has caught up.
    for _ in 0..40 {
        env.warp(1);
        env.push(PRICE * 1_005 / 1_000);
        for p in [long.1, short.1, lp.account] {
            let _ = env.crank(p);
        }
        let a = env.engine_asset();
        if a.effective_price == a.raw_oracle_target_price {
            break;
        }
    }
    let a = env.engine_asset();
    assert_eq!(a.effective_price, a.raw_oracle_target_price, "caught up");
    let r = env.trade_cpi(&short.0, short.1, &lp, 50 * Q);
    assert!(r.is_ok(), "control: no lag, the close lands: {r:?}");
    env.assert_conservation();

    // TradeNoCpi (tag 6): the long and the short close against each other; the short's
    // (favourable) side is refused while lagged.
    let mut env = Env::new(band_cfg());
    let (lp, long, short) = band_book(&mut env);
    lagged_not_pinned(&mut env, short.1, lp.account);
    env.crank(long.1).expect("crank long");
    let r = env.trade_nocpi(&short.0, short.1, &long.0, long.1, 10 * Q);
    assert_err(&r, &code(PercolatorError::PriceBandPinned), "TradeNoCpi favourable close while lagged");
    env.assert_conservation();
}

/// D-1 per-tag: Withdraw pays out only from a FLAT account (engine `withdraw_not_atomic`
/// refuses any active leg), so a lagged mark can never price a withdrawal. Positioned ->
/// refused; the same account after closing -> lands.
#[test]
fn v22_lag_withdraw_needs_a_flat_account() {
    let mut env = Env::new(band_cfg());
    let (lp, long, short) = band_book(&mut env);
    lagged_not_pinned(&mut env, short.1, lp.account);
    let r = env.withdraw(&long.0, long.1, 1);
    assert!(r.is_err(), "a positioned account cannot withdraw while lagged: {r:?}");
    // Control: a flat account withdraws while the asset lags.
    let flat = env.trader(10 * USD);
    let r = env.withdraw(&flat.0, flat.1, USD);
    assert!(r.is_ok(), "flat withdraw is not mark-dependent: {r:?}");
    env.assert_conservation();
}

/// D-1: ONE shared lag predicate. Every mark-lag comparison in the wrapper is
/// `asset_target_differs_view` (or `asset_price_lagged_view` on top of it), and every
/// payout-bearing consumer calls it: the favourable-close rule (trade tags), the custody
/// domain-withdraw gate, the ADL wind-down gate (tag 104), the pending-mark fee-sync gate and
/// the Earn senior pricing bounds (tags 75/77). Negative control: an ad-hoc comparison added
/// anywhere turns the count red.
#[test]
fn v22_d1_every_lag_consumer_uses_the_shared_predicate() {
    let src = std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/v16_program.rs")).unwrap();
    let body = |name: &str| -> String {
        let start = src.find(&format!("fn {name}(")).unwrap_or_else(|| panic!("fn {name}"));
        let rest = &src[start + 3..];
        let end = rest.find("\n    fn ").or_else(|| rest.find("\n    pub(crate) fn ")).unwrap();
        rest[..end].to_string()
    };
    // The comparison exists exactly once (the predicate), plus the unrelated "did the crank
    // change the target" check in the auto-crank fee attribution.
    let raw = src.matches("raw_oracle_target_price.get() != asset.effective_price.get()").count();
    assert_eq!(raw, 1, "one raw lag comparison: inside asset_target_differs_view");
    assert!(body("asset_target_differs_view").contains("raw_oracle_target_price.get() != asset.effective_price.get()"));
    assert!(body("asset_price_lagged_view").contains("asset_target_differs_view(asset)"));
    for (consumer, uses) in [
        // GH#552: the rule is now a predicate (`band_favourable_close_refused_view`) so the
        // trade executors and the owner-signed reduce (tag 44) share ONE copy of it. The lag
        // call lives in the predicate; the `ProgramResult` form delegates to it.
        ("band_favourable_close_refused_view", "asset_price_lagged_view("),
        ("reject_band_favourable_close_view", "band_favourable_close_refused_view("),
        ("reject_exposed_target_effective_lag_view", "asset_price_lagged_view("),
        ("vault_lp_equity_lag_bounds_ro", "asset_price_lagged_view("),
        ("vault_lp_equity_lag_bounds_ro", "asset_next_crank_raw_target_view("),
        ("reject_portfolio_pending_price_managed_mark_view", "asset_target_differs_view("),
        ("live_domain_withdraw_health_or_shutdown_view", "reject_exposed_target_effective_lag_view("),
        ("reject_adl_wind_down_unfresh_mark_view", "reject_exposed_target_effective_lag_view("),
    ] {
        assert!(body(consumer).contains(uses), "{consumer} must call {uses}");
    }
    // No other comparison of the raw target against the effective price.
    let ad_hoc = src
        .lines()
        .filter(|l| l.contains("raw_oracle_target_price") && l.contains("effective_price") && !l.trim_start().starts_with("//"))
        .count();
    assert_eq!(ad_hoc, 1, "only the predicate compares target and P_last on one line");
}

/// Review E-M1 (wrapper): InitMarket writes the per-side position cap (256) on a band market
/// and 0 off-band; the two new refusals have pinned codes.
#[test]
fn v22_band_market_carries_the_position_cap_and_codes_are_pinned() {
    let env = Env::new(band_cfg());
    let data = env.svm.get_account(&env.market).unwrap().data;
    let (_, group) = state::read_market(&data).unwrap();
    assert_eq!(group.config.band_max_positions_per_side, 256);
    let env0 = Env::new(Cfg { slots: 1, phase4: Some(phase4(0, RENT_MAX)), r_gap: 400 });
    let data = env0.svm.get_account(&env0.market).unwrap().data;
    let (_, group) = state::read_market(&data).unwrap();
    assert_eq!(group.config.band_max_positions_per_side, 0);
    assert_eq!(PercolatorError::PriceBandPositionCap as u32, 111);
    assert_eq!(PercolatorError::PriceBandTooNarrow as u32, 112);
    assert_eq!(
        percolator_prog::error::map_v16_error(percolator::V16Error::BandPositionCap),
        PercolatorError::PriceBandPositionCap.into()
    );
    assert_eq!(
        percolator_prog::error::map_v16_error(percolator::V16Error::BandTooNarrow),
        PercolatorError::PriceBandTooNarrow.into()
    );
}

/// Review E-L1 (wrapper): a band market whose genesis band is narrower than 32 ticks is
/// refused (105); the same market at a price with a wide-enough band is accepted, and the same
/// tiny price without a band is accepted.
#[test]
fn v22_band_market_refuses_a_too_narrow_genesis_band() {
    let at = |price: u64, cfg: Cfg| {
        INIT_PRICE.with(|p| p.set(price));
        let r = Env::try_new(cfg).map(|_| ());
        INIT_PRICE.with(|p| p.set(PRICE));
        r
    };
    // d = 100 bps: width = floor(1.01 p) - ceil(0.99 p) >= 32 from p ~ 1,600.
    let r = at(1_000, band_cfg());
    assert!(r.as_ref().is_err_and(|e| e.contains(&code(PercolatorError::PriceBandConfigInvalid))), "{r:?}");
    assert!(at(PRICE, band_cfg()).is_ok(), "a launch far above the floor is accepted");
    // band off: no width rule (105); Wave A's 1e7 launch floor (119) is the only price rule left
    let r = at(1_000, Cfg { slots: 1, phase4: Some(phase4(0, RENT_MAX)), r_gap: 400 });
    assert!(r.as_ref().is_err_and(|e| e.contains(&code(PercolatorError::LotConfigInvalid))), "{r:?}");
}

/// Review W-M1: rent must bite on a rent market: `rent_max >= 10 e9/slot` and `kink <= 80%`
/// (106), boundaries accepted; no rent (0) is unaffected.
#[test]
fn v22_rent_floor_and_kink_cap() {
    use percolator_prog::growth_v19 as gv;
    assert!(gv::rent_params_ok(0, 9_999), "rent off");
    assert!(gv::rent_params_ok(gv::RENT_MIN_E9_PER_SLOT, gv::RENT_MAX_KINK_BPS));
    assert!(!gv::rent_params_ok(gv::RENT_MIN_E9_PER_SLOT - 1, 0), "below the floor");
    assert!(!gv::rent_params_ok(1, 9_999), "the review's rent_max = 1, kink = 9999");
    assert!(!gv::rent_params_ok(23, gv::RENT_MAX_KINK_BPS + 1), "kink above 80%");
    let mk = |rent_max: u32, kink: u16| {
        let mut p = phase4(BAND_BPS, rent_max);
        p.rent_kink_bps = kink;
        Env::try_new(Cfg { slots: 1, phase4: Some(p), r_gap: 0 }).map(|_| ())
    };
    let rent_err = code(PercolatorError::HoldingRentConfigInvalid);
    assert!(mk(9, RENT_KINK).is_err_and(|e| e.contains(&rent_err)));
    assert!(mk(23, 8_001).is_err_and(|e| e.contains(&rent_err)));
    assert!(mk(10, 8_000).is_ok(), "both boundaries accepted");
}

/// Review (rent overflow): an out-of-domain rent rate charges the CEILING, never 0.
#[test]
fn v22_rent_rate_overflow_fails_closed() {
    use percolator_prog::growth_v19 as gv;
    assert_eq!(gv::rent_rate_e9(u128::MAX, 1, 0, 23), None, "the raw rate overflows");
    assert_eq!(gv::rent_rate_e9_fail_closed(u128::MAX, 1, 0, 23), 23, "charged at the ceiling");
    assert_eq!(gv::rent_rate_e9_fail_closed(0, 1, 5_000, 23), 0, "in domain: unchanged");
}

/// Review W-M2: mainnet caps (no `devnet` feature): lambda <= 3x and alpha <= 60% on a band
/// market; devnet keeps the design's 10x / 70%. This BPF test binary is built with
/// `--features devnet`; `tests/sec_v22b_pure.rs` pins both builds.
#[test]
fn v22_band_lambda_and_alpha_caps_follow_the_build() {
    use percolator_prog::growth_v19 as gv;
    #[cfg(feature = "devnet")]
    {
        assert_eq!(gv::BAND_LAMBDA_CAP_BPS, 100_000);
        assert_eq!(gv::ALLOC_ALPHA_MAX_BAND_BPS, 7_000);
    }
    #[cfg(not(feature = "devnet"))]
    {
        assert_eq!(gv::BAND_LAMBDA_CAP_BPS, 30_000);
        assert_eq!(gv::ALLOC_ALPHA_MAX_BAND_BPS, 6_000);
    }
    assert!(gv::band_lambda_max_bps(500, 1).unwrap() <= gv::BAND_LAMBDA_CAP_BPS);
    assert_eq!(gv::alloc_alpha_max_bps_for(true, true), gv::ALLOC_ALPHA_MAX_BAND_BPS);
    assert_eq!(gv::alloc_alpha_max_bps(true), if gv::F3_PROVEN { gv::ALLOC_ALPHA_MAX_BAND_BPS } else { 5_000 });
    assert!(!gv::graduation_allowed(100, 0), "graduation stays closed until depth tiers exist");
}

// ---------------------------------------------------------------------------
// D-1 completeness (security re-review N-3): every instruction is classified by the
// EXHAUSTIVE `lag_policy::lag_policy` match (a new instruction does not compile until it is),
// and every `Gated` instruction's handler reaches the shared lag predicate in the static call
// graph of `src/v16_program.rs`. Stronger than the earlier per-consumer text check: removing
// the predicate call from any gated handler (or from any helper it relies on) turns this red.
// ---------------------------------------------------------------------------

/// Blank out comments, string and char literals (keeps lifetimes and newlines).
fn strip_rust(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    let n = b.len();
    let word = |i: usize| i > 0 && (b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_');
    while i < n {
        let c = b[i];
        if c == b'/' && i + 1 < n && b[i + 1] == b'/' {
            while i < n && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if c == b'/' && i + 1 < n && b[i + 1] == b'*' {
            let mut d = 0i32;
            while i < n {
                if b[i] == b'/' && i + 1 < n && b[i + 1] == b'*' {
                    d += 1;
                    i += 2;
                    continue;
                }
                if b[i] == b'*' && i + 1 < n && b[i + 1] == b'/' {
                    d -= 1;
                    i += 2;
                    if d == 0 {
                        break;
                    }
                    continue;
                }
                if b[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }
        if c == b'r' && i + 1 < n && (b[i + 1] == b'#' || b[i + 1] == b'"') && !word(i) {
            let mut j = i + 1;
            let mut h = 0usize;
            while j < n && b[j] == b'#' {
                h += 1;
                j += 1;
            }
            if j < n && b[j] == b'"' {
                let end: String = std::iter::once('"').chain(std::iter::repeat('#').take(h)).collect();
                let k = s[j + 1..].find(&end).map(|k| j + 1 + k).unwrap();
                out.push_str("\"\"");
                i = k + end.len();
                continue;
            }
        }
        let (c, i0) = if c == b'b' && i + 1 < n && (b[i + 1] == b'"' || b[i + 1] == b'\'') && !word(i) {
            (b[i + 1], i + 1)
        } else {
            (c, i)
        };
        i = i0;
        if c == b'"' {
            let mut j = i + 1;
            while j < n && b[j] != b'"' {
                j += if b[j] == b'\\' { 2 } else { 1 };
            }
            out.push_str("\"\"");
            i = j + 1;
            continue;
        }
        if c == b'\'' {
            if i + 2 < n && b[i + 1] == b'\\' {
                let k = s[i + 2..].find('\'').map(|k| i + 2 + k).unwrap();
                out.push_str("' '");
                i = k + 1;
                continue;
            }
            if i + 2 < n && b[i + 2] == b'\'' {
                out.push_str("' '");
                i += 3;
                continue;
            }
        }
        out.push(b[i] as char);
        i += 1;
    }
    out
}

/// `fn name` -> body, and the set of local fns each body calls.
fn call_graph(src: &str) -> (std::collections::HashMap<String, String>, std::collections::HashMap<String, std::collections::BTreeSet<String>>) {
    let b = src.as_bytes();
    let mut bodies: std::collections::HashMap<String, String> = Default::default();
    let mut i = 0usize;
    while let Some(off) = src[i..].find("fn ") {
        let at = i + off;
        i = at + 3;
        if at > 0 && (b[at - 1].is_ascii_alphanumeric() || b[at - 1] == b'_') {
            continue;
        }
        let name: String = src[i..].chars().take_while(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '_').collect();
        if name.is_empty() {
            continue;
        }
        let mut j = i + name.len();
        while j < b.len() && b[j].is_ascii_whitespace() {
            j += 1;
        }
        if j < b.len() && b[j] == b'<' {
            let mut d = 0i32;
            while j < b.len() {
                if b[j] == b'<' { d += 1 } else if b[j] == b'>' { d -= 1; if d == 0 { j += 1; break } }
                j += 1;
            }
        }
        while j < b.len() && b[j].is_ascii_whitespace() {
            j += 1;
        }
        if j >= b.len() || b[j] != b'(' {
            continue;
        }
        // params
        let mut d = 0i32;
        while j < b.len() {
            match b[j] { b'(' | b'[' => d += 1, b')' | b']' => { d -= 1; if d == 0 { j += 1; break } } _ => {} }
            j += 1;
        }
        // return type up to '{' or ';' at bracket depth <= 0
        let mut d = 0i32;
        while j < b.len() {
            match b[j] {
                b'(' | b'[' | b'<' => d += 1,
                b')' | b']' | b'>' => d -= 1,
                b'{' | b';' if d <= 0 => break,
                _ => {}
            }
            j += 1;
        }
        if j >= b.len() || b[j] == b';' {
            continue;
        }
        let k = j;
        let mut d = 0i32;
        while j < b.len() {
            if b[j] == b'{' { d += 1 } else if b[j] == b'}' { d -= 1; if d == 0 { break } }
            j += 1;
        }
        bodies.entry(name).or_default().push_str(&src[k..j]);
    }
    let names: std::collections::BTreeSet<String> = bodies.keys().cloned().collect();
    let mut calls: std::collections::HashMap<String, std::collections::BTreeSet<String>> = Default::default();
    for (n, body) in &bodies {
        let bb = body.as_bytes();
        let mut set = std::collections::BTreeSet::new();
        let mut p = 0usize;
        while p < bb.len() {
            if (bb[p].is_ascii_lowercase() || bb[p] == b'_') && (p == 0 || !(bb[p - 1].is_ascii_alphanumeric() || bb[p - 1] == b'_')) {
                let start = p;
                while p < bb.len() && (bb[p].is_ascii_lowercase() || bb[p].is_ascii_digit() || bb[p] == b'_') {
                    p += 1;
                }
                let w = &body[start..p];
                let mut q = p;
                if body[q..].starts_with("::<") {
                    let mut d = 0i32;
                    q += 2;
                    while q < bb.len() {
                        if bb[q] == b'<' { d += 1 } else if bb[q] == b'>' { d -= 1; if d == 0 { q += 1; break } }
                        q += 1;
                    }
                }
                while q < bb.len() && bb[q] == b' ' {
                    q += 1;
                }
                if q < bb.len() && bb[q] == b'(' && names.contains(w) {
                    set.insert(w.to_string());
                }
                continue;
            }
            p += 1;
        }
        calls.insert(n.clone(), set);
    }
    (bodies, calls)
}

#[test]
fn v22_d1_lag_policy_is_complete_and_gated_handlers_reach_the_predicate() {
    use percolator_prog::lag_policy::LagPolicy;
    let raw = std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/v16_program.rs")).unwrap();
    let src = strip_rust(&raw);
    // 1. The instruction enum's variants.
    let e = src.find("pub enum Instruction {").unwrap();
    let body_start = e + "pub enum Instruction ".len();
    let mut d = 0i32;
    let mut end = body_start;
    for (k, ch) in src[body_start..].char_indices() {
        if ch == '{' { d += 1 } else if ch == '}' { d -= 1; if d == 0 { end = body_start + k; break } }
    }
    let mut variants = std::collections::BTreeSet::new();
    let mut depth = 0i32;
    for line in src[body_start + 1..end].lines() {
        let t = line.trim();
        if depth == 0 {
            let name: String = t.chars().take_while(|c| c.is_ascii_alphanumeric()).collect();
            if name.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
                variants.insert(name);
            }
        }
        depth += line.matches(['{', '(']).count() as i32 - line.matches(['}', ')']).count() as i32;
    }
    assert!(variants.len() >= 90, "parsed {} variants", variants.len());
    // 2. The exhaustive classification names each exactly once.
    let lp = &raw[raw.find("pub mod lag_policy").unwrap()..];
    let mut classified = std::collections::BTreeMap::new();
    for cap in lp.split("=> entry(\"").skip(1) {
        let name = &cap[..cap.find('"').unwrap()];
        let rest = &cap[cap.find("LagPolicy::").unwrap() + 11..];
        let pol = match &rest[..rest.find(',').unwrap()] {
            "Gated" => LagPolicy::Gated,
            "FlatOnly" => LagPolicy::FlatOnly,
            "MarkDriven" => LagPolicy::MarkDriven,
            "MarkFree" => LagPolicy::MarkFree,
            other => panic!("unknown policy {other}"),
        };
        assert!(classified.insert(name.to_string(), pol).is_none(), "{name} classified twice");
    }
    let names: std::collections::BTreeSet<String> = classified.keys().cloned().collect();
    assert_eq!(names, variants, "lag_policy classifies exactly the instruction set");
    // 3. Dispatch: variant -> handler.
    let disp = &src[src.find("ix @ Instruction::InitMarket { .. } =>").unwrap()..];
    let mut handler = std::collections::BTreeMap::new();
    let mut cur: Option<String> = None;
    for line in disp.lines().take(1200) {
        if let Some(p) = line.find("Instruction::") {
            let v: String = line[p + 13..].chars().take_while(|c| c.is_ascii_alphanumeric()).collect();
            if variants.contains(&v) {
                cur = Some(v);
            }
        }
        if let (Some(v), Some(p)) = (cur.as_ref(), line.find("handle_")) {
            let h: String = line[p..].chars().take_while(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '_').collect();
            handler.entry(v.clone()).or_insert(h);
        }
    }
    // 4. Reachability of the shared predicate (fixed point over the call graph).
    let (bodies, calls) = call_graph(&src);
    let mut reach: std::collections::BTreeSet<String> =
        ["asset_price_lagged_view", "asset_target_differs_view"].iter().map(|s| s.to_string()).collect();
    loop {
        let before = reach.len();
        for (n, cs) in &calls {
            if !reach.contains(n) && cs.iter().any(|c| reach.contains(c)) {
                reach.insert(n.clone());
            }
        }
        if reach.len() == before {
            break;
        }
    }
    let mut gated = 0;
    for (v, pol) in &classified {
        if *pol != LagPolicy::Gated {
            continue;
        }
        gated += 1;
        let h = handler.get(v).unwrap_or_else(|| panic!("no handler found for gated {v}"));
        assert!(bodies.contains_key(h), "handler {h} parsed");
        assert!(reach.contains(h), "{v}: handler {h} does not reach the shared lag predicate");
    }
    assert!(gated >= 21, "gated instructions: {gated}");
}

// ---------------------------------------------------------------------------
// Security re-review N-1 / N-2 (wrapper side).
// ---------------------------------------------------------------------------

impl Env {
    /// STATE POKE (test only): move the still-flat asset's engine price, anchor and funding
    /// reference to `price`, then push the auth mark there, so a book can be opened near the
    /// narrow-band floor without walking a launch price down for hundreds of epochs.
    fn poke_flat_asset_price(&mut self, price: u64) {
        let mut acct = self.svm.get_account(&self.market).unwrap();
        {
            let (_, g) = state::market_view_mut(&mut acct.data).unwrap();
            let a = &mut g.markets[0].engine.asset;
            assert_eq!(a.oi_eff_long_q.get() + a.oi_eff_short_q.get(), 0, "flat asset only");
            a.effective_price = percolator::V16PodU64::new(price);
            a.raw_oracle_target_price = percolator::V16PodU64::new(price);
            a.fund_px_last = percolator::V16PodU64::new(price);
            a.band_anchor_price = percolator::V16PodU64::new(price);
        }
        self.svm.set_account(self.market, acct).unwrap();
        self.warp(1);
        self.push(price);
        // v2.2 lev build: the poke is a fixture ("the flat asset has always been at `price`"),
        // not a market move, so the volatility estimator must not read the teleport as a ~99 %
        // one-push move (that would collapse λ_vol = 0.95/(2·σ_72h) and with it the capacity
        // these band tests are not about). Reset the stored variance to the calm seed.
        let mut acct = self.svm.get_account(&self.market).unwrap();
        let r = state::asset_growth_range(&acct.data, 0).unwrap();
        acct.data[r.start..r.start + 4]
            .copy_from_slice(&percolator_prog::growth_v19::VOL_VAR_SEED_X100.to_le_bytes());
        self.svm.set_account(self.market, acct).unwrap();
    }
}

/// N-1: the band block's minimum leg notional is floored at 10 whole collateral tokens (105),
/// and a trade that would leave a sub-floor leg is refused (113) while the full close lands.
#[test]
fn v22_band_min_leg_notional_floor_and_dust_refusal() {
    let mk = |min: u64| {
        let mut p = phase4(BAND_BPS, RENT_MAX);
        p.band_min_leg_notional = min;
        Env::try_new(Cfg { slots: 1, phase4: Some(p), r_gap: 0 }).map(|_| ())
    };
    let cfg_err = code(PercolatorError::PriceBandConfigInvalid);
    assert!(mk(BAND_MIN_LEG - 1).is_err_and(|e| e.contains(&cfg_err)), "below the 10-token floor");
    assert!(mk(BAND_MIN_LEG).is_ok());
    assert_eq!(percolator_prog::growth_v19::band_min_leg_notional_floor(6), BAND_MIN_LEG);
    let mut env = Env::new(band_cfg());
    env.auth_mark();
    let lp = env.lp(10_000 * USD);
    let t = env.trader(1_000 * USD);
    // $5 open: below the $10 floor.
    let r = env.trade_cpi(&t.0, t.1, &lp, 5 * Q);
    assert_err(&r, &code(PercolatorError::PriceBandLegBelowMinNotional), "dust open");
    env.trade_cpi(&t.0, t.1, &lp, 30 * Q).expect("$30 open");
    let r = env.trade_cpi(&t.0, t.1, &lp, -25 * Q);
    assert_err(&r, &code(PercolatorError::PriceBandLegBelowMinNotional), "reduce to $5 dust");
    env.trade_cpi(&t.0, t.1, &lp, -20 * Q).expect("reduce to $10");
    // The bound vault LP is exempt: its leg is the NET of its takers and may be any size. A
    // second taker leaves the LP net short $5 (below the minimum) and the fill still lands.
    let u = env.trader(1_000 * USD);
    env.trade_cpi(&u.0, u.1, &lp, -15 * Q).expect("LP net position may be sub-minimum");
    assert_eq!(env.pos(lp.account), 5 * Q, "the LP nets +$5 against a $10 long and a $15 short");
    env.trade_cpi(&u.0, u.1, &lp, 15 * Q).expect("u closes");
    env.trade_cpi(&t.0, t.1, &lp, -10 * Q).expect("full close");
    assert_eq!(env.pos(t.1), 0);
    env.assert_conservation();
}

/// N-2: genesis must be >= 100x the smallest anchor with a 32-tick band (105 below it).
#[test]
fn v22_band_genesis_needs_100x_the_width_floor() {
    let min = percolator::band_rent::band_min_wide_anchor(BAND_BPS as u64).unwrap().unwrap();
    assert_eq!(min, 1_600);
    let at = |price: u64| {
        INIT_PRICE.with(|p| p.set(price));
        let r = Env::try_new(band_cfg()).map(|_| ());
        INIT_PRICE.with(|p| p.set(PRICE));
        r
    };
    let cfg_err = code(PercolatorError::PriceBandConfigInvalid);
    assert!(at(min * 100 - 1).is_err_and(|e| e.contains(&cfg_err)));
    // v2.2 combined release: at d = 100 bps Wave A's 1e7 launch floor (119) is above this rule.
    let lot_err = code(PercolatorError::LotConfigInvalid);
    assert!(at(min * 100).is_err_and(|e| e.contains(&lot_err)), "A's floor binds above B's rule");
    assert!(at(10_000_000).is_ok());
}

/// N-2: Wave A's launch floor (`LOT_PRICE_FLOOR_E6` = 1e7, feat/v22-wave-a) applies to every
/// GROWTH market, and every band market is a growth market (the band block only exists inside
/// `InitMarketV22`, which carries the growth block). At 1e7 the 100x rule above is implied
/// for every d >= 2 bps; at d = 1 this branch's own rule is the binding one, so the check
/// lives here regardless of the merge order.
#[test]
fn v22_band_markets_are_growth_markets_so_wave_a_floor_binds() {
    use percolator::band_rent::{band_min_wide_anchor, BAND_GENESIS_FLOOR_MULTIPLE};
    // Structural: there is no wire form of a band block outside the growth trailer.
    let ProgInstruction::InitMarketV19 { market, .. } = init_market_ix(&Cfg { slots: 1, phase4: None, r_gap: 400 }) else { panic!() };
    let mut legacy_with_band = market.encode();
    legacy_with_band.extend_from_slice(&[0u8; 18]);
    assert!(ProgInstruction::decode(&legacy_with_band).is_err(), "no band without growth");
    // Numeric: Wave A's 1e7 floor vs this branch's genesis rule.
    const WAVE_A_LOT_PRICE_FLOOR_E6: u64 = 10_000_000;
    for d in 2u64..=percolator::band_rent::MAX_BAND_BPS {
        let need = band_min_wide_anchor(d).unwrap().unwrap() * BAND_GENESIS_FLOOR_MULTIPLE;
        assert!(need <= WAVE_A_LOT_PRICE_FLOOR_E6, "d={d}: rule {need} above Wave A's floor");
    }
    let need = band_min_wide_anchor(1).unwrap().unwrap() * BAND_GENESIS_FLOOR_MULTIPLE;
    assert!(need > WAVE_A_LOT_PRICE_FLOOR_E6, "at d = 1 bps this branch's rule binds ({need})");
}

/// N-2: at the narrow-band floor (re-anchoring refused, the price can no longer catch up),
/// existing positions can still EXIT at P_last instead of waiting for BandPinExpired. Above the
/// floor, the same lagged favourable close is refused (104).
#[test]
fn v22_band_floor_keeps_exits_open() {
    // d = 50 bps: the width floor sits at 3,200 ticks, where the 4 bps/slot cap still moves
    // >= 1 tick per slot (at d = 100 the floor, 1,600, is below the cap's own 2,500-tick
    // dead zone, where a segment moves under one tick and the mark only creeps on the carry).
    const D: u64 = 50;
    let mut env = Env::new(Cfg { slots: 1, phase4: Some(phase4(D as u16, RENT_MAX)), r_gap: 0 });
    env.auth_mark();
    let lp = env.lp(10_000 * USD);
    let long = env.trader(1_000 * USD);
    env.poke_flat_asset_price(3_300);
    env.crank(lp.account).ok();
    env.trade_cpi(&long.0, long.1, &lp, 20_000 * POS_SCALE as i128).expect("open long ($33)");
    let mut refused_above_floor = false;
    let mut refused_narrow_unpinned = false;
    for _ in 0..400 {
        env.warp(1);
        env.push(1);
        let r1 = env.crank(long.1);
        let r2 = env.crank(lp.account);
        let a = env.engine_asset();
        if std::env::var("FLOOR_DBG").is_ok() {
            eprintln!("p={} t={} anchor={} e={} r1={:?} r2={:?}", a.effective_price, a.raw_oracle_target_price, a.band_anchor_price, a.band_epoch, r1.as_ref().map_err(|e| e.split(", meta").next().unwrap().to_string()), r2.as_ref().map_err(|e| e.split(", meta").next().unwrap().to_string()));
        }
        let narrow = !percolator::band_rent::band_width_ok(a.effective_price, D).unwrap();
        let stuck = narrow && a.band_pin_since_slot != 0;
        if !narrow && !refused_above_floor && a.raw_oracle_target_price < a.effective_price {
            let r = env.trade_cpi(&long.0, long.1, &lp, -10_000 * POS_SCALE as i128);
            assert_err(&r, &code(PercolatorError::PriceBandPinned), "lagged favourable close above the floor");
            refused_above_floor = true;
        }
        // Round-2 tightening: a sub-threshold price that can STILL MOVE (not pinned: the epoch
        // window is open and the edge not reached) does not lift the refusal.
        if narrow && !stuck && !refused_narrow_unpinned {
            let r = env.trade_cpi(&long.0, long.1, &lp, -10_000 * Q);
            assert_err(&r, &code(PercolatorError::PriceBandPinned), "narrow but not pinned: still refused");
            refused_narrow_unpinned = true;
        }
        if stuck {
            break;
        }
    }
    assert!(refused_above_floor && refused_narrow_unpinned, "both controls ran");
    let a = env.engine_asset();
    assert!(!percolator::band_rent::band_width_ok(a.effective_price, D).unwrap(), "reached the floor: {}", a.effective_price);
    assert!(a.band_pin_since_slot != 0, "pinned at the edge of the last wide band");
    assert!(a.raw_oracle_target_price < a.effective_price, "still lagged");
    let r = env.trade_cpi(&long.0, long.1, &lp, -20_000 * POS_SCALE as i128);
    assert!(r.is_ok(), "exit at the floor lands: {r:?}");
    assert_eq!(env.pos(long.1), 0);
    env.assert_conservation();
}


/// RC27-4 (longtail LT-1): the LT-1 exit wait gets the same floor exemption as the band rule above.
/// Same walk to the narrow-band floor, then the asset is marked DEX-pinned (STATE POKE of the growth
/// record's depth_source bits DEPTH_EVER | DEPTH_DEX_PINNED, i.e. SpotGate::Required: LT-1 now
/// applies to this asset's closes). With the target still behind P_last, LT-1's lag check alone would
/// refuse the favourable close 104 (and no spot proof is passed); at the floor it must land.
#[test]
fn lt1_band_floor_stuck_pinned_exit_open() {
    const D: u64 = 50;
    let mut env = Env::new(Cfg { slots: 1, phase4: Some(phase4(D as u16, RENT_MAX)), r_gap: 0 });
    env.auth_mark();
    let lp = env.lp(10_000 * USD);
    let long = env.trader(1_000 * USD);
    env.poke_flat_asset_price(3_300);
    env.crank(lp.account).ok();
    env.trade_cpi(&long.0, long.1, &lp, 20_000 * POS_SCALE as i128).expect("open long ($33)");
    let mut stuck = false;
    for _ in 0..400 {
        env.warp(1);
        env.push(1);
        let _ = env.crank(long.1);
        let _ = env.crank(lp.account);
        let a = env.engine_asset();
        if !percolator::band_rent::band_width_ok(a.effective_price, D).unwrap() && a.band_pin_since_slot != 0 {
            stuck = true;
            break;
        }
    }
    assert!(stuck, "reached the narrow-band floor with the pin clock running");
    let mut acct = env.svm.get_account(&env.market).unwrap();
    let r = state::asset_growth_range(&acct.data, 0).unwrap();
    acct.data[r.start + 44] |= percolator_prog::growth_v19::DEPTH_EVER | percolator_prog::growth_v19::DEPTH_DEX_PINNED;
    env.svm.set_account(env.market, acct).unwrap();
    let a = env.engine_asset();
    assert!(a.raw_oracle_target_price < a.effective_price, "still lagged");
    let r = env.trade_cpi(&long.0, long.1, &lp, -20_000 * POS_SCALE as i128);
    println!("LT1 floor (pinned) exit: {r:?}");
    assert!(r.is_ok(), "pinned asset at the band floor: favourable exit lands: {r:?}");
    assert_eq!(env.pos(long.1), 0);
    env.assert_conservation();
}

/// N-2 companion: at d = 100 the width floor (1,600) is below the cap law's own dead zone
/// (4 bps/slot is under one tick below 2,500), so one accrual segment cannot move the price
/// there; exits must stay open there too. The crank no longer freezes in the dead zone: it
/// carries the sub-tick remainder, so the mark still creeps toward the target.
#[test]
fn v22_band_cap_dead_zone_keeps_exits_open() {
    let mut env = Env::new(band_cfg());
    env.auth_mark();
    let lp = env.lp(10_000 * USD);
    let long = env.trader(1_000 * USD);
    env.poke_flat_asset_price(1_660);
    env.crank(lp.account).ok();
    env.trade_cpi(&long.0, long.1, &lp, 20_000 * POS_SCALE as i128).expect("open long ($33)");
    env.warp(1);
    env.push(1);
    let _ = env.crank(long.1);
    let _ = env.crank(lp.account);
    let a = env.engine_asset();
    // 4 bps of 1,660 is 0.664 ticks a slot. The asset was two slots behind, so the two cranks
    // above each accrued one slot: 1.328 ticks, one tick moved and the rest carried. Before
    // the carry each segment rounded to 0 and the mark stayed at 1,660 for good.
    assert_eq!(a.effective_price, 1_659, "two slots at 0.664 ticks a slot move one tick");
    assert!(a.raw_oracle_target_price < a.effective_price, "lagged");
    // A segment's cap step is still 0 ticks here, pinned or not (a certified book keeps
    // re-anchoring, so no pin clock can be required), and that is what keeps exits open.
    let r = env.trade_cpi(&long.0, long.1, &lp, -20_000 * POS_SCALE as i128);
    assert!(r.is_ok(), "exit in the cap dead zone lands: {r:?}");
    env.assert_conservation();
}

impl Env {
    fn sweep_dust(&mut self, portfolio: Pubkey, vault_lp: Pubkey) -> Result<u64, String> {
        let (payer, m) = (self.payer.pubkey(), self.market);
        self.send(
            ProgInstruction::SweepBandDustLeg { asset_index: 0 },
            vec![
                AccountMeta::new(payer, false),
                AccountMeta::new(m, false),
                AccountMeta::new(portfolio, false),
                AccountMeta::new(vault_lp, false),
            ],
            &[],
        )
    }

    /// STATE POKE (test only): edit the engine config words of the market account.
    fn poke_engine_config(&mut self, f: impl FnOnce(&mut percolator::V16ConfigAccount)) {
        let mut acct = self.svm.get_account(&self.market).unwrap();
        {
            let (_, g) = state::market_view_mut(&mut acct.data).unwrap();
            f(&mut g.header.config);
        }
        self.svm.set_account(self.market, acct).unwrap();
    }

    /// Tag 119: evict `victim`, then the taker's TradeCpi of `size_q`.
    fn evict_and_trade(
        &mut self,
        victim: Pubkey,
        taker: &Keypair,
        taker_account: Pubkey,
        lp: &Lp,
        size_q: i128,
    ) -> Result<u64, String> {
        let (a_id, _, a_epoch) = self.identity(taker_account);
        let (b_id, b_seq, b_epoch) = self.identity(lp.account);
        let market_id = self.market_id();
        let (m, mp) = (self.market, self.matcher_program);
        self.send(
            ProgInstruction::EvictAndTradeCpi {
                trade: Box::new(ProgInstruction::TradeCpi {
                    account_a_portfolio_id: a_id,
                    account_a_position_epoch: a_epoch,
                    account_b_portfolio_id: b_id,
                    account_b_position_epoch: b_epoch,
                    market_id,
                    account_b_matcher_sequence: b_seq,
                    asset_index: 0,
                    size_q,
                    fee_bps: 10_000,
                    limit_price: 0,
                    backing_fee_cap_bps: 10_000,
                }),
            },
            vec![
                AccountMeta::new(victim, false),
                AccountMeta::new(taker.pubkey(), true),
                AccountMeta::new(m, false),
                AccountMeta::new(taker_account, false),
                AccountMeta::new(lp.account, false),
                AccountMeta::new_readonly(mp, false),
                AccountMeta::new(lp.ctx, false),
                AccountMeta::new_readonly(lp.delegate, false),
            ],
            &[taker],
        )
    }

    fn equity(&self, p: Pubkey) -> i128 {
        let s = self.portfolio_state(p);
        s.capital as i128 + s.pnl
    }
}

/// N-1 dust sweep, tag 118 (wrapper): permissionless, but a leg at or above half the minimum
/// is not sweepable (NonProgress), and nothing is swept while the asset lags (21). The
/// positive case (a dust leg closed, slot freed) is the engine test
/// `band_dust_leg_becomes_sweepable_only_below_half_the_minimum`; the BPF fixture cannot reach
/// a >50% price fall in reasonable time at 4 bps/slot.
#[test]
fn v22_tag118_dust_sweep_refusals() {
    let ix = ProgInstruction::SweepBandDustLeg { asset_index: 3 };
    assert_eq!(ProgInstruction::decode(&ix.encode()).unwrap(), ix, "wire roundtrip");
    assert_eq!(ix.encode(), vec![118, 3, 0]);
    assert_eq!(percolator_prog::constants::TAG_SWEEP_BAND_DUST_LEG, 118, "111 / 112 / 116 / 117 are Wave D's");
    let mut env = Env::new(band_cfg());
    let (lp, long, short) = band_book(&mut env);
    let r = env.sweep_dust(long.1, lp.account);
    assert_err(&r, &code(PercolatorError::EngineNonProgress), "a $200 leg is not dust");
    // A dust leg can only be closed against the asset's BOUND vault LP.
    env.poke_engine_config(|c| c.band_min_leg_notional = percolator::V16PodU64::new(500 * USD as u64));
    let r = env.sweep_dust(long.1, short.1);
    assert_err(&r, &code(PercolatorError::VaultLpNotBound), "counterparty must be the bound vault LP");
    env.poke_engine_config(|c| c.band_min_leg_notional = percolator::V16PodU64::new(BAND_MIN_LEG));
    lagged_not_pinned(&mut env, short.1, lp.account);
    let r = env.sweep_dust(long.1, lp.account);
    assert_err(&r, &code(PercolatorError::EngineLockActive), "no sweep while lagged");
    assert_eq!(env.pos(long.1), 200 * Q, "untouched");
    env.assert_conservation();
}


/// Round-2 re-review N-6 (fixed): tag 118 closes the dust leg BILATERALLY against the bound
/// vault LP. `A` stays `ADL_ONE` on both sides, the swept account keeps its exact equity, and an
/// honest open still lands afterwards (the old unilateral reduce scaled the opposite side's
/// `A` and left the asset close-only, `AdlReduceOnly`).
#[test]
fn v22_tag118_bilateral_sweep_leaves_a_unchanged_and_the_market_open() {
    let mut env = Env::new(band_cfg());
    let (lp, long, short) = band_book(&mut env);
    // Test shortcut for a >50% fall: raise the market minimum so the $200 long is dust.
    env.poke_engine_config(|c| c.band_min_leg_notional = percolator::V16PodU64::new(500 * USD as u64));
    env.crank_current(long.1);
    env.crank_current(lp.account);
    let equity_before = env.equity(long.1);
    let short_leg_before = env.portfolio_state(short.1).legs.iter().find(|l| l.active).cloned().unwrap();
    let long_pos_before = env.pos(long.1);
    let pe = |env: &Env, k: Pubkey| state::read_portfolio_position_epoch(&env.svm.get_account(&k).unwrap().data).unwrap();
    let (victim_epoch0, lp_epoch0) = (pe(&env, long.1), pe(&env, lp.account));
    env.sweep_dust(long.1, lp.account).expect("bilateral dust sweep");
    // AUD-S1-23: the swept victim's position changed without its owner, so its position_epoch
    // advances (a stale owner-signed action built before the sweep is refused); the vault LP
    // (no owner-signed retained actions) is not advanced.
    assert_eq!(pe(&env, long.1), victim_epoch0 + 1, "S1-23: sweep advances the victim's position_epoch");
    assert_eq!(pe(&env, lp.account), lp_epoch0, "the vault LP's epoch is untouched");
    // v2.2 fill events: one REDUCE (reason 4, tag 118) closing the whole leg against the LP at P_last.
    assert_eq!(
        env.events(),
        vec![fill_events::Event::Reduce {
            ix_tag: 118,
            market: env.market,
            portfolio: long.1,
            counterparty: lp.account,
            asset_index: 0,
            asset_gen: env.market_id(),
            reason: 4,
            signed_reduced_q: -long_pos_before,
            price_e6: env.engine_asset().effective_price,
        }]
    );
    assert_eq!(env.pos(long.1), 0, "the dust leg is closed");
    assert_eq!(env.equity(long.1), equity_before, "no fee, no value moved: exact equity kept");
    let a = env.engine_asset();
    assert_eq!((a.a_long, a.a_short), (percolator::ADL_ONE, percolator::ADL_ONE), "A unchanged");
    assert_eq!(
        env.portfolio_state(short.1).legs.iter().find(|l| l.active).cloned().unwrap(),
        short_leg_before,
        "nobody else's leg was scaled"
    );
    assert_eq!(env.pos(lp.account), 100 * Q, "the LP absorbed the leg (net of the short taker)");
    // The market is still open: an honest newcomer's open lands (once the LP has re-authorized
    // its non-position-synced matcher after the out-of-matcher sweep, port135).
    env.reauth_lp_matcher(&lp);
    env.poke_engine_config(|c| c.band_min_leg_notional = percolator::V16PodU64::new(BAND_MIN_LEG));
    let honest = env.trader(1_000 * USD);
    env.trade_cpi(&honest.0, honest.1, &lp, 30 * Q).expect("honest open after the sweep");
    env.assert_conservation();
}

/// J-20261116 forced-reduce units: the engine applies a trade `size_q` to the leg's ADL-EFFECTIVE
/// quantity (`plan_delta`: `next_effective = current_effective + delta`), but
/// `band_forced_reduce_against_vault_lp` sized the close from the RAW basis. With `A < ADL_ONE`
/// (effective 75 < basis 100) a whole-leg sweep asked for 100 and flipped the leg to 25 on the other
/// side instead of closing it.
#[test]
fn v22_tag118_sweep_closes_an_adl_scaled_leg_exactly() {
    let mut env = Env::new(band_cfg());
    env.auth_mark();
    let lp = env.lp(10_000 * USD);
    let long = env.trader(1_000 * USD);
    env.trade_cpi(&long.0, long.1, &lp, 100 * Q).expect("open long");
    assert_eq!(env.pos(lp.account), -100 * Q, "the LP holds the mirror short");
    env.crank_current(long.1);
    env.crank_current(lp.account);
    // ADL fixture: both sides at A = 3/4, so the 100 Q long (and the LP's 100 Q short) is 75 Q
    // effective; the side aggregates follow. Closing the victim's whole leg takes BOTH legs to
    // exactly zero, so neither side flips or grows (either is refused under A < ADL_ONE).
    {
        let mut acct = env.svm.get_account(&env.market).unwrap();
        {
            let (_, g) = state::market_view_mut(&mut acct.data).unwrap();
            let a = &mut g.markets[0].engine.asset;
            let three_quarters = percolator::ADL_ONE / 4 * 3;
            a.a_long = percolator::V16PodU128::new(three_quarters);
            a.a_short = percolator::V16PodU128::new(three_quarters);
            a.oi_eff_long_q = percolator::V16PodU128::new(a.oi_eff_long_q.get() / 4 * 3);
            a.oi_eff_short_q = percolator::V16PodU128::new(a.oi_eff_short_q.get() / 4 * 3);
        }
        env.svm.set_account(env.market, acct).unwrap();
    }
    assert_eq!(env.pos(long.1), 100 * Q, "the stored (basis) leg is 100 Q, the effective 75 Q");
    env.poke_engine_config(|c| c.band_min_leg_notional = percolator::V16PodU64::new(500 * USD as u64));
    env.sweep_dust(long.1, lp.account).expect("sweep of an ADL-scaled dust leg");
    assert_eq!(env.pos(long.1), 0, "the whole leg is closed, not flipped to the other side");
    assert_eq!(env.pos(lp.account), 0, "the LP's mirror leg is closed with it");
}

/// Round-2 re-review N-1b: eviction of a small leg (tag 119). With the long side full
/// (cap poked to 2 for the test), an honest taker bringing >= 2x the smallest leg gets in: the
/// evicted leg is closed against the bound vault LP at the mark with no fee (its account keeps
/// its exact equity), then the taker's own TradeCpi lands. Too small a fill, a side that is
/// not full, or a victim on the other side are refused (111) and nothing is evicted.
#[test]
fn v22_tag119_eviction_lets_an_honest_trader_into_a_full_side() {
    let mut env = Env::new(band_cfg());
    env.auth_mark();
    let lp = env.lp(10_000 * USD);
    let a = env.trader(1_000 * USD);
    let b = env.trader(1_000 * USD);
    let honest = env.trader(1_000 * USD);
    let short = env.trader(1_000 * USD);
    env.trade_cpi(&a.0, a.1, &lp, 10 * Q).expect("filler a ($10, the minimum)");
    env.trade_cpi(&b.0, b.1, &lp, 10 * Q).expect("filler b");
    env.trade_cpi(&short.0, short.1, &lp, -10 * Q).expect("a short, for the wrong-side control");
    env.poke_engine_config(|c| c.band_max_positions_per_side = percolator::V16PodU64::new(2));
    // Locked out without eviction.
    let r = env.trade_cpi(&honest.0, honest.1, &lp, 30 * Q);
    assert_err(&r, &code(PercolatorError::PriceBandPositionCap), "the long side is full");
    // Refusals: under 2x the victim, and a victim on the other side.
    let r = env.evict_and_trade(a.1, &honest.0, honest.1, &lp, 19 * Q);
    assert_err(&r, &code(PercolatorError::PriceBandPositionCap), "19 < 2 x 10");
    let r = env.evict_and_trade(short.1, &honest.0, honest.1, &lp, 30 * Q);
    assert_err(&r, &code(PercolatorError::PriceBandPositionCap), "victim on the other side");
    assert_eq!(env.pos(a.1), 10 * Q, "nothing was evicted by the refused attempts");
    // The eviction.
    let equity_before = env.equity(a.1);
    let pe = |env: &Env, k: Pubkey| state::read_portfolio_position_epoch(&env.svm.get_account(&k).unwrap().data).unwrap();
    let victim_epoch0 = pe(&env, a.1);
    env.evict_and_trade(a.1, &honest.0, honest.1, &lp, 30 * Q).expect("evict + open");
    // AUD-S1-23: the evicted victim's position changed without its owner.
    assert_eq!(pe(&env, a.1), victim_epoch0 + 1, "S1-23: eviction advances the victim's position_epoch");
    // v2.2 fill events: REDUCE (the victim's whole leg, tag 119, reason 5) then the taker's FILL
    // (the inner TradeCpi reports its own tag 10), in execution order.
    let evs = env.events();
    assert_eq!(evs.len(), 2, "{evs:?}");
    assert_eq!(
        evs[0],
        fill_events::Event::Reduce {
            ix_tag: 119,
            market: env.market,
            portfolio: a.1,
            counterparty: lp.account,
            asset_index: 0,
            asset_gen: env.market_id(),
            reason: 5,
            signed_reduced_q: -10 * Q,
            price_e6: env.engine_asset().effective_price,
        }
    );
    let fill_events::Event::Fill { ix_tag, taker, lp: ev_lp, recs, .. } = &evs[1] else {
        panic!("expected the inner trade's FILL: {evs:?}")
    };
    assert_eq!((*ix_tag, *taker, *ev_lp), (10, honest.1, lp.account));
    assert_eq!(recs.len(), 1);
    assert_eq!((recs[0].requested_q, recs[0].executed_q), (30 * Q, 30 * Q));
    assert_eq!(env.pos(a.1), 0, "the smallest leg was closed");
    assert_eq!(env.equity(a.1), equity_before, "the evicted account lost nothing but the position");
    assert_eq!(env.pos(honest.1), 30 * Q, "the honest trader is in");
    let asset = env.engine_asset();
    assert_eq!((asset.a_long, asset.a_short), (percolator::ADL_ONE, percolator::ADL_ONE));
    // Side not full: no eviction (b closes, then the same attempt is refused).
    env.reauth_lp_matcher(&lp);
    env.trade_cpi(&b.0, b.1, &lp, -10 * Q).expect("b leaves");
    let late = env.trader(1_000 * USD);
    let r = env.evict_and_trade(honest.1, &late.0, late.1, &lp, 80 * Q);
    assert_err(&r, &code(PercolatorError::PriceBandPositionCap), "the side is not full");
    env.trade_cpi(&late.0, late.1, &lp, 80 * Q).expect("an ordinary open lands on a free slot");
    env.assert_conservation();
}

// ===========================================================================
// SENTINEL round 3: tag 119 adversarial tests (ported from the review)
// ===========================================================================

fn sec_full_long_side(env: &mut Env) -> (Lp, (Keypair, Pubkey), (Keypair, Pubkey)) {
    env.auth_mark();
    let lp = env.lp(10_000 * USD);
    let small = env.trader(1_000 * USD);
    let whale = env.trader(1_000 * USD);
    env.trade_cpi(&small.0, small.1, &lp, 10 * Q).expect("filler ($10 = the minimum)");
    env.trade_cpi(&whale.0, whale.1, &lp, 40 * Q).expect("a bigger honest trader ($40)");
    env.poke_engine_config(|c| c.band_max_positions_per_side = percolator::V16PodU64::new(2));
    (lp, small, whale)
}

/// Ported from the round-3 review (N-8 evidence). The victim is caller-chosen, so this $40 leg
/// can be evicted while a $10 leg stays. After the N-8 bound that is only possible because $40
/// is EXACTLY 4x the $10 minimum (the boundary); `v22_tag119_only_small_legs_are_evictable`
/// shows a $41 leg cannot be evicted by anyone.
#[test]
fn sec4_tag119_can_target_a_chosen_larger_victim_not_just_the_smallest() {
    let mut env = Env::new(band_cfg());
    let (lp, small, whale) = sec_full_long_side(&mut env);
    let attacker = env.trader(1_000 * USD);
    let lp_before = env.pos(lp.account);
    // evict the WHALE ($40) with an $80+ open, although a smaller leg ($10) exists on the side
    let r = env.evict_and_trade(whale.1, &attacker.0, attacker.1, &lp, 85 * Q);
    eprintln!("SEC4 targeted eviction of the $40 trader while a $10 leg exists: {r:?}");
    assert!(r.is_ok(), "caller-chosen victim accepted: {r:?}");
    assert_eq!(env.pos(whale.1), 0, "the chosen victim was force-closed");
    assert_eq!(env.pos(small.1), 10 * Q, "the smallest leg was NOT the one evicted");
    // what the LP absorbed: victim's +40 (it buys) and the attacker's -85 (it sells)
    let lp_after = env.pos(lp.account);
    eprintln!("SEC4 LP inventory {} -> {} (delta {} = -85 + 40)", lp_before / Q, lp_after / Q, (lp_after - lp_before) / Q);
    assert_eq!(lp_after - lp_before, -(85 * Q) + 40 * Q);
    env.assert_conservation();
}

#[test]
fn sec4_tag119_refused_while_lagged_and_while_pinned() {
    // lagged, not pinned
    let mut env = Env::new(band_cfg());
    let (lp, small, _w) = sec_full_long_side(&mut env);
    let attacker = env.trader(1_000 * USD);
    env.warp(1);
    env.push(PRICE * 1_005 / 1_000);
    env.crank(small.1).expect("crank");
    env.crank(lp.account).expect("crank lp");
    let a = env.engine_asset();
    assert!(a.raw_oracle_target_price != a.effective_price);
    let r = env.evict_and_trade(small.1, &attacker.0, attacker.1, &lp, 25 * Q);
    assert_err(&r, &code(PercolatorError::EngineLockActive), "tag 119 while lagged");
    assert_eq!(env.pos(small.1), 10 * Q, "nothing evicted");
    // pinned at the band edge (uncertified book, target +30%)
    let mut env = Env::new(band_cfg());
    let (lp, small, _w) = sec_full_long_side(&mut env);
    let attacker = env.trader(1_000 * USD);
    let target = PRICE * 13 / 10;
    for _ in 0..60 {
        env.warp(1);
        env.push(target);
        let _ = env.crank(lp.account);
    }
    assert!(env.engine_asset().band_pin_since_slot != 0, "pinned");
    let r = env.evict_and_trade(small.1, &attacker.0, attacker.1, &lp, 25 * Q);
    assert_err(&r, &code(PercolatorError::EngineLockActive), "tag 119 while pinned");
}

/// Tag 119 frees a slot only from a SMALL filler leg (notional <= 4x the market minimum, N-8):
/// each eviction costs the filler its slot, and an honest entrant pays >= 2x the victim's
/// notional. It does NOT stop a filler whose legs are all above 4x the minimum: those can never
/// be evicted and lock the side (prog#572). Since #572 such a held full side pays the maximum
/// holding rent to the vault LP (slot-occupancy rent, `r572_hedged_cap_filler_pays_occupancy_rent_to_the_vault_lp`);
/// it is priced, not prevented.
/// Cost of evicting a victim of notional N: the evictor's own trade fee and exposure on 2N.
#[test]
fn sec4_tag119_evictor_cost_and_no_profit_from_evict_then_reverse() {
    let mut env = Env::new(band_cfg());
    let (lp, small, _w) = sec_full_long_side(&mut env);
    let attacker = env.trader(1_000 * USD);
    let eq_attacker = env.equity(attacker.1);
    let eq_victim = env.equity(small.1);
    env.evict_and_trade(small.1, &attacker.0, attacker.1, &lp, 25 * Q).expect("evict + open");
    assert_eq!(env.equity(small.1), eq_victim, "victim equity untouched (no fee, mark price)");
    env.reauth_lp_matcher(&lp);
    // reverse immediately: close the new leg
    env.trade_cpi(&attacker.0, attacker.1, &lp, -25 * Q).expect("evictor closes at the same mark");
    let eq_after = env.equity(attacker.1);
    eprintln!("SEC4 evict->open->close round trip: attacker equity {} -> {} (fees paid {})", eq_attacker, eq_after, eq_attacker - eq_after);
    assert!(eq_after <= eq_attacker, "round trip must not profit");
    env.assert_conservation();
}


/// Round-3 re-review N-8: only a SMALL leg is evictable (notional <= 4x the market minimum).
/// A $41 trader on a full side cannot be displaced even by a taker bringing 20x its size
/// (111, nothing evicted), while the $10 filler next to it can; $40 (exactly 4x) is the
/// boundary and is still evictable.
#[test]
fn v22_tag119_only_small_legs_are_evictable() {
    let mut env = Env::new(band_cfg());
    env.auth_mark();
    let lp = env.lp(100_000 * USD);
    let small = env.trader(1_000 * USD);
    let big = env.trader(1_000 * USD);
    env.trade_cpi(&small.0, small.1, &lp, 10 * Q).expect("filler at the $10 minimum");
    env.trade_cpi(&big.0, big.1, &lp, 41 * Q).expect("an honest $41 trader (> 4x the minimum)");
    env.poke_engine_config(|c| c.band_max_positions_per_side = percolator::V16PodU64::new(2));
    let whale = env.trader(10_000 * USD);
    // 20x the victim: still refused, because the victim is above 4x the minimum.
    let r = env.evict_and_trade(big.1, &whale.0, whale.1, &lp, 820 * Q);
    assert_err(&r, &code(PercolatorError::PriceBandPositionCap), "a $41 leg is not evictable");
    assert_eq!(env.pos(big.1), 41 * Q, "nothing was evicted");
    // The same taker can take the small filler's slot instead.
    env.evict_and_trade(small.1, &whale.0, whale.1, &lp, 820 * Q).expect("evict the $10 filler");
    assert_eq!(env.pos(small.1), 0);
    assert_eq!(env.pos(big.1), 41 * Q, "the larger honest trader is untouched");
    assert_eq!(env.pos(whale.1), 820 * Q);
    env.assert_conservation();
}

/// Round-3 re-review, LP exemptions (wrapper half): only the asset's RECORDED bound vault LP is
/// the exempt maker. A second matcher LP that is not the bound one cannot take a new fill on
/// the bound asset at all, and cannot be named as the counterparty of a forced close
/// (`VaultLpNotBound`, pinned in `v22_tag118_dust_sweep_refusals`).
#[test]
fn v22_only_the_bound_vault_lp_is_the_exempt_maker() {
    let mut env = Env::new(band_cfg());
    env.auth_mark();
    let other = env.lp(10_000 * USD); // bound first ...
    let lp = env.lp(10_000 * USD); // ... then the binding moves to this LP (state poke)
    let t = env.trader(1_000 * USD);
    let r = env.trade_cpi(&t.0, t.1, &other, 30 * Q);
    assert!(r.is_err(), "a non-bound LP is not a counterparty on a bound band asset: {r:?}");
    env.trade_cpi(&t.0, t.1, &lp, 30 * Q).expect("the bound vault LP fills");
    // Sub-minimum NET position: allowed for the bound LP only (the taker leg stays >= minimum).
    let u = env.trader(1_000 * USD);
    env.trade_cpi(&u.0, u.1, &lp, -25 * Q).expect("bound LP nets to $5");
    assert_eq!(env.pos(lp.account), -5 * Q);
    env.assert_conservation();
}

/// S10 CU probe: tag 106 (`handle_settle_holding_rent`) is the second production entry point that
/// runs the engine's Refresh crank, so it carries the S10 move budget. Prints the cost of the
/// trader settle and of the vault-LP settle; the same probe on the base tree gives the delta.
#[test]
fn s10_cu_settle_holding_rent() {
    let mut env = Env::new(band_cfg());
    env.auth_mark();
    let lp = env.lp(1_000 * USD);
    let taker = env.trader(1_000 * USD);
    env.trade_cpi(&taker.0, taker.1, &lp, 800 * Q).expect("crowd open");
    for _ in 0..100 {
        env.warp(1);
        env.push(PRICE);
        env.crank_current(taker.1);
    }
    env.warp(1);
    env.push(PRICE);
    let cu_taker = env.settle_rent(taker.1, lp.account).expect("tag 106, taker");
    env.warp(1);
    env.push(PRICE);
    let cu_lp = env.settle_rent(lp.account, lp.account).expect("tag 106, vault LP");
    println!("S10RENT tag 106 settle_holding_rent: taker {cu_taker} CU, vault LP {cu_lp} CU");
    assert!(cu_taker < 400_000 && cu_lp < 400_000, "tag 106 stays far inside the budget even with two firings (+66k)");
}

// ---------------------------------------------------------------------------
// v2.2 growth overnight (2026-10-14) §1.1-1.3: G8 depth, per-market clamp predicate,
// graduation ceiling + ratchet. Every test pairs the refused / unchanged case with its
// control.
// ---------------------------------------------------------------------------

const DEPTH_T1: u64 = percolator_prog::growth_v19::DEPTH_TIER1_E6;
const DEPTH_EVER: u8 = percolator_prog::growth_v19::DEPTH_EVER;
const DEPTH_PREV_REAL: u8 = percolator_prog::growth_v19::DEPTH_PREV_REAL;

impl Env {
    /// Tag 63's 44-byte form `[depth_mode u8][depth_e6 u64]`, at the current slot.
    fn push_depth(&mut self, mark_e6: u64, depth_mode: u8, depth_e6: u64) -> Result<u64, String> {
        let admin = self.admin.insecure_clone();
        let seq = self.oracle_seq() + 1;
        let (m, slot) = (self.market, self.slot);
        self.send(
            ProgInstruction::PushAuthMarkDepth {
                market_id: 1,
                asset_index: 0,
                now_slot: slot,
                mark_e6,
                observation_sequence: seq,
                depth_mode,
                depth_e6,
            },
            vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(m, false)],
            &[&admin],
        )
    }

    /// Raw tag-63 bytes (any length), signed by the oracle authority.
    fn push_raw(&mut self, data: Vec<u8>) -> Result<u64, String> {
        let admin = self.admin.insecure_clone();
        let m = self.market;
        let instruction = Instruction {
            program_id: self.program_id,
            accounts: vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(m, false)],
            data,
        };
        self.svm.expire_blockhash();
        let tx = Transaction::new_signed_with_payer(
            &[instruction],
            Some(&self.payer.pubkey()),
            &[&self.payer, &admin],
            self.svm.latest_blockhash(),
        );
        self.svm.send_transaction(tx).map(|m| m.compute_units_consumed).map_err(|e| format!("{e:?}"))
    }

    /// Two attested pushes of the same depth in two consecutive slots (the effective depth is
    /// the min of the last two samples, which W-L2 requires to be in distinct slots). Advances
    /// the clock by one slot.
    fn depth_twice(&mut self, depth_e6: u64) {
        self.push_depth(PRICE, 1, depth_e6).expect("attested push 1");
        self.warp(1);
        self.push_depth(PRICE, 1, depth_e6).expect("attested push 2");
    }

    /// A further deposit into an existing portfolio.
    fn deposit_to(&mut self, owner: &Keypair, portfolio: Pubkey, amount: u128) {
        let source = self.key();
        let mint = self.mint;
        self.svm
            .set_account(
                source,
                Account {
                    lamports: 1_000_000_000,
                    data: make_token_data(mint, owner.pubkey(), amount as u64),
                    owner: spl_token::ID,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        let (portfolio_id, expected_sequence, _) = self.identity(portfolio);
        let (m, v) = (self.market, self.vault);
        self.send(
            ProgInstruction::Deposit { portfolio_id, expected_sequence, amount },
            vec![
                AccountMeta::new(owner.pubkey(), true),
                AccountMeta::new(m, false),
                AccountMeta::new(portfolio, false),
                AccountMeta::new(source, false),
                AccountMeta::new(v, false),
                AccountMeta::new_readonly(spl_token::ID, false),
            ],
            &[owner],
        )
        .expect("deposit");
    }

    fn growth_raw(&self) -> Option<state::AssetGrowthV19> {
        state::read_asset_growth(&self.svm.get_account(&self.market).unwrap().data, 0, self.engine_imr).unwrap()
    }

    fn clock_slot(&self) -> u64 {
        self.svm.get_sysvar::<solana_sdk::clock::Clock>().slot
    }
}

fn env_with_launch(cfg: Cfg, l_launch: u16) -> Env {
    L_LAUNCH.with(|l| l.set(l_launch));
    let env = Env::new(cfg);
    L_LAUNCH.with(|l| l.set(1_000));
    env
}

/// (a) Tag 63 wire: the 35 B form still works and ZEROES the stored depth (moving the old one to
/// `depth_prev_e6`); the 44 B attested form stores depth, source 1 and the authenticated slot;
/// mode 2 (and mode 0 with a non-zero depth) is refused with DepthInputInvalid (128); a length
/// other than 35 / 44 / 36 / 45 (the D8 HELD-flag forms) is refused, as is a flag other than 0 / 1; on a growth-OFF asset (STATE POKE: growth record zeroed) a
/// 44 B push lands and writes NO growth byte.
#[test]
fn g8_push_auth_mark_wire_35_44_and_mode_refusals() {
    let mut env = Env::new(band_cfg());
    env.auth_mark();
    let g0 = env.growth();
    assert_eq!((g0.depth_e6, g0.depth_prev_e6, g0.depth_slot, g0.depth_source), (0, 0, 0, 0));
    env.warp(3);
    env.push_depth(PRICE, 1, 30_000_000_000).expect("44 B attested push");
    let g = env.growth();
    assert_eq!((g.depth_e6, g.depth_prev_e6, g.depth_source), (30_000_000_000, 0, 1));
    assert_eq!(g.depth_slot, env.clock_slot(), "stamped with the authenticated slot");
    env.warp(1);
    env.push_depth(PRICE, 1, 40_000_000_000).expect("second attested push");
    let g = env.growth();
    assert_eq!((g.depth_e6, g.depth_prev_e6), (40_000_000_000, 30_000_000_000), "previous depth moves to prev");
    // R2.1: the pair (30k, 40k) in two slots was a fresh effective depth: DEPTH_EVER is set
    // and the last good depth is min(30k, 40k).
    assert_eq!(g.depth_source, 1 | DEPTH_PREV_REAL | DEPTH_EVER);
    // R2-M1 + round 3 D-I1: the market's FIRST fresh reading is clamped to T1 / 16 (tier 0)
    assert_eq!((g.depth_last_good_e6, g.depth_last_good_slot), ((DEPTH_T1 - 1) / 16, env.clock_slot()));
    // The 35 B form zeroes the depth (absent is never stale-but-trusted); DEPTH_EVER and the
    // last good depth stay (the sticky cap's input).
    env.warp(1);
    env.push(PRICE);
    let g = env.growth();
    assert_eq!((g.depth_e6, g.depth_prev_e6, g.depth_source), (0, 40_000_000_000, DEPTH_EVER | DEPTH_PREV_REAL));
    assert_eq!(g.depth_last_good_e6, (DEPTH_T1 - 1) / 16);
    assert_eq!(g.depth_slot, env.clock_slot());
    // 44 B with mode 0 and depth 0 is the explicit "none" form.
    env.push_depth(PRICE, 0, 0).expect("44 B mode 0");
    assert_eq!(env.growth().depth_e6, 0);
    // Refusals: mode 2, mode 255, mode 0 with a depth; the sequence is not consumed.
    let seq = env.oracle_seq();
    for (mode, d) in [(2u8, 1u64), (255, 0), (0, 1)] {
        let r = env.push_depth(PRICE, mode, d);
        assert_err(&r, &code(PercolatorError::DepthInputInvalid), "invalid depth mode");
    }
    assert_eq!(code(PercolatorError::DepthInputInvalid), "Custom(128)");
    assert_eq!(env.oracle_seq(), seq, "a refused push changes nothing");
    // Lengths other than 35 / 44: refused (InvalidInstructionData), never decoded as a depth.
    let full = ProgInstruction::PushAuthMarkDepth {
        market_id: 1, asset_index: 0, now_slot: env.slot, mark_e6: PRICE,
        observation_sequence: seq + 1, depth_mode: 1, depth_e6: 5,
    }
    .encode();
    assert_eq!(full.len(), 44);
    // D8 (prog#838): 36 B (35 B + flag) and 45 B (44 B + flag) are the HELD-flag forms; the flag must be 0 or 1.
    for len in [37usize, 40, 43, 46] {
        let mut d = full.clone();
        d.resize(len, 0);
        let r = env.push_raw(d);
        assert!(r.as_ref().is_err_and(|e| e.contains("InvalidInstructionData")), "len {len}: {r:?}");
    }
    for len in [36usize, 45] {
        let mut d = full.clone();
        d.resize(len - 1, 0);
        d.push(2);
        let r = env.push_raw(d);
        assert!(r.as_ref().is_err_and(|e| e.contains("InvalidInstructionData")), "len {len} flag 2: {r:?}");
    }
    let short = ProgInstruction::PushAuthMark {
        market_id: 1, asset_index: 0, now_slot: env.slot, mark_e6: PRICE, observation_sequence: seq + 1,
    }
    .encode();
    assert_eq!(short.len(), 35);
    // Growth OFF (STATE POKE: zero the record): a 44 B push lands and writes no growth byte.
    let mut acc = env.svm.get_account(&env.market).unwrap();
    let r = state::asset_growth_range(&acc.data, 0).unwrap();
    for b in &mut acc.data[r.clone()] {
        *b = 0;
    }
    env.svm.set_account(env.market, acc).unwrap();
    env.warp(1);
    env.push_depth(PRICE, 1, 30_000_000_000).expect("44 B push on a growth-OFF asset");
    let acc = env.svm.get_account(&env.market).unwrap();
    assert!(acc.data[r].iter().all(|b| *b == 0), "growth OFF: the record stays all-zero");
    assert!(env.growth_raw().is_none());
}

/// (b) NEGATIVE CONTROL for (c): an OFF-BAND growth market (r_gap declared, no engine band, so
/// the clamp predicate is false). Whatever the depth (tier 1, fresh) and the capital (8x the
/// launch reference), the ceiling stays at L_launch = 3x: the record's graduation fields are
/// never written by the ratchet, and a 3.5x open is refused while a 2.9x open lands.
#[test]
fn g8_off_band_ceiling_stays_launch_whatever_depth_and_capital() {
    let mut env = env_with_launch(Cfg { slots: 1, phase4: None, r_gap: 400 }, 300);
    env.auth_mark();
    let lp = env.lp(1_000 * USD);
    let lp_owner = lp.owner.insecure_clone();
    let g0 = env.growth();
    assert_eq!((g0.l_launch_x100, g0.ceil_x100, g0.flags), (300, 300, percolator_prog::growth_v19::GROWTH_FLAG_R3_LAYOUT));
    env.depth_twice(5 * DEPTH_T1);
    env.deposit_to(&lp_owner, lp.account, 7_000 * USD);
    env.warp(9_001);
    env.depth_twice(5 * DEPTH_T1);
    // jobgate (j45 restated): an off-band market WITH a depth source now takes the κ_eff·depth cap
    // too, so the taker is sized under it ($1 margin: 3.5x = 3.5 units): the ceiling, not
    // capacity, must be what refuses 3.5x. Was $100 / 350 units, which only fit because depth
    // was ignored off-band (the rule j45 removes).
    let cap = cap_q_of(env.growth().depth_last_good_e6);
    let open35 = 35 * Q / 10;
    eprintln!("off-band depth cap {cap} q; 3.5x of $1 = {open35} q");
    assert!(2 * open35 as u64 <= cap, "sized under the off-band depth cap ({cap})");
    let taker = env.trader(USD);
    let r = env.trade_cpi(&taker.0, taker.1, &lp, open35);
    assert_err(&r, &code(PercolatorError::GrowthLeverageExceeded), "off-band: 3.5x over the 3x launch ceiling");
    env.trade_cpi(&taker.0, taker.1, &lp, 29 * Q / 10).expect("control: 2.9x inside the launch ceiling");
    let g = env.growth();
    assert_eq!((g.ceil_x100, g.ceil_slot), (g0.ceil_x100, g0.ceil_slot), "never ratcheted off-band");
    assert_eq!(g.depth_source, 1 | DEPTH_PREV_REAL | DEPTH_EVER, "the depth is stored (and, j45, caps N_cap) off-band");
}

/// (c) Band market (clamp-enforced, L_tier 10x), L_launch 3x, tier-1 attested depth (venue tier
/// 1), LP book $30k (book tier 1, `>= $25k`): tier = min(1, 1) = 1, target = L1 = 5x (R2.1). The
/// ceiling climbs at most +1x per 9,000 slots (3x -> 4x -> 5x and stops at L_table(1)), and falls
/// at once when the depth becomes absent (35 B push) and when it goes stale (> 150 slots); the
/// gate follows (3.5x refused at 3x, admitted at 5x, refused again after the fall). Security
/// review F-1 fix A: "down at once" -- the stale read binds in the SAME slot before any writer
/// runs (negative control: the round-3 1x-per-call descent admits 3.5x at an in-force 4x).
#[test]
fn g8_band_ceiling_climbs_one_step_per_epoch_and_falls_on_absent_or_stale_depth() {
    let mut env = env_with_launch(band_cfg(), 300);
    env.auth_mark();
    let lp = env.lp(1_000 * USD);
    let lp_owner = lp.owner.insecure_clone();
    let g0 = env.growth();
    assert_eq!((g0.l_launch_x100, g0.ceil_x100, g0.flags), (300, 300, percolator_prog::growth_v19::GROWTH_FLAG_R3_LAYOUT));
    let s0 = g0.ceil_slot;
    env.depth_twice(5 * DEPTH_T1);
    // First evaluation: no climb (round 3: no c_launch snapshot; the bind stamp makes the first
    // climb wait a full epoch).
    env.settle_rent(lp.account, lp.account).expect("tag 106: ratchet site");
    let g = env.growth();
    assert_eq!((g.ceil_x100, g.ceil_slot), (300, s0));
    // C_m $33k: book tier 1 PAST its round-3 ramp ($25k -> $31.25k), so the target is L1 = 5x
    // exactly (at $30k the smoothed target would be 4.6x)
    env.deposit_to(&lp_owner, lp.account, 32_000 * USD);
    // The gate reads min(stored 3x, target 5x): 3.5x is still refused.
    // Interim κ cap: the first reading is T1/16 = $1,562 at tier 0, so N_cap is 253 bps of it
    // (39.5 units); the taker is $5 margin so 3.5x (17.5 units, under half the capped N_cap) is
    // the same leverage as before and is refused by the ceiling, not clipped by capacity.
    let open35 = 35 * Q / 10 * 5; // 3.5x of $5 = 17.5 units
    assert!(2 * open35 as u64 <= cap_q_of(env.growth().depth_last_good_e6), "sized under the capped N_cap");
    let taker = env.trader(5 * USD);
    let r = env.trade_cpi(&taker.0, taker.1, &lp, open35);
    assert_err(&r, &code(PercolatorError::GrowthLeverageExceeded), "stored ceiling 3x binds");
    // Up to one slot before the epoch boundary: no climb.
    let to = s0 + 8_998 - env.slot;
    env.warp(to);
    env.depth_twice(5 * DEPTH_T1); // ends at s0 + 8,999
    env.settle_rent(lp.account, lp.account).expect("tag 106");
    assert_eq!(env.growth().ceil_x100, 300, "inside the epoch: no climb");
    // R2-M1 / D-L2 + round 3 D-I1 / GAP-5: the venue depth starts at T1 / 16 and doubles once
    // per 9,000 slots of HELD depth (a full time-weighted window); while it is below T1 (tier 0)
    // the ceiling stays at launch; in the window it reaches T1 the ceiling takes one step.
    let mut windows = 0;
    loop {
        let c = env.epoch_step(&lp, 5 * DEPTH_T1);
        windows += 1;
        if env.growth().depth_last_good_e6 >= DEPTH_T1 {
            break;
        }
        assert_eq!(c, 300, "tier 0: launch");
        assert!(windows < 6, "T1 / 16 -> T1 in five doublings");
    }
    // (T1 - 1) / 16 * 16 = T1 - 16 atoms: the fifth doubling crosses T1
    assert_eq!(windows, 5, "T1 / 16 -> T1: five doublings");
    let g = env.growth();
    assert_eq!((g.ceil_x100, g.ceil_slot), (400, env.clock_slot()), "one step at the boundary");
    env.settle_rent(lp.account, lp.account).expect("tag 106 again, same slot");
    assert_eq!(env.growth().ceil_x100, 400, "one step per epoch, not per call");
    assert_eq!(env.epoch_step(&lp, 5 * DEPTH_T1), 500);
    assert_eq!(env.epoch_step(&lp, 5 * DEPTH_T1), 500, "capped at L_table(1) = 5x, not 6x");
    // Stale depth (no position held yet, same slot): the stored ceiling is 5x but the depth's
    // stamp is 151 slots old (STATE POKE: one past DEPTH_MAX_AGE_SLOTS), so the GATE alone
    // (min(stored, live target)) refuses 3.5x.
    let mut acc = env.svm.get_account(&env.market).unwrap();
    let mut g = state::read_asset_growth(&acc.data, 0, ENGINE_IMR).unwrap().unwrap();
    let fresh_slot = g.depth_slot;
    g.depth_slot = env.clock_slot() - 151;
    state::write_asset_growth(&mut acc.data, 0, &g, ENGINE_IMR).unwrap();
    env.svm.set_account(env.market, acc).unwrap();
    let r = env.trade_cpi(&taker.0, taker.1, &lp, open35);
    assert_err(&r, &code(PercolatorError::GrowthLeverageExceeded), "stale depth (151 slots) -> launch at once");
    // Control: 150 slots old is still fresh -> 5x.
    let mut acc = env.svm.get_account(&env.market).unwrap();
    let mut g = state::read_asset_growth(&acc.data, 0, ENGINE_IMR).unwrap().unwrap();
    g.depth_slot = env.clock_slot() - 150;
    state::write_asset_growth(&mut acc.data, 0, &g, ENGINE_IMR).unwrap();
    env.svm.set_account(env.market, acc).unwrap();
    let t3 = env.trader(100 * USD);
    let mut probe = env.svm.get_account(&env.market).unwrap();
    let saved = probe.clone();
    let _ = fresh_slot;
    // Absent depth (a 35 B push): the stored ceiling falls at once (fall-only writer) and the
    // gate refuses 3.5x.
    env.push(PRICE);
    assert_eq!(env.growth().ceil_x100, 300, "absent depth -> launch at once");
    let r = env.trade_cpi(&t3.0, t3.1, &lp, 350 * Q);
    assert_err(&r, &code(PercolatorError::GrowthLeverageExceeded), "after the fall 3.5x is refused");
    // Back to the 150-slot-old fresh depth and the 5x stored ceiling (restore the pre-push
    // market account, STATE POKE): the 3.5x open lands.
    probe.data.copy_from_slice(&saved.data);
    env.svm.set_account(env.market, probe).unwrap();
    env.trade_cpi(&t3.0, t3.1, &lp, 350 * Q).expect("3.5x under the graduated 5x ceiling (depth 150 slots old)");
    env.assert_conservation();
}

/// (e) The κ depth cap clips N_cap, and (R2.1, W-M1) STAYS once the market has had a fresh
/// depth. Band market, LP $50 at λ 1x (N_cap 50 units; interim κ cap: was LP $1,000 / 1,000
/// units). A first 44 B push alone (prev 0, effective 0, DEPTH_EVER not yet set) leaves today's
/// capacity. A fresh tier-0 depth of $600 (capped κ 253 bps -> $15.18; was κ 0.5 -> $300) clips
/// N_cap to 15.18 units: the rent snapshot halves toward it, an open of cap + 1 unit is refused /
/// clipped and the cap lands. An absent depth (35 B push) KEEPS the cap at the last good $600
/// (round 1 removed it): a further open gets nothing while a reduce lands; one staleness epoch
/// (9,000 slots) halves it. The r_gap-mismatch market (not clamp-enforced) has no depth cap at
/// all. The pre-cap sizing is kept as the negative control
/// `g8_interim_kappa_cap_refuses_the_old_uncapped_depth_cap_size`.
#[test]
fn g8_kappa_depth_cap_clips_n_cap_only_when_fresh() {
    let mut env = Env::new(band_cfg());
    env.auth_mark();
    // Interim κ cap: LP $50 (N_cap 50 units at λ 1x) so the $600 depth cap (253 bps = 15.18
    // units) still sits at the same ~1/3 of the λ capacity as the old $1,000 / 300 units.
    let lp = env.lp(50 * USD);
    let full = 50 * Q as u64;
    let cap = cap_q_of(600 * USD as u64);
    assert_eq!(cap, 600 * USD as u64 * 253 / 10_000 / 10, "κ_eff = 253 bps (5 bps fallback fee)");
    assert!(cap < full / 2 && cap > full / 4);
    env.settle_rent(lp.account, lp.account).expect("tag 106");
    assert_eq!(env.growth().rent_n_cap_q, full, "no depth: today's capacity");
    env.push_depth(PRICE, 1, 600 * USD as u64).expect("first 44 B push");
    env.settle_rent(lp.account, lp.account).expect("tag 106");
    assert_eq!(env.growth().rent_n_cap_q, full, "first push: prev 0 -> effective 0 -> no cap");
    env.warp(1); // W-L2: the second sample must be in a later slot
    env.push_depth(PRICE, 1, 600 * USD as u64).expect("second 44 B push");
    env.settle_rent(lp.account, lp.account).expect("tag 106");
    // Round 3 item 7: the GATE uses the instant N_cap (300 units, the trades below), while the
    // rent snapshot (rent on open positions) falls at most 2x per 900 slots: 1,000 -> 500 now.
    assert_eq!(env.growth().rent_n_cap_q, core::cmp::max(full / 2, cap), "fresh $600 at the capped κ; the rent snapshot halves toward it");
    let taker = env.trader(1_000 * USD);
    // cap + 1 unit: the TradeCpi clip and the gate share the depth-cap N_cap, so the request is
    // either clipped to the room or refused; never more than the cap fills.
    let _ = env.trade_cpi(&taker.0, taker.1, &lp, cap as i128 + Q);
    let got = env.pos(taker.1);
    assert!(got <= cap as i128, "past the depth cap: {got}");
    if got < cap as i128 {
        env.trade_cpi(&taker.0, taker.1, &lp, cap as i128 - got).expect("up to exactly the depth cap (u = 1)");
    }
    assert_eq!(env.pos(taker.1), cap as i128);
    let t1 = env.trader(1_000 * USD);
    // The side is full: the clip leaves no room, so nothing fills (refused, or a zero fill).
    let r = env.trade_cpi(&t1.0, t1.1, &lp, Q);
    assert_eq!(env.pos(t1.1), 0, "the side is full at the depth cap: {r:?}");
    // R2.1 (W-M1): absent depth (35 B, same slot) KEEPS the cap: the sticky last good $600 at
    // tier 0 (capped κ) -> the same cap, never "uncapped".
    env.push(PRICE);
    let g = env.growth();
    assert_eq!((g.depth_e6, g.depth_source & DEPTH_EVER), (0, DEPTH_EVER));
    env.settle_rent(lp.account, lp.account).expect("tag 106");
    assert_eq!(env.growth().rent_n_cap_q, core::cmp::max(full / 2, cap), "absent depth: the sticky cap stays (the snapshot holds inside its 900-slot window)");
    let t2 = env.trader(1_000 * USD);
    let r = env.trade_cpi(&t2.0, t2.1, &lp, 100 * Q);
    assert_eq!(env.pos(t2.1), 0, "absent depth: the side stays full at the sticky cap: {r:?}");
    // Reductions are never capacity-checked.
    env.trade_cpi(&taker.0, taker.1, &lp, -5 * Q).expect("reduce at the cap");
    assert_eq!(env.pos(taker.1), cap as i128 - 5 * Q);
    // One staleness epoch: the sticky depth halves ($300 -> the capped κ -> cap_q_of($300)).
    let lg = env.growth().depth_last_good_slot;
    env.warp(lg + 9_000 - env.slot);
    env.push(PRICE);
    env.settle_rent(lp.account, lp.account).expect("tag 106");
    assert_eq!(env.growth().rent_n_cap_q, cap_q_of(300 * USD as u64), "k = 1: last_good / 2");
    let r = env.trade_cpi(&t2.0, t2.1, &lp, 10 * Q);
    assert!(env.pos(taker.1) > cap_q_of(300 * USD as u64) as i128);
    assert_eq!(env.pos(t2.1), 0, "held > halved cap: no open: {r:?}");
    env.assert_conservation();
    // §1.1 fail-closed predicate: a band market whose STORED r_gap is not G(d) (STATE POKE:
    // G + 1) is NOT clamp-enforced, so a fresh tier-0 depth does not clip N_cap there either
    // (and nothing else loosens: the off-band growth-1 rules apply).
    let mut acc = env.svm.get_account(&env.market).unwrap();
    let mut g = state::read_asset_growth(&acc.data, 0, ENGINE_IMR).unwrap().unwrap();
    let g_derived = percolator_prog::growth_v19::band_r_gap_bps(BAND_BPS as u64).unwrap();
    assert_eq!(g.r_gap_bps, g_derived, "InitMarket stored the derived G(d)");
    g.r_gap_bps = g_derived + 1;
    state::write_asset_growth(&mut acc.data, 0, &g, ENGINE_IMR).unwrap();
    env.svm.set_account(env.market, acc).unwrap();
    env.depth_twice(600 * USD as u64);
    env.settle_rent(lp.account, lp.account).expect("tag 106");
    // jobgate (j45 restated): not clamp-enforced (no λ_depth, no graduation), but an off-band
    // asset with a depth source now takes the κ_eff·depth cap: N_cap never returns to the
    // uncapped capital figure (was: `>= full`, "no depth cap" -- the rule j45 removes).
    let rn = env.growth().rent_n_cap_q;
    assert!(rn < full && rn <= cap_q_of(600 * USD as u64), "r_gap mismatch: not enforced, but the off-band depth cap binds: {rn}");
    assert_err(&env.set_growth_dials(20_000, 5_000, 0), &code(PercolatorError::GrowthInvalidConfig), "r_gap mismatch: no lambda > 1x");
}

/// Interim κ cap, negative control for `g8_kappa_depth_cap_clips_n_cap_only_when_fresh`: the old
/// sizing (LP $1,000, $600 depth; the uncapped κ 0.5 admitted 300 units) now fills only up to the
/// capped κ (253 bps -> 15.18 units); 300 units are refused / clipped.
#[test]
fn g8_interim_kappa_cap_refuses_the_old_uncapped_depth_cap_size() {
    let mut env = Env::new(band_cfg());
    env.auth_mark();
    let lp = env.lp(1_000 * USD);
    env.push_depth(PRICE, 1, 600 * USD as u64).expect("first 44 B push");
    env.warp(1);
    env.push_depth(PRICE, 1, 600 * USD as u64).expect("second 44 B push");
    env.settle_rent(lp.account, lp.account).expect("tag 106");
    let old_uncapped = 600 * USD as u64 * 5_000 / 10_000 / 10;
    assert_eq!(old_uncapped, 300 * Q as u64, "the old κ 0.5 cap");
    let cap = cap_q_of(600 * USD as u64);
    assert!(cap < old_uncapped);
    let taker = env.trader(1_000 * USD);
    let _ = env.trade_cpi(&taker.0, taker.1, &lp, 300 * Q);
    let got = env.pos(taker.1);
    assert!(got <= cap as i128, "the old 300-unit open is clipped to the capped N_cap: {got} > {cap}");
    assert!(got < 300 * Q);
}

/// Security review W-L2: two 44 B pushes in the SAME slot are ONE sample: `depth_prev_e6` is
/// not rotated and the depth cannot rise, so the effective depth stays 0 (no tier, no κ cap);
/// a push in the next slot makes it effective. Same-slot pushes can only lower the depth.
#[test]
fn g8_wl2_two_same_slot_pushes_are_one_sample() {
    let mut env = Env::new(band_cfg());
    env.auth_mark();
    let lp = env.lp(1_000 * USD);
    let full = 1_000 * Q as u64;
    env.warp(1);
    env.push_depth(PRICE, 1, 600 * USD as u64).expect("push 1");
    env.push_depth(PRICE, 1, 900 * USD as u64).expect("push 2, same slot");
    let g = env.growth();
    assert_eq!((g.depth_e6, g.depth_prev_e6), (600 * USD as u64, 0), "same slot: no rotation, no rise");
    env.settle_rent(lp.account, lp.account).expect("tag 106");
    assert_eq!(env.growth().rent_n_cap_q, full, "one sample: effective 0, no cap");
    env.push_depth(PRICE, 1, 400 * USD as u64).expect("push 3, same slot, lower");
    assert_eq!(env.growth().depth_e6, 400 * USD as u64, "same slot: the depth can fall");
    env.warp(1);
    env.push_depth(PRICE, 1, 600 * USD as u64).expect("push 4, next slot");
    let g = env.growth();
    assert_eq!((g.depth_e6, g.depth_prev_e6), (600 * USD as u64, 400 * USD as u64));
    env.settle_rent(lp.account, lp.account).expect("tag 106");
    // Round 3 item 7: the rent snapshot halves toward the instant 200 units (1,000 -> 500)
    assert_eq!(env.growth().rent_n_cap_q, 500 * Q as u64, "two slots: min $400 at κ 0.5 -> 200 units; snapshot halves");
    env.warp(1_000);
    env.depth_twice(600 * USD as u64);
    env.settle_rent(lp.account, lp.account).expect("tag 106");
    assert_eq!(env.growth().rent_n_cap_q, 250 * Q as u64, "one 900-slot window later: one more halving");
}

// ---------------------------------------------------------------------------
// v2.2 growth round 2 (R2.1, 2026-10-14 12:52 / 13:10): sticky κ cap (W-M1), per-market tier
// table, tier = min(venue, book), graduation 5x -> 10x -> 20x. Every test carries its control.
// ---------------------------------------------------------------------------

impl Env {
    /// Tag 93 with the R2.1 27-byte trailer (lambda 1x, kink 50%, util unchanged), UA-signed.
    fn set_tiers(&mut self, th: [u32; 3], lev: [u16; 3], attested_max_tier: u8) -> Result<u64, String> {
        let ua = self.upgrade_authority.insecure_clone();
        let (pd, market) = (self.program_data, self.market);
        self.send(
            ProgInstruction::SetAssetRiskLimitsV22Tiers {
                limits: Box::new(ProgInstruction::SetAssetRiskLimits {
                    asset_index: 0,
                    exec_band_bps: 0,
                    lp_exposure_k_bps: 0,
                    lp_floor_atoms: 0,
                    side_oi_cap_q: 0,
                    matcher_ext_mode: 0,
                    max_requested_fee_bps: 0,
                }),
                growth_lambda_bps: 10_000,
                growth_kink_bps: 5_000,
                growth_util_fee_max_bps: 0,
                tiers: percolator_prog::growth_v19::TierConfig { threshold_usd: th, leverage_x100: lev },
                attested_max_tier,
            },
            vec![
                AccountMeta::new(ua.pubkey(), true),
                AccountMeta::new_readonly(pd, false),
                AccountMeta::new(market, false),
            ],
            &[&ua],
        )
    }

    /// One ratchet epoch: warp to `ceil_slot + 9,000` AND past the depth's rise window (R2-M1 /
    /// D-L2: the usable depth can rise once per 9,000 slots since its last rise), the depth
    /// HELD meanwhile (round 3 item 4: a rise needs the time-weighted window -- one attested
    /// sample in every 750-slot bucket, here every 600 slots), a fresh attested pair at `depth`,
    /// then the tag-106 ratchet site. Returns the stored ceiling.
    fn epoch_step(&mut self, lp: &Lp, depth: u64) -> u16 {
        let e = percolator_prog::growth_v19::RATCHET_EPOCH_SLOTS;
        let due = core::cmp::max(self.growth().ceil_slot + e, self.next_rise_slot());
        // at least two whole buckets of held samples (a keeper pushes every few seconds; the
        // test must too, or a rise could never see a full window)
        let bucket = percolator_prog::growth_v19::DEPTH_TW_BUCKET_SLOTS;
        let hold_to = core::cmp::max(due.saturating_sub(1), self.slot + 2 * bucket + 10);
        self.hold_depth_until(depth, hold_to);
        let due = core::cmp::max(due, self.slot + 1);
        let to = due.saturating_sub(self.slot + 1).max(1);
        self.warp(to);
        self.depth_twice(depth);
        self.settle_rent(lp.account, lp.account).expect("tag 106: ratchet site");
        self.growth().ceil_x100
    }

    /// Round 3 item 4: keep `depth` attested in every 750-slot bucket (a push every 600 slots)
    /// until `until` (the time-weighted window then reads `depth`).
    fn hold_depth_until(&mut self, depth: u64, until: u64) {
        while self.slot + 600 < until {
            self.warp(600);
            self.push_depth(PRICE, 1, depth).expect("held attested push");
        }
    }

    /// D-L2: the first slot at which the rate-limited depth may rise again (the stored 64-slot
    /// stamp's latest slot + 9,000), never before the current slot.
    fn next_rise_slot(&self) -> u64 {
        let st = u32::from_le_bytes(self.growth().depth_rise_slot64_le) as u64;
        core::cmp::max(st * 64 + 63 + percolator_prog::growth_v19::RATCHET_EPOCH_SLOTS, self.clock_slot() + 1)
    }

    /// R2-M1: epoch steps at `depth` until the stored ceiling reaches `target` (each step: hold,
    /// or exactly +1x), within `max_steps`. Returns the number of steps taken.
    fn climb_to(&mut self, lp: &Lp, depth: u64, target: u16, max_steps: usize) -> usize {
        let mut c = self.growth().ceil_x100;
        for k in 1..=max_steps {
            let n = self.epoch_step(lp, depth);
            let g = self.growth();
            eprintln!("climb step {k}: ceil {c} -> {n}, last_good {} window {:?}", g.depth_last_good_e6, g.depth_tw_min_e6());
            // continuous leverage: the last step to a non-integer target is < +1x
            assert!(n >= c && n <= c + 100, "step {k}: {c} -> {n} (at most +1x per epoch)");
            c = n;
            if c == target {
                return k;
            }
        }
        panic!("ceiling {c} did not reach {target} in {max_steps} epochs");
    }

    fn poke_growth(&mut self, f: impl FnOnce(&mut state::AssetGrowthV19)) {
        let mut acc = self.svm.get_account(&self.market).unwrap();
        let mut g = state::read_asset_growth(&acc.data, 0, self.engine_imr).unwrap().unwrap();
        f(&mut g);
        state::write_asset_growth(&mut acc.data, 0, &g, self.engine_imr).unwrap();
        self.svm.set_account(self.market, acc).unwrap();
    }
}

/// A market with engine `(IMR, MMR, liquidation fee, min_nonzero_mm_req)` and band `band_bps`,
/// launch `l_launch`. (At MMR 250 the Band Safety Law's floor region `N <= mm_floor·1e4/MMR`
/// needs `mm_floor >= ~29` to absorb the per-atom rounding of loss + fee: 100 is used.)
fn env_tiered(imr: u64, mmr: u64, liq: u64, mm_floor: u128, band_bps: u16, l_launch: u16) -> Env {
    MKT.with(|m| m.set((imr, mmr, liq, mm_floor)));
    let env = env_with_launch(Cfg { slots: 1, phase4: Some(phase4(band_bps, RENT_MAX)), r_gap: 0 }, l_launch);
    MKT.with(|m| m.set((ENGINE_IMR, MMR, LIQ_FEE, 10)));
    env
}

const USD_E6: u64 = 1_000_000;

/// Interim κ cap (`growth_v19::kappa_eff_bps`): the fee is not on chain, so the cap reads the
/// 5 bps fallback (253 bps of depth). At tier 0 (table κ 5,000) it is the binding value.
fn kcap_bps() -> u64 {
    percolator_prog::growth_v19::kappa_eff_bps(percolator_prog::growth_v19::KAPPA_TABLE_BPS[0] as u32, None) as u64
}

/// The depth cap on N_cap (engine Q atoms) at the interim cap: `floor(depth * κ_eff / 1e4)` dollars
/// at 1e7 price, $1 = 1/10 unit = `Q` atoms (same shape as the old `d / 2 / 10`).
fn cap_q_of(depth_e6: u64) -> u64 {
    depth_e6 * kcap_bps() / 10_000 / 10
}

/// R2.1 §1 (W-M1): once a market has had a fresh depth, the κ cap NEVER switches off:
/// * a stale reading (> 150 slots, STATE POKE of the stamp) keeps the last good cap;
/// * the first push of a NEW pair (prev 0 after a 35 B push) keeps it (round 1: uncapped);
/// * a fresh higher pair replaces it;
/// * staleness halves it per 9,000 slots down to 0, where opens get nothing (reduce / close at
///   cap 0: `r2_attested_zero_reading_caps_at_zero_at_once`).
///
/// NEGATIVE CONTROL: before any fresh pair (DEPTH_EVER clear) the market is uncapped.
#[test]
fn r2_sticky_cap_stale_first_push_of_pair_and_decay_to_zero() {
    let mut env = Env::new(band_cfg());
    env.auth_mark();
    // Interim κ cap: LP $30 (N_cap 30 units at λ 1x) so the capped $600 depth cap (15.18 units)
    // sits under the halved snapshot, as the old $1,000 / 300 units did.
    let lp = env.lp(30 * USD);
    let full = 30 * Q as u64;
    let cap = cap_q_of(600 * USD_E6);

    env.settle_rent(lp.account, lp.account).expect("tag 106");
    assert_eq!(env.growth().rent_n_cap_q, full, "control: never had depth -> no cap");
    env.warp(200);
    env.push(PRICE);
    env.warp(1); // W-L2: the 35 B push and the first attested push must not share a slot
    env.depth_twice(600 * USD_E6);
    env.settle_rent(lp.account, lp.account).expect("tag 106");
    // Round 3 item 7: the snapshot halves toward the instant 300 units per 900-slot window
    assert_eq!(env.growth().rent_n_cap_q, core::cmp::max(full / 2, cap), "fresh $600, capped κ: snapshot full -> max(full/2, cap)");
    env.warp(1_000);
    env.depth_twice(600 * USD_E6);
    env.settle_rent(lp.account, lp.account).expect("tag 106");
    assert_eq!(env.growth().rent_n_cap_q, cap, "one window later: max(cap, full/4) = the instant cap");
    assert!(full / 4 <= cap);
    // stale: the stamp 151 slots old (no push since)
    let now = env.clock_slot();
    env.poke_growth(|g| g.depth_slot = now - 151);
    env.settle_rent(lp.account, lp.account).expect("tag 106");
    assert_eq!(env.growth().rent_n_cap_q, cap, "stale: the sticky cap stays (round 1: 1,000)");
    // first push of a new pair: 35 B (zero), then ONE attested $2,000 push next slot
    env.warp(1);
    env.push(PRICE);
    env.warp(1);
    env.push_depth(PRICE, 1, 2_000 * USD_E6).expect("first push of the new pair");
    let g = env.growth();
    assert_eq!((g.depth_e6, g.depth_prev_e6), (2_000 * USD_E6, 0));
    env.settle_rent(lp.account, lp.account).expect("tag 106");
    assert_eq!(env.growth().rent_n_cap_q, cap, "one sample: still the sticky $600");
    // the second sample makes the higher reading fresh, but R2-M1 rate-limits the RISE: not in
    // the epoch of the last rise (the $600 pair), so the usable depth stays $600
    env.warp(1);
    env.push_depth(PRICE, 1, 2_000 * USD_E6).expect("second push of the pair");
    assert_eq!(env.growth().depth_last_good_e6, 600 * USD_E6, "R2-M1: no second rise in an epoch");
    env.settle_rent(lp.account, lp.account).expect("tag 106");
    assert_eq!(env.growth().rent_n_cap_q, cap);
    // the next epoch, the $2,000 HELD over the time-weighted window (round 3 item 4): one rise,
    // to min(2,000, max(2 x 600, T1/16 = $1,562.49...))
    let seed = percolator_prog::growth_v19::DEPTH_TIER1_E6 - 1;
    let next = env.next_rise_slot();
    env.hold_depth_until(2_000 * USD_E6, next - 1);
    assert_eq!(env.growth().depth_last_good_e6, 600 * USD_E6, "held, but no rise before the window opens");
    let g0 = env.growth();
    env.warp(next - env.slot);
    env.depth_twice(2_000 * USD_E6);
    let g = env.growth();
    let (want, _, _) = percolator_prog::growth_v19::depth_rate_limited(
        true, g0.depth_last_good_e6, g0.depth_last_good_slot, u32::from_le_bytes(g0.depth_rise_slot64_le), 2_000 * USD_E6, true, next, seed,
    );
    assert_eq!(want, seed / 16, "the bootstrap floor binds here");
    assert_eq!(g.depth_last_good_e6, want);
    // capped κ, $1 = 1/10 unit at the 1e7 price; the λ capacity (LP $30 = 30 units) binds once the
    // depth cap rises past it
    let cap_of = |d: u64| core::cmp::min(cap_q_of(d), full);
    env.settle_rent(lp.account, lp.account).expect("tag 106");
    assert_eq!(env.growth().rent_n_cap_q, cap_of(want));
    // depth goes absent and stays absent: halving per 9,000 slots, never uncapped
    env.push(PRICE);
    let lg = env.growth().depth_last_good_slot;
    let mut prev = u64::MAX;
    for k in 0..4u64 {
        let t = lg + k * 9_000;
        if t > env.slot {
            env.warp(t - env.slot);
        } else {
            env.warp(1);
        }
        env.push(PRICE);
        env.settle_rent(lp.account, lp.account).expect("tag 106");
        let n = env.growth().rent_n_cap_q;
        assert_eq!(n, cap_of(want >> k), "k = {k}: last good >> k at the capped κ");
        assert!(n <= prev);
        prev = n;
    }
    // ... to 0 after 64 epochs: opens get nothing
    let target = lg + 64 * 9_000;
    env.warp(target - env.slot);
    env.push(PRICE);
    env.settle_rent(lp.account, lp.account).expect("tag 106");
    // R2-L1: cap 0 is u = infinity -> the rent snapshot is 1 (maximum rent), not 0
    assert_eq!(env.growth().rent_n_cap_q, 1, "k >= 64: cap 0, not uncapped; rent at the maximum");
    let t2 = env.trader(1_000 * USD);
    let r = env.trade_cpi(&t2.0, t2.1, &lp, 10 * Q);
    assert_eq!(env.pos(t2.1), 0, "cap 0: no open: {r:?}");
    env.assert_conservation();
}

/// R2.1 §3 venue tier: keeper-attested depth is capped at `attested_max_tier` (default 1).
/// 10x band market, launch 5x, LP book $150k (book tier 2 at the default thresholds), attested
/// depth $600k (raw tier 3): at the default the tier is 1 -> L1 = 5x = launch, no climb over a
/// full epoch and 5.5x refused; after the UA sets attested_max_tier 3 the tier is min(3, 2) = 2
/// -> target 10x and the ceiling steps to 6x (5.5x admitted).
#[test]
fn r2_attested_max_tier_1_vs_3() {
    let mut env = env_with_launch(band_cfg(), 500);
    env.auth_mark();
    let lp = env.lp(150_000 * USD);
    env.depth_twice(600_000 * USD_E6);
    env.settle_rent(lp.account, lp.account).expect("snapshot");
    // R2-M1 + round 3 D-I1: the first reading starts at T1 / 16 ($1,562.49) and the usable depth
    // doubles per held window; seven windows take it past T2 ($100k; six reach $99,999.99).
    // Attested is capped at tier 1 (L1 = 5x = launch) throughout.
    for _ in 0..7 {
        assert_eq!(env.epoch_step(&lp, 600_000 * USD_E6), 500, "attested capped at tier 1: 5x = launch");
    }
    assert!(env.growth().depth_last_good_e6 >= percolator_prog::growth_v19::DEPTH_TIER2_E6);
    let t = env.trader(100 * USD);
    let r = env.trade_cpi(&t.0, t.1, &lp, 550 * Q);
    assert_err(&r, &code(PercolatorError::GrowthLeverageExceeded), "5.5x over 5x");
    env.set_tiers([0; 3], [0; 3], 3).expect("UA: attested_max_tier 3");
    assert_eq!(env.growth().attested_max_tier, 3);
    env.settle_rent(lp.account, lp.account).expect("tag 106 (epoch already elapsed)");
    assert_eq!(env.growth().ceil_x100, 600, "tier min(3, book 2) = 2: one step toward 10x");
    env.trade_cpi(&t.0, t.1, &lp, 550 * Q).expect("5.5x under 6x");
    env.assert_conservation();
}

/// R2.1 §3: tier = min(venue, book). Venue tier 3 (attested $600k, attested_max_tier 3) but the
/// LP book is $30k (book tier 1). Continuous leverage (2026-10-19): the target is the curve at
/// min(venue, book) = $30k, 5x + 5x * log2(1.2)/2 = 5.65x (round 2: L1 = 5x = launch, no climb),
/// so the book holds the ceiling at 5.65x. Deposit to $120k: the target is the curve at $120k
/// (11.13x) and the ceiling steps +1x to 6.65x. CONTROL: book tier 3 with venue tier 0 (no
/// depth) never climbs.
#[test]
fn r2_book_tier_limits_venue_tier() {
    let mut env = env_with_launch(band_cfg(), 500);
    env.auth_mark();
    env.set_tiers([0; 3], [0; 3], 3).expect("UA: attested_max_tier 3");
    let lp = env.lp(30_000 * USD);
    let owner = lp.owner.insecure_clone();
    env.depth_twice(600_000 * USD_E6);
    env.settle_rent(lp.account, lp.account).expect("snapshot");
    // seven held windows: the rate-limited venue depth reaches ~$200k (tier 2) from T1 / 16; the
    // book tier 1 holds
    let mut last = 0;
    for _ in 0..7 {
        last = env.epoch_step(&lp, 600_000 * USD_E6);
        assert!(last <= 565, "the $30k book holds the venue at the curve's 5.65x: {last}");
    }
    assert_eq!(last, 565, "the $30k book: curve 5.65x");
    assert!(env.growth().depth_last_good_e6 >= percolator_prog::growth_v19::DEPTH_TIER2_E6);
    env.deposit_to(&owner, lp.account, 90_000 * USD);
    env.settle_rent(lp.account, lp.account).expect("tag 106");
    assert_eq!(env.growth().ceil_x100, 665, "$120k book: one +1x step toward the curve's 11.13x");
    // control: a $600k book with no venue depth never graduates
    let mut c = env_with_launch(band_cfg(), 500);
    c.auth_mark();
    c.set_tiers([0; 3], [0; 3], 3).expect("UA");
    let clp = c.lp(600_000 * USD);
    c.settle_rent(clp.account, clp.account).expect("snapshot");
    c.warp(9_001);
    c.push(PRICE);
    c.settle_rent(clp.account, clp.account).expect("tag 106");
    assert_eq!(c.growth().ceil_x100, 500, "venue tier 0: launch");
}

/// R2.1 + R2.0: a tiered band market (engine IMR 500 = 20x, MMR 250, liquidation fee 50 bps,
/// band 60 bps: G(60) = 182, 182 + ~1 + ~51 <= 250 passes the Band Safety Law), launch 5x, UA
/// tier table at the floors ($5k / $20k / $100k, default 5x/10x/20x) with attested_max_tier 3,
/// LP book $150k (book tier 3). Venue $50k (continuous leverage, 2026-10-19: the curve between
/// T2 $20k / 10x and T3 $100k / 20x, 10x + 10x * log2(2.5)/log2(5) = 15.69x; round 2: the 10x
/// step): 5x -> 15.69x one step per 9,000 slots, holds there; venue $150k (past T3): -> 20x one
/// step per epoch, holds at 20x (L_tier); the gate follows (16x refused at 15.69x, 19x admitted
/// at 20x). Depth loss (35 B push): straight back to
/// 5x, and 5.5x is refused (security review F-1 fix A: down at once).
#[test]
fn r2_band_market_graduates_5x_10x_20x_and_drops_on_depth_loss() {
    let mut env = env_tiered(500, 250, 50, 100, 60, 500);
    env.auth_mark();
    let g0 = env.growth();
    assert_eq!((g0.l_tier_x100, g0.l_launch_x100, g0.ceil_x100), (2_000, 500, 500));
    assert_eq!(g0.r_gap_bps, percolator_prog::growth_v19::band_r_gap_bps(60).unwrap());
    env.set_tiers([5_000, 20_000, 100_000], [0; 3], 3).expect("UA tier table");
    let lp = env.lp(150_000 * USD);
    let tier2 = 50_000 * USD_E6;
    let tier3 = 150_000 * USD_E6;
    env.depth_twice(tier2);
    env.settle_rent(lp.account, lp.account).expect("snapshot");
    assert_eq!(env.growth().ceil_x100, 500);
    // not before the epoch boundary
    let s = env.growth().ceil_slot;
    env.warp(s + 9_000 - 2 - env.slot);
    env.depth_twice(tier2);
    env.settle_rent(lp.account, lp.account).expect("tag 106");
    assert_eq!(env.growth().ceil_x100, 500, "inside the epoch: no climb");
    // R2-M1 + round 3 D-I1: the usable depth starts at T1 / 16 ($312.49) and doubles per held
    // window ($5k: tier 1 = 5x = launch after four, $40k: tier 2 after seven), so the climb
    // starts in the seventh window; the ceiling never moves more than +1x per epoch.
    let steps = env.climb_to(&lp, tier2, 1_569, 24);
    assert!(steps >= 11, "5x -> 15.69x: ten +1x steps and a partial one: {steps}");
    assert_eq!(env.epoch_step(&lp, tier2), 1_569, "venue $50k: holds at the curve's 15.69x");
    // Interim κ cap: the venue $50k now caps N_cap at 253 bps = $1,265, so this taker is $30
    // margin (the same 16x / 15x leverages: 480 / 450 units, under half the capped N_cap).
    assert!(2 * 480 * Q as u64 <= cap_q_of(tier2), "sized under the capped N_cap");
    let t = env.trader(30 * USD);
    let r = env.trade_cpi(&t.0, t.1, &lp, 480 * Q);
    assert_err(&r, &code(PercolatorError::GrowthLeverageExceeded), "16x over 15.69x");
    env.trade_cpi(&t.0, t.1, &lp, 450 * Q).expect("15x under 15.69x");
    // close it (a leg left uncertified across band epochs would block the market: 121)
    env.trade_cpi(&t.0, t.1, &lp, -450 * Q).expect("close");
    // $50k -> $100k (= T3) in one epoch, then +1x per epoch to 20x
    let steps = env.climb_to(&lp, tier3, 2_000, 14);
    assert!(steps >= 5, "four +1x steps and a partial one: {steps}");
    assert_eq!(env.epoch_step(&lp, tier3), 2_000, "holds at L_tier 20x");
    // ($50 margin: 19x = 950 units, under a third of the capped N_cap at venue $150k = $3,795)
    assert!(3 * 950 * Q as u64 <= cap_q_of(tier3), "sized under the capped N_cap");
    let t2 = env.trader(50 * USD);
    env.trade_cpi(&t2.0, t2.1, &lp, 950 * Q).expect("19x under the graduated 20x");
    // depth loss: the 35 B push (same slot: no leg goes stale) zeroes the venue -> the
    // fall-only writer drops the stored ceiling to launch at once
    env.push(PRICE);
    assert_eq!(env.growth().ceil_x100, 500, "depth loss: 5x at once");
    // holders above the new ceiling can still reduce (and close), even while the asset is
    // loss-stale after the push's accrual (reductions are never gated)
    env.trade_cpi(&t2.0, t2.1, &lp, -500 * Q).expect("reduce after the drop");
    env.trade_cpi(&t2.0, t2.1, &lp, -450 * Q).expect("close after the drop");
    env.warp(1);
    env.push(PRICE);
    env.crank_current(lp.account);
    env.crank_current(t2.1);
    assert_eq!(env.growth().ceil_x100, 500);
    let t3 = env.trader(50 * USD);
    let r = env.trade_cpi(&t3.0, t3.1, &lp, 275 * Q);
    assert_err(&r, &code(PercolatorError::GrowthLeverageExceeded), "5.5x after the drop");
    env.trade_cpi(&t3.0, t3.1, &lp, 225 * Q).expect("control: 4.5x after the drop");
    env.assert_conservation();
}

/// R2.0: an existing 5x market (engine IMR 2,000: L_tier 5x; MMR 1,000; band 130 bps -- the
/// CHILLHOUSE / swordcat `meme` preset) stays <= 5x whatever the depth, book and table: the
/// default table clamps to 5x, an explicit L1 above L_tier is 130, and after epochs at venue and
/// book tier 3 the ceiling is still 5x (5.5x refused, 4.9x admitted).
#[test]
fn r2_old_5x_market_stays_at_5x() {
    let mut env = env_tiered(2_000, 1_000, LIQ_FEE, 10, 130, 500);
    env.auth_mark();
    assert_eq!(env.growth().l_tier_x100, 500);
    let r = env.set_tiers([0; 3], [600, 0, 0], 3);
    assert_err(&r, &code(PercolatorError::GrowthTierConfigInvalid), "L1 above L_tier 5x");
    env.set_tiers([0; 3], [0; 3], 3).expect("defaults, attested 3");
    let lp = env.lp(600_000 * USD);
    env.depth_twice(600_000 * USD_E6);
    env.settle_rent(lp.account, lp.account).expect("snapshot");
    for _ in 0..3 {
        assert_eq!(env.epoch_step(&lp, 600_000 * USD_E6), 500, "never above L_tier 5x");
    }
    // Interim κ cap: the depth cap is now 253 bps of the usable depth, so the taker is sized to
    // keep the 5.5x open (110 units) under HALF the capped N_cap (same leverages as before:
    // $20 margin -> 4.9x = 98 units, 5.5x = 110 units).
    let ncap = cap_q_of(env.growth().depth_last_good_e6);
    assert!(2 * 110 * Q <= ncap as i128, "sized under the capped N_cap: {ncap}");
    let t = env.trader(20 * USD);
    let r = env.trade_cpi(&t.0, t.1, &lp, 110 * Q);
    // the engine's own IMR (20%) refuses it first (49); never admitted
    assert!(r.is_err() && env.pos(t.1) == 0, "5.5x on a 5x market: {r:?}");
    env.trade_cpi(&t.0, t.1, &lp, 98 * Q).expect("4.9x");
}

/// R2.1 §2: a tier table change never JUMPS the ceiling: raising L2 moves the target and the
/// ratchet climbs +1x per epoch; lowering it takes effect at the next read (the gate applies
/// min(stored, live target); security review F-1 fix A) and the next writer stores it.
/// Continuous leverage (2026-10-19): the $150k book sits between T2 ($100k) and T3 ($500k), so
/// the target is the curve there: [5x, 6x, 10x] -> 7.00x, [5x, 10x, 10x] -> 10x, [5x, 5x, 10x]
/// -> 6.25x (round 2: L2 = 6x / 10x / 5x).
#[test]
fn r2_tier_table_change_moves_the_target_not_the_ceiling() {
    let mut env = env_with_launch(band_cfg(), 500);
    env.auth_mark();
    env.set_tiers([0; 3], [500, 600, 1_000], 3).expect("L2 = 6x");
    let lp = env.lp(150_000 * USD);
    env.depth_twice(600_000 * USD_E6);
    env.settle_rent(lp.account, lp.account).expect("snapshot");
    env.climb_to(&lp, 600_000 * USD_E6, 700, 10);
    assert_eq!(env.epoch_step(&lp, 600_000 * USD_E6), 700, "held at the curve's 7x");
    env.set_tiers([0; 3], [500, 1_000, 1_000], 3).expect("L2 = 10x");
    let g = env.growth();
    assert_eq!(g.ceil_x100, 700, "the setter does not move the ceiling");
    assert_eq!(env.epoch_step(&lp, 600_000 * USD_E6), 800, "then +1x per epoch");
    env.set_tiers([0; 3], [500, 500, 1_000], 3).expect("L2 = 5x");
    let t = env.trader(100 * USD);
    let r = env.trade_cpi(&t.0, t.1, &lp, 650 * Q);
    assert_err(&r, &code(PercolatorError::GrowthLeverageExceeded), "lowered table binds at once (stored 8x, curve 6.25x)");
    env.trade_cpi(&t.0, t.1, &lp, 600 * Q).expect("control: 6x under 6.25x");
    env.trade_cpi(&t.0, t.1, &lp, -450 * Q).expect("close");
    env.settle_rent(lp.account, lp.account).expect("tag 106");
    assert_eq!(env.growth().ceil_x100, 625, "the next writer stores the fall");
}

/// Coordinator ruling (most conservative wins): an attested (mode 1) reading of 0 is a REAL zero
/// depth, not "absent": the κ cap is 0 AT ONCE (no second sample) and DEPTH_EVER is set; opens
/// get nothing while a reduce lands. Round 3 item 4 (D2): the last good depth is HELD and the
/// zero is gated through the time-weighted window, so the cap stays 0 while the zero is inside
/// the window (5-10 min) and then returns to the held depth at once (round 2: last good 0, then
/// T1/16 doubling per 9,000 slots, ~7 h for a deep market). CONTROL: the 35 B form at the same
/// point is absent, so the sticky last good depth ($600 -> 300 units) applies instead. Also: a
/// market that never had depth is closed at once by an attested 0.
#[test]
fn r2_attested_zero_reading_caps_at_zero_at_once() {
    // Interim κ cap: depth $1,500 (below the T1/16 first-reading floor, tier 0) so the capped
    // N_cap (253 bps = 37.95 units) leaves room for a 20-unit open and a 10-unit reduce (the
    // band min leg is $10 = 10 units).
    let dep = 1_500 * USD_E6;
    let cap = cap_q_of(dep);
    for absent_control in [false, true] {
        let mut env = Env::new(band_cfg());
        env.auth_mark();
        let lp = env.lp(1_000 * USD);
        env.warp(1);
        env.depth_twice(dep);
        env.settle_rent(lp.account, lp.account).expect("tag 106");
        assert_eq!(env.growth().rent_n_cap_q, cap);
        let taker = env.trader(1_000 * USD);
        env.trade_cpi(&taker.0, taker.1, &lp, 20 * Q).expect("open under the cap");
        env.warp(1);
        if absent_control {
            env.push(PRICE);
        } else {
            env.push_depth(PRICE, 1, 0).expect("attested 0");
        }
        let g = env.growth();
        env.settle_rent(lp.account, lp.account).expect("tag 106");
        if absent_control {
            assert_eq!(g.depth_last_good_e6, dep, "35 B: absent, last good kept");
            assert_eq!(env.growth().rent_n_cap_q, cap, "35 B: sticky depth");
            continue;
        }
        assert_eq!((g.depth_e6, g.depth_last_good_e6, g.depth_source & DEPTH_EVER), (0, dep, DEPTH_EVER), "D2: last good held");
        // the κ cap is 0 at once (the gate below); R2-L1 + round 3 item 7: the rent snapshot heads
        // for 1 (u = infinity: maximum rent) at most 2x per 900 slots: cap -> cap/2 now, and one
        // window later cap/4 (u >= 1: maximum rent) -- never 0, never a cliff
        assert_eq!(env.growth().rent_n_cap_q, cap / 2, "a real 0: the rent snapshot halves toward max rent");
        let t2 = env.trader(1_000 * USD);
        let r = env.trade_cpi(&t2.0, t2.1, &lp, 10 * Q);
        assert_eq!(env.pos(t2.1), 0, "cap 0: no open: {r:?}");
        // AUD-S1-4: tag 106 no longer runs a second (rent-free) accrual segment inside the call,
        // so the asset moved one segment since the taker was last refreshed: refresh the taker
        // (tag 106 on the taker's own portfolio is the permissionless refresh) before it trades.
        env.settle_rent(taker.1, lp.account).expect("tag 106: refresh the taker");
        env.trade_cpi(&taker.0, taker.1, &lp, -10 * Q).expect("a reduce at cap 0");
        env.warp(1_000);
        env.push_depth(PRICE, 1, 0).expect("attested 0 again");
        env.crank_current(taker.1);
        env.crank_current(lp.account);
        env.settle_rent(lp.account, lp.account).expect("tag 106");
        assert_eq!(env.growth().rent_n_cap_q, cap / 4, "one window later: cap/4, halving on: no cliff");
        let held = env.growth().rent_n_cap_q;
        // a positive reading: min with the real 0 -> still 0
        env.warp(1);
        env.push_depth(PRICE, 1, dep).expect("positive after 0");
        env.settle_rent(lp.account, lp.account).expect("tag 106");
        assert_eq!(env.growth().rent_n_cap_q, held, "first positive sample after a real 0: still cap 0 (snapshot held at max rent)");
        // its own min-of-two: fresh again, but the zero is still inside the window
        env.warp(1);
        env.push_depth(PRICE, 1, dep).expect("second positive");
        env.settle_rent(lp.account, lp.account).expect("tag 106");
        assert_eq!(env.growth().rent_n_cap_q, held, "the zero is still in the 5-10 min window: cap 0 (snapshot held)");
        // D2: honest readings held across the window -> back to the held $600 within ~10 min
        let z = env.clock_slot();
        let until = z + 2 * percolator_prog::growth_v19::DEPTH_TW_BUCKET_SLOTS + 10;
        env.hold_depth_until(dep, until);
        env.warp(until - env.slot);
        env.depth_twice(dep);
        env.crank_current(taker.1);
        env.crank_current(lp.account);
        env.settle_rent(lp.account, lp.account).expect("tag 106");
        assert_eq!(env.growth().rent_n_cap_q, cap, "D2: the held depth at the capped κ again");
        assert!(env.clock_slot() - z < 2_200, "within one window (~10 min), not ~7 h");
        env.assert_conservation();
    }
    // never had depth: an attested 0 closes opens at once (and sets DEPTH_EVER)
    let mut env = Env::new(band_cfg());
    env.auth_mark();
    let lp = env.lp(1_000 * USD);
    env.warp(1);
    env.push_depth(PRICE, 1, 0).expect("attested 0 first");
    env.settle_rent(lp.account, lp.account).expect("tag 106");
    let g = env.growth();
    assert_eq!((g.rent_n_cap_q, g.depth_source & DEPTH_EVER), (1, DEPTH_EVER), "cap 0 (rent snapshot 1)");
    let t = env.trader(1_000 * USD);
    let r = env.trade_cpi(&t.0, t.1, &lp, 10 * Q);
    assert_eq!(env.pos(t.1), 0, "cap 0: no open: {r:?}");
}

/// Security review R2-M1, the reviewer's flash-liquidity shape on the attested path: real $2k of
/// ±2% depth; a $50M reading held for two adjacent-slot pushes. Round 2 took it at once (tier 1
/// here, tier 3 on the DEX source). Now (R2-M1 + round 3 item 4) the usable depth starts at
/// T1/16 (D-I1), does not rise on a spike inside one bucket (the window keeps the honest
/// minimum, and a rise needs a full window), rises at most 2x per 9,000 slots of HELD presence,
/// and the next honest pair takes it back down at once; the κ cap (rent N_cap snapshot) follows,
/// and the ceiling never moves more than +1x per epoch.
#[test]
fn r2m1_flash_liquidity_is_rate_limited() {
    let mut env = env_with_launch(band_cfg(), 500);
    env.auth_mark();
    let lp = env.lp(10_000 * USD);
    let real = 2_000 * USD_E6;
    let floor = (DEPTH_T1 - 1) / 16;
    let inflated = 50_000_000 * USD_E6;
    let cap_of = cap_q_of; // the capped κ (253 bps) at tier 0; $1 = 1/10 unit at the 1e7 price
    env.warp(1);
    env.depth_twice(real);
    env.settle_rent(lp.account, lp.account).expect("tag 106");
    assert_eq!(env.growth().depth_last_good_e6, floor, "D-I1: first reading T1 / 16");
    assert_eq!(env.growth().rent_n_cap_q, cap_of(floor));
    // the whale: two adjacent-slot pushes at $50M, same bucket
    env.warp(1);
    env.depth_twice(inflated);
    env.settle_rent(lp.account, lp.account).expect("tag 106");
    let g = env.growth();
    assert_eq!(g.depth_last_good_e6, floor, "no rise");
    assert_eq!(g.depth_tw_min_e6(), Some(real), "the window keeps the honest minimum");
    assert_eq!(g.rent_n_cap_q, cap_of(floor), "the κ cap did not move");
    assert_eq!(g.ceil_x100, 500);
    // held over a full window into the next rise window: ONE doubling, not 25,000x
    let next = env.next_rise_slot();
    env.hold_depth_until(inflated, next - 1);
    assert_eq!(env.growth().depth_last_good_e6, floor, "held, but the 9,000 slots are not over");
    env.warp(next - env.slot);
    env.depth_twice(inflated);
    env.settle_rent(lp.account, lp.account).expect("tag 106");
    assert_eq!(env.growth().depth_last_good_e6, 2 * floor);
    assert_eq!(env.growth().rent_n_cap_q, cap_of(2 * floor));
    // the whale withdraws: the next honest pair takes it down at once
    env.warp(1);
    env.depth_twice(real);
    env.settle_rent(lp.account, lp.account).expect("tag 106");
    assert_eq!(env.growth().depth_last_good_e6, real, "down at once");
    // escalation held for several windows: <= 2x per window, ceiling <= +1x per epoch
    let mut prev = real;
    let mut ceil = env.growth().ceil_x100;
    for _ in 0..6 {
        let c = env.epoch_step(&lp, inflated);
        let lg = env.growth().depth_last_good_e6;
        assert!(lg <= prev * 2, "{lg} > 2 x {prev}");
        assert!(c <= ceil + 100);
        prev = lg;
        ceil = c;
    }
    assert_eq!(prev, real << 6, "six windows of continuous presence: 64x, not 25,000x");
    // the honest reading still takes it down at once
    env.warp(1);
    env.depth_twice(real);
    env.settle_rent(lp.account, lp.account).expect("tag 106");
    assert_eq!(env.growth().depth_last_good_e6, real);
}

/// Security review R2-L1: at a depth cap of 0 the rent is the MAXIMUM (u = OI / 0 = infinity),
/// not 0: the snapshot heads for 1 and an open book pays `rent_max` per slot -- round 3 item 7:
/// reached by halving the snapshot at most once per 900-slot window (no cliff on open positions),
/// here six halvings from 10,000 to <= the 200 units open. And a band-pinned (D-1
/// duration-pinned, no-move) accrual still charges NO rent, so a stuck price (e.g. a keeper
/// outage pinning the band) never bills holders.
#[test]
fn r2l1_rent_is_max_at_cap_zero_and_zero_while_duration_pinned() {
    let mut env = Env::new(band_cfg());
    let (lp, long, short) = band_book(&mut env);
    env.warp(1);
    env.push_depth(PRICE, 1, 0).expect("attested 0");
    env.settle_rent(lp.account, lp.account).expect("tag 106");
    let mut snap = env.growth().rent_n_cap_q;
    assert_eq!(snap, 5_000 * Q as u64, "cap 0: the snapshot halves at once (10,000 -> 5,000), no cliff");
    let mut windows = 0;
    while snap > 200 * Q as u64 {
        env.warp(1_000);
        env.push_depth(PRICE, 1, 0).expect("attested 0 (held)");
        for who in [long.1, short.1, lp.account] {
            env.crank_current(who);
        }
        env.settle_rent(lp.account, lp.account).expect("tag 106");
        let n = env.growth().rent_n_cap_q;
        assert!(n * 2 >= snap && n < snap, "exactly one halving per 900-slot window: {snap} -> {n}");
        snap = n;
        windows += 1;
        assert!(windows <= 6);
    }
    assert_eq!(windows, 5, "max rent (u >= 1) after five more windows (~50 min)");
    let i0 = env.engine_asset().rent_index_long_num;
    env.warp(1);
    env.push(PRICE);
    env.crank(long.1).expect("crank");
    let i1 = env.engine_asset().rent_index_long_num;
    let per_slot = percolator::band_rent::rent_index_delta(PRICE, RENT_MAX as u64, 1).unwrap();
    assert!(i1 > i0, "rent charged at cap 0");
    assert_eq!(i1 - i0, per_slot, "exactly rent_max per slot");
    // Pin it: target +30%, the LONG never certified, so the epoch cannot advance; after E
    // (600) slots the accrual is duration-pinned (no move, no funding, no rent).
    let target = PRICE * 13 / 10;
    let mut pinned_at = None;
    let mut pinned_slot = 0u64;
    for k in 0..900u64 {
        env.warp(1);
        env.push(target);
        for who in [short.1, lp.account] {
            if let Err(e) = env.crank(who) {
                // nothing left to advance while pinned: NonProgress is not a failure here
                assert!(e.contains(&code(PercolatorError::EngineNonProgress)), "crank: {e}");
            }
        }
        if pinned_at.is_none() && k > 650 {
            pinned_at = Some(env.engine_asset().rent_index_long_num);
            pinned_slot = env.engine_asset().slot_last;
        }
    }
    let a = env.engine_asset();
    assert!(a.band_pin_since_slot != 0, "pinned");
    assert!(a.slot_last > pinned_slot + 100, "the pinned window WAS accrued ({} -> {})", pinned_slot, a.slot_last);
    assert_eq!(a.rent_index_long_num, pinned_at.unwrap(), "duration-pinned accruals charge no rent");
    assert!(pinned_at.unwrap() > i1, "rent was charged before the pin");
    env.assert_conservation();
}

/// Security review R2-L2: the tier thresholds are whole COLLATERAL TOKENS scaled by the mint's
/// decimals (stored at InitMarket in byte 46 = decimals + 1). 6 decimals: T1 = 25,000 x 1e6
/// atoms; 9 decimals: 25,000 x 1e9 atoms (round 2 compared 25,000 x 1e6 = 25 tokens there).
/// NEGATIVE CONTROL: a record claiming decimals 19 (byte 46 = 20) is refused by the validator.
#[test]
fn r2l2_thresholds_scale_with_collateral_decimals() {
    for dec in [6u8, 9] {
        MINT_DECIMALS.with(|d| d.set(dec));
        let mut p = phase4(BAND_BPS, RENT_MAX);
        p.band_min_leg_notional = 10u64.pow(dec as u32 + 1); // the 10-token floor of this mint
        let env = env_with_launch(Cfg { slots: 1, phase4: Some(p), r_gap: 0 }, 500);
        MINT_DECIMALS.with(|d| d.set(6));
        let g = env.growth();
        assert_eq!(g.collateral_decimals_p1, dec + 1);
        let unit = 10u64.pow(dec as u32);
        assert_eq!(g.tier_thresholds_e6(), [25_000 * unit, 100_000 * unit, 500_000 * unit]);
        assert_eq!(g.depth_seed_e6(), 25_000 * unit - 1);
    }
    let env = Env::new(band_cfg());
    let mut acc = env.svm.get_account(&env.market).unwrap();
    let mut g = state::read_asset_growth(&acc.data, 0, env.engine_imr).unwrap().unwrap();
    g.collateral_decimals_p1 = 20;
    assert!(state::write_asset_growth(&mut acc.data, 0, &g, env.engine_imr).is_err(), "decimals 19 refused");
}

/// Security review D-L2 (the reviewer's straddle): a whale holds the inflated reading across a
/// calendar boundary `k * 9,000`. Round 2 (gate on `slot / 9,000`) doubled before AND after the
/// boundary -- 4x one slot apart. Now (D-L2 + round 3 item 4) a rise needs >= 9,000 slots since
/// the last one and a full time-weighted window: exactly one doubling across the boundary, and
/// the next doubling only one window after it.
#[test]
fn d_l2_boundary_straddle_gets_one_doubling() {
    let mut env = env_with_launch(band_cfg(), 500);
    env.auth_mark();
    let lp = env.lp(10_000 * USD);
    let real = 7_000 * USD_E6;
    let floor = (DEPTH_T1 - 1) / 16;
    let inflated = 50_000_000 * USD_E6;
    env.warp(1);
    env.depth_twice(real);
    assert_eq!(env.growth().depth_last_good_e6, floor, "D-I1: T1 / 16");
    // held over the window, past the rise window, ending right before a calendar boundary
    let w = env.next_rise_slot();
    let k = (w / 9_000 + 1) * 9_000;
    env.hold_depth_until(inflated, k - 3);
    env.warp(k - 2 - env.slot);
    env.push_depth(PRICE, 1, inflated).expect("inflated, k*9000 - 2");
    env.warp(1);
    env.push_depth(PRICE, 1, inflated).expect("inflated, k*9000 - 1");
    assert_eq!(env.growth().depth_last_good_e6, 2 * floor, "one doubling");
    env.warp(1);
    assert_eq!(env.clock_slot() % 9_000, 0, "a new calendar epoch");
    env.push_depth(PRICE, 1, inflated).expect("inflated, k*9000");
    assert_eq!(env.growth().depth_last_good_e6, 2 * floor, "D-L2: no second doubling across the boundary");
    env.settle_rent(lp.account, lp.account).expect("tag 106");
    assert_eq!(env.growth().rent_n_cap_q, cap_q_of(2 * floor), "capped κ at the one doubling, not 4x");
    // one window after the rise: the next doubling (held throughout)
    let next = env.next_rise_slot();
    env.hold_depth_until(inflated, next - 1);
    env.warp(next - env.slot);
    env.push_depth(PRICE, 1, inflated).expect("one window later");
    assert_eq!(env.growth().depth_last_good_e6, 4 * floor);
}

/// Security review D-L1: growth markets refuse collateral with more than 12 decimals at
/// InitMarket (GrowthInvalidConfig, 94): at >= 14 decimals the thresholds and the depths both
/// saturated u64 and met (tier 3 from ~18 tokens). 12 decimals is accepted; 13 and 18 refused.
#[test]
fn d_l1_collateral_decimals_above_12_refused() {
    for (dec, ok) in [(12u8, true), (13, false), (18, false)] {
        MINT_DECIMALS.with(|d| d.set(dec));
        let mut p = phase4(BAND_BPS, RENT_MAX);
        p.band_min_leg_notional = 10u64.saturating_pow(dec as u32 + 1);
        L_LAUNCH.with(|l| l.set(500));
        let r = Env::try_new(Cfg { slots: 1, phase4: Some(p), r_gap: 0 });
        L_LAUNCH.with(|l| l.set(1_000));
        MINT_DECIMALS.with(|d| d.set(6));
        match (ok, r) {
            (true, Ok(env)) => {
                let g = env.growth();
                assert_eq!(g.collateral_decimals_p1, 13);
                assert_eq!(g.tier_thresholds_e6()[2], 500_000 * 1_000_000_000_000, "no saturation at 12");
            }
            (false, Err(e)) => assert!(e.contains(&code(PercolatorError::GrowthInvalidConfig)), "{dec}: {e}"),
            (ok, r) => panic!("decimals {dec}: expected ok={ok}, got {:?}", r.map(|_| ())),
        }
    }
}

// ---------------------------------------------------------------------------
// rentstale (att647 NEW-1 regression, engine fix/v22-rent-not-lossstale): any rent rate > 0
// moved the rent index on every accrual and the engine counted that as a K/F change, so every
// stored leg went stale and the LossStale gate (121) refused every risk-increasing trade on the
// asset unless every leg was re-touched in the SAME slot. Reproduced on rc23 with utilisation
// rent above the kink by `att647_probe_util_rent_above_kink_open_one_slot_after_sweep`
// (att/647 d171fb0d): 121 one slot after a full sweep. With the engine fix a rent-only move
// restales nothing, opens go through without any sweep, and untouched legs still pay their rent
// on their next touch.
// ---------------------------------------------------------------------------

#[test]
fn rentstale_util_rent_above_kink_opens_without_a_same_slot_sweep() {
    let mut env = Env::new(band_cfg());
    env.auth_mark();
    let lp = env.lp(1_000 * USD);
    let mut ps: Vec<Pubkey> = Vec::new();
    for _ in 0..16 {
        let t = env.trader(1_000 * USD);
        env.trade_cpi(&t.0, t.1, &lp, 10 * Q).expect("long");
        ps.push(t.1);
    }
    let big = env.trader(1_000 * USD);
    env.trade_cpi(&big.0, big.1, &lp, 640 * Q).expect("long");
    ps.push(big.1);
    // Non-vacuity: utilisation 80% (> kink) charges long rent on every accrual.
    env.warp(1);
    env.push(PRICE);
    env.crank_current(lp.account);
    let r0 = env.engine_asset().rent_index_long_num;
    env.warp(1);
    env.push(PRICE);
    env.crank_current(lp.account);
    let a = env.engine_asset();
    assert!(a.rent_index_long_num > r0, "utilisation rent above the kink moves the index");
    assert_eq!(
        (a.stale_account_count_long, a.stale_account_count_short),
        (0, 0),
        "a rent-only move restales no leg"
    );
    // att647's exact step: a full sweep, one slot passes, an honest short opens (rc23: 121).
    for p in ps.iter().chain(std::iter::once(&lp.account)) {
        env.crank_current(*p);
    }
    let cap_before = env.total_capital(&ps);
    env.warp(1);
    env.push(PRICE);
    let h = env.trader(10_000 * USD);
    let r = env.trade_cpi(&h.0, h.1, &lp, -10 * Q);
    assert!(r.is_ok(), "honest short one slot after a full sweep: {r:?}");
    // Stronger: 3 slots later, NO sweep — only the keeper's one crank (of the LP) that accrues
    // the asset to the clock — and another open goes through (rc23: 121 here too, att647 "after a
    // same-slot LP crank -> 121").
    env.warp(3);
    env.push(PRICE);
    env.crank_current(lp.account);
    let a = env.engine_asset();
    assert!(a.rent_index_long_num > r0, "rent still accruing");
    let h2 = env.trader(10_000 * USD);
    let r2 = env.trade_cpi(&h2.0, h2.1, &lp, -10 * Q);
    assert!(r2.is_ok(), "honest short 3 slots later after one LP crank, no sweep: {r2:?}");
    // The untouched legs still owe and pay their rent on their next touch.
    for p in &ps {
        env.crank_current(*p);
    }
    let cap_after = env.total_capital(&ps);
    assert!(cap_after < cap_before, "untouched legs paid their rent when touched: {cap_before} -> {cap_after}");
    env.assert_conservation();
}

// ---------------------------------------------------------------------------
// v2.2 F1 (2026-10-14): a permissionless refresh that leaves an account below maintenance
// continues into ONE liquidation step in the same instruction (ledger
// `v22-f1-refresh-liquidation-2026-10-14.md`). Negative controls run the DEPLOYED bytes
// (`F1_BASE_SO`, wrapper 8dbcd47a = sha bebb5237...) through the same transactions.
// ---------------------------------------------------------------------------

/// The deployed wrapper for the differential / negative-control tests. Those tests are
/// `#[ignore]`d in the default suite (the path is machine-local) and are run explicitly with
/// `F1_BASE_SO=<deployed .so> cargo test ... -- --ignored v22_f1_`; a missing path is a FAILURE,
/// never a pass.
fn f1_base_so() -> PathBuf {
    let p = PathBuf::from(std::env::var_os("F1_BASE_SO").expect("F1_BASE_SO (the deployed wrapper .so) must be set"));
    assert!(p.exists(), "F1_BASE_SO {p:?} does not exist");
    p
}

fn f1_env(so: Option<PathBuf>, cfg: Cfg) -> Env {
    PROG_SO.with(|p| *p.borrow_mut() = so);
    let env = Env::new(cfg);
    PROG_SO.with(|p| *p.borrow_mut() = None);
    env
}

/// An off-band v2.2 market (phase-4 block, band off, no rent): the deployed SOL/JUP/... shape.
fn f1_off_band_cfg() -> Cfg {
    Cfg { slots: 1, phase4: Some(phase4(0, 0)), r_gap: 400 }
}

/// `f1_crank_ix` with the bound vault LP appended as the trailing counterparty account.
// engine #431 S1(a): a solvent liquidation at unit A is only admitted as a matched close, so the
// keeper appends the bound vault LP to every refresh crank.
fn f1_crank_ix_lp(env: &Env, portfolio: Pubkey, lp: Pubkey, observe: bool) -> Instruction {
    let mut ix = f1_crank_ix(env, portfolio, observe);
    ix.accounts.push(AccountMeta::new(lp, false));
    ix
}

fn f1_crank_ix(env: &Env, portfolio: Pubkey, observe: bool) -> Instruction {
    Instruction {
        program_id: env.program_id,
        accounts: vec![
            AccountMeta::new(env.payer.pubkey(), true),
            AccountMeta::new(env.market, false),
            AccountMeta::new(portfolio, false),
        ],
        data: ProgInstruction::PermissionlessCrank {
            now_slot: env.slot,
            observations: if observe { vec![CrankObservationHint { asset_index: 0, oracle_accounts: 0 }] } else { vec![] },
        }
        .encode(),
    }
}

/// One transaction of crank instructions (after the heap + CU-limit budget instructions, so the
/// first crank is instruction 2).
fn f1_send(env: &mut Env, ixs: &[Instruction], cu_limit: u32) -> Result<u64, String> {
    env.svm.expire_blockhash();
    let mut all = vec![
        ComputeBudgetInstruction::request_heap_frame(128 * 1024),
        ComputeBudgetInstruction::set_compute_unit_limit(cu_limit),
    ];
    all.extend_from_slice(ixs);
    let tx = Transaction::new_signed_with_payer(&all, Some(&env.payer.pubkey()), &[&env.payer], env.svm.latest_blockhash());
    match env.svm.send_transaction(tx) {
        Ok(m) => {
            LAST_LOGS.with(|l| *l.borrow_mut() = m.logs.clone());
            Ok(m.compute_units_consumed)
        }
        Err(e) => {
            LAST_LOGS.with(|l| *l.borrow_mut() = e.meta.logs.clone());
            Err(format!("{:?}", e.err))
        }
    }
}

fn f1_hlock(env: &Env) -> bool {
    let mut data = env.svm.get_account(&env.market).unwrap().data;
    let (_, g) = state::market_view_mut(&mut data).unwrap();
    g.header.bankruptcy_hlock_active != 0
}

fn f1_insurance(env: &Env) -> u128 {
    env.engine_header().2
}

/// (certified equity, certified maintenance requirement, certified deficit) of `p`.
fn f1_cert(env: &Env, p: Pubkey) -> (i128, u128, u128) {
    let c = env.portfolio_state(p).health_cert;
    (c.certified_equity, c.certified_maintenance_req, c.certified_liq_deficit)
}

/// Margin (equity / notional at the effective price) in bps, from the account's certificate.
fn f1_margin_bps(env: &Env, p: Pubkey) -> i128 {
    let pos = env.pos(p).unsigned_abs();
    let eff = env.engine_asset().effective_price as u128;
    let notional = pos * eff / POS_SCALE;
    if notional == 0 {
        return i128::MAX;
    }
    f1_cert(env, p).0 * 10_000 / notional as i128
}

/// Advance one slot and push the mark `step_bps` below the current effective price (inside the
/// 4 bps/slot clamp, so the effective price follows with no target lag: liquidation is driven
/// by price, not by the lag penalty).
fn f1_step_price(env: &mut Env, step_bps: u64) {
    env.warp(1);
    let eff = env.engine_asset().effective_price;
    env.push(eff * (10_000 - step_bps) / 10_000);
}

/// The deployed v2.2 sweep's transaction for one round (`cross-cluster/v22/sweep.ts`:
/// `[observation crank, refresh xN]`): the observation crank goes through the vault LP (the
/// accrue target) and every trader gets ONE plain refresh crank. A refresh refused NonProgress
/// (Custom 22) at a known index is pruned and the rest re-sent, as the keeper does.
fn f1_sweep(env: &mut Env, lp: Pubkey, traders: &[Pubkey]) -> Result<u64, String> {
    f1_sweep_counted(env, lp, traders).map(|(cu, _)| cu)
}

/// `f1_sweep`, also returning how many refreshes the keeper's no-code rule DEFERRED: a failure
/// without a program code (compute exhaustion) cuts the tail by ceil(n/4), at most 3 times
/// (`sweep.ts` shrink); the cut refreshes wait for the next round.
fn f1_sweep_counted(env: &mut Env, lp: Pubkey, traders: &[Pubkey]) -> Result<(u64, usize), String> {
    let mut targets: Vec<Pubkey> = traders.to_vec();
    let mut shrinks = 0;
    let mut deferred = 0usize;
    loop {
        let mut ixs = vec![f1_crank_ix(env, lp, true)];
        // engine #431 S1(a): the keeper appends the bound vault LP to each trader refresh.
        ixs.extend(targets.iter().map(|t| f1_crank_ix_lp(env, *t, lp, false)));
        match f1_send(env, &ixs, 1_400_000) {
            Ok(cu) => return Ok((cu, deferred)),
            Err(e) => {
                let pruned = (0..targets.len()).find(|i| e.contains(&format!("InstructionError({}, Custom(22))", i + 3)));
                let no_code = !e.contains("Custom(");
                match pruned {
                    Some(i) => {
                        targets.remove(i);
                    }
                    None if no_code && targets.len() > 1 && shrinks < 3 => {
                        shrinks += 1;
                        let cut = targets.len().div_ceil(4);
                        targets.truncate(targets.len() - cut);
                        deferred += cut;
                    }
                    None => return Err(e),
                }
            }
        }
    }
}

/// Outcome of walking one ~8.3x long down 4 bps a slot on an off-band market, one deployed
/// sweep per slot.
#[derive(Debug)]
struct F1Walk {
    /// Slot index of the first reduction of the long (None = never reduced while solvent).
    reduced_at: Option<usize>,
    /// Margin (bps) the long was certified at in the round BEFORE the reduction.
    margin_before_bps: i128,
    /// Margin (bps) right after the reduction.
    margin_after_bps: i128,
    /// Size before / after the first reduction.
    pos_before: i128,
    pos_after: i128,
    /// Certified equity went negative before any reduction.
    bankrupt: bool,
    hlock: bool,
    insurance_delta: i128,
    rounds: usize,
    max_sweep_cu: u64,
}

fn f1_open_long(env: &mut Env, deposit_usd: u128, units: i128) -> (Lp, (Keypair, Pubkey)) {
    env.auth_mark();
    let lp = env.lp(10_000 * USD);
    let long = env.trader(deposit_usd * USD);
    env.trade_cpi(&long.0, long.1, &lp, units * Q).expect("open long");
    // The keeper's catch-up: the asset clock reaches the wall clock before the walk starts
    // (LiteSVM's clock starts at 0 while `env.slot` starts at 1: sync it first).
    env.warp(0);
    env.crank_current(lp.account);
    assert!(env.engine_asset().slot_last >= env.slot, "asset clock caught up");
    (lp, long)
}

fn f1_walk(so: Option<PathBuf>, cfg: Cfg, max_rounds: usize) -> F1Walk {
    let mut env = f1_env(so, cfg);
    let (lp, long) = f1_open_long(&mut env, 12, 100);
    let mmr_bps = MMR as i128;
    let ins0 = f1_insurance(&env) as i128;
    let mut out = F1Walk {
        reduced_at: None,
        margin_before_bps: 0,
        margin_after_bps: 0,
        pos_before: env.pos(long.1),
        pos_after: env.pos(long.1),
        bankrupt: false,
        hlock: false,
        insurance_delta: 0,
        rounds: 0,
        max_sweep_cu: 0,
    };
    let mut prev_margin = f1_margin_bps(&env, long.1);
    for i in 0..max_rounds {
        out.rounds = i + 1;
        f1_step_price(&mut env, 4);
        let pos_before = env.pos(long.1);
        let cu = f1_sweep(&mut env, lp.account, &[long.1]).unwrap_or_else(|e| panic!("round {i}: sweep failed: {e}\n{:#?}", LAST_LOGS.with(|l| l.borrow().clone())));
        out.max_sweep_cu = out.max_sweep_cu.max(cu);
        let pos = env.pos(long.1);
        let (eq, _, _) = f1_cert(&env, long.1);
        if pos.unsigned_abs() < pos_before.unsigned_abs() {
            out.reduced_at = Some(i);
            out.margin_before_bps = prev_margin;
            out.margin_after_bps = f1_margin_bps(&env, long.1);
            out.pos_before = pos_before;
            out.pos_after = pos;
            break;
        }
        if eq < 0 {
            out.bankrupt = true;
        }
        if f1_hlock(&env) {
            out.hlock = true;
        }
        if out.bankrupt && out.hlock {
            break;
        }
        prev_margin = f1_margin_bps(&env, long.1);
        if std::env::var_os("F1_TRACE").is_some() && i % 50 == 0 {
            let a = env.engine_asset();
            println!("F1TRACE round {i} eff {} target {} margin {prev_margin} cert {:?} cu {cu}", a.effective_price, a.raw_oracle_target_price, f1_cert(&env, long.1));
        }
        let _ = mmr_bps;
    }
    out.hlock |= f1_hlock(&env);
    out.insurance_delta = f1_insurance(&env) as i128 - ins0;
    env.assert_conservation();
    out
}

/// F1 fixed: with ONE plain refresh per round (the deployed keeper's shape), the long is
/// liquidated in the first round it is certified below maintenance (MMR 5%), partially (the
/// engine's own sizing restores maintenance), with no h-lock and no bankruptcy.
#[test]
fn v22_f1_off_band_one_refresh_per_round_liquidates_at_maintenance() {
    let w = f1_walk(None, f1_off_band_cfg(), 600);
    println!("F1WALK patched {w:?}");
    let at = w.reduced_at.unwrap_or_else(|| panic!("never liquidated: {w:?}"));
    assert!(!w.bankrupt, "went bankrupt before the liquidation: {w:?}");
    assert!(!w.hlock, "bankruptcy h-lock latched: {w:?}");
    // The minimum-progress rule lets the shortfall reach 0.5% of the requirement (2.5 bps of
    // notional at MMR 5%) first: the liquidation lands within a few bps of maintenance.
    assert!(w.margin_before_bps >= MMR as i128 - 5, "liquidated late, well below maintenance: {w:?}");
    assert!(w.margin_before_bps < MMR as i128 + 100, "liquidated far above maintenance: {w:?}");
    assert!(w.pos_after != 0 && w.pos_after.unsigned_abs() < w.pos_before.unsigned_abs(), "partial close expected: {w:?}");
    assert!(w.margin_after_bps >= MMR as i128, "the liquidation must restore maintenance: {w:?}");
    assert!(w.insurance_delta > 0, "the liquidation fee reaches insurance: {w:?}");
    assert!(at > 10, "vacuity: the long must start healthy: {w:?}");
}

/// NEGATIVE CONTROL on the deployed bytes: the same transactions never liquidate; the long runs
/// to negative equity and the bankruptcy h-lock latches (F1 as found on devnet).
#[test]
#[ignore = "negative control: needs F1_BASE_SO=<deployed wrapper .so>"]
fn v22_f1_negative_control_deployed_bytes_run_to_bankruptcy() {
    let w = f1_walk(Some(f1_base_so()), f1_off_band_cfg(), 600);
    println!("F1WALK deployed {w:?}");
    assert!(w.reduced_at.is_none(), "deployed bytes liquidated with one crank per round: {w:?}");
    assert!(w.bankrupt, "expected the long to go bankrupt: {w:?}");
    assert!(w.hlock, "expected the bankruptcy h-lock: {w:?}");
}

/// Every account a differential test compares: the market and the given portfolios.
fn f1_state(env: &Env, keys: &[Pubkey]) -> Vec<Vec<u8>> {
    let mut v = vec![env.svm.get_account(&env.market).unwrap().data];
    v.extend(keys.iter().map(|k| env.svm.get_account(k).unwrap().data));
    v
}

/// Differential walk, deployed bytes vs patched bytes, same seeded keys and the same
/// transactions: one deployed-shape sweep per slot over `traders` (opened long at `deposit_usd`
/// each). Returns the first round whose post-state differs (None = identical throughout), the
/// number of rounds in which any trader was reduced (patched run), and whether any trader was
/// ever certified below maintenance (non-vacuity).
fn f1_diff_walk(cfg: fn() -> Cfg, deposits: &[u128], step_bps: u64, rounds: usize, stop_at_divergence: bool) -> (Option<usize>, usize, bool) {
    f1_diff_walk_with(cfg, deposits, step_bps, rounds, stop_at_divergence, false)
}

/// `f1_diff_walk`; with `second_crank`, every round also sends each trader a lone crank in the
/// same slot after the sweep (separate transactions: the legacy second-crank liquidation path),
/// and state is compared after the sweep AND after the second cranks.
fn f1_diff_walk_with(cfg: fn() -> Cfg, deposits: &[u128], step_bps: u64, rounds: usize, stop_at_divergence: bool, second_crank: bool) -> (Option<usize>, usize, bool) {
    let mut runs: Vec<(Env, Lp, Vec<Pubkey>)> = Vec::new();
    for so in [Some(f1_base_so()), None] {
        let mut env = f1_env(so, cfg());
        env.auth_mark();
        let lp = env.lp(10_000 * USD);
        let mut traders = Vec::new();
        for d in deposits {
            let t = env.trader(*d * USD);
            env.trade_cpi(&t.0, t.1, &lp, 100 * Q).expect("open long");
            traders.push(t.1);
        }
        env.warp(0);
        env.crank_current(lp.account);
        runs.push((env, lp, traders));
    }
    let mut first_div = None;
    let mut reductions = 0usize;
    let mut ever_below = false;
    for r in 0..rounds {
        let mut outs = Vec::new();
        let mut mids = Vec::new();
        let all: Vec<Pubkey> = runs[0].2.iter().copied().chain(std::iter::once(runs[0].1.account)).collect();
        for (env, lp, traders) in runs.iter_mut() {
            f1_step_price(env, step_bps);
            let before: Vec<i128> = traders.iter().map(|t| env.pos(*t)).collect();
            let mut res = f1_sweep(env, lp.account, traders).map(|_| ());
            mids.push(f1_state(env, &all));
            if second_crank {
                for t in traders.iter() {
                    let ix = f1_crank_ix(env, *t, false);
                    let r2 = f1_send(env, &[ix], 1_400_000).map(|_| ());
                    if res.is_ok() {
                        res = r2.or_else(|e| if e.contains("Custom(22)") { Ok(()) } else { Err(e) });
                    }
                }
            }
            let reduced = traders.iter().zip(before.iter()).any(|(t, b)| env.pos(*t).unsigned_abs() < b.unsigned_abs());
            outs.push((res, reduced));
        }
        let (base_env, _, keys) = &runs[0];
        for t in keys {
            let (eq, mm, _) = f1_cert(base_env, *t);
            if eq < 0 || (eq as u128) < mm {
                ever_below = true;
            }
        }
        if outs[1].1 {
            reductions += 1;
        }
        let same = outs[0].0 == outs[1].0 && mids[0] == mids[1] && f1_state(&runs[0].0, &all) == f1_state(&runs[1].0, &all);
        if !same && first_div.is_none() {
            first_div = Some(r);
            if stop_at_divergence {
                break;
            }
        }
    }
    (first_div, reductions, ever_below)
}

/// Healthy accounts are unchanged: three longs that stay above maintenance through a 6% fall
/// get byte-identical market and portfolio state, round by round, on the deployed and the
/// patched bytes (the follow-on never fires on a healthy account).
#[test]
#[ignore = "differential: needs F1_BASE_SO=<deployed wrapper .so>"]
fn v22_f1_healthy_accounts_are_byte_identical_to_the_deployed_bytes() {
    let (div, reductions, below) = f1_diff_walk(f1_off_band_cfg, &[40, 60, 100], 4, 150, false);
    assert!(!below, "vacuity guard: every account must stay healthy in this test");
    assert_eq!(reductions, 0);
    assert_eq!(div, None, "healthy state diverged from the deployed bytes at round {div:?}");
}

/// The patched bytes diverge from the deployed bytes EXACTLY at the first round an account is
/// certified below maintenance, never earlier.
#[test]
#[ignore = "differential: needs F1_BASE_SO=<deployed wrapper .so>"]
fn v22_f1_divergence_starts_exactly_at_the_first_below_maintenance_round() {
    let crossing = f1_walk(None, f1_off_band_cfg(), 600).reduced_at.expect("patched liquidates");
    let (div, _, below) = f1_diff_walk(f1_off_band_cfg, &[12], 4, 600, true);
    assert!(below, "vacuity: the long must go below maintenance");
    assert_eq!(div, Some(crossing), "first divergence {div:?} vs first below-maintenance round {crossing}");
}

/// Band markets are unchanged: on a band market the band's own pass liquidates (a pinned
/// accrual keeps certificates current across transactions), and the patched bytes produce
/// byte-identical state round by round, liquidations included (no double liquidation).
#[test]
#[ignore = "differential: needs F1_BASE_SO=<deployed wrapper .so>"]
fn v22_f1_band_market_is_byte_identical_including_its_liquidations() {
    // Band markets are single-slot (105) and so carry funding (94); while pinned the funding keeps
    // un-currenting certificates, so the band market's liquidation is the SECOND crank of a slot
    // (here a separate same-slot transaction per trader). State is compared after the sweep
    // transaction (the follow-on must NOT have fired there) and after the second cranks (the
    // band liquidations, identical on both builds: nothing liquidated twice).
    let (div, reductions, below) = f1_diff_walk_with(band_cfg, &[12, 13], 4, 300, false, true);
    println!("F1BAND div {div:?} reductions {reductions} below {below}");
    assert!(below, "vacuity: a long must go below maintenance on the band market");
    assert!(reductions >= 1, "vacuity: the band pass must liquidate at least once");
    assert_eq!(div, None, "band market diverged from the deployed bytes at round {div:?}");
}

/// Walk a single ~8.3x long to the round BEFORE it would cross maintenance; returns
/// (env, lp, long) with the price for the crossing round pushed but nothing cranked.
fn f1_to_crossing(so: Option<PathBuf>) -> (Env, Lp, (Keypair, Pubkey)) {
    f1_to_crossing_with(so, |_| {})
}

fn f1_to_crossing_with(so: Option<PathBuf>, setup: impl FnOnce(&mut Env)) -> (Env, Lp, (Keypair, Pubkey)) {
    let crossing = f1_walk(None, f1_off_band_cfg(), 600).reduced_at.expect("patched liquidates");
    let mut env = f1_env(so, f1_off_band_cfg());
    setup(&mut env);
    let (lp, long) = f1_open_long(&mut env, 12, 100);
    for _ in 0..crossing {
        f1_step_price(&mut env, 4);
        f1_sweep(&mut env, lp.account, &[long.1]).expect("sweep");
    }
    f1_step_price(&mut env, 4);
    (env, lp, long)
}

/// The legacy two-crank transaction `[observation, refresh T, crank T]`:
/// - deployed bytes: the second crank of T liquidates (the only way it ever could);
/// - patched bytes: the FIRST crank of T already liquidated, so the second answers
///   NonProgress (Custom 22) at its index and the transaction fails atomically; the keeper's
///   prune (drop the refused index, re-send) lands `[observation, refresh T]`;
/// - and that pruned patched transaction leaves state BYTE-IDENTICAL to the deployed bytes'
///   two-crank transaction: the follow-on is exactly the legacy second crank.
#[test]
#[ignore = "differential: needs F1_BASE_SO=<deployed wrapper .so>"]
fn v22_f1_two_crank_shape_is_the_follow_on_byte_for_byte() {
    let (mut base, blp, blong) = f1_to_crossing(Some(f1_base_so()));
    let (mut patched, plp, plong) = f1_to_crossing(None);
    let three = |env: &Env, lp: Pubkey, t: Pubkey| vec![f1_crank_ix(env, lp, true), f1_crank_ix(env, t, false), f1_crank_ix(env, t, false)];
    let ixs = three(&base, blp.account, blong.1);
    let pos0 = base.pos(blong.1);
    f1_send(&mut base, &ixs, 1_400_000).expect("deployed: the two-crank shape lands");
    assert!(base.pos(blong.1).unsigned_abs() < pos0.unsigned_abs(), "deployed: second crank liquidates");
    let ixs = three(&patched, plp.account, plong.1);
    let e = f1_send(&mut patched, &ixs, 1_400_000).expect_err("patched: the second crank of T has nothing left");
    assert!(e.contains("InstructionError(4, Custom(22))"), "patched: expected NonProgress at the second crank of T: {e}");
    assert_eq!(patched.pos(plong.1), pos0, "the failed transaction rolled back");
    let pruned = vec![f1_crank_ix(&patched, plp.account, true), f1_crank_ix(&patched, plong.1, false)];
    f1_send(&mut patched, &pruned, 1_400_000).expect("patched: the pruned shape lands");
    let keys = [blong.1, blp.account];
    assert_eq!(f1_state(&base, &keys), f1_state(&patched, &keys), "follow-on != legacy second crank");
    assert!(!f1_hlock(&patched));
}

/// Compute + liveness: the deployed sweep's batched shape `[observation crank, refresh x8]`
/// (keeper `sweep.ts`: weight budget 32, a single-leg refresh weighs 4), all eight longs
/// crossing maintenance together and the price falling on for 80 more slots, so they re-cross
/// every round after each partial liquidation. Ordering as `settle-pairing.ts` (`heaviestFirst`:
/// equal weights, then larger position first, then key), no-code failures shrunk as `sweep.ts`.
/// Every transaction lands under 1.4M; nobody goes bankrupt; no h-lock; every long is liquidated.
#[test]
fn v22_f1_keeper_batch_of_eight_crossing_together_stays_live() {
    let run = |so: Option<PathBuf>, rounds_after: usize| {
        let mut env = f1_env(so, f1_off_band_cfg());
        env.auth_mark();
        let lp = env.lp(20_000 * USD);
        let mut traders = Vec::new();
        for _ in 0..8 {
            let t = env.trader(12 * USD);
            env.trade_cpi(&t.0, t.1, &lp, 100 * Q).expect("open long");
            traders.push(t.1);
        }
        env.warp(0);
        env.crank_current(lp.account);
        let mut max_cu = 0u64;
        let mut first = None;
        let mut liquidated = std::collections::BTreeSet::new();
        let mut deferred_total = 0usize;
        let mut min_margin = i128::MAX;
        let mut bankrupt = false;
        for r in 0..(191 + rounds_after) {
            f1_step_price(&mut env, 4);
            let mut order = traders.clone();
            order.sort_by(|a, b| env.pos(*b).cmp(&env.pos(*a)).then(a.to_string().cmp(&b.to_string())));
            let before: Vec<i128> = traders.iter().map(|t| env.pos(*t)).collect();
            let (cu, deferred) = f1_sweep_counted(&mut env, lp.account, &order)
                .unwrap_or_else(|e| panic!("round {r}: batched sweep failed: {e}"));
            max_cu = max_cu.max(cu);
            deferred_total += deferred;
            for (t, b) in traders.iter().zip(before.iter()) {
                if env.pos(*t).unsigned_abs() < b.unsigned_abs() {
                    liquidated.insert(*t);
                    first.get_or_insert(r);
                }
                let (eq, _, _) = f1_cert(&env, *t);
                bankrupt |= eq < 0;
                if first.is_some() {
                    min_margin = min_margin.min(f1_margin_bps(&env, *t));
                }
            }
        }
        env.assert_conservation();
        (first, liquidated.len(), deferred_total, max_cu, min_margin, bankrupt, f1_hlock(&env))
    };
    let (first, n, deferred, max_cu, min_margin, bankrupt, hlock) = run(None, 80);
    println!("F1BATCH patched: first liquidation round {first:?}, longs liquidated {n}/8, refreshes deferred by the keeper shrink {deferred}, max tx CU {max_cu}, min margin after the first liquidation {min_margin} bps (MMR {MMR}), bankrupt {bankrupt}, hlock {hlock}");
    assert!(max_cu <= 1_400_000);
    assert_eq!(n, 8, "every long liquidated");
    assert!(!bankrupt && !hlock);
    assert!(min_margin > 0, "nobody reaches zero equity");
}

/// NEGATIVE CONTROL for the batch: the deployed bytes, same eight longs, same sweeps: nobody is
/// liquidated and the market latches the bankruptcy h-lock.
#[test]
#[ignore = "negative control: needs F1_BASE_SO=<deployed wrapper .so>"]
fn v22_f1_negative_control_keeper_batch_on_deployed_bytes() {
    let mut env = f1_env(Some(f1_base_so()), f1_off_band_cfg());
    env.auth_mark();
    let lp = env.lp(20_000 * USD);
    let mut traders = Vec::new();
    for _ in 0..8 {
        let t = env.trader(12 * USD);
        env.trade_cpi(&t.0, t.1, &lp, 100 * Q).expect("open long");
        traders.push(t.1);
    }
    env.warp(0);
    env.crank_current(lp.account);
    let mut reduced = false;
    let mut max_cu = 0;
    for r in 0..340 {
        f1_step_price(&mut env, 4);
        let before: Vec<i128> = traders.iter().map(|t| env.pos(*t)).collect();
        let (cu, _) = f1_sweep_counted(&mut env, lp.account, &traders).unwrap_or_else(|e| panic!("round {r}: {e}"));
        max_cu = max_cu.max(cu);
        reduced |= traders.iter().zip(before.iter()).any(|(t, b)| env.pos(*t).unsigned_abs() < b.unsigned_abs());
    }
    println!("F1BATCH deployed: reduced {reduced}, hlock {}, max tx CU {max_cu}", f1_hlock(&env));
    assert!(!reduced);
    assert!(f1_hlock(&env));
}

/// Residual (recorded, NOT changed by F1, which leaves band markets alone by instruction): on a
/// band market whose funding (or rent) moves while the price is pinned, every accrual bumps
/// `funding_epoch`, so a below-maintenance long stays `band_liq_pending` and a one-crank sweep
/// never liquidates it -- on the deployed bytes and the patched bytes alike (byte-identical).
#[test]
#[ignore = "differential: needs F1_BASE_SO=<deployed wrapper .so>"]
fn v22_f1_residual_band_with_live_funding_stalls_identically_on_both_builds() {
    let (div, reductions, below) = f1_diff_walk(band_cfg, &[12], 4, 400, false);
    println!("F1BANDFUND div {div:?} reductions {reductions} below {below}");
    assert!(below, "vacuity: the long goes below maintenance");
    assert_eq!(reductions, 0, "the stall: no liquidation on either build");
    assert_eq!(div, None, "band behaviour must be identical on both builds");
}

/// The cranker-reward tail: with a liquidation cranker share on, a refresh crank that carries
/// the caller's reward portfolio as its last account pays the follow-on's reward to it, exactly
/// as the legacy `[refresh T + cranker, crank T + cranker]` pair does on the deployed bytes
/// (byte-identical market, trader, LP and cranker state), and the reward is nonzero.
#[test]
#[ignore = "differential: needs F1_BASE_SO=<deployed wrapper .so>"]
fn v22_f1_cranker_reward_tail_matches_the_legacy_pair_byte_for_byte() {
    let setup = |env: &mut Env| {
        let admin = env.admin.insecure_clone();
        let m = env.market;
        let data = env.svm.get_account(&m).unwrap().data;
        let seq = state::read_asset_control_sequences(&data, 0).unwrap().liquidation_fee + 1;
        env.send(
            ProgInstruction::UpdateLiquidationFeePolicy { cranker_share_bps: 2_000, policy_sequence: seq },
            vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(m, false)],
            &[&admin],
        )
        .expect("cranker share on");
    };
    let (mut base, blp, blong) = f1_to_crossing_with(Some(f1_base_so()), setup);
    let (mut patched, plp, plong) = f1_to_crossing_with(None, setup);
    let payer = base.payer.insecure_clone();
    let bc = base.portfolio(&payer, 0);
    let pc = patched.portfolio(&payer, 0);
    assert_eq!(bc, pc);
    let with_cranker = |env: &Env, t: Pubkey| {
        let mut ix = f1_crank_ix(env, t, false);
        ix.accounts.push(AccountMeta::new(bc, false));
        ix
    };
    let cap0 = base.portfolio_state(bc).capital;
    let ixs = vec![f1_crank_ix(&base, blp.account, true), with_cranker(&base, blong.1), with_cranker(&base, blong.1)];
    f1_send(&mut base, &ixs, 1_400_000).expect("deployed: legacy pair with reward tails");
    let ixs = vec![f1_crank_ix(&patched, plp.account, true), with_cranker(&patched, plong.1)];
    f1_send(&mut patched, &ixs, 1_400_000).expect("patched: one refresh with the reward tail");
    let keys = [blong.1, blp.account, bc];
    assert_eq!(f1_state(&base, &keys), f1_state(&patched, &keys), "reward follow-on != legacy pair");
    let cap1 = patched.portfolio_state(pc).capital;
    println!("F1REWARD cranker capital {cap0} -> {cap1}");
    assert!(cap1 > cap0, "vacuity: the cranker must be paid");
}

/// The bound vault LP keeps its own P3 path: the follow-on never runs on it. An LP walked below
/// maintenance (price up against its short) gets byte-identical state on both builds, round by
/// round, including the keeper's legacy same-slot second crank (its senior draw + liquidation).
#[test]
#[ignore = "differential: needs F1_BASE_SO=<deployed wrapper .so>"]
fn v22_f1_vault_lp_is_excluded_and_byte_identical() {
    let mut runs: Vec<(Env, Lp, Pubkey)> = Vec::new();
    for so in [Some(f1_base_so()), None] {
        let mut env = f1_env(so, f1_off_band_cfg());
        env.auth_mark();
        let lp = env.lp(14 * USD);
        let t = env.trader(1_000 * USD);
        env.trade_cpi(&t.0, t.1, &lp, 100 * Q).expect("open long against a thin LP");
        env.warp(0);
        env.crank_current(lp.account);
        // The vault LP's capacity cap keeps it far from maintenance; a TEST-ONLY state poke
        // (identical on both builds) sets its capital to 50,000 atoms above its requirement,
        // conserving vault >= C_tot + I (C_tot and the vault ledger move together).
        let (eq, mm, _) = f1_cert(&env, lp.account);
        let mut mk = env.svm.get_account(&env.market).unwrap();
        let mut pk = env.svm.get_account(&lp.account).unwrap();
        let (cfg, mut g) = state::read_market(&mk.data).unwrap();
        let mut pf = state::read_portfolio(&pk.data).unwrap();
        let cut = (eq as u128).saturating_sub(mm + 50_000);
        pf.capital -= cut;
        g.c_tot -= cut;
        g.vault -= cut;
        pf.health_cert.valid = false;
        state::write_market(&mut mk.data, &cfg, &g).unwrap();
        state::write_portfolio(&mut pk.data, &pf).unwrap();
        env.svm.set_account(env.market, mk).unwrap();
        env.svm.set_account(lp.account, pk).unwrap();
        runs.push((env, lp, t.1));
    }
    let mut lp_below = false;
    let mut lp_reduced = 0;
    for r in 0..120 {
        let mut st = Vec::new();
        for (env, lp, t) in runs.iter_mut() {
            env.warp(1);
            let eff = env.engine_asset().effective_price;
            env.push(eff * 10_004 / 10_000);
            let p0 = env.pos(lp.account);
            let a = f1_sweep(env, lp.account, &[*t]).map(|_| ());
            let mid = f1_state(env, &[lp.account, *t]);
            let ix = f1_crank_ix(env, lp.account, false);
            let b = f1_send(env, &[ix], 1_400_000).map(|_| ());
            if env.pos(lp.account).unsigned_abs() < p0.unsigned_abs() {
                lp_reduced += 1;
            }
            st.push((a, mid, b.map_err(|e| e.contains("Custom(22)")), f1_state(env, &[lp.account, *t])));
        }
        let (eq, mm, _) = f1_cert(&runs[0].0, runs[0].1.account);
        lp_below |= eq < 0 || (eq as u128) < mm;
        if std::env::var_os("F1_TRACE").is_some() && r % 25 == 0 {
            println!("F1TRACE r {r} lp cert {:?} pos {} eff {} res {:?}", f1_cert(&runs[0].0, runs[0].1.account), runs[0].0.pos(runs[0].1.account), runs[0].0.engine_asset().effective_price, st[0].0);
        }
        assert_eq!(st[0], st[1], "vault LP diverged at round {r}");
        if runs[0].0.pos(runs[0].1.account) == 0 {
            break;
        }
    }
    println!("F1VAULTLP lp_below {lp_below} lp reductions (both builds) {}", lp_reduced / 2);
    assert!(lp_below, "vacuity: the vault LP must go below maintenance");
}

/// Minimum progress (dust): once a liquidation restored the long exactly to its requirement, a
/// slow drift (1 bp of price a slot) puts it a dust amount under maintenance every round. The
/// refresh then does NOT liquidate while the shortfall is under 0.5% of the requirement (the
/// account stays solvent and the engine still classifies it liquidatable, so the legacy second
/// crank keeps working), and liquidates as soon as the shortfall is material.
#[test]
fn v22_f1_dust_shortfall_waits_for_material_progress() {
    let (mut env, lp, long) = f1_to_crossing(None);
    f1_sweep(&mut env, lp.account, &[long.1]).expect("crossing sweep");
    // Drive to the first liquidation (4 bps steps).
    let mut guard = 0;
    while f1_cert(&env, long.1).2 != 0 || env.pos(long.1) == 100 * Q {
        f1_step_price(&mut env, 4);
        f1_sweep(&mut env, lp.account, &[long.1]).expect("sweep");
        guard += 1;
        assert!(guard < 20, "no first liquidation");
    }
    let mut dust_rounds = 0usize;
    let mut liquidations = Vec::new();
    for r in 0..60 {
        f1_step_price(&mut env, 1);
        let p0 = env.pos(long.1);
        f1_sweep(&mut env, lp.account, &[long.1]).expect("sweep");
        let (eq, mm, def) = f1_cert(&env, long.1);
        if env.pos(long.1).unsigned_abs() < p0.unsigned_abs() {
            liquidations.push(r);
        } else if def != 0 {
            dust_rounds += 1;
            assert!(eq > 0, "skipped while insolvent");
            let short = mm - eq as u128;
            assert!(short < percolator_prog::f1_refresh_liq_v22::min_shortfall(mm), "a material shortfall was skipped: {short} of {mm}");
        }
    }
    println!("F1DUST dust rounds skipped {dust_rounds}, liquidation rounds {liquidations:?}");
    assert!(dust_rounds >= 5, "vacuity: dust shortfalls must occur");
    assert!(liquidations.len() >= 3, "material shortfalls still liquidate");
    assert!(liquidations.windows(2).all(|w| w[1] - w[0] >= 2), "never a liquidation every round on a 1 bp drift");
    // The legacy second crank still liquidates a dust shortfall (engine predicate unchanged).
    f1_step_price(&mut env, 1);
    f1_sweep(&mut env, lp.account, &[long.1]).expect("sweep");
    if f1_cert(&env, long.1).2 != 0 {
        let p0 = env.pos(long.1);
        // engine #431 S1(a): the second crank also carries the vault LP (matched close).
        let ix = f1_crank_ix_lp(&env, long.1, lp.account, false);
        f1_send(&mut env, &[ix], 1_400_000).expect("legacy second crank");
        assert!(env.pos(long.1).unsigned_abs() < p0.unsigned_abs());
    }
    assert!(!f1_hlock(&env));
}

impl Env {
    /// STATE POKE of the engine asset / header / draw record of asset 0 (round 3 item 3 tests).
    fn poke_stress(&mut self, a_short: Option<u128>, mode_short: Option<u8>, hlock: Option<bool>, draw_mirror: Option<u128>) {
        let mut acct = self.svm.get_account(&self.market).unwrap();
        {
            let (_, g) = state::market_view_mut(&mut acct.data).unwrap();
            if let Some(a) = a_short {
                g.markets[0].engine.asset.a_short = percolator::V16PodU128::new(a);
            }
            if let Some(m) = mode_short {
                g.markets[0].engine.asset.mode_short = m;
            }
            if let Some(h) = hlock {
                g.header.bankruptcy_hlock_active = h as u8;
            }
            if let Some(d) = draw_mirror {
                let mut rec = state::asset_vault_lp_draw_from_wrapper_bytes(&g.markets[0].wrapper[..]).unwrap();
                rec.outstanding_mirror_atoms = d;
                state::asset_vault_lp_draw_to_wrapper_bytes(&mut g.markets[0].wrapper[..], &rec).unwrap();
            }
        }
        self.svm.set_account(self.market, acct).unwrap();
    }
}

/// Round 3 item 3 (design D1(a) + GAP-4) after security review F-1 fix A: graded stress picks
/// the TARGET and the ceiling goes DOWN AT ONCE, on a 20x band market graduated to 20x with a
/// fresh tier-3 venue depth. Each scenario starts from the same graduated market account (STATE
/// RESTORE); writer calls are 44 B PushAuthMarks in the same slot (the depth stays fresh).
/// (a) D1(a): the LP side's A scaled below 1 with both modes Normal (what a matched band
///     liquidation leaves) is NOT ADL: the ceiling stays 20x (round 2: launch at once).
/// (b) a draw outstanding (STATE POKE of the halt mirror): target one knot down (L_table(2) =
///     10x); the GATE binds in the same slot before any writer (10.5x refused at a stored
///     20x), and one writer call stores 10x.
/// (c) real ADL (side mode DrainOnly): two knots down (L_table(1) = 5x) in one writer call.
/// (d) the bankruptcy h-lock: launch in one writer call.
/// Negative controls (file copy): the round-3 1x-per-call descent (b) stores 19x and admits
/// 10.5x at an in-force 19x; the round-2 ADL predicate drops (a) to 5x.
#[test]
fn r3_item3_graded_stress_target_and_down_at_once() {
    let mut env = env_tiered(500, 250, 50, 100, 60, 500);
    env.auth_mark();
    env.set_tiers([5_000, 20_000, 100_000], [0; 3], 3).expect("UA tier table");
    let lp = env.lp(150_000 * USD);
    let tier3 = 150_000 * USD_E6;
    env.depth_twice(tier3);
    env.settle_rent(lp.account, lp.account).expect("snapshot");
    env.climb_to(&lp, tier3, 2_000, 30);
    assert_eq!(env.growth().ceil_x100, 2_000, "graduated to 20x");
    let graduated = env.svm.get_account(&env.market).unwrap();
    let restore = |env: &mut Env| env.svm.set_account(env.market, graduated.clone()).unwrap();
    let one = |env: &mut Env| -> u16 {
        env.push_depth(PRICE, 1, tier3).expect("44 B push (writer)");
        env.growth().ceil_x100
    };
    // (a) A != 1, modes Normal: no stress.
    env.poke_stress(Some(percolator::ADL_ONE / 2), None, None, None);
    assert_eq!(one(&mut env), 2_000, "D1(a): A != 1 alone is not ADL");
    assert_eq!(one(&mut env), 2_000);
    // (b) draw outstanding: one knot down (10x), at once -- the gate first, then the writer.
    restore(&mut env);
    env.poke_stress(None, None, None, Some(1));
    assert_eq!(env.growth().ceil_x100, 2_000, "nothing written yet");
    let t = env.trader(100 * USD);
    let r = env.trade_cpi(&t.0, t.1, &lp, 1_050 * Q);
    assert_err(&r, &code(PercolatorError::GrowthLeverageExceeded), "draw: in force 10x in the same slot (stored 20x)");
    assert_eq!(one(&mut env), 1_000, "draw: one writer call stores L_table(2) = 10x");
    assert_eq!(one(&mut env), 1_000, "holds one knot down");
    // (c) real ADL: two knots down (L_table(1) = 5x) in one call.
    restore(&mut env);
    env.poke_stress(None, Some(1), None, None);
    assert_eq!(one(&mut env), 500, "real ADL: 20x -> 5x in one writer call");
    // (d) the h-lock: launch in one call.
    restore(&mut env);
    env.poke_stress(None, None, Some(true), None);
    assert_eq!(one(&mut env), 500, "h-lock: 20x -> 5x in one writer call");
}

/// Continuous leverage, security review M-2 (Khubair 10-19: the stress cap stays STEPPED): on the
/// default thresholds ($25k / $100k / $500k), a 20x market launched at 5x, a $1M vault LP (the
/// book never binds) and a venue depth of $200k / $300k / $400k, the ceiling first climbs to the
/// unstressed CURVE (14.30x / 16.82x / 18.61x); then a draw outstanding (STATE POKE of the halt
/// mirror) and one 44 B PushAuthMark (the fall-only writer, at the venue tier) store base
/// caf062bd's stepped L_table(tier - 1) = 5x at once, and real ADL also 5x.
/// NEGATIVE CONTROL (run, not in CI): with `GROWTH_WRAPPER_SO` = the 3198539a test-ID build
/// (`~/wt-v22-contlev/out/contlev2-testIDs.so`, continuous stress cap) the draw stores 7.15x /
/// 8.41x / 9.30x and this test FAILS.
#[test]
fn contlev_m2_draw_at_200k_300k_400k_stores_the_stepped_5x() {
    for (usd, unstressed) in [(200_000u64, 1_430u16), (300_000, 1_682), (400_000, 1_861)] {
        let mut env = env_tiered(500, 250, 50, 100, 60, 500);
        env.auth_mark();
        env.set_tiers([0; 3], [0; 3], 3).expect("UA tier table: defaults, attested max tier 3");
        let lp = env.lp(1_000_000 * USD);
        let d = usd * USD_E6;
        env.depth_twice(d);
        env.settle_rent(lp.account, lp.account).expect("snapshot");
        env.climb_to(&lp, d, unstressed, 40);
        assert_eq!(env.growth().ceil_x100, unstressed, "${usd}: climbed to the unstressed curve");
        let climbed = env.svm.get_account(&env.market).unwrap();
        env.poke_stress(None, None, None, Some(1));
        env.push_depth(PRICE, 1, d).expect("44 B push (writer)");
        assert_eq!(env.growth().ceil_x100, 500, "${usd}: a draw stores the stepped 5x (base caf062bd), not the curve one segment down");
        env.svm.set_account(env.market, climbed).unwrap();
        env.poke_stress(None, Some(1), None, None);
        env.push_depth(PRICE, 1, d).expect("44 B push (writer)");
        assert_eq!(env.growth().ceil_x100, 500, "${usd}: real ADL stores 5x");
    }
}

/// Round 3 item 4 (design GAP-5 / sims (g)): a flash of liquidity must be HELD over the whole
/// time-weighted window (>= one full 750-slot bucket of keeper samples) to count at all. A
/// market at a steady $8k (keeper pushes every 10 slots) whose rise window is open sees a whale
/// at $50M for 1, 10 and 100 slots: the rate-limited depth does not move. Held for two whole
/// buckets it doubles once (2x, never more). NEGATIVE CONTROL (file copy): fed the raw
/// min-of-two (round 2), the 10- and 100-slot holds double at once.
#[test]
fn r3_item4_flash_must_be_held_over_the_window() {
    let mut env = env_with_launch(band_cfg(), 500);
    env.auth_mark();
    let lp = env.lp(10_000 * USD);
    let honest = 8_000 * USD_E6;
    let whale = 50_000_000 * USD_E6;
    env.warp(1);
    env.depth_twice(honest);
    // climb to a steady honest reading (a few held windows), then open the rise window
    for _ in 0..4 {
        env.epoch_step(&lp, honest);
    }
    let base = env.growth().depth_last_good_e6;
    assert!(base <= honest);
    let step = |env: &mut Env, d: u64, slots: u64| {
        let mut k = 0;
        while k < slots {
            env.warp(10.min(slots - k).max(1));
            env.push_depth(PRICE, 1, d).expect("push");
            k += 10;
        }
    };
    let next = env.next_rise_slot();
    env.hold_depth_until(honest, next + 2 * percolator_prog::growth_v19::DEPTH_TW_BUCKET_SLOTS);
    let base = env.growth().depth_last_good_e6;
    let next = env.next_rise_slot();
    env.hold_depth_until(honest, next - 1);
    env.warp(next - env.slot);
    for hold in [1u64, 10, 100] {
        let stamp = env.growth().depth_rise_slot64_le;
        step(&mut env, whale, hold);
        // checked DURING the flash (an honest pair afterwards would take a rise back down at once)
        assert!(env.growth().depth_last_good_e6 <= base.max(honest), "a {hold}-slot flash buys nothing");
        assert_eq!(env.growth().depth_rise_slot64_le, stamp, "no rise recorded for a {hold}-slot flash");
        step(&mut env, honest, 20);
    }
    // held over two whole buckets: exactly one doubling
    let before = env.growth().depth_last_good_e6;
    let next = env.next_rise_slot();
    if next > env.slot {
        env.hold_depth_until(honest, next - 1);
        env.warp(next - env.slot);
    }
    step(&mut env, whale, 2 * percolator_prog::growth_v19::DEPTH_TW_BUCKET_SLOTS + 20);
    let after = env.growth().depth_last_good_e6;
    assert!(after > before && after <= 2 * before, "held: one doubling ({before} -> {after})");
}

/// Continuous leverage (2026-10-19; replaces round 3 item 5's "never looser than the step"
/// ramp): the leverage target is the log-interpolated depth curve, continuous across a
/// threshold and EQUAL to the table at it. 20x band market, UA thresholds at the floors
/// ($5k / $20k / $100k), default table [5x, 5x, 10x, 20x], LP book $150k, attested_max_tier 3.
/// A pool held at $22k (T2 + 10%) targets 10x + 10x * log2(1.1)/log2(5) = 10.59x (round 2: the
/// 10x step; round 3: a 7x ramp), so the ceiling climbs +1x per epoch to 10x, then +0.59x to
/// 10.59x and holds; at $25k it continues to 11.38x. A depth oscillating ±2% around T2 moves the
/// target by at most 0.4x. NEGATIVE CONTROL: on the base controller (caf062bd, the r3 ramp) the
/// ceiling holds at 7x at $22k and `climb_to(.., 1_000)` panics.
#[test]
fn r3_item5_ceiling_target_is_smooth_across_t2() {
    let mut env = env_tiered(500, 250, 50, 100, 60, 500);
    env.auth_mark();
    env.set_tiers([5_000, 20_000, 100_000], [0; 3], 3).expect("UA tier table");
    let lp = env.lp(150_000 * USD);
    let d = 22_000 * USD_E6;
    env.depth_twice(d);
    env.settle_rent(lp.account, lp.account).expect("snapshot");
    let steps = env.climb_to(&lp, d, 1_000, 20);
    assert!(steps >= 5);
    assert_eq!(env.epoch_step(&lp, d), 1_059, "the last, partial step to the curve's 10.59x");
    for _ in 0..2 {
        assert_eq!(env.epoch_step(&lp, d), 1_059, "holds at the curve's 10.59x");
    }
    // Interim κ cap: the $22k pool caps N_cap at 253 bps = $556; the taker is $20 margin (the
    // same 10.8x / 10.4x leverages: 216 / 208 units, under half the capped N_cap).
    assert!(2 * 216 * Q as u64 <= cap_q_of(d), "sized under the capped N_cap");
    let t = env.trader(20 * USD);
    let r = env.trade_cpi(&t.0, t.1, &lp, 216 * Q);
    assert_err(&r, &code(PercolatorError::GrowthLeverageExceeded), "10.8x over the curve's 10.59x");
    env.trade_cpi(&t.0, t.1, &lp, 208 * Q).expect("10.4x under 10.59x");
    env.trade_cpi(&t.0, t.1, &lp, -208 * Q).expect("close");
    // further up the curve, one step per epoch
    env.climb_to(&lp, 25_000 * USD_E6, 1_138, 8);
    // the pure function: ±2% around T2 moves the target by <= 0.4x
    let th = env.growth().tier_thresholds_e6();
    let tab = env.growth().tier_table_x100();
    let lt = [tab[0] as u64, tab[1] as u64, tab[2] as u64, tab[3] as u64];
    let lo = percolator_prog::growth_v19::curve_u64(th[1] * 98 / 100, th, lt);
    let hi = percolator_prog::growth_v19::curve_u64(th[1] * 102 / 100, th, lt);
    assert_eq!((lo, hi), (992, 1_012));
    assert!(hi - lo <= 40, "a ±2% oscillation moves the target by {} x100", hi - lo);
    env.assert_conservation();
}

/// Continuous leverage CU probe: the controller paths that evaluate the depth curve, on a
/// clamp-enforced 20x market with BOTH depths strictly inside an interpolating segment (venue
/// $50k in [$25k, $100k), book $150k in [$100k, $500k): every curve call runs all three logs).
/// The venue depth is warmed first (eight held epochs). Prints one `CONTLEV_CU <label> <cu>` line
/// per instruction; run against the base `.so` and the head `.so` (`GROWTH_WRAPPER_SO`) for the
/// delta. The trades (3x) are inside both builds' ceilings, so the two runs execute the same
/// instructions (the stored ceilings differ: the base ramp vs the curve).
#[test]
fn contlev_cu_probe_controller_paths() {
    let mut env = env_tiered(500, 250, 50, 100, 60, 500);
    env.auth_mark();
    env.set_tiers([0; 3], [0; 3], 3).expect("UA tier table: defaults, attested max tier 3");
    let lp = env.lp(150_000 * USD);
    let d = 50_000 * USD_E6;
    // warm the rate-limited usable depth (starts at T1 / 16, doubles per held window) past T1,
    // so the venue really is inside [$25k, $100k) when measured
    env.depth_twice(d);
    env.settle_rent(lp.account, lp.account).expect("snapshot");
    for _ in 0..8 {
        env.epoch_step(&lp, d);
    }
    let g = env.growth();
    assert!(g.depth_last_good_e6 >= percolator_prog::growth_v19::DEPTH_TIER1_E6, "venue warmed past T1");
    let p1 = env.push_depth(PRICE, 1, d).expect("push 1");
    env.warp(1);
    let p2 = env.push_depth(PRICE, 1, d).expect("push 2 (fall-only writer, curve at venue)");
    let s1 = env.settle_rent(lp.account, lp.account).expect("tag 106: ratchet writer + rent snapshot");
    // Interim κ cap: the $50k venue caps N_cap at 253 bps = $1,265, so the 3x taker is $200
    // margin (600 units, under half the capped N_cap): the same instructions run.
    assert!(2 * 600 * Q as u64 <= cap_q_of(g.depth_last_good_e6), "sized under the capped N_cap");
    let t = env.trader(200 * USD);
    let o = env.trade_cpi(&t.0, t.1, &lp, 600 * Q).expect("open 3x: gate + clip + ext-v3 caps");
    env.warp(1);
    let p3 = env.push_depth(PRICE, 1, d).expect("push 3");
    let c = env.trade_cpi(&t.0, t.1, &lp, -600 * Q).expect("close");
    for (k, v) in [("push1", p1), ("push2", p2), ("settle_rent_lp", s1), ("trade_open", o), ("push3", p3), ("trade_close", c)] {
        println!("CONTLEV_CU {k} {v}");
    }
    env.assert_conservation();
}

/// Round 3 item 6 (GAP-6): a volatility storm lowers the leverage target. 20x band market
/// graduated to 20x with a calm (constant) mark; then the keeper's marks swing +-1% every 10
/// slots (an ~sigma x 25 storm): sigma over two band epochs grows, L_vol = 1e4 / (3 sigma_H +
/// liq fee) falls below 20x, and each push (a writer) lowers the stored ceiling to the live
/// target AT ONCE (security review F-1 fix A); it never rises inside the storm (800 slots, less
/// than one 9,000-slot epoch). The smoothness is in the TARGET (the EWMA), not in a rate limiter.
/// NEGATIVE CONTROL (file copy): without the L_vol term the ceiling stays at 20x through the storm.
#[test]
fn r3_item6_vol_storm_lowers_the_ceiling() {
    let mut env = env_tiered(500, 250, 50, 100, 60, 500);
    env.auth_mark();
    env.set_tiers([5_000, 20_000, 100_000], [0; 3], 3).expect("UA tier table");
    let lp = env.lp(150_000 * USD);
    let tier3 = 150_000 * USD_E6;
    env.depth_twice(tier3);
    env.settle_rent(lp.account, lp.account).expect("snapshot");
    env.climb_to(&lp, tier3, 2_000, 40);
    assert_eq!(env.growth().ceil_x100, 2_000, "calm: graduated to 20x");
    assert!(env.growth().vol_has_data());
    let calm_var = env.growth().vol_var_x100();
    // the storm: +-1% marks every 10 slots, depth kept fresh (44 B pushes)
    let mut c = env.growth().ceil_x100;
    let mut fell = 0;
    for k in 0..80u64 {
        env.warp(10);
        let mark = if k % 2 == 0 { PRICE * 101 / 100 } else { PRICE };
        env.push_depth(mark, 1, tier3).expect("storm push");
        let n = env.growth().ceil_x100;
        assert!(n <= c, "never rises inside the storm: {c} -> {n}");
        if n < c {
            fell += 1;
        }
        c = n;
    }
    let g = env.growth();
    assert!(g.vol_var_x100() > calm_var * 4, "the variance rose: {} vs {}", g.vol_var_x100(), calm_var);
    assert!(fell >= 1 && c < 2_000, "the storm lowered the ceiling: {c} after {fell} falls");
}

/// Round 3 item 6 (bytes): a record written before round 3 (flags bit 0 clear) still holds its
/// retired `c_launch` in bytes 0..8; it validates, reads "no volatility data" (L_vol = launch:
/// fails closed), and its first push migrates it (bytes zeroed, bit 0 + the first sample).
#[test]
fn r3_item6_legacy_c_launch_record_migrates_on_push() {
    let mut env = env_with_launch(band_cfg(), 500);
    env.auth_mark();
    env.poke_growth(|g| {
        g.flags = 0;
        g.vol_var_x100_le = 1_000_000_000u32.to_le_bytes(); // the old c_launch ($1,000)
        g.rent_stamp64_le = [0; 4];
    });
    let g = env.growth();
    assert_eq!((g.vol_has_data(), g.vol_var_x100(), g.rent_stamp64()), (false, 0, 0), "legacy bytes read as no data");
    env.warp(1);
    env.push(PRICE);
    let g = env.growth();
    assert_eq!(g.flags, percolator_prog::growth_v19::GROWTH_FLAG_R3_LAYOUT | percolator_prog::growth_v19::GROWTH_FLAG_VOL_DATA);
    assert_eq!(g.vol_var_x100(), percolator_prog::growth_v19::VOL_VAR_SEED_X100, "migrated, seeded by the first (calm) sample");
}

// ── Security review F-3: records written by the combined build (153c62fc, devnet sha 01e159ce) ──

/// The combined build's 120-byte growth record, by byte range (`git show 153c62fc`):
/// 0..8 `c_launch_atoms` (u64), 30..38 the dead alloc / cushion dials (validated 0), 39 `flags`
/// (validated 0), 44 `depth_source` (source | DEPTH_PREV_REAL 0x04 | DEPTH_EVER 0x80), 96..114
/// the tier table, 114..118 the depth rise stamp, 118..120 `_reserved1` (validated 0).
fn f3_assert_combined_shape(bytes: &[u8]) {
    assert_eq!(bytes.len(), 120);
    assert_ne!(u64::from_le_bytes(bytes[0..8].try_into().unwrap()), 0, "c_launch recorded at 0..8");
    assert_eq!(&bytes[30..38], &[0u8; 8], "dead dials 30..38 zero");
    assert_eq!(bytes[39], 0, "flags 0");
    assert_eq!(bytes[44] & (DEPTH_PREV_REAL | DEPTH_EVER), DEPTH_PREV_REAL | DEPTH_EVER, "depth_source bits 2 and 7");
    assert!(bytes[96..118].iter().any(|b| *b != 0), "tier table / rise stamp 96..118 set");
    assert_eq!(&bytes[118..120], &[0u8; 2], "_reserved1 zero");
}

/// The controller's view of a combined-written record (the shared F-3 assertions): it validates
/// and reads launch-safe -- no volatility data (L_vol = launch), no rent stamp, no depth window
/// (round-2 depth rules) -- the keeper crank of the LP works BEFORE any migration (flags stay
/// 0, bytes 0..8 untouched), the gate holds the 5x launch ceiling (5.5x refused, 4.5x admitted; $10 trader),
/// the first later-slot push migrates the record (bit 0 + the first volatility sample; the old
/// c_launch is gone), and a record with flags 0x02 (bit 1 without bit 0) is refused.
fn f3_controller_reads_combined_record(env: &mut Env, lp: &Lp, tier: u64) {
    let range = state::asset_growth_range(&env.svm.get_account(&env.market).unwrap().data, 0).unwrap();
    let raw = env.svm.get_account(&env.market).unwrap().data[range.clone()].to_vec();
    f3_assert_combined_shape(&raw);
    let g = env.growth();
    assert_eq!(g.flags, 0);
    assert_eq!((g.vol_has_data(), g.vol_var_x100(), g.rent_stamp64()), (false, 0, 0), "no vol data, no rent stamp");
    assert_eq!(g.depth_tw().bucket_p1, 0, "no depth window history");
    assert_eq!(g.depth_tw_min_e6(), None);
    assert_eq!(g.ceil_x100, 500, "launch ceiling");
    // the keeper crank works on the unmigrated record (the LP crank is a ratchet site)
    env.warp(5);
    env.crank(lp.account).expect("tag 5 on the vault LP before migration");
    let raw2 = env.svm.get_account(&env.market).unwrap().data[range.clone()].to_vec();
    assert_eq!((&raw2[0..8], raw2[39]), (&raw[0..8], 0u8), "the crank does not migrate");
    // the gate: launch 5x. Interim κ cap: the warm-up depth (D-I1: T1/16 = $1,250 with the
    // T1 = $20k table of `f3_market`) caps N_cap at 253 bps = 31.6 units, so the trader is $2.50
    // (5.5x = 13.75 units, 4.5x = 11.25 units, both over the $10 band min leg and under half the
    // capped N_cap): the 5.5x refusal is the CEILING's, not the capacity's.
    assert!(2 * (1_375 * Q / 100) as u64 <= cap_q_of(env.growth().depth_last_good_e6), "sized under the capped N_cap");
    let t = env.trader(USD * 5 / 2);
    let r = env.trade_cpi(&t.0, t.1, &lp, 1_375 * Q / 100);
    assert_err(&r, &code(PercolatorError::GrowthLeverageExceeded), "5.5x over the launch 5x");
    env.trade_cpi(&t.0, t.1, &lp, 1_125 * Q / 100).expect("4.5x under launch");
    // the first later-slot push migrates
    env.warp(1);
    env.push_depth(PRICE, 1, tier).expect("first controller push");
    let g = env.growth();
    assert_eq!(g.flags, percolator_prog::growth_v19::GROWTH_FLAG_R3_LAYOUT | percolator_prog::growth_v19::GROWTH_FLAG_VOL_DATA, "migrated");
    assert_eq!(g.vol_var_x100(), percolator_prog::growth_v19::VOL_VAR_SEED_X100, "seeded by the first (calm) sample");
    let raw3 = env.svm.get_account(&env.market).unwrap().data[range.clone()].to_vec();
    assert_ne!(&raw3[0..8], &raw[0..8], "the retired c_launch is gone");
    assert_ne!(g.depth_tw().bucket_p1, 0, "the window starts");
    // flags 0x02 alone is refused (read and push)
    let mut acc = env.svm.get_account(&env.market).unwrap();
    acc.data[range.start + 39] = percolator_prog::growth_v19::GROWTH_FLAG_VOL_DATA;
    env.svm.set_account(env.market, acc).unwrap();
    assert!(state::read_asset_growth(&env.svm.get_account(&env.market).unwrap().data, 0, env.engine_imr).is_err(), "flags 0x02 refused");
    env.warp(1);
    assert!(env.push_depth(PRICE, 1, tier).is_err(), "a push on a flags-0x02 record fails closed");
}

/// The combined market under test: band 60 bps, 20x engine, launch 5x, UA tier table, LP $150k,
/// depth at tier 2 held twice, then tag 106 (the combined's ratchet snapshot writes c_launch).
fn f3_market(env: &mut Env) -> Lp {
    env.auth_mark();
    // Interim κ cap: T1 = $20k (not the $5k floor) so the warm-up depth T1/16 = $1,250 still
    // caps N_cap above one $10 band min leg at 253 bps (31.6 units; at T1 = $5k it is 7.9).
    env.set_tiers([20_000, 40_000, 100_000], [0; 3], 3).expect("UA tier table");
    let lp = env.lp(150_000 * USD);
    env.depth_twice(50_000 * USD_E6);
    env.settle_rent(lp.account, lp.account).expect("tag 106");
    lp
}

/// F-3 (always runs): a record seeded EXACTLY in the combined build's byte layout (c_launch at
/// 0..8, flags 0, dead dials 30..38 and _reserved1 118..120 zero, depth_source 0x85, tier table
/// and rise stamp 96..118 set) on a controller market. NEGATIVE CONTROL (file copy): reading
/// bytes 0..4 as the variance without the flags-bit-0 gate makes `vol_var_x100()` the old
/// c_launch (nonzero) and the first assertion of `f3_controller_reads_combined_record` fails.
#[test]
fn f3_combined_written_record_is_launch_safe_and_migrates_on_push() {
    let mut env = env_tiered(500, 250, 50, 100, 60, 500);
    let lp = f3_market(&mut env);
    let mut acc = env.svm.get_account(&env.market).unwrap();
    let r = state::asset_growth_range(&acc.data, 0).unwrap();
    {
        let b = &mut acc.data[r.clone()];
        b[0..8].copy_from_slice(&1_000_000_000u64.to_le_bytes()); // c_launch_atoms_for: the $1,000 floor
        b[30..38].fill(0);
        b[39] = 0;
        b[118..120].fill(0);
    }
    env.svm.set_account(env.market, acc).unwrap();
    f3_controller_reads_combined_record(&mut env, &lp, 50_000 * USD_E6);
    env.assert_conservation();
}

/// F-3 (the real upgrade, `#[ignore]`: machine-local binary): the market is created and run on
/// the COMBINED binary (`COMBINED_SO`, 153c62fc = sha 01e159ce), so the record is exactly what
/// the combined writes; then the program account is replaced by this build (the upgrade) and the
/// same assertions run. Run: `COMBINED_SO=<combined .so> cargo test --test v22_band_rent --
/// --ignored f3_`. A missing path is a FAILURE, never a pass.
#[test]
#[ignore]
fn f3_upgrade_from_the_combined_binary_reads_its_records() {
    let so = PathBuf::from(std::env::var_os("COMBINED_SO").expect("COMBINED_SO (the combined wrapper .so) must be set"));
    assert!(so.exists(), "COMBINED_SO {so:?} does not exist");
    PROG_SO.with(|p| *p.borrow_mut() = Some(so));
    let mut env = env_tiered(500, 250, 50, 100, 60, 500);
    PROG_SO.with(|p| *p.borrow_mut() = None);
    let lp = f3_market(&mut env);
    // the upgrade: this build replaces the program bytes
    let pid = env.program_id;
    env.svm.add_program(pid, &std::fs::read(program_path()).expect("read wrapper BPF"));
    f3_controller_reads_combined_record(&mut env, &lp, 50_000 * USD_E6);
    env.assert_conservation();
}

/// Round 3 item 7 (design GAP-15 / D6): the keeper's tag-5 crank of the bound vault LP is a
/// ratchet site. 20x band market, depth held at tier 3, the LP holding inventory (a small long
/// against it), NO further fill and NO tag 106 / 103 / 78: each certified keeper crank of the LP
/// is a writer, so the ceiling climbs +1x per epoch. CONTROL: pushes alone (the fall-only writer)
/// never raise it. (A FLAT LP whose asset is already accrued gets the engine's NoAction -- an
/// error that reverts -- so that crank cannot carry the ratchet; tag 106 is the writer there.)
#[test]
fn r3_item7_keeper_crank_ratchets_the_ceiling() {
    let mut env = env_tiered(500, 250, 50, 100, 60, 500);
    env.auth_mark();
    // Interim κ cap: with T1 = $5k the first usable depth (T1/16 = $312.5) caps N_cap at 253 bps
    // = 7.9 units, below the $10 band min leg, so the small long could not open. T1 = $20k (the
    // thresholds stay ascending, T3 unchanged): first depth $1,250 -> 31.6 units, the 10-unit long fits.
    env.set_tiers([20_000, 40_000, 100_000], [0; 3], 3).expect("UA tier table");
    let lp = env.lp(150_000 * USD);
    let tier3 = 150_000 * USD_E6;
    env.depth_twice(tier3);
    assert!(cap_q_of(env.growth().depth_last_good_e6) >= 2 * 10 * Q as u64, "a 10-unit long fits the capped N_cap");
    let t = env.trader(1_000 * USD);
    env.trade_cpi(&t.0, t.1, &lp, 10 * Q).expect("a small long: the LP holds inventory");
    // control: depth held through many epochs, pushes only -> no rise
    for _ in 0..3 {
        let next = env.slot + 9_100;
        env.hold_depth_until(tier3, next);
    }
    assert_eq!(env.growth().ceil_x100, 500, "control: pushes alone never raise the ceiling");
    // keeper cranks of the LP (and of the trader, as a keeper sweep does): +1x per epoch
    let mut c = 500u16;
    let mut epochs = 0;
    while c < 2_000 {
        let due = core::cmp::max(env.growth().ceil_slot + 9_000, env.next_rise_slot());
        let hold_to = core::cmp::max(due.saturating_sub(1), env.slot + 2 * percolator_prog::growth_v19::DEPTH_TW_BUCKET_SLOTS + 10);
        env.hold_depth_until(tier3, hold_to);
        let to = core::cmp::max(due, env.slot + 1) - env.slot;
        env.warp(to.max(1));
        env.depth_twice(tier3);
        env.crank_current(t.1);
        env.crank_current(lp.account);
        let n = env.growth().ceil_x100;
        assert!(n == c || n == c + 100, "<= +1x per epoch: {c} -> {n}");
        c = n;
        epochs += 1;
        assert!(epochs <= 40, "stuck at {c}");
    }
}

// ── v2.2 DEATH F-1 (2026-10-20): a dump past the band edge must not strand liquidation-pending
// legs and resolve the market at the frozen band-edge price ───────────────────────────────────

/// Outcome of a dump walk on a band market under the deployed one-crank sweep.
#[derive(Debug, Default)]
struct DeathF1Walk {
    /// Rounds in which some long was reduced (liquidated).
    liq_rounds: usize,
    /// Of those, rounds whose target sat beyond the band edge before the sweep (the pinned stretch).
    liq_rounds_beyond_edge: usize,
    /// Rounds that started with the target beyond the band edge.
    rounds_beyond_edge: usize,
    /// Highest number of liquidation-pending legs seen.
    max_pending: u64,
    /// Band epoch before / after.
    epoch0: u64,
    epoch1: u64,
    /// Effective price before / after, and the dump target.
    eff0: u64,
    eff1: u64,
    target: u64,
    /// Longest continuous pin (slots) observed.
    max_pin_age: u64,
    /// The market left Live (BandPinExpired recovery or resolution).
    left_live: bool,
    rounds: usize,
    bankrupt: bool,
    hlock: bool,
}

/// Two ~8x longs on a band market; the target falls 30% over 60 slots (far past the 100 bps band
/// edge: the effective price pins at the edge while the lag penalty makes the longs
/// liquidatable), then stays there, moving by one tick per push like a live feed. Each slot: one target push and ONE deployed-shape sweep
/// `[observation crank, refresh xN]` (`f1_sweep`), as the live keeper's plain sweep and any
/// third-party single-crank liquidator send.
fn death_f1_dump_walk(so: Option<PathBuf>, rounds: usize) -> DeathF1Walk {
    let mut env = f1_env(so, band_cfg());
    env.auth_mark();
    let lp = env.lp(10_000 * USD);
    let mut longs = Vec::new();
    for d in [12u128, 13] {
        let t = env.trader(d * USD);
        env.trade_cpi(&t.0, t.1, &lp, 100 * Q).expect("open long");
        longs.push(t.1);
    }
    env.warp(0);
    env.crank_current(lp.account);
    let a0 = env.engine_asset();
    let mut w = DeathF1Walk { epoch0: a0.band_epoch, eff0: a0.effective_price, target: a0.effective_price * 70 / 100, ..Default::default() };
    for r in 0..rounds {
        w.rounds = r + 1;
        env.warp(1);
        let fall = (r as u64 + 1).min(60);
        // a live feed: after the fall the target keeps moving by one tick (every changed target
        // bumps `oracle_epoch`, as the keeper's pushes do in the sims)
        let tgt = w.eff0 - (w.eff0 - w.target) * fall / 60 + (r as u64 % 2);
        env.push(tgt);
        let before: Vec<i128> = longs.iter().map(|t| env.pos(*t)).collect();
        let pre = env.engine_asset();
        let (lo, _) = percolator::band_rent::band_bounds(pre.band_anchor_price, BAND_BPS as u64).unwrap();
        let beyond = pre.raw_oracle_target_price < lo;
        w.rounds_beyond_edge += usize::from(beyond);
        match f1_sweep(&mut env, lp.account, &longs) {
            Ok(_) => {}
            Err(e) => {
                // a recovery declared by the crank itself shows up as a mode change
                let mut data = env.svm.get_account(&env.market).unwrap().data;
                let (_, g) = state::market_view_mut(&mut data).unwrap();
                if g.header.mode != 0 {
                    w.left_live = true;
                    break;
                }
                panic!("round {r}: sweep failed on a Live market: {e}");
            }
        }
        if longs.iter().zip(before.iter()).any(|(t, b)| env.pos(*t).unsigned_abs() < b.unsigned_abs()) {
            w.liq_rounds += 1;
            w.liq_rounds_beyond_edge += usize::from(beyond);
        }
        let a = env.engine_asset();
        if std::env::var_os("DEATH_TRACE").is_some() && (r < 120 || r % 50 == 0) {
            let pos: Vec<i128> = longs.iter().map(|t| env.pos(*t)).collect();
            let certs: Vec<(i128, u128, u128)> = longs.iter().map(|t| f1_cert(&env, *t)).collect();
            println!("DTRACE r{r} slot {} tgt {} eff {} anchor {} ep {} pend {}/{} unc {}/{} pin {} pos {pos:?} certs {certs:?}", env.slot, a.raw_oracle_target_price, a.effective_price, a.band_anchor_price, a.band_epoch, a.band_liq_pending_long, a.band_liq_pending_short, a.band_uncertified_long, a.band_uncertified_short, a.band_pin_since_slot);
        }
        w.max_pending = w.max_pending.max(a.band_liq_pending_long + a.band_liq_pending_short);
        if a.band_pin_since_slot != 0 {
            w.max_pin_age = w.max_pin_age.max(env.slot.saturating_sub(a.band_pin_since_slot));
        }
        for t in &longs {
            let (eq, _, _) = f1_cert(&env, *t);
            w.bankrupt |= eq < 0 && env.pos(*t) != 0;
        }
        w.hlock |= f1_hlock(&env);
        let mut data = env.svm.get_account(&env.market).unwrap().data;
        let (_, g) = state::market_view_mut(&mut data).unwrap();
        if g.header.mode != 0 {
            w.left_live = true;
            break;
        }
    }
    let a1 = env.engine_asset();
    w.epoch1 = a1.band_epoch;
    w.eff1 = a1.effective_price;
    env.assert_conservation();
    w
}

/// F-1 fixed: under the deployed one-crank sweep, the liquidation-pending legs a dump past the
/// band edge creates are liquidated (at the pinned band price, BSL-bounded: no bankruptcy, no
/// h-lock), the anchor advances epoch by epoch and the effective price walks down to the target
/// (the staircase); the pin never runs long and the market stays Live.
/// On 75fca911 (band veto in the F1 follow-on) no long is ever liquidated, the pending legs block
/// the anchor, the effective price stays frozen at the first band edge and the pin clock runs
/// toward `BandPinExpired` (9,000 slots): the sim's death.
#[test]
fn death_f1_band_dump_one_crank_sweep_liquidates_and_catches_up() {
    let w = death_f1_dump_walk(None, 1_200);
    println!("DEATHF1 {w:?}");
    let (lo0, _) = percolator::band_rent::band_bounds(w.eff0, BAND_BPS as u64).unwrap();
    assert!(w.rounds_beyond_edge >= 10, "vacuity: the dump must push the target past the band edge");
    assert!(w.liq_rounds_beyond_edge >= 1, "a one-crank sweep must liquidate while the target is beyond the band edge");
    assert!(!w.left_live, "the market must not leave Live");
    assert!(w.epoch1 > w.epoch0 + 5, "the anchor must advance (staircase): {} -> {}", w.epoch0, w.epoch1);
    assert!(w.eff1 < lo0, "the effective price must leave the first band (no freeze): {} vs lo {}", w.eff1, lo0);
    assert!(w.eff1 <= w.target * 101 / 100, "the effective price catches up to the target: {} vs {}", w.eff1, w.target);
    assert!(w.max_pin_age < BAND_PMAX as u64 / 2, "the pin never approaches BandPinExpired: {}", w.max_pin_age);
    assert!(!w.bankrupt && !w.hlock, "BSL: no bankruptcy, no h-lock");
}

/// NEGATIVE CONTROL for F-1: the same dump on the RC bytes (`F1_BASE_SO` = 75fca911's .so, the
/// band veto in the F1 follow-on): the pending legs are never liquidated by the one-crank sweep,
/// the anchor never advances past them and the effective price stays frozen at the first band's
/// edge while the pin clock runs.
#[test]
#[ignore = "negative control: needs F1_BASE_SO=<RC 75fca911 wrapper .so>"]
fn death_f1_negative_control_rc_bytes_freeze() {
    let w = death_f1_dump_walk(Some(f1_base_so()), 1_200);
    println!("DEATHF1 base {w:?}");
    let (lo0, _) = percolator::band_rent::band_bounds(w.eff0, BAND_BPS as u64).unwrap();
    assert!(w.max_pending >= 1 && w.rounds_beyond_edge >= 10, "vacuity: pending legs while the target is beyond the edge");
    assert_eq!(w.liq_rounds, 0, "the RC bytes never liquidate with one crank per round");
    let _ = lo0;
    assert!(w.eff1 > w.eff0 * 98 / 100, "frozen within two bands of the start while the target is 30% lower: {}", w.eff1);
    assert!(w.epoch1 < w.epoch0 + 20, "the anchor stops advancing: {} -> {}", w.epoch0, w.epoch1);
    assert!(w.max_pin_age > 1_000, "the pin clock runs");
}

// ── v2.2 lev build (D-c step 1, D-h): λ_eff <= 1.0 before W1, λ_vol = 0.95/(2·σ_72h) ──────────

fn lev_lp_equity(env: &Env, p: Pubkey) -> u128 {
    let s = env.portfolio_state(p);
    percolator_prog::vault_lp_v18::conservative_equity(s.capital, s.pnl, s.fee_credits).unwrap()
}

fn lev_set_var(env: &mut Env, var_x100: u32) {
    let mut acct = env.svm.get_account(&env.market).unwrap();
    let r = state::asset_growth_range(&acct.data, 0).unwrap();
    acct.data[r.start..r.start + 4].copy_from_slice(&var_x100.to_le_bytes());
    env.svm.set_account(env.market, acct).unwrap();
}

/// A calm market whose stored λ (3x) and depth dial would both allow > 1x (HEAD λ_eff): a
/// $200k LP (book depth past T2) and a STATE-POKED fresh $20M on-chain (mode 2) depth reading, so
/// the κ·depth term ($506k at the interim κ cap) does not bind and the λ term does. (Attested
/// depth is capped at the T3 anchor, $500k, where κ·depth = $12.6k always binds first: on this
/// base the λ <= 1.0 cap is only reachable through deep DEX depth.)
fn lev_deep_env() -> (Env, Lp) {
    use percolator_prog::growth_v19 as gv;
    let mut env = env_with_launch(band_cfg(), 500);
    env.auth_mark();
    env.set_growth_dials(30_000, 5_000, 0).expect("UA: stored λ 3x");
    let lp = env.lp(200_000 * USD);
    env.warp(1);
    env.push(PRICE);
    let d: u64 = 20_000_000 * USD_E6;
    let now = env.engine_asset().slot_last;
    let mut acct = env.svm.get_account(&env.market).unwrap();
    let mut g = state::read_asset_growth(&acct.data, 0, ENGINE_IMR).unwrap().unwrap();
    // jobgate: no `DEPTH_DEX_PINNED` in this STATE POKE. There is no real pin record here, and a
    // pinned asset now needs an in-transaction spot proof of that pin for every OPEN (tests/
    // jobgate_open_gate.rs); the λ properties below only need the deep depth (the later pushes are
    // mark-only, which the pin bit never affected).
    g.depth_source = gv::DEPTH_SOURCE_DEX | gv::DEPTH_EVER | gv::DEPTH_PREV_REAL;
    g.depth_e6 = d;
    g.depth_prev_e6 = d;
    g.depth_slot = now;
    g.depth_last_good_e6 = d;
    g.depth_last_good_slot = now;
    let tokens = (d / USD_E6) as u32;
    g.set_depth_tw(gv::DepthWindow { cur_tokens: tokens, prev_tokens: tokens, bucket_p1: ((now / gv::DEPTH_TW_BUCKET_SLOTS) % 65_535 + 1) as u16 });
    state::write_asset_growth(&mut acct.data, 0, &g, ENGINE_IMR).unwrap();
    env.svm.set_account(env.market, acct).unwrap();
    (env, lp)
}

/// D-h: before W1, λ_eff is at most 1.0 even where the stored λ (3x) and the depth dial (> 1x)
/// both allow more. The TradeCpi clip hands the LP exactly its headroom, so a large open leaves
/// the LP at most at N_cap(λ = 1.0). NON-VACUITY: HEAD's λ_eff (min(stored, λ_depth)) is > 1x here
/// and the request is larger than HEAD's N_cap, so without the cap the fill would be larger.
#[test]
fn lev_lambda_capped_at_1x_before_w1() {
    use percolator_prog::{growth_v19 as gv, lev_guard_v22 as lg};
    let (mut env, lp) = lev_deep_env();
    let g = env.growth();
    assert_eq!(g.lambda_bps, 30_000, "stored λ 3x");
    let c_m0 = lev_lp_equity(&env, lp.account);
    let head_lambda_depth = gv::smooth_dials(
        g.depth_last_good_e6,
        gv::book_depth_e6(c_m0, g.lambda_bps),
        g.tier_thresholds_e6(),
        g.tier_table_x100(),
    )
    .lambda_depth_bps;
    assert!(head_lambda_depth > 10_000, "non-vacuous: the depth dial alone allows {head_lambda_depth} bps");
    assert!(!lg::W1_LIVE);
    let c_m = lev_lp_equity(&env, lp.account);
    let n1 = gv::n_cap_q(c_m, 10_000, PRICE, POS_SCALE).unwrap();
    let n_head = gv::n_cap_q(c_m, core::cmp::min(30_000, head_lambda_depth), PRICE, POS_SCALE).unwrap();
    assert!(n_head > n1 * 12 / 10, "HEAD would allow more: {n_head} vs {n1}");
    let var = env.growth().vol_var_x100();
    let s72 = gv::sigma_h_bps(var, lg::LAMBDA_VOL_HORIZON_SLOTS);
    assert!(lg::lambda_vol_bps(s72) > 10_000, "calm: λ_vol {} does not bind", lg::lambda_vol_bps(s72));
    let taker = env.trader(1_000_000 * USD);
    let want = (n_head as i128 / Q + 10) * Q;
    let r = env.trade_cpi(&taker.0, taker.1, &lp, want);
    eprintln!("lev λ 1x open {want}: {r:?}");
    let lp_abs = env.pos(lp.account).unsigned_abs();
    assert!(lp_abs > n1 / 2, "a real fill: {lp_abs}");
    assert!(lp_abs <= n1, "LP net {lp_abs} above N_cap(λ 1.0) {n1}");
    assert!(lp_abs < n_head, "the cap bound below HEAD's {n_head}");
    // a further open on the same side cannot push the LP past the 1x cap
    let _ = env.trade_cpi(&taker.0, taker.1, &lp, 10 * Q);
    assert!(env.pos(lp.account).unsigned_abs() <= n1);
    env.assert_conservation();
}

/// D-c step 1: λ_vol = 0.95/(2·σ_72h). A variance whose σ_72h is 95 % gives λ_vol = 0.5, so the
/// same deep market's capacity halves; a calm variance restores it. Exits stay open.
#[test]
fn lev_lambda_vol_halves_capacity_and_exits_stay_open() {
    use percolator_prog::{growth_v19 as gv, lev_guard_v22 as lg};
    let (mut env, lp) = lev_deep_env();
    // σ_72h = 9,500 bps: var_x100 = 9500² · 100 / 648,000
    let hot = (9_500u64 * 9_500 * 100 / lg::LAMBDA_VOL_HORIZON_SLOTS) as u32;
    let s72 = gv::sigma_h_bps(hot, lg::LAMBDA_VOL_HORIZON_SLOTS);
    let lam = lg::lambda_vol_bps(s72);
    assert!((4_990..=5_010).contains(&lam), "λ_vol ≈ 0.5: {lam} (σ {s72})");
    lev_set_var(&mut env, hot);
    let c_m = lev_lp_equity(&env, lp.account);
    let n_hot = gv::n_cap_q(c_m, lam, PRICE, POS_SCALE).unwrap();
    let n1 = gv::n_cap_q(c_m, 10_000, PRICE, POS_SCALE).unwrap();
    let taker = env.trader(1_000_000 * USD);
    let r = env.trade_cpi(&taker.0, taker.1, &lp, (n1 as i128 / Q) * Q);
    eprintln!("lev λ_vol open: {r:?}");
    let a = env.pos(lp.account).unsigned_abs();
    assert!(a > 0 && a <= n_hot, "LP net {a} within N_cap(λ_vol) {n_hot}");
    assert!(a < n1, "hot variance bound below the 1x cap {n1}");
    // an exit (reduce) still lands while capacity is small
    let half = (env.pos(taker.1) / 2 / Q) * Q;
    eprintln!("lev λ_vol taker {} lp {} half {half}", env.pos(taker.1), env.pos(lp.account));
    env.warp(1);
    env.push(PRICE);
    env.crank(taker.1).expect("crank taker");
    env.crank(lp.account).expect("crank lp");
    let r = env.trade_cpi(&taker.0, taker.1, &lp, -half);
    assert!(r.is_ok(), "reduce lands: {r:?}");
    // calm again: the capacity is back to the 1x cap
    lev_set_var(&mut env, gv::VOL_VAR_SEED_X100 / 100);
    let _ = env.trade_cpi(&taker.0, taker.1, &lp, (n1 as i128 / Q) * Q);
    let b = env.pos(lp.account).unsigned_abs();
    // the LP earned fees on the round trips: N_cap at the CURRENT equity
    let n1_now = gv::n_cap_q(lev_lp_equity(&env, lp.account), 10_000, PRICE, POS_SCALE).unwrap();
    assert!(b > a && b <= n1_now, "calm: refills past the hot cap {a} up to the 1x cap {b} (cap {n1_now})");
    env.assert_conservation();
}

// ── v2.2 lev build: the leverage guard (tag 124) on TradeCpi ────────────────────────────────

mod lev_guard_t {
    use super::*;
    use percolator_prog::{growth_v19 as gv, lev_guard_v22 as lg};

    pub const REQ: &str = "Custom(132)";
    pub const REFUSED: &str = "Custom(133)";
    pub const INVALID: &str = "Custom(134)";
    pub const UNAUTH: &str = "Custom(8)";

    pub fn guard_key(env: &Env) -> Pubkey {
        state::derive_lev_guard(&env.program_id, &env.market).0
    }

    pub fn lev_ix(op: u8, t0: u64, key: [u8; 32], report: [u16; 4]) -> ProgInstruction {
        ProgInstruction::LevGuard { op, t0, key, report }
    }

    /// Op 0 by the upgrade authority (t0 = 0: now; else a backdate) or by `signer`.
    pub fn init(env: &mut Env, signer: Option<&Keypair>, t0: u64) -> Result<u64, String> {
        let s = match signer {
            Some(k) => k.insecure_clone(),
            None => env.upgrade_authority.insecure_clone(),
        };
        let (pd, m, g) = (env.program_data, env.market, guard_key(env));
        let _ = env.svm.airdrop(&s.pubkey(), 10_000_000_000);
        env.send(
            lev_ix(lg::OP_INIT, t0, [0; 32], [0; 4]),
            vec![
                AccountMeta::new(s.pubkey(), true),
                AccountMeta::new_readonly(pd, false),
                AccountMeta::new(m, false),
                AccountMeta::new(g, false),
                AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
            ],
            &[&s],
        )
    }

    pub fn ua_op(env: &mut Env, op: u8, t0: u64, key: [u8; 32]) -> Result<u64, String> {
        let ua = env.upgrade_authority.insecure_clone();
        let (pd, m, g) = (env.program_data, env.market, guard_key(env));
        env.send(
            lev_ix(op, t0, key, [0; 4]),
            vec![
                AccountMeta::new(ua.pubkey(), true),
                AccountMeta::new_readonly(pd, false),
                AccountMeta::new_readonly(m, false),
                AccountMeta::new(g, false),
            ],
            &[&ua],
        )
    }

    pub fn report(env: &mut Env, key: &Keypair, r: [u16; 4]) -> Result<u64, String> {
        let (m, g) = (env.market, guard_key(env));
        env.send(
            lev_ix(lg::OP_REPORT, 0, [0; 32], r),
            vec![AccountMeta::new_readonly(key.pubkey(), true), AccountMeta::new_readonly(m, false), AccountMeta::new(g, false)],
            &[key],
        )
    }

    pub fn guard(env: &Env) -> lg::LevGuardV22 {
        state::read_lev_guard(&env.svm.get_account(&guard_key(env)).unwrap().data).unwrap()
    }

    pub fn poke_guard(env: &mut Env, f: impl FnOnce(&mut lg::LevGuardV22)) {
        let k = guard_key(env);
        let mut a = env.svm.get_account(&k).unwrap();
        let mut g = state::read_lev_guard(&a.data).unwrap();
        f(&mut g);
        state::write_lev_guard(&mut a.data, &g, false).unwrap();
        env.svm.set_account(k, a).unwrap();
    }

    /// TradeCpi with `extra` appended as the LAST account (the guard, or a forgery).
    pub fn trade_with(env: &mut Env, taker: &Keypair, taker_account: Pubkey, lp: &Lp, size_q: i128, extra: Option<Pubkey>) -> Result<u64, String> {
        let (a_id, _, a_epoch) = env.identity(taker_account);
        let (b_id, b_seq, b_epoch) = env.identity(lp.account);
        let market_id = env.market_id();
        let (m, mp) = (env.market, env.matcher_program);
        let mut metas = vec![
            AccountMeta::new(taker.pubkey(), true),
            AccountMeta::new(m, false),
            AccountMeta::new(taker_account, false),
            AccountMeta::new(lp.account, false),
            AccountMeta::new_readonly(mp, false),
            AccountMeta::new(lp.ctx, false),
            AccountMeta::new_readonly(lp.delegate, false),
        ];
        if let Some(x) = extra {
            metas.push(AccountMeta::new(x, false));
        }
        env.send(
            ProgInstruction::TradeCpi {
                account_a_portfolio_id: a_id,
                account_a_position_epoch: a_epoch,
                account_b_portfolio_id: b_id,
                account_b_position_epoch: b_epoch,
                market_id,
                account_b_matcher_sequence: b_seq,
                asset_index: 0,
                size_q,
                fee_bps: 10_000,
                limit_price: 0,
                backing_fee_cap_bps: 10_000,
            },
            metas,
            &[taker],
        )
    }

    pub fn tg(env: &mut Env, taker: &(Keypair, Pubkey), lp: &Lp, size_q: i128) -> Result<u64, String> {
        env.svm.expire_blockhash(); // a byte-identical retry must really run again
        let g = guard_key(env);
        trade_with(env, &taker.0, taker.1, lp, size_q, Some(g))
    }

    pub fn has(r: &Result<u64, String>, code: &str) -> bool {
        r.as_ref().err().is_some_and(|e| e.contains(code))
    }

    /// The L_trader the gate computes for `band` at the market's stored variance (x100).
    pub fn l_trader_now(env: &Env, j: u16) -> u16 {
        let g = env.growth();
        let s = if g.vol_has_data() { Some(gv::sigma_h_bps(g.vol_var_x100(), lg::SLOTS_PER_HOUR)) } else { None };
        lg::l_trader_x100(MMR, s, j)
    }

    /// A band market with a $10k LP, a guard backdated to age `age_slots`.
    pub fn world(age_slots: u64) -> (Env, Lp) {
        LEV_START_SLOT.with(|c| c.set(40 * lg::SLOTS_PER_DAY));
        let mut env = env_with_launch(band_cfg(), 500);
        LEV_START_SLOT.with(|c| c.set(1));
        env.auth_mark();
        let lp = env.lp(10_000 * USD);
        env.warp(1);
        env.push(PRICE);
        let now = env.slot;
        init(&mut env, None, now - age_slots).expect("UA init (backdated)");
        (env, lp)
    }

    /// $ notional -> engine Q at PRICE ($1 = Q).
    pub fn usd_q(d: i128) -> i128 {
        d * Q
    }
}
use lev_guard_t as lgt;

#[test]
fn lev_guard_init_authorization_and_t0_rules() {
    use percolator_prog::lev_guard_v22 as lg;
    LEV_START_SLOT.with(|c| c.set(1_000_000));
    let mut env = env_with_launch(band_cfg(), 500);
    LEV_START_SLOT.with(|c| c.set(1));
    env.auth_mark();
    env.warp(1); // the Clock now equals env.slot
    // no bound vault LP yet: refused
    let r = lgt::init(&mut env, None, 0);
    assert!(lgt::has(&r, lgt::INVALID), "no bound asset: {r:?}");
    let _lp = env.lp(10_000 * USD);
    // a stranger cannot create it
    let stranger = Keypair::new();
    let r = lgt::init(&mut env, Some(&stranger), 0);
    assert!(lgt::has(&r, lgt::UNAUTH), "stranger: {r:?}");
    // the creator (marketauth) may NOT backdate its own token's age
    let admin = env.admin.insecure_clone();
    let r = lgt::init(&mut env, Some(&admin), 1);
    assert!(lgt::has(&r, lgt::INVALID), "creator backdate: {r:?}");
    // the creator may create it at now
    lgt::init(&mut env, Some(&admin), 0).expect("marketauth init at now");
    let g = lgt::guard(&env);
    assert_eq!(g.t0_slot, env.slot);
    assert_eq!(g.asset_index, 0);
    assert!(env.growth().flags & percolator_prog::growth_v19::GROWTH_FLAG_LEV_GUARD != 0, "bit 2 set");
    // a second init fails (exists)
    assert!(lgt::init(&mut env, None, 0).is_err());
    // UA backdate via op 6; a future T0 is refused; a stranger cannot
    let now = env.slot;
    assert!(lgt::has(&lgt::ua_op(&mut env, lg::OP_SET_T0, now + 1, [0; 32]), lgt::INVALID));
    lgt::ua_op(&mut env, lg::OP_SET_T0, now - 100, [0; 32]).expect("UA backdate");
    assert_eq!(lgt::guard(&env).t0_slot, now - 100);
}

#[test]
fn lev_guard_required_and_forged_guard_bypass_attempts() {
    use percolator_prog::lev_guard_v22 as lg;
    let (mut env, lp) = lgt::world(lg::AGE_MONTH_SLOTS);
    let t = env.trader(1_000 * USD);
    // open without the guard: refused
    let r = env.trade_cpi(&t.0, t.1, &lp, lgt::usd_q(100));
    assert!(lgt::has(&r, lgt::REQ), "no guard: {r:?}");
    assert_eq!(env.pos(t.1), 0);
    // a forged "guard" (program-owned, kind 17, another market) is not this market's guard
    let fake = Pubkey::new_unique();
    let mut acct = env.svm.get_account(&lgt::guard_key(&env)).unwrap();
    {
        let mut g = state::read_lev_guard(&acct.data).unwrap();
        g.market = [0xAB; 32];
        g.t0_slot = 0;
        state::write_lev_guard(&mut acct.data, &g, false).unwrap();
    }
    env.svm.set_account(fake, acct).unwrap();
    let r = lgt::trade_with(&mut env, &t.0, t.1, &lp, lgt::usd_q(100), Some(fake));
    assert!(lgt::has(&r, lgt::REQ), "forged guard: {r:?}");
    // another program-owned account last (the LP portfolio) is not stripped: the matcher tail
    // refuses it as before
    let r = lgt::trade_with(&mut env, &t.0, t.1, &lp, lgt::usd_q(100), Some(lp.account));
    assert!(r.is_err(), "program-owned tail account: {r:?}");
    // with the guard: lands
    lgt::tg(&mut env, &t, &lp, lgt::usd_q(100)).expect("guarded open");
    assert_eq!(env.pos(t.1), lgt::usd_q(100));
    // a REDUCE without the guard is never checked
    env.warp(1);
    env.push(PRICE);
    env.trade_cpi(&t.0, t.1, &lp, -lgt::usd_q(50)).expect("reduce without the guard");
    env.assert_conservation();
}

#[test]
fn lev_guard_no_opens_under_6h_boundary_and_exits_open() {
    use percolator_prog::lev_guard_v22 as lg;
    // age 6 h - 1 slot: refused; closes stay open
    let (mut env, lp) = lgt::world(lg::AGE_NO_OPEN_SLOTS - 1);
    let t = env.trader(1_000 * USD);
    let r = lgt::tg(&mut env, &t, &lp, lgt::usd_q(100));
    assert!(lgt::has(&r, lgt::REFUSED), "age < 6 h: {r:?}");
    assert!(r.as_ref().unwrap_err().contains("lev_guard_refused age_under_6h"));
    // shorts too
    let r = lgt::tg(&mut env, &t, &lp, -lgt::usd_q(100));
    assert!(lgt::has(&r, lgt::REFUSED), "short under 6 h: {r:?}");
    // exactly 6 h: lands
    let (mut env, lp) = lgt::world(lg::AGE_NO_OPEN_SLOTS);
    let t = env.trader(1_000 * USD);
    lgt::tg(&mut env, &t, &lp, lgt::usd_q(100)).expect("age 6 h opens");
    // move T0 forward (UA) so the token reads < 6 h again: a close still lands, an add does not
    let now = env.slot;
    lgt::ua_op(&mut env, lg::OP_SET_T0, now, [0; 32]).expect("T0 = now");
    env.warp(1);
    env.push(PRICE);
    let r = lgt::tg(&mut env, &t, &lp, lgt::usd_q(10));
    assert!(lgt::has(&r, lgt::REFUSED), "add under 6 h: {r:?}");
    lgt::tg(&mut env, &t, &lp, -lgt::usd_q(100)).expect("close under 6 h");
    assert_eq!(env.pos(t.1), 0);
    env.assert_conservation();
}

/// D-k / G1: the dump default lowers L_trader by age: 35 % at 6–24 h, 20 % at 1–7 d, 0 after
/// (unreported). An open just under the computed L_eff lands; just over is refused. CONTROL: the
/// same over-L open lands on an unguarded market (the existing ceiling allows it).
#[test]
fn lev_guard_young_token_dump_term_lowers_leverage() {
    use percolator_prog::lev_guard_v22 as lg;
    for (age, j) in [
        (lg::AGE_NO_OPEN_SLOTS, lg::J_DUMP_DEFAULT_DAY_BPS),
        (lg::AGE_DAY_SLOTS - 1, lg::J_DUMP_DEFAULT_DAY_BPS),
        (lg::AGE_DAY_SLOTS, lg::J_DUMP_DEFAULT_WEEK_BPS),
        (lg::AGE_WEEK_SLOTS - 1, lg::J_DUMP_DEFAULT_WEEK_BPS),
    ] {
        let (mut env, lp) = lgt::world(age);
        let l_tr = lgt::l_trader_now(&env, j);
        let l = core::cmp::max(lg::l_floor_x100(env.growth().l_tier_x100), l_tr) as i128;
        assert!(l < 500, "below the 5x launch ceiling: {l}");
        let t = env.trader(1_000 * USD);
        let over = 1_000 * l / 100 * 105 / 100;
        let r = lgt::tg(&mut env, &t, &lp, lgt::usd_q(over));
        assert!(lgt::has(&r, lgt::REFUSED), "age {age}: {over} over L {l}: {r:?}");
        let under = 1_000 * l / 100 * 85 / 100;
        lgt::tg(&mut env, &t, &lp, lgt::usd_q(under)).unwrap_or_else(|e| panic!("age {age}: {under} under L {l}: {e}"));
    }
    // control: no guard, same over-L size at 6 h lands under the 5x launch ceiling
    let mut env = env_with_launch(band_cfg(), 500);
    env.auth_mark();
    let lp = env.lp(10_000 * USD);
    let t = env.trader(1_000 * USD);
    env.trade_cpi(&t.0, t.1, &lp, lgt::usd_q(2_900)).expect("unguarded: 2.9x lands");
}

/// D-l + G4: under 7 d the users' short book is capped at 0.1·C_m (m = 100 %), gross (levfix C-6 C).
/// SYBIL: splitting the short across accounts gains nothing (the cap is on the aggregate). After
/// 30 d (m_tail 50 %, β 0.5) the same book fits.
#[test]
fn lev_guard_short_side_dump_cap_young_and_sybil() {
    use percolator_prog::lev_guard_v22 as lg;
    let (mut env, lp) = lgt::world(lg::AGE_DAY_SLOTS);
    let c_m = 10_000 * USD;
    let cap_usd = (lg::short_users_cap_notional(c_m, lg::AgeBand::Week, 0) / USD) as i128;
    assert_eq!(cap_usd, 1_000, "0.1 · $10k");
    // five sybils at $240 each: four land ($960), the fifth would make $1,200 > $1,000
    let mut landed = 0i128;
    for i in 0..5 {
        let s = env.trader(1_000 * USD);
        let r = lgt::tg(&mut env, &s, &lp, -lgt::usd_q(240));
        if i < 4 {
            r.unwrap_or_else(|e| panic!("sybil {i}: {e}"));
            landed += 240;
        } else {
            assert!(lgt::has(&r, lgt::REFUSED), "sybil 5 over the aggregate cap: {r:?}");
            assert!(r.unwrap_err().contains("short_dump_cap"));
        }
    }
    assert_eq!(landed, 960);
    // a whale asking for the whole cap in one account is refused the same way
    let w = env.trader(5_000 * USD);
    let r = lgt::tg(&mut env, &w, &lp, -lgt::usd_q(100));
    assert!(lgt::has(&r, lgt::REFUSED), "whale over cap: {r:?}");
    // levfix (math-C-6 C): longs give NO room (the cap is gross). The sims rule credited
    // longs·min(1, MMR/m) = 5 % of $2k = $100 here, but a long may close at any time, so that
    // credit let a short sit past N_dump with no long behind it.
    let l = env.trader(5_000 * USD);
    lgt::tg(&mut env, &l, &lp, lgt::usd_q(2_000)).expect("long $2k");
    let r = lgt::tg(&mut env, &w, &lp, -lgt::usd_q(90));
    assert!(lgt::has(&r, lgt::REFUSED), "no room from longs: {r:?}");
    assert!(r.unwrap_err().contains("short_dump_cap"));
    // mature token: β 0.5, m_tail 50 % -> cap = C_m ($10k): a $1,200 short book fits
    let (mut env, lp) = lgt::world(lg::AGE_MONTH_SLOTS);
    let s = env.trader(1_000 * USD);
    lgt::tg(&mut env, &s, &lp, -lgt::usd_q(1_200)).expect("mature: $1.2k short fits");
    env.assert_conservation();
}

/// D-d: the risk key's report tightens (never loosens), is held 24 h, then falls back to the
/// on-chain default; the L and N floors bound it; only the key may write; out-of-range refused.
#[test]
fn lev_guard_risk_report_tightens_floors_and_staleness() {
    use percolator_prog::lev_guard_v22 as lg;
    let (mut env, lp) = lgt::world(lg::AGE_MONTH_SLOTS);
    let key = Keypair::new();
    // no key set: refused
    let r = lgt::report(&mut env, &key, [0, 0, 300, 10_000]);
    assert!(lgt::has(&r, lgt::UNAUTH), "no key: {r:?}");
    lgt::ua_op(&mut env, lg::OP_SET_RISK_KEY, 0, key.pubkey().to_bytes()).expect("UA sets the key");
    // a stranger cannot report
    let s = Keypair::new();
    assert!(lgt::has(&lgt::report(&mut env, &s, [0, 0, 300, 10_000]), lgt::UNAUTH));
    // out of range
    assert!(lgt::has(&lgt::report(&mut env, &key, [0, 0, 300, 10_001]), lgt::INVALID));
    // L cap 1 (below the floor): the floor 2x holds
    lgt::report(&mut env, &key, [0, 0, 1, 10_000]).expect("report L cap 1");
    let t = env.trader(1_000 * USD);
    let r = lgt::tg(&mut env, &t, &lp, lgt::usd_q(2_100));
    assert!(lgt::has(&r, lgt::REFUSED), "2.1x over the 2x floor: {r:?}");
    lgt::tg(&mut env, &t, &lp, lgt::usd_q(1_900)).expect("1.9x under the floor lands");
    // N mult 0: the LP may grow only to N_floor ($200) -> already past it, any further growth refused
    lgt::report(&mut env, &key, [0, 0, 0, 0]).expect("report N mult 0");
    let t2 = env.trader(1_000 * USD);
    let r = lgt::tg(&mut env, &t2, &lp, lgt::usd_q(50));
    assert!(lgt::has(&r, lgt::REFUSED), "N floor: {r:?}");
    assert!(r.unwrap_err().contains("lev_guard_refused size"));
    // a fill that SHRINKS the LP's net (t2 short against the long crowd) is not a size breach
    lgt::tg(&mut env, &t2, &lp, -lgt::usd_q(50)).expect("short reduces the LP net");
    // stale (> 24 h): the report no longer applies (older token: moderate floor J 10 %)
    let now = env.slot;
    lgt::poke_guard(&mut env, |g| g.rep_slot = now - lg::REPORT_HELD_SLOTS - 1);
    let t3 = env.trader(1_000 * USD);
    lgt::tg(&mut env, &t3, &lp, lgt::usd_q(100)).expect("stale report: default applies, opens land");
    // held (<= 24 h): it applies again
    lgt::poke_guard(&mut env, |g| g.rep_slot = now - lg::REPORT_HELD_SLOTS);
    let r = lgt::tg(&mut env, &t3, &lp, lgt::usd_q(100));
    assert!(lgt::has(&r, lgt::REFUSED), "held report applies: {r:?}");
    env.assert_conservation();
}

/// Decision 25 / G8: a pushed target > 10 % from the last sample trips the on-chain breaker
/// (recorded by the permissionless poke, op 4): 1 h freeze + m_oracle 0.75 for 24 h. An open
/// that fits L but not 0.75·L is then refused; once both windows pass it lands.
#[test]
fn lev_guard_price_band_breaker_trips_and_expires() {
    use percolator_prog::lev_guard_v22 as lg;
    let (mut env, lp) = lgt::world(lg::AGE_MONTH_SLOTS);
    let poke = |env: &mut Env, lp: &Lp| -> Result<u64, String> {
        let (m, g, p) = (env.market, lgt::guard_key(env), env.payer.pubkey());
        env.send(
            ProgInstruction::LevGuard { op: lg::OP_POKE, t0: 0, key: [0; 32], report: [0; 4] },
            vec![
                AccountMeta::new(p, true),
                AccountMeta::new(m, false),
                AccountMeta::new(g, false),
                AccountMeta::new(lp.account, false),
            ],
            &[],
        )
    };
    poke(&mut env, &lp).expect("first sample");
    let g0 = lgt::guard(&env);
    assert_eq!((g0.pb_last_px, g0.pb_ref_px, g0.pb_freeze_until), (PRICE, PRICE, 0));
    // +10 % exactly: no trip
    env.warp(1);
    env.push(PRICE * 110 / 100);
    poke(&mut env, &lp).expect("+10 %");
    assert_eq!(lgt::guard(&env).pb_freeze_until, 0, "10 % is not over the breaker");
    // back, then +11 % in one push: breaker
    env.warp(1);
    env.push(PRICE);
    poke(&mut env, &lp).expect("back");
    env.warp(1);
    env.push(PRICE * 111 / 100);
    let r = poke(&mut env, &lp).expect("+11 %");
    let _ = r;
    let g1 = lgt::guard(&env);
    let now = env.slot;
    assert_eq!(g1.pb_freeze_until, now + lg::FREEZE_SLOTS, "1 h freeze");
    assert_eq!(g1.pb_oracle_until, now + lg::M_ORACLE_SLOTS, "24 h m_oracle");
    // settle the market back at PRICE with calm variance so only the guard's m_oracle binds
    for _ in 0..40 {
        env.warp(1);
        env.push(PRICE);
        let _ = env.crank(lp.account);
        if env.engine_asset().effective_price == PRICE {
            break;
        }
    }
    assert_eq!(env.engine_asset().effective_price, PRICE, "settled");
    // σ_1h ≈ 488 bps: L_trader ≈ 6x, so the 5x ceiling binds without m_oracle and 0.75·6x = 4.5x
    // binds with it (the window is not vacuous)
    lev_set_var(&mut env, 2_646);
    let l_tr = lgt::l_trader_now(&env, 0);
    assert!((590..=610).contains(&l_tr), "L_trader ≈ 6x: {l_tr}");
    let existing = 500u16; // the 5x launch ceiling (no graduation without depth)
    // Decision 28 (night P2): the ±10 % pushes above are a real burst that the burst memory now
    // keeps for a week. This test isolates the price band (freeze / m_oracle), so the memory is
    // cleared here; `lev_guard_burst_memory_holds_leverage_down_after_a_burst` covers it.
    lgt::poke_guard(&mut env, |g| {
        g.burst_var_peak_x100 = 0;
        g.burst_peak_slot = 0;
    });
    let base = lg::l_overlay_x100(existing, l_tr, u16::MAX, false, None, env.growth().l_tier_x100) as i128;
    let with_mo = lg::l_overlay_x100(existing, l_tr, u16::MAX, true, None, env.growth().l_tier_x100) as i128;
    assert!(with_mo < base && with_mo == (l_tr as i128) * 3 / 4, "m_oracle 0.75·L_trader binds below the ceiling: {base} -> {with_mo}");
    let t = env.trader(1_000 * USD);
    let size = 1_000 * (base + with_mo) / 2 / 100; // between 0.75·L and L
    let r = lgt::tg(&mut env, &t, &lp, lgt::usd_q(size));
    assert!(lgt::has(&r, lgt::REFUSED), "freeze + m_oracle window: {size} refused: {r:?}");
    // the 1 h freeze passes (state poke of its deadline) but m_oracle (24 h) still binds alone
    let now = env.slot;
    lgt::poke_guard(&mut env, |g| g.pb_freeze_until = now);
    let r = lgt::tg(&mut env, &t, &lp, lgt::usd_q(size));
    assert!(lgt::has(&r, lgt::REFUSED), "m_oracle alone: {size} refused: {r:?}");
    // both windows pass: the same open lands
    lgt::poke_guard(&mut env, |g| g.pb_oracle_until = now);
    lgt::tg(&mut env, &t, &lp, lgt::usd_q(size)).expect("after the windows");
    env.assert_conservation();
}

/// D-d permissionless tighten path (op 3): anyone proves on-chain facts against the PINNED pool.
/// * forged accounts (not the pin's mint / vault, the vault as the "holder", a non-PDA source)
///   are refused (134);
/// * a live mint authority pins leverage to L_floor (2x) and size to N_floor ($200); revoking
///   it (a later proof) restores both;
/// * a top holder with q = R (the pool's base reserve) proves a 75 % CPMM dump: J_dump 75 %.
#[test]
fn lev_guard_permissionless_proofs_against_the_pin() {
    use percolator_prog::{depth_src_v22 as ds, lev_guard_v22 as lg};
    let (mut env, lp) = lgt::world(lg::AGE_MONTH_SLOTS);
    let (mint, vault, quote_mint, quote_vault, pool, holder) =
        (Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique());
    let set_mint = |env: &mut Env, mint_auth: bool, freeze_auth: bool| {
        let mut d = vec![0u8; 82];
        if mint_auth {
            d[0] = 1;
            d[4..36].copy_from_slice(&[7u8; 32]);
        }
        d[44] = 6;
        d[45] = 1;
        if freeze_auth {
            d[46] = 1;
            d[50..82].copy_from_slice(&[8u8; 32]);
        }
        env.svm.set_account(mint, solana_sdk::account::Account { lamports: 1_000_000_000, data: d, owner: spl_token::ID, executable: false, rent_epoch: 0 }).unwrap();
    };
    let tok = |env: &mut Env, key: Pubkey, m: Pubkey, amount: u64| {
        let mut d = vec![0u8; 165];
        d[0..32].copy_from_slice(m.as_ref());
        d[32..64].copy_from_slice(&[9u8; 32]);
        d[64..72].copy_from_slice(&amount.to_le_bytes());
        d[108] = 1;
        env.svm.set_account(key, solana_sdk::account::Account { lamports: 1_000_000_000, data: d, owner: spl_token::ID, executable: false, rent_epoch: 0 }).unwrap();
    };
    set_mint(&mut env, false, false);
    tok(&mut env, vault, mint, 1_000_000);
    tok(&mut env, holder, mint, 1_000_000);
    // the pin record (state-poked: tag 123 needs real pool bytes; the guard only reads the record)
    let (src, bump) = state::derive_depth_source(&env.program_id, &env.market);
    let rec = ds::DepthSourceV22 {
        market: env.market.to_bytes(),
        amm_program: ds::PUMPSWAP_AMM_PROGRAM_ID.to_bytes(),
        pool: pool.to_bytes(),
        base_vault: vault.to_bytes(),
        quote_vault: quote_vault.to_bytes(),
        base_mint: mint.to_bytes(),
        quote_mint: quote_mint.to_bytes(),
        market_id: 1,
        set_slot: 1,
        asset_index: 0,
        base_decimals: 6,
        quote_decimals: 6,
        flags: ds::DEPTH_SRC_FLAG_ACTIVE,
        version: ds::DEPTH_SOURCE_VERSION,
        bump,
        amm_kind: ds::AMM_PUMPSWAP,
        _reserved: [0; 8],
    };
    let mut d = vec![0u8; state::depth_source_account_len()];
    state::write_depth_source(&mut d, &rec, true).unwrap();
    env.svm.set_account(src, solana_sdk::account::Account { lamports: 1_000_000_000, data: d, owner: env.program_id, executable: false, rent_epoch: 0 }).unwrap();
    let prove = |env: &mut Env, src: Pubkey, m: Pubkey, v: Pubkey, h: Option<Pubkey>| -> Result<u64, String> {
        let (mk, g, p) = (env.market, lgt::guard_key(env), env.payer.pubkey());
        let mut metas = vec![
            AccountMeta::new(p, true),
            AccountMeta::new_readonly(mk, false),
            AccountMeta::new(g, false),
            AccountMeta::new_readonly(src, false),
            AccountMeta::new_readonly(m, false),
            AccountMeta::new_readonly(v, false),
        ];
        if let Some(h) = h {
            metas.push(AccountMeta::new_readonly(h, false));
        }
        env.send(ProgInstruction::LevGuard { op: lg::OP_TIGHTEN, t0: 0, key: [0; 32], report: [0; 4] }, metas, &[])
    };
    // forgeries
    assert!(lgt::has(&prove(&mut env, src, quote_mint, vault, None), lgt::INVALID), "wrong mint");
    assert!(lgt::has(&prove(&mut env, src, mint, quote_vault, None), lgt::INVALID), "wrong vault");
    assert!(lgt::has(&prove(&mut env, src, mint, vault, Some(vault)), lgt::INVALID), "vault as holder");
    assert!(lgt::has(&prove(&mut env, lp.account, mint, vault, None), lgt::INVALID), "not the source PDA");
    // clean mint: nothing set
    prove(&mut env, src, mint, vault, None).expect("clean proof");
    assert_eq!(lgt::guard(&env).flags, lg::GUARD_FLAG_PERM_PROVEN, "D12: a clean proof records the PROVEN bit only");
    // live mint authority: floors bind
    set_mint(&mut env, true, false);
    prove(&mut env, src, mint, vault, None).expect("mint authority proof");
    assert_eq!(lgt::guard(&env).flags, lg::GUARD_FLAG_PERM_PROVEN | lg::GUARD_FLAG_MINT_AUTH);
    let t = env.trader(100 * USD);
    let r = lgt::tg(&mut env, &t, &lp, lgt::usd_q(250));
    assert!(lgt::has(&r, lgt::REFUSED), "2.5x over the 2x floor: {r:?}");
    lgt::tg(&mut env, &t, &lp, lgt::usd_q(190)).expect("1.9x, LP net $190 <= N_floor $200");
    let t2 = env.trader(100 * USD);
    let r = lgt::tg(&mut env, &t2, &lp, lgt::usd_q(30));
    assert!(lgt::has(&r, lgt::REFUSED) && r.unwrap_err().contains("size"), "LP net $220 > N_floor");
    // freeze authority alone does the same
    set_mint(&mut env, false, true);
    prove(&mut env, src, mint, vault, None).expect("freeze authority proof");
    assert_eq!(lgt::guard(&env).flags, lg::GUARD_FLAG_PERM_PROVEN | lg::GUARD_FLAG_FREEZE_AUTH);
    // revoked: the next proof clears the authority flags (PROVEN stays) and the same open lands
    set_mint(&mut env, false, false);
    prove(&mut env, src, mint, vault, None).expect("revoked proof");
    assert_eq!(lgt::guard(&env).flags, lg::GUARD_FLAG_PERM_PROVEN);
    lgt::tg(&mut env, &t2, &lp, lgt::usd_q(30)).expect("authority revoked: lands");
    // a holder with q = R proves a 75 % dump
    prove(&mut env, src, mint, vault, Some(holder)).expect("holder proof");
    let g = lgt::guard(&env);
    assert_eq!(g.holder_dump_bps, 7_500);
    assert_eq!(g.holder_dump_slot, env.slot);
    // a smaller holder cannot overwrite a live larger proof
    tok(&mut env, holder, mint, 1);
    prove(&mut env, src, mint, vault, Some(holder)).expect("small holder proof");
    assert_eq!(lgt::guard(&env).holder_dump_bps, 7_500);
    // J 75 %: L_trader ~1.2x -> the 2x floor
    let t3 = env.trader(100 * USD);
    let r = lgt::tg(&mut env, &t3, &lp, lgt::usd_q(250));
    assert!(lgt::has(&r, lgt::REFUSED), "holder dump: {r:?}");
    env.assert_conservation();
}

/// Night audit 2026-10-28 F3 / F4: while a W1 round is LIVE (open < 1 h), no fill may grow the
/// LP's net (a cut user, or a fresh one, would re-open against the LP and the round could never
/// bring the LP to target); reducing fills, and fills that shrink the LP's net, still land. Once
/// the round is stale (> W1_ROUND_SLOTS) it no longer blocks opens (liveness: a round that cannot
/// finish, e.g. > 512 opposing accounts, cannot wedge the market).
#[test]
fn lev_guard_live_w1_round_blocks_lp_growing_opens_f3_f4() {
    use percolator_prog::lev_guard_v22 as lg;
    let (mut env, lp) = lgt::world(lg::AGE_MONTH_SLOTS);
    let long = env.trader(1_000 * USD);
    let short = env.trader(1_000 * USD);
    lgt::tg(&mut env, &long, &lp, lgt::usd_q(100)).expect("open long before any round");
    let lp_before = env.pos(lp.account);
    assert!(lp_before < 0, "LP short against the long: {lp_before}");
    // a live round (as op 5 leaves it open between keeper calls)
    let now = env.slot;
    lgt::poke_guard(&mut env, |g| {
        g.round_active = 1;
        g.round_open_slot = now;
        g.round_keep_bps = 5_000;
        g.round_lp_long = 0;
    });
    env.warp(1);
    env.push(PRICE);
    // another long would grow the LP's short: refused
    let r = lgt::tg(&mut env, &long, &lp, lgt::usd_q(50));
    assert!(lgt::has(&r, lgt::REFUSED), "LP-growing open during a live round: {r:?}");
    assert_eq!(env.pos(lp.account), lp_before);
    // a short shrinks the LP's net: lands (risk-increasing for the taker, not for the LP)
    lgt::tg(&mut env, &short, &lp, -lgt::usd_q(30)).expect("LP-reducing open during a round");
    // a reduce of the long: lands without the guard
    env.trade_cpi(&long.0, long.1, &lp, -lgt::usd_q(10)).expect("reduce during a round");
    // the round goes stale after W1_ROUND_SLOTS: opens that grow the LP's net land again
    let open = lgt::guard(&env).round_open_slot;
    env.warp(lg::W1_ROUND_SLOTS + 1 - (env.slot - open));
    env.push(PRICE);
    assert!(!lg::w1_round_live(1, open, env.slot));
    lgt::tg(&mut env, &long, &lp, lgt::usd_q(20)).expect("stale round no longer blocks");
    env.assert_conservation();
}

/// Decision 28 (night 2026-10-28 P2): burst memory. A recent volatility burst (peak variance worth
/// σ_1h ≈ 10 %) keeps the leverage term at k = 0.5 of that σ even after the market calms: an open above
/// the burst-limited leverage is refused; the same open lands once the memory has decayed (weeks), and
/// reduces are never checked. Tighten-only: with no burst the gate is unchanged.
#[test]
fn lev_guard_burst_memory_holds_leverage_down_after_a_burst() {
    use percolator_prog::{growth_v19 as gv, lev_guard_v22 as lg};
    let (mut env, lp) = lgt::world(lg::AGE_MONTH_SLOTS);
    for i in 0..8u64 {
        env.warp(20);
        env.push(if i % 2 == 0 { PRICE + PRICE / 1000 } else { PRICE });
    }
    let g = env.growth();
    assert!(g.vol_has_data(), "volatility data after a few pushes");
    let var_now = g.vol_var_x100();
    // σ_1h 10 % ⇔ var_x100 = σ²·100 / 9000; the memory floor is peak / 4
    let var_burst: u32 = 1_000 * 1_000 * 100 / 9_000;
    assert!(var_burst > var_now.saturating_mul(4), "the burst dominates today's variance ({var_now})");
    let now = env.slot;
    lgt::poke_guard(&mut env, |gd| {
        gd.burst_var_peak_x100 = var_burst * 4;
        gd.burst_peak_slot = now;
    });
    let l_b = lg::l_trader_x100(MMR, Some(gv::sigma_h_bps(var_burst, lg::SLOTS_PER_HOUR)), 0);
    let l_b = core::cmp::max(lg::l_floor_x100(env.growth().l_tier_x100), l_b) as i128;
    assert!(l_b < lgt::l_trader_now(&env, 0) as i128 && l_b < 500, "burst-limited leverage {l_b}");
    let t = env.trader(1_000 * USD);
    let over = 1_000 * l_b / 100 * 110 / 100;
    let r = lgt::tg(&mut env, &t, &lp, lgt::usd_q(over));
    assert!(lgt::has(&r, lgt::REFUSED) && r.as_ref().unwrap_err().contains("leverage"), "{over} over burst L {l_b}: {r:?}");
    let under = 1_000 * l_b / 100 * 85 / 100;
    lgt::tg(&mut env, &t, &lp, lgt::usd_q(under)).expect("under the burst-limited leverage");
    // reduces are never checked
    env.trade_cpi(&t.0, t.1, &lp, -lgt::usd_q(under / 2)).expect("reduce");
    // weeks later the memory has decayed: the same open lands. The peak is re-stamped at slot 1
    // (the world starts ~40 d in, i.e. > 5 half-lives earlier).
    let gd = lgt::guard(&env);
    assert_eq!(gd.burst_var_peak_x100, var_burst * 4, "the gate kept the peak");
    lgt::poke_guard(&mut env, |gd| gd.burst_peak_slot = 1);
    env.warp(1);
    env.push(PRICE);
    let decayed = lg::burst_var_eff(var_burst * 4, 1, env.growth().vol_var_x100(), env.slot);
    let l_d = lg::l_trader_x100(MMR, Some(gv::sigma_h_bps(decayed, lg::SLOTS_PER_HOUR)), 0) as i128;
    let floor = lg::burst_decay(var_burst * 4, env.slot - 1) / lg::BURST_VAR_FLOOR_DIV;
    assert!(floor < var_burst / 8, "the memory floor decayed: {floor}");
    assert!(l_d * 100 > over * 100 / 1_000 * 105, "decayed var {decayed}, L {l_d}");
    let t2 = env.trader(1_000 * USD);
    lgt::tg(&mut env, &t2, &lp, lgt::usd_q(over)).expect("memory decayed: the burst no longer binds");
    env.assert_conservation();
}

/// Day1 2026-10-28 (decision 1, P3): the volatility profile is a TIGHTEN-ONLY floor on the guarded-open
/// gate, OFF by default (`lev_profile_v22::VOL_PROFILE_LIVE`). At σ_day ≈ 80 %/day the profile's MMR (860)
/// is above the market's (500), so it WOULD bind: an open sized between L(ON) and L(OFF).
/// OFF (the shipped build): it lands, exactly as the unwired gate (and the .so is byte-identical to the
/// unwired one, scripts/vol-profile-off-bytecheck.sh). ON (a build with the switch flipped): it is refused
/// "leverage", and an open under L(ON) still lands. The test reads the switch from the same source tree
/// the .so is built from, so it asserts the right half in either build.
#[test]
fn lev_guard_vol_profile_floor_off_is_unchanged_on_only_tightens() {
    use percolator_prog::{growth_v19 as gv, lev_guard_v22 as lg, lev_profile_v22 as vp};
    let (mut env, lp) = lgt::world(lg::AGE_MONTH_SLOTS);
    for i in 0..8u64 {
        env.warp(20);
        env.push(if i % 2 == 0 { PRICE + PRICE / 1000 } else { PRICE });
    }
    assert!(env.growth().vol_has_data(), "volatility data after a few pushes");
    // var 29_630 -> σ_day = ceil(sqrt(29_630 * 2_160)) = 8_001 bps -> band 256, profile MMR 860 / IMR 946
    let v: u32 = 29_630;
    assert!(v > env.growth().vol_var_x100(), "the burst floor dominates today's variance");
    let now = env.slot;
    lgt::poke_guard(&mut env, |gd| {
        gd.burst_var_peak_x100 = v * lg::BURST_VAR_FLOOR_DIV;
        gd.burst_peak_slot = now;
    });
    assert_eq!(vp::profile_mmr_imr_for_var(Some(v)), Some((860, 946)));
    let s1h = Some(gv::sigma_h_bps(v, lg::SLOTS_PER_HOUR));
    let fl = lg::l_floor_x100(env.growth().l_tier_x100);
    let l_off = core::cmp::max(fl, lg::l_trader_x100(MMR, s1h, 0)) as i128;
    let l_on = core::cmp::max(fl, lg::l_trader_x100(860, s1h, 0)) as i128;
    assert!(l_on * 105 < l_off * 100 && l_off < 500, "the profile would bind here: L(ON) {l_on} vs L(OFF) {l_off}");
    // the wiring's numbers: OFF is the unwired (MMR, no IMR floor); ON lifts both
    let want = if vp::VOL_PROFILE_LIVE { (860, 946) } else { (MMR, 0) };
    assert_eq!(vp::open_gate_floor(MMR, || Some(v)), want);
    let mid = (l_on + l_off) / 2;
    let t = env.trader(1_000 * USD);
    let r = lgt::tg(&mut env, &t, &lp, lgt::usd_q(1_000 * mid / 100));
    if vp::VOL_PROFILE_LIVE {
        assert!(lgt::has(&r, lgt::REFUSED) && r.as_ref().unwrap_err().contains("leverage"), "ON: {mid} over L(ON) {l_on}: {r:?}");
        let t2 = env.trader(1_000 * USD);
        lgt::tg(&mut env, &t2, &lp, lgt::usd_q(1_000 * l_on / 100 * 85 / 100)).expect("ON: under L(ON) lands");
    } else {
        r.unwrap_or_else(|e| panic!("OFF: {mid} (L(ON) {l_on} < it < L(OFF) {l_off}) must land as on the unwired gate: {e}"));
        // and OFF still refuses just over L(OFF): the gate itself is unchanged, not removed
        let t2 = env.trader(1_000 * USD);
        let r2 = lgt::tg(&mut env, &t2, &lp, lgt::usd_q(1_000 * l_off / 100 * 110 / 100));
        assert!(lgt::has(&r2, lgt::REFUSED), "OFF: over L(OFF) {l_off} refused: {r2:?}");
    }
}

// ═══════════════════════════════════════════════════════════════════════════════════════════
// att645 (independent attack on PR #645, port of upstream 0c5d4f4f "invalidate stale matcher
// capabilities"): a permissionless SettleHoldingRent (tag 104 family, fork-only) refreshes an
// arbitrary portfolio through the engine's Refresh, which clears a prior-reset leg -- a position
// change outside the LP's matcher. That handler is wrapped by NEITHER `with_position_epoch_bumps`
// NOR `with_matcher_invalidations`, so a NON-canonical (legacy-wire) matcher capability survives
// with its stale `inventory_base`, and an unsigned taker then fills the LP past its configured cap.
// ═══════════════════════════════════════════════════════════════════════════════════════════

impl Env {
    fn att645_lp(&mut self, deposit: u128, max_inventory_abs: u128, bind: bool) -> Lp {
        let owner = self.signer();
        let account = self.portfolio(&owner, deposit);
        let ctx = self.key();
        let delegate = matcher_delegate_key(
            &self.program_id,
            &self.market,
            &account,
            &owner.pubkey(),
            &self.matcher_program,
            &ctx,
        );
        self.svm
            .set_account(
                delegate,
                Account {
                    lamports: 1_000_000_000,
                    data: vec![],
                    owner: Pubkey::default(),
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        let mp = self.matcher_program;
        self.svm
            .set_account(
                ctx,
                Account {
                    lamports: 1_000_000_000,
                    data: vec![0u8; MATCHER_CONTEXT_LEN],
                    owner: mp,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        let (portfolio_id, expected_sequence, _) = self.identity(account);
        let asset_generation_frontier = state::read_market_asset_generation_frontier(
            &self.svm.get_account(&self.market).unwrap().data,
        )
        .unwrap();
        let m = self.market;
        self.send(
            ProgInstruction::SetMatcherConfig {
                portfolio_id,
                expected_sequence,
                asset_generation_frontier,
                enabled: 1,
                trade_fee_cap_bps: 10_000,
                expiry_slot: u64::MAX,
            },
            vec![
                AccountMeta::new(owner.pubkey(), true),
                AccountMeta::new_readonly(m, false),
                AccountMeta::new(account, false),
                AccountMeta::new_readonly(mp, false),
                AccountMeta::new_readonly(ctx, false),
                AccountMeta::new_readonly(delegate, false),
            ],
            &[&owner],
        )
        .expect("set matcher config");
        self.send(
            ProgInstruction::InitMatcherCtx {
                kind: 0,
                trading_fee_bps: 0,
                base_spread_bps: 0,
                max_total_bps: 100,
                impact_k_bps: 0,
                liquidity_notional_e6: 0,
                max_fill_abs: u128::MAX,
                max_inventory_abs,
                fee_to_insurance_bps: 0,
                skew_spread_mult_bps: 0,
            },
            vec![
                AccountMeta::new(owner.pubkey(), true),
                AccountMeta::new_readonly(m, false),
                AccountMeta::new(account, false),
                AccountMeta::new(ctx, false),
                AccountMeta::new_readonly(mp, false),
                AccountMeta::new_readonly(delegate, false),
            ],
            &[&owner],
        )
        .expect("init matcher ctx");
        if bind {
        let mut mk = self.svm.get_account(&self.market).unwrap();
        let r = state::asset_growth_range(&mk.data, 0).unwrap();
        let slot0 = r.start - percolator_prog::constants::ASSET_GROWTH_OFF;
        let rec = state::AssetVaultLpV18 {
            vault_lp_portfolio: account.to_bytes(),
            flags: state::ASSET_VAULT_LP_FLAG_BOUND,
            ..Default::default()
        };
        state::asset_vault_lp_to_wrapper_bytes(
            &mut mk.data[slot0..slot0 + percolator_prog::constants::ASSET_ORACLE_WRAPPER_LEN],
            &rec,
        )
        .unwrap();
        self.svm.set_account(self.market, mk).unwrap();
        }
        Lp { owner, account, ctx, delegate }
    }

    fn att645_finalize_both(&mut self) -> (Result<u64, String>, Result<u64, String>) {
        let m = self.market;
        let l = self.send(
            ProgInstruction::FinalizeResetSide { asset_index: 0, side: 0 },
            vec![AccountMeta::new(m, false)],
            &[],
        );
        let s = self.send(
            ProgInstruction::FinalizeResetSide { asset_index: 0, side: 1 },
            vec![AccountMeta::new(m, false)],
            &[],
        );
        (l, s)
    }
}

fn att645_ctx_inventory(env: &Env, ctx: Pubkey) -> i128 {
    // 64-byte return slot + MatcherCtx.inventory_base at +96 (as v16_cu.rs issue406 tests).
    let d = env.svm.get_account(&ctx).unwrap().data;
    i128::from_le_bytes(d[160..176].try_into().unwrap())
}

fn att645_enabled(env: &Env, p: Pubkey) -> u64 {
    state::read_portfolio_matcher_config(&env.svm.get_account(&p).unwrap().data).unwrap().enabled()
}

/// `refresh_via_rent`: true = the attack (SettleHoldingRent clears the LP's reset leg);
/// false = the control (a PermissionlessCrank clears it, which IS wrapped).
fn att645_run(refresh_via_rent: bool) -> (Result<u64, String>, i128, i128, u64) {
    att645_run_with(refresh_via_rent, false)
}

/// `third_party`: the attacked LP is an ordinary (NOT the bound vault LP) portfolio; a separate
/// portfolio is the asset's bound vault LP (needed only as SettleHoldingRent's account 3).
fn att645_run_with(refresh_via_rent: bool, third_party: bool) -> (Result<u64, String>, i128, i128, u64) {
    const MAX_INV: i128 = 50 * Q;
    // (third_party = true is not reachable on a v2.2 market: every v2.2 asset is a growth asset and
    // an open against a non-vault LP is refused GrowthNeedsLpCounterparty, Custom(95). Kept for
    // a legacy/non-growth market.)
    let mut env = f1_env(None, f1_off_band_cfg());
    env.auth_mark();
    let vault = if third_party { Some(env.lp(100_000 * USD)) } else { None };
    let lp = env.att645_lp(100_000 * USD, MAX_INV as u128, !third_party);
    let vault_key = vault.as_ref().map_or(lp.account, |v| v.account);
    let (t_owner, t) = env.trader(10_000 * USD);
    let (a_owner, a) = env.trader(10_000 * USD);

    // 1. The LP sells its whole matcher cap to T through its own (non-canonical) matcher.
    env.trade_cpi(&t_owner, t, &lp, MAX_INV).expect("open: LP sells its cap");
    assert_eq!(env.pos(lp.account), -MAX_INV);
    assert_eq!(att645_ctx_inventory(&env, lp.ctx), -MAX_INV);
    assert_eq!(att645_enabled(&env, lp.account), 1);

    // 2. T exits (its own owner-signed tag 44): the long side drains, the short side resets;
    //    the LP's leg becomes a prior-reset obligation. Nothing touched the LP's portfolio.
    env.rebalance_reduce(&t_owner, t, MAX_INV as u128).expect("taker exit");
    assert_eq!(att645_enabled(&env, lp.account), 1, "the LP was not touched");
    let _ = env.att645_finalize_both();

    // 3. Clear the LP's reset leg.
    if refresh_via_rent {
        env.settle_rent(lp.account, vault_key).expect("ATTACK: permissionless SettleHoldingRent refresh of the LP");
    } else {
        env.crank(lp.account).expect("CONTROL: permissionless crank refresh of the LP");
    }
    let (fl, fs) = env.att645_finalize_both();
    let asset = env.engine_asset();
    eprintln!(
        "att645 after refresh: lp_pos={} ctx_inv={} enabled={} finalize=({fl:?},{fs:?}) a_long={} a_short={} modes=({:?},{:?})",
        env.pos(lp.account),
        att645_ctx_inventory(&env, lp.ctx),
        att645_enabled(&env, lp.account),
        asset.a_long,
        asset.a_short,
        asset.mode_long,
        asset.mode_short,
    );
    assert_eq!(env.pos(lp.account), 0, "setup: the LP is flat after its reset leg is cleared");
    assert_eq!(att645_ctx_inventory(&env, lp.ctx), -MAX_INV, "setup: matcher counter is stale");

    // 4. An UNSIGNED taker routes a 2x-cap sell into the LP through the LP's matcher.
    let r = env.trade_cpi(&a_owner, a, &lp, -2 * MAX_INV);
    (r, env.pos(lp.account), att645_ctx_inventory(&env, lp.ctx), att645_enabled(&env, lp.account))
}

#[test]
fn att645_settle_holding_rent_refresh_invalidates_stale_matcher_capability() {
    // port135 fix for att645 F1: SettleHoldingRent's Refresh is wrapped in
    // with_position_epoch_bumps, so the stale fill is refused exactly as on the crank path.
    const MAX_INV: i128 = 50 * Q;
    let (r, lp_pos, ctx_inv, enabled) = att645_run(true);
    eprintln!("att645 ATTACK: fill={r:?} lp_pos={lp_pos} ctx_inv={ctx_inv} enabled={enabled}");
    assert_eq!(enabled, 0, "the refresh that cleared the LP's leg must invalidate its capability");
    assert!(
        r.as_ref().err().is_some_and(|e| e.contains("Custom(8)")) && lp_pos <= MAX_INV,
        "BUG (PR #645 gap): after a permissionless SettleHoldingRent refresh cleared the LP's leg, \
         its stale non-canonical matcher capability stayed enabled and an unsigned taker filled \
         the LP to {lp_pos} against a configured matcher cap of {MAX_INV} (matcher counter {ctx_inv})"
    );
}

#[test]
fn att645_control_crank_refresh_invalidates_stale_matcher_capability() {
    let (r, lp_pos, ctx_inv, enabled) = att645_run(false);
    eprintln!("att645 CONTROL: fill={r:?} lp_pos={lp_pos} ctx_inv={ctx_inv} enabled={enabled}");
    assert!(r.unwrap_err().contains("Custom(8)"), "the crank path invalidates the capability");
    assert_eq!(enabled, 0);
}

// ===========================================================================
// prog#572: slot-occupancy rent. A hedged cap-filler holding every slot of both sides with
// legs just above the tag-119 eviction bound (4x the minimum) used to pay 0 rent on a large
// vault LP (utilisation rent reads OI vs LP capacity only). The occupancy term ramps the rate
// from 0 at 85% of the per-side cap to `rent_max` at a full side, paid to the vault LP through
// the existing rent index / tag 106 route.
// ===========================================================================

impl Env {
    /// A trader whose owner, portfolio and token-source keys are derived from `i` (u32), so a
    /// test can create more than the ~80 traders `Env::trader`'s u8 key counter allows.
    fn trader_n(&mut self, i: u32, deposit: u128) -> (Keypair, Pubkey) {
        let seed = |tag: u8| {
            let mut s = [0x57u8; 32];
            s[0] = 0xC5;
            s[1] = tag;
            s[2..6].copy_from_slice(&i.to_le_bytes());
            s
        };
        let owner = solana_sdk::signer::keypair::keypair_from_seed(&seed(1)).unwrap();
        let portfolio_kp = solana_sdk::signer::keypair::keypair_from_seed(&seed(2)).unwrap();
        let source = Pubkey::new_from_array(seed(3));
        let portfolio = portfolio_kp.pubkey();
        self.svm.airdrop(&owner.pubkey(), 1_000_000_000).unwrap();
        self.svm
            .set_account(
                portfolio,
                Account {
                    lamports: 1_000_000_000,
                    data: vec![0u8; self.portfolio_account_len],
                    owner: self.program_id,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        let m = self.market;
        self.send(
            ProgInstruction::InitPortfolio,
            vec![
                AccountMeta::new(owner.pubkey(), true),
                AccountMeta::new(m, false),
                AccountMeta::new(portfolio, true),
            ],
            &[&owner, &portfolio_kp],
        )
        .expect("init portfolio");
        let mint = self.mint;
        self.svm
            .set_account(
                source,
                Account {
                    lamports: 1_000_000_000,
                    data: make_token_data(mint, owner.pubkey(), deposit as u64),
                    owner: spl_token::ID,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        let (portfolio_id, expected_sequence, _) = self.identity(portfolio);
        let (m, v) = (self.market, self.vault);
        self.send(
            ProgInstruction::Deposit { portfolio_id, expected_sequence, amount: deposit },
            vec![
                AccountMeta::new(owner.pubkey(), true),
                AccountMeta::new(m, false),
                AccountMeta::new(portfolio, false),
                AccountMeta::new(source, false),
                AccountMeta::new(v, false),
                AccountMeta::new_readonly(spl_token::ID, false),
            ],
            &[&owner],
        )
        .expect("deposit");
        (owner, portfolio)
    }

    /// Refresh every leg (a keeper sweep): a rent / funding index move marks the whole side's
    /// cohort stale, and risk-increasing trades refuse with EngineLossStale (121) until each leg
    /// is settled (engine `kernel_mark_kf_stale_cohorts`; pre-existing, as for utilisation rent).
    fn sweep(&mut self, ps: &[Pubkey]) {
        for p in ps {
            self.crank_current(*p);
        }
        let a = self.engine_asset();
        assert_eq!((a.stale_account_count_long, a.stale_account_count_short), (0, 0), "sweep settled every leg");
    }

    fn pos_counts(&self) -> (u64, u64) {
        let a = self.engine_asset();
        (a.stored_pos_count_long, a.stored_pos_count_short)
    }

    /// The per-side rent RATE the handlers actually charged over one slot (e9 of notional per
    /// slot): advance one slot, accrue it (AuthMark push + crank), and read the rent index
    /// increments back (`dR = price * rate * 1`, engine `rent_index_delta`). Price is held flat.
    fn charged_rent_rates_one_slot(&mut self, crank_target: Pubkey) -> (u64, u64) {
        // Catch the asset up first (one settling slot), then measure exactly one slot.
        self.warp(1);
        self.push(PRICE);
        self.crank_current(crank_target);
        let a0 = self.engine_asset();
        assert_eq!(a0.slot_last, self.slot, "asset caught up before the probe");
        self.warp(1);
        self.push(PRICE);
        self.crank_current(crank_target);
        let a1 = self.engine_asset();
        assert_eq!(a1.slot_last, self.slot, "exactly one slot accrued");
        let p = a1.effective_price as u128;
        assert_eq!(p, PRICE as u128, "flat price");
        let dl = a1.rent_index_long_num - a0.rent_index_long_num;
        let ds = a1.rent_index_short_num - a0.rent_index_short_num;
        assert_eq!(dl % p, 0);
        assert_eq!(ds % p, 0);
        ((dl / p) as u64, (ds / p) as u64)
    }
}

/// prog#572 handler-level, the full attack at the real cap (256 per side): 512 hedged filler legs
/// of $41 (> 4x the $10 minimum, so tag 119 cannot evict any of them) against a $20M vault LP
/// (utilisation ~0.05%, far below the 50% kink: utilisation rent 0 on every build).
///
/// * Below/at the knee (217/256 = 84.8%) both sides pay exactly 0, as before (no regression).
/// * From 218/256 the charged rate follows the ramp `ceil(max * x^2)` (continuous: 1 e9/slot just
///   past the knee, never a jump of more than ~5% of max per leg) up to `rent_max` at 256/256.
/// * At 256/256 honest opens on both sides are refused and tag 119 cannot evict a filler, but the
///   filler now pays `rent_max` per slot on every leg, and tag 106 routes it to the vault LP.
///
/// Negative control: on the base program (rc23 64a18e99) the charged rate is 0 at 218/256 and at
/// 256/256 (fails at the first checkpoint past the knee).
#[test]
fn r572_hedged_cap_filler_pays_occupancy_rent_to_the_vault_lp() {
    use percolator_prog::growth_v19::rent_occupancy_rate_e9;
    let mut env = Env::new(band_cfg());
    env.auth_mark();
    let lp = env.lp(20_000_000 * USD);
    let rent_max = env.engine_header().6;
    assert_eq!(rent_max, RENT_MAX as u64);
    let side_cap = percolator::band_rent::BAND_MAX_POSITIONS_PER_SIDE;
    assert_eq!(side_cap, 256);
    let leg = 41 * Q; // $41 > 4 x $10: not evictable (N-8)
    let mut fillers: Vec<(Keypair, Pubkey)> = Vec::new();
    let checkpoints = [217u64, 218, 219, 230, 243, 255];
    let mut prev_rate = 0u64;
    for i in 0..side_cap as u32 {
        let l = env.trader_n(2 * i, 20 * USD);
        env.trade_cpi(&l.0, l.1, &lp, leg).expect("filler long");
        let s = env.trader_n(2 * i + 1, 20 * USD);
        env.trade_cpi(&s.0, s.1, &lp, -leg).expect("filler short");
        fillers.push(l);
        fillers.push(s);
        let n = i as u64 + 1;
        let ps: Vec<Pubkey> = fillers.iter().map(|f| f.1).collect();
        assert_eq!(env.pos_counts(), (n, n), "hedged: the vault LP is flat, every slot is a filler's");
        if checkpoints.contains(&n) {
            let (rl, rs) = env.charged_rent_rates_one_slot(lp.account);
            let want = rent_occupancy_rate_e9(n, side_cap, rent_max);
            eprintln!(
                "R572 {n}/256 ({:.1}%): charged rent {rl}/{rs} e9/slot (ramp {want}) = {:.4}%/day of notional",
                n as f64 / 2.56,
                rl as f64 * 216_000.0 / 1e7
            );
            assert_eq!((rl, rs), (want, want), "charged rate = the occupancy ramp at {n}/256");
            if n <= 217 {
                assert_eq!(rl, 0, "at or below the 85% knee: 0, exactly as before");
            } else {
                assert!(rl >= 1, "past the knee the side pays rent");
            }
            assert!(rl >= prev_rate, "monotone in occupancy");
            prev_rate = rl;
            env.sweep(&ps);
        }
    }
    assert_eq!(env.pos_counts(), (256, 256));
    // The lock-out is real: honest opens refused on both sides, a filler is not evictable.
    let honest = env.trader_n(10_000, 10_000 * USD);
    let r = env.trade_cpi(&honest.0, honest.1, &lp, 100 * Q);
    assert_err(&r, &code(PercolatorError::PriceBandPositionCap), "long side full");
    let r = env.trade_cpi(&honest.0, honest.1, &lp, -100 * Q);
    assert_err(&r, &code(PercolatorError::PriceBandPositionCap), "short side full");
    let r = env.evict_and_trade(fillers[0].1, &honest.0, honest.1, &lp, 820 * Q);
    assert_err(&r, &code(PercolatorError::PriceBandPositionCap), "a $41 filler leg is not evictable");
    // Full side: the maximum rate on both sides, whatever the LP's size.
    let (rl, rs) = env.charged_rent_rates_one_slot(lp.account);
    assert_eq!((rl, rs), (rent_max, rent_max), "a full side pays rent_max");
    // Hold for 100 more slots; one filler leg's charge = floor(q * dR / (POS_SCALE * 1e9)).
    let f = fillers[0].1;
    env.crank_current(f);
    let cap0 = env.portfolio_state(f).capital;
    let unrouted0 = env.engine_asset().rent_unrouted_atoms;
    let idx0 = env.engine_asset().rent_index_long_num;
    for _ in 0..100 {
        env.warp(1);
        env.push(PRICE);
        env.crank_current(lp.account);
    }
    env.crank_current(f);
    let idx1 = env.engine_asset().rent_index_long_num;
    assert_eq!(idx1 - idx0, PRICE as u128 * rent_max as u128 * 100, "100 slots at rent_max");
    let paid = cap0 - env.portfolio_state(f).capital;
    let leg_q = leg as u128;
    let rent_den = percolator::band_rent::RENT_INDEX_DEN;
    assert!(paid >= leg_q * (idx1 - idx0) / rent_den, "the filler leg paid the full-side rate");
    assert!(paid <= leg_q * (idx1 - idx0) / rent_den + 1, "carry: at most one atom from earlier slots");
    let per_leg_day = leg_q * PRICE as u128 * rent_max as u128 * 216_000 / rent_den;
    eprintln!(
        "R572 full side: one $41 filler leg pays {paid} atoms per 100 slots = {per_leg_day} atoms/day; 512 legs = ${:.2}/day (refundable margin only before #572)",
        (per_leg_day * 512) as f64 / USD as f64
    );
    // Rent reaches the vault LP: tag 106 routes every unrouted atom to it.
    let unrouted = env.engine_asset().rent_unrouted_atoms;
    assert!(unrouted >= unrouted0 + paid, "the filler's rent is an LP claim");
    let lp_cap0 = env.portfolio_state(lp.account).capital;
    let fcap1 = env.portfolio_state(f).capital;
    env.warp(1);
    env.push(PRICE);
    env.settle_rent(f, lp.account).expect("tag 106");
    let newest = fcap1 - env.portfolio_state(f).capital;
    let lp_gain = env.portfolio_state(lp.account).capital - lp_cap0;
    assert_eq!(lp_gain, unrouted + newest, "the vault LP receives the occupancy rent");
    assert_eq!(env.engine_asset().rent_unrouted_atoms, 0);
    env.assert_conservation();
}

/// prog#572 handler-level ramp on a small cap (poked to 20 per side, so 17 = 85% is the knee
/// exactly): rates 0, 3, 11, 23 at 17..20 (= ceil(23 x^2), x = 0, 1/3, 2/3, 1). The 20th leg is a
/// $5M whale (extreme notional): it pays rent_max on $5M with no overflow and conservation holds.
/// A $20M LP keeps utilisation <= the 50% kink, so utilisation rent is 0 throughout.
/// Negative control: base charges 0 at 18, 19 and 20.
#[test]
fn r572_occupancy_ramp_is_continuous_at_the_knee_and_bounded_at_full() {
    let mut env = Env::new(band_cfg());
    env.auth_mark();
    let lp = env.lp(20_000_000 * USD);
    let mut longs = Vec::new();
    for i in 0..17u32 {
        let t = env.trader_n(i, 100 * USD);
        env.trade_cpi(&t.0, t.1, &lp, 10 * Q).expect("small long");
        longs.push(t);
    }
    env.poke_engine_config(|c| c.band_max_positions_per_side = percolator::V16PodU64::new(20));
    // The LP holds the short side (one stored leg there): 1/20, far below the knee.
    assert_eq!(env.pos_counts(), (17, 1));
    let mut rates = Vec::new();
    let (rl, rs) = env.charged_rent_rates_one_slot(lp.account);
    assert_eq!(rs, 0);
    rates.push(rl);
    for i in 17..19u32 {
        let ps: Vec<Pubkey> = longs.iter().map(|t| t.1).collect();
        env.sweep(&ps);
        let t = env.trader_n(i, 100 * USD);
        env.trade_cpi(&t.0, t.1, &lp, 10 * Q).expect("small long");
        longs.push(t);
        rates.push(env.charged_rent_rates_one_slot(lp.account).0);
    }
    let ps: Vec<Pubkey> = longs.iter().map(|t| t.1).collect();
    env.sweep(&ps);
    let whale = env.trader_n(99, 2_000_000 * USD);
    env.trade_cpi(&whale.0, whale.1, &lp, 5_000_000 * Q).expect("$5M whale takes the last slot");
    assert_eq!(env.pos_counts().0, 20);
    rates.push(env.charged_rent_rates_one_slot(lp.account).0);
    let mut ps: Vec<Pubkey> = longs.iter().map(|t| t.1).collect();
    ps.push(whale.1);
    env.sweep(&ps);
    eprintln!("R572 cap 20: rates at 17,18,19,20 = {rates:?} e9/slot (rent_max {RENT_MAX})");
    assert_eq!(rates, vec![0, 3, 11, RENT_MAX as u64], "quadratic ramp from the knee to rent_max");
    let more = env.trader_n(500, 100 * USD);
    let r = env.trade_cpi(&more.0, more.1, &lp, 10 * Q);
    assert_err(&r, &code(PercolatorError::PriceBandPositionCap), "the side is full");
    // The whale pays rent_max on $5M for 10 slots, exactly, with no overflow.
    env.crank_current(whale.1);
    let cap0 = env.portfolio_state(whale.1).capital;
    for _ in 0..10 {
        env.warp(1);
        env.push(PRICE);
        env.crank_current(lp.account);
    }
    env.crank_current(whale.1);
    let paid = cap0 - env.portfolio_state(whale.1).capital;
    let want = 5_000_000u128 * Q as u128 * PRICE as u128 * RENT_MAX as u128 * 10 / percolator::band_rent::RENT_INDEX_DEN;
    eprintln!("R572 $5M whale at a full side: {paid} atoms per 10 slots (want {want})");
    assert!(paid >= want && paid <= want + 1, "whale charged rent_max: {paid} vs {want}");
    env.assert_conservation();
}

/// prog#572 no regression: at or below the knee the charged rate is EXACTLY today's utilisation
/// rent (`rent_rate_e9` on users OI vs the N_cap snapshot), with a crowd above the 50% kink.
/// Passes on base and on the fix (the fix adds nothing at 17/20 = 85%); above the knee a larger
/// utilisation rate still wins (`max`, not a sum).
#[test]
fn r572_below_the_knee_rent_is_exactly_the_utilisation_rent() {
    use percolator_prog::growth_v19::{rent_occupancy_rate_e9, rent_rate_e9};
    let mut env = Env::new(band_cfg());
    env.auth_mark();
    let lp = env.lp(1_000 * USD);
    // 17 longs, 800 units in all (u = 80% of the $1,000 LP's N_cap at lambda 1x).
    let mut n = 0u32;
    let mut longs3: Vec<Pubkey> = Vec::new();
    for _ in 0..16 {
        let t = env.trader_n(n, 1_000 * USD);
        env.trade_cpi(&t.0, t.1, &lp, 10 * Q).expect("long");
        longs3.push(t.1);
        n += 1;
    }
    let big = env.trader_n(n, 1_000 * USD);
    env.trade_cpi(&big.0, big.1, &lp, 640 * Q).expect("long");
    longs3.push(big.1);
    n += 1;
    env.poke_engine_config(|c| c.band_max_positions_per_side = percolator::V16PodU64::new(20));
    assert_eq!(env.pos_counts().0, 17);
    let util_rate = |env: &Env| {
        let g = env.growth();
        let a = env.engine_asset();
        // users OI long = OI minus the LP's own long (the LP is short here: all of it).
        rent_rate_e9(a.oi_eff_long_q, g.rent_n_cap_q as u128, g.rent_kink_bps, RENT_MAX as u64).unwrap()
    };
    let want = util_rate(&env);
    assert!(want > 0, "the crowd is above the kink");
    let (rl, _) = env.charged_rent_rates_one_slot(lp.account);
    eprintln!("R572 17/20 (85%): charged {rl}, utilisation rent {want}");
    assert_eq!(rl, want, "at the knee: exactly the utilisation rent");
    let mut ps = longs3.clone();
    ps.push(lp.account);
    env.sweep(&ps);
    // 18/20 = 90%: occupancy ramp 3 < utilisation rent: the larger one is charged, not a sum.
    let t = env.trader_n(n, 1_000 * USD);
    env.trade_cpi(&t.0, t.1, &lp, 10 * Q).expect("long");
    let want = util_rate(&env);
    let occ = rent_occupancy_rate_e9(18, 20, RENT_MAX as u64);
    assert!(want > occ);
    let (rl, _) = env.charged_rent_rates_one_slot(lp.account);
    assert_eq!(rl, want, "max(util, occupancy), never the sum");
    env.assert_conservation();
}

/// prog#572 pure shape, exhaustive over the engine's domain (cap 1..=256, every count up to cap +
/// 40) and a spread of ceilings: 0 at/below the knee, never above max, monotone, max at a full
/// side, and no single leg moves the rate by more than `2 * max / (cap * 15%) + 1`. Plus the
/// out-of-domain extremes (u64::MAX everywhere): no panic, bounded.
#[test]
fn r572_occupancy_rate_shape_exhaustive_and_extremes() {
    use percolator_prog::growth_v19::{
        rent_occupancy_rate_e9 as occ, rent_rate_e9_fail_closed, rent_side_rate_e9, RENT_OCC_KNEE_BPS,
    };
    let k = RENT_OCC_KNEE_BPS as u128;
    for cap in 1..=256u64 {
        for max in [0u64, 1, 10, 23, 100, 9_999, 10_000] {
            let mut prev = 0u64;
            for c in 0..=cap + 40 {
                let r = occ(c, cap, max);
                assert!(r <= max);
                assert!(r >= prev, "monotone: cap {cap} max {max} count {c}");
                if (c.min(cap) as u128) * 10_000 <= k * cap as u128 {
                    assert_eq!(r, 0, "zero at/below the knee");
                }
                if c >= cap {
                    assert_eq!(r, max, "max at a full side");
                }
                // step bound: (r - prev - 1) * cap * (1e4 - k) <= 2 * max * 1e4
                if c > 0 && r > prev + 1 {
                    assert!(
                        ((r - prev - 1) as u128) * cap as u128 * (10_000 - k) <= 2 * max as u128 * 10_000,
                        "cliff: cap {cap} max {max} count {c}: {prev} -> {r}"
                    );
                }
                prev = r;
            }
        }
    }
    // Real cap: the largest single-leg step at rent_max 10_000 is 514 (5.1%), at 100 it is 5.
    let worst = |max: u64| (0..256u64).map(|c| occ(c + 1, 256, max) - occ(c, 256, max)).max().unwrap();
    assert_eq!(worst(100), 5);
    assert_eq!(worst(10_000), 514);
    // Extremes: no panic, bounded, fail closed (never 0 past the knee).
    for (c, cap, max) in [
        (u64::MAX, u64::MAX, u64::MAX),
        (u64::MAX, 1, u64::MAX),
        (u64::MAX - 1, u64::MAX, u64::MAX),
        (u64::MAX, u64::MAX, 1),
        (0, u64::MAX, u64::MAX),
        (u64::MAX, 0, u64::MAX),
    ] {
        let r = occ(c, cap, max);
        assert!(r <= max);
        if cap != 0 && c >= cap {
            assert_eq!(r, max);
        }
    }
    assert_eq!(occ(u64::MAX, 0, 23), 0, "cap 0 = band off: no occupancy term");
    // rent_side_rate_e9 = today's rate whenever the occupancy term is 0.
    for (u, n, kink, max) in [(800u128, 1_000u128, 5_000u16, 23u64), (0, 1, 0, 23), (u128::MAX, 1, 0, 10_000), (5, 0, 5_000, 23)] {
        assert_eq!(rent_side_rate_e9(u, n, kink, max, 217, 256), rent_rate_e9_fail_closed(u, n, kink, max));
        assert_eq!(rent_side_rate_e9(u, n, kink, max, 256, 0), rent_rate_e9_fail_closed(u, n, kink, max));
        assert_eq!(rent_side_rate_e9(u, n, kink, max, 256, 256), max, "full side: max");
    }
}

impl Env {
    /// Clear the asset's vault-LP binding (the record a market has before tag 94 binds a vault).
    fn unbind_vault_lp(&mut self) {
        let mut mk = self.svm.get_account(&self.market).unwrap();
        let r = state::asset_growth_range(&mk.data, 0).unwrap();
        let slot0 = r.start - percolator_prog::constants::ASSET_GROWTH_OFF;
        state::asset_vault_lp_to_wrapper_bytes(
            &mut mk.data[slot0..slot0 + percolator_prog::constants::ASSET_ORACLE_WRAPPER_LEN],
            &state::AssetVaultLpV18::default(),
        )
        .unwrap();
        self.svm.set_account(self.market, mk).unwrap();
    }
}

/// prog#572 no bound vault LP: rent has no destination, so a FULL side (20/20 after a cap poke)
/// pays no occupancy rent either; nothing is booked as unrouted rent and insurance is not
/// credited by rent. Same gate as utilisation rent (`rent_rates_view` returns (0, 0) before
/// either term without a bound vault LP).
/// No-regression test (passes on base by design); negative control = mutant that charges the
/// occupancy term before the bound-LP gate (fails: rate 23 at 20/20).
#[test]
fn r572_no_bound_vault_lp_no_occupancy_rent() {
    let mut env = Env::new(band_cfg());
    env.auth_mark();
    let lp = env.lp(20_000_000 * USD);
    let mut longs = Vec::new();
    for i in 0..20u32 {
        if i == 17 {
            env.poke_engine_config(|c| c.band_max_positions_per_side = percolator::V16PodU64::new(20));
        }
        let t = env.trader_n(i, 100 * USD);
        env.trade_cpi(&t.0, t.1, &lp, 10 * Q).expect("small long");
        longs.push(t.1);
    }
    assert_eq!(env.pos_counts().0, 20, "the long side is full");
    env.unbind_vault_lp();
    let ins0 = env.engine_header().2;
    let unrouted0 = env.engine_asset().rent_unrouted_atoms;
    let (rl, rs) = env.charged_rent_rates_one_slot(lp.account);
    eprintln!("R572 no bound vault LP, 20/20: charged {rl}/{rs}");
    assert_eq!((rl, rs), (0, 0), "no bound vault LP: no rent, occupancy included");
    for _ in 0..10 {
        env.warp(1);
        env.push(PRICE);
        env.crank_current(lp.account);
    }
    longs.push(lp.account);
    env.sweep(&longs);
    assert_eq!(env.engine_asset().rent_unrouted_atoms, unrouted0, "no unrouted rent booked");
    assert_eq!(env.engine_header().2, ins0, "insurance not credited by rent");
    env.assert_conservation();
}

/// prog#572 band-off market: a rent-only market (band_bps 0) carries cap 0 (the engine refuses
/// to load a band-off config with a nonzero `band_max_positions_per_side`, `V16Config` shape
/// rules), so there is no occupancy term: 230 longs (90% of the band markets' 256) pay exactly
/// today's utilisation rent (0 with a $20M LP). No-regression test (passes on base by design);
/// negative control = mutant reading the engine constant 256 instead of the market's cap
/// (fails: 230/256 is past the knee).
#[test]
fn r572_band_off_market_rent_unchanged() {
    let mut c = band_cfg();
    c.phase4 = Some(phase4(0, RENT_MAX));
    c.r_gap = 400;
    let mut env = Env::new(c);
    env.auth_mark();
    let lp = env.lp(20_000_000 * USD);
    assert_eq!(env.engine_header().6, RENT_MAX as u64, "rent on");
    let data = env.svm.get_account(&env.market).unwrap().data;
    let (_, group) = state::read_market(&data).unwrap();
    assert_eq!((group.config.band_bps, group.config.band_max_positions_per_side), (0, 0), "band off, cap 0");
    let mut longs = Vec::new();
    for i in 0..230u32 {
        let t = env.trader_n(i, 100 * USD);
        env.trade_cpi(&t.0, t.1, &lp, 10 * Q).expect("small long");
        longs.push(t.1);
    }
    assert_eq!(env.pos_counts().0, 230);
    assert!(env.growth().rent_n_cap_q > 0, "rent is live: N_cap measured, vault LP bound");
    let (rl, rs) = env.charged_rent_rates_one_slot(lp.account);
    eprintln!("R572 band-off rent market, 230 longs: charged {rl}/{rs}");
    assert_eq!((rl, rs), (0, 0), "band off: utilisation rent only (0 here)");
    env.assert_conservation();
}

/// prog#572 gaming (task item 2): a dust griefer (or the vault LP's own controller) fills a side
/// past the knee with minimum legs, holds, then exits. Pinned here:
/// * the rate is bounded by `rent_max`, and once the griefer has left an accrual charges 0 again;
/// * the rent paid (honest + griefer) lands in the vault LP's CAPITAL through tag 106 and the
///   insurance fund falls by exactly the routed amount (no insurance surplus is kept);
/// * ACCEPTED (Khubair 2026-11-02, "bigger positions pay more"; was r572 FINDING-1): rent is per
///   NOTIONAL while the scarce resource is the SLOT, so 5 legs of $10 can move $150k of honest
///   longs from 0 to `rent_max`, and the dust pays the same RATE on its $50 only. This test records
///   that behaviour and asserts its BOUND: every leg, honest or dust, pays the same per-notional
///   rate, never above `rent_max` per slot, and all of it lands in the vault LP's capital;
/// * FINDING-2 (back-dating, pre-existing mechanism shared with utilisation rent): while an
///   asset's interval is zero-move (flat price, no funding, rent 0) a trade does not catch the
///   asset up (`zero_move_funding_path_for_profile_view` returns None), so the griefer can push
///   the count past the knee on a LAGGING asset; the next accrual then charges the whole lagged
///   gap at the new rate, including slots before the griefer arrived. Bounded by the lag (the
///   keeper's crank cadence) times the rate; a further risk-increasing trade is refused until the
///   gap is accrued. Utilisation rent has the same exposure for OI crossing the kink.
#[test]
fn r572_dust_legs_accepted_rent_bounded_by_rent_max_lands_in_lp_capital_lag_pinned() {
    let mut env = Env::new(band_cfg());
    env.auth_mark();
    let lp = env.lp(20_000_000 * USD);
    let mut victims = Vec::new();
    // cap 20 (poked below): the knee is 17 (85%); 15 honest longs = 75%.
    for i in 0..15u32 {
        let t = env.trader_n(i, 5_000 * USD);
        env.trade_cpi(&t.0, t.1, &lp, 10_000 * Q).expect("honest $10k long");
        victims.push(t);
    }
    env.poke_engine_config(|c| c.band_max_positions_per_side = percolator::V16PodU64::new(20));
    assert_eq!(env.pos_counts().0, 15);
    let vps: Vec<Pubkey> = victims.iter().map(|t| t.1).collect();
    let (rl, _) = env.charged_rent_rates_one_slot(lp.account);
    assert_eq!(rl, 0, "75%: no rent");
    let mut pre = vps.clone();
    pre.push(lp.account);
    env.sweep(&pre);
    let vcap0: Vec<u128> = vps.iter().map(|p| env.portfolio_state(*p).capital).collect();
    let dust_q = BAND_MIN_LEG as i128 / 1_000_000 * Q; // $10, the market minimum

    // FINDING-2: 10 slots pass with no accrual (rate 0: nothing to settle), then 3 dust legs take
    // the side from 15 to 18 (past the knee) WITHOUT the asset catching up.
    let idx_pre = env.engine_asset().rent_index_long_num;
    let lag_from = env.engine_asset().slot_last;
    const LAG: u64 = 10;
    env.warp(LAG);
    env.push(PRICE);
    let mut dust = Vec::new();
    for i in 0..3u32 {
        let t = env.trader_n(1_000 + i, 100 * USD);
        env.trade_cpi(&t.0, t.1, &lp, dust_q).expect("griefer $10 long on a lagging zero-rate asset");
        dust.push(t);
    }
    assert_eq!(env.pos_counts().0, 18);
    assert_eq!(env.engine_asset().slot_last, lag_from, "the asset did not catch up");
    let t4 = env.trader_n(1_003, 100 * USD);
    let r = env.trade_cpi(&t4.0, t4.1, &lp, dust_q);
    assert!(r.is_err(), "past the knee the rate is nonzero: a further increase needs the gap accrued first");
    let occ18 = percolator_prog::growth_v19::rent_occupancy_rate_e9(18, 20, RENT_MAX as u64);
    assert_eq!(occ18, 3);
    for _ in 0..4 {
        env.crank_current(lp.account);
    }
    assert_eq!(env.engine_asset().slot_last, env.slot, "gap accrued");
    let gap = env.slot - lag_from;
    let d_gap = env.engine_asset().rent_index_long_num - idx_pre;
    eprintln!("R572 FINDING-2: {gap} lagged slots accrued after the griefer crossed the knee: dR = {d_gap} = price x {} x {gap}", d_gap / PRICE as u128 / gap as u128);
    assert_eq!(d_gap, PRICE as u128 * occ18 as u128 * gap as u128, "FINDING-2: the whole gap is charged at the post-entry rate");

    // Fill to 20/20 and hold 50 slots at rent_max.
    let mut all = vps.clone();
    all.extend(dust.iter().map(|t| t.1));
    all.push(lp.account);
    env.sweep(&all);
    env.trade_cpi(&t4.0, t4.1, &lp, dust_q).expect("griefer $10 long");
    dust.push(t4);
    let t5 = env.trader_n(1_004, 100 * USD);
    env.trade_cpi(&t5.0, t5.1, &lp, dust_q).expect("griefer $10 long");
    dust.push(t5);
    assert_eq!(env.pos_counts().0, 20, "full");
    let dps: Vec<Pubkey> = dust.iter().map(|t| t.1).collect();
    let mut all = vps.clone();
    all.extend(dps.iter().copied());
    all.push(lp.account);
    env.sweep(&all);
    let dcap0: Vec<u128> = dps.iter().map(|p| env.portfolio_state(*p).capital).collect();
    let vcap_h: Vec<u128> = vps.iter().map(|p| env.portfolio_state(*p).capital).collect();
    let unrouted_h0 = env.engine_asset().rent_unrouted_atoms;
    const H: u128 = 50;
    let idx0 = env.engine_asset().rent_index_long_num;
    for _ in 0..H {
        env.warp(1);
        env.push(PRICE);
        env.crank_current(lp.account);
    }
    assert_eq!(env.engine_asset().rent_index_long_num - idx0, PRICE as u128 * RENT_MAX as u128 * H, "rent_max while held, never more");
    env.sweep(&all);
    let g_paid: u128 = dps.iter().zip(&dcap0).map(|(p, c0)| c0 - env.portfolio_state(*p).capital).sum();
    let v_hold: u128 = vps.iter().zip(&vcap_h).map(|(p, c0)| c0 - env.portfolio_state(*p).capital).sum();
    // Route (before any TradeCpi with the LP, which routes too): tag 106 moves every unrouted
    // atom to the vault LP's capital, out of insurance.
    let unrouted = env.engine_asset().rent_unrouted_atoms;
    eprintln!("R572 hold: honest paid {v_hold}, griefer paid {g_paid}, unrouted {unrouted_h0} -> {unrouted}");
    assert!(unrouted - unrouted_h0 >= v_hold + g_paid, "every atom of the hold's rent is the LP's claim");
    let ins0 = env.engine_header().2;
    let lp_cap0 = env.portfolio_state(lp.account).capital;
    env.settle_rent(vps[0], lp.account).expect("tag 106");
    let lp_gain = env.portfolio_state(lp.account).capital - lp_cap0;
    eprintln!("R572 route: unrouted {unrouted} -> vault LP capital +{lp_gain}, insurance -{}", ins0 - env.engine_header().2);
    assert_eq!(lp_gain, unrouted, "the vault LP's capital receives exactly the unrouted rent");
    assert_eq!(ins0 - env.engine_header().2, unrouted, "insurance falls by exactly the routed rent: no surplus kept");
    assert_eq!(env.engine_asset().rent_unrouted_atoms, 0);
    for t in &dust {
        env.trade_cpi(&t.0, t.1, &lp, -dust_q).expect("griefer exits");
    }
    assert_eq!(env.pos_counts().0, 15, "griefer gone");
    // After the exit an accrual charges 0 (the count is back at 15/20).
    let idx_exit = env.engine_asset().rent_index_long_num;
    env.warp(LAG);
    env.push(PRICE);
    env.crank_current(lp.account);
    assert_eq!(env.engine_asset().rent_index_long_num, idx_exit, "no rent after the griefer left");
    env.sweep(&pre);
    let v_paid: u128 = vps.iter().zip(&vcap0).map(|(p, c0)| c0 - env.portfolio_state(*p).capital).sum();
    let den = percolator::band_rent::RENT_INDEX_DEN;
    let notional = 15 * 10_000 * Q as u128 * PRICE as u128;
    let want_v = (notional * occ18 as u128 * gap as u128 + notional * RENT_MAX as u128 * H) / den;
    // Recorded (accepted design, not asserted as a property): the dust pays ~1/3,000 of what the
    // honest side pays, because it holds ~1/3,000 of the notional.
    eprintln!("R572 ACCEPTED (per-notional): 5 x $10 dust legs, {H} slots full: honest longs paid {v_paid} (~{want_v}) atoms, dust paid {g_paid} over the hold (ratio ~{})", v_paid / g_paid.max(1));
    // The bound: never more than rent_max per slot of notional over the whole span (gap + hold),
    // to within one atom of flooring per leg per settle.
    let span = gap as u128 + H;
    let v_bound = notional * RENT_MAX as u128 * span / den + 15 * 4;
    assert!(v_paid <= v_bound, "honest longs never pay above rent_max x notional x slots: {v_paid} > {v_bound}");
    assert!(v_paid + 30 >= want_v && v_paid <= want_v + 30, "honest longs paid exactly the published rate (gap at 3, hold at rent_max): {v_paid} vs {want_v}");
    // Same per-notional rate for the dust over the hold: rent_max x its notional x H (each of the
    // 5 legs loses < 1 atom to flooring per settle).
    let g_notional = 5 * dust_q as u128 * PRICE as u128;
    let want_g = g_notional * RENT_MAX as u128 * H / den;
    assert!(g_paid <= want_g + 5 && g_paid + 10 >= want_g, "dust pays the same per-notional rate: {g_paid} vs {want_g}");

    env.assert_conservation();
}

// ===========================================================================
// att647 NEW-1 (round 1 of the attack on PR #647, per-notional head 249c2995): occupancy rent past
// the knee made every accrual a rent-index move, which (engine a100d54d) restaled every stored leg,
// and the asset-level LossStale gate (121) then refused every risk-increasing trade on BOTH sides
// until each leg was re-touched IN THE SAME SLOT. 218/256 min legs on one side were enough.
// Engine #303 (pin 2f05df8c): a rent-only index move no longer starts a K/F cohort.
// Safety property asserted: at 218/256 (occupancy rent > 0) an honest entrant opens on either side
// one slot after a keeper sweep, and also with NO sweep since the knee was crossed.
// Ported from att/647 (`att647_occupancy_past_knee_does_not_lock_out_opens`, d171fb0d), with the
// occupancy rate asserted nonzero so the test cannot pass vacuously.
// ===========================================================================
#[test]
fn r572_att647_new1_occupancy_past_knee_does_not_lock_out_opens() {
    let mut env = Env::new(band_cfg());
    env.auth_mark();
    let lp = env.lp(20_000_000 * USD);
    let side_cap = percolator::band_rent::BAND_MAX_POSITIONS_PER_SIDE;
    assert_eq!(side_cap, 256);
    let dust_q = BAND_MIN_LEG as i128 / 1_000_000 * Q; // $10, the market minimum
    let mut legs: Vec<Pubkey> = Vec::new();
    for i in 0..218u32 {
        let t = env.trader_n(20_000 + i, 50 * USD);
        env.trade_cpi(&t.0, t.1, &lp, dust_q).expect("$10 long");
        legs.push(t.1);
    }
    legs.push(lp.account);
    assert_eq!(env.pos_counts().0, 218);
    let (rl, rs) = env.charged_rent_rates_one_slot(lp.account);
    eprintln!("R572/ATT647 218/256: charged rent {rl}/{rs} e9/slot");
    assert!(rl >= 1, "218/256 is past the knee: the long side pays occupancy rent ({rl})");
    assert_eq!(rl, percolator_prog::growth_v19::rent_occupancy_rate_e9(218, 256, RENT_MAX as u64));
    // (a) The keeper did its job: full sweep, one slot passes, honest opens on both sides.
    env.sweep(&legs);
    env.warp(1);
    env.push(PRICE);
    let h2 = env.trader_n(30_001, 10_000 * USD);
    let r_short = env.trade_cpi(&h2.0, h2.1, &lp, -100 * Q);
    eprintln!("R572/ATT647 218/256: honest SHORT one slot after a sweep: {r_short:?}");
    let h3 = env.trader_n(30_002, 10_000 * USD);
    let r_long = env.trade_cpi(&h3.0, h3.1, &lp, 100 * Q);
    eprintln!("R572/ATT647 218/256: honest LONG same slot: {r_long:?}");
    assert!(r_short.is_ok(), "LOCK-OUT: honest short refused at 218/256 one slot after a sweep: {r_short:?}");
    assert!(r_long.is_ok(), "LOCK-OUT: honest long refused at 218/256: {r_long:?}");
    // (b) No sweep at all for 5 slots (rent index moving every crank): one LP crank, then opens.
    for _ in 0..5 {
        env.warp(1);
        env.push(PRICE);
        env.crank_current(lp.account);
    }
    let a = env.engine_asset();
    eprintln!("R572/ATT647 no sweep: stale long/short = {}/{}", a.stale_account_count_long, a.stale_account_count_short);
    assert_eq!((a.stale_account_count_long, a.stale_account_count_short), (0, 0), "rent-only moves restale nobody");
    let h4 = env.trader_n(30_003, 10_000 * USD);
    env.trade_cpi(&h4.0, h4.1, &lp, -100 * Q).expect("honest short with no sweep since the knee");
    let h5 = env.trader_n(30_004, 10_000 * USD);
    env.trade_cpi(&h5.0, h5.1, &lp, 100 * Q).expect("honest long with no sweep since the knee");
    env.assert_conservation();
}

// ===========================================================================
// att647 R2-1 (round 2 of the attack on PR #647; per-slot head cc7424b6): the per-slot design wrote
// a TAGGED occupancy checkpoint (bit 63) into `last_fee_slot`, and the engine's
// `close_resolved_account_not_atomic` -> `sync_account_fee_to_slot_not_atomic(resolved_slot)` then
// returned Stale (19) forever: no band-market portfolio with a leg could close after resolution.
// The per-notional design (this PR) writes nothing to `last_fee_slot`: occupancy is a term of the
// engine rent rate, charged through the rent index like utilisation rent, so the word only ever
// holds a real slot (engine-maintained). Regression asserted for band legs that HAVE paid occupancy
// rent: every portfolio's `last_fee_slot` is an untagged slot <= now while Live, and after
// resolution a trader with a leg, a flat trader and a cranked trader all CloseResolved; the
// resolved crank is never refused Stale. (Original test by att647, branch att/647r2 78b4613b.)
// ===========================================================================
#[test]
fn r572_att647r2_resolved_close_with_tagged_occupancy_checkpoint() {
    let mut env = Env::new(band_cfg());
    env.auth_mark();
    let lp = env.lp(20_000_000 * USD);
    let mut legs = Vec::new();
    // 18 longs, then cap 20 (poked): 90% > the 85% knee, occupancy rent 3 e9/slot.
    for i in 0..16u32 {
        let t = env.trader_n(40_100 + i, 1_000 * USD);
        env.trade_cpi(&t.0, t.1, &lp, 10 * Q).expect("long");
        legs.push(t.1);
    }
    // The two traders under test hold $10k each so the occupancy rent is visible in atoms.
    let t = env.trader_n(40_000, 5_000 * USD);
    env.trade_cpi(&t.0, t.1, &lp, 10_000 * Q).expect("long");
    let t2 = env.trader_n(40_002, 5_000 * USD);
    env.trade_cpi(&t2.0, t2.1, &lp, 10_000 * Q).expect("second long");
    legs.push(t.1);
    legs.push(t2.1);
    // A flat trader too (opened, then closed by trade).
    let f = env.trader_n(40_001, 1_000 * USD);
    env.trade_cpi(&f.0, f.1, &lp, 10 * Q).expect("long");
    env.trade_cpi(&f.0, f.1, &lp, -10 * Q).expect("close");
    env.poke_engine_config(|c| c.band_max_positions_per_side = percolator::V16PodU64::new(20));
    assert_eq!(env.pos_counts().0, 18);
    // Design checks are recorded here and asserted AFTER the resolved closes, so a build that
    // charges occupancy some other way (the per-slot head cc7424b6, the NC) reaches the closes.
    let (rl, _) = env.charged_rent_rates_one_slot(lp.account);
    let cap0 = env.portfolio_state(t.1).capital;
    for _ in 0..20 {
        env.warp(1);
        env.push(PRICE);
        env.crank_current(lp.account);
    }
    let mut all = legs.clone();
    all.push(lp.account);
    all.push(f.1);
    env.sweep(&all);
    assert!(env.portfolio_state(t.1).capital < cap0, "the trader paid occupancy rent");
    let live_slot = env.slot;
    let words: Vec<u64> = all.iter().map(|p| env.portfolio_state(*p).last_fee_slot).collect();
    eprintln!("R572/ATT647R2 last_fee_slot words while Live (slot {live_slot}): {words:x?}");
    // Resolve: the market admin resolves (tag 19) at the current slot.
    env.warp(1);
    env.push(PRICE);
    env.crank_current(lp.account);
    let m = env.market;
    let data = env.svm.get_account(&m).unwrap().data;
    let authority_epoch = state::read_asset_control_sequences(&data, 0).unwrap().authority_epoch;
    let asset_generation_frontier = state::read_market_asset_generation_frontier(&data).unwrap();
    let admin = env.admin.insecure_clone();
    env.send(
        ProgInstruction::ResolveMarket { asset_generation_frontier, authority_epoch },
        vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(m, false)],
        &[&admin],
    )
    .expect("resolved");
    env.warp(2_000_000);
    let close = |env: &mut Env, owner: &Keypair, p: Pubkey| -> Result<u64, String> {
        let dest = env.key();
        let mint = env.mint;
        env.svm
            .set_account(
                dest,
                Account { lamports: 1_000_000_000, data: make_token_data(mint, owner.pubkey(), 0), owner: spl_token::ID, executable: false, rent_epoch: 0 },
            )
            .unwrap();
        let (m, v) = (env.market, env.vault);
        let authority = Pubkey::find_program_address(&[b"vault", m.as_ref()], &env.program_id).0;
        let reg = Pubkey::find_program_address(&[b"nft_registry", m.as_ref()], &env.program_id).0;
        let o = owner.insecure_clone();
        env.send(
            ProgInstruction::CloseResolved { fee_rate_per_slot: 0 },
            vec![
                AccountMeta::new_readonly(o.pubkey(), true),
                AccountMeta::new(m, false),
                AccountMeta::new(p, false),
                AccountMeta::new(dest, false),
                AccountMeta::new(v, false),
                AccountMeta::new_readonly(authority, false),
                AccountMeta::new_readonly(spl_token::ID, false),
                AccountMeta::new_readonly(reg, false),
            ],
            &[&o],
        )
    };
    let short = |r: &Result<u64, String>| match r { Ok(c) => format!("Ok({c})"), Err(e) => { let i = e.find("err:").unwrap_or(0); e[i..].chars().take(70).collect() } };
    let rf = close(&mut env, &f.0, f.1);
    eprintln!("R572/ATT647R2 CloseResolved flat trader: {}", short(&rf));
    assert!(rf.is_ok(), "flat trader closes: {}", short(&rf));
    let mut rt = Err(String::new());
    for i in 0..4 {
        rt = close(&mut env, &t.0, t.1);
        eprintln!("R572/ATT647R2 CloseResolved trader with a leg, attempt {i}: {}", short(&rt));
        if rt.is_ok() && env.svm.get_account(&t.1).map(|a| a.data.is_empty() || a.lamports == 0).unwrap_or(true) {
            break;
        }
    }
    assert!(rt.is_ok(), "STUCK: a band-market trader with a leg cannot CloseResolved: {}", short(&rt));
    // The resolved auto-crank also runs `close_resolved_account_not_atomic`: never refused Stale.
    let (payer, slot) = (env.payer.pubkey(), env.slot);
    let rc = env.send(
        ProgInstruction::PermissionlessCrank { now_slot: slot, observations: vec![] },
        vec![AccountMeta::new(payer, true), AccountMeta::new(m, false), AccountMeta::new(t2.1, false)],
        &[],
    );
    eprintln!("R572/ATT647R2 resolved crank of a second trader with a leg: {}", short(&rc));
    if let Err(e) = &rc {
        assert!(!e.contains(&code(PercolatorError::EngineStale)), "resolved crank refused Stale: {e}");
    }
    let r2 = close(&mut env, &t2.0, t2.1);
    eprintln!("R572/ATT647R2 CloseResolved second trader: {}", short(&r2));
    assert!(r2.is_ok(), "second trader closes: {}", short(&r2));
    // Design (per-notional): the rent was the occupancy term on the engine index, and no
    // wrapper word was written into `last_fee_slot` (only real slots, engine-maintained).
    assert_eq!(rl, percolator_prog::growth_v19::rent_occupancy_rate_e9(18, 20, RENT_MAX as u64));
    assert!(rl >= 1, "occupancy rent was live");
    for w in &words {
        assert_eq!(w >> 63, 0, "no tagged checkpoint: {w:#x}");
        assert!(*w <= live_slot, "last_fee_slot is a real slot <= now: {w} > {live_slot}");
    }
}

// ── flipfix round 2 (PR #857): the lev-guard size cap counts an LP flip as growth ───────────

/// A month-old guarded market whose LP is short $300 (trader `t` long $300, opened with no
/// floor binding), then a permissionless mint proof: `mint_auth` = a live mint authority (the
/// D12 floors bind: N_floor $200) or a clean mint (PROVEN only, no floor). The pin record and
/// the mint / vault token accounts are STATE-SET exactly as in
/// `lev_guard_permissionless_proofs_against_the_pin` (tag 123 needs real pool bytes); every
/// position change is a real TradeCpi.
fn flipfix_r2_flip_world(mint_auth: bool) -> (Env, Lp, (Keypair, Pubkey)) {
    use percolator_prog::{depth_src_v22 as ds, lev_guard_v22 as lg};
    let (mut env, lp) = lgt::world(lg::AGE_MONTH_SLOTS);
    let (mint, vault, quote_mint, quote_vault, pool) =
        (Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique());
    let mut md = vec![0u8; 82];
    if mint_auth {
        md[0] = 1;
        md[4..36].copy_from_slice(&[7u8; 32]);
    }
    md[44] = 6;
    md[45] = 1;
    env.svm.set_account(mint, solana_sdk::account::Account { lamports: 1_000_000_000, data: md, owner: spl_token::ID, executable: false, rent_epoch: 0 }).unwrap();
    let mut td = vec![0u8; 165];
    td[0..32].copy_from_slice(mint.as_ref());
    td[32..64].copy_from_slice(&[9u8; 32]);
    td[64..72].copy_from_slice(&1_000_000u64.to_le_bytes());
    td[108] = 1;
    env.svm.set_account(vault, solana_sdk::account::Account { lamports: 1_000_000_000, data: td, owner: spl_token::ID, executable: false, rent_epoch: 0 }).unwrap();
    let (src, bump) = state::derive_depth_source(&env.program_id, &env.market);
    let rec = ds::DepthSourceV22 {
        market: env.market.to_bytes(),
        amm_program: ds::PUMPSWAP_AMM_PROGRAM_ID.to_bytes(),
        pool: pool.to_bytes(),
        base_vault: vault.to_bytes(),
        quote_vault: quote_vault.to_bytes(),
        base_mint: mint.to_bytes(),
        quote_mint: quote_mint.to_bytes(),
        market_id: 1,
        set_slot: 1,
        asset_index: 0,
        base_decimals: 6,
        quote_decimals: 6,
        flags: ds::DEPTH_SRC_FLAG_ACTIVE,
        version: ds::DEPTH_SOURCE_VERSION,
        bump,
        amm_kind: ds::AMM_PUMPSWAP,
        _reserved: [0; 8],
    };
    let mut d = vec![0u8; state::depth_source_account_len()];
    state::write_depth_source(&mut d, &rec, true).unwrap();
    env.svm.set_account(src, solana_sdk::account::Account { lamports: 1_000_000_000, data: d, owner: env.program_id, executable: false, rent_epoch: 0 }).unwrap();
    // t opens long $300 BEFORE any proof (no floor binds): LP -$300
    let t = env.trader(1_000 * USD);
    lgt::tg(&mut env, &t, &lp, lgt::usd_q(300)).expect("t long $300 with no floor binding");
    assert_eq!(env.pos(lp.account), -lgt::usd_q(300), "LP short $300");
    let (mk, g, p) = (env.market, lgt::guard_key(&env), env.payer.pubkey());
    env.send(
        ProgInstruction::LevGuard { op: lg::OP_TIGHTEN, t0: 0, key: [0; 32], report: [0; 4] },
        vec![
            AccountMeta::new(p, true),
            AccountMeta::new_readonly(mk, false),
            AccountMeta::new(g, false),
            AccountMeta::new_readonly(src, false),
            AccountMeta::new_readonly(mint, false),
            AccountMeta::new_readonly(vault, false),
        ],
        &[],
    )
    .expect("permissionless mint proof");
    let want = if mint_auth { lg::GUARD_FLAG_PERM_PROVEN | lg::GUARD_FLAG_MINT_AUTH } else { lg::GUARD_FLAG_PERM_PROVEN };
    assert_eq!(lgt::guard(&env).flags, want);
    (env, lp, t)
}

/// flipfix round 2 (PR #857, `lev_trade_post`): with the N_floor ($200) binding, a taker open
/// that FLIPS the LP (-$300 -> +$300, and the thinner -$300 -> +$250) moves the LP's signed net
/// away from flat (from `lp_mid`) past N_floor and is refused "size". OLD (|after| > |before|
/// only) let it land because |+300| = |-300|. Controls: the same-side growth is refused (the
/// floor binds), a toward-flat open (-$300 -> -$200) lands, the opener's re-close and `t`'s own
/// close land, and the identical flip lands when the floor does not bind (clean mint).
#[test]
fn flipfix_r2_lev_guard_size_cap_refuses_an_lp_flip_past_n_floor() {
    let size_refused = |r: &Result<u64, String>| lgt::has(r, lgt::REFUSED) && r.as_ref().unwrap_err().contains("lev_guard_refused size");
    // ── floor binds (live mint authority) ──
    let (mut env, lp, t) = flipfix_r2_flip_world(true);
    let lp0 = env.pos(lp.account);
    // control (gate on): growing the LP's short past N_floor is refused "size" on both builds
    let t3 = env.trader(1_000 * USD);
    let r = lgt::tg(&mut env, &t3, &lp, lgt::usd_q(10));
    assert!(size_refused(&r), "same-side growth -$300 -> -$310 > N_floor: {r:?}");
    assert_eq!(env.pos(lp.account), lp0);
    // the regression: t2 short $600 flips the LP -$300 -> +$300 (> N_floor $200)
    let t2 = env.trader(1_000 * USD);
    let r = lgt::tg(&mut env, &t2, &lp, -lgt::usd_q(600));
    assert!(size_refused(&r), "LP flip -$300 -> +$300 past N_floor must be refused 'size': {r:?} (LP now {})", env.pos(lp.account));
    assert_eq!(env.pos(lp.account), lp0, "refused flip left the LP unchanged");
    // a thinner flip -$300 -> +$250 is refused the same way
    let r = lgt::tg(&mut env, &t2, &lp, -lgt::usd_q(550));
    assert!(size_refused(&r), "LP flip -$300 -> +$250 past N_floor must be refused 'size': {r:?} (LP now {})", env.pos(lp.account));
    assert_eq!(env.pos(lp.account), lp0);
    // control: toward flat (t2 short $100: LP -$300 -> -$200) lands under the floor
    lgt::tg(&mut env, &t2, &lp, -lgt::usd_q(100)).expect("toward-flat open lands under the floor");
    assert_eq!(env.pos(lp.account), -lgt::usd_q(200));
    // control: t2's close (taker reduce) and t's own close land under the floor
    lgt::tg(&mut env, &t2, &lp, lgt::usd_q(100)).expect("t2 close lands");
    assert_eq!(env.pos(t2.1), 0);
    assert_eq!(env.pos(lp.account), lp0);
    lgt::tg(&mut env, &t, &lp, -lgt::usd_q(300)).expect("t's own close lands under the floor");
    assert_eq!(env.pos(t.1), 0);
    assert_eq!(env.pos(lp.account), 0);
    env.assert_conservation();
    // ── floor does not bind (clean mint): the identical flip lands ──
    let (mut env, lp, _t) = flipfix_r2_flip_world(false);
    let t2 = env.trader(1_000 * USD);
    lgt::tg(&mut env, &t2, &lp, -lgt::usd_q(600)).expect("identical flip lands with no floor binding");
    assert_eq!(env.pos(lp.account), lgt::usd_q(300), "LP flipped to long $300");
    env.assert_conservation();
}

/// flipfix round 2 (PR #857, `lev_trade_post`): while a W1 round is LIVE, a taker open that
/// FLIPS the LP (-$100 -> +$100, and the smaller -$100 -> +$50) moves its signed net away from
/// flat (from `lp_mid`) and is refused "lp_stop_round". OLD (|after| > |before| only) let it
/// land. The live round is a guard STATE POKE exactly as in
/// `lev_guard_live_w1_round_blocks_lp_growing_opens_f3_f4`; every position change is a real
/// TradeCpi. Controls: same-side growth is refused (the round binds), a toward-flat open and a
/// close land during the round, and the identical flip lands with no round live.
#[test]
fn flipfix_r2_lev_guard_w1_round_refuses_an_lp_flip() {
    use percolator_prog::lev_guard_v22 as lg;
    let w1_refused = |r: &Result<u64, String>| lgt::has(r, lgt::REFUSED) && r.as_ref().unwrap_err().contains("lev_guard_refused lp_stop_round");
    // ── round live ──
    let (mut env, lp) = lgt::world(lg::AGE_MONTH_SLOTS);
    let long = env.trader(1_000 * USD);
    let short = env.trader(1_000 * USD);
    lgt::tg(&mut env, &long, &lp, lgt::usd_q(100)).expect("open long before any round");
    let lp0 = env.pos(lp.account);
    assert_eq!(lp0, -lgt::usd_q(100), "LP short $100");
    let now = env.slot;
    lgt::poke_guard(&mut env, |g| {
        g.round_active = 1;
        g.round_open_slot = now;
        g.round_keep_bps = 5_000;
        g.round_lp_long = 0;
    });
    env.warp(1);
    env.push(PRICE);
    assert!(lg::w1_round_live(1, now, env.slot));
    // control (gate on): growing the LP's short is refused on both builds
    let r = lgt::tg(&mut env, &long, &lp, lgt::usd_q(10));
    assert!(w1_refused(&r), "same-side growth during a live round: {r:?}");
    assert_eq!(env.pos(lp.account), lp0);
    // the regression: a short taker flips the LP -$100 -> +$100
    let r = lgt::tg(&mut env, &short, &lp, -lgt::usd_q(200));
    assert!(w1_refused(&r), "LP flip -$100 -> +$100 during a live round must be refused 'lp_stop_round': {r:?} (LP now {})", env.pos(lp.account));
    assert_eq!(env.pos(lp.account), lp0, "refused flip left the LP unchanged");
    // a smaller flip -$100 -> +$50 is refused the same way
    let r = lgt::tg(&mut env, &short, &lp, -lgt::usd_q(150));
    assert!(w1_refused(&r), "LP flip -$100 -> +$50 during a live round must be refused 'lp_stop_round': {r:?} (LP now {})", env.pos(lp.account));
    assert_eq!(env.pos(lp.account), lp0);
    // control: toward flat (short $30: LP -$100 -> -$70) lands during the round
    lgt::tg(&mut env, &short, &lp, -lgt::usd_q(30)).expect("toward-flat open lands during a round");
    assert_eq!(env.pos(lp.account), -lgt::usd_q(70));
    // control: a close (the long reduces $10: LP -$70 -> -$60) lands during the round
    lgt::tg(&mut env, &long, &lp, -lgt::usd_q(10)).expect("close lands during a round");
    assert_eq!(env.pos(lp.account), -lgt::usd_q(60));
    assert!(lg::w1_round_live(lgt::guard(&env).round_active, lgt::guard(&env).round_open_slot, env.slot), "round still live");
    env.assert_conservation();
    // ── no round live: the identical flip lands ──
    let (mut env, lp) = lgt::world(lg::AGE_MONTH_SLOTS);
    let long = env.trader(1_000 * USD);
    let short = env.trader(1_000 * USD);
    lgt::tg(&mut env, &long, &lp, lgt::usd_q(100)).expect("open long");
    env.warp(1);
    env.push(PRICE);
    assert_eq!(lgt::guard(&env).round_active, 0);
    lgt::tg(&mut env, &short, &lp, -lgt::usd_q(200)).expect("identical flip lands with no round live");
    assert_eq!(env.pos(lp.account), lgt::usd_q(100), "LP flipped to long $100");
    env.assert_conservation();
}
