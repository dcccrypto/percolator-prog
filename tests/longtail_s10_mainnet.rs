// Skip this integration-test binary when Kani builds the test suite.
#![cfg(not(kani))]
#![allow(dead_code)]
//! JOBGATE tests (bottom of this file) for the in-tx open gate; the LiteSVM harness above is copied from tests/j45_offband_depth_cap.rs.
//! Harness copied from tests/p3_vault_lp.rs (LiteSVM against the real wrapper + matcher BPF).
//! P3 vault-owned LP — LiteSVM black-box tests against the REAL wrapper BPF
//! (`target/deploy/percolator_prog.so`, built `cargo build-sbf --features devnet`) and the
//! REAL percolator-match BPF (`../percolator-match/target/deploy/percolator_match.so`).
//!
//! Design: `~/percolator-ops/ledger/p3-vault-owned-lp-2026-09-29.md`.
//!
//! Every test drives real instructions. Direct state pokes are used ONLY where no instruction
//! path exists, and each is marked `STATE POKE:` with the reason.

use litesvm::LiteSVM;
use percolator_prog::{
    error::PercolatorError,
    ix::{CrankObservationHint, Instruction as ProgInstruction},
    state::{
        self, derive_lp_backing_ledger, derive_lp_escrow, derive_lp_redemption,
        derive_lp_vault_mint, derive_lp_vault_registry, derive_vault_lp_state,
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

const DOMAIN: u16 = 0; // asset 0, long side
const MATCHER_CONTEXT_LEN: usize = 320;
/// = `constants::CANONICAL_VAULT_LP_MATCHER_PROGRAM` (devnet build; the test crate's lib is not
/// built with `devnet`, so the id is restated and checked against the program by tag 94 itself).
const CANONICAL_MATCHER: Pubkey = percolator_prog::constants::CANONICAL_VAULT_LP_MATCHER_PROGRAM;
const PRICE: u64 = 1_000_000; // $1.00 e6

#[allow(dead_code)]
pub fn cu_rec(data: &[u8], cu: u64) {
    if let Ok(path) = std::env::var("CU_LOG") {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
            let _ = f.write_all(format!("CUREC {} {}\n", data.first().copied().unwrap_or(255), cu).as_bytes());
        }
    }
}


// ---- deterministic mode (golden tests): seeded keys + a per-thread wrapper binary override ----
use std::cell::{Cell, RefCell};

thread_local! {
    static DET: Cell<Option<u64>> = const { Cell::new(None) };
    static SO_OVERRIDE: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
}

fn det_next() -> Option<u64> {
    DET.with(|c| {
        let n = c.get();
        if let Some(v) = n {
            c.set(Some(v + 1));
        }
        n
    })
}

fn fresh_kp() -> Keypair {
    match det_next() {
        Some(n) => {
            let mut seed = [0u8; 32];
            seed[..8].copy_from_slice(&n.to_le_bytes());
            seed[8] = 0x5a;
            solana_sdk::signer::keypair::keypair_from_seed(&seed).unwrap()
        }
        None => Keypair::new(),
    }
}

fn fresh_key() -> Pubkey {
    match det_next() {
        Some(n) => {
            let mut b = [0u8; 32];
            b[..8].copy_from_slice(&n.to_le_bytes());
            b[8] = 0xa5;
            Pubkey::new_from_array(b)
        }
        None => Pubkey::new_unique(),
    }
}

/// RAII: deterministic keys + wrapper binary `so` for every Env built on this thread while alive.
struct DetGuard;
impl DetGuard {
    fn new(so: &str) -> DetGuard {
        DET.with(|c| c.set(Some(1)));
        SO_OVERRIDE.with(|c| *c.borrow_mut() = Some(PathBuf::from(so)));
        DetGuard
    }
}
impl Drop for DetGuard {
    fn drop(&mut self) {
        DET.with(|c| c.set(None));
        SO_OVERRIDE.with(|c| *c.borrow_mut() = None);
    }
}

fn code(e: PercolatorError) -> String {
    format!("Custom({})", e as u32)
}

fn program_path() -> PathBuf {
    if let Some(p) = SO_OVERRIDE.with(|c| c.borrow().clone()) {
        return p;
    }
    // Negative controls: run the same test against another wrapper binary.
    // LT-3: LT3_SO picks the build under test (mainnet or devnet); P1_WRAPPER_SO as everywhere else.
    if let Some(p) = std::env::var_os("LT3_SO") {
        return PathBuf::from(p);
    }
    if let Some(p) = std::env::var_os("P1_WRAPPER_SO") {
        return PathBuf::from(p);
    }
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.push("target/deploy/percolator_prog.so");
    assert!(p.exists(), "wrapper BPF missing — cargo build-sbf --features devnet");
    p
}

fn matcher_program_path() -> PathBuf {
    if let Some(p) = std::env::var_os("SYNC_MATCHER_SO") {
        return PathBuf::from(p);
    }
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.pop();
    p.push("percolator-match/target/deploy/percolator_match.so");
    assert!(p.exists(), "matcher BPF missing at {p:?}");
    p
}

fn spl_token_program_path() -> PathBuf {
    let cargo_home = std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let mut h = PathBuf::from(std::env::var_os("HOME").expect("HOME"));
            h.push(".cargo");
            h
        });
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

fn make_mint_data() -> Vec<u8> {
    let mut d = vec![0u8; Mint::LEN];
    Mint::pack(
        Mint {
            mint_authority: COption::None,
            supply: 0,
            decimals: 6,
            is_initialized: true,
            freeze_authority: COption::None,
        },
        &mut d,
    )
    .unwrap();
    d
}

fn make_token_data(mint: Pubkey, owner: Pubkey, amount: u64) -> Vec<u8> {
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

#[derive(Clone, Copy)]
struct Params {
    mm_bps: u64,
    im_bps: u64,
    move_bps: u64,
    fee_bps: u64,
    /// Configured asset slots (F14-Q2 tests use 2).
    assets: u16,
    /// Maintenance fee per slot (0 = off).
    maint_fee: u128,
    /// growth-v19: engine funding cap (a single-slot growth market needs > 0).
    funding: u64,
    /// growth-v19: `Some((r_gap_bps, l_launch_x100))` => InitMarket carries the growth block.
    growth: Option<(u16, u16)>,
    /// Initial per-lot mark (e6). v2.2 Wave A: a growth market must open at >= 10^7 (the lot
    /// precision floor), so `growth_params` prices a LOT of 10 tokens at $10 (`GPRICE`).
    price: u64,
    /// `redemption_cooldown_slots` of the created vault. #569 / D22: a vault that is BOUND as the
    /// vault LP (tag 94) must carry >= `MIN_BOUND_VAULT_REDEMPTION_COOLDOWN_SLOTS`, so the
    /// default is that minimum and `earn_execute` warps past it.
    cooldown: u64,
    /// J45: `Some(d)` => BAND market (InitMarketV22, band d bps, no rent): clamp-enforced.
    band: Option<u16>,
    /// LT-3: carry the holding-rent block (off-band InitMarketV22).
    rent: bool,
}

impl Default for Params {
    fn default() -> Self {
        Params {
            mm_bps: 1_000,
            im_bps: 1_000,
            move_bps: 500,
            fee_bps: 0,
            assets: 1,
            maint_fee: 0,
            funding: 0,
            growth: None,
            price: PRICE,
            cooldown: percolator_prog::constants::MIN_BOUND_VAULT_REDEMPTION_COOLDOWN_SLOTS,
            band: None,
            rent: false,
        }
    }
}

struct Env {
    svm: LiteSVM,
    pid: Pubkey,
    payer: Keypair,
    admin: Keypair,
    market: Pubkey,
    mint: Pubkey,
    vault_token: Pubkey,
    vault_authority: Pubkey,
    registry: Pubkey,
    lp_mint: Pubkey,
    escrow: Pubkey,
    ledger: Pubkey,
    sibling: Pubkey,
    vault_lp: Pubkey,
    matcher: Pubkey,
    plen: usize,
    slot: u64,
    paid_in: u128,
    paid_out: u128,
    /// The market's initial per-lot mark (`Params::price`).
    price: u64,
    /// The created vault's `redemption_cooldown_slots`.
    cooldown: u64,
    last_cu: u64,
    /// golden tests: record every transaction (result, CU, account bytes)
    tracing: bool,
    trace: Vec<Step>,
    watch: Vec<Pubkey>,
    label: String,
}

struct Step {
    tag: u8,
    label: String,
    result: String,
    cu: u64,
    snap: Vec<(Pubkey, Vec<u8>)>,
}

#[allow(dead_code)]
struct Lp {
    portfolio: Pubkey,
    owner_key: Pubkey,
    ctx: Pubkey,
    delegate: Pubkey,
}

struct Depositor {
    kp: Keypair,
    source: Pubkey,
    lp_ata: Pubkey,
    dest: Pubkey,
    redemption: Pubkey,
}

struct Trader {
    kp: Keypair,
    portfolio: Pubkey,
}

impl Env {
    fn new(p: Params) -> Env {
        Self::new_with_matcher(p, matcher_program_path())
    }

    fn new_with_matcher(p: Params, matcher_so: PathBuf) -> Env {
        let mut svm = LiteSVM::new();
        let pid = percolator_prog::id();
        svm.add_program(pid, &std::fs::read(program_path()).unwrap());
        svm.add_program(spl_token::ID, &std::fs::read(spl_token_program_path()).unwrap());
        // P3 auto-pin: tag 94 accepts only the protocol's canonical matcher program id.
        let matcher = CANONICAL_MATCHER;
        svm.add_program(matcher, &std::fs::read(&matcher_so).unwrap());
        let payer = fresh_kp();
        let admin = fresh_kp();
        let market_kp = fresh_kp(); // D26: InitMarket requires the market account's signature
        let market = market_kp.pubkey();
        let mint = fresh_key();
        svm.airdrop(&payer.pubkey(), 1_000_000_000_000).unwrap();
        svm.airdrop(&admin.pubkey(), 1_000_000_000_000).unwrap();
        svm.set_account(
            mint,
            Account {
                lamports: 1_000_000_000,
                data: make_mint_data(),
                owner: spl_token::ID,
                executable: false,
                rent_epoch: 0,
            },
        )
        .unwrap();
        svm.set_account(
            market,
            Account {
                lamports: 1_000_000_000,
                data: vec![0u8; state::market_account_len_for_capacity(p.assets as usize).unwrap()],
                owner: pid,
                executable: false,
                rent_epoch: 0,
            },
        )
        .unwrap();
        let vault_authority = Pubkey::find_program_address(&[b"vault", market.as_ref()], &pid).0;
        let vault_token = canonical_vault_ata(&vault_authority, &mint);
        svm.set_account(
            vault_token,
            Account {
                lamports: 1_000_000_000,
                data: make_token_data(mint, vault_authority, 0),
                owner: spl_token::ID,
                executable: false,
                rent_epoch: 0,
            },
        )
        .unwrap();
        let (registry, _) = derive_lp_vault_registry(&pid, &market);
        let (lp_mint, _) = derive_lp_vault_mint(&pid, &market);
        let (escrow, _) = derive_lp_escrow(&pid, &market);
        let (ledger, _) = derive_lp_backing_ledger(&pid, &market, DOMAIN);
        let (sibling, _) = derive_lp_backing_ledger(&pid, &market, DOMAIN ^ 1);
        let (vault_lp, _) = derive_vault_lp_state(&pid, &market);
        let mut env = Env {
            svm,
            pid,
            payer,
            admin,
            market,
            mint,
            vault_token,
            vault_authority,
            registry,
            lp_mint,
            escrow,
            ledger,
            sibling,
            vault_lp,
            matcher,
            plen: state::portfolio_account_len_for_market_slots(p.assets as usize).unwrap(),
            slot: 1,
            paid_in: 0,
            paid_out: 0,
            price: p.price,
            cooldown: p.cooldown,
            last_cu: 0,
            tracing: DET.with(|c| c.get().is_some()),
            trace: vec![],
            watch: vec![],
            label: "init".into(),
        };
        env.svm.warp_to_slot(1);
        let admin = env.admin.insecure_clone();
        let init = ProgInstruction::InitMarket {
                max_portfolio_assets: p.assets,
                h_min: 0,
                h_max: 10,
                initial_price: p.price,
                min_nonzero_mm_req: 1,
                min_nonzero_im_req: 2,
                maintenance_margin_bps: p.mm_bps,
                initial_margin_bps: p.im_bps,
                max_trading_fee_bps: 10_000,
                trade_fee_base_bps: p.fee_bps,
                liquidation_fee_bps: 0,
                liquidation_fee_cap: 0,
                min_liquidation_abs: 0,
                max_price_move_bps_per_slot: p.move_bps,
                max_accrual_dt_slots: 1,
                max_abs_funding_e9_per_slot: p.funding,
                min_funding_lifetime_slots: 1,
                max_account_b_settlement_chunks: 1,
                max_bankrupt_close_chunks: 1,
                max_bankrupt_close_lifetime_slots: 100,
                maintenance_fee_per_slot: p.maint_fee,
            };
        let init = match (p.growth, p.band) {
            (None, _) => init,
            (Some((r, l)), None) if p.rent => ProgInstruction::InitMarketV22 {
                market: Box::new(init),
                growth_r_gap_bps: r,
                growth_l_launch_x100: l,
                lot_exp: 0,
                // off-band (band_bps = 0) holding-rent block; mainnet needs rent > 0 and kink > 0
                phase4: percolator_prog::ix::InitMarketPhase4 {
                    rent_max_e9_per_slot: 23,
                    rent_kink_bps: 8_000,
                    band_bps: 0,
                    band_max_epoch_slots: 0,
                    band_max_pin_slots: 0,
                    band_min_leg_notional: 0,
                },
            },
            (Some((r, l)), None) => ProgInstruction::InitMarketV19 {
                market: Box::new(init),
                growth_r_gap_bps: r,
                growth_l_launch_x100: l,
            },
            (Some((r, l)), Some(d)) => ProgInstruction::InitMarketV22 {
                market: Box::new(init),
                growth_r_gap_bps: r,
                growth_l_launch_x100: l,
                lot_exp: 0,
                phase4: percolator_prog::ix::InitMarketPhase4 {
                    rent_max_e9_per_slot: 0,
                    rent_kink_bps: 0,
                    band_bps: d,
                    band_max_epoch_slots: 600,
                    band_max_pin_slots: 9_000,
                    band_min_leg_notional: 10_000_000,
                },
            },
        };
        env.send(
            init,
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(market, true),
                AccountMeta::new_readonly(mint, false),
            ],
            &[&admin, &market_kp],
        )
        .expect("init market");
        let seq = env.oracle_seq() + 1;
        env.send(
            ProgInstruction::ConfigureAuthMark {
                market_id: 1,
                asset_index: 0,
                now_slot: 1,
                initial_mark_e6: p.price,
                observation_sequence: seq,
            },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(market, false),
            ],
            &[&admin],
        )
        .expect("configure auth mark");
        env.send(
            ProgInstruction::CreateLpVault {
                fee_share_bps: 5_000,
                redemption_cooldown_slots: p.cooldown,
                oi_reservation_threshold_bps: 0,
                domain: DOMAIN,
            },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(market, false),
                AccountMeta::new(registry, false),
                AccountMeta::new(lp_mint, false),
                AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
                AccountMeta::new_readonly(spl_token::ID, false),
                AccountMeta::new_readonly(env.mint, false), // [6] collateral mint (prog#542)
            ],
            &[&admin],
        )
        .expect("create lp vault");
        env
    }

    fn send(
        &mut self,
        ix: ProgInstruction,
        accounts: Vec<AccountMeta>,
        extra: &[&Keypair],
    ) -> Result<(), String> {
        self.send_many(vec![(ix, accounts)], extra)
    }

    fn send_many(
        &mut self,
        ixs: Vec<(ProgInstruction, Vec<AccountMeta>)>,
        extra: &[&Keypair],
    ) -> Result<(), String> {
        let mut instructions = vec![
            ComputeBudgetInstruction::request_heap_frame(128 * 1024),
            ComputeBudgetInstruction::set_compute_unit_limit(1_400_000),
        ];
        for (ix, accounts) in ixs {
            instructions.push(Instruction {
                program_id: self.pid,
                accounts,
                data: ix.encode(),
            });
        }
        let mut signers = vec![&self.payer];
        signers.extend_from_slice(extra);
        self.svm.expire_blockhash();
        let tx = Transaction::new_signed_with_payer(
            &instructions,
            Some(&self.payer.pubkey()),
            &signers,
            self.svm.latest_blockhash(),
        );
        let __d = instructions.last().map(|i| i.data.clone()).unwrap_or_default();
        let res = self.svm.send_transaction(tx);
        let (out, trace_res, cu) = match res {
            Ok(m) => {
                cu_rec(&__d, m.compute_units_consumed);
                self.last_cu = m.compute_units_consumed;
                (Ok(()), "Ok".to_string(), m.compute_units_consumed)
            }
            Err(e) => (Err(format!("{e:?}")), format!("{:?}", e.err), e.meta.compute_units_consumed),
        };
        if self.tracing {
            let mut keys = vec![self.market, self.vault_lp, self.vault_token, self.registry, self.ledger];
            keys.extend(self.watch.iter().copied());
            let snap = keys
                .into_iter()
                .map(|k| (k, self.svm.get_account(&k).map(|a| a.data).unwrap_or_default()))
                .collect();
            self.trace.push(Step { tag: __d.first().copied().unwrap_or(255), label: self.label.clone(), result: trace_res, cu, snap });
        }
        out
    }

    fn oracle_seq(&self) -> u64 {
        let data = self.svm.get_account(&self.market).unwrap().data;
        state::read_asset_control_sequences(&data, 0)
            .unwrap()
            .oracle_observation
    }

    fn tok(&self, key: Pubkey) -> u64 {
        TokenAccount::unpack(&self.svm.get_account(&key).unwrap().data)
            .unwrap()
            .amount
    }

    fn token_account(&mut self, mint: Pubkey, owner: Pubkey, amount: u64) -> Pubkey {
        let key = fresh_key();
        self.svm
            .set_account(
                key,
                Account {
                    lamports: 1_000_000_000,
                    data: make_token_data(mint, owner, amount),
                    owner: spl_token::ID,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        key
    }

    fn market_state(&self) -> (state::WrapperConfigV16, state::MarketGroupV16) {
        state::read_market(&self.svm.get_account(&self.market).unwrap().data).unwrap()
    }

    fn portfolio(&self, key: Pubkey) -> state::PortfolioAccountV16 {
        state::read_portfolio(&self.svm.get_account(&key).unwrap().data).unwrap()
    }

    fn registry_state(&self) -> state::LpVaultRegistryV16 {
        state::read_lp_vault_registry(&self.svm.get_account(&self.registry).unwrap().data).unwrap()
    }

    fn vlp(&self) -> state::VaultLpStateV18 {
        state::read_vault_lp_state(&self.svm.get_account(&self.vault_lp).unwrap().data).unwrap()
    }

    fn asset_rec(&self) -> state::AssetVaultLpV18 {
        state::read_asset_vault_lp(&self.svm.get_account(&self.market).unwrap().data, 0).unwrap()
    }

    /// Conservation: SPL vault balance == engine header.vault, and all SPL that ever entered
    /// the vault minus all SPL that left it equals what remains.
    fn assert_conserved(&self, what: &str) {
        let (_, g) = self.market_state();
        let spl = self.tok(self.vault_token) as u128;
        assert_eq!(spl, g.vault, "[{what}] SPL vault {spl} != engine header.vault {}", g.vault);
        // A4 (v22dev/dev-prog, 8 Dec 2026; ~/v22launch-1208/devnet/out/dev-prog-conservation-identity.md):
        // the ledger identity V == C + I + E + floor(Fnum / BOUND_SCALE) + R with the junior residual
        // R >= 0 -- the engine refuses any state with the senior stack above the vault
        // (`validate_header_aggregate_totals`), but the wrapper also writes these header totals
        // directly on the LP-vault / backing paths, so assert it after every step from outside.
        let senior = g.c_tot + g.insurance + g.backing_provider_earnings_total
            + g.source_fresh_backing_total_num / percolator::BOUND_SCALE;
        assert!(
            senior <= g.vault,
            "[{what}] R < 0: C {} + I {} + E {} + Fa {} = {senior} > V {}",
            g.c_tot,
            g.insurance,
            g.backing_provider_earnings_total,
            g.source_fresh_backing_total_num / percolator::BOUND_SCALE,
            g.vault
        );
        assert_eq!(
            self.paid_in - self.paid_out,
            spl,
            "[{what}] paid_in {} - paid_out {} != SPL vault {spl}",
            self.paid_in,
            self.paid_out
        );
    }

    fn identity(&self, portfolio: Pubkey) -> (u64, u64, u64) {
        let data = self.svm.get_account(&portfolio).unwrap().data;
        (
            state::read_portfolio_id(&data).unwrap(),
            state::read_portfolio_matcher_sequence(&data).unwrap(),
            state::read_portfolio_position_epoch(&data).unwrap(),
        )
    }

    fn new_program_account(&mut self, len: usize) -> Pubkey {
        self.new_program_account_kp(len).pubkey()
    }

    /// D26: a program-owned account that HOLDS its keypair, for instructions that require the new
    /// account's signature (InitPortfolio).
    fn new_program_account_kp(&mut self, len: usize) -> Keypair {
        let kp = fresh_kp();
        let key = kp.pubkey();
        if self.tracing {
            self.watch.push(key);
        }
        self.svm
            .set_account(
                key,
                Account {
                    lamports: 1_000_000_000,
                    data: vec![0u8; len],
                    owner: self.pid,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        kp
    }

    // ── P3 instructions ─────────────────────────────────────────────────────────────────

    fn init_vault_lp_as(&mut self, signer: &Keypair, floor_bps: u16) -> Result<Pubkey, String> {
        let m = self.matcher;
        self.init_vault_lp_full(signer, floor_bps, m, &[]).map(|l| l.portfolio)
    }

    /// Tag 94 with the auto-pin tail: [8] matcher program, [9] a fresh matcher ctx (owned by
    /// the canonical matcher), [10] the delegate PDA; `extra` appended (must be ignored).
    fn init_vault_lp_full(
        &mut self,
        signer: &Keypair,
        floor_bps: u16,
        matcher_prog: Pubkey,
        extra: &[AccountMeta],
    ) -> Result<Lp, String> {
        self.init_vault_lp_full_launch(signer, floor_bps, matcher_prog, extra, None)
    }

    /// Tag 94 with an optional growth-v19 `l_launch_x100` trailer (`InitVaultLpV19`).
    fn init_vault_lp_full_launch(
        &mut self,
        signer: &Keypair,
        floor_bps: u16,
        matcher_prog: Pubkey,
        extra: &[AccountMeta],
        l_launch_x100: Option<u16>,
    ) -> Result<Lp, String> {
        self.init_vault_lp_full_launch_tiers(signer, floor_bps, matcher_prog, extra, l_launch_x100, None)
    }

    /// Tag 94 with `l_launch_x100` and (R2.1) the optional 18-byte tier block
    /// (`InitVaultLpV22Tiers`).
    fn init_vault_lp_full_launch_tiers(
        &mut self,
        signer: &Keypair,
        floor_bps: u16,
        matcher_prog: Pubkey,
        extra: &[AccountMeta],
        l_launch_x100: Option<u16>,
        tiers: Option<percolator_prog::growth_v19::TierConfig>,
    ) -> Result<Lp, String> {
        // #684: the LP portfolio signs tag 94 (D26).
        let lp_kp = self.new_program_account_kp(self.plen);
        let lp = lp_kp.pubkey();
        let (accts, ctx, delegate) = self.init_vault_lp_accounts(signer, lp, matcher_prog, extra);
        self.svm.expire_blockhash();
        let ix = match (l_launch_x100, tiers) {
            (None, _) => ProgInstruction::InitVaultLp {
                junior_floor_bps: floor_bps,
            },
            (Some(l), None) => ProgInstruction::InitVaultLpV19 {
                junior_floor_bps: floor_bps,
                l_launch_x100: l,
            },
            (Some(l), Some(tiers)) => ProgInstruction::InitVaultLpV22Tiers {
                junior_floor_bps: floor_bps,
                l_launch_x100: l,
                tiers,
            },
        };
        self.send(ix, accts, &[signer, &lp_kp])
        .map(|_| Lp {
            portfolio: lp,
            owner_key: self.registry,
            ctx,
            delegate,
        })
    }

    /// Tag 94 accounts [0..=10] for the LP portfolio `lp` (a fresh canonical-matcher ctx and its
    /// delegate PDA), with `extra` appended.
    fn init_vault_lp_accounts(
        &mut self,
        signer: &Keypair,
        lp: Pubkey,
        matcher_prog: Pubkey,
        extra: &[AccountMeta],
    ) -> (Vec<AccountMeta>, Pubkey, Pubkey) {
        let ctx = fresh_key();
        if self.tracing {
            self.watch.push(ctx);
        }
        self.svm
            .set_account(
                ctx,
                Account {
                    lamports: 1_000_000_000,
                    data: vec![0u8; MATCHER_CONTEXT_LEN],
                    owner: self.matcher,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        let delegate = Pubkey::find_program_address(
            &[
                b"matcher",
                self.market.as_ref(),
                lp.as_ref(),
                self.registry.as_ref(),
                matcher_prog.as_ref(),
                ctx.as_ref(),
            ],
            &self.pid,
        )
        .0;
        let mut accts = vec![
            AccountMeta::new(signer.pubkey(), true),
            AccountMeta::new(self.market, false),
            AccountMeta::new(self.registry, false),
            AccountMeta::new(self.vault_lp, false),
            AccountMeta::new(lp, true),
            AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
            AccountMeta::new_readonly(self.ledger, false),
            AccountMeta::new_readonly(self.sibling, false),
            AccountMeta::new_readonly(matcher_prog, false),
            AccountMeta::new(ctx, false),
            AccountMeta::new_readonly(delegate, false),
        ];
        accts.extend_from_slice(extra);
        (accts, ctx, delegate)
    }

    /// Client path for the LP portfolio: a REAL top-level system `createAccount` of exactly
    /// `plen` bytes funded with `lamports` (owned by the program), then tag 94, in ONE
    /// transaction (#668 sibling). Returns the LP portfolio key.
    fn init_vault_lp_via_system_with_lamports(
        &mut self,
        signer: &Keypair,
        floor_bps: u16,
        lamports: u64,
    ) -> Result<Pubkey, String> {
        let lp_kp = fresh_kp();
        let lp = lp_kp.pubkey();
        let matcher = self.matcher;
        let (accts, _, _) = self.init_vault_lp_accounts(signer, lp, matcher, &[]);
        let instructions = vec![
            ComputeBudgetInstruction::request_heap_frame(128 * 1024),
            ComputeBudgetInstruction::set_compute_unit_limit(1_400_000),
            solana_sdk::system_instruction::create_account(
                &self.payer.pubkey(),
                &lp,
                lamports,
                self.plen as u64,
                &self.pid,
            ),
            Instruction {
                program_id: self.pid,
                accounts: accts,
                data: ProgInstruction::InitVaultLp { junior_floor_bps: floor_bps }.encode(),
            },
        ];
        self.svm.expire_blockhash();
        let tx = Transaction::new_signed_with_payer(
            &instructions,
            Some(&self.payer.pubkey()),
            &[&self.payer, signer, &lp_kp],
            self.svm.latest_blockhash(),
        );
        self.svm
            .send_transaction(tx)
            .map(|m| {
                cu_rec(&instructions[3].data, m.compute_units_consumed);
            })
            .map_err(|e| format!("{e:?}"))?;
        Ok(lp)
    }

    fn init_vault_lp(&mut self, floor_bps: u16) -> Pubkey {
        let admin = self.admin.insecure_clone();
        self.init_vault_lp_as(&admin, floor_bps).expect("init vault lp")
    }

    fn vault_lp_set_matcher_as(&mut self, signer: &Keypair, lp: Pubkey) -> Result<Lp, String> {
        self.vault_lp_set_matcher_spread_as(signer, lp, 0)
    }

    fn vault_lp_set_matcher_spread_as(
        &mut self,
        signer: &Keypair,
        lp: Pubkey,
        base_spread_bps: u32,
    ) -> Result<Lp, String> {
        let ctx = fresh_key();
        let delegate = Pubkey::find_program_address(
            &[
                b"matcher",
                self.market.as_ref(),
                lp.as_ref(),
                self.registry.as_ref(),
                self.matcher.as_ref(),
                ctx.as_ref(),
            ],
            &self.pid,
        )
        .0;
        self.svm
            .set_account(
                ctx,
                Account {
                    lamports: 1_000_000_000,
                    data: vec![0u8; MATCHER_CONTEXT_LEN],
                    owner: self.matcher,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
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
        let (_, expected_sequence, _) = self.identity(lp);
        let frontier = state::read_market_asset_generation_frontier(
            &self.svm.get_account(&self.market).unwrap().data,
        )
        .unwrap();
        self.send(
            ProgInstruction::VaultLpSetMatcher {
                expected_sequence,
                asset_generation_frontier: frontier,
                trade_fee_cap_bps: 10_000,
                expiry_slot: u64::MAX,
                kind: 0,
                trading_fee_bps: 0,
                base_spread_bps,
                max_total_bps: 100,
                impact_k_bps: 0,
                liquidity_notional_e6: 0,
                max_fill_abs: percolator_prog::vault_lp_v18::ENGINE_MAX_POSITION_ABS_Q,
                max_inventory_abs: percolator_prog::vault_lp_v18::ENGINE_MAX_POSITION_ABS_Q,
                fee_to_insurance_bps: 0,
                skew_spread_mult_bps: 0,
            },
            vec![
                // P3-H2: tag 95 is signed by the upgrade authority (mocked ProgramData = admin).
                AccountMeta::new(signer.pubkey(), true),
                AccountMeta::new_readonly(
                    Pubkey::find_program_address(
                        &[self.pid.as_ref()],
                        &solana_sdk::bpf_loader_upgradeable::ID,
                    )
                    .0,
                    false,
                ),
                AccountMeta::new_readonly(self.market, false),
                AccountMeta::new_readonly(self.vault_lp, false),
                AccountMeta::new(lp, false),
                AccountMeta::new_readonly(self.matcher, false),
                AccountMeta::new(ctx, false),
                AccountMeta::new_readonly(delegate, false),
            ],
            &[signer],
        )
        .map(|_| Lp {
            portfolio: lp,
            owner_key: self.registry,
            ctx,
            delegate,
        })
    }

    /// P3-H2: the protocol (upgrade authority, mocked ProgramData = admin) approves this env's
    /// matcher program for asset 0 before tag 95 may point the vault LP at it.
    /// STATE POKE: the ProgramData account (no instruction creates it; same bytes as tag-85 tests).
    fn approve_matcher(&mut self) {
        let (program_data, _) = Pubkey::find_program_address(
            &[self.pid.as_ref()],
            &solana_sdk::bpf_loader_upgradeable::ID,
        );
        let admin = self.admin.insecure_clone();
        let mut pd = vec![0u8; 45];
        pd[0..4].copy_from_slice(&3u32.to_le_bytes());
        pd[12] = 1;
        pd[13..45].copy_from_slice(admin.pubkey().as_ref());
        self.svm
            .set_account(
                program_data,
                Account {
                    lamports: 1_000_000_000,
                    data: pd,
                    owner: solana_sdk::bpf_loader_upgradeable::ID,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        self.svm.expire_blockhash();
        let market = self.market;
        let matcher = self.matcher;
        self.send(
            ProgInstruction::SetVaultLpRisk {
                asset_index: 0,
                skew_slope_e9: 0,
                skew_max_e9: 0,
                lev_cap_q: 0,
                lev_max_imr_bps: 0,
                vault_lp_max_lev_bps: 0,
                approved_matcher_program: matcher.to_bytes(),
            },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new_readonly(program_data, false),
                AccountMeta::new(market, false),
            ],
            &[&admin],
        )
        .expect("approve matcher (tag 99)");
    }

    /// Bound vault: tag 94 alone binds the vault LP AND pins the canonical matcher + default caps
    /// (auto-pin). The ProgramData mock (authority = admin) is installed for tests that later
    /// exercise the protocol ADJUSTMENT tags 93/99/95.
    fn bind(&mut self, floor_bps: u16) -> Lp {
        let admin = self.admin.insecure_clone();
        let m = self.matcher;
        let lp = self.init_vault_lp_full(&admin, floor_bps, m, &[]).expect("tag 94 bind + auto-pin");
        let a = admin.pubkey();
        self.set_program_data_authority(&a);
        lp
    }

    fn junior_deposit_as(&mut self, signer: &Keypair, lp: Pubkey, amount: u64) -> Result<(), String> {
        let src = self.token_account(self.mint, signer.pubkey(), amount);
        let r = self.send(
            ProgInstruction::DepositJuniorTranche {
                amount: amount as u128,
            },
            vec![
                AccountMeta::new(signer.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new(self.vault_lp, false),
                AccountMeta::new(lp, false),
                AccountMeta::new(src, false),
                AccountMeta::new(self.vault_token, false),
                AccountMeta::new_readonly(spl_token::ID, false),
                // #636: [7] lev guard, [8] vault ext (the NAV sample at the flow)
                AccountMeta::new(state::derive_lev_guard(&self.pid, &self.market).0, false),
                AccountMeta::new(state::derive_vault_lp_ext(&self.pid, &self.market).0, false),
            ],
            &[signer],
        );
        if r.is_ok() {
            self.paid_in += amount as u128;
        }
        r
    }

    fn junior_withdraw_as(&mut self, signer: &Keypair, lp: Pubkey, amount: u64) -> Result<(), String> {
        let dest = self.token_account(self.mint, signer.pubkey(), 0);
        let r = self.send(
            ProgInstruction::WithdrawJuniorTranche {
                amount: amount as u128,
            },
            vec![
                AccountMeta::new(signer.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new_readonly(self.registry, false),
                AccountMeta::new(self.vault_lp, false),
                AccountMeta::new(lp, false),
                AccountMeta::new_readonly(self.ledger, false),
                AccountMeta::new_readonly(self.sibling, false),
                AccountMeta::new(dest, false),
                AccountMeta::new(self.vault_token, false),
                AccountMeta::new_readonly(self.vault_authority, false),
                AccountMeta::new_readonly(spl_token::ID, false),
            ],
            &[signer],
        );
        if r.is_ok() {
            assert_eq!(self.tok(dest), amount, "junior withdraw paid the requested amount");
            self.paid_out += amount as u128;
        }
        r
    }

    fn recall(&mut self, lp: Pubkey, amount: u128, domain: u16) -> Result<(), String> {
        let cranker = fresh_kp();
        self.svm.airdrop(&cranker.pubkey(), 10_000_000_000).unwrap();
        self.send(
            ProgInstruction::VaultLpRecall {
                amount,
                target_domain: domain,
            },
            vec![
                AccountMeta::new(cranker.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new_readonly(self.registry, false),
                AccountMeta::new(self.vault_lp, false),
                AccountMeta::new(lp, false),
                AccountMeta::new(self.ledger, false),
                AccountMeta::new(self.sibling, false),
                AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
            ],
            &[&cranker],
        )
    }

    #[allow(dead_code)]
    fn convert_pnl(&mut self, lp: Pubkey, amount: u128) -> Result<(), String> {
        let payer_key = self.payer.pubkey();
        self.send(
            ProgInstruction::VaultLpConvertPnl { amount },
            vec![
                AccountMeta::new(payer_key, true),
                AccountMeta::new(self.market, false),
                AccountMeta::new_readonly(self.vault_lp, false),
                AccountMeta::new(lp, false),
            ],
            &[],
        )
    }

    // ── Earn (tags 75-78) ───────────────────────────────────────────────────────────────

    fn deposit_accounts(&self, d: &Depositor, tail: Option<Pubkey>) -> Vec<AccountMeta> {
        let mut v = vec![
            AccountMeta::new(d.kp.pubkey(), true),
            AccountMeta::new(self.market, false),
            AccountMeta::new(self.registry, false),
            AccountMeta::new(self.lp_mint, false),
            AccountMeta::new(d.lp_ata, false),
            AccountMeta::new(d.source, false),
            AccountMeta::new(self.vault_token, false),
            AccountMeta::new(self.ledger, false),
            AccountMeta::new_readonly(spl_token::ID, false),
            AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
            AccountMeta::new(self.sibling, false),
        ];
        if let Some(lp) = tail {
            v.push(AccountMeta::new(self.vault_lp, false));
            v.push(AccountMeta::new_readonly(lp, false));
        }
        v
    }

    fn new_depositor(&mut self) -> Depositor {
        let kp = fresh_kp();
        self.svm.airdrop(&kp.pubkey(), 100_000_000_000).unwrap();
        let source = self.token_account(self.mint, kp.pubkey(), 1_000_000_000_000);
        let lp_ata = self.token_account(self.lp_mint, kp.pubkey(), 0);
        let dest = self.token_account(self.mint, kp.pubkey(), 0);
        let (redemption, _) = derive_lp_redemption(&self.pid, &self.registry, &kp.pubkey());
        Depositor {
            kp,
            source,
            lp_ata,
            dest,
            redemption,
        }
    }

    fn earn_deposit(&mut self, d: &Depositor, amount: u64, tail: Option<Pubkey>) -> Result<(), String> {
        let accts = self.deposit_accounts(d, tail);
        let kp = d.kp.insecure_clone();
        let r = self.send(
            ProgInstruction::DepositToLpVault {
                amount: amount as u128,
                domain: DOMAIN,
            },
            accts,
            &[&kp],
        );
        if r.is_ok() {
            self.paid_in += amount as u128;
        }
        r
    }

    fn earn_request(&mut self, d: &Depositor, shares: u128) {
        let kp = d.kp.insecure_clone();
        self.send(
            ProgInstruction::RequestRedeemLpSharesV22 { shares, min_payout_atoms: 1, keeper_ok: 0 },
            vec![
                AccountMeta::new(d.kp.pubkey(), true),
                AccountMeta::new(self.registry, false),
                AccountMeta::new(self.lp_mint, false),
                AccountMeta::new(d.lp_ata, false),
                AccountMeta::new(self.escrow, false),
                AccountMeta::new(d.redemption, false),
                AccountMeta::new_readonly(spl_token::ID, false),
                AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
            ],
            &[&kp],
        )
        .expect("request redeem");
    }

    fn earn_execute(&mut self, d: &Depositor, tail: Option<Pubkey>) -> Result<u64, String> {
        // #569 / D22: a bound vault's cooldown is >= 150 slots, so the request matures only
        // after a clock warp (setup change only; every assertion is unchanged).
        self.slot += self.cooldown;
        self.svm.warp_to_slot(self.slot);
        self.earn_execute_nowarp(d, tail)
    }

    /// ExecuteRedemption with NO clock warp: the caller already let the cooldown elapse (e.g. the
    /// request was filed before the scenario's price push, or the wait was cranked with `hold`).
    fn earn_execute_nowarp(&mut self, d: &Depositor, tail: Option<Pubkey>) -> Result<u64, String> {
        let before = self.tok(d.dest);
        let mut accts = vec![
            AccountMeta::new(self.payer.pubkey(), true),
            AccountMeta::new(self.market, false),
            AccountMeta::new(self.registry, false),
            AccountMeta::new(d.redemption, false),
            AccountMeta::new(self.lp_mint, false),
            AccountMeta::new(self.escrow, false),
            AccountMeta::new(self.vault_token, false),
            AccountMeta::new_readonly(self.vault_authority, false),
            AccountMeta::new(self.ledger, false),
            AccountMeta::new(d.dest, false),
            AccountMeta::new_readonly(spl_token::ID, false),
            AccountMeta::new(self.sibling, false),
            AccountMeta::new(d.kp.pubkey(), false),
        ];
        if let Some(lp) = tail {
            accts.push(AccountMeta::new(self.vault_lp, false));
            accts.push(AccountMeta::new_readonly(lp, false));
        }
        self.send(ProgInstruction::ExecuteRedemption { domain: DOMAIN }, accts, &[])?;
        let paid = self.tok(d.dest) - before;
        self.paid_out += paid as u128;
        Ok(paid)
    }

    fn crank_fees(&mut self, bound: bool) -> Result<(), String> {
        let mut accts = vec![
            AccountMeta::new(self.payer.pubkey(), true),
            AccountMeta::new(self.market, false),
            AccountMeta::new(self.registry, false),
            AccountMeta::new(self.ledger, false),
            AccountMeta::new(self.sibling, false),
            AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
        ];
        if bound {
            accts.push(AccountMeta::new(self.vault_lp, false));
        }
        self.send(ProgInstruction::LpVaultCrankFees { domain: DOMAIN }, accts, &[])
    }

    fn lp_shares(&self, d: &Depositor) -> u128 {
        self.tok(d.lp_ata) as u128
    }

    // ── traders / price ─────────────────────────────────────────────────────────────────

    fn new_trader(&mut self, capital: u64) -> Trader {
        let kp = fresh_kp();
        self.svm.airdrop(&kp.pubkey(), 100_000_000_000).unwrap();
        let portfolio_kp = self.new_program_account_kp(self.plen);
        let portfolio = portfolio_kp.pubkey();
        self.send(
            ProgInstruction::InitPortfolio,
            vec![
                AccountMeta::new(kp.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new(portfolio, true),
            ],
            &[&kp.insecure_clone(), &portfolio_kp],
        )
        .expect("init portfolio");
        let t = Trader { kp, portfolio };
        if capital > 0 {
            self.trader_deposit(&t, capital);
        }
        t
    }

    fn trader_deposit(&mut self, t: &Trader, amount: u64) {
        let src = self.token_account(self.mint, t.kp.pubkey(), amount);
        let (portfolio_id, expected_sequence, _) = self.identity(t.portfolio);
        let kp = t.kp.insecure_clone();
        self.send(
            ProgInstruction::Deposit {
                portfolio_id,
                expected_sequence,
                amount: amount as u128,
            },
            vec![
                AccountMeta::new(t.kp.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new(t.portfolio, false),
                AccountMeta::new(src, false),
                AccountMeta::new(self.vault_token, false),
                AccountMeta::new_readonly(spl_token::ID, false),
            ],
            &[&kp],
        )
        .expect("trader deposit");
        self.paid_in += amount as u128;
    }

    fn trade(&mut self, t: &Trader, lp: &Lp, size_q: i128) -> Result<(), String> {
        let (cfg, _) = self.market_state();
        self.trade_signing_fee(t, lp, size_q, cfg.trade_fee_base_bps)
    }

    fn trade_signing_fee(&mut self, t: &Trader, lp: &Lp, size_q: i128, fee_bps: u64) -> Result<(), String> {
        let (a_id, _, a_epoch) = self.identity(t.portfolio);
        let (b_id, b_seq, b_epoch) = self.identity(lp.portfolio);
        let market_id =
            state::read_market_trade_preflight(&self.svm.get_account(&self.market).unwrap().data, 0)
                .unwrap()
                .3;
        let kp = t.kp.insecure_clone();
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
                fee_bps,
                limit_price: 0,
                backing_fee_cap_bps: 10_000,
            },
            vec![
                AccountMeta::new(t.kp.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new(t.portfolio, false),
                AccountMeta::new(lp.portfolio, false),
                AccountMeta::new_readonly(self.matcher, false),
                AccountMeta::new(lp.ctx, false),
                AccountMeta::new_readonly(lp.delegate, false),
            ],
            &[&kp],
        )
    }

    /// Push a new auth mark and advance one slot per `move_bps` step until the engine's
    /// effective price reaches it, cranking every listed portfolio at each step.
    fn move_price(&mut self, target: u64, crank: &[Pubkey]) {
        let admin = self.admin.insecure_clone();
        for _ in 0..200 {
            self.slot += 1;
            self.svm.warp_to_slot(self.slot);
            let seq = self.oracle_seq() + 1;
            self.send(
                ProgInstruction::PushAuthMark {
                    market_id: 1,
                    asset_index: 0,
                    now_slot: self.slot,
                    mark_e6: target,
                    observation_sequence: seq,
                },
                vec![
                    AccountMeta::new(admin.pubkey(), true),
                    AccountMeta::new(self.market, false),
                ],
                &[&admin],
            )
            .expect("push auth mark");
            for p in crank {
                self.crank(*p).expect("crank");
            }
            let (_, g) = self.market_state();
            if g.assets[0].effective_price == target {
                break;
            }
        }
        let (_, g) = self.market_state();
        assert_eq!(g.assets[0].effective_price, target, "price never reached target");
    }

    fn crank(&mut self, portfolio: Pubkey) -> Result<(), String> {
        let payer_key = self.payer.pubkey();
        self.send(
            ProgInstruction::PermissionlessCrank {
                now_slot: self.slot,
                observations: vec![CrankObservationHint {
                    asset_index: 0,
                    oracle_accounts: 0,
                }],
            },
            vec![
                AccountMeta::new(payer_key, true),
                AccountMeta::new(self.market, false),
                AccountMeta::new(portfolio, false),
            ],
            &[],
        )
    }

    fn position(&self, portfolio: Pubkey) -> i128 {
        let p = self.portfolio(portfolio);
        for leg in p.legs.iter() {
            if leg.active && leg.asset_index == 0 {
                return match leg.side {
                    percolator::SideV16::Long => leg.basis_pos_q.unsigned_abs() as i128,
                    percolator::SideV16::Short => -(leg.basis_pos_q.unsigned_abs() as i128),
                };
            }
        }
        0
    }
}

fn err_has(r: &Result<impl std::fmt::Debug, String>, e: PercolatorError) {
    let c = code(e);
    match r {
        Ok(v) => panic!("expected {c} but the instruction SUCCEEDED ({v:?})"),
        Err(s) => assert!(s.contains(&c), "expected {c} got {s}"),
    }
}

const POS: i128 = percolator::POS_SCALE as i128;
const CTX_LAST_EXEC_OFF: usize = 64 + 120;
const GROWTH_FEE: u64 = 10_000;
const GPRICE: u64 = 10_000_000;

fn tokq(price: u64, tokens: i128) -> i128 {
    tokens * 1_000_000 * PRICE as i128 / price as i128
}

fn growth_params() -> Params {
    Params { price: GPRICE, funding: 1, growth: Some((400, 1_000)), move_bps: 4, rent: true, assets: 2, ..Params::default() }
}

fn growth_rec(env: &Env) -> Option<state::AssetGrowthV19> {
    state::read_asset_growth(&env.svm.get_account(&env.market).unwrap().data, 0, 1_000).unwrap()
}

impl Env {
    fn set_program_data_authority(&mut self, authority: &Pubkey) -> Pubkey {
        let (program_data, _) = Pubkey::find_program_address(
            &[self.pid.as_ref()],
            &solana_sdk::bpf_loader_upgradeable::ID,
        );
        let mut pd = vec![0u8; 45];
        pd[0..4].copy_from_slice(&3u32.to_le_bytes());
        pd[12] = 1;
        pd[13..45].copy_from_slice(authority.as_ref());
        self.svm
            .set_account(
                program_data,
                Account { lamports: 1_000_000_000, data: pd, owner: solana_sdk::bpf_loader_upgradeable::ID, executable: false, rent_epoch: 0 },
            )
            .unwrap();
        program_data
    }

    /// PushAuthMarkDepth (44 B), depth_mode 1 (keeper-attested), at the CURRENT slot.
    fn push_depth(&mut self, mark: u64, depth_e6: u64) -> Result<(), String> {
        let admin = self.admin.insecure_clone();
        let seq = self.oracle_seq() + 1;
        self.send(
            ProgInstruction::PushAuthMarkDepth {
                market_id: 1,
                asset_index: 0,
                now_slot: self.slot,
                mark_e6: mark,
                observation_sequence: seq,
                depth_mode: 1,
                depth_e6,
            },
            vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(self.market, false)],
            &[&admin],
        )
    }

    /// PushAuthMarkDepth, depth_mode 0 (mark only: no depth reading, depth_source stays 0).
    fn push_mark_only(&mut self, mark: u64) -> Result<(), String> {
        let admin = self.admin.insecure_clone();
        let seq = self.oracle_seq() + 1;
        self.send(
            ProgInstruction::PushAuthMarkDepth {
                market_id: 1,
                asset_index: 0,
                now_slot: self.slot,
                mark_e6: mark,
                observation_sequence: seq,
                depth_mode: 0,
                depth_e6: 0,
            },
            vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(self.market, false)],
            &[&admin],
        )
    }

    fn next_slot(&mut self) {
        self.slot += 1;
        self.svm.warp_to_slot(self.slot);
        self.svm.expire_blockhash();
    }

    fn eff_price(&self) -> u64 {
        self.market_state().1.assets[0].effective_price
    }

    /// Net value of a portfolio (capital + pnl), signed.
    fn equity_of(&self, p: Pubkey) -> i128 {
        let pf = self.portfolio(p);
        pf.capital as i128 + pf.pnl
    }
}

// =====================================================================================================
// JOBGATE: tests for the in-transaction OPEN GATE (spot proof + 50 bps band on a DEX-pinned asset).
// Written BEFORE the program change (RED against the base binary). Design: ~/jobs-1209/jobgate/DESIGN.md.
// Raw codes are used so this file compiles against the current program.
// =====================================================================================================

use percolator_prog::{depth_src_v22 as ds, growth_v19};
use std::str::FromStr;

const TAKER_CAP: u64 = 30_000_000_000; // $30k margin (as j45)
const C_REFUSED_UNAVAILABLE: &str = "Custom(162)"; // SpotGateUnavailable
const C_REFUSED_DIVERGENCE: &str = "Custom(163)"; // SpotMarkDivergence
const TS0: i64 = 1_800_000_000;
const WSOL: &str = "So11111111111111111111111111111111111111112";
const PYTH_PINNED: &str = "7UVimffxr9ow1uXYxsr4LHAcV58mLzhmwaeKvJ1pjLiE";
const PYTH_RECEIVER: &str = "rec5EKMGg6MxZYaMdyBfgwp4d5rB9T1VQH5pJv5LtFJ";
const SOL_USD_FEED_HEX: &str = "ef0d8b6fda2ceba41da15d4095d1da392a0d2f8ed0c6c7bc0f4cfac8c280b56d";
/// SOL/USD = $100.00 (expo -8) so that $10 per lot == exactly 0.1 SOL per lot.
const SOL_PRICE_E8: i64 = 10_000_000_000;
/// Open size in USD notional (the depth cap of a first DEX reading is about $39, see GATE_SETUP).
const OPEN_USD: i128 = 10;

fn pk(s: &str) -> Pubkey {
    Pubkey::from_str(s).unwrap()
}

fn feed_id() -> [u8; 32] {
    let mut f = [0u8; 32];
    for i in 0..32 {
        f[i] = u8::from_str_radix(&SOL_USD_FEED_HEX[2 * i..2 * i + 2], 16).unwrap();
    }
    f
}

fn mint_with(decimals: u8) -> Vec<u8> {
    let mut d = vec![0u8; Mint::LEN];
    Mint::pack(
        Mint { mint_authority: COption::None, supply: 0, decimals, is_initialized: true, freeze_authority: COption::None },
        &mut d,
    )
    .unwrap();
    d
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    /// Raydium CPMM, quote side = the market collateral mint.
    RaydiumColl,
    /// PumpSwap, quote side = WSOL (needs the Pyth SOL/USD account).
    PumpWsol,
}

#[derive(Clone, Copy)]
struct Pool {
    kind: Kind,
    pool: Pubkey,
    base_vault: Pubkey,
    quote_vault: Pubkey,
    base_mint: Pubkey,
    quote_mint: Pubkey,
    /// base reserve in atoms (fixed; the spot is moved by writing the quote vault)
    base_res: u64,
    /// quote atoms per collateral atom of spot (1 for the collateral quote, 10 for WSOL at $100)
    mult: u64,
}

impl Pool {
    fn wsol(&self) -> bool {
        self.kind == Kind::PumpWsol
    }
}

fn err_string(r: &Result<(), String>) -> String {
    match r {
        Ok(()) => "Ok".to_string(),
        Err(e) => e.clone(),
    }
}

impl Env {
    fn set_ts(&mut self, ts: i64) {
        let mut c = self.svm.get_sysvar::<solana_sdk::clock::Clock>();
        c.unix_timestamp = ts;
        self.svm.set_sysvar::<solana_sdk::clock::Clock>(&c);
    }

    fn lot_exp(&self) -> u32 {
        let data = self.svm.get_account(&self.market).unwrap().data;
        let p = state::read_asset_oracle_profile(&data, 0).unwrap();
        p._padding0[percolator_prog::constants::PROFILE_LOT_EXP_IDX] as u32
    }

    fn put_mint(&mut self, key: Pubkey, decimals: u8) {
        self.svm
            .set_account(
                key,
                Account { lamports: 1_000_000_000, data: mint_with(decimals), owner: spl_token::ID, executable: false, rent_epoch: 0 },
            )
            .unwrap();
    }

    fn put_vault(&mut self, key: Pubkey, mint: Pubkey, auth: Pubkey, amount: u64) {
        self.svm
            .set_account(
                key,
                Account { lamports: 1_000_000_000, data: make_token_data(mint, auth, amount), owner: spl_token::ID, executable: false, rent_epoch: 0 },
            )
            .unwrap();
    }

    /// A SYNTHETIC pool of `kind` (the program only reads it). Base = a fresh 6-decimal mint.
    /// Base reserve = 10^(12 + lot_exp) / `shallow` atoms, so spot S (collateral atoms per lot) needs
    /// exactly quote = S * 10^6 * mult / shallow atoms. Initial spot = `spot_e6`.
    fn new_pool(&mut self, kind: Kind, shallow: u64, spot_e6: u64) -> Pool {
        let le = self.lot_exp();
        let base_mint = fresh_key();
        self.put_mint(base_mint, 6);
        let (quote_mint, mult) = match kind {
            Kind::RaydiumColl => (self.mint, 1u64),
            Kind::PumpWsol => {
                let w = pk(WSOL);
                self.put_mint(w, 9);
                (w, 10u64)
            }
        };
        let pool = fresh_key();
        let base_vault = fresh_key();
        let quote_vault = fresh_key();
        let base_res = (10u128.pow(12 + le) / shallow as u128) as u64;
        let p = Pool { kind, pool, base_vault, quote_vault, base_mint, quote_mint, base_res, mult };
        let mut d;
        let owner;
        match kind {
            Kind::RaydiumColl => {
                owner = ds::RAYDIUM_CPMM_PROGRAM_ID;
                d = vec![0u8; ds::RAYDIUM_POOL_LEN];
                d[0..8].copy_from_slice(&ds::RAYDIUM_POOL_DISC);
                d[ds::RAYDIUM_OFF_VAULT0..ds::RAYDIUM_OFF_VAULT0 + 32].copy_from_slice(base_vault.as_ref());
                d[ds::RAYDIUM_OFF_VAULT1..ds::RAYDIUM_OFF_VAULT1 + 32].copy_from_slice(quote_vault.as_ref());
                d[ds::RAYDIUM_OFF_MINT0..ds::RAYDIUM_OFF_MINT0 + 32].copy_from_slice(base_mint.as_ref());
                d[ds::RAYDIUM_OFF_MINT1..ds::RAYDIUM_OFF_MINT1 + 32].copy_from_slice(quote_mint.as_ref());
                d[ds::RAYDIUM_OFF_PROGRAM0..ds::RAYDIUM_OFF_PROGRAM0 + 32].copy_from_slice(spl_token::ID.as_ref());
                d[ds::RAYDIUM_OFF_PROGRAM1..ds::RAYDIUM_OFF_PROGRAM1 + 32].copy_from_slice(spl_token::ID.as_ref());
                d[ds::RAYDIUM_OFF_STATUS] = 0;
            }
            Kind::PumpWsol => {
                owner = ds::PUMPSWAP_AMM_PROGRAM_ID;
                d = vec![0u8; 300];
                d[0..8].copy_from_slice(&ds::PUMPSWAP_POOL_DISC);
                d[ds::PUMPSWAP_OFF_BASE_MINT..ds::PUMPSWAP_OFF_BASE_MINT + 32].copy_from_slice(base_mint.as_ref());
                d[ds::PUMPSWAP_OFF_QUOTE_MINT..ds::PUMPSWAP_OFF_QUOTE_MINT + 32].copy_from_slice(quote_mint.as_ref());
                d[ds::PUMPSWAP_OFF_BASE_VAULT..ds::PUMPSWAP_OFF_BASE_VAULT + 32].copy_from_slice(base_vault.as_ref());
                d[ds::PUMPSWAP_OFF_QUOTE_VAULT..ds::PUMPSWAP_OFF_QUOTE_VAULT + 32].copy_from_slice(quote_vault.as_ref());
                // virtual quote (i128 @245) = 0, protocol/creator fees (u64 @271/@279) = 0
            }
        }
        self.svm
            .set_account(pool, Account { lamports: 1_000_000_000, data: d, owner, executable: false, rent_epoch: 0 })
            .unwrap();
        self.put_vault(base_vault, base_mint, pool, base_res);
        self.put_vault(quote_vault, quote_mint, pool, 0);
        self.set_spot(&p, spot_e6);
        p
    }

    /// Quote vault amount for a spot of `spot_e6` collateral atoms per lot (exact at e6 granularity).
    fn quote_for_spot(&self, p: &Pool, spot_e6: u64) -> u64 {
        let le = self.lot_exp();
        let q = (spot_e6 as u128) * (p.mult as u128) * (p.base_res as u128) / 10u128.pow(6 + le);
        u64::try_from(q).expect("quote reserve fits u64")
    }

    fn set_spot(&mut self, p: &Pool, spot_e6: u64) {
        let q = self.quote_for_spot(p, spot_e6);
        self.put_vault(p.quote_vault, p.quote_mint, p.pool, q);
    }

    fn set_reserves(&mut self, p: &Pool, base: u64, quote: u64) {
        self.put_vault(p.base_vault, p.base_mint, p.pool, base);
        self.put_vault(p.quote_vault, p.quote_mint, p.pool, quote);
    }

    fn pda(&self) -> Pubkey {
        state::derive_depth_source(&self.pid, &self.market).0
    }

    fn record(&self) -> Option<ds::DepthSourceV22> {
        self.svm
            .get_account(&self.pda())
            .filter(|a| !a.data.is_empty())
            .map(|a| state::read_depth_source(&a.data).expect("valid record"))
    }

    /// Tag 123 op 1 (pin) signed by the upgrade authority (= admin, ProgramData mock from `bind`).
    fn pin(&mut self, p: &Pool) -> Result<(), String> {
        let admin = self.admin.insecure_clone();
        let program_data =
            Pubkey::find_program_address(&[self.pid.as_ref()], &solana_sdk::bpf_loader_upgradeable::ID).0;
        let claim = state::derive_pool_claim(&self.pid, &p.pool.to_bytes()).0;
        let mut accounts = vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new_readonly(program_data, false),
            AccountMeta::new(self.market, false),
            AccountMeta::new(self.pda(), false),
            AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
        ];
        for a in [p.pool, p.base_vault, p.quote_vault, p.base_mint, p.quote_mint] {
            accounts.push(AccountMeta::new_readonly(a, false));
        }
        accounts.push(AccountMeta::new(claim, false));
        // RC27-3: tag 123 op 1 carries the vault registry / vault-LP state / bond tranche PDAs.
        for a in [
            state::derive_lp_vault_registry(&self.pid, &self.market).0,
            state::derive_vault_lp_state(&self.pid, &self.market).0,
            state::derive_bond_tranche(&self.pid, &self.market).0,
        ] {
            accounts.push(AccountMeta::new_readonly(a, false));
        }
        self.send(ProgInstruction::SetDepthSource { op: 1, asset_index: 0, market_id: 1 }, accounts, &[&admin])
    }

    /// PushAuthMarkDepth mode 2 (on-chain DEX depth) at the CURRENT slot, mark = current P_last.
    fn push_dex(&mut self, p: &Pool) -> Result<(), String> {
        let mark = self.eff_price();
        self.push_dex_at(p, mark)
    }

    fn push_dex_at(&mut self, p: &Pool, mark: u64) -> Result<(), String> {
        let admin = self.admin.insecure_clone();
        let seq = self.oracle_seq() + 1;
        let pda = self.pda();
        let mut accounts = vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(self.market, false)];
        for a in [pda, p.pool, p.base_vault, p.quote_vault] {
            accounts.push(AccountMeta::new_readonly(a, false));
        }
        self.send(
            ProgInstruction::PushAuthMarkDepth {
                market_id: 1,
                asset_index: 0,
                now_slot: self.slot,
                mark_e6: mark,
                observation_sequence: seq,
                depth_mode: 2,
                depth_e6: 0,
            },
            accounts,
            &[&admin],
        )
    }

    /// Pin the pool and take two mode-2 readings (DEPTH_EVER, DEX source).
    /// rc23 D10: tag 123 refuses a pin whose base fee net of the creator + insurance shares is under the
    /// 30 bps band. STATE POKE (setup only): creator 0, insurance 1200, LP the rest, over a 35 bps base fee.
    fn poke_pin_fee_floor(&mut self) {
        let mut acc = self.svm.get_account(&self.market).unwrap();
        let mut cfg = state::read_market_config_mode_and_capacity(&acc.data).unwrap().0;
        cfg.trade_fee_base_bps = cfg.trade_fee_base_bps.max(35);
        cfg.creator_share_bps = 0;
        cfg.lp_share_bps = 6_800;
        cfg.insurance_share_bps = 1_200;
        state::write_wrapper_config(&mut acc.data, &cfg).unwrap();
        self.svm.set_account(self.market, acc).unwrap();
    }

    fn pin_with_depth(&mut self, p: &Pool, label: &str) {
        self.poke_pin_fee_floor();
        self.pin(p).expect("tag 123 SetDepthSource op 1 (setup)");
        for _ in 0..2 {
            self.next_slot();
            self.push_dex(p).expect("mode-2 push (setup)");
        }
        self.assert_pinned(label);
    }

    /// Setup evidence: the pin is active (record + DEPTH_DEX_PINNED bit). Asserts it.
    fn assert_pinned(&self, label: &str) {
        let rec = self.record().expect("depth_src record exists");
        let g = growth_rec(self).expect("growth record");
        let bit = growth_v19::depth_dex_pinned(g.depth_source);
        println!(
            "GATE_SETUP [{label}] record.is_active={} DEPTH_DEX_PINNED={} depth_e6={} last_good={} source_bits={:#x} P_last={} lot_exp={} slot={} ts={}",
            rec.is_active(),
            bit,
            g.depth_e6,
            g.depth_last_good_e6,
            g.depth_source,
            self.eff_price(),
            self.lot_exp(),
            self.slot,
            self.svm.get_sysvar::<solana_sdk::clock::Clock>().unix_timestamp
        );
        assert!(rec.is_active() && bit, "[{label}] setup: the pin must be active");
    }

    /// The spot proof accounts for `p` (read-only, at the END of the TradeCpi list).
    fn proof(&self, p: &Pool) -> Vec<Pubkey> {
        let mut v = vec![p.pool, p.base_vault, p.quote_vault];
        if p.wsol() {
            v.push(pk(PYTH_PINNED));
        }
        v.push(self.pda());
        v
    }

    fn set_pyth_at(&mut self, addr: Pubkey, feed: [u8; 32], publish_time: i64) {
        let mut data = vec![0u8; 134];
        data[0..8].copy_from_slice(&[0x22, 0xf1, 0x23, 0x63, 0x9d, 0x7e, 0xf4, 0xcd]);
        data[40] = 1; // Full verification
        data[41..73].copy_from_slice(&feed);
        data[73..81].copy_from_slice(&SOL_PRICE_E8.to_le_bytes());
        data[81..89].copy_from_slice(&10_000u64.to_le_bytes()); // conf: 0.01 bps
        data[89..93].copy_from_slice(&(-8i32).to_le_bytes());
        data[93..101].copy_from_slice(&publish_time.to_le_bytes());
        self.svm
            .set_account(
                addr,
                Account { lamports: 1_000_000_000, data, owner: pk(PYTH_RECEIVER), executable: false, rent_epoch: 0 },
            )
            .unwrap();
    }

    /// TradeCpi (taker = `t`) with read-only `extra` accounts appended AFTER `[6] matcher_delegate`.
    fn trade_with_tail(&mut self, t: &Trader, lp: &Lp, size_q: i128, extra: &[Pubkey]) -> Result<(), String> {
        let before = self.position(t.portfolio);
        let (a_id, _, a_epoch) = self.identity(t.portfolio);
        let (b_id, b_seq, b_epoch) = self.identity(lp.portfolio);
        let market_id =
            state::read_market_trade_preflight(&self.svm.get_account(&self.market).unwrap().data, 0).unwrap().3;
        let kp = t.kp.insecure_clone();
        let mut accounts = vec![
            AccountMeta::new(t.kp.pubkey(), true),
            AccountMeta::new(self.market, false),
            AccountMeta::new(t.portfolio, false),
            AccountMeta::new(lp.portfolio, false),
            AccountMeta::new_readonly(self.matcher, false),
            AccountMeta::new(lp.ctx, false),
            AccountMeta::new_readonly(lp.delegate, false),
        ];
        accounts.extend(extra.iter().map(|a| AccountMeta::new_readonly(*a, false)));
        let r = self.send(
            ProgInstruction::TradeCpi {
                account_a_portfolio_id: a_id,
                account_a_position_epoch: a_epoch,
                account_b_portfolio_id: b_id,
                account_b_position_epoch: b_epoch,
                market_id,
                account_b_matcher_sequence: b_seq,
                asset_index: 0,
                size_q,
                fee_bps: GROWTH_FEE,
                limit_price: 0,
                backing_fee_cap_bps: 10_000,
            },
            accounts,
            &[&kp],
        );
        if r.is_ok() {
            let opens = {
                let after = before + size_q;
                before == 0 || (before > 0) != (after > 0) && after != 0 || after.unsigned_abs() > before.unsigned_abs()
            };
            println!(
                "GATE_CU kind={} extra_accounts={} pinned={} cu={}",
                if opens { "open" } else { "exit" },
                extra.len(),
                self.record().map(|r| r.is_active()).unwrap_or(false),
                self.last_cu
            );
        }
        r
    }

    fn withdraw_all(&mut self, t: &Trader) -> Result<u64, String> {
        let cap = self.portfolio(t.portfolio).capital;
        let dest = self.token_account(self.mint, t.kp.pubkey(), 0);
        let (pid_, seq, _) = self.identity(t.portfolio);
        let kp = t.kp.insecure_clone();
        self.send(
            ProgInstruction::Withdraw { portfolio_id: pid_, expected_sequence: seq, amount: cap },
            vec![
                AccountMeta::new(t.kp.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new(t.portfolio, false),
                AccountMeta::new(dest, false),
                AccountMeta::new(self.vault_token, false),
                AccountMeta::new_readonly(self.vault_authority, false),
                AccountMeta::new_readonly(spl_token::ID, false),
            ],
            &[&kp],
        )?;
        let paid = self.tok(dest);
        self.paid_out += paid as u128;
        Ok(paid)
    }
}

struct Scn {
    env: Env,
    lp: Lp,
    pool: Pool,
    /// every trader portfolio created through `trader()` (cranked on each `tick`)
    known: Vec<Pubkey>,
    /// unpinned market with keeper-attested depth: `tick` pushes a mode-1 depth
    attested: bool,
    /// depth_e6 pushed by `tick` when `attested`
    att_depth: u64,
}

impl Scn {
    fn trader(&mut self) -> Trader {
        let t = self.env.new_trader(TAKER_CAP);
        self.known.push(t.portfolio);
        // observed: a trade one slot after a fresh portfolio's deposit is refused EngineLossStale (121)
        // on any binary; one extra tick (push + crank of every known portfolio) clears it.
        self.tick();
        t
    }

    /// One slot forward, then a fresh price push at THAT slot (mode 2 from the pool when pinned, mode 1
    /// attested depth when `attested`, else mark-only) and a crank of the LP and every known trader, so
    /// that a trade in the same slot sees a fully accrued market (max_accrual_dt_slots = 1).
    fn tick(&mut self) {
        self.tick_mark(None)
    }

    /// `tick` pushing `mark` (default: the current P_last) on an unpinned market.
    fn tick_mark(&mut self, mark: Option<u64>) {
        self.env.next_slot();
        let pinned = self.env.record().map(|r| r.is_active()).unwrap_or(false);
        let p = self.pool;
        if pinned {
            self.env.push_dex(&p).expect("mode-2 push (tick)");
        } else if self.attested {
            let m = mark.unwrap_or(self.env.eff_price());
            let d = self.att_depth;
            self.env.push_depth(m, d).expect("mode-1 push (tick)");
        } else {
            let m = mark.unwrap_or(self.env.eff_price());
            self.env.push_mark_only(m).expect("mark-only push (tick)");
        }
        let lpp = self.lp.portfolio;
        let mut all = vec![lpp];
        all.extend(self.known.clone());
        for k in all {
            if let Err(e) = self.env.crank(k) {
                let code = e.split("Custom(").nth(1).map(|x| x.split(')').next().unwrap_or("").to_string()).unwrap_or_default();
                println!("GATE_TICK slot={} crank {} -> Custom({code})", self.env.slot, if k == lpp { "lp" } else { "trader" });
            }
        }
    }
}

/// Bound vault LP with $10k junior, a synthetic pool at spot == P_last, Pyth (WSOL kind) fresh at the
/// pinned address. `pin_now` = pin + two mode-2 readings at once; else the market stays UNPINNED so a
/// position can be opened with no proof (needed to test exits against the base binary).
fn scn(kind: Kind, shallow: u64, pin_now: bool, label: &str) -> Scn {
    scn_p(growth_params(), kind, shallow, pin_now, label)
}

fn scn_p(params: Params, kind: Kind, shallow: u64, pin_now: bool, label: &str) -> Scn {
    let mut env = Env::new(params);
    let lp = env.bind(2_000);
    let admin = env.admin.insecure_clone();
    env.junior_deposit_as(&admin, lp.portfolio, 10_000_000_000).expect("junior $10k");
    env.set_ts(TS0);
    let p_last = env.eff_price();
    let pool = env.new_pool(kind, shallow, p_last);
    if kind == Kind::PumpWsol {
        env.set_pyth_at(pk(PYTH_PINNED), feed_id(), TS0);
    }
    println!(
        "GATE_SETUP [{label}] kind={kind:?} lot_exp={} P_last={p_last} base_res={} quote_res={} spot_e6_per_lot={}",
        env.lot_exp(),
        pool.base_res,
        env.tok(pool.quote_vault),
        p_last
    );
    let mut s = Scn { env, lp, pool, known: vec![], attested: false, att_depth: 30_000_000_000 };
    if pin_now {
        let p = s.pool;
        s.env.pin_with_depth(&p, label);
    }
    s
}

fn open_q(env: &Env, usd: i128) -> i128 {
    tokq(env.price, usd)
}

/// Pre-pin open with NO proof (the market is unpinned: byte-for-byte the base behaviour).
fn open_unpinned(s: &mut Scn, usd: i128, long: bool) -> Trader {
    let t = s.trader();
    s.tick();
    let q = open_q(&s.env, usd) * if long { 1 } else { -1 };
    let lp = Lp { portfolio: s.lp.portfolio, owner_key: s.lp.owner_key, ctx: s.lp.ctx, delegate: s.lp.delegate };
    s.env.trade_with_tail(&t, &lp, q, &[]).expect("pre-pin open with no proof (unpinned market)");
    assert_eq!(s.env.position(t.portfolio), q, "pre-pin open filled in full");
    t
}

fn lp_of(s: &Scn) -> Lp {
    Lp { portfolio: s.lp.portfolio, owner_key: s.lp.owner_key, ctx: s.lp.ctx, delegate: s.lp.delegate }
}

fn base_hint(r: &Result<(), String>) -> &'static str {
    // On a binary without the gate the matcher-tail validator rejects the program-owned depth_src PDA.
    let ic = format!("Custom({})", PercolatorError::InvalidInstruction as u32);
    match r {
        Err(e) if e.contains(&ic) => " [hint: InvalidInstruction = the proof (program-owned depth_src PDA) is not parsed by this binary]",
        _ => "",
    }
}

/// The attempt must be refused with `code`, and the trader's position must be `pos_before`.
fn expect_refused(env: &Env, r: &Result<(), String>, code: &str, t: &Trader, pos_before: i128, what: &str) {
    println!("GATE_OUT [{what}] result={}", err_string(r));
    match r {
        Ok(()) => panic!(
            "[{what}] expected {code} but the open FILLED (position {} -> {})",
            pos_before,
            env.position(t.portfolio)
        ),
        Err(e) => assert!(e.contains(code), "[{what}] expected {code}, got {e}{}", base_hint(r)),
    }
    assert_eq!(env.position(t.portfolio), pos_before, "[{what}] a refused open changes nothing");
}

/// The attempt must fill (Ok) and move the position by exactly `size`.
fn expect_fills(env: &Env, r: &Result<(), String>, t: &Trader, pos_before: i128, size: i128, what: &str) {
    println!("GATE_OUT [{what}] result={}", err_string(r));
    assert!(r.is_ok(), "[{what}] expected the fill to succeed, got {}{}", err_string(r), base_hint(r));
    assert_eq!(env.position(t.portfolio), pos_before + size, "[{what}] filled in full");
}


// ---------------------------------------------------------------------------------------------------
// S10 on MAINNET builds: an off-band keeper-priced (AUTH_MARK) growth asset cannot take an open
// under the existing rules: a 1-slot off-band growth market is refused at InitMarket (105,
// init_market_apply_phase4_view), a bound vault LP (tag 94) needs a 1-slot market, and an open on a
// growth asset without a bound vault LP is refused 97 (GrowthRequiresBoundVaultLp). The J4 hole
// (N_cap = lambda*C_m, no depth cap) is therefore closed on mainnet without a new rule.
// Build under test: env LT3_SO (default: mainnet head); the mainnet base build gives the same 97.
// ---------------------------------------------------------------------------------------------------
fn lt3_open() -> (Result<(), String>, Env, Trader, i128) {
    // Mainnet builds fail tag 94 closed (no canonical vault-LP matcher without `mainnet-ids`) and a
    // bound vault LP needs a 1-slot market (= band market on mainnet), so the off-band market is
    // exercised through TradeNoCpi between two plain portfolios (same gate, same side checks).
    let mut env = Env::new(growth_params());
    env.set_ts(TS0);
    let a = env.new_trader(TAKER_CAP);
    let b = env.new_trader(TAKER_CAP);
    for _ in 0..2 {
        env.next_slot();
        let m = env.eff_price();
        env.push_mark_only(m).expect("mark-only push");
        let _ = env.crank(a.portfolio);
        let _ = env.crank(b.portfolio);
    }
    let q = open_q(&env, OPEN_USD);
    let (a_id, _, a_epoch) = env.identity(a.portfolio);
    let (b_id, _, b_epoch) = env.identity(b.portfolio);
    let market_id = state::read_market_trade_preflight(&env.svm.get_account(&env.market).unwrap().data, 0).unwrap().3;
    let (ka, kb) = (a.kp.insecure_clone(), b.kp.insecure_clone());
    let px = env.eff_price();
    let market = env.market;
    let r = env.send(
        ProgInstruction::TradeNoCpi {
            account_a_portfolio_id: a_id,
            account_a_position_epoch: a_epoch,
            account_b_portfolio_id: b_id,
            account_b_position_epoch: b_epoch,
            asset_index: 0,
            market_id,
            size_q: q,
            exec_price: px,
            fee_bps: 0,
            backing_fee_cap_bps: 10_000,
        },
        vec![
            AccountMeta::new(ka.pubkey(), true),
            AccountMeta::new(kb.pubkey(), true),
            AccountMeta::new(market, false),
            AccountMeta::new(a.portfolio, false),
            AccountMeta::new(b.portfolio, false),
        ],
        &[&ka, &kb],
    );
    println!("LT3_OUT so={} result={}", program_path().display(), err_string(&r));
    (r, env, a, q)
}

/// The mainnet tests run only when LT3_SO is set.
fn lt3_enabled() -> bool {
    if std::env::var_os("LT3_SO").is_none() {
        println!("SKIP: set LT3_SO=<mainnet .so>");
        return false;
    }
    true
}

#[test]
fn s10_mainnet_offband_growth_open_refused_97() {
    if !lt3_enabled() {
        return;
    }
    if !init_one_slot_offband_growth().1 {
        println!("SKIP: LT3_SO is a devnet build (needs a mainnet .so)");
        return;
    }
    let (r, env, t, _q) = lt3_open();
    match &r {
        Err(e) => assert!(e.contains("Custom(97)"), "expected Custom(97) GrowthRequiresBoundVaultLp, got {e}"),
        Ok(()) => panic!("open FILLED (position {}); expected Custom(97)", env.position(t.portfolio)),
    }
    assert_eq!(env.position(t.portfolio), 0, "a refused open changes nothing");
}

#[test]
fn s10_devnet_unpinned_open_fills_residual() {
    // RESIDUAL on devnet builds (report S10).
    // Run with LT3_SO=<devnet .so>. A REAL fill: the original (devnet-flavour) bound-vault-LP
    // market, 1 slot, no rent block (a mainnet .so cannot init this fixture: 106/105, and tag 94
    // fails closed 81 without mainnet-ids). The open on the unpinned AUTH_MARK asset must fill.
    println!("LT3_SO program_path={}", program_path().display());
    if init_one_slot_offband_growth().1 {
        println!("SKIP: build flavor is mainnet (needs a devnet .so)");
        return;
    }
    let params = Params { rent: false, assets: 1, ..growth_params() };
    let mut s = scn_p(params, Kind::RaydiumColl, 1, false, "lt3-devnet");
    let t = s.trader();
    s.tick();
    let q = open_q(&s.env, OPEN_USD);
    let lp = lp_of(&s);
    let r = s.env.trade_with_tail(&t, &lp, q, &[]);
    println!("LT3_OUT so={} result={}", program_path().display(), err_string(&r));
    expect_fills(&s.env, &r, &t, 0, q, "lt3 devnet open fills");
}

// ---------------------------------------------------------------------------------------------------
// S10 (round 2): a ONE-slot OFF-band growth market is refused at InitMarket on a MAINNET build with
// Custom(105) (PriceBandConfigInvalid) even when the holding-rent block is valid; the devnet build
// accepts the same instruction (the residual the devnet tests above document).
// Build under test: env LT3_SO (mainnet default). Only InitMarketV22 is sent (no vault, no trades).
// ---------------------------------------------------------------------------------------------------
/// Result of the InitMarketV22 plus whether the program logged PERCOLATOR_BUILD_FLAVOR=mainnet.
fn init_one_slot_offband_growth() -> (Result<(), String>, bool) {
    let p = Params { rent: true, assets: 1, ..growth_params() };
    let mut svm = LiteSVM::new();
    let pid = percolator_prog::id();
    svm.add_program(pid, &std::fs::read(program_path()).unwrap());
    svm.add_program(spl_token::ID, &std::fs::read(spl_token_program_path()).unwrap());
    let payer = fresh_kp();
    let admin = fresh_kp();
    let market_kp = fresh_kp();
    let mint = fresh_key();
    svm.airdrop(&payer.pubkey(), 1_000_000_000_000).unwrap();
    svm.airdrop(&admin.pubkey(), 1_000_000_000_000).unwrap();
    svm.set_account(
        mint,
        Account { lamports: 1_000_000_000, data: make_mint_data(), owner: spl_token::ID, executable: false, rent_epoch: 0 },
    )
    .unwrap();
    svm.set_account(
        market_kp.pubkey(),
        Account {
            lamports: 1_000_000_000,
            data: vec![0u8; state::market_account_len_for_capacity(p.assets as usize).unwrap()],
            owner: pid,
            executable: false,
            rent_epoch: 0,
        },
    )
    .unwrap();
    svm.warp_to_slot(1);
    let base = ProgInstruction::InitMarket {
        max_portfolio_assets: p.assets,
        h_min: 0,
        h_max: 10,
        initial_price: p.price,
        min_nonzero_mm_req: 1,
        min_nonzero_im_req: 2,
        maintenance_margin_bps: p.mm_bps,
        initial_margin_bps: p.im_bps,
        max_trading_fee_bps: 10_000,
        trade_fee_base_bps: p.fee_bps,
        liquidation_fee_bps: 0,
        liquidation_fee_cap: 0,
        min_liquidation_abs: 0,
        max_price_move_bps_per_slot: p.move_bps,
        max_accrual_dt_slots: 1,
        max_abs_funding_e9_per_slot: p.funding,
        min_funding_lifetime_slots: 1,
        max_account_b_settlement_chunks: 1,
        max_bankrupt_close_chunks: 1,
        max_bankrupt_close_lifetime_slots: 100,
        maintenance_fee_per_slot: p.maint_fee,
    };
    let (r, l) = p.growth.unwrap();
    let init = ProgInstruction::InitMarketV22 {
        market: Box::new(base),
        growth_r_gap_bps: r,
        growth_l_launch_x100: l,
        lot_exp: 0,
        // a VALID off-band rent block (band_bps = 0): the same values the mainnet-accepted 2-slot fixture uses
        phase4: percolator_prog::ix::InitMarketPhase4 {
            rent_max_e9_per_slot: 23,
            rent_kink_bps: 8_000,
            band_bps: 0,
            band_max_epoch_slots: 0,
            band_max_pin_slots: 0,
            band_min_leg_notional: 0,
        },
    };
    let ix = Instruction {
        program_id: pid,
        accounts: vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(market_kp.pubkey(), true),
            AccountMeta::new_readonly(mint, false),
        ],
        data: init.encode(),
    };
    let ixs = vec![ComputeBudgetInstruction::set_compute_unit_limit(1_400_000), ix];
    svm.expire_blockhash();
    let tx = Transaction::new_signed_with_payer(&ixs, Some(&payer.pubkey()), &[&payer, &admin, &market_kp], svm.latest_blockhash());
    let (res, logs) = match svm.send_transaction(tx) {
        Ok(m) => (Ok(()), m.logs),
        Err(e) => {
            let l = e.meta.logs.clone();
            (Err(format!("{e:?}")), l)
        }
    };
    let flavor = logs.iter().find(|l| l.contains("PERCOLATOR_BUILD_FLAVOR=")).cloned();
    println!("LT3_FLAVOR log={flavor:?}");
    (res, flavor.map(|l| l.contains("PERCOLATOR_BUILD_FLAVOR=mainnet")).unwrap_or(false))
}

#[test]
fn s10_mainnet_offband_one_slot_growth_init_refused_105() {
    if !lt3_enabled() {
        return;
    }
    println!("LT3_SO program_path={}", program_path().display());
    let (r, mainnet) = init_one_slot_offband_growth();
    println!("LT3_OUT so={} init_result={} mainnet_flavor={mainnet}", program_path().display(), err_string(&r));
    let devnet = !mainnet;
    if devnet {
        assert!(r.is_ok(), "devnet build: the 1-slot off-band growth InitMarket must succeed, got {}", err_string(&r));
    } else {
        match &r {
            Err(e) => assert!(e.contains("Custom(105)"), "mainnet build: expected Custom(105), got {e}"),
            Ok(()) => panic!("mainnet build: the 1-slot off-band growth InitMarket SUCCEEDED; expected Custom(105)"),
        }
    }
}
