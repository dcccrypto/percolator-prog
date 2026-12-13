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
                if std::env::var_os("R3_LOGS").is_some() {
                    for l in &m.logs {
                        println!("R3_LOG {l}");
                    }
                }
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
    Params { price: GPRICE, funding: 1, growth: Some((400, 1_000)), move_bps: 4, ..Params::default() }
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
// JOBGATE: tests for the in-transaction OPEN GATE (spot proof + `ds::SPOT_GATE_BPS` band (30 bps, D7) on a DEX-pinned asset).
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
    fn pin_with_depth(&mut self, p: &Pool, label: &str) {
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
    scn_fee(kind, shallow, pin_now, label, SCN_FEE_BPS)
}

/// gate-840 round 4 (D10) / round 5 (D13): the market base fee of every `scn` market. A pin needs
/// the base fee net of the creator AND insurance shares >= the band (`ds::SPOT_GATE_BPS`). The
/// fixture split is creator 0 / insurance 1200 (the insurance minimum, tag 86 at setup), so the
/// cheapest pinnable base is 35 (35 x 0.88 = 30.8; 34 x 0.88 = 29.92). The D10 / D13 tests use
/// `scn_fee` / tags 55 / 86 to vary it.
const SCN_FEE_BPS: u64 = 35;

fn scn_fee(kind: Kind, shallow: u64, pin_now: bool, label: &str, fee_bps: u64) -> Scn {
    scn_params(kind, shallow, pin_now, label, Params { fee_bps, ..growth_params() })
}

fn scn_params(kind: Kind, shallow: u64, pin_now: bool, label: &str, params: Params) -> Scn {
    let mut env = Env::new(params);
    env.set_creator_share(0).expect("tag 86: creator share 0 (setup)");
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
// 1
// ---------------------------------------------------------------------------------------------------
#[test]
fn gate_open_refused_spot_above_and_below() {
    let mut s = scn(Kind::RaydiumColl, 1, true, "t1");
    let lp = lp_of(&s);
    let pool = s.pool;
    let p_last = s.env.eff_price();
    let t = s.trader();
    let q = open_q(&s.env, OPEN_USD);
    for (name, spot) in [("spot +3%", p_last * 10_300 / 10_000), ("spot -3%", p_last * 9_700 / 10_000)] {
        s.tick();
        s.env.set_spot(&pool, spot);
        s.env.assert_pinned(name);
        // clean RED line on a binary without the gate: the same open with NO proof is refused 162.
        let r0 = s.env.trade_with_tail(&t, &lp, q, &[]);
        expect_refused(&s.env, &r0, C_REFUSED_UNAVAILABLE, &t, 0, &format!("{name} long open, no proof"));
        let proof = s.env.proof(&pool);
        let rl = s.env.trade_with_tail(&t, &lp, q, &proof);
        expect_refused(&s.env, &rl, C_REFUSED_DIVERGENCE, &t, 0, &format!("{name} long open"));
        let rs = s.env.trade_with_tail(&t, &lp, -q, &proof);
        expect_refused(&s.env, &rs, C_REFUSED_DIVERGENCE, &t, 0, &format!("{name} short open"));
    }
}

// ---------------------------------------------------------------------------------------------------
// 2
// ---------------------------------------------------------------------------------------------------
#[test]
fn gate_open_without_proof_refused_162() {
    let mut s = scn(Kind::RaydiumColl, 1, true, "t2a");
    let lp = lp_of(&s);
    let pool = s.pool;
    let t = s.trader();
    let q = open_q(&s.env, OPEN_USD);
    s.tick(); // spot == P_last: in band, only the proof is missing
    s.env.assert_pinned("t2a");
    let r = s.env.trade_with_tail(&t, &lp, q, &[]);
    expect_refused(&s.env, &r, C_REFUSED_UNAVAILABLE, &t, 0, "pinned, in band, no proof: long");
    let r = s.env.trade_with_tail(&t, &lp, -q, &[]);
    expect_refused(&s.env, &r, C_REFUSED_UNAVAILABLE, &t, 0, "pinned, in band, no proof: short");
}

#[test]
fn gate_open_wrong_pool_162() {
    let mut s = scn(Kind::RaydiumColl, 1, true, "t2b");
    let lp = lp_of(&s);
    let pool = s.pool;
    let p_last = s.env.eff_price();
    // a second valid-looking pool (same shape, same spot), NOT pinned
    let other = s.env.new_pool(Kind::RaydiumColl, 1, p_last);
    let t = s.trader();
    let q = open_q(&s.env, OPEN_USD);
    s.tick();
    s.env.assert_pinned("t2b");
    let mut proof = s.env.proof(&other); // [other, other_bv, other_qv, pda]
    let r = s.env.trade_with_tail(&t, &lp, q, &proof);
    expect_refused(&s.env, &r, C_REFUSED_UNAVAILABLE, &t, 0, "proof of an unpinned pool (all four accounts consistent)");
    // pool of the pin but the other pool's vaults
    proof = vec![pool.pool, other.base_vault, other.quote_vault, s.env.pda()];
    let r = s.env.trade_with_tail(&t, &lp, q, &proof);
    expect_refused(&s.env, &r, C_REFUSED_UNAVAILABLE, &t, 0, "pinned pool with the other pool's vaults");
}

#[test]
fn gate_open_wrong_vault_162() {
    let mut s = scn(Kind::RaydiumColl, 1, true, "t2c");
    let lp = lp_of(&s);
    let pool = s.pool;
    let p_last = s.env.eff_price();
    let other = s.env.new_pool(Kind::RaydiumColl, 1, p_last);
    let t = s.trader();
    let q = open_q(&s.env, OPEN_USD);
    s.tick();
    s.env.assert_pinned("t2c");
    let pda = s.env.pda();
    let cases: Vec<(&str, Vec<Pubkey>)> = vec![
        ("base vault swapped for another pool's", vec![pool.pool, other.base_vault, pool.quote_vault, pda]),
        ("quote vault swapped for another pool's", vec![pool.pool, pool.base_vault, other.quote_vault, pda]),
        ("vaults in the wrong order", vec![pool.pool, pool.quote_vault, pool.base_vault, pda]),
        ("base vault repeated as quote vault", vec![pool.pool, pool.base_vault, pool.base_vault, pda]),
    ];
    for (what, proof) in cases {
        let r = s.env.trade_with_tail(&t, &lp, q, &proof);
        expect_refused(&s.env, &r, C_REFUSED_UNAVAILABLE, &t, 0, what);
    }
}

// ---------------------------------------------------------------------------------------------------
// 3
// ---------------------------------------------------------------------------------------------------
#[test]
fn gate_boundary_band() {
    // round 2 (D7): the band is `ds::SPOT_GATE_BPS` = 30. On the round-1 binary (50 bps) the
    // "+g + 1e-6" / "-g - 1e-6" / "g + 1" cases FILL (RED).
    let g = ds::SPOT_GATE_BPS;
    assert_eq!(g, 30, "D7: the shipped band is 30 bps");
    let mut s = scn(Kind::RaydiumColl, 1, true, "t3");
    let lp = lp_of(&s);
    let pool = s.pool;
    let t = s.trader();
    let q = open_q(&s.env, OPEN_USD);
    let p_last = s.env.eff_price();
    assert_eq!(p_last * g % 10_000, 0, "setup: +-g bps of P_last is an exact e6 integer");
    let up = |bps: u64| p_last * (10_000 + bps) / 10_000;
    let dn = |bps: u64| p_last * (10_000 - bps) / 10_000;
    // clean RED line on a binary without the gate: pinned + exactly in band but NO proof.
    s.tick();
    s.env.set_spot(&pool, p_last);
    let r = s.env.trade_with_tail(&t, &lp, q, &[]);
    expect_refused(&s.env, &r, C_REFUSED_UNAVAILABLE, &t, 0, "boundary: exactly P_last, no proof");

    // (label, spot_e6, fills?)  Exactly g passes; one e6 step past it (spot +-1) is 163.
    let cases: Vec<(String, u64, bool)> = vec![
        (format!("+{g} bps exactly"), up(g), true),
        (format!("-{g} bps exactly"), dn(g), true),
        (format!("+{g} bps + 1e-6"), up(g) + 1, false),
        (format!("-{g} bps - 1e-6"), dn(g) - 1, false),
        (format!("+{} bps", g + 1), up(g + 1), false),
        (format!("-{} bps", g + 1), dn(g + 1), false),
        ("+40 bps (inside the round-1 50 bps band)".to_string(), up(40), false),
        ("-40 bps (inside the round-1 50 bps band)".to_string(), dn(40), false),
    ];
    let mut pos = 0i128;
    for (name, spot, ok) in cases {
        let name = name.as_str();
        s.tick();
        s.env.set_spot(&pool, spot);
        s.env.assert_pinned(name);
        let diff_bps_x1e6 = (spot as i128 - p_last as i128).abs() * 10_000 * 1_000_000 / p_last as i128;
        println!("GATE_OUT [{name}] spot={spot} P_last={p_last} |diff|={}e-6 bps", diff_bps_x1e6);
        let proof = s.env.proof(&pool);
        let r = s.env.trade_with_tail(&t, &lp, q, &proof);
        if ok {
            expect_fills(&s.env, &r, &t, pos, q, name);
            pos += q;
        } else {
            expect_refused(&s.env, &r, C_REFUSED_DIVERGENCE, &t, pos, name);
        }
    }
}

// ---------------------------------------------------------------------------------------------------
// 4 (exits; the position is opened BEFORE the pin with no proof so this runs on any binary)
// ---------------------------------------------------------------------------------------------------
#[test]
fn gate_exits_allowed_while_diverged() {
    let mut s = scn(Kind::RaydiumColl, 1, false, "t4");
    let lp = lp_of(&s);
    let pool = s.pool;
    let p_last = s.env.eff_price();
    let t1 = open_unpinned(&mut s, 2 * OPEN_USD, true); // reduce, then close, then withdraw
    let t2 = open_unpinned(&mut s, OPEN_USD, false); // close WITH a junk proof
    let q1 = s.env.position(t1.portfolio);
    s.env.pin_with_depth(&pool, "t4");
    s.tick();
    s.env.set_spot(&pool, p_last * 11_000 / 10_000); // +10%
    s.env.assert_pinned("t4 spot +10%");

    // longtail LT-1 restatement: the pool is +10% above the mark. A LONG closer sells at P_last, below
    // spot: ADVERSE for it, so it still fills; but on a spot-gated asset every user close now carries
    // the pinned spot proof (no proof -> 150 SpotGateUnavailable). Liquidation is never gated.
    let proof = s.env.proof(&pool);
    let r = s.env.trade_with_tail(&t1, &lp, -(q1 / 2), &[]);
    expect_refused(&s.env, &r, C_REFUSED_UNAVAILABLE, &t1, q1, "longtail LT-1: reduce half, no proof, spot +10%");
    let r = s.env.trade_with_tail(&t1, &lp, -(q1 / 2), &proof);
    expect_fills(&s.env, &r, &t1, q1, -(q1 / 2), "reduce half, proof, spot +10% (adverse for a long)");
    // close to 0, proof
    let rest = s.env.position(t1.portfolio);
    s.tick();
    s.env.set_spot(&pool, p_last * 11_000 / 10_000);
    let r = s.env.trade_with_tail(&t1, &lp, -rest, &proof);
    expect_fills(&s.env, &r, &t1, rest, -rest, "close to 0, proof, spot +10% (adverse for a long)");
    assert_eq!(s.env.position(t1.portfolio), 0);
    // longtail LT-1 restatement: the SHORT closer buys at P_last, below spot: FAVOURABLE for it. A junk
    // proof (not the pinned keys) -> 150; the real proof -> 104 while the mark lags; it fills once the
    // keeper's mark has caught up to the pool.
    let q2 = s.env.position(t2.portfolio);
    s.tick();
    s.env.set_spot(&pool, p_last * 11_000 / 10_000);
    let junk = [fresh_key(), fresh_key(), fresh_key(), fresh_key()];
    let r = s.env.trade_with_tail(&t2, &lp, -q2, &junk);
    expect_refused(&s.env, &r, C_REFUSED_UNAVAILABLE, &t2, q2, "longtail LT-1: short close, junk proof, spot +10%");
    let r = s.env.trade_with_tail(&t2, &lp, -q2, &proof);
    expect_refused(&s.env, &r, "Custom(104)", &t2, q2, "longtail LT-1: short close, real proof, spot +10% (favourable: waits)");
    lt1_catch_up(&mut s, p_last * 11_000 / 10_000);
    let r = s.env.trade_with_tail(&t2, &lp, -q2, &proof);
    expect_fills(&s.env, &r, &t2, q2, -q2, "longtail LT-1: short close after the mark caught up");
    // withdraw capital
    s.tick();
    let paid = s.env.withdraw_all(&t1).expect("withdraw capital while the pool is +10% off");
    println!("GATE_OUT [t4 withdraw] paid={paid}");
    assert!(paid > 0);
}

#[test]
fn gate_flip_is_an_open_refused_163() {
    let mut s = scn(Kind::RaydiumColl, 1, false, "t4b");
    let lp = lp_of(&s);
    let pool = s.pool;
    let p_last = s.env.eff_price();
    let t = open_unpinned(&mut s, OPEN_USD, true);
    let q = s.env.position(t.portfolio);
    s.env.pin_with_depth(&pool, "t4b");
    s.tick();
    s.env.set_spot(&pool, p_last * 11_000 / 10_000); // +10%
    s.env.assert_pinned("t4b spot +10%");
    let proof = s.env.proof(&pool);
    // Growing the same-side position is an OPEN: refused with and without the proof.
    let r = s.env.trade_with_tail(&t, &lp, q / 2, &[]);
    expect_refused(&s.env, &r, C_REFUSED_UNAVAILABLE, &t, q, "grow, no proof, spot +10%");
    let r = s.env.trade_with_tail(&t, &lp, q / 2, &proof);
    expect_refused(&s.env, &r, C_REFUSED_DIVERGENCE, &t, q, "grow with proof, spot +10%");
    // A flip through TradeCpi on a growth asset is clipped to a close BEFORE the executor (the
    // existing growth rule `growth_leg_reduce_class(.., clip_flips_to_close = true)`), so what
    // executes is a pure close: it is never refused and never crosses zero. (The flip predicate
    // itself is #831's `fill_opens_position`, shared with the stale-open rule.)
    let flip = -(q + q / 2);
    // longtail LT-1 restatement: the clipped flip is a close, so on the pinned asset it needs the proof
    // (no proof -> 150); with the proof the long closer is at the ADVERSE side of spot +10% and fills.
    let r = s.env.trade_with_tail(&t, &lp, flip, &[]);
    expect_refused(&s.env, &r, C_REFUSED_UNAVAILABLE, &t, q, "longtail LT-1: clipped flip (a close), no proof");
    let r = s.env.trade_with_tail(&t, &lp, flip, &proof);
    println!("GATE_OUT [flip clipped to close, proof, spot +10%] result={}", err_string(&r));
    assert!(r.is_ok(), "the clipped flip (a close) must not be refused: {}", err_string(&r));
    assert_eq!(s.env.position(t.portfolio), 0, "the flip executed as a close to exactly 0, never past it");
}

// ---------------------------------------------------------------------------------------------------
// 5 (depth cap on a shallow pinned pool; a position opened before the pin exits freely)
// ---------------------------------------------------------------------------------------------------
fn shallow_scn(label: &str) -> (Scn, Trader, u64, u128) {
    let mut s = scn(Kind::RaydiumColl, 1_000, false, label); // 1000x shallower pool, same spot
    let pool = s.pool;
    let t_exit = open_unpinned(&mut s, OPEN_USD, true);
    s.env.pin_with_depth(&pool, label);
    s.tick();
    s.env.assert_pinned(label);
    let g = growth_rec(&s.env).unwrap();
    let usable = g.depth_e6.min(g.depth_last_good_e6);
    let capq = growth_v19::depth_cap_q_kappa(growth_v19::kappa_eff_bps(5_000, None), Some(usable), s.env.price, POS as u128);
    println!(
        "GATE_SETUP [{label}] shallow pool: depth_e6={} last_good={} usable={usable} => kappa*depth cap {capq} q = ${} notional",
        g.depth_e6,
        g.depth_last_good_e6,
        capq as i128 * s.env.price as i128 / POS / 1_000_000
    );
    (s, t_exit, usable, capq)
}

#[test]
fn gate_depth_cap_refuses_over_cap_open_and_allows_exit() {
    let (mut s, t_exit, _usable, capq) = shallow_scn("t5");
    let lp = lp_of(&s);
    let pool = s.pool;
    let big = open_q(&s.env, 200);
    assert!((big as u128) > capq, "setup: the $200 open is above the cap");
    let t0 = s.trader();
    s.tick();
    // control that is live on every binary: the same over-cap open with NO proof. A binary without the
    // gate clips it by kappa*depth; a gated one refuses it (162). Either way the position is <= cap.
    let r0 = s.env.trade_with_tail(&t0, &lp, big, &[]);
    let pos0 = s.env.position(t0.portfolio);
    println!("GATE_OUT [t5 over-cap open $200, no proof] result={} position={pos0} cap={capq}", err_string(&r0).chars().take(60).collect::<String>());
    assert!(pos0 >= 0 && (pos0 as u128) <= capq, "no-proof: filled {pos0} above the kappa*depth cap {capq}");
    let t = s.trader();
    s.tick();
    let proof = s.env.proof(&pool);
    let r = s.env.trade_with_tail(&t, &lp, big, &proof);
    let pos = s.env.position(t.portfolio);
    println!("GATE_OUT [t5 over-cap open $200 with proof, spot in band] result={} position={pos} cap={capq}", err_string(&r));
    // the CPI route clips to a partial/zero fill and returns Ok: assert the position, not the result
    assert!(pos >= 0 && (pos as u128) <= capq, "filled {pos} above the kappa*depth cap {capq}");
    assert!(pos < big, "the over-cap open must not fill in full");
    // the existing position (opened before the pin) closes freely, no proof
    let q = s.env.position(t_exit.portfolio);
    s.tick();
    // longtail LT-1 restatement: a user close on the pinned asset carries the spot proof (no proof ->
    // 150); with it (spot == P_last, not favourable) the existing position still closes in full.
    let r = s.env.trade_with_tail(&t_exit, &lp, -q, &[]);
    expect_refused(&s.env, &r, C_REFUSED_UNAVAILABLE, &t_exit, q, "longtail LT-1: close existing position, no proof");
    let proof = s.env.proof(&pool);
    let r = s.env.trade_with_tail(&t_exit, &lp, -q, &proof);
    expect_fills(&s.env, &r, &t_exit, q, -q, "close existing position on the shallow pinned market (with proof)");
}

#[test]
fn gate_depth_cap_small_open_with_proof_fills() {
    // A shallow pinned pool with NO position opened before the pin, so the LP's exposure is 0 and
    // the whole kappa*depth cap is headroom. (shallow_scn opens one before the pin; that position
    // alone is above the new cap, which zero-fills every open -- the depth cap working.)
    let mut s = scn(Kind::RaydiumColl, 1_000, false, "t5b");
    let pool = s.pool;
    s.env.pin_with_depth(&pool, "t5b");
    let lp = lp_of(&s);
    let t = s.trader();
    let small = open_q(&s.env, 1);
    let proof = s.env.proof(&pool);
    let r = s.env.trade_with_tail(&t, &lp, small, &proof);
    expect_fills(&s.env, &r, &t, 0, small, "small in-band open with proof under the depth cap");
}

// ---------------------------------------------------------------------------------------------------
// 6 (PumpSwap / WSOL quote + Pyth SOL/USD at the pinned address)
// ---------------------------------------------------------------------------------------------------
#[test]
fn gate_wsol_pyth_fresh_ok_stale_refused() {
    let mut s = scn(Kind::PumpWsol, 1, false, "t6");
    let lp = lp_of(&s);
    let pool = s.pool;
    let t_exit = open_unpinned(&mut s, OPEN_USD, true); // exits with a stale Pyth (no proof needed)
    let t_exit2 = open_unpinned(&mut s, OPEN_USD, true); // exit WITH the real proof but stale Pyth
    s.env.pin_with_depth(&pool, "t6");
    let pinned_addr = pk(PYTH_PINNED);
    let t = s.trader();
    let q = open_q(&s.env, OPEN_USD);
    let pda = s.env.pda();
    let tail_with = |addr: Pubkey| vec![pool.pool, pool.base_vault, pool.quote_vault, addr, pda];

    // clean RED line on a binary without the gate: pinned, spot in band, fresh Pyth, but NO proof
    s.tick();
    s.env.set_pyth_at(pinned_addr, feed_id(), TS0);
    let r = s.env.trade_with_tail(&t, &lp, q, &[]);
    expect_refused(&s.env, &r, C_REFUSED_UNAVAILABLE, &t, 0, "WSOL pool, no proof");

    // age exactly 60 s fills
    s.tick();
    s.env.set_pyth_at(pinned_addr, feed_id(), TS0 - 60);
    let r = s.env.trade_with_tail(&t, &lp, q, &s.env.proof(&pool));
    expect_fills(&s.env, &r, &t, 0, q, "Pyth age 60 s");
    let pos = q;
    // age 61 s: refused 162
    s.tick();
    s.env.set_pyth_at(pinned_addr, feed_id(), TS0 - 61);
    let r = s.env.trade_with_tail(&t, &lp, q, &s.env.proof(&pool));
    expect_refused(&s.env, &r, C_REFUSED_UNAVAILABLE, &t, pos, "Pyth age 61 s");
    // fresh data at a DIFFERENT address in the pyth slot: refused 162
    s.tick();
    s.env.set_pyth_at(pinned_addr, feed_id(), TS0);
    let elsewhere = fresh_key();
    s.env.set_pyth_at(elsewhere, feed_id(), TS0);
    let r = s.env.trade_with_tail(&t, &lp, q, &tail_with(elsewhere));
    expect_refused(&s.env, &r, C_REFUSED_UNAVAILABLE, &t, pos, "fresh Pyth at the wrong address");
    // wrong feed id at the pinned address: refused 162
    s.tick();
    let mut wrong = feed_id();
    wrong[31] ^= 1;
    s.env.set_pyth_at(pinned_addr, wrong, TS0);
    let r = s.env.trade_with_tail(&t, &lp, q, &s.env.proof(&pool));
    expect_refused(&s.env, &r, C_REFUSED_UNAVAILABLE, &t, pos, "wrong feed id at the pinned address");

    // exits fill with a stale Pyth: no proof, then with the real proof
    s.env.set_pyth_at(pinned_addr, feed_id(), TS0 - 3_600);
    let q1 = s.env.position(t_exit.portfolio);
    // longtail LT-1 restatement: no proof -> 150; the real proof with a stale Pyth names the right keys but
    // gives no range, so the close proceeds (LT-1 never refuses on unusable data).
    let r = s.env.trade_with_tail(&t_exit, &lp, -q1, &[]);
    expect_refused(&s.env, &r, C_REFUSED_UNAVAILABLE, &t_exit, q1, "longtail LT-1: exit, stale Pyth, no proof");
    let r = s.env.trade_with_tail(&t_exit, &lp, -q1, &s.env.proof(&pool));
    expect_fills(&s.env, &r, &t_exit, q1, -q1, "exit, stale Pyth, real proof (right keys, no range)");
    s.tick();
    let q2 = s.env.position(t_exit2.portfolio);
    let r = s.env.trade_with_tail(&t_exit2, &lp, -q2, &s.env.proof(&pool));
    expect_fills(&s.env, &r, &t_exit2, q2, -q2, "exit, stale Pyth, real proof");
}

// ---------------------------------------------------------------------------------------------------
// 7
// ---------------------------------------------------------------------------------------------------
#[test]
fn gate_swaps_disabled_or_zero_reserve_162() {
    let mut s = scn(Kind::RaydiumColl, 1, true, "t7");
    let lp = lp_of(&s);
    let pool = s.pool;
    let p_last = s.env.eff_price();
    let t = s.trader();
    let q = open_q(&s.env, OPEN_USD);
    let proof = s.env.proof(&pool);

    // swaps disabled (Raydium status bit 2 = value 4 = RAYDIUM_STATUS_SWAP_DISABLED)
    s.tick();
    let mut acc = s.env.svm.get_account(&pool.pool).unwrap();
    acc.data[ds::RAYDIUM_OFF_STATUS] |= ds::RAYDIUM_STATUS_SWAP_DISABLED;
    s.env.svm.set_account(pool.pool, acc.clone()).unwrap();
    let r = s.env.trade_with_tail(&t, &lp, q, &proof);
    expect_refused(&s.env, &r, C_REFUSED_UNAVAILABLE, &t, 0, "swaps disabled");
    acc.data[ds::RAYDIUM_OFF_STATUS] = 0;
    s.env.svm.set_account(pool.pool, acc).unwrap();

    // zero base reserve
    s.tick();
    let qv = s.env.quote_for_spot(&pool, p_last);
    s.env.set_reserves(&pool, 0, qv);
    let r = s.env.trade_with_tail(&t, &lp, q, &proof);
    expect_refused(&s.env, &r, C_REFUSED_UNAVAILABLE, &t, 0, "zero base reserve");

    // zero quote reserve
    s.tick();
    s.env.set_reserves(&pool, pool.base_res, 0);
    let r = s.env.trade_with_tail(&t, &lp, q, &proof);
    expect_refused(&s.env, &r, C_REFUSED_UNAVAILABLE, &t, 0, "zero quote reserve");
}

// ---------------------------------------------------------------------------------------------------
// 8
// ---------------------------------------------------------------------------------------------------
#[test]
fn gate_unpinned_market_unchanged() {
    // (a) never pinned, no depth ever; (b) attested (mode 1) depth only: DEPTH_EVER but no DEX pin.
    for attested in [false, true] {
        let name = if attested { "t8-attested-only" } else { "t8-no-depth" };
        let mut s = scn(Kind::RaydiumColl, 1, false, name);
        let lp = lp_of(&s);
        let pool = s.pool;
        let p0 = s.env.eff_price();
        if attested {
            s.attested = true;
            s.tick();
            s.tick();
        }
        let g = growth_rec(&s.env).unwrap();
        println!("GATE_SETUP [{name}] pinned_bit={} depth_ever={} record={:?}", growth_v19::depth_dex_pinned(g.depth_source), growth_v19::depth_ever(g.depth_source), s.env.record().map(|r| r.is_active()));
        assert!(!growth_v19::depth_dex_pinned(g.depth_source), "setup: unpinned");
        assert_eq!(growth_v19::depth_ever(g.depth_source), attested, "setup: depth ever as designed");
        let pda = s.env.pda();
        let pool_far = {
            // spot +30% on the (unpinned) pool: must not matter
            let far = p0 * 13_000 / 10_000;
            s.env.set_spot(&pool, far);
            pool
        };
        let q = open_q(&s.env, OPEN_USD);
        let tails: Vec<(&str, Vec<Pubkey>)> = vec![
            ("no extra accounts", vec![]),
            ("pool proof shape + missing PDA", vec![pool_far.pool, pool_far.base_vault, pool_far.quote_vault, pda]),
            ("junk accounts", vec![fresh_key(), fresh_key()]),
        ];
        for (what, tail) in tails {
            let t = s.trader();
            s.tick();
            let r = s.env.trade_with_tail(&t, &lp, q, &tail);
            expect_fills(&s.env, &r, &t, 0, q, &format!("{name}: open, {what}"));
            println!("GATE_CU label={name}/{what} cu={}", s.env.last_cu);
            // and the exit
            s.tick();
            let r = s.env.trade_with_tail(&t, &lp, -q, &[]);
            expect_fills(&s.env, &r, &t, q, -q, &format!("{name}: close, {what}"));
        }
    }
}

// ---------------------------------------------------------------------------------------------------
// 9
// ---------------------------------------------------------------------------------------------------
#[test]
fn gate_griefer_cannot_block_exits() {
    let mut s = scn(Kind::RaydiumColl, 1, false, "t9");
    let lp = lp_of(&s);
    let pool = s.pool;
    let p_last = s.env.eff_price();
    let victim = open_unpinned(&mut s, OPEN_USD, true);
    let victim2 = open_unpinned(&mut s, OPEN_USD, false);
    s.env.pin_with_depth(&pool, "t9");
    // attacker moves the pool +30% (vault writes stand in for a swap)
    s.tick();
    s.env.set_spot(&pool, p_last * 13_000 / 10_000);
    s.env.assert_pinned("t9 griefed +30%");
    // the liquidation / maintenance crank still runs
    // (a crank with nothing to do reports Custom(22) EngineNonProgress; anything else is a failure)
    for (who, k) in [("lp", lp.portfolio), ("victim", victim.portfolio), ("victim2", victim2.portfolio)] {
        let r = s.env.crank(k);
        println!("GATE_OUT [t9 crank {who} while pool +30%] result={}", err_string(&r).chars().take(60).collect::<String>());
        assert!(r.is_ok() || err_string(&r).contains("Custom(22)"), "crank {who} must run while the pool is +30%: {}", err_string(&r));
    }
    // longtail LT-1 restatement: the pool is +30% above the mark. The LONG victim sells at P_last, below
    // spot (adverse): it closes with the pinned proof (no proof -> 150) and withdraws.
    let q = s.env.position(victim.portfolio);
    s.tick();
    s.env.set_spot(&pool, p_last * 13_000 / 10_000);
    let r = s.env.trade_with_tail(&victim, &lp, -q, &[]);
    expect_refused(&s.env, &r, C_REFUSED_UNAVAILABLE, &victim, q, "longtail LT-1: victim close, no proof, griefed");
    let proof = s.env.proof(&pool);
    let r = s.env.trade_with_tail(&victim, &lp, -q, &proof);
    expect_fills(&s.env, &r, &victim, q, -q, "victim close (proof) while griefed");
    s.tick();
    let paid = s.env.withdraw_all(&victim).expect("victim withdraw while griefed");
    assert!(paid > 0);
    // the short victim closes with a junk proof too
    let q2 = s.env.position(victim2.portfolio);
    s.tick();
    s.env.set_spot(&pool, p_last * 13_000 / 10_000);
    let junk = [fresh_key(), fresh_key(), fresh_key(), fresh_key()];
    // longtail LT-1 restatement: the SHORT victim buys at P_last, below spot (favourable for it): junk
    // proof -> 150, real proof -> 104 while the mark lags the pool, fills once the keeper's mark catches
    // up. The griefer cannot trap it beyond the staircase, and never blocks a liquidation (cranks above).
    let r = s.env.trade_with_tail(&victim2, &lp, -q2, &junk);
    expect_refused(&s.env, &r, C_REFUSED_UNAVAILABLE, &victim2, q2, "longtail LT-1: victim2 close, junk proof, griefed");
    let r = s.env.trade_with_tail(&victim2, &lp, -q2, &proof);
    expect_refused(&s.env, &r, "Custom(104)", &victim2, q2, "longtail LT-1: victim2 close, real proof, griefed (waits)");
    lt1_catch_up(&mut s, p_last * 13_000 / 10_000);
    let r = s.env.trade_with_tail(&victim2, &lp, -q2, &proof);
    expect_fills(&s.env, &r, &victim2, q2, -q2, "victim2 close after the mark caught up");
    let r = s.env.crank(lp.portfolio);
    assert!(r.is_ok() || err_string(&r).contains("Custom(22)"), "crank lp after exits: {}", err_string(&r));
}

// =====================================================================================================
// GOLDEN (BASE vs HEAD) and extension tests
// =====================================================================================================

const TAG_TRADE_CPI: u8 = 10;

struct Run {
    steps: Vec<Step>,
    /// positions [a, b] after each scripted op, keyed by op label
    pos: Vec<(String, Vec<i128>)>,
    /// scripted ops not sent because the position to exit was 0
    skipped: Vec<String>,
}

fn so_paths() -> Option<(String, String)> {
    match (std::env::var("GATE_BASE_SO"), std::env::var("GATE_HEAD_SO")) {
        (Ok(b), Ok(h)) => {
            println!("GATE_RUN: golden test running base={b} head={h}");
            Some((b, h))
        }
        _ => {
            // gate-840 round 4 (r3 item 3): in CI (CI_TEST_ARTIFACTS_REQUIRED=1, scripts/ci-test.sh
            // builds both binaries) a missing binary is a FAILURE, never a silent skip.
            if std::env::var("CI_TEST_ARTIFACTS_REQUIRED").as_deref() == Ok("1") {
                panic!("GATE_BASE_SO / GATE_HEAD_SO not set in CI: the golden test must run");
            }
            println!("GATE_SKIP: GATE_BASE_SO / GATE_HEAD_SO not set; golden test skipped (local run only)");
            None
        }
    }
}

fn stair(s: &mut Scn, target: u64) {
    s.tick_mark(Some(target));
}

/// longtail LT-1 restatement helper: keeper pushes `target` (mode 2 from the pool, mark-only if that
/// push is refused) one slot at a time, cranking everyone, until P_last == target.
fn lt1_catch_up(s: &mut Scn, target: u64) {
    for _ in 0..1_500 {
        s.env.next_slot();
        let pool = s.pool;
        if s.env.push_dex_at(&pool, target).is_err() {
            s.env.push_mark_only(target).expect("keeper mark-only push");
        }
        s.crank_all();
        if s.env.eff_price() == target {
            return;
        }
    }
    panic!("P_last never reached {target}");
}

/// The deterministic script. `attested`: Some(depth) => mode-1 depth pushes, else mark-only.
/// `extra4`: append 4 random non-program-owned read-only accounts to every TradeCpi.
fn golden_script(so: &str, attested: Option<u64>, extra4: bool) -> Run {
    let _g = DetGuard::new(so);
    let mut s = scn(Kind::RaydiumColl, 1, false, "golden");
    s.attested = attested.is_some();
    if let Some(d) = attested {
        s.att_depth = d;
    }
    let lp = lp_of(&s);
    let extras: Vec<Pubkey> = (0..4u8)
        .map(|i| {
            let k = Pubkey::new_from_array([0xE0 + i; 32]);
            s.env
                .svm
                .set_account(
                    k,
                    Account { lamports: 1_000_000, data: vec![i; 16], owner: solana_sdk::system_program::ID, executable: false, rent_epoch: 0 },
                )
                .unwrap();
            k
        })
        .collect();
    let tail: Vec<Pubkey> = if extra4 { extras } else { vec![] };
    let mut run = Run { steps: vec![], pos: vec![], skipped: vec![] };
    macro_rules! label {
        ($l:expr) => {
            s.env.label = $l.to_string();
        };
    }
    macro_rules! posrec {
        ($l:expr, $a:expr, $b:expr) => {
            run.pos.push(($l.to_string(), vec![s.env.position($a.portfolio), s.env.position($b.portfolio)]));
        };
    }
    label!("trader_setup");
    let ta = s.trader();
    let tb = s.trader();
    label!("tick");
    s.tick();
    let q = open_q(&s.env, OPEN_USD);
    label!("open_long_a");
    let _ = s.env.trade_with_tail(&ta, &lp, q, &tail);
    posrec!("open_long_a", ta, tb);
    label!("tick");
    s.tick();
    label!("open_short_b");
    let _ = s.env.trade_with_tail(&tb, &lp, -q, &tail);
    posrec!("open_short_b", ta, tb);
    // P_last staircase up 30 bps then back down, mark pushes + cranks every slot
    let p0 = s.env.eff_price();
    label!("stair_up");
    for _ in 0..9 {
        stair(&mut s, p0 * 10_030 / 10_000);
    }
    label!("stair_down");
    for _ in 0..9 {
        stair(&mut s, p0);
    }
    label!("tick");
    s.tick();
    let qa = s.env.position(ta.portfolio);
    if qa != 0 {
        label!("reduce_a");
        let _ = s.env.trade_with_tail(&ta, &lp, -(qa / 2), &tail);
    } else {
        run.skipped.push("reduce_a (position 0)".into());
    }
    posrec!("reduce_a", ta, tb);
    label!("tick");
    s.tick();
    let qa = s.env.position(ta.portfolio);
    if qa != 0 {
        label!("close_a");
        let _ = s.env.trade_with_tail(&ta, &lp, -qa, &tail);
    } else {
        run.skipped.push("close_a (position 0)".into());
    }
    s.tick();
    let qb = s.env.position(tb.portfolio);
    if qb != 0 {
        label!("close_b");
        let _ = s.env.trade_with_tail(&tb, &lp, -qb, &tail);
    } else {
        run.skipped.push("close_b (position 0)".into());
    }
    posrec!("close_ab", ta, tb);
    label!("tick");
    s.tick();
    label!("withdraw_a");
    let _ = s.env.withdraw_all(&ta);
    label!("withdraw_b");
    let _ = s.env.withdraw_all(&tb);
    label!("junior_withdraw");
    let admin = s.env.admin.insecure_clone();
    let _ = s.env.junior_withdraw_as(&admin, lp.portfolio, 1_000_000_000);
    run.steps = std::mem::take(&mut s.env.trace);
    run
}

fn first_diff(a: &[u8], b: &[u8]) -> String {
    if a.len() != b.len() {
        return format!("len {} vs {}", a.len(), b.len());
    }
    let n = a.iter().zip(b).filter(|(x, y)| x != y).count();
    let i = a.iter().zip(b).position(|(x, y)| x != y).unwrap();
    format!("{n} bytes differ, first at offset {i}: {:#04x} vs {:#04x}", a[i], b[i])
}

fn field_diff(da: &[u8], db: &[u8]) -> String {
    fn lines<T: std::fmt::Debug>(x: &T) -> Vec<String> {
        format!("{x:#?}").lines().map(|l| l.trim().to_string()).collect()
    }
    let (la, lb): (Vec<String>, Vec<String>) = if let (Ok(x), Ok(y)) = (state::read_portfolio(da), state::read_portfolio(db)) {
        (lines(&x), lines(&y))
    } else if let (Ok(x), Ok(y)) = (state::read_market(da), state::read_market(db)) {
        (lines(&x), lines(&y))
    } else {
        return String::new();
    };
    if la.len() != lb.len() {
        return " [decoded shapes differ]".into();
    }
    let d: Vec<String> = la.iter().zip(&lb).filter(|(x, y)| x != y).map(|(x, y)| format!("{x} => {y}")).take(8).collect();
    format!(" [decoded: {}]", d.join(" | "))
}

fn snaps_equal(a: &Step, b: &Step) -> Result<(), String> {
    for (i, ((ka, da), (kb, db))) in a.snap.iter().zip(&b.snap).enumerate() {
        if da != db {
            return Err(format!("account #{i} {}: {}{}", if i == 0 { "market" } else { "state" }, first_diff(da, db), field_diff(da, db)));
        }
        let _ = (ka, kb);
    }
    if a.snap.len() != b.snap.len() {
        return Err("snapshot account count".into());
    }
    Ok(())
}

fn assert_runs_identical(x: &Run, y: &Run, nx: &str, ny: &str) {
    assert_eq!(x.steps.len(), y.steps.len(), "{nx} vs {ny}: instruction count");
    for (i, (a, b)) in x.steps.iter().zip(&y.steps).enumerate() {
        assert_eq!((a.tag, &a.label), (b.tag, &b.label), "step {i} identity");
        assert_eq!(a.result, b.result, "{nx} vs {ny}: step {i} (tag {} {}) result", a.tag, a.label);
        if let Err(e) = snaps_equal(a, b) {
            panic!("{nx} vs {ny}: step {i} (tag {} {}) account bytes differ: {e}", a.tag, a.label);
        }
    }
}

#[test]
fn gate_golden_unpinned_no_depth_bytes_identical() {
    let Some((base, head)) = so_paths() else { return };
    let rb = golden_script(&base, None, false);
    let rh = golden_script(&head, None, false);
    // sanity: the script exercised real fills on both binaries
    for r in [&rb, &rh] {
        for l in ["open_long_a", "open_short_b", "reduce_a", "close_a", "close_b", "withdraw_a", "withdraw_b"] {
            let st = r.steps.iter().find(|s| s.label == l && s.tag != 255).unwrap_or_else(|| panic!("script step {l} missing"));
            assert_eq!(st.result, "Ok", "script step {l} must succeed: {}", st.result);
        }
    }
    assert_runs_identical(&rb, &rh, "BASE", "HEAD");
    println!("GATE_GOLDEN steps={} all results and account bytes identical BASE vs HEAD", rb.steps.len());
    for (i, (a, b)) in rb.steps.iter().zip(&rh.steps).enumerate() {
        println!(
            "GATE_GOLDEN_CU {i}:tag{}:{} base={} head={} delta={}",
            a.tag,
            a.label,
            a.cu,
            b.cu,
            b.cu as i64 - a.cu as i64
        );
    }
    let (sb, sh): (u64, u64) = (rb.steps.iter().map(|s| s.cu).sum(), rh.steps.iter().map(|s| s.cu).sum());
    println!("GATE_GOLDEN_CU total base={sb} head={sh} delta={}", sh as i64 - sb as i64);
    for (a, b) in rb.steps.iter().zip(&rh.steps) {
        if a.tag == TAG_TRADE_CPI {
            println!("GATE_GOLDEN_CU_TRADE {} base={} head={} delta={}", a.label, a.cu, b.cu, b.cu as i64 - a.cu as i64);
        }
    }
    // HEAD again with 4 random non-program-owned read-only accounts on every TradeCpi
    let rx = golden_script(&head, None, true);
    assert_runs_identical(&rh, &rx, "HEAD", "HEAD+4extra");
    let n_trade = rx.steps.iter().filter(|s| s.tag == TAG_TRADE_CPI).count();
    println!("GATE_GOLDEN HEAD with 4 extra read-only accounts on {n_trade} TradeCpi: bytes identical to HEAD without");
}

#[test]
fn gate_golden_unpinned_attested_depth_note() {
    let Some((base, head)) = so_paths() else { return };
    let mut failures: Vec<String> = vec![];
    for depth in [30_000_000_000u64, 100_000_000, 20_000_000] {
        let rb = golden_script(&base, Some(depth), false);
        let rh = golden_script(&head, Some(depth), false);
        println!("GATE_ATT depth_e6={depth} base_steps={} head_steps={} head_skipped={:?} base_skipped={:?}", rb.steps.len(), rh.steps.len(), rh.skipped, rb.skipped);
        // pair steps by (label, tag, occurrence)
        use std::collections::HashMap;
        let key = |r: &Run| {
            let mut occ: HashMap<(String, u8), usize> = HashMap::new();
            let mut v = vec![];
            for (i, s) in r.steps.iter().enumerate() {
                let o = occ.entry((s.label.clone(), s.tag)).or_insert(0);
                v.push(((s.label.clone(), s.tag, *o), i));
                *o += 1;
            }
            v.into_iter().collect::<HashMap<_, _>>()
        };
        let kb = key(&rb);
        let kh = key(&rh);
        let mut keys: Vec<_> = kh.keys().cloned().collect();
        keys.sort_by_key(|k| kh[k]);
        let mut ndiv = 0;
        for k in &keys {
            let h = &rh.steps[kh[k]];
            let Some(bi) = kb.get(k) else {
                println!("GATE_DIVERGE depth={depth} {:?}: present only on HEAD (result {})", k, h.result);
                if h.result == "Ok" {
                    failures.push(format!("depth={depth} {k:?}: HEAD ran an op BASE never reached"));
                }
                continue;
            };
            let b = &rb.steps[*bi];
            let bytes = snaps_equal(b, h);
            if b.result != h.result || bytes.is_err() {
                ndiv += 1;
                println!(
                    "GATE_DIVERGE depth={depth} {}#{} tag={} base={} head={} bytes={}",
                    k.0,
                    k.2,
                    k.1,
                    b.result,
                    h.result,
                    bytes.clone().err().unwrap_or_else(|| "identical".into())
                );
            }
            if ndiv == 1 && (b.result != h.result || bytes.is_err()) {
                for (i, ((_, da), (_, db))) in b.snap.iter().zip(&h.snap).enumerate() {
                    if da != db {
                        println!("GATE_DIVERGE_FIRST depth={depth} {}#{} account #{i}: {}{}", k.0, k.2, first_diff(da, db), field_diff(da, db));
                    }
                }
            }
            if h.result == "Ok" && b.result != "Ok" {
                failures.push(format!("depth={depth} {k:?}: HEAD succeeded where BASE refused ({})", b.result));
            }
            let is_exit = h.label.starts_with("reduce") || h.label.starts_with("close") || h.label.starts_with("withdraw");
            if is_exit && h.result != "Ok" {
                failures.push(format!("depth={depth} EXIT {k:?} failed on HEAD: {} (base: {})", h.result, b.result));
            }
        }
        for k in kb.keys() {
            if !kh.contains_key(k) {
                println!("GATE_DIVERGE depth={depth} {:?}: present only on BASE", k);
            }
        }
        for ((lb, pb), (_, ph)) in rb.pos.iter().zip(&rh.pos) {
            println!("GATE_ATT_POS depth={depth} after {lb}: base={pb:?} head={ph:?}{}", if pb != ph { "  <-- DIFFERS" } else { "" });
        }
        println!("GATE_ATT depth_e6={depth}: {ndiv} divergent instructions");
    }
    assert!(failures.is_empty(), "HEAD must be tighten-only and exits must pass: {failures:#?}");
}

// ---- BatchTradeCpi (tag 67) ----
impl Env {
    /// math-C-7: BatchTradeCpi refuses (code 99) a leg whose asset offers the P2 fee-request channel
    /// (ext mode V1 and `max_requested_fee_bps != 0`, which the creator bind turns on by default):
    /// the batch executor has no LP fee credit, so tag 67 must not be a way to dodge the LP's requested
    /// fee. A test that needs the BATCH route to reach the spot gate therefore runs on a market with the
    /// channel off: tag 93 (upgrade authority = admin, ProgramData mock from `bind`) keeps every stored
    /// limit and sets only `max_requested_fee_bps = 0`. Nothing else in the fixture changes.
    fn set_fee_request_channel_off(&mut self) {
        let stored = state::read_asset_risk_limits(&self.svm.get_account(&self.market).unwrap().data, 0).unwrap();
        let admin = self.admin.insecure_clone();
        let program_data =
            Pubkey::find_program_address(&[self.pid.as_ref()], &solana_sdk::bpf_loader_upgradeable::ID).0;
        self.send(
            ProgInstruction::SetAssetRiskLimits {
                asset_index: 0,
                exec_band_bps: stored.exec_band_bps,
                lp_exposure_k_bps: stored.lp_exposure_k_bps,
                lp_floor_atoms: stored.lp_floor_atoms,
                side_oi_cap_q: stored.side_oi_cap_q,
                matcher_ext_mode: stored.matcher_ext_mode,
                max_requested_fee_bps: 0,
            },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new_readonly(program_data, false),
                AccountMeta::new(self.market, false),
            ],
            &[&admin],
        )
        .expect("tag 93: fee-request channel off");
    }

    fn batch_with_tail(&mut self, t: &Trader, lp: &Lp, size_q: i128, fee_bps: u64, extra: &[Pubkey]) -> Result<(), String> {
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
        self.send(
            ProgInstruction::BatchTradeCpi {
                account_a_portfolio_id: a_id,
                account_a_position_epoch: a_epoch,
                account_b_portfolio_id: b_id,
                account_b_position_epoch: b_epoch,
                account_b_matcher_sequence: b_seq,
                max_slippage_atoms: u128::MAX,
                max_fee_atoms: u128::MAX,
                legs: vec![percolator_prog::ix::BatchTradeCpiLeg { asset_index: 0, market_id, size_q, fee_bps, limit_price: 0 }],
            },
            accounts,
            &[&kp],
        )
    }
}

fn code_of(r: &Result<(), String>) -> Option<u32> {
    match r {
        Ok(()) => None,
        Err(e) => e.split("Custom(").nth(1).and_then(|x| x.split(')').next()).and_then(|x| x.parse().ok()),
    }
}

#[test]
fn gate_batch_trade_cpi_open_gated_exit_allowed() {
    let mut s = scn(Kind::RaydiumColl, 1, false, "t-batch");
    // math-C-7: the batch route needs the P2 fee-request channel off to be reachable (see helper).
    s.env.set_fee_request_channel_off();
    let lp = lp_of(&s);
    let pool = s.pool;
    let p_last = s.env.eff_price();
    // a position opened BEFORE the pin (no proof needed on an unpinned market)
    // (kept small: a big pre-pin position pushes the side over the utilisation kink and a batch open then
    // owes the utilisation fee, refused 99 before the gate, N-2)
    let t_exit = open_unpinned(&mut s, 1, true);
    let q_exit = s.env.position(t_exit.portfolio);
    s.env.pin_with_depth(&pool, "t-batch");
    let t = s.trader();
    // probe the largest leg whose utilisation fee is 0 (below the kink): a batch leg owing the fee is
    // refused 99 before the gate (N-2), so the gate is only reachable with a small enough open.
    let mut q = open_q(&s.env, 1);
    for div in [1i128, 10, 100, 1000] {
        let cand = open_q(&s.env, 1) / div;
        s.tick();
        s.env.set_spot(&pool, p_last);
        let proof = s.env.proof(&pool);
        let r = s.env.batch_with_tail(&t, &lp, cand, SCN_FEE_BPS, &proof);
        println!("GATE_BATCH probe leg ${}/{div} with proof, in band -> code {:?} position {}", 1, code_of(&r), s.env.position(t.portfolio));
        if code_of(&r) != Some(99) {
            q = cand;
            break;
        }
    }
    let pos0 = s.env.position(t.portfolio);
    println!("GATE_BATCH chosen leg q={q}; position after probe={pos0}");
    for fee in [SCN_FEE_BPS] {
        // (a) no proof, spot == P_last
        s.tick();
        s.env.set_spot(&pool, p_last);
        let r = s.env.batch_with_tail(&t, &lp, q, fee, &[]);
        println!("GATE_BATCH fee={fee} open no proof -> {}", err_string(&r).chars().take(90).collect::<String>());
        if fee == GROWTH_FEE {
            // pre-existing rule 99 (GrowthUtilisationFeeRequiresTradeCpi) fires BEFORE the gate for a batch leg carrying the growth fee
            assert!(r.is_err() && s.env.position(t.portfolio) == 0, "batch open at growth fee must be refused, code {:?}", code_of(&r));
            println!("GATE_BATCH fee={fee}: refused with Custom({:?}) (pre-existing rule precedes the gate); fee-0 pass below is the gate check", code_of(&r));
            continue;
        }
        expect_refused(&s.env, &r, C_REFUSED_UNAVAILABLE, &t, pos0, &format!("batch open, no proof (fee {fee})"));
        // (b) proof, spot +3%
        s.tick();
        s.env.set_spot(&pool, p_last * 10_300 / 10_000);
        let proof = s.env.proof(&pool);
        let r = s.env.batch_with_tail(&t, &lp, q, fee, &proof);
        println!("GATE_BATCH fee={fee} open proof spot+3% -> {}", err_string(&r).chars().take(90).collect::<String>());
        expect_refused(&s.env, &r, C_REFUSED_DIVERGENCE, &t, pos0, &format!("batch open, proof, spot +3% (fee {fee})"));
        // (c) proof, spot == P_last: may be refused by a pre-existing growth rule, never 162/163
        s.tick();
        s.env.set_spot(&pool, p_last);
        let r = s.env.batch_with_tail(&t, &lp, q, fee, &proof);
        let c = code_of(&r);
        println!("GATE_BATCH fee={fee} open proof spot==P_last -> {} (code {:?}, position {})", err_string(&r).chars().take(90).collect::<String>(), c, s.env.position(t.portfolio));
        assert!(c != Some(162) && c != Some(163), "in-band open with proof must not be gate-refused: {}", err_string(&r));
    }
    // (d) reduce-only leg of a pre-pin position, no proof, spot +10%
    s.tick();
    s.env.set_spot(&pool, p_last * 11_000 / 10_000);
    s.env.assert_pinned("t-batch spot +10%");
    let r = s.env.batch_with_tail(&t_exit, &lp, -(q_exit / 2), GROWTH_FEE, &[]);
    println!("GATE_BATCH reduce no proof spot+10% fee={GROWTH_FEE} -> {}", err_string(&r).chars().take(90).collect::<String>());
    if let Some(c) = code_of(&r) {
        // report whichever pre-existing rule fires, then retry with fee 0
        println!("GATE_BATCH reduce refused with Custom({c}) at growth fee; retrying fee 0");
    }
    // longtail LT-1 restatement: a batch reduce leg on the pinned asset also needs the spot proof. No proof
    // -> 162 (at the scenario base fee); with the proof the long (spot +10% = adverse
    // for a seller at P_last) still fills.
    s.tick();
    s.env.set_spot(&pool, p_last * 11_000 / 10_000);
    let r = s.env.batch_with_tail(&t_exit, &lp, -(q_exit / 2), SCN_FEE_BPS, &[]);
    expect_refused(&s.env, &r, C_REFUSED_UNAVAILABLE, &t_exit, q_exit, "longtail LT-1: batch reduce-only leg, no proof, spot +10%");
    let proof = s.env.proof(&pool);
    let r = s.env.batch_with_tail(&t_exit, &lp, -(q_exit / 2), SCN_FEE_BPS, &proof);
    expect_fills(&s.env, &r, &t_exit, q_exit, -(q_exit / 2), "batch reduce-only leg, proof, spot +10% (adverse for a long)");
}

#[test]
fn gate_proof_tail_never_reaches_matcher() {
    let mut s = scn(Kind::RaydiumColl, 1, true, "t-tail");
    let lp = lp_of(&s);
    let pool = s.pool;
    let t = s.trader();
    let q = open_q(&s.env, OPEN_USD);
    // control: proof last fills
    s.tick();
    let proof = s.env.proof(&pool);
    let r = s.env.trade_with_tail(&t, &lp, q, &proof);
    expect_fills(&s.env, &r, &t, 0, q, "control: proof last, in band");
    // proof NOT last: followed by a non-program-owned extra account -> the whole tail is a matcher tail
    let extra = Pubkey::new_from_array([0xEE; 32]);
    s.env
        .svm
        .set_account(extra, Account { lamports: 1_000_000, data: vec![7; 16], owner: solana_sdk::system_program::ID, executable: false, rent_epoch: 0 })
        .unwrap();
    s.tick();
    let mut tail = s.env.proof(&pool);
    tail.push(extra);
    let before = s.env.position(t.portfolio);
    let r = s.env.trade_with_tail(&t, &lp, q, &tail);
    println!("GATE_OUT [proof not last, extra tail account after it] result={}", err_string(&r));
    assert!(r.is_err(), "proof followed by an extra account must not fill");
    err_has(&r, PercolatorError::InvalidInstruction); // Custom(9): program-owned depth_src PDA in the matcher tail
    assert_eq!(s.env.position(t.portfolio), before, "refused: nothing changes");
}


impl Scn {
    fn crank_all(&mut self) {
        let mut all = vec![self.lp.portfolio];
        all.extend(self.known.clone());
        for k in all {
            let _ = self.env.crank(k);
        }
    }

    /// One slot forward + mark-only push at P_last + crank of everyone: keeps the market accrued WITHOUT a depth reading.
    fn tick_nodepth(&mut self) {
        self.env.next_slot();
        let m = self.env.eff_price();
        self.env.push_mark_only(m).expect("mark-only push on a pinned asset (setup)");
        self.crank_all();
    }
}

#[test]
fn gate_pinned_before_first_depth_reading_refuses_opens() {
    let mut s = scn(Kind::RaydiumColl, 1, false, "t-nodepth");
    let lp = lp_of(&s);
    let pool = s.pool;
    let t_red = open_unpinned(&mut s, 1, true); // opened BEFORE the pin
    let t_new = s.trader(); // (trader() ticks; done before the pin so no mode-2 push happens after it)
    let q_red = s.env.position(t_red.portfolio);
    s.env.pin(&pool).expect("tag 123 pin");
    let g = growth_rec(&s.env).unwrap();
    println!("GATE_NODEPTH after pin: depth_ever={} dex_pinned={} source_bits={:#x}", growth_v19::depth_ever(g.depth_source), growth_v19::depth_dex_pinned(g.depth_source), g.depth_source);
    assert!(!growth_v19::depth_ever(g.depth_source), "DEPTH_EVER must be clear after the pin alone");
    assert!(growth_v19::depth_dex_pinned(g.depth_source), "DEPTH_DEX_PINNED must be set after the pin");
    let q = open_q(&s.env, 1);
    s.tick_nodepth();
    let g = growth_rec(&s.env).unwrap();
    assert!(!growth_v19::depth_ever(g.depth_source), "setup: still no depth reading");
    assert_eq!(s.env.eff_price(), s.env.eff_price());
    let proof = s.env.proof(&pool);
    // valid proof, spot == P_last: still refused 162, long and short
    let r = s.env.trade_with_tail(&t_new, &lp, q, &proof);
    expect_refused(&s.env, &r, C_REFUSED_UNAVAILABLE, &t_new, 0, "no depth yet: long open with valid in-band proof");
    let r = s.env.trade_with_tail(&t_new, &lp, -q, &proof);
    expect_refused(&s.env, &r, C_REFUSED_UNAVAILABLE, &t_new, 0, "no depth yet: short open with valid in-band proof");
    // exits of the pre-pin position, no proof
    let r = s.env.trade_with_tail(&t_red, &lp, -(q_red / 2), &[]);
    expect_fills(&s.env, &r, &t_red, q_red, -(q_red / 2), "no depth yet: reduce, no proof");
    s.tick_nodepth();
    let rest = s.env.position(t_red.portfolio);
    let r = s.env.trade_with_tail(&t_red, &lp, -rest, &[]);
    expect_fills(&s.env, &r, &t_red, rest, -rest, "no depth yet: close, no proof");
    assert_eq!(s.env.position(t_red.portfolio), 0);
    // one mode-2 push: DEPTH_EVER set; the same small open with proof now fills
    s.env.next_slot();
    s.env.push_dex(&pool).expect("mode-2 push");
    s.crank_all();
    let g = growth_rec(&s.env).unwrap();
    println!("GATE_NODEPTH after one mode-2 push: depth_ever={} depth_e6={} last_good={}", growth_v19::depth_ever(g.depth_source), g.depth_e6, g.depth_last_good_e6);
    // OBSERVED on head-wip4: ONE mode-2 push stores depth_e6 but leaves DEPTH_EVER clear and last_good = 0
    // (the harness `pin_with_depth` takes two pushes). Record what the open does after exactly one push.
    let mut pos = 0i128;
    if !growth_v19::depth_ever(g.depth_source) {
        let r1 = s.env.trade_with_tail(&t_new, &lp, q, &proof);
        println!("GATE_NODEPTH open with proof after ONE mode-2 push (DEPTH_EVER still clear) -> {} position={}", err_string(&r1).chars().take(60).collect::<String>(), s.env.position(t_new.portfolio));
        pos = s.env.position(t_new.portfolio);
        s.env.next_slot();
        s.env.push_dex(&pool).expect("second mode-2 push");
        s.crank_all();
        let g2 = growth_rec(&s.env).unwrap();
        println!("GATE_NODEPTH after SECOND mode-2 push: depth_ever={} depth_e6={} last_good={}", growth_v19::depth_ever(g2.depth_source), g2.depth_e6, g2.depth_last_good_e6);
    }
    let g = growth_rec(&s.env).unwrap();
    assert!(growth_v19::depth_ever(g.depth_source), "DEPTH_EVER must be set once mode-2 readings were taken");
    let r = s.env.trade_with_tail(&t_new, &lp, q, &proof);
    expect_fills(&s.env, &r, &t_new, pos, q, "after the depth readings: the same small open with proof fills");
}

struct Ab {
    open: Result<(), String>,
    open_pos: i128,
    att_delta: i128,
    lp_delta: i128,
    bystander_close: Result<(), String>,
    close: Option<Result<(), String>>,
    caught_up: bool,
    late_open: Option<Result<(), String>>,
}

fn ab_run(so: &str, head: bool) -> Ab {
    let _g = DetGuard::new(so);
    let mut s = scn(Kind::RaydiumColl, 1, false, if head { "ab-head" } else { "ab-base" });
    let lp = lp_of(&s);
    let pool = s.pool;
    let p0 = s.env.eff_price();
    let bystander = open_unpinned(&mut s, 1, true);
    let qb = s.env.position(bystander.portfolio);
    let att = s.trader();
    s.env.pin_with_depth(&pool, "ab");
    s.tick();
    s.tick();
    let target = p0 * 10_300 / 10_000;
    let att_before = s.env.equity_of(att.portfolio);
    let lp_before = s.env.equity_of(lp.portfolio);
    // the pool jumps +3%; the keeper mark has not moved
    s.env.set_spot(&pool, target);
    let q = open_q(&s.env, OPEN_USD);
    let proof = if head { s.env.proof(&pool) } else { vec![] };
    let open = s.env.trade_with_tail(&att, &lp, q, &proof);
    let open_pos = s.env.position(att.portfolio);
    println!("GATE_AB [{}] attacker long open at stale P_last={p0} (pool +3%): {} position={open_pos}", if head { "HEAD" } else { "BASE" }, err_string(&open).chars().take(70).collect::<String>());
    // exits still work during the divergence: the bystander closes (with the proof on the gated build)
    s.tick();
    // longtail LT-1: on the gated build the close carries the spot proof (the base binary has no gate)
    let bystander_close = s.env.trade_with_tail(&bystander, &lp, -qb, &proof);
    println!("GATE_AB [{}] bystander close during +3% divergence: {}", if head { "HEAD" } else { "BASE" }, err_string(&bystander_close).chars().take(70).collect::<String>());
    // keeper pushes the +3% mark; staircase + cranks until P_last reaches it
    let mut slots = 0;
    for _ in 0..200 {
        s.env.next_slot();
        s.env.push_dex_at(&pool, target).expect("keeper mark push (mode 2)");
        s.crank_all();
        slots += 1;
        if s.env.eff_price() == target {
            break;
        }
    }
    let caught_up = s.env.eff_price() == target;
    println!("GATE_AB [{}] P_last caught up={caught_up} after {slots} slots", if head { "HEAD" } else { "BASE" });
    s.tick();
    let pos = s.env.position(att.portfolio);
    let close = if pos != 0 { Some(s.env.trade_with_tail(&att, &lp, -pos, &[])) } else { None };
    s.tick();
    let att_delta_pre = s.env.equity_of(att.portfolio) - att_before;
    println!("GATE_AB [{}] attacker equity delta BEFORE any late open: {att_delta_pre}", if head { "HEAD" } else { "BASE" });
    let late_open = if head && pos == 0 {
        let proof = s.env.proof(&pool);
        Some(s.env.trade_with_tail(&att, &lp, q, &proof))
    } else {
        None
    };
    let att_delta = att_delta_pre;
    let lp_delta = s.env.equity_of(lp.portfolio) - lp_before;
    println!(
        "GATE_AB [{}] attacker equity {att_before} -> {} (delta {att_delta}); LP equity {lp_before} -> {} (delta {lp_delta}); attacker pos at end={}",
        if head { "HEAD" } else { "BASE" },
        s.env.equity_of(att.portfolio),
        s.env.equity_of(lp.portfolio),
        s.env.position(att.portfolio)
    );
    Ab { open, open_pos, att_delta, lp_delta, bystander_close, close, caught_up, late_open }
}

#[test]
fn gate_ab_toxic_attack_old_vs_new() {
    let Some((base, head)) = so_paths() else { return };
    let b = ab_run(&base, false);
    let h = ab_run(&head, true);
    // BASE: the attack works
    assert!(b.open.is_ok() && b.open_pos > 0, "BASE: the stale-price open must fill: {}", err_string(&b.open));
    assert!(b.caught_up && matches!(b.close, Some(Ok(()))), "BASE: attacker closes after catch-up");
    assert!(b.att_delta > 0, "BASE: attacker gain must be > 0, got {}", b.att_delta);
    // HEAD: refused 163, nothing moves for the attacker, exits work
    match &h.open {
        Ok(()) => panic!("HEAD: stale-price open FILLED"),
        Err(e) => assert!(e.contains(C_REFUSED_DIVERGENCE), "HEAD: expected 163, got {e}"),
    }
    assert_eq!(h.open_pos, 0, "HEAD: refused open changes nothing");
    assert!(h.bystander_close.is_ok(), "HEAD: a pre-existing position still closes during the divergence: {}", err_string(&h.bystander_close));
    assert_eq!(h.att_delta, 0, "HEAD: attacker equity unchanged by the refused open");
    assert!(h.caught_up);
    assert!(h.close.is_none(), "HEAD: attacker had nothing to close");
    println!("GATE_AB_RESULT BASE attacker_delta={} lp_delta={} | HEAD attacker_delta lp_delta={}", b.att_delta, b.lp_delta, h.lp_delta);
    let late = h.late_open.expect("HEAD late open attempted");
    assert!(late.is_ok(), "HEAD: after P_last caught up the in-band open fills: {}", err_string(&late));
    let _ = (b.bystander_close.is_ok(), h.att_delta);
}

// =====================================================================================================
// Round 2 (council gate-840): conf widening, same-tx sandwich, LP close past the tightened cap.
// =====================================================================================================

impl Env {
    /// `set_pyth_at` with an explicit confidence (Pyth units, expo -8).
    fn set_pyth_conf(&mut self, addr: Pubkey, publish_time: i64, conf: u64) {
        self.set_pyth_at(addr, feed_id(), publish_time);
        let mut a = self.svm.get_account(&addr).unwrap();
        a.data[81..89].copy_from_slice(&conf.to_le_bytes());
        self.svm.set_account(addr, a).unwrap();
    }

    /// The TradeCpi instruction `trade_with_tail` sends, for a multi-instruction transaction.
    fn trade_cpi_ix(&self, t: &Trader, lp: &Lp, size_q: i128, extra: &[Pubkey]) -> Instruction {
        let (a_id, _, a_epoch) = self.identity(t.portfolio);
        let (b_id, b_seq, b_epoch) = self.identity(lp.portfolio);
        let market_id =
            state::read_market_trade_preflight(&self.svm.get_account(&self.market).unwrap().data, 0).unwrap().3;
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
        Instruction {
            program_id: self.pid,
            accounts,
            data: ProgInstruction::TradeCpi {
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
            }
            .encode(),
        }
    }

    /// Any instructions in ONE transaction (payer + `signers`).
    fn send_raw(&mut self, ixs: Vec<Instruction>, signers: &[&Keypair]) -> Result<(), String> {
        let mut instructions = vec![
            ComputeBudgetInstruction::request_heap_frame(128 * 1024),
            ComputeBudgetInstruction::set_compute_unit_limit(1_400_000),
        ];
        instructions.extend(ixs);
        let mut all = vec![&self.payer];
        all.extend_from_slice(signers);
        self.svm.expire_blockhash();
        let tx = Transaction::new_signed_with_payer(&instructions, Some(&self.payer.pubkey()), &all, self.svm.latest_blockhash());
        match self.svm.send_transaction(tx) {
            Ok(m) => {
                self.last_cu = m.compute_units_consumed;
                Ok(())
            }
            Err(e) => Err(format!("{e:?}")),
        }
    }
}

// ---------------------------------------------------------------------------------------------------
// R2-4: WSOL conversion widened by the Pyth confidence (council gate-840 item 6)
// ---------------------------------------------------------------------------------------------------
#[test]
fn gate_wsol_conf_widens_range() {
    let g = ds::SPOT_GATE_BPS;
    let mut s = scn(Kind::PumpWsol, 1, true, "r2-conf");
    let lp = lp_of(&s);
    let pool = s.pool;
    let pinned = pk(PYTH_PINNED);
    let t = s.trader();
    let q = open_q(&s.env, OPEN_USD);
    let p_last = s.env.eff_price();
    let conf_10bps = (SOL_PRICE_E8 as u64) / 1_000; // 10 bps of $100
    // (label, spot offset bps, Pyth conf, fills?)
    let cases: Vec<(String, u64, u64, bool)> = vec![
        // spot + conf = g - 5: inside the band either way
        (format!("spot +{} bps, conf 10 bps", g - 15), g - 15, conf_10bps, true),
        // spot alone is in band (g - 5) but spot x (1 + conf) is past it: refused 163 only because
        // of the conf widening (on the round-1 binary this FILLS: RED)
        (format!("spot +{} bps, conf 10 bps", g - 5), g - 5, conf_10bps, false),
        // the same spot with a negligible conf fills (control: it is the conf, not the spot)
        (format!("spot +{} bps, conf 0.01 bps", g - 5), g - 5, 10_000, true),
    ];
    let mut pos = 0i128;
    for (name, off, conf, ok) in cases {
        let name = name.as_str();
        s.tick();
        s.env.set_spot(&pool, p_last * (10_000 + off) / 10_000);
        s.env.set_pyth_conf(pinned, TS0, conf);
        s.env.assert_pinned(name);
        let r = s.env.trade_with_tail(&t, &lp, q, &s.env.proof(&pool));
        if ok {
            expect_fills(&s.env, &r, &t, pos, q, name);
            pos += q;
        } else {
            expect_refused(&s.env, &r, C_REFUSED_DIVERGENCE, &t, pos, name);
        }
    }
    // a conf above g/2 is refused as unavailable (162), not as divergence
    s.tick();
    s.env.set_spot(&pool, p_last);
    s.env.set_pyth_conf(pinned, TS0, (SOL_PRICE_E8 as u64) * (g / 2 + 1) / 10_000);
    let r = s.env.trade_with_tail(&t, &lp, q, &s.env.proof(&pool));
    expect_refused(&s.env, &r, C_REFUSED_UNAVAILABLE, &t, pos, "Pyth conf above g/2");
}

// ---------------------------------------------------------------------------------------------------
// R2-3: same-transaction sandwich at N_cap (council gate-840 item 5)
// ---------------------------------------------------------------------------------------------------
//
// The pinned pool has moved +3% (a real DEX move) and the keeper mark lags, so an honest open is
// refused 163. The attacker, in ONE transaction: sells base into the pinned pool until its spot is
// just inside the band, opens a long of N_cap (the whole kappa*depth headroom) at the stale mark,
// and buys the base back. Every leg is a real SPL transfer into / out of the pinned vaults inside
// the same transaction as the TradeCpi; only the constant-product pricing (fee on input, fee kept
// in the pool) is computed here, and the vault authority is a test key standing in for the AMM
// PDA (the gate never reads the vault authority). The mark then catches up and the attacker
// closes. Claim: attacker P&L (perp equity delta + DEX legs, both in collateral atoms) < 0.

struct Sandwich {
    filled: i128,
    n_cap: u128,
    dex_net: i128,
    /// the most the stale mark can pay: filled * (target - P_last) / POS, before any perp fee
    gross: i128,
    /// the attacker's actual perp equity change (gross minus trading / growth fees)
    perp_delta: i128,
}

fn sandwich_run(fee_bps: u64) -> Sandwich {
    let label = format!("r2-sandwich-f{fee_bps}");
    let g = ds::SPOT_GATE_BPS;
    let mut s = scn(Kind::RaydiumColl, 1, true, &label);
    let lp = lp_of(&s);
    let pool = s.pool;
    let p0 = s.env.eff_price();
    let att = s.trader();
    s.tick();
    s.tick();
    // a real DEX move: +3%, mark has not moved
    let target = p0 * 10_300 / 10_000;
    s.env.set_spot(&pool, target);
    // the AMM: a test key owns both vaults (stand-in for the pool authority PDA)
    let amm = fresh_kp();
    let (b0, q0) = (s.env.tok(pool.base_vault), s.env.tok(pool.quote_vault));
    s.env.put_vault(pool.base_vault, pool.base_mint, amm.pubkey(), b0);
    s.env.put_vault(pool.quote_vault, pool.quote_mint, amm.pubkey(), q0);
    let g8 = growth_rec(&s.env).unwrap();
    let usable = g8.depth_e6.min(g8.depth_last_good_e6);
    let n_cap = growth_v19::depth_cap_q_kappa(growth_v19::kappa_eff_bps(5_000, None), Some(usable), s.env.price, POS as u128);
    assert!(n_cap > 0, "setup: a positive kappa*depth headroom");
    let n = n_cap as i128;
    // the honest open is refused
    let r = s.env.trade_with_tail(&att, &lp, n, &s.env.proof(&pool));
    expect_refused(&s.env, &r, C_REFUSED_DIVERGENCE, &att, 0, &format!("[{label}] open at +3% without the sandwich"));
    s.tick();
    let le = s.env.lot_exp();
    let (b, q) = (s.env.tok(pool.base_vault) as u128, s.env.tok(pool.quote_vault) as u128);
    let spot_of = |bb: u128, qq: u128| qq * 10u128.pow(6 + le) / bb; // collateral atoms per lot
    let p_last = s.env.eff_price() as u128;
    let edge = p_last * (10_000 + g as u128 - 2) / 10_000; // 2 bps inside the band
    let keep = 10_000 - fee_bps as u128;
    // leg 1: sell db base for dq quote (fee on input stays in the pool)
    let out1 = |db: u128| q * (db * keep / 10_000) / (b + db * keep / 10_000);
    let (mut lo, mut hi) = (0u128, b);
    while lo < hi {
        let m = (lo + hi) / 2;
        if spot_of(b + m, q - out1(m)) <= edge { hi = m } else { lo = m + 1 }
    }
    let db = lo;
    let dq = out1(db);
    let (b1, q1) = (b + db, q - dq);
    // leg 2: buy exactly db base back: smallest x with out(x) >= db
    let out2 = |x: u128| b1 * (x * keep / 10_000) / (q1 + x * keep / 10_000);
    let mut x = db * q1 * 10_000 / ((b1 - db) * keep);
    while out2(x) < db {
        x += 1;
    }
    let att_base = s.env.token_account(pool.base_mint, att.kp.pubkey(), db as u64);
    let att_quote = s.env.token_account(pool.quote_mint, att.kp.pubkey(), x as u64);
    let tr = |src: Pubkey, dst: Pubkey, auth: Pubkey, amt: u128| {
        spl_token::instruction::transfer(&spl_token::ID, &src, &dst, &auth, &[], amt as u64).unwrap()
    };
    let before = s.env.equity_of(att.portfolio);
    let ixs = vec![
        tr(att_base, pool.base_vault, att.kp.pubkey(), db),
        tr(pool.quote_vault, att_quote, amm.pubkey(), dq),
        s.env.trade_cpi_ix(&att, &lp, n, &s.env.proof(&pool)),
        tr(att_quote, pool.quote_vault, att.kp.pubkey(), x),
        tr(pool.base_vault, att_base, amm.pubkey(), db),
    ];
    let att_kp = att.kp.insecure_clone();
    let r = s.env.send_raw(ixs, &[&att_kp, &amm]);
    println!(
        "R2_SANDWICH [{label}] reserves b={b} q={q} spot={} P_last={p_last} edge={edge} | sell {db} base -> {dq} quote (spot {}), buy back {db} base for {x} quote | n_cap={n_cap} | tx={}",
        spot_of(b, q),
        spot_of(b1, q1),
        err_string(&r).chars().take(80).collect::<String>()
    );
    assert!(r.is_ok(), "[{label}] the sandwich transaction must land (it is the attack being priced): {}", err_string(&r));
    let filled = s.env.position(att.portfolio);
    assert!(filled > 0 && filled as u128 <= n_cap, "[{label}] filled {filled} within (0, N_cap {n_cap}]");
    assert_eq!(s.env.tok(att_base), db as u64, "[{label}] base round trip is exact");
    let dex_net = dq as i128 - x as i128;
    let pf = s.env.portfolio(att.portfolio);
    println!(
        "R2_SANDWICH [{label}] filled {filled} of n_cap {n_cap} q (notional ~{} atoms at P_last); attacker capital {} pnl {} (before: equity {before})",
        filled * p_last as i128 / POS,
        pf.capital,
        pf.pnl
    );
    // the keeper mark catches up to the real +3%, the attacker closes
    for _ in 0..400 {
        s.env.next_slot();
        s.env.push_dex_at(&pool, target).expect("keeper mark push (mode 2)");
        s.crank_all();
        if s.env.eff_price() == target {
            break;
        }
    }
    assert_eq!(s.env.eff_price(), target, "[{label}] mark caught up");
    s.tick();
    let pos = s.env.position(att.portfolio);
    // #841 LT-1: a close on a spot-gated asset carries the spot proof (162 without); spot is at P_last here, so no wait (104)
    let r = s.env.trade_with_tail(&att, &lp, -pos, &s.env.proof(&pool));
    assert!(r.is_ok(), "[{label}] close: {}", err_string(&r));
    let pf = s.env.portfolio(att.portfolio);
    println!("R2_SANDWICH [{label}] after catch-up, before close: position {pos} capital {} pnl {} P_last {}", pf.capital, pf.pnl, s.env.eff_price());
    s.tick();
    let perp_delta = s.env.equity_of(att.portfolio) - before;
    let gross = filled * (target as i128 - p_last as i128) / POS;
    println!(
        "R2_SANDWICH [{label}] fee {fee_bps} bps: gross stale-mark gain {gross} (perp equity delta after fees {perp_delta}) vs DEX round trip {dex_net}: P&L before perp fees {}, after {} collateral atoms; gross gain / DEX cost {:.4}",
        gross + dex_net,
        perp_delta + dex_net,
        gross as f64 / (-dex_net) as f64
    );
    Sandwich { filled, n_cap, dex_net, gross, perp_delta }
}

#[test]
fn gate_same_tx_sandwich_loses_at_n_cap() {
    // 25 bps: Raydium CPMM's standard tier. 5 bps: twice the ~2.5 bps break-even
    // (kappa_eff 0.0253 / 101.5 R-per-D2), the floor below which a pin must not go (tag 123 note).
    for fee in [25u64, 5] {
        let r = sandwich_run(fee);
        assert_eq!(r.filled as u128, r.n_cap, "fee {fee}: the open filled the whole N_cap");
        assert!(r.gross > 0, "fee {fee}: the stale-mark long gains on price (the attack is real)");
        assert!(r.dex_net < 0, "fee {fee}: the DEX round trip costs the attacker");
        // the claim holds even if the perp charged NO fee at all
        assert!(
            r.gross + r.dex_net < 0,
            "fee {fee}: same-tx sandwich at N_cap ({} of {}) must lose before perp fees: gross {} + DEX {}",
            r.filled, r.n_cap, r.gross, r.dex_net
        );
        assert!(r.perp_delta + r.dex_net < 0, "fee {fee}: and after them");
    }
}

// ---------------------------------------------------------------------------------------------------
// R2-5: a close that pushes LP inventory past the TIGHTENED ext-v3 cap still fills (council Risk)
// ---------------------------------------------------------------------------------------------------
#[test]
fn gate_close_past_tightened_inventory_cap_fills() {
    // Before the pin (no depth cap): shorts make the LP net LONG well past what a shallow pool's
    // kappa*depth cap allows; one small long sits on the other side.
    let mut s = scn(Kind::RaydiumColl, 1_000, false, "r2-lpcap");
    let lp = lp_of(&s);
    let pool = s.pool;
    let long_user = open_unpinned(&mut s, OPEN_USD, true);
    let _short1 = open_unpinned(&mut s, 4 * OPEN_USD, false);
    let _short2 = open_unpinned(&mut s, 4 * OPEN_USD, false);
    let lp_inv_before = s.env.position(lp.portfolio);
    s.env.pin_with_depth(&pool, "r2-lpcap");
    s.tick();
    let g8 = growth_rec(&s.env).unwrap();
    let usable = g8.depth_e6.min(g8.depth_last_good_e6);
    let capq = growth_v19::depth_cap_q_kappa(growth_v19::kappa_eff_bps(5_000, None), Some(usable), s.env.price, POS as u128);
    println!("R2_LPCAP LP inventory {lp_inv_before} (net long), tightened kappa*depth cap {capq}");
    assert!(lp_inv_before > 0 && lp_inv_before as u128 > capq, "setup: LP net long ABOVE the tightened cap");
    // the long user closes: the LP buys, its long inventory GROWS further past the cap
    let ql = s.env.position(long_user.portfolio);
    // #841 LT-1: the close carries the spot proof (162 without); spot is at P_last, no favourable-side wait
    let r = s.env.trade_with_tail(&long_user, &lp, -ql, &s.env.proof(&pool));
    expect_fills(&s.env, &r, &long_user, ql, -ql, "long user closes while the LP is net long above the cap");
    let lp_inv_after = s.env.position(lp.portfolio);
    println!("R2_LPCAP LP inventory after the close {lp_inv_after}");
    assert_eq!(lp_inv_after, lp_inv_before + ql, "the LP took the whole close");
}

// ---------------------------------------------------------------------------------------------------
// gate-840 round 3 (council gate-840-r2 findings 1-4, lead decision D9)
// ---------------------------------------------------------------------------------------------------

/// The LP-withdrawal sandwich (r2 finding 1). One transaction: the pinned pool's LP pulls `phi` of
/// BOTH reserves (spot unchanged), the attacker sells base into the now-thin pool until its spot is
/// 2 bps inside the band, opens `size` at the lagging mark, buys the base back and the LP re-adds
/// the same amounts. The swap fees stay in the pool (a cost to the attacker). Then the keeper mark
/// catches up to the real +3% and the attacker closes. Returns `None` when the transaction is
/// refused (nothing moved), else the attacker's P&L in collateral atoms (perp equity delta after
/// perp fees + DEX legs).
struct LpwOut {
    label: String,
    n_stored: u128,
    n_live: u128,
    live_depth: u64,
    tx: Result<(), String>,
    pnl: Option<i128>,
}

fn lp_withdraw_sandwich(pool_fee_bps: u64, phi_bps: u128, use_live_cap: bool) -> LpwOut {
    let label = format!("r3-lpw-f{pool_fee_bps}-phi{phi_bps}{}", if use_live_cap { "-live" } else { "" });
    let g = ds::SPOT_GATE_BPS;
    let mut s = scn(Kind::RaydiumColl, 1, true, &label);
    let lp = lp_of(&s);
    let pool = s.pool;
    let p0 = s.env.eff_price();
    let att = s.trader();
    s.tick();
    s.tick();
    // a real DEX move of +10%; the mark has not moved
    let target = p0 * 11_000 / 10_000;
    s.env.set_spot(&pool, target);
    let amm = fresh_kp();
    let (b0, q0) = (s.env.tok(pool.base_vault), s.env.tok(pool.quote_vault));
    s.env.put_vault(pool.base_vault, pool.base_mint, amm.pubkey(), b0);
    s.env.put_vault(pool.quote_vault, pool.quote_mint, amm.pubkey(), q0);
    s.tick();
    // STATE POKE: the stored depth = the pool's own D2 at these reserves, as after the 2x-per-epoch
    // limiter has converged (~6 epochs of 9,000 slots from the T1/16 bootstrap, one crank per slot
    // here). Without it the stored cap is the bootstrap floor (~$1.5k of depth) and the LP's
    // withdrawal cannot bind. Fresh (this slot), DEX source, previous reading real, no TW window.
    let d2 = ds::plus2pct_depth_e6(q0);
    {
        let mut g = growth_rec(&s.env).unwrap();
        g.depth_e6 = d2;
        g.depth_prev_e6 = d2;
        g.depth_slot = s.env.slot;
        g.depth_last_good_e6 = d2;
        g.depth_last_good_slot = s.env.slot;
        g.depth_source = (g.depth_source & (growth_v19::DEPTH_EVER | growth_v19::DEPTH_DEX_PINNED))
            | growth_v19::DEPTH_SOURCE_DEX
            | growth_v19::DEPTH_PREV_REAL;
        g.depth_tw_cur_le = [0; 4];
        g.depth_tw_prev_le = [0; 4];
        g.depth_tw_bucket_le = [0; 2];
        let mut acc = s.env.svm.get_account(&s.env.market).unwrap();
        state::write_asset_growth(&mut acc.data, 0, &g, 1_000).unwrap();
        s.env.svm.set_account(s.env.market, acc).unwrap();
    }
    let g8 = growth_rec(&s.env).unwrap();
    let kappa = growth_v19::kappa_eff_bps(5_000, None);
    let usable = g8.depth_e6.min(g8.depth_last_good_e6);
    let n_stored = growth_v19::depth_cap_q_kappa(kappa, Some(usable), s.env.price, POS as u128);
    assert!(n_stored > 0, "[{label}] setup: a positive stored kappa*depth headroom");
    let le = s.env.lot_exp();
    let (b, q) = (s.env.tok(pool.base_vault) as u128, s.env.tok(pool.quote_vault) as u128);
    // the LP pulls phi of both sides (spot unchanged)
    let (wb, wq) = (b * phi_bps / 10_000, q * phi_bps / 10_000);
    let (bt, qt) = (b - wb, q - wq);
    let spot_of = |bb: u128, qq: u128| qq * 10u128.pow(6 + le) / bb;
    let p_last = s.env.eff_price() as u128;
    let edge = p_last * (10_000 + g as u128 - 2) / 10_000;
    let keep = 10_000 - pool_fee_bps as u128;
    let out1 = |db: u128| qt * (db * keep / 10_000) / (bt + db * keep / 10_000);
    let (mut lo, mut hi) = (0u128, bt);
    while lo < hi {
        let m = (lo + hi) / 2;
        if spot_of(bt + m, qt - out1(m)) <= edge { hi = m } else { lo = m + 1 }
    }
    let db = lo;
    let dq = out1(db);
    let (b1, q1) = (bt + db, qt - dq);
    // the live D2 the proof reads inside the transaction (quote = collateral; Raydium fees 0)
    let live_depth = ds::plus2pct_depth_e6(q1 as u64);
    let n_live = growth_v19::depth_cap_q_kappa(kappa, Some(live_depth.min(usable)), s.env.price, POS as u128);
    let out2 = |x: u128| b1 * (x * keep / 10_000) / (q1 + x * keep / 10_000);
    let mut x = db * q1 * 10_000 / ((b1 - db) * keep);
    while out2(x) < db {
        x += 1;
    }
    // the attacker sizes at the utilisation kink (50% of the cap: no utilisation fee) of the cap
    // it targets -- the stored one, or (best response after the fix) the live one
    let n = if use_live_cap { (n_live / 2) as i128 } else { (n_stored / 2) as i128 };
    assert!(n > 0, "[{label}] setup: a positive open");
    let att_base = s.env.token_account(pool.base_mint, att.kp.pubkey(), db as u64);
    let att_quote = s.env.token_account(pool.quote_mint, att.kp.pubkey(), x as u64);
    let lp_base = s.env.token_account(pool.base_mint, amm.pubkey(), 0);
    let lp_quote = s.env.token_account(pool.quote_mint, amm.pubkey(), 0);
    let tr = |src: Pubkey, dst: Pubkey, auth: Pubkey, amt: u128| {
        spl_token::instruction::transfer(&spl_token::ID, &src, &dst, &auth, &[], amt as u64).unwrap()
    };
    let before = s.env.equity_of(att.portfolio);
    let ixs = vec![
        tr(pool.base_vault, lp_base, amm.pubkey(), wb),
        tr(pool.quote_vault, lp_quote, amm.pubkey(), wq),
        tr(att_base, pool.base_vault, att.kp.pubkey(), db),
        tr(pool.quote_vault, att_quote, amm.pubkey(), dq),
        s.env.trade_cpi_ix(&att, &lp, n, &s.env.proof(&pool)),
        tr(att_quote, pool.quote_vault, att.kp.pubkey(), x),
        tr(pool.base_vault, att_base, amm.pubkey(), db),
        tr(lp_base, pool.base_vault, amm.pubkey(), wb),
        tr(lp_quote, pool.quote_vault, amm.pubkey(), wq),
    ];
    let att_kp = att.kp.insecure_clone();
    let tx = s.env.send_raw(ixs, &[&att_kp, &amm]);
    println!(
        "R3_LPW [{label}] reserves b={b} q={q} | LP pulls {phi_bps} bps: b={bt} q={qt} | sell {db} base -> {dq} quote (spot {} vs P_last {p_last}), buy back for {x} | stored depth {usable} N_stored={n_stored} | live depth {live_depth} N_live={n_live} | open {n} | tx={}",
        spot_of(b1, q1),
        err_string(&tx).chars().take(120).collect::<String>()
    );
    if tx.is_err() {
        assert_eq!(s.env.position(att.portfolio), 0, "[{label}] a refused transaction moves nothing");
        return LpwOut { label, n_stored, n_live, live_depth, tx, pnl: None };
    }
    let filled = s.env.position(att.portfolio);
    let dex_net = dq as i128 - x as i128;
    for _ in 0..400 {
        s.env.next_slot();
        s.env.push_dex_at(&pool, target).expect("keeper mark push (mode 2)");
        s.crank_all();
        if s.env.eff_price() == target {
            break;
        }
    }
    assert_eq!(s.env.eff_price(), target, "[{label}] mark caught up");
    s.tick();
    // longtail LT-1: the close carries the spot proof
    let r = s.env.trade_with_tail(&att, &lp, -filled, &s.env.proof(&pool));
    assert!(r.is_ok(), "[{label}] close: {}", err_string(&r));
    s.tick();
    let perp_delta = s.env.equity_of(att.portfolio) - before;
    let pnl = perp_delta + dex_net;
    println!(
        "R3_LPW [{label}] filled {filled}: perp equity delta {perp_delta} + DEX round trip {dex_net} = attacker P&L {pnl} atoms"
    );
    LpwOut { label, n_stored, n_live, live_depth, tx, pnl: Some(pnl) }
}

/// (pool fee bps, LP withdrawal bps). The council r2 pairs (90% at 25 bps, 50% at 5 bps, 17% at
/// 3 bps) are break-even points (fee x (1 - phi) ~ 2.5 bps at the full N_cap) and lose on 26d33747
/// too at half the cap (red-26d33747-r3-v4.log). These pairs profit on 26d33747: 90% at 5 bps and
/// 50% at 2 bps. 17% at the 3 bps G-840-4 pin floor stays as a loses-on-both row: a 17% pull only
/// profits on 26d33747 below ~1.5 bps, where an LP-free sandwich at the same size profits too
/// (the pin-floor rule, not this finding).
const R3_LPW_CASES: [(u64, u128); 3] = [(5, 9_000), (2, 5_000), (3, 1_700)];

/// r2 finding 1 (D9 part 1), fail-first: the LP withdraws 90% / 50% / 17% of the pinned pool in the
/// same transaction, then the attacker opens half the STORED N_cap at the lagging mark
/// (`R3_LPW_CASES`). Claim: the open is refused (the cap uses min(stored, live)) or the
/// attacker's P&L is <= 0. On 26d33747 the transaction lands and the P&L is positive.
#[test]
fn r3_lp_withdraw_sandwich_stored_cap_refused_or_loses() {
    for (fee, phi) in R3_LPW_CASES {
        let o = lp_withdraw_sandwich(fee, phi, false);
        match o.pnl {
            None => {
                let e = err_string(&o.tx);
                println!("R3_LPW_RESULT [{}] REFUSED {}", o.label, e.chars().take(120).collect::<String>());
                assert!(
                    e.contains(&code(PercolatorError::GrowthCapacityFull)),
                    "[{}] refused by the live depth cap (GrowthCapacityFull), got {e}",
                    o.label
                );
                assert!(o.n_live < o.n_stored, "[{}] live cap below stored", o.label);
            }
            Some(p) => {
                println!("R3_LPW_RESULT [{}] FILLED pnl {p}", o.label);
                assert!(p <= 0, "[{}] LP-withdrawal sandwich at the stored N_cap {} must not profit: P&L {p} atoms (live N_cap {})", o.label, o.n_stored, o.n_live);
            }
        }
    }
}

/// r2 finding 1, the attacker's best response after the fix: open half the LIVE cap (the most the
/// open gate lets through without a utilisation fee). The sandwich loses in every case.
#[test]
fn r3_lp_withdraw_sandwich_live_cap_loses() {
    for (fee, phi) in R3_LPW_CASES {
        let o = lp_withdraw_sandwich(fee, phi, true);
        let p = o.pnl.unwrap_or_else(|| panic!("[{}] the open under the live cap must land: {}", o.label, err_string(&o.tx)));
        println!("R3_LPW_RESULT [{}] FILLED at live cap {} (live depth {}) pnl {p}", o.label, o.n_live, o.live_depth);
        assert!(p <= 0, "[{}] P&L {p} at the live cap must be <= 0", o.label);
    }
}

// ---------------------------------------------------------------------------------------------------
// gate-840 round 4 (D10): the fee floor is the ROUND TRIP: the market base fee net of the creator
// share, which every fill (open and close) pays, must be >= the band (30 bps). Pin refused below it;
// tags 55 / 86 refused while pinned; the per-open check uses the same net value; closes never refused.
// ---------------------------------------------------------------------------------------------------

fn custom(e: PercolatorError) -> String {
    format!("Custom({})", e as u32)
}

impl Env {
    fn cfg(&self) -> percolator_prog::state::WrapperConfigV16 {
        let acc = self.svm.get_account(&self.market).unwrap();
        state::read_market_config_mode_and_capacity(&acc.data).unwrap().0
    }

    /// Tag 55 UpdateTradeFeePolicy (marketauth = admin).
    fn set_base_fee(&mut self, trade_fee_base_bps: u64) -> Result<(), String> {
        let admin = self.admin.insecure_clone();
        let acc = self.svm.get_account(&self.market).unwrap();
        let policy_sequence = state::read_asset_control_sequences(&acc.data, 0).unwrap().trade_fee + 1;
        let accounts = vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(self.market, false)];
        self.send(ProgInstruction::UpdateTradeFeePolicy { trade_fee_base_bps, policy_sequence }, accounts, &[&admin])
    }

    /// Tag 86 UpdateFeeSplit (marketauth = admin); LP gets the rest of 8000 above the insurance floor.
    fn set_creator_share(&mut self, creator_share_bps: u16) -> Result<(), String> {
        self.set_fee_split(creator_share_bps, 1_200)
    }

    /// Tag 86 UpdateFeeSplit with an explicit insurance share; LP gets the rest of 8000.
    fn set_fee_split(&mut self, creator_share_bps: u16, insurance_share_bps: u16) -> Result<(), String> {
        let admin = self.admin.insecure_clone();
        let acc = self.svm.get_account(&self.market).unwrap();
        let expected_authority_epoch = state::read_asset_control_sequences(&acc.data, 0).unwrap().authority_epoch;
        let lp_share_bps = 8_000 - insurance_share_bps - creator_share_bps;
        let accounts = vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(self.market, false)];
        self.send(
            ProgInstruction::UpdateFeeSplit { creator_share_bps, lp_share_bps, insurance_share_bps, authority_epoch: expected_authority_epoch },
            accounts,
            &[&admin],
        )
    }

    /// STATE POKE: write the market's base fee directly (a state tags 55 / 123 no longer allow).
    fn poke_base_fee(&mut self, bps: u64) {
        let mut acc = self.svm.get_account(&self.market).unwrap();
        let mut cfg = state::read_market_config_mode_and_capacity(&acc.data).unwrap().0;
        cfg.trade_fee_base_bps = bps;
        state::write_wrapper_config(&mut acc.data, &cfg).unwrap();
        self.svm.set_account(self.market, acc).unwrap();
    }

    /// STATE POKE: write the market's fee split directly (a state tag 86 no longer allows while pinned).
    fn poke_fee_split(&mut self, creator: u16, lp: u16, insurance: u16) {
        let mut acc = self.svm.get_account(&self.market).unwrap();
        let mut cfg = state::read_market_config_mode_and_capacity(&acc.data).unwrap().0;
        cfg.creator_share_bps = creator;
        cfg.lp_share_bps = lp;
        cfg.insurance_share_bps = insurance;
        state::write_wrapper_config(&mut acc.data, &cfg).unwrap();
        self.svm.set_account(self.market, acc).unwrap();
    }
}

fn expect_err(r: &Result<(), String>, code: &str, what: &str) {
    println!("R4_D10 [{what}] result={}", err_string(r));
    match r {
        Ok(()) => panic!("[{what}] expected {code}, got Ok"),
        Err(e) => assert!(e.contains(code), "[{what}] expected {code}, got {e}"),
    }
}

/// D10, fail-first (r3 M1 "open 30 / close 0"): a market whose base fee is 0 charged opens 30 bps
/// through the matcher's requested fee and let closes pay 0. Its pin is now refused. At the fixture
/// split (creator 0 / insurance 1200, D13) base 34 nets 29.92: refused; base 35 nets 30.8: pins. On
/// c5de28a9 the base-0 pin succeeds.
#[test]
fn r4_d10_pin_refused_below_net_base_fee_asym_open30_close0() {
    for (base, ok) in [(0u64, false), (34, false), (35, true)] {
        let label = format!("r4-asym-base{base}");
        let mut s = scn_fee(Kind::RaydiumColl, 1, false, &label, base);
        let pool = s.pool;
        let r = s.env.pin(&pool);
        if ok {
            println!("R4_D10 [{label}] pin result={}", err_string(&r));
            assert!(r.is_ok(), "[{label}] base {base} net {base} x 0.88 >= 30: pin allowed, got {}", err_string(&r));
        } else {
            expect_err(&r, &custom(PercolatorError::DepthSourceInvalid), &format!("{label}: pin refused"));
            assert!(s.env.record().is_none(), "[{label}] a refused pin writes nothing");
        }
    }
}

/// D10, fail-first (r3 M1 creator rebate): base 35 with creator share 3600 (36% back to a creator who
/// trades on their own market) and insurance 1200 nets 18.2 bps: pin refused. Base 58 at 3600 / 1200
/// nets 30.16: pin allowed. On c5de28a9 the low-net pin succeeds.
#[test]
fn r4_d10_pin_refused_net_of_creator_rebate() {
    let mut s = scn_fee(Kind::RaydiumColl, 1, false, "r4-creator", 35);
    s.env.set_creator_share(3_600).expect("tag 86 creator 3600 on an unpinned market");
    let pool = s.pool;
    let r = s.env.pin(&pool);
    expect_err(&r, &custom(PercolatorError::DepthSourceInvalid), "base 35 creator 3600 insurance 1200 (net 18.2): pin refused");
    s.env.set_base_fee(58).expect("tag 55 base 58 on an unpinned market");
    let r = s.env.pin(&pool);
    println!("R4_D10 [base 58 creator 3600 insurance 1200 (net 30.16)] pin result={}", err_string(&r));
    assert!(r.is_ok(), "net 30.16 >= 30: pin allowed, got {}", err_string(&r));
}

/// D10, fail-first: while pinned, tag 55 may not lower the base fee below the band, and tag 86 may
/// not raise the creator share so the net drops below it. Raising the fee / lowering the share stays
/// allowed. On c5de28a9 both lowering changes succeed.
#[test]
fn r4_d10_fee_param_lowering_refused_while_pinned() {
    let mut s = scn(Kind::RaydiumColl, 1, true, "r4-feeparams");
    let c = s.env.cfg();
    assert_eq!((c.trade_fee_base_bps, c.creator_share_bps, c.insurance_share_bps), (35, 0, 1_200), "setup: base 35, creator 0, insurance 1200 (net 30.8)");
    let r = s.env.set_base_fee(34);
    expect_err(&r, &custom(PercolatorError::InvalidInstruction), "pinned: tag 55 base 35 -> 34 (net 29.92) refused");
    let r = s.env.set_creator_share(3_600);
    expect_err(&r, &custom(PercolatorError::FeeSplitFloorViolation), "pinned: tag 86 creator -> 3600 (net 18.2) refused");
    assert_eq!(s.env.cfg().trade_fee_base_bps, 35, "a refused change writes nothing");
    s.env.set_base_fee(58).expect("pinned: raising the base fee is allowed");
    s.env.set_creator_share(3_600).expect("pinned: base 58 creator 3600 insurance 1200 nets 30.16: allowed");
    let r = s.env.set_base_fee(57);
    expect_err(&r, &custom(PercolatorError::InvalidInstruction), "pinned: base 58 -> 57 at creator 3600 insurance 1200 (net 29.64) refused");
    s.env.set_creator_share(0).expect("pinned: lowering the creator share is allowed");
    s.env.set_base_fee(35).expect("pinned: base 35 at creator 0 insurance 1200 nets 30.8: allowed");
}

/// D10 per-open check (defence in depth), fail-first. STATE POKE: base fee 0 on a pinned market (tags
/// 55 / 123 no longer allow it). An open whose own fill charge covers the band (auto-pinned matcher
/// fee + spread + impact, plus the utilisation fee when the LP side is loaded) is refused 162: only
/// the net base counts. The holder's close at the same state fills (exits never refused). On
/// c5de28a9 the open fills (its charge was the whole fill charge).
#[test]
fn r4_d10_open_refused_net_base_below_band_matcher_and_util_fee_ignored() {
    let mut s = scn(Kind::RaydiumColl, 1, true, "r4-peropen");
    let pool = s.pool;
    let lp = lp_of(&s);
    let holder = s.trader();
    s.tick();
    let q = open_q(&s.env, OPEN_USD);
    let r = s.env.trade_with_tail(&holder, &lp, q, &s.env.proof(&pool));
    expect_fills(&s.env, &r, &holder, 0, q, "base 30: open fills");
    println!("R4_D10 LP inventory after the first open: {}", s.env.position(s.lp.portfolio));
    s.env.poke_base_fee(0);
    let t = s.trader();
    s.tick();
    let r = s.env.trade_with_tail(&t, &lp, q, &s.env.proof(&pool));
    expect_refused(&s.env, &r, C_REFUSED_UNAVAILABLE, &t, 0, "net base 0 < 30: open refused 162 (matcher + util charge not counted)");
    s.tick();
    // longtail LT-1: a user close on a pinned asset carries the spot proof
    let r = s.env.trade_with_tail(&holder, &lp, -q, &s.env.proof(&pool));
    expect_fills(&s.env, &r, &holder, q, -q, "holder close at net base 0 fills (exits never refused)");
}

/// r2 finding 3, fail-first: a tag-123 pin drops the asset's earlier (keeper-attested) depth, so the
/// kappa cap reads only the pinned pool. Before the first mode-2 reading the cap is 0 (DEPTH_EVER
/// kept): an open with a valid proof is refused. On 26d33747 the attested depth survives the pin
/// and that open fills.
#[test]
fn r3_pin_resets_attested_depth() {
    let mut s = scn(Kind::RaydiumColl, 1, false, "r3-pinreset");
    s.attested = true;
    s.tick();
    s.tick();
    let t = s.trader();
    let g0 = growth_rec(&s.env).unwrap();
    println!("R3_PINRESET before pin: depth_e6={} prev={} last_good={} src={:#x}", g0.depth_e6, g0.depth_prev_e6, g0.depth_last_good_e6, g0.depth_source);
    assert!(g0.depth_e6 > 0 && growth_v19::depth_ever(g0.depth_source), "setup: attested depth in force");
    let pool = s.pool;
    s.env.pin(&pool).expect("tag 123 pin");
    let g1 = growth_rec(&s.env).unwrap();
    println!("R3_PINRESET after pin: depth_e6={} prev={} last_good={} src={:#x}", g1.depth_e6, g1.depth_prev_e6, g1.depth_last_good_e6, g1.depth_source);
    assert_eq!((g1.depth_e6, g1.depth_prev_e6, g1.depth_last_good_e6), (0, 0, 0), "the pin clears the attested depth");
    assert!(growth_v19::depth_ever(g1.depth_source) && growth_v19::depth_dex_pinned(g1.depth_source), "DEPTH_EVER and the pin bit kept");
    // an open right after the pin, before any mode-2 reading, with a valid proof
    s.attested = false;
    s.env.next_slot();
    s.env.push_mark_only(s.env.eff_price()).expect("mark-only push");
    let lp = lp_of(&s);
    let all: Vec<Pubkey> = std::iter::once(s.lp.portfolio).chain(s.known.iter().copied()).collect();
    for k in all {
        let _ = s.env.crank(k);
    }
    let q = open_q(&s.env, OPEN_USD);
    let r = s.env.trade_with_tail(&t, &lp, q, &s.env.proof(&pool));
    println!("R3_PINRESET open before the first mode-2 reading: {}", err_string(&r));
    // refused, or clipped to a 0 fill by the (0, 0) matcher caps: either way no position
    assert_eq!(s.env.position(t.portfolio), 0, "an open before the pinned pool's first reading must not open (cap 0): {}", err_string(&r));
}

/// r2 finding 4: an exit through the matcher fills when the off-band matcher caps are (0, 0) after
/// the sticky depth decayed to 0. STATE POKE: the decay itself needs ~log2(depth) x 9,000 slots of
/// accrued market time (one slot per crank here); the poke writes the decayed end state directly
/// (DEPTH_EVER set, every depth reading 0), which `growth_matcher_caps_g8_dials` maps to (0, 0).
#[test]
fn r3_matcher_exit_fills_with_zero_offband_caps() {
    let mut s = scn(Kind::RaydiumColl, 1, true, "r3-zerocaps");
    let lp = lp_of(&s);
    let pool = s.pool;
    let t = s.trader();
    s.tick();
    let q = open_q(&s.env, OPEN_USD);
    let r = s.env.trade_with_tail(&t, &lp, q, &s.env.proof(&pool));
    expect_fills(&s.env, &r, &t, 0, q, "open with proof");
    // STATE POKE (see doc): the decayed sticky depth
    let mut g = growth_rec(&s.env).unwrap();
    g.depth_e6 = 0;
    g.depth_prev_e6 = 0;
    g.depth_last_good_e6 = 0;
    g.depth_source = (g.depth_source & (growth_v19::DEPTH_EVER | growth_v19::DEPTH_DEX_PINNED)) | growth_v19::DEPTH_SOURCE_NONE;
    let mut acc = s.env.svm.get_account(&s.env.market).unwrap();
    state::write_asset_growth(&mut acc.data, 0, &g, 1_000).unwrap();
    s.env.svm.set_account(s.env.market, acc).unwrap();
    let caps = growth_v19::growth_matcher_caps_g8_dials(
        false, false, 10_000_000_000, g.lambda_bps, 0, growth_v19::kappa_eff_bps(5_000, None), Some(0), s.env.price, POS as u128, u128::MAX,
    );
    println!("R3_ZEROCAPS off-band caps at cap depth 0: {caps:?}");
    assert_eq!(caps, (0, 0), "setup: the off-band matcher caps are (0, 0)");
    // a further open is refused; the exit through the matcher (no proof) fills
    s.env.next_slot();
    s.env.push_mark_only(s.env.eff_price()).expect("mark-only push");
    let all: Vec<Pubkey> = std::iter::once(s.lp.portfolio).chain(s.known.iter().copied()).collect();
    for k in all {
        let _ = s.env.crank(k);
    }
    let g2 = growth_rec(&s.env).unwrap();
    println!("R3_ZEROCAPS before exit: depth_e6={} last_good={} src={:#x}", g2.depth_e6, g2.depth_last_good_e6, g2.depth_source);
    let r = s.env.trade_with_tail(&t, &lp, q, &s.env.proof(&pool));
    println!("R3_ZEROCAPS open at caps (0,0): {} position {}", err_string(&r), s.env.position(t.portfolio));
    assert_eq!(s.env.position(t.portfolio), q, "an open at a 0 depth cap does not grow the position (refused or a 0 fill)");
    // longtail LT-1: an exit on the pinned asset carries the spot proof (162 without it); the proof, not the
    // matcher caps, is what this exit adds, and the pool is at the mark so the exit fills.
    let r = s.env.trade_with_tail(&t, &lp, -q, &s.env.proof(&pool));
    expect_fills(&s.env, &r, &t, q, -q, "matcher exit at off-band caps (0, 0)");
}

/// gate-840 round 4 (r3 item 4): paired CU log. The same pinned-market script on any binary
/// (P1_WRAPPER_SO): tag-123 pin, an open (with the spot proof tail when the binary parses it, else
/// without, as the base has no gate), a reduce and a close. Prints `R4_CU <op> cu=<n> result=<r>`.
/// Measurement only: asserts nothing beyond the script running.
#[test]
fn r4_cu_pin_open_close_paired() {
    let mut s = scn(Kind::RaydiumColl, 1, false, "r4-cu");
    let pool = s.pool;
    let r = s.env.pin(&pool);
    println!("R4_CU pin cu={} result={}", s.env.last_cu, err_string(&r));
    for _ in 0..2 {
        s.env.next_slot();
        let _ = s.env.push_dex(&pool);
    }
    let lp = lp_of(&s);
    let t = s.trader();
    s.tick();
    let q = open_q(&s.env, OPEN_USD);
    let proof = s.env.proof(&pool);
    let r = s.env.trade_with_tail(&t, &lp, q, &proof);
    let (r, how) = match r {
        Ok(()) => (Ok(()), "with proof"),
        Err(_) => {
            s.tick();
            (s.env.trade_with_tail(&t, &lp, q, &[]), "no proof (binary has no gate)")
        }
    };
    println!("R4_CU open cu={} result={} ({how})", s.env.last_cu, err_string(&r));
    s.tick();
    // longtail LT-1: reduces / closes carry the proof when the binary has the gate
    let tail = if how == "with proof" { s.env.proof(&pool) } else { Vec::new() };
    let r = s.env.trade_with_tail(&t, &lp, -q / 2, &tail);
    println!("R4_CU reduce cu={} result={}", s.env.last_cu, err_string(&r));
    s.tick();
    let rest = -s.env.position(t.portfolio);
    let r = s.env.trade_with_tail(&t, &lp, rest, &tail);
    println!("R4_CU close cu={} result={}", s.env.last_cu, err_string(&r));
    assert_eq!(s.env.position(t.portfolio), 0, "script closed the position");
}

// ---------------------------------------------------------------------------------------------------
// gate-840 round 5 (D13): the floor nets every fee leg that can flow back to a market insider:
// base * (10000 - creator - insurance) >= 30 * 10000 at pin (123), tag 55, tag 86 and per open. The
// insurance leg reaches the stake pool by permissionless tag 87, and a creator can be its dominant
// staker. Forced closes (118 / 119 / 124 op 5) on a spot-gated asset pay the base fee.
// ---------------------------------------------------------------------------------------------------

/// D13, fail-first: creator 0 / insurance 4800 at base 30 nets 15.6 bps: pin refused. Base 58 at the
/// same split nets 30.16: pin allowed. On bc9cd4a5 (creator-only netting, net 30) the base-30 pin
/// succeeds.
#[test]
fn r5_d13_pin_refused_net_of_insurance_share() {
    let mut s = scn_fee(Kind::RaydiumColl, 1, false, "r5-ins-pin", 30);
    s.env.set_fee_split(0, 4_800).expect("tag 86 creator 0 / insurance 4800 on an unpinned market");
    let pool = s.pool;
    let r = s.env.pin(&pool);
    expect_err(&r, &custom(PercolatorError::DepthSourceInvalid), "base 30 creator 0 insurance 4800 (net 15.6): pin refused");
    assert!(s.env.record().is_none(), "a refused pin writes nothing");
    s.env.set_base_fee(57).expect("tag 55 base 57 on an unpinned market");
    let r = s.env.pin(&pool);
    expect_err(&r, &custom(PercolatorError::DepthSourceInvalid), "base 57 insurance 4800 (net 29.64): pin refused");
    s.env.set_base_fee(58).expect("tag 55 base 58 on an unpinned market");
    let r = s.env.pin(&pool);
    println!("R5_D13 [base 58 creator 0 insurance 4800 (net 30.16)] pin result={}", err_string(&r));
    assert!(r.is_ok(), "net 30.16 >= 30: pin allowed, got {}", err_string(&r));
}

/// D13, fail-first: the DEFAULT split (creator 1600 / insurance 1600) needs base 45. Base 44 nets
/// 29.92: pin refused; base 45 nets 30.6: pin allowed. On bc9cd4a5 base 44 nets 36.96 (creator only)
/// and pins.
#[test]
fn r5_d13_pin_default_split_needs_base_45() {
    let mut s = scn_fee(Kind::RaydiumColl, 1, false, "r5-default-split", 44);
    s.env.set_fee_split(1_600, 1_600).expect("tag 86 default split 1600 / 4800 / 1600");
    let pool = s.pool;
    let r = s.env.pin(&pool);
    expect_err(&r, &custom(PercolatorError::DepthSourceInvalid), "base 44 default split (net 29.92): pin refused");
    s.env.set_base_fee(45).expect("tag 55 base 45 on an unpinned market");
    let r = s.env.pin(&pool);
    println!("R5_D13 [base 45 default split (net 30.6)] pin result={}", err_string(&r));
    assert!(r.is_ok(), "net 30.6 >= 30: pin allowed, got {}", err_string(&r));
}

/// D13, fail-first: pinned at base 58 / creator 0 / insurance 4800 (net 30.16), tag 55 may not drop
/// the base to 30 (net 15.6) or 57 (29.64). On bc9cd4a5 base 30 nets 30 (creator only): allowed.
#[test]
fn r5_d13_tag55_refused_net_of_insurance_while_pinned() {
    let mut s = scn_fee(Kind::RaydiumColl, 1, false, "r5-ins-tag55", 58);
    s.env.set_fee_split(0, 4_800).expect("tag 86 creator 0 / insurance 4800 on an unpinned market");
    let pool = s.pool;
    s.env.pin(&pool).expect("pin at base 58 insurance 4800 (net 30.16)");
    let r = s.env.set_base_fee(30);
    expect_err(&r, &custom(PercolatorError::InvalidInstruction), "pinned: tag 55 base 58 -> 30 at insurance 4800 (net 15.6) refused");
    let r = s.env.set_base_fee(57);
    expect_err(&r, &custom(PercolatorError::InvalidInstruction), "pinned: tag 55 base 58 -> 57 at insurance 4800 (net 29.64) refused");
    assert_eq!(s.env.cfg().trade_fee_base_bps, 58, "a refused change writes nothing");
}

/// D13, fail-first: pinned at base 35 / creator 0 / insurance 1200 (net 30.8), tag 86 may not raise
/// the insurance share to 4800 (net 18.2); lowering it back stays allowed. At base 58 the same split
/// (net 30.16) is allowed. On bc9cd4a5 creator 0 nets 35: allowed at base 35.
#[test]
fn r5_d13_tag86_insurance_raise_refused_while_pinned() {
    let mut s = scn(Kind::RaydiumColl, 1, true, "r5-ins-tag86");
    let r = s.env.set_fee_split(0, 4_800);
    expect_err(&r, &custom(PercolatorError::FeeSplitFloorViolation), "pinned: tag 86 insurance 1200 -> 4800 at base 35 (net 18.2) refused");
    assert_eq!(s.env.cfg().insurance_share_bps, 1_200, "a refused change writes nothing");
    s.env.set_base_fee(58).expect("pinned: raising the base fee is allowed");
    s.env.set_fee_split(0, 4_800).expect("pinned: base 58 insurance 4800 nets 30.16: allowed");
    s.env.set_fee_split(0, 1_200).expect("pinned: lowering the insurance share is allowed");
}

/// D13 per-open check (defence in depth), fail-first. STATE POKE: split creator 0 / LP 3200 /
/// insurance 4800 on a pinned base-35 market (net 18.2; tag 86 no longer allows it). A new open is
/// refused 162; the holder's close fills (exits never refused). On bc9cd4a5 the open fills (creator
/// 0 nets 35).
#[test]
fn r5_d13_open_refused_net_of_insurance() {
    let mut s = scn(Kind::RaydiumColl, 1, true, "r5-ins-peropen");
    let pool = s.pool;
    let lp = lp_of(&s);
    let holder = s.trader();
    s.tick();
    let q = open_q(&s.env, OPEN_USD);
    let r = s.env.trade_with_tail(&holder, &lp, q, &s.env.proof(&pool));
    expect_fills(&s.env, &r, &holder, 0, q, "base 35 insurance 1200 (net 30.8): open fills");
    s.env.poke_fee_split(0, 3_200, 4_800);
    let t = s.trader();
    s.tick();
    let r = s.env.trade_with_tail(&t, &lp, q, &s.env.proof(&pool));
    expect_refused(&s.env, &r, C_REFUSED_UNAVAILABLE, &t, 0, "insurance 4800 (net 18.2 < 30): open refused 162");
    s.tick();
    // longtail LT-1: a user close on a pinned asset carries the spot proof
    let r = s.env.trade_with_tail(&holder, &lp, -q, &s.env.proof(&pool));
    expect_fills(&s.env, &r, &holder, q, -q, "holder close at net 18.2 fills (exits never refused)");
}

impl Env {
    /// Tag 119 EvictAndTradeCpi: evict `victim`'s small leg, atomic with `t`'s TradeCpi (+ tail).
    fn evict_with_tail(&mut self, victim: Pubkey, t: &Trader, lp: &Lp, size_q: i128, extra: &[Pubkey]) -> Result<(), String> {
        let (a_id, _, a_epoch) = self.identity(t.portfolio);
        let (b_id, b_seq, b_epoch) = self.identity(lp.portfolio);
        let market_id =
            state::read_market_trade_preflight(&self.svm.get_account(&self.market).unwrap().data, 0).unwrap().3;
        let kp = t.kp.insecure_clone();
        let mut accounts = vec![
            AccountMeta::new(victim, false),
            AccountMeta::new(t.kp.pubkey(), true),
            AccountMeta::new(self.market, false),
            AccountMeta::new(t.portfolio, false),
            AccountMeta::new(lp.portfolio, false),
            AccountMeta::new_readonly(self.matcher, false),
            AccountMeta::new(lp.ctx, false),
            AccountMeta::new_readonly(lp.delegate, false),
        ];
        accounts.extend(extra.iter().map(|a| AccountMeta::new_readonly(*a, false)));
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
                    fee_bps: GROWTH_FEE,
                    limit_price: 0,
                    backing_fee_cap_bps: 10_000,
                }),
            },
            accounts,
            &[&kp],
        )
    }
}

/// D13, fail-first: a tag-119 eviction is a forced close of the victim's leg against the bound vault
/// LP at `P_last`. On a spot-gated (pinned) band market it now pays the market base fee, the same as
/// a voluntary close, so a self-eviction cannot skip the close leg of the round-trip floor. STATE
/// POKE: `band_max_positions_per_side` = 1 so one leg fills the side. The victim's equity drop over
/// the eviction is the close fee (price unchanged); expected ~= notional x 35 bps. On bc9cd4a5 the
/// drop is 0 (forced closes were fee-free).
#[test]
fn r5_d13_forced_close_evict_pays_base_fee_on_spot_gated_asset() {
    let mut s = scn_params(Kind::RaydiumColl, 1, true, "r5-evict", Params { fee_bps: SCN_FEE_BPS, band: Some(100), ..growth_params() });
    {
        let mut acc = s.env.svm.get_account(&s.env.market).unwrap();
        {
            let (_, g) = state::market_view_mut(&mut acc.data).unwrap();
            g.header.config.band_max_positions_per_side = percolator::V16PodU64::new(1);
        }
        s.env.svm.set_account(s.env.market, acc).unwrap();
    }
    let pool = s.pool;
    let lp = lp_of(&s);
    let victim = s.trader();
    s.tick();
    let q = open_q(&s.env, OPEN_USD);
    let r = s.env.trade_with_tail(&victim, &lp, q, &s.env.proof(&pool));
    expect_fills(&s.env, &r, &victim, 0, q, "victim open (one leg fills the side)");
    let taker = s.trader();
    s.tick();
    let p_before = s.env.eff_price();
    let eq_before = s.env.equity_of(victim.portfolio);
    let r = s.env.evict_with_tail(victim.portfolio, &taker, &lp, 2 * q, &s.env.proof(&pool));
    println!("R5_D13 evict result={} cu={}", err_string(&r), s.env.last_cu);
    assert!(r.is_ok(), "tag 119 eviction must succeed: {}", err_string(&r));
    assert_eq!(s.env.position(victim.portfolio), 0, "victim leg closed");
    assert_eq!(s.env.position(taker.portfolio), 2 * q, "taker took the slot");
    let eq_after = s.env.equity_of(victim.portfolio);
    let drop = eq_before - eq_after;
    println!("R5_D13 victim equity before={eq_before} after={eq_after} drop={drop} P_last={p_before} q={q}");
    assert!(drop > 0, "forced close on a spot-gated asset pays the base fee (drop {drop})");
    // $10 notional (OPEN_USD) x 35 bps = 35_000 atoms, the same fee a voluntary close pays.
    assert_eq!(drop, OPEN_USD as i128 * 1_000_000 * SCN_FEE_BPS as i128 / 10_000, "victim pays exactly the base fee on the forced close");
}

/// D13 control: the same tag-119 eviction on an UNPINNED (not spot-gated) band market stays
/// fee-free, as before (opens need no proof there). Passes on bc9cd4a5 and head.
#[test]
fn r5_d13_forced_close_evict_unpinned_stays_fee_free() {
    let mut s = scn_params(Kind::RaydiumColl, 1, false, "r5-evict-unpinned", Params { fee_bps: SCN_FEE_BPS, band: Some(100), ..growth_params() });
    {
        let mut acc = s.env.svm.get_account(&s.env.market).unwrap();
        {
            let (_, g) = state::market_view_mut(&mut acc.data).unwrap();
            g.header.config.band_max_positions_per_side = percolator::V16PodU64::new(1);
        }
        s.env.svm.set_account(s.env.market, acc).unwrap();
    }
    let lp = lp_of(&s);
    let victim = open_unpinned(&mut s, OPEN_USD, true);
    let q = s.env.position(victim.portfolio);
    let taker = s.trader();
    s.tick();
    let eq_before = s.env.equity_of(victim.portfolio);
    let r = s.env.evict_with_tail(victim.portfolio, &taker, &lp, 2 * q, &[]);
    println!("R5_D13 unpinned evict result={} cu={}", err_string(&r), s.env.last_cu);
    assert!(r.is_ok(), "tag 119 eviction must succeed: {}", err_string(&r));
    assert_eq!(s.env.position(victim.portfolio), 0, "victim leg closed");
    let drop = eq_before - s.env.equity_of(victim.portfolio);
    println!("R5_D13 unpinned victim equity drop={drop}");
    assert_eq!(drop, 0, "off the spot gate a forced close stays fee-free");
}

/// gate-840 round 5 (fresh-council note): exit CU breakdown. The same open / reduce / close script
/// on (a) an UNPINNED market with no depth reading ever (DEPTH_EVER clear: the j45 off-band cap
/// is None and the spot gate is Off) and (b) a PINNED market (DEPTH_EVER set: every fill, exits
/// included, computes the j45 cap depth and reads the spot-gate state). Run on any binary
/// (P1_WRAPPER_SO). Prints `R5_CU <market> <op> cu=<n>`. Measurement only.
#[test]
fn r5_cu_exit_breakdown_unpinned_vs_pinned() {
    for pinned in [false, true] {
        let label = if pinned { "pinned" } else { "unpinned" };
        let mut s = scn(Kind::RaydiumColl, 1, false, &format!("r5-cu-{label}"));
        let pool = s.pool;
        if pinned {
            let r = s.env.pin(&pool);
            println!("R5_CU {label} pin cu={} result={}", s.env.last_cu, err_string(&r));
            for _ in 0..2 {
                s.env.next_slot();
                let _ = s.env.push_dex(&pool);
            }
        }
        let lp = lp_of(&s);
        let t = s.trader();
        s.tick();
        let q = open_q(&s.env, OPEN_USD);
        let r = if pinned {
            match s.env.trade_with_tail(&t, &lp, q, &s.env.proof(&pool)) {
                Ok(()) => Ok(()),
                Err(_) => {
                    s.tick();
                    s.env.trade_with_tail(&t, &lp, q, &[])
                }
            }
        } else {
            s.env.trade_with_tail(&t, &lp, q, &[])
        };
        println!("R5_CU {label} open cu={} result={}", s.env.last_cu, err_string(&r));
        s.tick();
        // longtail LT-1: reduces / closes on a pinned asset carry the spot proof
        let tail = if pinned { s.env.proof(&pool) } else { Vec::new() };
        let r = s.env.trade_with_tail(&t, &lp, -q / 2, &tail);
        println!("R5_CU {label} reduce cu={} result={}", s.env.last_cu, err_string(&r));
        s.tick();
        let rest = -s.env.position(t.portfolio);
        let r = s.env.trade_with_tail(&t, &lp, rest, &tail);
        println!("R5_CU {label} close cu={} result={}", s.env.last_cu, err_string(&r));
        assert_eq!(s.env.position(t.portfolio), 0, "[{label}] script closed the position");
    }
}
