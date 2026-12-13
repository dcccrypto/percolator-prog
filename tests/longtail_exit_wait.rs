// Skip this integration-test binary when Kani builds the test suite.
#![cfg(not(kani))]
#![allow(dead_code)]
//! longtail LT-1 tests: a user-chosen reduce on a spot-gated (DEX-pinned) asset waits while the
//! pinned pool shows the booking price (P_last) is better for the closer than spot. Harness copied
//! from tests/jobgate_open_gate.rs (LiteSVM against the real wrapper + matcher BPF).
//! Run against another wrapper with P1_WRAPPER_SO=<path>.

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

    /// `crank` with the bound vault LP appended as the trailing counterparty (what the keeper sends):
    /// engine #431 S1(a) admits a solvent liquidation at unit A only as a matched close.
    fn crank_lp(&mut self, portfolio: Pubkey, lp: Pubkey) -> Result<(), String> {
        let payer_key = self.payer.pubkey();
        self.send(
            ProgInstruction::PermissionlessCrank {
                now_slot: self.slot,
                observations: vec![CrankObservationHint { asset_index: 0, oracle_accounts: 0 }],
            },
            vec![
                AccountMeta::new(payer_key, true),
                AccountMeta::new(self.market, false),
                AccountMeta::new(portfolio, false),
                AccountMeta::new(lp, false),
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
// 1
// ---------------------------------------------------------------------------------------------------

// =====================================================================================================
// LT-1 helpers
// =====================================================================================================
const C104: &str = "Custom(104)"; // PriceBandPinned
const C150: &str = "Custom(162)"; // SpotGateUnavailable (was 150 before the #840 renumber)
/// EngineNonProgress: engine #431 S1(a) (Lean 74d0e1b) refuses a SOLVENT unilateral partial close at unit A.
const C22: &str = "Custom(22)";

fn stair(s: &mut Scn, target: u64) {
    s.tick_mark(Some(target));
}

impl Scn {
    fn crank_all(&mut self) {
        let mut all = vec![self.lp.portfolio];
        all.extend(self.known.clone());
        for k in all {
            let _ = self.env.crank(k);
        }
    }

    /// One slot forward, a keeper push of `target` (mode 2 from the pool; mark-only if the pool push
    /// is refused), then a crank of everyone: one staircase step toward `target`.
    fn keeper_step(&mut self, target: u64) {
        self.env.next_slot();
        let pool = self.pool;
        if self.env.push_dex_at(&pool, target).is_err() {
            self.env.push_mark_only(target).expect("keeper mark-only push");
        }
        self.crank_all();
    }

    /// Keeper steps until P_last == target. Returns the number of slots used.
    fn catch_up(&mut self, target: u64) -> usize {
        for i in 0..400 {
            self.keeper_step(target);
            if self.env.eff_price() == target {
                return i + 1;
            }
        }
        panic!("P_last never reached {target} (at {})", self.env.eff_price());
    }
}

impl Env {
    /// Tag 44 (RebalanceReduce) by the owner, with `extra` read-only accounts after the 3 fixed ones.
    fn rebalance_with_tail(&mut self, t: &Trader, reduce_q: u128, extra: &[Pubkey]) -> Result<(), String> {
        let (pid, _, pep) = self.identity(t.portfolio);
        let m = self.market;
        let kp = t.kp.insecure_clone();
        let mut accounts = vec![
            AccountMeta::new(kp.pubkey(), true),
            AccountMeta::new(m, false),
            AccountMeta::new(t.portfolio, false),
        ];
        accounts.extend(extra.iter().map(|a| AccountMeta::new_readonly(*a, false)));
        self.send(
            ProgInstruction::RebalanceReduce { portfolio_id: pid, position_epoch: pep, asset_index: 0, reduce_q },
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

struct Pin {
    s: Scn,
    lp: Lp,
    pool: Pool,
    p_last: u64,
}

/// Pinned RaydiumColl scenario, spot == P_last.
fn pinned(label: &str) -> Pin {
    let s = scn(Kind::RaydiumColl, 1, true, label);
    let lp = lp_of(&s);
    let pool = s.pool;
    let p_last = s.env.eff_price();
    assert_eq!(p_last % 1000, 0, "setup: P_last divisible by 1000 so +-30 bps is an exact e6 integer");
    Pin { s, lp, pool, p_last }
}

impl Pin {
    /// A trader opens `usd` notional in band WITH the proof.
    fn open(&mut self, usd: i128, long: bool) -> (Trader, i128) {
        let t = self.s.trader();
        let q = open_q(&self.s.env, usd) * if long { 1 } else { -1 };
        self.s.tick();
        self.s.env.set_spot(&self.pool, self.p_last_now());
        let proof = self.s.env.proof(&self.pool);
        let r = self.s.env.trade_with_tail(&t, &self.lp, q, &proof);
        assert!(r.is_ok(), "setup: in-band open with proof must fill: {}", err_string(&r));
        assert_eq!(self.s.env.position(t.portfolio), q);
        (t, q)
    }

    fn p_last_now(&self) -> u64 {
        self.s.env.eff_price()
    }

    /// tick (fresh accrual), set the pool spot, then close `size` (signed, reducing) with `tail`.
    fn try_reduce(&mut self, t: &Trader, size: i128, spot: u64, tail: &[Pubkey]) -> Result<(), String> {
        self.s.tick();
        self.s.env.set_spot(&self.pool, spot);
        self.s.env.assert_pinned("lt1");
        let lp = lp_of(&self.s);
        self.s.env.trade_with_tail(t, &lp, size, tail)
    }

    /// Reduce in the CURRENT slot with no tick / push (keeps a keeper target that is ahead of P_last).
    fn reduce_now(&mut self, t: &Trader, size: i128, tail: &[Pubkey]) -> Result<(), String> {
        let lp = lp_of(&self.s);
        self.s.env.trade_with_tail(t, &lp, size, tail)
    }

    fn proof(&self) -> Vec<Pubkey> {
        self.s.env.proof(&self.pool)
    }
}

fn pct(p: u64, num: u64) -> u64 {
    p * num / 100
}

// =====================================================================================================
// 1
// =====================================================================================================
#[test]
fn lt1_long_close_waits_when_spot_below_mark() {
    let mut c = pinned("lt1-1");
    let (t, q) = c.open(OPEN_USD, true);
    let low = pct(c.p_last, 98);
    let proof = c.proof();
    let r = c.try_reduce(&t, -q, low, &proof);
    expect_refused(&c.s.env, &r, C104, &t, q, "long close, spot -2%, mark not pushed");
    // keeper pushes the mark to the new spot; the close keeps waiting until P_last == target
    c.s.keeper_step(low);
    if c.s.env.eff_price() != low {
        let r = c.try_reduce(&t, -q, low, &proof);
        expect_refused(&c.s.env, &r, C104, &t, q, "long close mid-staircase (target < P_last)");
    }
    let n = c.s.catch_up(low);
    println!("LT1 staircase caught up after {n} more slots; P_last={}", c.s.env.eff_price());
    let r = c.try_reduce(&t, -q, low, &proof);
    expect_fills(&c.s.env, &r, &t, q, -q, "long close after the mark caught up");
}

// =====================================================================================================
// 2
// =====================================================================================================
#[test]
fn lt1_short_close_waits_when_spot_above_mark() {
    let mut c = pinned("lt1-2");
    let (t, q) = c.open(OPEN_USD, false);
    let high = pct(c.p_last, 102);
    let proof = c.proof();
    let r = c.try_reduce(&t, -q, high, &proof);
    expect_refused(&c.s.env, &r, C104, &t, q, "short close, spot +2%, mark not pushed");
    c.s.keeper_step(high);
    if c.s.env.eff_price() != high {
        let r = c.try_reduce(&t, -q, high, &proof);
        expect_refused(&c.s.env, &r, C104, &t, q, "short close mid-staircase (target > P_last)");
    }
    c.s.catch_up(high);
    let r = c.try_reduce(&t, -q, high, &proof);
    expect_fills(&c.s.env, &r, &t, q, -q, "short close after the mark caught up");
}

// =====================================================================================================
// 3
// =====================================================================================================
#[test]
fn lt1_adverse_close_allowed() {
    let mut c = pinned("lt1-3");
    let (tl, ql) = c.open(OPEN_USD, true);
    let (ts, qs) = c.open(OPEN_USD, false);
    let p = c.p_last;
    let proof = c.proof();
    // spot UP 2%: a long sells at P_last below spot (adverse for it)
    let r = c.try_reduce(&tl, -ql, pct(p, 102), &proof);
    expect_fills(&c.s.env, &r, &tl, ql, -ql, "long close, spot +2% (adverse)");
    // spot DOWN 2%: a short buys at P_last above spot (adverse for it)
    let r = c.try_reduce(&ts, -qs, pct(p, 98), &proof);
    expect_fills(&c.s.env, &r, &ts, qs, -qs, "short close, spot -2% (adverse)");
}

// =====================================================================================================
// 4
// =====================================================================================================
#[test]
fn lt1_boundary_gate_bps() {
    let g = percolator_prog::depth_src_v22::SPOT_GATE_BPS as u64;
    let mut c = pinned("lt1-4");
    let (tl, ql) = c.open(2 * OPEN_USD, true);
    let (ts, qs) = c.open(2 * OPEN_USD, false);
    let p = c.p_last;
    let up = |bps: u64| p * (10_000 + bps) / 10_000;
    let dn = |bps: u64| p * (10_000 - bps) / 10_000;
    let proof = c.proof();
    // long: spot below P_last
    for (name, spot) in [("long: -(g+1) bps", dn(g + 1)), ("long: -g bps - 1e-6", dn(g) - 1), ("long: -2g bps", dn(2 * g))] {
        let r = c.try_reduce(&tl, -(ql / 2), spot, &proof);
        expect_refused(&c.s.env, &r, C104, &tl, ql, name);
    }
    let r = c.try_reduce(&tl, -(ql / 2), dn(g), &proof);
    expect_fills(&c.s.env, &r, &tl, ql, -(ql / 2), "long: exactly -g bps fills");
    // short: spot above P_last
    for (name, spot) in [("short: +(g+1) bps", up(g + 1)), ("short: +g bps + 1e-6", up(g) + 1), ("short: +2g bps", up(2 * g))] {
        let r = c.try_reduce(&ts, -(qs / 2), spot, &proof);
        expect_refused(&c.s.env, &r, C104, &ts, qs, name);
    }
    let r = c.try_reduce(&ts, -(qs / 2), up(g), &proof);
    expect_fills(&c.s.env, &r, &ts, qs, -(qs / 2), "short: exactly +g bps fills");
}

// =====================================================================================================
// 5
// =====================================================================================================
#[test]
fn lt1_close_without_proof_162() {
    let mut c = pinned("lt1-5");
    let (t, q) = c.open(2 * OPEN_USD, true);
    let p = c.p_last;
    // no proof, spot == P_last
    let r = c.try_reduce(&t, -(q / 2), p, &[]);
    expect_refused(&c.s.env, &r, C150, &t, q, "close without proof");
    // proof of another (valid-looking) pool
    let other = c.s.env.new_pool(Kind::RaydiumColl, 1, p);
    let bad = c.s.env.proof(&other);
    let r = c.try_reduce(&t, -(q / 2), p, &bad);
    expect_refused(&c.s.env, &r, C150, &t, q, "close with another pool's proof");
    // pinned pool key but the other pool's vaults
    let pda = c.s.env.pda();
    let bad2 = vec![c.pool.pool, other.base_vault, other.quote_vault, pda];
    let r = c.try_reduce(&t, -(q / 2), p, &bad2);
    expect_refused(&c.s.env, &r, C150, &t, q, "close with the pinned pool but the other pool's vaults");
    // control: the right proof fills
    let proof = c.proof();
    let r = c.try_reduce(&t, -(q / 2), p, &proof);
    expect_fills(&c.s.env, &r, &t, q, -(q / 2), "close with the right proof");
}

// =====================================================================================================
// 6
// =====================================================================================================
#[test]
fn lt1_unusable_data_right_keys_close_allowed() {
    let mut c = pinned("lt1-6");
    let (t, q) = c.open(3 * OPEN_USD, true);
    let p = c.p_last;
    let low = pct(p, 98); // would be refused 104 with a usable range
    let proof = c.proof();
    // control: usable data, spot -2% -> refused
    let r = c.try_reduce(&t, -(q / 3), low, &proof);
    expect_refused(&c.s.env, &r, C104, &t, q, "control: usable range, spot -2%");
    // swaps disabled, right keys
    c.s.tick();
    c.s.env.set_spot(&c.pool, low);
    let mut acc = c.s.env.svm.get_account(&c.pool.pool).unwrap();
    acc.data[ds::RAYDIUM_OFF_STATUS] |= ds::RAYDIUM_STATUS_SWAP_DISABLED;
    c.s.env.svm.set_account(c.pool.pool, acc.clone()).unwrap();
    let lp = lp_of(&c.s);
    let r = c.s.env.trade_with_tail(&t, &lp, -(q / 3), &proof);
    expect_fills(&c.s.env, &r, &t, q, -(q / 3), "swaps disabled + right keys");
    acc.data[ds::RAYDIUM_OFF_STATUS] = 0;
    c.s.env.svm.set_account(c.pool.pool, acc).unwrap();
    // zero base reserve, right keys
    let q2 = c.s.env.position(t.portfolio);
    c.s.tick();
    let qv = c.s.env.quote_for_spot(&c.pool, low);
    c.s.env.set_reserves(&c.pool, 0, qv);
    let r = c.s.env.trade_with_tail(&t, &lp, -(q / 3), &proof);
    expect_fills(&c.s.env, &r, &t, q2, -(q / 3), "zero base reserve + right keys");
}

// =====================================================================================================
// 7
// =====================================================================================================
#[test]
fn lt1_target_lag_favourable_104() {
    let mut c = pinned("lt1-7");
    let (t, q) = c.open(OPEN_USD, true);
    let p = c.p_last;
    let target = pct(p, 95);
    let proof = c.proof();
    // keeper pushes a target 5% below; spot stays at the old P_last (in band of the OLD mark)
    c.s.keeper_step(target);
    let pl = c.s.env.eff_price();
    assert!(pl > target, "setup: the staircase has not caught up (P_last={pl} target={target})");
    let r = c.reduce_now(&t, -q, &proof);
    expect_refused(&c.s.env, &r, C104, &t, q, "long close while target < P_last (spot at old P_last)");
    // a few more steps: still behind
    c.s.keeper_step(target);
    assert!(c.s.env.eff_price() > target);
    let r = c.reduce_now(&t, -q, &proof);
    expect_refused(&c.s.env, &r, C104, &t, q, "long close, still catching up");
    c.s.catch_up(target);
    let r = c.reduce_now(&t, -q, &proof);
    expect_fills(&c.s.env, &r, &t, q, -q, "long close after the staircase caught up");
}

// =====================================================================================================
// 8
// =====================================================================================================
#[test]
fn lt1_dead_keeper_wait_lapses() {
    let mut c = pinned("lt1-8");
    let (t, q) = c.open(2 * OPEN_USD, true);
    let p = c.p_last;
    let low = pct(p, 98);
    let proof = c.proof();
    // control: keeper alive -> refused
    let r = c.try_reduce(&t, -(q / 2), low, &proof);
    expect_refused(&c.s.env, &r, C104, &t, q, "control: keeper alive, spot -2%");
    // keeper dies: no mark push for > 1,500 slots. The market is accrued slot by slot by permissionless
    // cranks only (max_accrual_dt_slots = 1 here), so the trade below is not an accrual refusal.
    let last_good = state::read_asset_oracle_profile(&c.s.env.svm.get_account(&c.s.env.market).unwrap().data, 0)
        .unwrap()
        .last_good_oracle_slot;
    let mut crank_errs = 0;
    for i in 0..1_600 {
        if i == 1_400 {
            // still inside the 1,500-slot window: the wait holds
            c.s.env.set_spot(&c.pool, low);
            let lp = lp_of(&c.s);
            let r = c.s.env.trade_with_tail(&t, &lp, -(q / 2), &proof);
            expect_refused(&c.s.env, &r, C104, &t, q, "1,400 slots without a mark push: still waits");
        }
        c.s.env.next_slot();
        for k in [c.lp.portfolio, t.portfolio] {
            if c.s.env.crank(k).is_err() {
                crank_errs += 1;
            }
        }
    }
    let now = c.s.env.slot;
    let lg2 = state::read_asset_oracle_profile(&c.s.env.svm.get_account(&c.s.env.market).unwrap().data, 0)
        .unwrap()
        .last_good_oracle_slot;
    println!("LT1 dead keeper: slot {now}, last_good_oracle_slot {last_good} -> {lg2}, crank errors {crank_errs}");
    assert!(now - lg2 > 1_500, "setup: the mark has not advanced for > 1,500 slots");
    c.s.env.set_spot(&c.pool, low);
    let lp = lp_of(&c.s);
    let r = c.s.env.trade_with_tail(&t, &lp, -(q / 2), &proof);
    println!("LT1 dead-keeper close result: {}", err_string(&r));
    expect_fills(&c.s.env, &r, &t, q, -(q / 2), "dead keeper (>1500 slots), spot -2%: close fills");
}

// =====================================================================================================
// 9
// =====================================================================================================
#[test]
fn lt1_rebalance_reduce_bound() {
    let mut c = pinned("lt1-9");
    let (t, q) = c.open(2 * OPEN_USD, true);
    let p = c.p_last;
    let low = pct(p, 98);
    let proof = c.proof();
    let rq = (q / 4) as u128;
    // favourable vs spot, proof tail -> 104
    c.s.tick();
    c.s.env.set_spot(&c.pool, low);
    let r = c.s.env.rebalance_with_tail(&t, rq, &proof);
    expect_refused(&c.s.env, &r, C104, &t, q, "tag 44 long reduce, spot -2%, proof tail");
    // no tail -> 150
    c.s.tick();
    c.s.env.set_spot(&c.pool, low);
    let r = c.s.env.rebalance_with_tail(&t, rq, &[]);
    expect_refused(&c.s.env, &r, C150, &t, q, "tag 44 long reduce, no tail");
    // adverse (spot +2%): LT-1 lets it through. Engine #431 S1(a) then refuses the SOLVENT partial
    // unilateral close at unit A (22, not 104/162); the full close (drains the LP's whole opposite OI) fills.
    c.s.tick();
    c.s.env.set_spot(&c.pool, pct(p, 102));
    let r = c.s.env.rebalance_with_tail(&t, rq, &proof);
    expect_refused(&c.s.env, &r, C22, &t, q, "tag 44 adverse partial reduce: past LT-1, S1(a) refuses");
    c.s.tick();
    c.s.env.set_spot(&c.pool, pct(p, 102));
    let r = c.s.env.rebalance_with_tail(&t, q as u128, &proof);
    println!("GATE_OUT [tag 44 adverse full] result={}", err_string(&r));
    assert!(r.is_ok(), "adverse full tag 44 reduce must fill: {}", err_string(&r));
    assert_eq!(c.s.env.position(t.portfolio), 0, "tag 44 adverse full reduce closed the position");
}

// =====================================================================================================
// 10
// =====================================================================================================
#[test]
fn lt1_unpinned_market_unchanged() {
    let mut s = scn(Kind::RaydiumColl, 1, false, "lt1-10");
    let lp = lp_of(&s);
    let pool = s.pool;
    let p = s.env.eff_price();
    let tl = open_unpinned(&mut s, 2 * OPEN_USD, true);
    let ts = open_unpinned(&mut s, 2 * OPEN_USD, false);
    let ql = s.env.position(tl.portfolio);
    let qs = s.env.position(ts.portfolio);
    let pda = s.env.pda();
    let shape = vec![pool.pool, pool.base_vault, pool.quote_vault, pda];
    let g = growth_rec(&s.env).unwrap();
    assert!(!growth_v19::depth_dex_pinned(g.depth_source), "setup: unpinned");
    // pool diverged on the closer's favourable side
    s.tick();
    s.env.set_spot(&pool, pct(p, 90));
    let r = s.env.trade_with_tail(&tl, &lp, -(ql / 2), &[]);
    expect_fills(&s.env, &r, &tl, ql, -(ql / 2), "unpinned long close, spot -10%, no tail");
    s.tick();
    s.env.set_spot(&pool, pct(p, 90));
    let r = s.env.trade_with_tail(&tl, &lp, -(ql - ql / 2), &shape);
    expect_fills(&s.env, &r, &tl, ql - ql / 2, -(ql - ql / 2), "unpinned long close, spot -10%, proof-shaped tail");
    s.tick();
    s.env.set_spot(&pool, pct(p, 110));
    let r = s.env.trade_with_tail(&ts, &lp, -(qs / 2), &[]);
    expect_fills(&s.env, &r, &ts, qs, -(qs / 2), "unpinned short close, spot +10%, no tail");
    s.tick();
    s.env.set_spot(&pool, pct(p, 110));
    let r = s.env.trade_with_tail(&ts, &lp, -(qs - qs / 2), &shape);
    expect_fills(&s.env, &r, &ts, qs - qs / 2, -(qs - qs / 2), "unpinned short close, spot +10%, proof-shaped tail");
    assert_eq!(s.env.position(tl.portfolio), 0);
    assert_eq!(s.env.position(ts.portfolio), 0);
}

// =====================================================================================================
// 11
// =====================================================================================================
#[test]
fn lt1_liquidation_not_gated() {
    println!("LT1 .so under test: {}", program_path().display());
    let mut s = scn(Kind::RaydiumColl, 1, false, "lt1-11");
    let lp = lp_of(&s);
    let pool = s.pool;
    let p = s.env.eff_price();
    // thin account: $1.2 margin on a $10 long (im = mm = 10%), opened BEFORE the pin with no proof
    let t = s.env.new_trader(1_200_000);
    s.known.push(t.portfolio);
    s.tick();
    s.tick();
    let q = open_q(&s.env, OPEN_USD);
    let r = s.env.trade_with_tail(&t, &lp, q, &[]);
    assert!(r.is_ok(), "setup: thin long opens: {}", err_string(&r));
    assert_eq!(s.env.position(t.portfolio), q);
    s.env.pin_with_depth(&pool, "lt1-11");
    // the pool sits 10% below the mark (favourable for the long closer) for the whole run; the mark falls
    // 5% by keeper pushes, so target < P_last while the account goes under maintenance
    let target = pct(p, 95);
    s.env.set_spot(&pool, pct(p, 90));
    let proof = s.env.proof(&pool);
    let mut liquidated_at = None;
    let mut controls = 0usize;
    let mut last_control: Option<String> = None;
    for i in 0..400 {
        s.env.next_slot();
        s.env.push_mark_only(target).expect("keeper mark push");
        s.env.set_spot(&pool, pct(p, 90));
        // engine #431 S1(a): the trader's refresh crank carries the bound vault LP (keeper behaviour, as
        // v22_band_rent f1_crank_ix_lp), so a solvent under-margined account is liquidated as a matched close.
        let lpp = s.lp.portfolio;
        let _ = s.env.crank(lpp);
        let _ = s.env.crank_lp(t.portfolio, lpp);
        let pos = s.env.position(t.portfolio);
        if pos != q {
            liquidated_at = Some((i, pos, s.env.eff_price()));
            break;
        }
        // POSITIVE CONTROL (same state, account still open, pool 10% below the mark, target < P_last):
        // the owner's own full close with the proof is a favourable-side close and must be refused 104.
        // The liquidation that follows in this state is therefore NOT stopped by the same gate by luck.
        let r = s.env.trade_with_tail(&t, &lp, -q, &proof);
        expect_refused(&s.env, &r, C104, &t, q, "liquidation positive control: owner close with proof, same state");
        controls += 1;
        last_control = Some(err_string(&r));
    }
    println!(
        "LT1-LIQ liquidated_at={:?} P_last={} target={target} pool_spot_e6={} owner-close controls (all 104)={controls} last={:?}",
        liquidated_at,
        s.env.eff_price(),
        pct(p, 90),
        last_control.as_ref().map(|e| e.chars().take(40).collect::<String>())
    );
    assert!(controls > 0, "at least one 104 control ran before the liquidation");
    let (_, pos_after, p_last_liq) = liquidated_at.expect("the under-margined account must be liquidated while the pool is 10% off the mark");
    assert_ne!(pos_after, q, "the liquidation changed the position");
    assert!(p_last_liq > target, "the liquidation happened while P_last ({p_last_liq}) was still above the keeper target ({target})");
}

// =====================================================================================================
// 12 (A/B: always replays on BOTH binaries, independent of P1_WRAPPER_SO)
// =====================================================================================================
struct Atk {
    close: Result<(), String>,
    pair_delta: i128,
    a_pos_after_close: i128,
}

fn attack_run(so: &str, head: bool) -> Atk {
    let _g = DetGuard::new(so);
    let mut c = pinned(if head { "lt1-12-head" } else { "lt1-12-base" });
    let (a, qa) = c.open(2 * OPEN_USD, true);
    let (b, qb) = c.open(2 * OPEN_USD, false);
    c.s.tick();
    c.s.tick();
    let before = c.s.env.equity_of(a.portfolio) + c.s.env.equity_of(b.portfolio);
    let dump = pct(c.p_last, 97);
    let proof = c.proof();
    // the pool is dumped 3%; the keeper's mark has not landed: A closes immediately
    let close = c.try_reduce(&a, -qa, dump, &proof);
    let a_pos_after_close = c.s.env.position(a.portfolio);
    println!(
        "LT1-ATTACK-RUN [{}] A close at stale P_last={} (pool -3%): {} A_pos={}",
        if head { "HEAD" } else { "BASE" },
        c.p_last,
        err_string(&close).chars().take(60).collect::<String>(),
        a_pos_after_close
    );
    // keeper lands the dump; B (short) closes at the new price; A closes too if still open
    c.s.catch_up(dump);
    if c.s.env.position(a.portfolio) != 0 {
        let r = c.try_reduce(&a, -qa, dump, &proof);
        assert!(r.is_ok(), "A late close after catch-up: {}", err_string(&r));
    }
    let r = c.try_reduce(&b, -qb, dump, &proof);
    assert!(r.is_ok(), "B close after catch-up: {}", err_string(&r));
    c.s.tick();
    let after = c.s.env.equity_of(a.portfolio) + c.s.env.equity_of(b.portfolio);
    Atk { close, pair_delta: after - before, a_pos_after_close }
}

#[test]
fn lt1_exit_lag_pair_attack() {
    println!("LT1 .so under test: {}", program_path().display());
    let head_so = program_path().to_string_lossy().to_string();
    let base_so = std::env::var("LT_BASE_SO")
        .unwrap_or(format!("{}/jobs-1209/longtail/base-gate-f1362d07.so", std::env::var("HOME").unwrap_or_default()));
    assert!(std::path::Path::new(&head_so).exists(), "head .so missing: {head_so}");
    let have_base = std::path::Path::new(&base_so).exists();
    let b = if have_base {
        Some(attack_run(&base_so, false))
    } else {
        println!("SKIP base replay: no base .so");
        None
    };
    let h = attack_run(&head_so, true);
    println!(
        "LT1-ATTACK base_gain={:?} head={} (head A close {}; head pair delta {})",
        b.as_ref().map(|b| b.pair_delta),
        if matches!(&h.close, Err(e) if e.contains(C104)) { "refused" } else { "NOT-refused" },
        err_string(&h.close).chars().take(30).collect::<String>(),
        h.pair_delta
    );
    if let Some(b) = &b {
        assert!(b.close.is_ok() && b.a_pos_after_close == 0, "BASE: A closes at the stale price");
        assert!(b.pair_delta > 0, "BASE: the pair profits, got {}", b.pair_delta);
    }
    match &h.close {
        Ok(()) => panic!("HEAD: A's immediate favourable close FILLED"),
        Err(e) => assert!(e.contains(C104), "HEAD: expected {C104}, got {e}"),
    }
    assert!(h.a_pos_after_close != 0, "HEAD: refused close changes nothing");
    if let Some(b) = &b {
        assert!(h.pair_delta < b.pair_delta, "HEAD pair delta {} must be below BASE {}", h.pair_delta, b.pair_delta);
    }
}

// =====================================================================================================
// Round 2 additions (LT-1): NoCpi b-leg, narrow / wide spot ranges, band-market tag 44.
// =====================================================================================================
impl Env {
    /// TradeNoCpi between two plain portfolios (both owners sign), with read-only `extra` accounts
    /// (the spot proof) appended after the 5 fixed accounts. `size_q` is account A's signed change.
    fn nocpi_with_tail(&mut self, a: &Trader, b: &Trader, size_q: i128, exec_price: u64, extra: &[Pubkey]) -> Result<(), String> {
        let (a_id, _, a_epoch) = self.identity(a.portfolio);
        let (b_id, _, b_epoch) = self.identity(b.portfolio);
        let market_id =
            state::read_market_trade_preflight(&self.svm.get_account(&self.market).unwrap().data, 0).unwrap().3;
        let (ka, kb) = (a.kp.insecure_clone(), b.kp.insecure_clone());
        let market = self.market;
        let mut accounts = vec![
            AccountMeta::new(ka.pubkey(), true),
            AccountMeta::new(kb.pubkey(), true),
            AccountMeta::new(market, false),
            AccountMeta::new(a.portfolio, false),
            AccountMeta::new(b.portfolio, false),
        ];
        accounts.extend(extra.iter().map(|x| AccountMeta::new_readonly(*x, false)));
        self.send(
            ProgInstruction::TradeNoCpi {
                account_a_portfolio_id: a_id,
                account_a_position_epoch: a_epoch,
                account_b_portfolio_id: b_id,
                account_b_position_epoch: b_epoch,
                asset_index: 0,
                market_id,
                size_q,
                exec_price,
                fee_bps: 35,
                backing_fee_cap_bps: 10_000,
            },
            accounts,
            &[&ka, &kb],
        )
    }

    /// Write the PumpSwap pool's unclaimed protocol / creator fee fields (u64 @271 / @279).
    fn set_pump_fees(&mut self, p: &Pool, protocol: u64, creator: u64) {
        let mut acc = self.svm.get_account(&p.pool).unwrap();
        acc.data[ds::PUMPSWAP_OFF_PROTOCOL_FEES..ds::PUMPSWAP_OFF_PROTOCOL_FEES + 8].copy_from_slice(&protocol.to_le_bytes());
        acc.data[ds::PUMPSWAP_OFF_CREATOR_FEES..ds::PUMPSWAP_OFF_CREATOR_FEES + 8].copy_from_slice(&creator.to_le_bytes());
        self.svm.set_account(p.pool, acc).unwrap();
    }
}

/// Pinned scenario of `kind` on the given params, spot == P_last.
fn pinned_with(params: Params, kind: Kind, label: &str) -> Pin {
    let s = scn_p(params, kind, 1, true, label);
    let lp = lp_of(&s);
    let pool = s.pool;
    let p_last = s.env.eff_price();
    assert_eq!(p_last % 200, 0, "setup: P_last divisible by 200");
    Pin { s, lp, pool, p_last }
}

// a ---------------------------------------------------------------------------------------------
#[test]
fn lt1_nocpi_b_leg_favourable_close_104() {
    println!("LT1 .so under test: {}", program_path().display());
    let mut c = pinned("lt1-a");
    // Growth opens need the bound vault LP as counterparty (Custom 95 on a plain NoCpi open), so both
    // legs are opened against the LP in band WITH the proof; the NoCpi fill below only REDUCES both.
    let (a, q) = c.open(2 * OPEN_USD, true);
    let (b, qb) = c.open(2 * OPEN_USD, false);
    assert_eq!(qb, -q);
    let p = c.p_last;
    let proof = c.proof();
    // pool spot +2%, no keeper push. A sells q at P_last (< spot: ADVERSE for A, allowed);
    // B buys q back at P_last (< spot: FAVOURABLE for the short B) -> only the b-leg check can refuse.
    c.s.tick();
    c.s.env.set_spot(&c.pool, pct(p, 102));
    let px = c.s.env.eff_price();
    assert_eq!(px, p, "setup: P_last has not moved");
    let r = c.s.env.nocpi_with_tail(&a, &b, -q, px, &[]);
    expect_refused(&c.s.env, &r, C150, &b, -q, "NoCpi A sells / B's short closes, no proof");
    let r = c.s.env.nocpi_with_tail(&a, &b, -q, px, &proof);
    expect_refused(&c.s.env, &r, C104, &b, -q, "NoCpi A sells (adverse) / B's short closes (favourable), proof");
    assert_eq!(c.s.env.position(a.portfolio), q, "A untouched too");
    // control: spot back at P_last (nothing favourable) -> the very same NoCpi fill goes through
    c.s.tick();
    c.s.env.set_spot(&c.pool, p);
    let px = c.s.env.eff_price();
    let r = c.s.env.nocpi_with_tail(&a, &b, -q, px, &proof);
    println!("GATE_OUT [NoCpi control, spot == P_last] result={}", err_string(&r));
    assert!(r.is_ok(), "control: the same NoCpi close with spot == P_last must fill: {}", err_string(&r));
    assert_eq!(c.s.env.position(a.portfolio), 0);
    assert_eq!(c.s.env.position(b.portfolio), 0);
}

// c ---------------------------------------------------------------------------------------------
/// Set a PumpSwap range ~[lo, hi]: vault spot = hi, unclaimed creator fees sized so vault - fees ~ lo.
/// Returns the estimated lo.
fn set_range(c: &mut Pin, lo: u64, hi: u64) -> u64 {
    c.s.env.set_spot(&c.pool, hi);
    let vault = c.s.env.tok(c.pool.quote_vault);
    let fees = (vault as u128 * (hi - lo) as u128 / hi as u128) as u64;
    c.s.env.set_pump_fees(&c.pool, 0, fees);
    (hi as u128 * (vault - fees) as u128 / vault as u128) as u64
}

#[test]
fn lt1_mid_range_favourable_104() {
    println!("LT1 .so under test: {}", program_path().display());
    let mut c = pinned_with(growth_params(), Kind::PumpWsol, "lt1-c");
    let (t, q) = c.open(2 * OPEN_USD, true);
    let p = c.p_last;
    // range ~[0.992 P, 0.9975 P]: width 55 bps, midpoint 0.99475 P = 52.5 bps below P_last (> g = 30 bps)
    c.s.tick();
    let lo_est = set_range(&mut c, p * 992 / 1000, p * 9975 / 10000);
    let hi = p * 9975 / 10000;
    println!("LT1-C range ~[{lo_est}, {hi}] mid={} P_last={p} band_lo={}", (lo_est + hi) / 2, p * 997 / 1000);
    assert!((lo_est + hi) / 2 < p * 997 / 1000, "setup: midpoint more than g below P_last");
    assert!((hi - lo_est) * 10_000 <= 2 * p * 30, "setup: width <= 2g");
    let proof = c.proof();
    let r = c.reduce_now(&t, -q, &[]);
    expect_refused(&c.s.env, &r, C150, &t, q, "mid-range, long close, no proof");
    let r = c.reduce_now(&t, -q, &proof);
    expect_refused(&c.s.env, &r, C104, &t, q, "range [0.992P,0.9975P], mid > g below P_last, long close with proof");
    // control: fees claimed -> the point spot 0.9975 P is inside the band -> the same close fills
    c.s.env.set_pump_fees(&c.pool, 0, 0);
    let r = c.reduce_now(&t, -q, &proof);
    expect_fills(&c.s.env, &r, &t, q, -q, "control: fees claimed (range == point inside band), long close");
}

#[test]
fn lt1_no_hold_when_mark_inside_range() {
    println!("LT1 .so under test: {}", program_path().display());
    let mut c = pinned_with(growth_params(), Kind::PumpWsol, "lt1-nohold");
    let (t, q) = c.open(2 * OPEN_USD, true);
    let p = c.p_last;
    // vault spot P, unclaimed creator fees 0.55% of the vault: range ~[0.9945 P, P], width 55 bps <= 2g
    // (g = 30 bps). The mark P sits at the top of the range, so the rule must not hold: the midpoint
    // 0.99725 P is within g of P. (Recomputed for g = 30 bps (#840 round 2); the 50 bps version of this
    // test used [0.9945 P, 0.999 P], whose midpoint 0.99675 P is 0.25 bps past the 30 bps band.)
    let hi = p;
    let lo_est = set_range(&mut c, p * 9945 / 10_000, hi);
    println!("LT1-NOHOLD range ~[{lo_est}, {hi}] P_last={p} band_lo={}", p * 997 / 1000);
    assert!(lo_est < p * 997 / 1000 && hi >= p * 997 / 1000, "setup: lo just outside, hi inside the band");
    assert!(hi >= p && (lo_est + hi) * 10_000 >= 2 * p * 9_970, "setup: the mark is in the range and the midpoint is within g of it");
    // keeper keeps pushing P every slot (mode 2), cranking everyone
    for _ in 0..3 {
        c.s.tick();
        assert_eq!(c.s.env.eff_price(), p, "setup: the keeper mark stays at P");
    }
    let proof = c.proof();
    let r = c.reduce_now(&t, -q, &proof);
    expect_fills(&c.s.env, &r, &t, q, -q, "mark inside range [0.9945P,P], long close, first attempt fills");
}

#[test]
fn lt1_mid_width_open_then_exit_judged_at_mid() {
    println!("LT1 .so under test: {}", program_path().display());
    let mut c = pinned_with(growth_params(), Kind::PumpWsol, "lt1-midwidth");
    let p = c.p_last;
    let t = c.s.trader();
    let q = open_q(&c.s.env, 2 * OPEN_USD);
    // open on a 50 bps wide range around P: ~[0.9975 P, 1.0025 P] (the open gate admits widths <= 2g =
    // 60 bps at g = 30; the 80 bps range of the 50 bps-band version of this test is now refused 163)
    c.s.tick();
    let lo_est = set_range(&mut c, p * 9975 / 10000, p * 10025 / 10000);
    println!("LT1-MIDWIDTH open range ~[{lo_est}, {}] P_last={p}", p * 10025 / 10000);
    let proof = c.proof();
    let lp = lp_of(&c.s);
    let r = c.s.env.trade_with_tail(&t, &lp, q, &proof);
    assert!(r.is_ok(), "setup: the open on a 50 bps wide range must be admitted: {}", err_string(&r));
    assert_eq!(c.s.env.position(t.portfolio), q);
    // spot moves: range ~[0.9935 P, 0.9985 P] (50 bps <= 2g), midpoint 0.996 P = 40 bps below P_last > g;
    // its top 0.9985 P is inside the band, so judging the closer-friendly end (the wide rule) would fill
    c.s.tick();
    c.s.env.set_pump_fees(&c.pool, 0, 0);
    let hi = p * 9985 / 10000;
    let lo_est = set_range(&mut c, p * 9935 / 10000, hi);
    println!("LT1-MIDWIDTH exit range ~[{lo_est}, {hi}] mid={} P_last={p}", (lo_est + hi) / 2);
    assert_eq!(c.s.env.eff_price(), p, "setup: P_last has not moved");
    assert!((lo_est + hi) / 2 < p * 997 / 1000 && hi >= p * 997 / 1000, "setup: midpoint past g, top inside the band");
    let r = c.reduce_now(&t, -q, &proof);
    expect_refused(&c.s.env, &r, C104, &t, q, "long close, range [0.9935P,0.9985P] judged at its midpoint 0.996P");
}

#[test]
fn lt1_batch_leg_favourable_close_104() {
    println!("LT1 .so under test: {}", program_path().display());
    let mut c = pinned("lt1-batch");
    // math-C-7 (#854): the batch route needs the P2 fee-request channel off to be reachable.
    c.s.env.set_fee_request_channel_off();
    let (t, q) = c.open(2 * OPEN_USD, true);
    let p = c.p_last;
    let proof = c.proof();
    let lp = lp_of(&c.s);
    c.s.tick();
    c.s.env.set_spot(&c.pool, pct(p, 98));
    assert_eq!(c.s.env.eff_price(), p, "setup: P_last has not moved");
    let r = c.s.env.batch_with_tail(&t, &lp, -q, 35, &[]);
    expect_refused(&c.s.env, &r, C150, &t, q, "batch leg closes a long, spot -2%, no proof");
    let r = c.s.env.batch_with_tail(&t, &lp, -q, 35, &proof);
    expect_refused(&c.s.env, &r, C104, &t, q, "batch leg closes a long, spot -2%, proof");
}

impl Env {
    /// math-C-7 (#854): BatchTradeCpi refuses (99) a leg whose asset offers the P2 fee-request channel
    /// (ext mode V1 and `max_requested_fee_bps != 0`, on by default after the creator bind). The LT-1
    /// batch test needs the batch route to reach the exit gate, so it turns the channel off with tag 93
    /// (every stored limit kept, only `max_requested_fee_bps = 0`), as tests/jobgate_open_gate.rs does.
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

// d ---------------------------------------------------------------------------------------------
#[test]
fn lt1_wide_range_fallback_documented() {
    println!("LT1 .so under test: {}", program_path().display());
    let mut c = pinned_with(growth_params(), Kind::PumpWsol, "lt1-d");
    let (t, q) = c.open(2 * OPEN_USD, true);
    let opener = c.s.trader();
    let qo = open_q(&c.s.env, OPEN_USD);
    let p = c.p_last;
    // unclaimed creator fees = 3% of the quote vault, vault spot = P_last: range ~[0.97 P, P] (300 bps wide)
    c.s.tick();
    c.s.env.set_spot(&c.pool, p);
    let vault = c.s.env.tok(c.pool.quote_vault);
    c.s.env.set_pump_fees(&c.pool, 0, vault * 3 / 100);
    let proof = c.proof();
    // an OPEN on this range is refused by the gate (lo is far outside the band)
    let r = c.reduce_now(&opener, qo, &proof);
    println!("LT1-D open on the wide range: {}", code_of(&r).map(|x| format!("Custom({x})")).unwrap_or_else(|| err_string(&r)));
    assert!(
        matches!(code_of(&r), Some(162) | Some(163)),
        "open on a wide (300 bps) range must be refused 163/162, got {}",
        err_string(&r)
    );
    assert_eq!(c.s.env.position(opener.portfolio), 0, "a refused open changes nothing");
    // DOCUMENTED RESIDUAL: the long close judges a wide range at the closer-friendly end (hi = P,
    // not below the band) -> it FILLS even though lo is 3% below P_last.
    let r = c.reduce_now(&t, -q, &proof);
    expect_fills(&c.s.env, &r, &t, q, -q, "wide range (unclaimed fees 3%), long close fills (documented residual)");
}

// e ---------------------------------------------------------------------------------------------
#[test]
fn lt1_band_pinned_rebalance_reduce_bound() {
    println!("LT1 .so under test: {}", program_path().display());
    let params = Params { band: Some(100), ..growth_params() };
    let mut c = pinned_with(params, Kind::RaydiumColl, "lt1-e");
    let (t, q) = c.open(2 * OPEN_USD, true);
    let p = c.p_last;
    let low = pct(p, 98);
    let proof = c.proof();
    let rq = (q / 4) as u128;
    // spot -2%, no keeper push: a long reduce at P_last is favourable vs spot
    c.s.tick();
    c.s.env.set_spot(&c.pool, low);
    let r = c.s.env.rebalance_with_tail(&t, rq, &proof);
    expect_refused(&c.s.env, &r, C104, &t, q, "band market, tag 44 long reduce, spot -2%, proof tail");
    c.s.tick();
    c.s.env.set_spot(&c.pool, low);
    let r = c.s.env.rebalance_with_tail(&t, rq, &[]);
    expect_refused(&c.s.env, &r, C150, &t, q, "band market, tag 44 long reduce, no tail");
    // control: adverse (spot +2%) passes LT-1; engine #431 S1(a) refuses the solvent partial (22), the
    // full close (drains the whole opposite OI) fills.
    c.s.tick();
    c.s.env.set_spot(&c.pool, pct(p, 102));
    let r = c.s.env.rebalance_with_tail(&t, rq, &proof);
    expect_refused(&c.s.env, &r, C22, &t, q, "band market, tag 44 adverse partial: past LT-1, S1(a) refuses");
    c.s.tick();
    c.s.env.set_spot(&c.pool, pct(p, 102));
    let r = c.s.env.rebalance_with_tail(&t, q as u128, &proof);
    println!("GATE_OUT [band tag 44 adverse full] result={}", err_string(&r));
    assert!(r.is_ok(), "adverse full tag 44 reduce on the band market must fill: {}", err_string(&r));
    assert_eq!(c.s.env.position(t.portfolio), 0, "band tag 44 adverse full reduce closed the position");
}

// =====================================================================================================
// RC27-1 / RC27-4 (rc-longtail-fb findings 1 and 4)
// =====================================================================================================
impl Env {
    /// D8 HELD PushAuthMark (tag 63, 36 B = the 35-byte mark-only body + held flag 1): the keeper's
    /// heartbeat while it withholds a fresh mark (source frozen, breaker hold, LT-2 withhold).
    fn push_held(&mut self, mark: u64) -> Result<(), String> {
        let admin = self.admin.insecure_clone();
        let seq = self.oracle_seq() + 1;
        self.send(
            ProgInstruction::PushAuthMarkFlagged {
                asset_index: 0,
                market_id: 1,
                now_slot: self.slot,
                mark_e6: mark,
                observation_sequence: seq,
                depth: None,
                held: true,
            },
            vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(self.market, false)],
            &[&admin],
        )
    }

    fn profile0(&self) -> state::AssetOracleProfileV16 {
        state::read_asset_oracle_profile(&self.svm.get_account(&self.market).unwrap().data, 0).unwrap()
    }
}

/// RC27-1: a LIVE keeper that only sends HELD pushes (one every 400 slots, < lapse/3 = 500) keeps
/// the LT-1 wait armed past 1,500 slots without a fresh mark: a favourable close after a -15% spot
/// shock is refused 104 (no booking at the stale mark). When the heartbeats stop too (dead keeper),
/// the wait lapses after 1,500 slots and the close fills (the escape valve).
#[test]
fn lt1_held_heartbeat_keeps_wait_armed() {
    println!("LT1 .so under test: {}", program_path().display());
    let mut c = pinned("lt1-hb");
    let (t, q) = c.open(2 * OPEN_USD, true);
    let p = c.p_last;
    let shock = pct(p, 85);
    let proof = c.proof();
    let lg0 = c.s.env.profile0().last_good_oracle_slot;
    let mut held_pushes = 0;
    for i in 0..1_600u64 {
        c.s.env.next_slot();
        if i % 400 == 0 {
            let m = c.s.env.eff_price();
            c.s.env.push_held(m).expect("held heartbeat push");
            held_pushes += 1;
        }
        for k in [c.lp.portfolio, t.portfolio] {
            let _ = c.s.env.crank(k);
        }
    }
    let now = c.s.env.slot;
    let prof = c.s.env.profile0();
    println!(
        "LT1 heartbeat: slot {now}, last_good_oracle_slot {lg0} -> {}, held pushes {held_pushes}",
        prof.last_good_oracle_slot
    );
    assert!(now - prof.last_good_oracle_slot > 1_500, "setup: no fresh (un-held) mark for > 1,500 slots");
    assert_eq!(c.s.env.eff_price(), p, "setup: the held pushes kept the mark at P_last");
    c.s.env.set_spot(&c.pool, shock);
    let lp = lp_of(&c.s);
    let r = c.s.env.trade_with_tail(&t, &lp, -(q / 2), &proof);
    expect_refused(&c.s.env, &r, C104, &t, q, "live keeper, held heartbeats only, spot -15%: wait holds");
    // The keeper dies (no push at all) for > 1,500 slots: the wait lapses.
    for _ in 0..1_600u64 {
        c.s.env.next_slot();
        for k in [c.lp.portfolio, t.portfolio] {
            let _ = c.s.env.crank(k);
        }
    }
    c.s.env.set_spot(&c.pool, shock);
    let lp = lp_of(&c.s);
    let r = c.s.env.trade_with_tail(&t, &lp, -(q / 2), &proof);
    expect_fills(&c.s.env, &r, &t, q, -(q / 2), "dead keeper (no push > 1,500 slots): close fills");
}

/// RC27-1 boundary: the lapse counts from the LAST push of any kind. A held push 1,400 slots in
/// restarts the 1,500-slot window; 1,499 slots after it the wait still holds, 1,501 after it lapses.
#[test]
fn lt1_held_push_restarts_lapse_window() {
    println!("LT1 .so under test: {}", program_path().display());
    let mut c = pinned("lt1-hbw");
    let (t, q) = c.open(2 * OPEN_USD, true);
    let p = c.p_last;
    let low = pct(p, 98);
    let proof = c.proof();
    let crank2 = |c: &mut Pin, tp: Pubkey| {
        for k in [c.lp.portfolio, tp] {
            let _ = c.s.env.crank(k);
        }
    };
    for _ in 0..1_400u64 {
        c.s.env.next_slot();
        crank2(&mut c, t.portfolio);
    }
    let m = c.s.env.eff_price();
    c.s.env.push_held(m).expect("held push");
    let held_at = c.s.env.slot;
    while c.s.env.slot < held_at + 1_499 {
        c.s.env.next_slot();
        crank2(&mut c, t.portfolio);
    }
    c.s.env.set_spot(&c.pool, low);
    let lp = lp_of(&c.s);
    let r = c.s.env.trade_with_tail(&t, &lp, -(q / 2), &proof);
    expect_refused(&c.s.env, &r, C104, &t, q, "1,499 slots after a held push: wait holds");
    while c.s.env.slot < held_at + 1_501 {
        c.s.env.next_slot();
        crank2(&mut c, t.portfolio);
    }
    c.s.env.set_spot(&c.pool, low);
    let lp = lp_of(&c.s);
    let r = c.s.env.trade_with_tail(&t, &lp, -(q / 2), &proof);
    expect_fills(&c.s.env, &r, &t, q, -(q / 2), "1,501 slots after the last held push: wait lapsed");
}

/// RC27-1 rollback safety: the liveness bytes are set only by a HELD push and cleared by the next
/// unheld one, so a market the keeper pushes normally carries zero there (what a pre-#841 binary
/// requires).
#[test]
fn lt1_exit_live_bytes_cleared_by_unheld_push() {
    println!("LT1 .so under test: {}", program_path().display());
    let mut c = pinned("lt1-hbz");
    assert_eq!(c.s.env.profile0().exit_live_slot(), 0, "setup: unheld pushes only so far");
    c.s.env.next_slot();
    let m = c.s.env.eff_price();
    c.s.env.push_held(m).expect("held push");
    let held_at = c.s.env.slot;
    assert_eq!(c.s.env.profile0().exit_live_slot(), held_at, "a held push stamps its slot");
    c.s.tick(); // unheld mode-2 push
    let p = c.s.env.profile0();
    assert_eq!(p.exit_live_slot(), 0, "the next unheld push clears the held stamp");
    assert_eq!(p.last_good_oracle_slot, c.s.env.slot, "and stamps last_good_oracle_slot");
}


// =====================================================================================================
// RC29-1 (rc-longtail-fc finding 1): HELD pushes feed no volatility sample
// =====================================================================================================
impl Env {
    /// STATE POKE (setup only): the asset-0 growth variance (bytes 0..4 of the growth record).
    fn poke_vol_var(&mut self, var_x100: u32) {
        let mut acct = self.svm.get_account(&self.market).unwrap();
        let r = state::asset_growth_range(&acct.data, 0).unwrap();
        acct.data[r.start..r.start + 4].copy_from_slice(&var_x100.to_le_bytes());
        self.svm.set_account(self.market, acct).unwrap();
    }
}

/// (variance, has data, λ fallback cap bps, L_vol-free σ_72h bps) of asset 0.
fn vol_view(env: &Env) -> (u32, bool, u32, u64) {
    use percolator_prog::{growth_v19 as gv, lev_guard_v22 as lg};
    let g = growth_rec(env).expect("growth record");
    let var = if g.vol_has_data() { g.vol_var_x100() } else { gv::VOL_VAR_SEED_X100 };
    let s = gv::sigma_h_bps(var, lg::LAMBDA_VOL_HORIZON_SLOTS);
    (g.vol_var_x100(), g.vol_has_data(), lg::lambda_fallback_bps(10_000, s), s)
}

/// Runs a pinned market to a hot variance, then `withhold` slots with (or without) a HELD heartbeat
/// every 400 slots at the unchanged mark, then one unheld push. Returns (before, after the withhold,
/// after the resume push).
fn rc29_withhold(label: &str, heartbeats: bool, withhold: u64) -> [(u32, bool, u32, u64); 3] {
    use percolator_prog::lev_guard_v22 as lg;
    let mut c = pinned(label);
    // σ_72h ≈ 9,500 bps (λ_vol ≈ 0.5): a volatile stretch just before the keeper starts withholding.
    let hot = (9_500u64 * 9_500 * 100 / lg::LAMBDA_VOL_HORIZON_SLOTS) as u32;
    c.s.env.poke_vol_var(hot);
    let before = vol_view(&c.s.env);
    let start = c.s.env.slot;
    let m = c.s.env.eff_price();
    let mut held = 0u64;
    while c.s.env.slot + 400 <= start + withhold {
        c.s.env.slot += 399;
        c.s.env.next_slot();
        if heartbeats {
            c.s.env.push_held(m).expect("held heartbeat push");
            held += 1;
        }
    }
    let after = vol_view(&c.s.env);
    c.s.tick(); // the keeper resumes: one unheld mode-2 push
    let resumed = vol_view(&c.s.env);
    println!("RC29-1 [{label}] heartbeats {held}: before {before:?} after-withhold {after:?} resumed {resumed:?}");
    [before, after, resumed]
}

/// RC29-1: a 2 h withhold (18,000 slots, 45 HELD heartbeats at the unchanged mark) leaves the
/// variance and the λ fallback cap where they were before the withhold, and the resume push leaves
/// them exactly where a dead-keeper gap of the same length (no heartbeat) leaves them.
#[test]
fn rc29_held_heartbeats_feed_no_vol_sample() {
    println!("RC29-1 .so under test: {}", program_path().display());
    let [b, a, r] = rc29_withhold("rc29-vol-hb", true, 18_000);
    assert!(b.1 && b.2 < 10_000, "setup: hot variance with data, λ cap below 1x: {b:?}");
    assert_eq!(a, b, "2 h of HELD heartbeats: variance and λ cap unchanged");
    let [b0, a0, r0] = rc29_withhold("rc29-vol-dead", false, 18_000);
    assert_eq!((b0, a0), (b, b), "control: same start, a silent gap changes nothing");
    assert_eq!(r, r0, "resume after heartbeats == resume after a silent gap of the same length");
}

/// RC29-6 (rc-longtail-fc finding 7): the lapse boundary is strict. Exactly 1,500 slots after the
/// last push (held, then unheld) the wait still holds (104); at +1,501 it lapses and the close fills.
#[test]
fn rc29_lt1_lapse_boundary_exactly_1500() {
    println!("LT1 .so under test: {}", program_path().display());
    for held in [true, false] {
        let mut c = pinned(if held { "rc29-b1500-held" } else { "rc29-b1500-unheld" });
        let (t, q) = c.open(2 * OPEN_USD, true);
        let p = c.p_last;
        let low = pct(p, 98);
        let proof = c.proof();
        c.s.env.next_slot();
        let m = c.s.env.eff_price();
        if held {
            c.s.env.push_held(m).expect("held push");
        } else {
            let pool = c.pool;
            c.s.env.push_dex(&pool).expect("unheld push");
        }
        let at = c.s.env.slot;
        while c.s.env.slot < at + 1_500 {
            c.s.env.next_slot();
            for k in [c.lp.portfolio, t.portfolio] {
                let _ = c.s.env.crank(k);
            }
        }
        c.s.env.set_spot(&c.pool, low);
        let lp = lp_of(&c.s);
        let r = c.s.env.trade_with_tail(&t, &lp, -(q / 2), &proof);
        expect_refused(&c.s.env, &r, C104, &t, q, "exactly +1,500 slots after the last push: wait holds");
        c.s.env.next_slot();
        for k in [c.lp.portfolio, t.portfolio] {
            let _ = c.s.env.crank(k);
        }
        c.s.env.set_spot(&c.pool, low);
        let lp = lp_of(&c.s);
        let r = c.s.env.trade_with_tail(&t, &lp, -(q / 2), &proof);
        expect_fills(&c.s.env, &r, &t, q, -(q / 2), "+1,501 slots after the last push: wait lapsed");
    }
}

// =====================================================================================================
// RC27-3 (Khubair 13 Dec 2026: exclude the shared Earn vault on long-tail markets, S8). On a DEX-pinned
// asset the LP vault takes no outside money: tags 75 / 112 mint shares only to the vault's sole holder
// (the bound vault LP's junior owner, holding every share above the 1,000 dead-share floor), anyone
// else gets LpVaultPaused (32); tag 108 (bonds) is refused; tag 123 refuses to pin an asset whose vault
// already holds outside money (DepthSourceInvalid, 129). Exits are never gated.
// =====================================================================================================
impl Env {
    /// A Depositor whose signer is `kp` (e.g. the admin, who is the bound vault LP's junior owner here).
    fn depositor_for(&mut self, kp: &Keypair) -> Depositor {
        let kp = kp.insecure_clone();
        let source = self.token_account(self.mint, kp.pubkey(), 1_000_000_000_000);
        let lp_ata = self.token_account(self.lp_mint, kp.pubkey(), 0);
        let dest = self.token_account(self.mint, kp.pubkey(), 0);
        let (redemption, _) = derive_lp_redemption(&self.pid, &self.registry, &kp.pubkey());
        Depositor { kp, source, lp_ata, dest, redemption }
    }

    /// tag 123 op 1 exactly as `pin`, plus `extra` accounts at the end (the holder proof).
    fn pin_with(&mut self, p: &Pool, extra: &[Pubkey]) -> Result<(), String> {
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
        for a in [
            state::derive_lp_vault_registry(&self.pid, &self.market).0,
            state::derive_vault_lp_state(&self.pid, &self.market).0,
            state::derive_bond_tranche(&self.pid, &self.market).0,
        ] {
            accounts.push(AccountMeta::new_readonly(a, false));
        }
        for a in extra {
            accounts.push(AccountMeta::new_readonly(*a, false));
        }
        self.send(ProgInstruction::SetDepthSource { op: 1, asset_index: 0, market_id: 1 }, accounts, &[&admin])
    }

    fn junior_owner(&self) -> Pubkey {
        Pubkey::new_from_array(self.vlp().junior_owner)
    }
}

const EARN: u64 = 1_000_000_000; // $1,000

/// RC27-3: on a pinned (long-tail) market an outsider cannot put Earn money into the bound vault, neither
/// as the first depositor of the empty vault nor next to the seeder; the seeder (junior owner) can seed,
/// top up and exit. RED on the pre-fix .so: the outsider's deposit fills (the shared vault S8 needs).
#[test]
fn rc27_3_pinned_vault_refuses_outside_earn_deposit() {
    println!("RC27-3 .so under test: {}", program_path().display());
    let mut c = pinned("rc27-3-out");
    let lp = Some(c.lp.portfolio);
    let admin = c.s.env.admin.insecure_clone();
    assert_eq!(c.s.env.junior_owner(), admin.pubkey(), "setup: the admin bound the vault LP (junior owner)");
    let outsider = c.s.env.new_depositor();
    let seeder = c.s.env.depositor_for(&admin);
    assert_eq!(c.s.env.registry_state().total_lp_shares_outstanding, 0, "setup: empty vault");
    let r = c.s.env.earn_deposit(&outsider, EARN, lp);
    err_has(&r, PercolatorError::LpVaultPaused);
    assert_eq!(c.s.env.lp_shares(&outsider), 0, "outsider: no shares");
    c.s.env.earn_deposit(&seeder, EARN, lp).expect("seeder (junior owner) seeds the pinned vault");
    let seeded = c.s.env.lp_shares(&seeder);
    assert!(seeded > 0);
    let r = c.s.env.earn_deposit(&outsider, EARN, lp);
    err_has(&r, PercolatorError::LpVaultPaused);
    assert_eq!(c.s.env.lp_shares(&outsider), 0, "outsider: still no shares");
    c.s.env.earn_deposit(&seeder, EARN, lp).expect("the sole holder tops up");
    assert!(c.s.env.lp_shares(&seeder) > seeded);
    // exits are never gated
    let all = c.s.env.lp_shares(&seeder);
    c.s.env.earn_request(&seeder, all);
    let paid = c.s.env.earn_execute(&seeder, lp).expect("the sole holder redeems");
    assert!(paid > 0, "redemption paid");
}

/// RC27-3 controls: an UNPINNED market's vault still takes several depositors (unchanged), and pinning
/// it while an outsider holds Earn shares is refused (129); once the outsider has redeemed, the pin needs
/// the seeder's LP token account as the sole-holder proof and then lands. RED on the pre-fix .so: the
/// pin of the shared vault lands.
#[test]
fn rc27_3_pin_refused_while_vault_is_shared() {
    println!("RC27-3 .so under test: {}", program_path().display());
    let mut s = scn(Kind::RaydiumColl, 1, false, "rc27-3-pin");
    let lp = Some(s.lp.portfolio);
    let admin = s.env.admin.insecure_clone();
    let outsider = s.env.new_depositor();
    let seeder = s.env.depositor_for(&admin);
    s.env.earn_deposit(&seeder, EARN, lp).expect("unpinned: seeder deposits");
    s.env.earn_deposit(&outsider, EARN, lp).expect("unpinned: an outsider deposits too (unchanged)");
    s.env.poke_pin_fee_floor();
    let p = s.pool;
    let (seeder_ata, outsider_ata) = (seeder.lp_ata, outsider.lp_ata);
    for proof in [vec![], vec![seeder_ata], vec![outsider_ata], vec![seeder_ata, outsider_ata]] {
        let r = s.env.pin_with(&p, &proof);
        err_has(&r, PercolatorError::DepthSourceInvalid);
        assert!(s.env.record().map_or(true, |r| !r.is_active()), "no pin while the vault is shared");
    }
    let o = s.env.lp_shares(&outsider);
    s.env.earn_request(&outsider, o);
    s.env.earn_execute(&outsider, lp).expect("the outsider leaves (exits are never gated)");
    assert_eq!(s.env.lp_shares(&outsider), 0);
    s.env.next_slot();
    let r = s.env.pin_with(&p, &[]);
    err_has(&r, PercolatorError::DepthSourceInvalid);
    s.env.next_slot();
    s.env.pin_with(&p, &[seeder_ata]).expect("sole holder proven: the pin lands");
    assert!(s.env.record().unwrap().is_active());
}

// =====================================================================================================
// f2 item 2 (rc-longtail-f2 LOW): RC29-1 skips the vol sample only for a HELD push that leaves the mark
// unchanged (the heartbeat). A HELD push that MOVES the mark (a breaker edge) is sampled exactly like an
// unheld push of the same move. RED on the pre-fix .so: the HELD move leaves the variance unchanged.
// =====================================================================================================
#[test]
fn f2_held_breaker_edge_move_is_sampled() {
    println!("f2-2 .so under test: {}", program_path().display());
    use percolator_prog::lev_guard_v22 as lg;
    let hot = (9_500u64 * 9_500 * 100 / lg::LAMBDA_VOL_HORIZON_SLOTS) as u32;
    let run = |held: bool| {
        let mut c = pinned(if held { "f2-2-held" } else { "f2-2-unheld" });
        c.s.env.poke_vol_var(hot);
        let before = vol_view(&c.s.env);
        let m = c.s.env.eff_price();
        let edge = m + m / 100; // +1 %: the breaker-edge mark
        for _ in 0..40 {
            c.s.env.next_slot();
        }
        if held {
            c.s.env.push_held(edge).expect("HELD push that moves the mark");
        } else {
            let pool = c.pool;
            c.s.env.push_dex_at(&pool, edge).expect("unheld push of the same move");
        }
        assert_eq!(c.s.env.profile0().oracle_target_price_e6, edge, "the push moved the mark");
        let after = vol_view(&c.s.env);
        println!("f2-2 held={held} before {before:?} after {after:?}");
        (before, after)
    };
    let (b_h, a_h) = run(true);
    let (b_u, a_u) = run(false);
    assert_eq!(b_h, b_u, "setup: same start");
    assert_ne!(a_u.0, b_u.0, "control: an unheld +1 % push is sampled");
    assert_eq!(a_h.0, a_u.0, "a HELD +1 % push is sampled like the unheld one (same variance)");
}

// =====================================================================================================
// f2 item 3 (rc-longtail-f2 LOW): the LT-1 lag clause reads the target the NEXT crank commits, so a
// keeper push that has not been cranked yet already holds a favourable close (104) even with the pinned
// spot still inside the 30 bps band. RED on the pre-fix .so: the close fills at the stale P_last.
// =====================================================================================================
#[test]
fn f2_lt1_lag_clause_reads_pushed_uncranked_target() {
    println!("f2-3 .so under test: {}", program_path().display());
    let mut c = pinned("f2-3");
    let (t, q) = c.open(OPEN_USD, true);
    let p = c.p_last_now();
    let target = pct(p, 95);
    let proof = c.proof();
    c.s.env.next_slot();
    let pool = c.pool;
    c.s.env.set_spot(&pool, p); // the pinned spot stays at the old P_last (inside the band)
    c.s.env.push_dex_at(&pool, target).expect("keeper pushes -5 %, no crank yet");
    assert_eq!(c.s.env.eff_price(), p, "setup: not cranked, P_last unchanged");
    println!("f2-3 P_last={p} pushed={target}");
    let r = c.reduce_now(&t, -q, &proof);
    expect_refused(&c.s.env, &r, C104, &t, q, "long close after an uncranked -5 % push (spot in band)");
    c.s.catch_up(target);
    let r = c.reduce_now(&t, -q, &proof);
    expect_fills(&c.s.env, &r, &t, q, -q, "long close once the mark has caught up");
}

impl Env {
    /// Tag 112 RescueDeposit (tranche 0) by `d`, bound tail [11] vault_lp_state, [12] vault LP.
    fn rescue_deposit(&mut self, d: &Depositor, amount: u64, lp: Pubkey) -> Result<(), String> {
        let mut accts = self.deposit_accounts(d, Some(lp));
        accts.truncate(13);
        let kp = d.kp.insecure_clone();
        self.send(ProgInstruction::RescueDeposit { tranche: 0, amount, min_shares: 1 }, accts, &[&kp])
    }
}

/// RC27-3, tag 112: on a pinned asset's vault the rescue (it mints shares too) is refused to anyone but
/// the sole holder with LpVaultPaused (32), before any other rescue check. The seeder's own rescue passes
/// the RC27-3 gate and meets the existing "not impaired" refusal (RescueRefused). RED on the pre-fix .so:
/// the outsider gets RescueRefused, not 32 (the gate is absent). Scope: the vault here is not impaired,
/// so this pins the gate's predicate and order, not an end-to-end impaired rescue.
#[test]
fn rc27_3_pinned_vault_rescue_gated() {
    println!("RC27-3 .so under test: {}", program_path().display());
    let mut c = pinned("rc27-3-rescue");
    let lp = c.lp.portfolio;
    let admin = c.s.env.admin.insecure_clone();
    let seeder = c.s.env.depositor_for(&admin);
    c.s.env.earn_deposit(&seeder, EARN, Some(lp)).expect("seeder seeds the pinned vault");
    let outsider = c.s.env.new_depositor();
    let r = c.s.env.rescue_deposit(&outsider, EARN, lp);
    println!("RC27-3 rescue outsider -> {r:?}");
    err_has(&r, PercolatorError::LpVaultPaused);
    let r = c.s.env.rescue_deposit(&seeder, EARN, lp);
    println!("RC27-3 rescue seeder -> {r:?}");
    err_has(&r, PercolatorError::RescueRefused);
}

// =====================================================================================================
// f2 note 6: the exit spot proof fails OPEN (the close proceeds at P_last, as before LT-1) when the pinned
// KEYS are right but their DATA gives no range (`read_spot_proof` -> `spot_proof_keys_only`). The causes:
//  (1) pool swaps disabled and (2) a zero pool reserve: `lt1_unusable_data_right_keys_close_allowed`;
//  (3) a WSOL-quoted pin whose Pyth SOL/USD is older than `SPOT_PYTH_MAX_AGE_SECS` (60 s): below;
//  (4) a range wider than 2g is judged at its closer-friendly end: `lt1_wide_range_fallback_documented`.
// Also no range (same path, not driven here): the pool account no longer parses as the pinned AMM, the
// live +2% depth is not computable, or the Pyth account is not FULL-verified / not the SOL/USD feed /
// conf wider than g/2. In every one of these states OPENS are refused (162), so the fail-open can only
// let an existing position leave at P_last; per event it is bounded by N_cap x the unseen move.
// Behaviour pin (no program change).
// =====================================================================================================
#[test]
fn f2_note6_spot_proof_fail_open_on_stale_pyth_wsol_pin() {
    println!("f2-6 .so under test: {}", program_path().display());
    let mut c = pinned_with(growth_params(), Kind::PumpWsol, "f2-6");
    let (t, q) = c.open(3 * OPEN_USD, true);
    let p = c.p_last;
    let low = pct(p, 98);
    let proof = c.proof();
    let now = |c: &Pin| c.s.env.svm.get_sysvar::<solana_sdk::clock::Clock>().unix_timestamp;
    // control: fresh Pyth, spot -2% -> the close waits (104)
    c.s.tick();
    c.s.env.set_spot(&c.pool, low);
    let ts = now(&c);
    c.s.env.set_pyth_at(pk(PYTH_PINNED), feed_id(), ts);
    let r = c.reduce_now(&t, -(q / 3), &proof);
    expect_refused(&c.s.env, &r, C104, &t, q, "control: fresh Pyth, spot -2%");
    // (3) Pyth 61 s old, right keys: no range -> an OPEN is refused 162 ...
    c.s.env.set_pyth_at(pk(PYTH_PINNED), feed_id(), ts - 61);
    let t2 = c.s.trader();
    c.s.env.set_spot(&c.pool, low);
    c.s.env.set_pyth_at(pk(PYTH_PINNED), feed_id(), now(&c) - 61);
    let lp = lp_of(&c.s);
    let r = c.s.env.trade_with_tail(&t2, &lp, q / 3, &proof);
    assert!(err_string(&r).contains(C_REFUSED_UNAVAILABLE), "stale Pyth: open refused 162, got {}", err_string(&r));
    // ... and the favourable close proceeds at P_last (fail-open, the stated residual)
    let r = c.reduce_now(&t, -(q / 3), &proof);
    expect_fills(&c.s.env, &r, &t, q, -(q / 3), "stale Pyth (61 s) + right keys: close proceeds");
}

/// RC27-3, tag 123 on an UNBOUND vault: no junior owner can prove sole holding, so a pin while the
/// vault has Earn shares above the floor is refused (129), with or without the depositor's LP token
/// account. RED on the pre-fix .so: the pin lands.
#[test]
fn rc27_3_pin_refused_on_unbound_vault_with_shares() {
    println!("RC27-3 .so under test: {}", program_path().display());
    let mut env = Env::new(growth_params());
    let admin = env.admin.insecure_clone();
    let a = admin.pubkey();
    env.set_program_data_authority(&a);
    env.set_ts(TS0);
    let p_last = env.eff_price();
    let pool = env.new_pool(Kind::RaydiumColl, 1, p_last);
    let d = env.new_depositor();
    env.earn_deposit(&d, EARN, None).expect("unbound vault: Earn deposit");
    assert!(env.lp_shares(&d) > 0);
    env.poke_pin_fee_floor();
    let ata = d.lp_ata;
    for proof in [vec![], vec![ata]] {
        let r = env.pin_with(&pool, &proof);
        err_has(&r, PercolatorError::DepthSourceInvalid);
        env.next_slot();
    }
}

// =====================================================================================================
// RC27-3 round f3 (council rc-longtail-f3 finding 1, attacker + risk veto): pin BEFORE bind. An empty,
// UNBOUND vault could be pinned (tag 123), any outsider could then make the first tag-75 deposit, and
// marketauth's tag-94 bind turned that money into the senior claim of a pinned asset's vault LP. Fix: an
// unbound vault has no sole holder, so tags 75 / 112 refuse every deposit on an unbound pinned vault, and
// tag 94 refuses (32) on a pinned asset while the vault has Earn shares above the floor.
// =====================================================================================================

/// Pinnable growth market with an empty, UNBOUND vault (the order the f3 seat PoCs used).
fn rc27_3_unbound_world() -> (Env, Pool) {
    let mut env = Env::new(growth_params());
    let admin = env.admin.insecure_clone();
    let a = admin.pubkey();
    env.set_program_data_authority(&a);
    env.set_ts(TS0);
    let p_last = env.eff_price();
    let pool = env.new_pool(Kind::RaydiumColl, 1, p_last);
    env.poke_pin_fee_floor();
    assert_eq!(env.registry_state().total_lp_shares_outstanding, 0, "setup: empty unbound vault");
    (env, pool)
}

/// The same market with the vault LP BOUND (tag 94), the bond tranche initialised (tag 107, before any
/// Earn deposit as M-2 requires) and the junior's $1,000 (tag 96), still unpinned and with no Earn
/// shares: the start where tags 108 can land.
fn rc27_3_bonds_world() -> (Env, Pool) {
    let (mut env, pool) = rc27_3_unbound_world();
    let lp = env.try_bind(2_000).expect("setup: bind");
    env.try_init_tranche().expect("setup: 107");
    let admin = env.admin.insecure_clone();
    env.junior_deposit_as(&admin, lp.portfolio, EARN).expect("setup: 96 junior $1k");
    (env, pool)
}

impl Env {
    /// Tag 94 (bind + auto-pin matcher) by the admin (marketauth), as `bind`, returning the refusal.
    fn try_bind(&mut self, floor_bps: u16) -> Result<Lp, String> {
        let admin = self.admin.insecure_clone();
        let m = self.matcher;
        let r = self.init_vault_lp_full(&admin, floor_bps, m, &[]);
        let a = admin.pubkey();
        self.set_program_data_authority(&a);
        r
    }

    fn vault_bound(&self) -> bool {
        state::registry_vault_lp_bound(&self.registry_state()).unwrap()
    }

    fn dex_pinned(&self) -> bool {
        growth_rec(self).is_some_and(|g| percolator_prog::growth_v19::depth_dex_pinned(g.depth_source))
    }

    /// Tag 123 op 0 (clear the pin; `[5]` the pinned pool's claim PDA).
    fn unpin(&mut self, p: &Pool) -> Result<(), String> {
        let admin = self.admin.insecure_clone();
        let program_data =
            Pubkey::find_program_address(&[self.pid.as_ref()], &solana_sdk::bpf_loader_upgradeable::ID).0;
        let claim = state::derive_pool_claim(&self.pid, &p.pool.to_bytes()).0;
        let accounts = vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new_readonly(program_data, false),
            AccountMeta::new(self.market, false),
            AccountMeta::new(self.pda(), false),
            AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
            AccountMeta::new(claim, false),
        ];
        self.send(ProgInstruction::SetDepthSource { op: 0, asset_index: 0, market_id: 1 }, accounts, &[&admin])
    }

    /// Tag 76 request (non-panicking `earn_request`).
    fn try_earn_request(&mut self, d: &Depositor, shares: u128) -> Result<(), String> {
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
    }

    /// SPL transfer of `amount` LP shares from `from` to `to`'s LP token account (the C9 residual: the
    /// program cannot see token transfers).
    fn transfer_lp(&mut self, from: &Depositor, to: &Depositor, amount: u64) -> Result<(), String> {
        let ix = spl_token::instruction::transfer(&spl_token::ID, &from.lp_ata, &to.lp_ata, &from.kp.pubkey(), &[], amount)
            .unwrap();
        self.svm.expire_blockhash();
        let tx = Transaction::new_signed_with_payer(
            &[ix],
            Some(&self.payer.pubkey()),
            &[&self.payer, &from.kp],
            self.svm.latest_blockhash(),
        );
        self.svm.send_transaction(tx).map(|_| ()).map_err(|e| format!("{e:?}"))
    }

    /// Tag 112 rescue by `d`; bound tail only when the vault LP is bound.
    fn try_rescue(&mut self, d: &Depositor, amount: u64) -> Result<(), String> {
        let tail = if self.vault_bound() { Some(Pubkey::new_from_array(self.vlp().lp_portfolio)) } else { None };
        let mut accts = self.deposit_accounts(d, tail);
        accts.truncate(13);
        let kp = d.kp.insecure_clone();
        self.send(ProgInstruction::RescueDeposit { tranche: 0, amount, min_shares: 1 }, accts, &[&kp])
    }

    fn bond_tranche_key(&self) -> Pubkey {
        state::derive_bond_tranche(&self.pid, &self.market).0
    }

    fn bond_shares_total(&self) -> u128 {
        match self.svm.get_account(&self.bond_tranche_key()) {
            Some(a) if !a.data.is_empty() && a.owner == self.pid => {
                let mut d = a.data.clone();
                let full = state::bond_tranche_account_len();
                if d.len() < full {
                    d.resize(full, 0);
                }
                state::read_bond_tranche(&d).unwrap().b_shares_total
            }
            _ => 0,
        }
    }

    /// Tag 107 by the admin (protocol dials as tests/v22_bonds.rs `init_bonds(800)`).
    fn try_init_tranche(&mut self) -> Result<(), String> {
        let tranche = self.bond_tranche_key();
        let ext = state::derive_vault_lp_ext(&self.pid, &self.market).0;
        let pd = Pubkey::find_program_address(&[self.pid.as_ref()], &solana_sdk::bpf_loader_upgradeable::ID).0;
        let admin = self.admin.insecure_clone();
        let payer = self.payer.pubkey();
        self.send(
            ProgInstruction::InitBondTranche { coupon_bps: 800, util_bonus_bps: 0, cooldown_slots: 9_000, cap_bps: 5_000 },
            vec![
                AccountMeta::new_readonly(admin.pubkey(), true),
                AccountMeta::new_readonly(self.market, false),
                AccountMeta::new(self.registry, false),
                AccountMeta::new_readonly(self.vault_lp, false),
                AccountMeta::new(ext, false),
                AccountMeta::new(tranche, false),
                AccountMeta::new(payer, true),
                AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
                AccountMeta::new_readonly(pd, false),
            ],
            &[&admin],
        )
    }

    /// Tag 107 (once, by the admin) then tag 108 by `d` (its own bond position PDA); bound vault only.
    fn try_bond(&mut self, d: &Depositor, amount: u64) -> Result<(), String> {
        if !self.vault_bound() {
            return Err("unbound: no tranche".into());
        }
        let tranche = self.bond_tranche_key();
        let ext = state::derive_vault_lp_ext(&self.pid, &self.market).0;
        if self.svm.get_account(&tranche).is_none_or(|a| a.data.is_empty()) {
            self.try_init_tranche()?;
        }
        let lp = Pubkey::new_from_array(self.vlp().lp_portfolio);
        let position = state::derive_bond_position(&self.pid, &self.market, &d.kp.pubkey()).0;
        let kp = d.kp.insecure_clone();
        self.send(
            ProgInstruction::BondDeposit { amount, min_shares: 1 },
            vec![
                AccountMeta::new(d.kp.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new_readonly(self.registry, false),
                AccountMeta::new(self.vault_lp, false),
                AccountMeta::new(lp, false),
                AccountMeta::new(self.ledger, false),
                AccountMeta::new(self.sibling, false),
                AccountMeta::new(tranche, false),
                AccountMeta::new(position, false),
                AccountMeta::new(d.source, false),
                AccountMeta::new(self.vault_token, false),
                AccountMeta::new_readonly(spl_token::ID, false),
                AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
                AccountMeta::new(ext, false),
                AccountMeta::new(state::derive_lev_guard(&self.pid, &self.market).0, false),
            ],
            &[&kp],
        )
    }
}

/// f3 finding 1, the seat PoC as a fail-first test: pin an empty UNBOUND vault, then an outsider tries
/// to be its first Earn depositor (refused 32), and so does marketauth before binding (an unbound vault
/// has no sole holder). Positive path: the pinned empty vault is still bound by marketauth (tag 94) and
/// seeded / topped up by the junior owner; outsiders stay refused. RED on 30542b14: the outsider's
/// deposit fills (999,999,000 shares) and the bind then makes it the senior claim.
#[test]
fn rc27_3_f3_pin_before_bind_outsider_refused() {
    println!("RC27-3 f3 .so under test: {}", program_path().display());
    let (mut env, pool) = rc27_3_unbound_world();
    let admin = env.admin.insecure_clone();
    env.pin_with(&pool, &[]).expect("step 1: pin of the empty unbound vault lands");
    assert!(env.dex_pinned(), "asset 0 is DEX-pinned");
    let outsider = env.new_depositor();
    let r = env.earn_deposit(&outsider, EARN, None);
    println!("RC27-3 f3 outsider first deposit on the pinned unbound vault -> {:?}", code_of(&r));
    err_has(&r, PercolatorError::LpVaultPaused);
    assert_eq!(env.lp_shares(&outsider), 0, "outsider: no shares");
    let seeder = env.depositor_for(&admin);
    let r = env.earn_deposit(&seeder, EARN, None);
    err_has(&r, PercolatorError::LpVaultPaused);
    let r = env.try_rescue(&outsider, EARN);
    println!("RC27-3 f3 outsider rescue on the pinned unbound vault -> {:?}", code_of(&r));
    assert!(r.is_err(), "no rescue shares on an unbound pinned vault");
    assert_eq!(env.registry_state().total_lp_shares_outstanding, 0, "still no shares");
    // positive: bind the pinned empty vault, the junior seeds and tops up, outsiders stay out
    let lp = env.try_bind(2_000).expect("tag 94 binds the pinned EMPTY vault");
    assert_eq!(env.junior_owner(), admin.pubkey());
    assert!(env.dex_pinned(), "still pinned after the bind");
    env.earn_deposit(&seeder, EARN, Some(lp.portfolio)).expect("the junior owner seeds the pinned bound vault");
    let s1 = env.lp_shares(&seeder);
    assert!(s1 > 0);
    env.earn_deposit(&seeder, EARN, Some(lp.portfolio)).expect("the sole holder tops up");
    assert!(env.lp_shares(&seeder) > s1);
    let r = env.earn_deposit(&outsider, EARN, Some(lp.portfolio));
    err_has(&r, PercolatorError::LpVaultPaused);
    assert_eq!(env.lp_shares(&outsider), 0, "no outside Earn money in the pinned bound vault");
    assert_eq!(
        env.registry_state().total_lp_shares_outstanding,
        env.lp_shares(&seeder) + percolator_prog::constants::LP_VAULT_MINIMUM_LIQUIDITY,
        "every share above the floor is the junior owner's"
    );
}

/// f3 finding 1, bind side on its own: tag 94 on a pinned asset whose UNBOUND vault already has Earn
/// shares is refused (32). The fixed program cannot reach that state (no pin of an unbound vault with
/// shares, no deposit into an unbound pinned vault), so it is built by a STATE POKE of the growth
/// record's pin bit after an unpinned outsider deposit (the depth_source bit only; vault, shares and
/// registry are real). Control: the same vault unpinned binds. RED on 30542b14: the pinned bind lands.
#[test]
fn rc27_3_f3_bind_refused_on_pinned_vault_with_shares() {
    println!("RC27-3 f3 .so under test: {}", program_path().display());
    for pin in [false, true] {
        let (mut env, _pool) = rc27_3_unbound_world();
        let outsider = env.new_depositor();
        env.earn_deposit(&outsider, EARN, None).expect("unpinned unbound vault: outsider deposits");
        assert!(env.lp_shares(&outsider) > 0);
        if pin {
            let mut acc = env.svm.get_account(&env.market).unwrap();
            let mut g = state::read_asset_growth(&acc.data, 0, 1_000).unwrap().expect("growth on");
            g.set_dex_pinned(true);
            state::write_asset_growth(&mut acc.data, 0, &g, 1_000).unwrap();
            env.svm.set_account(env.market, acc).unwrap();
            assert!(env.dex_pinned());
        }
        let r = env.try_bind(2_000);
        println!("RC27-3 f3 bind pinned={pin} with outsider shares -> {:?}", r.as_ref().err().map(|e| e.chars().take(90).collect::<String>()));
        if pin {
            let r = r.map(|_| ());
            err_has(&r, PercolatorError::LpVaultPaused);
            assert!(!env.vault_bound(), "no bind");
        } else {
            r.expect("unpinned control: tag 94 binds (unchanged)");
            assert!(env.vault_bound());
        }
    }
}

/// f3 finding 1 (+ council rc-longtail-g1 note 6 and findings 1-2): bounded sequence exploration over
/// {pin, unpin, 75, 76, 77, 94, 112, 108, 109, 110, LP-share transfer} with 4 actors (J = admin /
/// marketauth, the would-be junior owner; O1, O2 outsiders; J2 = a SECOND LP token account of J). After
/// EVERY step (landed or refused) it asserts the RC27-3 invariant. "Closed" = the asset's vault is closed
/// to outside money: DEX-pinned, or (`mainnet_gates`, g1-1) any growth asset on a pin-required build.
///   (I0) bookkeeping: shares above the floor == sum of the actors' LP balances + their pending 76
///        escrow (every share is accounted to an actor);
///   (I1) closed && unbound  => no Earn shares above the floor;
///   (I2) closed && bound    => the outsiders' shares (balances + pending escrow) <= G, where G is what
///        the junior owner itself transferred to them while closed (the stated C9 residual: the
///        holder's own shares, given by choice; no outside money);
///   (I3) closed             => no bond shares;
///   (I4) g1-2: no inert pin: an active tag-123 record always has the DEPTH_DEX_PINNED bit (an asset
///        with no growth record cannot be pinned).
/// Worlds: an empty UNBOUND vault (exhaustive length-3 over a 9-action alphabet = 729, 10 named longer
/// orders, 150 seeded random length-8 over the full 22-action alphabet); a bound vault with the bond
/// tranche and the junior in place (4 + 2 named, 100 random: where 108 / 109 / 110 can land); and a
/// GROWTH-OFF unbound vault (g1-2: exhaustive length-2 over the 9 actions + 2 named + 20 random).
/// RED on 30542b14: [pin, 75 O1, 94] breaks I2. RED on acb6642b: every growth-off pin breaks I4.
#[test]
fn rc27_3_f3_sequence_exploration() {
    println!("RC27-3 f3 .so under test: {}", program_path().display());
    rc27_3_explore(false, "f3");
}

/// council rc-longtail-g1 finding 1: the same exploration on the TEST-ONLY `devnet,test-mainnet-gates`
/// build (mainnet's pin-required spot gate), where every growth asset's vault is closed from creation,
/// pinned or not. RED on e3a6b3c0 built with the same flags (= acb6642b's vault rule): outside Earn and
/// bond money lands before the pin (I1 / I2 / I3 with "closed" = growth asset).
#[test]
fn g1_1_mainnet_gates_sequence_exploration() {
    let Some(so) = mainnet_gates_so() else { return };
    let _g = SoGuard::new(&so);
    println!("g1-1 exploration .so under test: {}", program_path().display());
    rc27_3_explore(true, "g1-1");
}

fn rc27_3_growthoff_world() -> (Env, Pool) {
    let mut env = Env::new(Params { growth: None, ..growth_params() });
    let admin = env.admin.insecure_clone();
    let a = admin.pubkey();
    env.set_program_data_authority(&a);
    env.set_ts(TS0);
    let p_last = env.eff_price();
    let pool = env.new_pool(Kind::RaydiumColl, 1, p_last);
    env.poke_pin_fee_floor();
    assert!(growth_rec(&env).is_none(), "setup: growth off (no growth record)");
    (env, pool)
}

impl Env {
    /// Tag 109 by `d` for `shares` of its bond position.
    fn try_bond_request(&mut self, d: &Depositor, shares: u128) -> Result<(), String> {
        let position = state::derive_bond_position(&self.pid, &self.market, &d.kp.pubkey()).0;
        let tranche = self.bond_tranche_key();
        let kp = d.kp.insecure_clone();
        self.send(
            ProgInstruction::BondRequestWithdraw { shares },
            vec![
                AccountMeta::new_readonly(d.kp.pubkey(), true),
                AccountMeta::new_readonly(self.market, false),
                AccountMeta::new_readonly(tranche, false),
                AccountMeta::new(position, false),
            ],
            &[&kp],
        )
    }

    /// Bond shares of `d`'s position (0 when none).
    fn bond_shares_of(&self, d: &Depositor) -> u128 {
        let position = state::derive_bond_position(&self.pid, &self.market, &d.kp.pubkey()).0;
        match self.svm.get_account(&position) {
            Some(a) if !a.data.is_empty() && a.owner == self.pid => {
                state::read_bond_position(&a.data).map(|p| p.shares).unwrap_or(0)
            }
            _ => 0,
        }
    }

    /// Tag 110 by `d` after warping past the tranche cooldown (9,000 slots, `try_init_tranche`) and a
    /// fresh mark + LP crank (the execute values the vault LP).
    fn try_bond_execute(&mut self, d: &Depositor) -> Result<(), String> {
        if !self.vault_bound() {
            return Err("unbound: no tranche".into());
        }
        self.slot += 9_001;
        self.svm.warp_to_slot(self.slot);
        let m = self.eff_price();
        let _ = self.push_mark_only(m);
        let lp = Pubkey::new_from_array(self.vlp().lp_portfolio);
        let _ = self.crank(lp);
        let position = state::derive_bond_position(&self.pid, &self.market, &d.kp.pubkey()).0;
        let kp = d.kp.insecure_clone();
        self.send(
            ProgInstruction::BondExecuteWithdraw { min_out: 0, source_domain: DOMAIN },
            vec![
                AccountMeta::new_readonly(d.kp.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new_readonly(self.registry, false),
                AccountMeta::new(self.vault_lp, false),
                AccountMeta::new(lp, false),
                AccountMeta::new(self.ledger, false),
                AccountMeta::new(self.sibling, false),
                AccountMeta::new(self.bond_tranche_key(), false),
                AccountMeta::new(position, false),
                AccountMeta::new(d.dest, false),
                AccountMeta::new(self.vault_token, false),
                AccountMeta::new_readonly(self.vault_authority, false),
                AccountMeta::new_readonly(spl_token::ID, false),
                AccountMeta::new(state::derive_vault_lp_ext(&self.pid, &self.market).0, false),
                AccountMeta::new(state::derive_lev_guard(&self.pid, &self.market).0, false),
            ],
            &[&kp],
        )
    }
}

fn rc27_3_explore(mainnet_gates: bool, tag: &str) {
    #[derive(Clone, Copy, Debug)]
    enum A {
        Pin,
        Unpin,
        Dep(usize),
        Req(usize),
        Exec(usize),
        Bind,
        Rescue(usize),
        Bond(usize),
        BondReq(usize),
        BondExec(usize),
        Xfer(usize, usize),
    }
    const J2: usize = 3;
    let full: Vec<A> = vec![
        A::Pin, A::Unpin, A::Bind,
        A::Dep(0), A::Dep(1), A::Dep(2),
        A::Req(0), A::Req(1), A::Exec(0), A::Exec(1),
        A::Rescue(0), A::Rescue(1), A::Bond(1),
        A::Xfer(0, 1), A::Xfer(1, 2), A::Xfer(1, 0), A::Bond(0),
        A::Dep(J2), A::Req(J2), A::Xfer(0, J2), A::BondReq(1), A::BondExec(1),
    ];
    let small: Vec<A> = vec![A::Pin, A::Unpin, A::Bind, A::Dep(0), A::Dep(1), A::Req(1), A::Xfer(0, 1), A::Rescue(1), A::Bond(1)];
    let floor = percolator_prog::constants::LP_VAULT_MINIMUM_LIQUIDITY;
    // world: 0 = unbound vault, 1 = bonds world (bound + tranche + junior), 2 = growth-off unbound vault
    let run = |world: u8, seq: &[A], cov: &mut std::collections::BTreeMap<String, usize>| -> Result<(usize, usize), Vec<String>> {
        let (mut env, pool) = match world {
            1 => rc27_3_bonds_world(),
            2 => rc27_3_growthoff_world(),
            _ => rc27_3_unbound_world(),
        };
        let wname = ["", "bonds-world ", "growth-off-world "][world as usize];
        let wkey = ["", "B:", "G0:"][world as usize];
        let admin = env.admin.insecure_clone();
        let actors = [env.depositor_for(&admin), env.new_depositor(), env.new_depositor(), env.depositor_for(&admin)];
        let is_j = |k: usize| actors[k].kp.pubkey() == admin.pubkey();
        let growth = growth_rec(&env).is_some();
        let mut pending = [0u128; 4];
        let mut g: u128 = 0;
        let mut landed = 0usize;
        let mut viol: Vec<String> = Vec::new();
        let flag = |v: &mut Vec<String>, kind: &str, msg: String| {
            if !v.iter().any(|m| m.starts_with(kind)) {
                v.push(format!("{kind} {msg}"));
            }
        };
        for (i, a) in seq.iter().enumerate() {
            let bound = env.vault_bound();
            let tail = if bound { Some(Pubkey::new_from_array(env.vlp().lp_portfolio)) } else { None };
            let r: Result<(), String> = match *a {
                A::Pin => {
                    let proof: Vec<Pubkey> = actors.iter().map(|d| d.lp_ata).collect();
                    env.pin_with(&pool, &proof)
                }
                A::Unpin => env.unpin(&pool),
                A::Dep(x) => env.earn_deposit(&actors[x], EARN, tail),
                A::Req(x) => {
                    let s = env.lp_shares(&actors[x]);
                    let r = if s == 0 { Err("no shares".into()) } else { env.try_earn_request(&actors[x], s) };
                    if r.is_ok() {
                        pending[x] += s;
                    }
                    r
                }
                A::Exec(x) => {
                    let r = env.earn_execute(&actors[x], tail).map(|_| ());
                    if r.is_ok() {
                        // one redemption PDA per OWNER: J and J2 share it
                        for k in 0..4 {
                            if actors[k].kp.pubkey() == actors[x].kp.pubkey() {
                                pending[k] = 0;
                            }
                        }
                    }
                    r
                }
                A::Bind => env.try_bind(2_000).map(|_| ()),
                A::Rescue(x) => env.try_rescue(&actors[x], EARN),
                A::Bond(x) => env.try_bond(&actors[x], EARN / 4),
                A::BondReq(x) => {
                    let s = env.bond_shares_of(&actors[x]);
                    if s == 0 { Err("no bond shares".into()) } else { env.try_bond_request(&actors[x], s) }
                }
                A::BondExec(x) => env.try_bond_execute(&actors[x]),
                A::Xfer(f, t) => {
                    let amt = env.lp_shares(&actors[f]) as u64 / 2;
                    let closed_now = env.dex_pinned() || (mainnet_gates && growth);
                    let r = if amt == 0 { Err("nothing".into()) } else { env.transfer_lp(&actors[f], &actors[t], amt) };
                    if r.is_ok() && is_j(f) && !is_j(t) && closed_now && env.vault_bound() {
                        g += amt as u128;
                    }
                    r
                }
            };
            if r.is_ok() {
                landed += 1;
                let name = format!("{a:?}");
                let key = name.split('(').next().unwrap().to_string();
                *cov.entry(format!("{wkey}{key}{}", if env.dex_pinned() { "@pinned" } else { "" })).or_insert(0) += 1;
                if matches!(a, A::Pin) && !mainnet_gates {
                    g = 0;
                }
            }
            env.next_slot();
            // invariant
            let pinned = env.dex_pinned();
            let closed = pinned || (mainnet_gates && growth);
            let bound = env.vault_bound();
            let above = env.registry_state().total_lp_shares_outstanding.saturating_sub(floor);
            let bal: Vec<u128> = actors.iter().map(|d| env.lp_shares(d)).collect();
            let held: u128 = bal.iter().sum::<u128>() + pending.iter().sum::<u128>();
            let ctx = || format!("step {i} {a:?} ({}) in {wname}{seq:?}: pinned={pinned} closed={closed} bound={bound} above={above} bal={bal:?} pending={pending:?} G={g}", if r.is_ok() { "landed" } else { "refused" });
            if above != held {
                flag(&mut viol, "I0", format!("bookkeeping {}", ctx()));
            }
            if closed && !bound && above != 0 {
                flag(&mut viol, "I1", format!("closed unbound vault holds Earn shares: {}", ctx()));
            }
            if closed && bound {
                let j = env.junior_owner();
                let outside: u128 = (0..4).filter(|&k| actors[k].kp.pubkey() != j).map(|k| bal[k] + pending[k]).sum();
                if outside > g {
                    flag(&mut viol, "I2", format!("outside Earn money in a closed bound vault (outside={outside}): {}", ctx()));
                }
            }
            if closed && env.bond_shares_total() != 0 {
                flag(&mut viol, "I3", format!("bond shares on a closed asset: {}", ctx()));
            }
            if env.record().is_some_and(|r| r.is_active()) && !pinned {
                flag(&mut viol, "I4", format!("inert pin: active record, no DEPTH_DEX_PINNED bit (growth={growth}): {}", ctx()));
            }
        }
        if viol.is_empty() { Ok((landed, seq.len())) } else { Err(viol) }
    };
    let mut seqs: Vec<Vec<A>> = Vec::new();
    let mut bond_seqs: Vec<Vec<A>> = vec![
        vec![A::Dep(0), A::Bond(1), A::Pin],
        vec![A::Pin, A::Dep(0), A::Bond(1), A::Bond(0)],
        vec![A::Dep(0), A::Bond(1), A::Pin, A::Dep(1), A::Pin],
        vec![A::Dep(0), A::Pin, A::Bond(1), A::Unpin, A::Bond(1), A::Pin],
        // g1 note 6: a bond holder leaves (109 + 110), then the pin
        vec![A::Bond(1), A::Pin, A::BondReq(1), A::BondExec(1), A::Pin, A::Bond(1), A::Dep(1)],
        // g1 note 6: the junior's shares in two of its own accounts (the one-account read, f3-4)
        vec![A::Dep(0), A::Xfer(0, J2), A::Pin, A::Dep(J2), A::Req(J2), A::Exec(J2), A::Pin, A::Dep(1)],
    ];
    let mut off_seqs: Vec<Vec<A>> = vec![
        vec![A::Pin, A::Bind, A::Dep(1), A::Dep(0)],
        vec![A::Bind, A::Dep(0), A::Dep(1), A::Pin, A::Bond(1), A::Unpin, A::Pin],
    ];
    for a in &small {
        for b in &small {
            off_seqs.push(vec![*a, *b]);
            for c in &small {
                seqs.push(vec![*a, *b, *c]);
            }
        }
    }
    // the orders named in the f3 brief (pin / deposit / bind / re-pin / transfer / rescue / bond), longer than 3
    for s in [
        vec![A::Pin, A::Dep(1), A::Bind, A::Dep(0)],
        vec![A::Pin, A::Rescue(1), A::Bind, A::Rescue(1)],
        vec![A::Dep(1), A::Bind, A::Pin, A::Dep(2)],
        vec![A::Bind, A::Dep(0), A::Pin, A::Dep(1), A::Rescue(1), A::Bond(1)],
        vec![A::Bind, A::Dep(0), A::Pin, A::Xfer(0, 1), A::Dep(1), A::Pin],
        vec![A::Bind, A::Dep(0), A::Pin, A::Unpin, A::Dep(1), A::Pin, A::Dep(2)],
        vec![A::Bind, A::Dep(0), A::Dep(1), A::Req(1), A::Pin, A::Exec(1), A::Pin, A::Dep(1)],
        vec![A::Bind, A::Bond(1), A::Pin, A::Dep(0), A::Pin],
        vec![A::Bind, A::Pin, A::Bond(0), A::Dep(0), A::Xfer(0, 1), A::Xfer(1, 2), A::Req(2), A::Exec(2)],
        vec![A::Pin, A::Unpin, A::Dep(1), A::Pin, A::Bind, A::Pin],
    ] {
        seqs.push(s);
    }
    let mut rng: u64 = 0x5eed_f3_27_3;
    for k in 0..270 {
        let mut s = Vec::new();
        for _ in 0..8 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            s.push(full[(rng % full.len() as u64) as usize]);
        }
        if k < 150 {
            seqs.push(s)
        } else if k < 250 {
            bond_seqs.push(s)
        } else {
            off_seqs.push(s)
        }
    }
    let (mut landed, mut steps, mut fails) = (0usize, 0usize, Vec::<String>::new());
    let mut cov = std::collections::BTreeMap::new();
    let all: Vec<(u8, &Vec<A>)> = seqs
        .iter()
        .map(|s| (0u8, s))
        .chain(bond_seqs.iter().map(|s| (1u8, s)))
        .chain(off_seqs.iter().map(|s| (2u8, s)))
        .collect();
    for (world, s) in &all {
        match run(*world, s, &mut cov) {
            Ok((l, n)) => {
                landed += l;
                steps += n;
            }
            Err(v) => fails.extend(v),
        }
    }
    println!(
        "RC27-3 {tag} exploration (mainnet_gates={mainnet_gates}): {} sequences ({} from the bonds world, {} from the growth-off world), {steps} steps checked in clean sequences, {landed} steps landed, {} violations",
        all.len(),
        bond_seqs.len(),
        off_seqs.len(),
        fails.len()
    );
    println!("RC27-3 {tag} landed steps per action (@pinned = asset pinned after the step): {cov:?}");
    for kind in ["I0", "I1", "I2", "I3", "I4"] {
        let n = fails.iter().filter(|f| f.starts_with(kind)).count();
        println!("RC27-3 {tag} violations {kind}: {n}");
        if let Some(f) = fails.iter().find(|f| f.starts_with(kind)) {
            println!("RC27-3 {tag} VIOLATION {f}");
        }
    }
    assert!(landed > steps / 10, "the exploration must exercise landed steps, not only refusals");
    assert!(fails.is_empty(), "{} RC27-3 invariant violations; first: {}", fails.len(), fails[0]);
}

// =====================================================================================================
// council rc-longtail-g1 (13 Dec 2026): finding 1 (pin-blocking grief) and finding 2 (inert pin).
// =====================================================================================================
/// The TEST-ONLY `devnet,test-mainnet-gates` wrapper (mainnet's pin-required spot gate,
/// `SPOT_GATE_REQUIRED_ON_EVERY_DEPTH_ASSET`). scripts/ci-test.sh builds it and exports
/// LT_MAINNET_GATES_SO; in CI these tests FAIL when it is missing, locally they skip.
fn mainnet_gates_so() -> Option<String> {
    match std::env::var("LT_MAINNET_GATES_SO") {
        Ok(p) if std::path::Path::new(&p).exists() => Some(p),
        _ => {
            assert!(std::env::var_os("CI").is_none(), "CI: LT_MAINNET_GATES_SO (the devnet,test-mainnet-gates .so) is missing");
            println!("SKIP: set LT_MAINNET_GATES_SO=<devnet,test-mainnet-gates .so>");
            None
        }
    }
}

/// RAII: wrapper binary `so` (only) for every Env built on this thread while alive.
struct SoGuard;
impl SoGuard {
    fn new(so: &str) -> SoGuard {
        SO_OVERRIDE.with(|c| *c.borrow_mut() = Some(PathBuf::from(so)));
        SoGuard
    }
}
impl Drop for SoGuard {
    fn drop(&mut self) {
        SO_OVERRIDE.with(|c| *c.borrow_mut() = None);
    }
}

/// What happened to the g1-1 grief attempt and to the pin after it.
#[derive(Debug)]
struct GriefRun {
    bond: Option<u32>,
    earn: Option<u32>,
    rescue: Option<u32>,
    outsider_shares: u128,
    bond_shares: u128,
    pin: Option<u32>,
    pinned: bool,
    open_after: Option<u32>,
    unpinned_open_before: Option<u32>,
}

/// g1-1 script: a new growth market, vault LP bound and funded by the junior (tag 96), NOT pinned yet,
/// with a keeper-attested depth reading (so on the mainnet gates an unpinned asset refuses opens). An
/// outsider tries to get in first with dust: a bond (108; the tranche is created first, as the launch
/// bundle does), an Earn deposit (75) and a rescue (112). The junior seeds its own Earn shares. A trader
/// tries an open with no proof on the unpinned asset. The UA
/// then pins with the junior's LP account as the sole-holder proof, two mode-2 readings follow, and a
/// trader tries an in-band open with the spot proof. Nothing asserted here: the callers do.
fn g1_1_grief(label: &str) -> GriefRun {
    let mut s = scn(Kind::RaydiumColl, 1, false, label);
    let lp = Some(s.lp.portfolio);
    let l = lp_of(&s);
    let admin = s.env.admin.insecure_clone();
    assert_eq!(s.env.junior_owner(), admin.pubkey(), "setup: the admin is the junior owner");
    assert!(!s.env.dex_pinned(), "setup: not pinned");
    let outsider = s.env.new_depositor();
    let seeder = s.env.depositor_for(&admin);
    s.attested = true;
    s.tick();
    s.tick();
    assert!(growth_rec(&s.env).unwrap().depth_source & growth_v19::DEPTH_EVER != 0, "setup: the asset has had depth");
    let dust = 1_000_000; // $1
    let bond = code_of(&s.env.try_bond(&outsider, dust));
    let earn = code_of(&s.env.earn_deposit(&outsider, dust, lp));
    let rescue = code_of(&s.env.try_rescue(&outsider, dust));
    let outsider_shares = s.env.lp_shares(&outsider);
    let bond_shares = s.env.bond_shares_total();
    s.env.earn_deposit(&seeder, EARN, lp).expect("the junior owner seeds its own vault");
    // an open with no proof on the still-unpinned asset (after the deposits: on devnet it fills and leaves the
    // vault LP with a position, after which a deposit needs a fresh LP valuation, 85)
    let t0 = s.trader();
    s.tick();
    let q = open_q(&s.env, OPEN_USD);
    let unpinned_open_before = code_of(&s.env.trade_with_tail(&t0, &l, q, &[]));
    s.env.poke_pin_fee_floor();
    let p = s.pool;
    s.env.next_slot();
    let pin = code_of(&s.env.pin_with(&p, &[seeder.lp_ata]));
    let pinned = s.env.dex_pinned();
    s.attested = false;
    s.tick();
    s.tick();
    let t = s.trader();
    s.tick();
    let spot = s.env.eff_price();
    s.env.set_spot(&p, spot);
    let proof = s.env.proof(&p);
    let q = open_q(&s.env, OPEN_USD);
    let open_after = code_of(&s.env.trade_with_tail(&t, &l, q, &proof));
    let r = GriefRun { bond, earn, rescue, outsider_shares, bond_shares, pin, pinned, open_after, unpinned_open_before };
    println!("g1-1 [{label}] {r:?}");
    r
}

/// g1 finding 1 on the pin-required (mainnet) gates: outsider dust cannot block the pin. The bond, the
/// Earn deposit and the rescue are all refused (32 / an error, no shares), the junior seeds, the UA's pin
/// lands and the in-band open with the spot proof fills. RED on e3a6b3c0 built
/// `devnet,test-mainnet-gates` (acb6642b's vault rule + this test-only flag): the outsider's bond and
/// Earn dust land, the pin is refused 129 and the asset, which has had depth, refuses every open 162
/// (SpotGate::Closed): the freeze.
#[test]
fn g1_1_mainnet_gates_outsider_dust_cannot_block_pin() {
    let Some(so) = mainnet_gates_so() else { return };
    let _g = SoGuard::new(&so);
    println!("g1-1 .so under test: {}", program_path().display());
    let r = g1_1_grief("g1-1-mainnet-gates");
    assert_eq!(r.unpinned_open_before, Some(162), "mainnet gates: an unpinned asset with depth refuses opens (SpotGate::Closed)");
    assert_eq!(r.bond, Some(PercolatorError::LpVaultPaused as u32), "outsider bond before the pin: refused 32");
    assert_eq!(r.earn, Some(PercolatorError::LpVaultPaused as u32), "outsider Earn dust before the pin: refused 32");
    assert!(r.rescue.is_some(), "outsider rescue before the pin: refused");
    assert_eq!((r.outsider_shares, r.bond_shares), (0, 0), "no outside shares of any kind before the pin");
    assert_eq!(r.pin, None, "the UA's pin lands");
    assert!(r.pinned, "DEPTH_DEX_PINNED set");
    assert_eq!(r.open_after, None, "after the pin an in-band open with the spot proof fills");
}

/// g1 finding 1 on the DEVNET build (pin optional): the same script. The outsider's Earn dust and bond
/// still land on an unpinned asset (devnet rule unchanged) and the pin is BLOCKED (129) for as long as the outsider holds (the name says "delays"; it blocks until the outsider redeems), but nothing freezes:
/// an unpinned devnet asset's gate is `Off`, so opens fill with no proof before and after the refused
/// pin. The launch flow avoids even the wait by pinning before 74/94/75 (`rc27_3_f3_pin_before_bind_outsider_refused`).
/// Same result on acb6642b and on the fix (no devnet behaviour change).
#[test]
fn g1_1_devnet_dust_delays_pin_but_no_freeze() {
    println!("g1-1 devnet .so under test: {}", program_path().display());
    let r = g1_1_grief("g1-1-devnet");
    assert_eq!(r.unpinned_open_before, None, "devnet: an unpinned asset with depth still opens (gate Off)");
    assert_eq!((r.bond, r.earn), (None, None), "devnet: outside money on an unpinned asset (unchanged)");
    assert!(r.outsider_shares > 0 && r.bond_shares > 0);
    assert_eq!(r.pin, Some(PercolatorError::DepthSourceInvalid as u32), "devnet: no pin of a shared vault (RC27-3)");
    assert!(!r.pinned);
}

/// g1 finding 2: tag 123 op 1 on an asset with NO growth record (a market with growth OFF) is refused 129
/// and creates no record; the growth twin's identical pin lands and sets DEPTH_DEX_PINNED. RED on
/// acb6642b: the growth-off pin lands (record active) with no pin bit anywhere, so the RC27-3 vault rule
/// stays off for the "pinned" asset: an outsider's Earn deposit then fills.
#[test]
fn g1_2_pin_refused_without_growth_record() {
    println!("g1-2 .so under test: {}", program_path().display());
    for growth in [true, false] {
        let params = if growth { growth_params() } else { Params { growth: None, ..growth_params() } };
        let mut s = scn_p(params, Kind::RaydiumColl, 1, false, if growth { "g1-2-growth" } else { "g1-2-off" });
        assert_eq!(growth_rec(&s.env).is_some(), growth, "setup: growth record iff growth on");
        s.env.poke_pin_fee_floor();
        let p = s.pool;
        let r = s.env.pin_with(&p, &[]);
        let active = s.env.record().is_some_and(|r| r.is_active());
        println!("g1-2 growth={growth} pin -> {:?} record_active={active} DEPTH_DEX_PINNED={}", code_of(&r), s.env.dex_pinned());
        if growth {
            r.expect("growth on: the pin lands");
            assert!(active && s.env.dex_pinned(), "growth on: record + pin bit");
        } else {
            err_has(&r, PercolatorError::DepthSourceInvalid);
            assert!(!active, "growth off: no pin record");
            assert!(!s.env.dex_pinned());
        }
    }
}

// =====================================================================================================
// RC27-4 real pin (rc-longtail-f3 note 5 / f2 note 8)
// =====================================================================================================
/// Band d for the RC27-4 real-pin test, and its engine price limit. Why 20 bps/slot (not
/// `growth_params`' 4): at 4 bps/slot the cap law's own dead zone (`P * 4 / 1e4 == 0`, P < 2,500)
/// is reached before the d = 100 width floor (~1,600) and the walk from the 10^7 growth launch
/// floor takes ~20,700 slots. At 20 bps/slot the dead zone is P < 500, so the walk reaches the
/// WIDTH floor with the pin clock running (`band_floor_stuck_view` clause 2, the band-floor case
/// RC27-4 names) in ~4,400 slots. r_gap 1,000 = the L-2 floor 20 * 50; MMR 1,000 >= r_gap + 0 fee.
const RC274_D: u16 = 100;
const RC274_MOVE_BPS: u64 = 20;
/// The keeper's walk target: the DEX price has collapsed below the width floor.
const RC274_WALK_TARGET: u64 = 1_000;

#[derive(Debug, Clone, Copy)]
struct BandAsset {
    p_last: u64,
    raw_target: u64,
    pin_since: u64,
    anchor: u64,
    epoch: u64,
}

impl Env {
    /// The engine's committed band state for asset 0 (read-only).
    fn band_asset0(&self) -> BandAsset {
        let mut data = self.svm.get_account(&self.market).unwrap().data;
        let (_, g) = state::market_view_mut(&mut data).unwrap();
        let a = &g.markets[0].engine.asset;
        BandAsset {
            p_last: a.effective_price.get(),
            raw_target: a.raw_oracle_target_price.get(),
            pin_since: a.band_pin_since_slot.get(),
            anchor: a.band_anchor_price.get(),
            epoch: a.band_epoch.get(),
        }
    }

    /// `band_floor_stuck_view`, restated from the engine fields the program reads (cap dead zone,
    /// or pin clock running and the band around P_last narrower than MIN_BAND_WIDTH_TICKS).
    fn floor_stuck_restated(&self) -> bool {
        let a = self.band_asset0();
        let dead = (a.p_last as u128) * (RC274_MOVE_BPS as u128) / 10_000 == 0;
        dead || (a.pin_since != 0 && !percolator::band_rent::band_width_ok(a.p_last, RC274_D as u64).unwrap())
    }

    /// One keeper slot toward `target`: the pool spot follows the target, a mode-2 (DEX) push of
    /// `target` (mark-only if the pool push is refused; returned true then), and a crank of `cranks`.
    fn rc274_keeper_slot(&mut self, pool: &Pool, target: u64, cranks: &[Pubkey]) -> bool {
        self.next_slot();
        self.set_spot(pool, target);
        let fell_back = if self.push_dex_at(pool, target).is_err() {
            self.push_mark_only(target).expect("keeper mark-only push");
            true
        } else {
            false
        };
        for k in cranks {
            let _ = self.crank(*k);
        }
        fell_back
    }
}

/// RC27-4 behavioural test, REAL pin: the asset is DEX-pinned by tag 123 (SetDepthSource op 1, via
/// `pinned_with` -> `pin_with_depth`) and kept pinned by real mode-2 pushes; the depth_source bits,
/// the vault and the share state are never poked. The only state poke is the pre-existing setup poke
/// of the fee split (`poke_pin_fee_floor`, rc23 D10: tag 123 refuses a pin whose net LP fee is under
/// 30 bps). The engine price is NOT poked: the keeper walks the mark down for real.
///
/// Controls (not floor-stuck, P_last = launch price 10^7):
/// (c1) no lag, no spot proof: the favourable-side full close is refused 162 (SpotGateUnavailable),
///      i.e. LT-1 is armed on this asset by the real pin;
/// (c2) the keeper pushes a target 5% BELOW P_last and nobody cranks (engine target == P_last, so
///      the band rule `band_favourable_close_refused_view`, which reads the committed engine target,
///      cannot fire): the long's full close with no proof is refused 104 by LT-1's lag clause
///      (next-crank target < P_last) - exactly the refusal RC27-4 lifts;
/// (c3) on the walk down, a slot where P_last is under the width threshold but the pin clock is NOT
///      running (not floor-stuck by clause 2): the lagged favourable close is still refused 104.
/// Case: the walk reaches the width floor with the pin clock running (band_floor_stuck_view true),
///      the pin still active, the keeper live, and the target still below P_last (the same
///      favourable-side lag as c2): the same full close with NO spot proof lands.
#[test]
fn rc27_4_real_pin_floor_stuck_exit_open() {
    println!("RC27-4 .so under test: {}", program_path().display());
    let params = Params {
        band: Some(RC274_D),
        move_bps: RC274_MOVE_BPS,
        growth: Some((1_000, 1_000)),
        ..growth_params()
    };
    let mut c = pinned_with(params, Kind::RaydiumColl, "rc274");
    let (t, q) = c.open(2 * OPEN_USD, true);
    let p0 = c.p_last;
    let pool = c.pool;
    let cranks = [c.lp.portfolio, t.portfolio];
    assert!(!c.s.env.floor_stuck_restated(), "setup: the launch price is not floor-stuck");

    // (c1) no lag, no proof -> 162.
    c.s.tick();
    let b = c.s.env.band_asset0();
    assert_eq!(b.raw_target, b.p_last, "c1 setup: no lag");
    let r = c.reduce_now(&t, -q, &[]);
    expect_refused(&c.s.env, &r, C150, &t, q, "rc274 c1: real pin, no lag, no proof");

    // (c2) pushed-but-uncranked lower target, no proof -> 104 from LT-1's lag clause.
    let lower = pct(p0, 95);
    c.s.env.next_slot();
    c.s.crank_all();
    c.s.env.set_spot(&pool, lower);
    c.s.env.push_dex_at(&pool, lower).expect("c2: mode-2 push of the lower target");
    let b = c.s.env.band_asset0();
    let prof = c.s.env.profile0();
    println!(
        "RC274 c2: P_last={} engine_target={} next_crank_target(mark_ewma_e6)={} stuck={}",
        b.p_last, b.raw_target, prof.mark_ewma_e6, c.s.env.floor_stuck_restated()
    );
    assert_eq!(b.raw_target, b.p_last, "c2 setup: the committed engine target is P_last (band rule silent)");
    assert_eq!(prof.mark_ewma_e6, lower, "c2 setup: the next crank commits the lower target");
    assert!(!c.s.env.floor_stuck_restated(), "c2 setup: not floor-stuck");
    c.s.env.assert_pinned("rc274 c2");
    let r = c.reduce_now(&t, -q, &[]);
    expect_refused(&c.s.env, &r, C104, &t, q, "rc274 c2: real pin, target 5% below, no proof, not stuck");

    // Walk: the keeper follows the collapsed DEX price for real, one capped step per slot.
    let mut c3_done = false;
    let mut fallbacks = 0u64;
    let mut slots = 0u64;
    let mut stuck = false;
    for i in 0..8_000u64 {
        if c.s.env.rc274_keeper_slot(&pool, RC274_WALK_TARGET, &cranks) {
            fallbacks += 1;
        }
        slots = i + 1;
        let b = c.s.env.band_asset0();
        if i % 500 == 0 {
            println!("RC274 walk slot+{slots}: {b:?}");
        }
        let narrow = !percolator::band_rent::band_width_ok(b.p_last, RC274_D as u64).unwrap();
        if narrow && b.pin_since == 0 && !c3_done && b.raw_target < b.p_last {
            assert!(!c.s.env.floor_stuck_restated(), "c3 setup: narrow but pin clock off = not stuck");
            println!("RC274 c3 (narrow, pin clock off): {b:?}");
            let r = c.reduce_now(&t, -q, &[]);
            expect_refused(&c.s.env, &r, C104, &t, q, "rc274 c3: below width threshold, pin clock off");
            c3_done = true;
        }
        if c.s.env.floor_stuck_restated() {
            stuck = true;
            break;
        }
    }
    let b = c.s.env.band_asset0();
    println!("RC274 walk end after {slots} slots (mark-only fallbacks {fallbacks}): {b:?}");
    assert!(stuck, "the keeper walk reached the band floor (pin clock running, band too narrow)");
    assert!(c3_done, "control c3 ran on the way down");

    // Case: floor-stuck, real pin active, keeper live, target below P_last, no proof -> lands.
    c.s.env.assert_pinned("rc274 case");
    let prof = c.s.env.profile0();
    let now = c.s.env.slot;
    assert!(b.pin_since != 0, "case: the pin clock is running");
    assert!(
        !percolator::band_rent::band_width_ok(b.p_last, RC274_D as u64).unwrap(),
        "case: the band around P_last is narrower than MIN_BAND_WIDTH_TICKS"
    );
    assert!(b.p_last * RC274_MOVE_BPS / 10_000 > 0, "case: width floor route, not the cap dead zone");
    assert!(b.raw_target < b.p_last, "case: the engine target is still below P_last (lag)");
    assert!(prof.mark_ewma_e6 < b.p_last, "case: the next-crank target is below P_last (LT-1 lag clause armed)");
    assert!(
        now - prof.last_good_oracle_slot.max(prof.exit_live_slot()) <= ds::EXIT_WAIT_MAX_ORACLE_AGE_SLOTS,
        "case: the keeper is live (the RC27-1 lapse is not what opens the exit)"
    );
    println!(
        "RC274 case: slot={now} P_last={} engine_target={} next_crank_target={} pin_since={} anchor={} epoch={} last_good={}",
        b.p_last, b.raw_target, prof.mark_ewma_e6, b.pin_since, b.anchor, b.epoch, prof.last_good_oracle_slot
    );
    let r = c.reduce_now(&t, -q, &[]);
    expect_fills(&c.s.env, &r, &t, q, -q, "rc274 case: floor-stuck real-pin band market, no proof, full close");
    assert_eq!(c.s.env.position(t.portfolio), 0, "case: the long is flat");
}
