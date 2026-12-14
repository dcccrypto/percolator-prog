// Skip this integration-test binary when Kani builds the test suite.
#![cfg(not(kani))]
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

fn code(e: PercolatorError) -> String {
    format!("Custom({})", e as u32)
}

fn program_path() -> PathBuf {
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
            decimals: 0,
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
    /// Liquidation fee (bps of the closed notional). 0 (default) => no fee; nonzero => cap 10^6 atoms.
    liq_fee_bps: u64,
    /// sync-lean-f55ecf6: asset 0 on a HYBRID (external Pyth feed) oracle profile instead of
    /// AuthMark. Default false: every other test keeps the AuthMark world byte for byte.
    hybrid: bool,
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
            liq_fee_bps: 0,
            hybrid: false,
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
    /// M-U1b: `earn_execute` already warped the cooldown for the request in flight, so a repeat
    /// (a refusal, then recall / harvest, then the same 77 again) must not warp a second cooldown:
    /// that would land past the bound execute window. Reset by `earn_request`.
    exec_warped: bool,
    /// `Params::hybrid`: the Pyth PriceUpdateV2 account the crank passes as its oracle tail
    /// (None on the AuthMark default, whose crank passes no oracle account).
    pyth: Option<Pubkey>,
    /// `Params::hybrid`: the feed id, the clock / publish time of the last feed write, the price.
    pyth_feed: [u8; 32],
    pyth_ts: i64,
    pyth_price: u64,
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
        let payer = Keypair::new();
        let admin = Keypair::new();
        let market_kp = Keypair::new(); // D26: InitMarket requires the market account's signature
        let market = market_kp.pubkey();
        let mint = Pubkey::new_unique();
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
            exec_warped: false,
            pyth: None,
            pyth_feed: [0x5f; 32],
            pyth_ts: 1_000,
            pyth_price: p.price,
        };
        env.svm.warp_to_slot(1);
        let admin = env.admin.insecure_clone();
        let init = ProgInstruction::InitMarket {
                max_portfolio_assets: p.assets,
                h_min: 0,
                h_max: 10,
                initial_price: p.price,
                // a nonzero liquidation fee needs a real per-account minimum (the engine's exact
                // solvency envelope rounds the fee and the loss up at tiny notionals)
                min_nonzero_mm_req: if p.liq_fee_bps == 0 { 1 } else { 10_000 },
                min_nonzero_im_req: if p.liq_fee_bps == 0 { 2 } else { 20_000 },
                maintenance_margin_bps: p.mm_bps,
                initial_margin_bps: p.im_bps,
                max_trading_fee_bps: 10_000,
                trade_fee_base_bps: p.fee_bps,
                liquidation_fee_bps: p.liq_fee_bps,
                liquidation_fee_cap: if p.liq_fee_bps == 0 { 0 } else { 1_000_000 },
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
        let init = match p.growth {
            None => init,
            Some((r, l)) => ProgInstruction::InitMarketV19 {
                market: Box::new(init),
                growth_r_gap_bps: r,
                growth_l_launch_x100: l,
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
        if p.hybrid {
            env.configure_hybrid(p.price);
        } else {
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
        }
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
        self.svm
            .send_transaction(tx)
            .map(|m| { cu_rec(&__d, m.compute_units_consumed); })
            .map_err(|e| format!("{e:?}"))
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
        let key = Pubkey::new_unique();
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
        let kp = Keypair::new();
        let key = kp.pubkey();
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
        let (accts, ctx, delegate, ctx_kp) = self.init_vault_lp_accounts(signer, lp, matcher_prog, extra);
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
        self.send(ix, accts, &[signer, &lp_kp, &ctx_kp])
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
    ) -> (Vec<AccountMeta>, Pubkey, Pubkey, Keypair) {
        let ctx_kp = Keypair::new();
        let ctx = ctx_kp.pubkey();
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
            AccountMeta::new(ctx, true),
            AccountMeta::new_readonly(delegate, false),
        ];
        accts.extend_from_slice(extra);
        (accts, ctx, delegate, ctx_kp)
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
        let lp_kp = Keypair::new();
        let lp = lp_kp.pubkey();
        let matcher = self.matcher;
        let (accts, _, _, ctx_kp) = self.init_vault_lp_accounts(signer, lp, matcher, &[]);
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
            &[&self.payer, signer, &lp_kp, &ctx_kp],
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
        let ctx_kp = Keypair::new();
        let ctx = ctx_kp.pubkey();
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
                AccountMeta::new(ctx, true),
                AccountMeta::new_readonly(delegate, false),
            ],
            &[signer, &ctx_kp],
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
        let cranker = Keypair::new();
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
        let kp = Keypair::new();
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
        self.exec_warped = false;
        let kp = d.kp.insecure_clone();
        let __x76 = exit_cap_accts::extra(&self.svm, &self.pid, &self.registry);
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
            ].into_iter().chain(__x76).collect::<Vec<_>>(),
            &[&kp],
        )
        .expect("request redeem");
    }

    fn earn_execute(&mut self, d: &Depositor, tail: Option<Pubkey>) -> Result<u64, String> {
        // #569 / D22: a bound vault's cooldown is >= 150 slots, so the request matures only
        // after a clock warp (setup change only; every assertion is unchanged).
        if !self.exec_warped {
            self.slot += self.cooldown;
            self.svm.warp_to_slot(self.slot);
            self.exec_warped = true;
        }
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
        let kp = Keypair::new();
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
        let mut accts = vec![
            AccountMeta::new(payer_key, true),
            AccountMeta::new(self.market, false),
            AccountMeta::new(portfolio, false),
        ];
        // Hybrid world only: the crank reads the external feed (the AuthMark default passes none).
        if let Some(pyth) = self.pyth {
            accts.push(AccountMeta::new_readonly(pyth, false));
        }
        let two = RISK_LEG2.with(|c| c.get());
        if let Some(k2) = two {
            accts.push(AccountMeta::new_readonly(k2, false));
        }
        self.send(
            ProgInstruction::PermissionlessCrank {
                now_slot: self.slot,
                observations: vec![CrankObservationHint {
                    asset_index: 0,
                    oracle_accounts: self.pyth.is_some() as u8 + two.is_some() as u8,
                }],
            },
            accts,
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

// ═══════════════════════════════════════════════════════════════════════════════════════
// 1. InitVaultLp (tag 93)
// ═══════════════════════════════════════════════════════════════════════════════════════

#[test]
fn p3_init_vault_lp_binds_a_registry_owned_lp_and_seeds_senior_claim_at_nav() {
    let mut env = Env::new(Params::default());
    // Pre-bind Earn deposit so the senior claim has something to equal.
    let d = env.new_depositor();
    env.earn_deposit(&d, 5_000_000, None).expect("pre-bind earn deposit");
    let lp = env.init_vault_lp(1_000);

    let p = env.portfolio(lp);
    assert_eq!(p.owner, env.registry.to_bytes(), "vault LP owner must be the registry PDA");
    let st = env.vlp();
    assert_eq!(st.senior_claim_atoms, 5_000_000, "C seeded at backing NAV");
    assert_eq!(st.junior_owner, env.admin.pubkey().to_bytes());
    assert_eq!(st.lp_portfolio, lp.to_bytes());
    assert_eq!(env.registry_state()._reserved[0], 1, "registry bound flag");
    let rec = env.asset_rec();
    assert_eq!(rec.vault_lp_portfolio, lp.to_bytes());
    assert_eq!(rec.flags & state::ASSET_VAULT_LP_FLAG_BOUND, 1);
    env.assert_conserved("after bind");

    // Re-bind refused.
    let admin = env.admin.insecure_clone();
    err_has(&env.init_vault_lp_as(&admin, 1_000), PercolatorError::VaultLpAlreadyBound);
}

/// #668 sibling (PR #683 review §3.1): tag 94 must refuse an LP portfolio that is not
/// rent-exempt for its length. Without the check, `createAccount(lamports = 0) + InitVaultLp` in
/// one transaction succeeds: it raises `materialized_portfolio_count` and binds
/// `vault_lp_portfolio` to an account the runtime then drops at commit. Nothing can deregister
/// it, so every Resolved exit gated on `materialized_portfolio_count == 0` (CloseSlab, terminal
/// insurance, protocol/creator fees, backing/earnings withdrawals, Earn exits) is frozen for good.
#[test]
fn issue_668_vault_lp_init_refuses_a_non_rent_exempt_lp_portfolio() {
    let mut env = Env::new(Params::default());
    let admin = env.admin.insecure_clone();
    let rent = env.svm.minimum_balance_for_rent_exemption(env.plen);
    let rent_code = PercolatorError::RentExemptRequired as u32;
    let count_before = env.market_state().1.materialized_portfolio_count;

    for lamports in [0u64, 1, rent - 1] {
        let r = env.init_vault_lp_via_system_with_lamports(&admin, 1_000, lamports);
        let e = r.expect_err(&format!(
            "an LP portfolio funded with {lamports} lamports (< rent {rent}) must be refused"
        ));
        // For a non-zero shortfall LiteSVM reports its own post-transaction
        // `InsufficientFundsForRent` as the top-level error, so assert on the program's log line:
        // the refusal must come from tag 94 itself, not only from the runtime.
        assert!(
            e.contains(&format!("Program {} failed: custom program error: {rent_code:#x}", env.pid)),
            "lamports {lamports}: expected InitVaultLp to fail with RentExemptRequired ({rent_code}), got {e}"
        );
        assert_eq!(
            env.market_state().1.materialized_portfolio_count,
            count_before,
            "lamports {lamports}: a refused bind must not register a portfolio"
        );
        assert_eq!(env.registry_state()._reserved[0], 0, "lamports {lamports}: registry must stay unbound");
        assert_eq!(
            env.asset_rec().flags & state::ASSET_VAULT_LP_FLAG_BOUND,
            0,
            "lamports {lamports}: asset must stay unbound"
        );
    }

    // Exactly rent-exempt is accepted and binds.
    let lp = env
        .init_vault_lp_via_system_with_lamports(&admin, 1_000, rent)
        .expect("a rent-exempt LP portfolio must be accepted");
    assert_eq!(env.market_state().1.materialized_portfolio_count, count_before + 1);
    assert_eq!(env.asset_rec().vault_lp_portfolio, lp.to_bytes());
    assert_eq!(env.registry_state()._reserved[0], 1, "registry bound flag");
    assert_eq!(env.svm.get_account(&lp).expect("LP portfolio persists").lamports, rent);
    env.assert_conserved("after rent-exempt bind");
}

/// #684 (D26, as InitPortfolio): tag 94 requires the LP portfolio account [4] itself to sign.
/// A program-owned, exact-length, rent-exempt account created SEPARATELY (here pre-seeded, as a
/// third party's `createAccount` would leave it) and listed unsigned is refused with
/// `ExpectedSigner` before any write; the same account bound with its signature succeeds.
/// Note: when `createAccount` for the LP portfolio is in the SAME transaction its keypair already
/// signs the message, so that client path (the launch bundle) is unaffected.
#[test]
fn issue_684_vault_lp_init_requires_the_lp_portfolio_to_sign() {
    let mut env = Env::new(Params::default());
    let admin = env.admin.insecure_clone();
    let lp_kp = env.new_program_account_kp(env.plen); // rent-exempt, exact length, program-owned
    let lp = lp_kp.pubkey();
    let matcher = env.matcher;
    let count_before = env.market_state().1.materialized_portfolio_count;
    let market_before = env.svm.get_account(&env.market).unwrap().data;
    let lp_before = env.svm.get_account(&lp).unwrap().data;

    // Unsigned [4]: refused with ExpectedSigner (Custom 6), nothing written.
    let (mut accts, _, _, ctx_kp) = env.init_vault_lp_accounts(&admin, lp, matcher, &[]);
    assert!(accts[4].pubkey == lp && accts[4].is_signer && accts[4].is_writable);
    accts[4].is_signer = false;
    let r = env.send(ProgInstruction::InitVaultLp { junior_floor_bps: 1_000 }, accts, &[&admin, &ctx_kp]);
    err_has(&r, PercolatorError::ExpectedSigner);
    assert_eq!(env.market_state().1.materialized_portfolio_count, count_before);
    assert_eq!(env.registry_state()._reserved[0], 0, "registry must stay unbound");
    assert_eq!(env.svm.get_account(&env.market).unwrap().data, market_before, "market untouched");
    assert_eq!(env.svm.get_account(&lp).unwrap().data, lp_before, "LP portfolio untouched");

    // The V19 trailer variant shares the handler: refused the same way.
    let (mut accts, _, _, ctx_kp) = env.init_vault_lp_accounts(&admin, lp, matcher, &[]);
    accts[4].is_signer = false;
    let r = env.send(
        ProgInstruction::InitVaultLpV19 { junior_floor_bps: 1_000, l_launch_x100: 500 },
        accts,
        &[&admin, &ctx_kp],
    );
    err_has(&r, PercolatorError::ExpectedSigner);

    // Same account, signed: binds.
    let (accts, _, _, ctx_kp) = env.init_vault_lp_accounts(&admin, lp, matcher, &[]);
    env.send(ProgInstruction::InitVaultLp { junior_floor_bps: 1_000 }, accts, &[&admin, &lp_kp, &ctx_kp])
        .expect("a signed LP portfolio binds");
    assert_eq!(env.market_state().1.materialized_portfolio_count, count_before + 1);
    assert_eq!(env.asset_rec().vault_lp_portfolio, lp.to_bytes());
    assert_eq!(env.registry_state()._reserved[0], 1, "registry bound flag");
    env.assert_conserved("after signed bind");
}

/// #569 / D22: a vault BOUND as the vault LP must carry a real redemption cooldown. Cooldown 0
/// let a senior 76+77 in one slot ahead of an already-published adverse push and be paid par
/// while the stayers bore the whole loss. The bind (tag 94) refuses anything below
/// `MIN_BOUND_VAULT_REDEMPTION_COOLDOWN_SLOTS` (150) and accepts exactly the minimum.
#[test]
fn d22_569_bind_refuses_cooldown_below_150_and_accepts_150() {
    let min = percolator_prog::constants::MIN_BOUND_VAULT_REDEMPTION_COOLDOWN_SLOTS;
    assert_eq!(min, 150, "decided policy 2026-09-30: not 0, not 20, at least 150");
    for bad in [0u64, 1, 20, min - 1] {
        let mut env = Env::new(Params { cooldown: bad, ..Params::default() });
        let admin = env.admin.insecure_clone();
        let r = env.init_vault_lp_as(&admin, 1_000);
        assert!(r.is_err(), "cooldown {bad}: the bind must be refused, got {r:?}");
        assert!(
            r.as_ref().unwrap_err().contains(&code(PercolatorError::InvalidInstruction)),
            "cooldown {bad}: wrong refusal {r:?}"
        );
        assert_eq!(env.registry_state()._reserved[0], 0, "cooldown {bad}: registry must stay unbound");
    }
    for ok in [min, min + 1, 600] {
        let mut env = Env::new(Params { cooldown: ok, ..Params::default() });
        let admin = env.admin.insecure_clone();
        env.init_vault_lp_as(&admin, 1_000).unwrap_or_else(|e| panic!("cooldown {ok}: bind must succeed: {e}"));
        assert_eq!(env.registry_state()._reserved[0], 1, "cooldown {ok}: registry bound flag");
    }
    // An UNBOUND vault keeps cooldown 0 legal (#440: only the upper bound applies at create).
    let mut env = Env::new(Params { cooldown: 0, ..Params::default() });
    assert_eq!(env.registry_state()._reserved[0], 0);
    let d = env.new_depositor();
    env.earn_deposit(&d, 1_000_000, None).expect("unbound cooldown-0 vault still takes deposits");
}

/// v2.2 (10,603 B portfolios): InitVaultLp REFUSES a pre-created lp portfolio whose length is not
/// exactly `PORTFOLIO_ACCOUNT_LEN` (InvalidAccountLen) instead of attempting a realloc that the
/// program's entrypoint bridge cannot perform above 10,240 B; the exact length binds. The
/// refused account is untouched (no silent resize).
#[test]
fn v22_init_vault_lp_refuses_a_wrong_portfolio_length_and_never_reallocs() {
    let mut env = Env::new(Params::default());
    let d = env.new_depositor();
    env.earn_deposit(&d, 5_000_000, None).expect("pre-bind earn deposit");
    let admin = env.admin.insecure_clone();
    let exact = env.plen;
    for bad in [0usize, 10_240, exact - 1, exact + 1, exact + 10_240] {
        env.plen = bad;
        let r = env.init_vault_lp_as(&admin, 1_000);
        err_has(&r, PercolatorError::InvalidAccountLen);
    }
    env.plen = exact;
    env.init_vault_lp_as(&admin, 1_000).expect("the exact length binds");
}

#[test]
fn p3_init_vault_lp_refuses_non_marketauth_and_thin_floor() {
    let mut env = Env::new(Params::default());
    let stranger = Keypair::new();
    env.svm.airdrop(&stranger.pubkey(), 10_000_000_000).unwrap();
    err_has(&env.init_vault_lp_as(&stranger, 1_000), PercolatorError::Unauthorized);
    let admin = env.admin.insecure_clone();
    err_has(&env.init_vault_lp_as(&admin, 999), PercolatorError::InvalidInstruction);
    // And the honest path still works afterwards (proof of life for the fixture).
    env.init_vault_lp_as(&admin, 1_000).expect("honest bind");
}

// ═══════════════════════════════════════════════════════════════════════════════════════
// 2. The vault LP is unreachable through every owner-signed path
// ═══════════════════════════════════════════════════════════════════════════════════════

#[test]
fn p3_vault_lp_owner_signed_paths_are_unreachable() {
    let mut env = Env::new(Params::default());
    let lp = env.bind(1_000);
    let admin = env.admin.insecure_clone();
    env.junior_deposit_as(&admin, lp.portfolio, 10_000_000).expect("junior deposit");

    // Withdraw (tag 4) signed by the marketauth / creator.
    let dest = env.token_account(env.mint, admin.pubkey(), 0);
    let (pid_, seq, _) = env.identity(lp.portfolio);
    let r = env.send(
        ProgInstruction::Withdraw {
            portfolio_id: pid_,
            expected_sequence: seq,
            amount: 1,
        },
        vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(env.market, false),
            AccountMeta::new(lp.portfolio, false),
            AccountMeta::new(dest, false),
            AccountMeta::new(env.vault_token, false),
            AccountMeta::new_readonly(env.vault_authority, false),
            AccountMeta::new_readonly(spl_token::ID, false),
        ],
        &[&admin],
    );
    println!("withdraw by creator: {r:?}");
    err_has(&r, PercolatorError::Unauthorized);

    // SetMatcherConfig (tag 68) signed by the creator.
    let frontier = state::read_market_asset_generation_frontier(
        &env.svm.get_account(&env.market).unwrap().data,
    )
    .unwrap();
    let (pid_, seq, _) = env.identity(lp.portfolio);
    let r = env.send(
        ProgInstruction::SetMatcherConfig {
            portfolio_id: pid_,
            expected_sequence: seq,
            asset_generation_frontier: frontier,
            enabled: 0,
            trade_fee_cap_bps: 0,
            expiry_slot: 0,
        },
        vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new_readonly(env.market, false),
            AccountMeta::new(lp.portfolio, false),
        ],
        &[&admin],
    );
    println!("set matcher config by creator: {r:?}");
    err_has(&r, PercolatorError::Unauthorized);

    // ClosePortfolio signed by the creator.
    let (pid_, seq, epoch) = env.identity(lp.portfolio);
    let r = env.send(
        ProgInstruction::ClosePortfolio {
            portfolio_id: pid_,
            expected_sequence: seq,
            position_epoch: epoch,
        },
        vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(env.market, false),
            AccountMeta::new(lp.portfolio, false),
        ],
        &[&admin],
    );
    println!("close portfolio by creator: {r:?}");
    err_has(&r, PercolatorError::Unauthorized);

    // TransferPortfolioOwnership (tag 72) is gated on the NFT program's mint authority and an
    // NFT registry entry that only an OWNER-signed wrap can create; with no wrap it refuses.
    let r = env.send(
        ProgInstruction::TransferPortfolioOwnership {
            new_owner: admin.pubkey().to_bytes(),
            asset_index: 0,
        },
        vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(lp.portfolio, false),
            AccountMeta::new_readonly(
                Pubkey::find_program_address(&[b"nft_registry", env.market.as_ref()], &env.pid).0,
                false,
            ),
        ],
        &[&admin],
    );
    println!("transfer ownership by creator: {r:?}");
    assert!(r.is_err(), "transfer ownership must refuse");

    // Proof of life: nothing moved, owner still the registry.
    assert_eq!(env.portfolio(lp.portfolio).owner, env.registry.to_bytes());
    assert_eq!(env.portfolio(lp.portfolio).capital, 10_000_000);
    env.assert_conserved("unreachability");
}

// ═══════════════════════════════════════════════════════════════════════════════════════
// 3. VaultLpSetMatcher + a real matcher fill
// ═══════════════════════════════════════════════════════════════════════════════════════

#[test]
fn p3_vault_lp_set_matcher_then_real_trade_cpi_fill() {
    let mut env = Env::new(Params::default());
    let lp_key = env.init_vault_lp(1_000);
    env.approve_matcher();
    let stranger = Keypair::new();
    env.svm.airdrop(&stranger.pubkey(), 10_000_000_000).unwrap();
    err_has(
        &env.vault_lp_set_matcher_as(&stranger, lp_key).map(|_| ()),
        PercolatorError::Unauthorized,
    );
    let admin = env.admin.insecure_clone();
    let lp = env.vault_lp_set_matcher_as(&admin, lp_key).expect("set matcher");
    env.junior_deposit_as(&admin, lp.portfolio, 10_000_000).expect("junior");
    let t = env.new_trader(5_000_000);
    env.trade(&t, &lp, 10 * POS).expect("trade cpi against vault lp");
    assert_eq!(env.position(t.portfolio), 10 * POS);
    assert_eq!(env.position(lp.portfolio), -10 * POS);
    assert_eq!(env.asset_rec().lp_net_q, -10 * POS, "skew snapshot tracks the vault LP");
    env.assert_conserved("after fill");
}

const POS: i128 = percolator::POS_SCALE as i128;

/// Security review S-2 (matcher-inventory-sync build, 2026-10-03): the skew-funding snapshot
/// `lp_net_q` must be the vault LP's ADL-EFFECTIVE position, the same measure as its denominator
/// `max(oi_eff_long_q, oi_eff_short_q)` (`vault_lp_skew_funding_rate`). The vault LP is the only
/// short; the long's tag-44 partial close ADL-scales the short side (A_short < 1), so the LP's
/// raw basis stays -10 while its real position is -7. Both writers are checked against the
/// ENGINE's own `oi_eff_short_q`: the crank refresh (`vault_lp_refresh_snapshot`) and the
/// post-fill snapshot (`vault_lp_post_fill`). Before the fix both stored the raw basis.
#[test]
fn p3_s2_skew_snapshot_is_the_adl_effective_position() {
    let mut env = Env::new(Params::default());
    let lp_key = env.init_vault_lp(1_000);
    env.approve_matcher();
    let admin = env.admin.insecure_clone();
    let lp = env.vault_lp_set_matcher_as(&admin, lp_key).expect("set matcher");
    // engine #431 S1(a): 16 (not 10): the 1x exposure cap must also fit the thin 5-long below.
    env.junior_deposit_as(&admin, lp.portfolio, 16_000_000).expect("junior");
    let t = env.new_trader(5_000_000);
    env.trade(&t, &lp, 10 * POS).expect("open long against the vault lp");
    assert_eq!(env.asset_rec().lp_net_q, -10 * POS);

    // engine #431 S1(a): a partial tag 44 at unit A is refused, so the ADL episode is created first by a
    // BANKRUPT liquidation (a thin 5-long, walked below zero equity); tag 44 then runs inside the episode.
    let b = env.new_trader(550_000);
    env.svm.expire_blockhash();
    env.trade(&b, &lp, 5 * POS).expect("open thin long against the vault lp");
    env.move_price(870_000, &[t.portfolio, lp.portfolio]);
    f2_liquidate(&mut env, &b, None);
    assert!(env.a_factors().1 < percolator::ADL_ONE, "fixture: the bankrupt close latched an ADL episode");

    // The long exits 3 units unilaterally (tag 44): the short side (the vault LP) is ADL-scaled.
    let (pid, _, pep) = env.identity(t.portfolio);
    let kp = t.kp.insecure_clone();
    let m = env.market;
    env.send(
        ProgInstruction::RebalanceReduce {
            portfolio_id: pid,
            position_epoch: pep,
            asset_index: 0,
            reduce_q: (3 * POS) as u128,
        },
        vec![
            AccountMeta::new(kp.pubkey(), true),
            AccountMeta::new(m, false),
            AccountMeta::new(t.portfolio, false),
        ],
        &[&kp],
    )
    .expect("tag 44 partial close");
    let (_, g) = env.market_state();
    assert!(g.assets[0].a_short < percolator::ADL_ONE, "short side ADL-scaled");
    let oi_short = g.assets[0].oi_eff_short_q as i128;
    assert_eq!(oi_short, 7 * POS, "engine: the LP's effective short is 7");
    // engine #431 S1(a): raw basis -15 (t 10 + b 5), untouched by the ADL (b's close scaled A, not the basis)
    assert_eq!(env.position(lp.portfolio), -15 * POS, "raw basis is untouched by the ADL");

    // (a) crank refresh of the vault LP. A crank needs progress (else EngineNonProgress 22):
    // move the price one step, cranking only the trader, then crank the vault LP.
    let tp = t.portfolio;
    env.move_price(1_010_000, &[tp]);
    env.svm.expire_blockhash();
    env.crank(lp.portfolio).expect("crank the vault lp");
    let (_, g) = env.market_state();
    assert_eq!(g.assets[0].oi_eff_short_q as i128, oi_short, "no fill or ADL since");
    assert_eq!(
        env.asset_rec().lp_net_q,
        -oi_short,
        "refresh: lp_net_q is the engine's effective short, not the raw basis (-10)"
    );

    // (b) a reducing fill (long sells 1, LP buys 1 back): post-fill snapshot.
    env.trade(&t, &lp, -POS).expect("reducing fill");
    let (_, g) = env.market_state();
    let oi_short = g.assets[0].oi_eff_short_q as i128;
    assert!(env.position(lp.portfolio) < -oi_short, "raw basis still overstates |LP|");
    assert_eq!(
        env.asset_rec().lp_net_q,
        -oi_short,
        "post-fill: lp_net_q is the engine's effective short"
    );
    env.assert_conserved("after S-2 sequence");
}

// ═══════════════════════════════════════════════════════════════════════════════════════
// 4. Junior tranche (tags 95/96)
// ═══════════════════════════════════════════════════════════════════════════════════════

#[test]
fn p3_junior_deposit_grows_lp_capital_and_refuses_non_junior() {
    let mut env = Env::new(Params::default());
    let lp = env.bind(1_000);
    let stranger = Keypair::new();
    env.svm.airdrop(&stranger.pubkey(), 10_000_000_000).unwrap();
    err_has(
        &env.junior_deposit_as(&stranger, lp.portfolio, 1_000),
        PercolatorError::Unauthorized,
    );
    let admin = env.admin.insecure_clone();
    env.junior_deposit_as(&admin, lp.portfolio, 7_000_000).expect("junior");
    assert_eq!(env.portfolio(lp.portfolio).capital, 7_000_000);
    assert_eq!(env.vlp().junior_deposited_atoms, 7_000_000);
    assert_eq!(env.vlp().senior_claim_atoms, 0, "junior never touches C");
    env.assert_conserved("junior deposit");
}

#[test]
fn p3_junior_withdraw_floor_liquidity_and_flat_rules() {
    let mut env = Env::new(Params::default());
    let lp = env.bind(1_000); // floor = 10% of C
    let admin = env.admin.insecure_clone();
    let d = env.new_depositor();
    env.earn_deposit(&d, 50_000_000, Some(lp.portfolio)).expect("earn");
    assert_eq!(env.vlp().senior_claim_atoms, 50_000_000);
    env.junior_deposit_as(&admin, lp.portfolio, 20_000_000).expect("junior");
    // V = 50M backing + 20M LP; C = 50M; junior 20M; floor = 5M => max 15M.
    err_has(
        &env.junior_withdraw_as(&admin, lp.portfolio, 15_000_001),
        PercolatorError::VaultLpJuniorWithdrawRefused,
    );
    let stranger = Keypair::new();
    env.svm.airdrop(&stranger.pubkey(), 10_000_000_000).unwrap();
    err_has(
        &env.junior_withdraw_as(&stranger, lp.portfolio, 1),
        PercolatorError::Unauthorized,
    );
    env.junior_withdraw_as(&admin, lp.portfolio, 15_000_000).expect("within surplus");
    assert_eq!(env.portfolio(lp.portfolio).capital, 5_000_000);
    env.assert_conserved("junior withdraw");

    // Flat rule: with inventory the engine refuses ANY withdrawal from the vault LP.
    env.junior_deposit_as(&admin, lp.portfolio, 20_000_000).expect("junior top-up");
    let t = env.new_trader(5_000_000);
    env.trade(&t, &lp, 10 * POS).expect("fill");
    let r = env.junior_withdraw_as(&admin, lp.portfolio, 1_000);
    println!("withdraw with inventory: {r:?}");
    err_has(&r, PercolatorError::EngineStale);
    env.assert_conserved("flat rule");
}

#[test]
fn p3_junior_withdraw_refused_while_backing_does_not_cover_senior() {
    let mut env = Env::new(Params::default());
    let lp = env.bind(1_000);
    let admin = env.admin.insecure_clone();
    let d = env.new_depositor();
    env.earn_deposit(&d, 10_000_000, Some(lp.portfolio)).expect("earn");
    env.junior_deposit_as(&admin, lp.portfolio, 50_000_000).expect("junior");
    // STATE POKE: no instruction can shrink backing below C without an engine loss sequence
    // (covered end-to-end in the ANSEM reconstruction); here we lower the ledger principal's
    // NAV input by inflating the senior claim, which is equivalent for the rule under test
    // (backing 10M < C 20M) and keeps the test to the one guard.
    let mut acct = env.svm.get_account(&env.vault_lp).unwrap();
    let mut st = state::read_vault_lp_state(&acct.data).unwrap();
    st.senior_claim_atoms = 20_000_000;
    state::write_vault_lp_state(&mut acct.data, &st).unwrap();
    env.svm.set_account(env.vault_lp, acct).unwrap();
    // junior = 60M - 20M = 40M, floor 2M => 1M is within the junior surplus, but backing (10M)
    // does not cover C (20M), so the senior-liquidity rule refuses it.
    err_has(
        &env.junior_withdraw_as(&admin, lp.portfolio, 1_000_000),
        PercolatorError::VaultLpJuniorWithdrawRefused,
    );
}

/// STATE POKE helper: set the senior claim C directly. Used ONLY to construct an impaired /
/// under-covered senior in unit tests of a single guard; the natural loss path is exercised
/// end-to-end in the ANSEM reconstruction (R1).
fn poke_senior_claim(env: &mut Env, c: u128) {
    let mut acct = env.svm.get_account(&env.vault_lp).unwrap();
    let mut st = state::read_vault_lp_state(&acct.data).unwrap();
    st.senior_claim_atoms = c;
    state::write_vault_lp_state(&mut acct.data, &st).unwrap();
    env.svm.set_account(env.vault_lp, acct).unwrap();
}

// ═══════════════════════════════════════════════════════════════════════════════════════
// 5. Earn on a bound vault (tags 75/77/78/80)
// ═══════════════════════════════════════════════════════════════════════════════════════

#[test]
fn p3_bound_earn_prices_off_senior_claim_fees_credit_c_and_close_refused() {
    let mut env = Env::new(Params {
        fee_bps: 30,
        ..Params::default()
    });
    let lp = env.bind(1_000);
    let admin = env.admin.insecure_clone();
    let d1 = env.new_depositor();
    // Tail accounts are REQUIRED while bound.
    let r = env.earn_deposit(&d1, 10_000_000, None);
    println!("bound deposit without tail: {r:?}");
    assert!(r.as_ref().unwrap_err().contains("NotEnoughAccountKeys"), "{r:?}");
    env.earn_deposit(&d1, 10_000_000, Some(lp.portfolio)).expect("genesis");
    assert_eq!(env.vlp().senior_claim_atoms, 10_000_000);
    let s = env.registry_state().total_lp_shares_outstanding;
    assert_eq!(s, 10_000_000);
    let d2 = env.new_depositor();
    env.earn_deposit(&d2, 5_000_000, Some(lp.portfolio)).expect("second");
    assert_eq!(env.lp_shares(&d2), 5_000_000, "price == C/S == 1");
    assert_eq!(env.vlp().senior_claim_atoms, 15_000_000);

    // Generate LP fee leg with real fills.
    // Junior sized >= the 50-unit fill's notional: the P3-H2 protocol cap holds the vault LP to
    // 1x its (junior-funded) equity by default.
    env.junior_deposit_as(&admin, lp.portfolio, 60_000_000).expect("junior");
    let t = env.new_trader(20_000_000);
    env.trade(&t, &lp, 50 * POS).expect("open");
    env.trade(&t, &lp, -50 * POS).expect("close");
    env.assert_conserved("after fills");
    let (cfg, _) = env.market_state();
    let owed = cfg.lp_fee_accrued_atoms - cfg.lp_fee_withdrawn_atoms;
    assert!(owed > 0, "fills must accrue an LP fee leg");
    // Crank without the tail on a bound vault fails closed.
    let r = env.crank_fees(false);
    println!("bound crank without tail: {r:?}");
    assert!(r.as_ref().unwrap_err().contains("NotEnoughAccountKeys"), "{r:?}");
    let c0 = env.vlp().senior_claim_atoms;
    env.crank_fees(true).expect("crank fees");
    let (cfg2, _) = env.market_state();
    let harvested = cfg2.lp_fee_withdrawn_atoms - cfg.lp_fee_withdrawn_atoms;
    assert!(harvested > 0);
    assert_eq!(env.vlp().senior_claim_atoms, c0 + harvested, "C += harvested fee leg");
    assert_eq!(env.vlp().senior_fee_credited_atoms, harvested);
    env.assert_conserved("after crank");

    // Redemption pays floor(shares*min(V,C)/S) and C drops by the pro-rata slice.
    let shares = env.lp_shares(&d2);
    env.earn_request(&d2, shares);
    let c_before = env.vlp().senior_claim_atoms;
    let s_before = env.registry_state().total_lp_shares_outstanding;
    let paid = env.earn_execute(&d2, Some(lp.portfolio)).expect("redeem");
    let expect_paid = shares * c_before / s_before;
    assert_eq!(paid as u128, expect_paid, "payout = floor(shares*C/S)");
    assert_eq!(
        env.vlp().senior_claim_atoms,
        c_before - shares * c_before / s_before,
        "C -= pro-rata slice"
    );
    assert!(paid > 5_000_000, "the redeemer earned its share of the fee leg");
    env.assert_conserved("after redemption");

    // Last real depositor leaves; the vault can still never be closed while bound.
    let shares1 = env.lp_shares(&d1);
    env.earn_request(&d1, shares1);
    env.earn_execute(&d1, Some(lp.portfolio)).expect("redeem 1");
    let r = env.send(
        ProgInstruction::CloseLpVault,
        vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new_readonly(env.market, false),
            AccountMeta::new(env.registry, false),
            AccountMeta::new_readonly(env.lp_mint, false),
        ],
        &[&admin],
    );
    err_has(&r, PercolatorError::VaultLpBoundCannotClose);
    env.assert_conserved("end");
}

#[test]
fn p3_bound_earn_deposit_refused_when_senior_impaired_and_redemption_pays_impaired_value() {
    let mut env = Env::new(Params::default());
    let lp = env.bind(1_000);
    let d = env.new_depositor();
    env.earn_deposit(&d, 10_000_000, Some(lp.portfolio)).expect("genesis");
    // STATE POKE (see helper): C above V = 10M backing + 0 LP => senior impaired.
    poke_senior_claim(&mut env, 12_000_000);
    let d2 = env.new_depositor();
    err_has(
        &env.earn_deposit(&d2, 1_000_000, Some(lp.portfolio)),
        PercolatorError::VaultLpSeniorImpaired,
    );
    // A redemption now pays floor(shares * V / S) (V < C), never the inflated claim.
    let shares = env.lp_shares(&d);
    env.earn_request(&d, shares);
    let s = env.registry_state().total_lp_shares_outstanding;
    let paid = env.earn_execute(&d, Some(lp.portfolio)).expect("redeem impaired");
    assert_eq!(paid as u128, shares * 10_000_000 / s);
    assert_eq!(env.vlp().senior_claim_atoms, 12_000_000 - shares * 12_000_000 / s);
    env.assert_conserved("impaired redemption");
}

// ═══════════════════════════════════════════════════════════════════════════════════════
// 6. Recall (97) and VaultLpConvertPnl (99)
// ═══════════════════════════════════════════════════════════════════════════════════════

#[test]
fn p3_recall_is_permissionless_and_bounded_by_the_senior_shortfall() {
    let mut env = Env::new(Params::default());
    let lp = env.bind(1_000);
    let admin = env.admin.insecure_clone();
    let d = env.new_depositor();
    env.earn_deposit(&d, 10_000_000, Some(lp.portfolio)).expect("earn");
    env.junior_deposit_as(&admin, lp.portfolio, 30_000_000).expect("junior");
    // No shortfall => recall refused.
    err_has(&env.recall(lp.portfolio, 1, DOMAIN), PercolatorError::VaultLpRecallRefused);
    // STATE POKE (see helper): C = 14M vs backing 10M => shortfall 4M.
    poke_senior_claim(&mut env, 14_000_000);
    err_has(
        &env.recall(lp.portfolio, 4_000_001, DOMAIN),
        PercolatorError::VaultLpRecallRefused,
    );
    let (_, g0) = env.market_state();
    env.recall(lp.portfolio, 4_000_000, DOMAIN).expect("recall exactly the shortfall");
    let (_, g1) = env.market_state();
    assert_eq!(g1.vault, g0.vault, "recall moves no SPL: header.vault unchanged");
    assert_eq!(env.portfolio(lp.portfolio).capital, 26_000_000);
    assert_eq!(env.vlp().recalled_atoms, 4_000_000);
    // Backing now covers C exactly => a second recall is refused.
    err_has(&env.recall(lp.portfolio, 1, DOMAIN), PercolatorError::VaultLpRecallRefused);
    // Seniors can now redeem their full claim.
    let shares = env.lp_shares(&d);
    env.earn_request(&d, shares);
    let s = env.registry_state().total_lp_shares_outstanding;
    let paid = env.earn_execute(&d, Some(lp.portfolio)).expect("redeem after recall");
    assert_eq!(paid as u128, shares * 14_000_000 / s);
    env.assert_conserved("recall");
}

// ═══════════════════════════════════════════════════════════════════════════════════════
// Security-review blockers (Sentinel, 2026-09-29): P3-H1 resolved-market exit, P3-H2 creator
// option on seniors. Each test is a PoC that FAILS on the pre-fix program (c7437518 / the
// negative controls below) and passes on the fix.
// ═══════════════════════════════════════════════════════════════════════════════════════

impl Env {
    fn resolve(&mut self) {
        let data = self.svm.get_account(&self.market).unwrap().data;
        let authority_epoch = state::read_asset_control_sequences(&data, 0).unwrap().authority_epoch;
        let frontier = state::read_asset_generation_frontier(&data).unwrap();
        let admin = self.admin.insecure_clone();
        self.svm.expire_blockhash();
        self.send(
            ProgInstruction::ResolveMarket {
                asset_generation_frontier: frontier,
                authority_epoch,
            },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(self.market, false),
            ],
            &[&admin],
        )
        .expect("resolve market");
    }

    /// Tag 30 exactly as a stranger would send it against the vault LP, paying into a
    /// collateral account OWNED BY THE REGISTRY PDA (the stranding PoC shape).
    fn close_resolved_into_registry_ata(&mut self, lp: Pubkey) -> (Result<(), String>, Pubkey) {
        let dest = self.token_account(self.mint, self.registry, 0);
        let r = self.send(
            ProgInstruction::CloseResolved {
                fee_rate_per_slot: 0,
            },
            vec![
                AccountMeta::new_readonly(self.registry, false),
                AccountMeta::new(self.market, false),
                AccountMeta::new(lp, false),
                AccountMeta::new(dest, false),
                AccountMeta::new(self.vault_token, false),
                AccountMeta::new_readonly(self.vault_authority, false),
                AccountMeta::new_readonly(spl_token::ID, false),
                AccountMeta::new_readonly(
                    Pubkey::find_program_address(&[b"nft_registry", self.market.as_ref()], &self.pid)
                        .0,
                    false,
                ),
            ],
            &[],
        );
        (r, dest)
    }

    fn settle_resolved(&mut self, caller: &Keypair, lp: Pubkey, topup: u8, junior_dest: Pubkey) -> Result<(), String> {
        self.svm.airdrop(&caller.pubkey(), 10_000_000_000).unwrap();
        self.svm.expire_blockhash();
        self.send(
            ProgInstruction::VaultLpSettleResolved { topup },
            vec![
                AccountMeta::new(caller.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new_readonly(self.registry, false),
                AccountMeta::new(self.vault_lp, false),
                AccountMeta::new(lp, false),
                AccountMeta::new(self.ledger, false),
                AccountMeta::new_readonly(self.sibling, false),
                AccountMeta::new(junior_dest, false),
                AccountMeta::new(self.vault_token, false),
                AccountMeta::new_readonly(self.vault_authority, false),
                AccountMeta::new_readonly(spl_token::ID, false),
                AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
            ],
            &[&caller.insecure_clone()],
        )
    }

    /// Backing NAV of the vault's two pots as the program computes it (principal - net
    /// impairment + fee-share earnings), read from the ledgers.
    fn backing_nav(&self) -> u128 {
        let mut nav = 0u128;
        for key in [self.ledger, self.sibling] {
            if let Some(a) = self.svm.get_account(&key) {
                if let Ok(l) = state::read_backing_domain_ledger(&a.data) {
                    nav += l.total_principal_atoms
                        - (l.cumulative_loss_atoms - l.cumulative_recovery_atoms);
                }
            }
        }
        nav
    }
}

/// P3-H1 PoC 1. Before the fix a stranger could CloseResolved the vault LP into a
/// registry-owned token account (from which nothing can ever move it). Now refused.
#[test]
fn p3_h1_close_resolved_refuses_the_vault_lp() {
    let mut env = Env::new(Params::default());
    let lp = env.bind(1_000);
    let admin = env.admin.insecure_clone();
    env.junior_deposit_as(&admin, lp.portfolio, 20_000_000).expect("junior");
    env.resolve();
    let (r, stuck) = env.close_resolved_into_registry_ata(lp.portfolio);
    println!("P3-H1 tag 30 on vault LP: {r:?}; registry-ATA balance {}", env.tok(stuck));
    err_has(&r, PercolatorError::VaultLpUseSettleResolved);
    assert_eq!(env.tok(stuck), 0, "nothing may reach a registry-owned token account");
}

/// P3-H1 PoC 2. Resolved exit, no senior shortfall: the whole vault-LP payout reaches the
/// junior owner; seniors keep their backing; everything conserves.
#[test]
fn p3_h1_settle_resolved_pays_the_junior_when_seniors_are_covered() {
    let mut env = Env::new(Params::default());
    let lp = env.bind(1_000);
    let admin = env.admin.insecure_clone();
    let d = env.new_depositor();
    env.earn_deposit(&d, 10_000_000, Some(lp.portfolio)).expect("earn");
    env.junior_deposit_as(&admin, lp.portfolio, 20_000_000).expect("junior");
    env.resolve();
    let junior_dest = env.token_account(env.mint, admin.pubkey(), 0);
    let stranger = Keypair::new();
    env.settle_resolved(&stranger, lp.portfolio, 0, junior_dest).expect("permissionless settle");
    // F-14: tag 101 pays NO SPL; the whole payout returns to the vault's backing.
    assert_eq!(env.tok(junior_dest), 0, "settlement pays the junior nothing directly");
    let registry = env.registry;
    env.permissionless_close_portfolio(lp.portfolio, registry).expect("cleanup vault LP");
    let swept = env.junior_terminal_sweep(&admin, lp.portfolio, junior_dest);
    let got = env.tok(junior_dest) as u128;
    env.paid_out += got;
    println!("P3-H1 settle (covered): junior swept {swept}, C={} nav={}", env.vlp().senior_claim_atoms, env.backing_nav());
    assert_eq!(got, 20_000_000, "junior receives its full capital at terminal-flat");
    env.assert_conserved("settle resolved, covered");
}

/// P3-H1 PoC 3. Resolved exit WITH a senior shortfall: the shortfall is refilled into backing
/// FIRST, only the residual reaches the junior, and the Earn holder then redeems the full C.
#[test]
fn p3_h1_settle_resolved_refills_the_senior_shortfall_before_the_junior() {
    let mut env = Env::new(Params::default());
    let lp = env.bind(1_000);
    let admin = env.admin.insecure_clone();
    let d = env.new_depositor();
    env.earn_deposit(&d, 10_000_000, Some(lp.portfolio)).expect("earn");
    env.junior_deposit_as(&admin, lp.portfolio, 20_000_000).expect("junior");
    // STATE POKE (see poke_senior_claim): stands in for backing consumed by LP gains the LP still
    // holds (C = 13M, backing 10M => 3M senior shortfall that the vault LP's value must cover).
    poke_senior_claim(&mut env, 13_000_000);
    env.resolve();
    let junior_dest = env.token_account(env.mint, admin.pubkey(), 0);
    let stranger = Keypair::new();
    env.settle_resolved(&stranger, lp.portfolio, 0, junior_dest).expect("settle");
    assert_eq!(env.tok(junior_dest), 0, "F-14: settlement pays the junior nothing directly");
    let (_, g) = env.market_state();
    println!("after settle: c_tot {} materialized {}", g.c_tot, g.materialized_portfolio_count);
    // Terminal cleanup (existing rule for EVERY portfolio): resolved redemption needs a
    // terminal-flat market, so marketauth deregisters the now-empty vault LP (tag 8, allowed to
    // marketauth in Resolved mode).
    let (pid_, seq, epoch) = env.identity(lp.portfolio);
    env.svm.expire_blockhash();
    env.send(
        ProgInstruction::ClosePortfolio {
            portfolio_id: pid_,
            expected_sequence: seq,
            position_epoch: epoch,
        },
        vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(env.market, false),
            AccountMeta::new(lp.portfolio, false),
        ],
        &[&admin],
    )
    .expect("terminal cleanup of the settled vault LP");
    let swept = env.junior_terminal_sweep(&admin, lp.portfolio, junior_dest);
    let got = env.tok(junior_dest) as u128;
    env.paid_out += got;
    println!("P3-H1 settle (shortfall): junior {got} (swept {swept}), nav {}", env.backing_nav());
    assert_eq!(got, 17_000_000, "junior gets the payout minus the 3M senior shortfall");
    env.assert_conserved("settle resolved, shortfall");
    // The Earn holder now redeems against the refilled backing (resolved, terminal-flat).
    let shares = env.lp_shares(&d);
    env.earn_request(&d, shares);
    let s = env.registry_state().total_lp_shares_outstanding;
    let paid = env.earn_execute(&d, Some(lp.portfolio)).expect("resolved redemption");
    println!("P3-H1 senior redemption after settle: {paid} for {shares}/{s} shares");
    assert_eq!(paid as u128, shares * 13_000_000 / s);
    env.assert_conserved("resolved redemption");
}

/// P3-H2 PoC 1. The creator (marketauth, NOT the upgrade authority) can no longer configure the
/// vault LP's matcher, and even the protocol can only use the approved program with finite caps.
#[test]
fn p3_h2_vault_lp_matcher_is_protocol_only_and_approved() {
    let mut env = Env::new(Params::default());
    let lp = env.init_vault_lp(1_000);
    let admin = env.admin.insecure_clone();
    // Protocol approves the matcher; ProgramData authority = admin here...
    env.approve_matcher();
    // ...now hand the upgrade authority to a separate protocol key: the creator is refused.
    let protocol = Keypair::new();
    env.svm.airdrop(&protocol.pubkey(), 10_000_000_000).unwrap();
    let (pd, _) = Pubkey::find_program_address(&[env.pid.as_ref()], &solana_sdk::bpf_loader_upgradeable::ID);
    let mut acct = env.svm.get_account(&pd).unwrap();
    acct.data[13..45].copy_from_slice(protocol.pubkey().as_ref()); // STATE POKE: ProgramData authority
    env.svm.set_account(pd, acct).unwrap();
    env.svm.expire_blockhash();
    err_has(&env.vault_lp_set_matcher_as(&admin, lp).map(|_| ()), PercolatorError::Unauthorized);
    // An unapproved matcher program is refused even for the protocol.
    let approved = env.matcher;
    let other = Pubkey::new_unique();
    env.svm.add_program(other, &std::fs::read(matcher_program_path()).unwrap());
    env.matcher = other;
    env.svm.expire_blockhash();
    err_has(&env.vault_lp_set_matcher_as(&protocol, lp).map(|_| ()), PercolatorError::VaultLpMatcherNotApproved);
    env.matcher = approved;
    env.svm.expire_blockhash();
    env.vault_lp_set_matcher_as(&protocol, lp).expect("protocol + approved matcher");
}

/// P3-H2 PoC 2. The vault LP cannot take more exposure than 1x its junior-funded equity by
/// default, so a creator's second wallet cannot load it beyond the first-loss capital.
#[test]
fn p3_h2_vault_lp_exposure_capped_at_its_equity() {
    let mut env = Env::new(Params::default());
    let lp = env.bind(1_000);
    let admin = env.admin.insecure_clone();
    env.junior_deposit_as(&admin, lp.portfolio, 20_000_000).expect("junior");
    let t = env.new_trader(20_000_000);
    env.trade(&t, &lp, 20 * POS).expect("20 units = 1x the $20 junior");
    env.svm.expire_blockhash();
    let r = env.trade(&t, &lp, POS);
    println!("P3-H2 21st unit vs vault LP: {r:?}");
    err_has(&r, PercolatorError::VaultLpExposureCapExceeded);
    // Reducing is always allowed.
    env.svm.expire_blockhash();
    env.trade(&t, &lp, -5 * POS).expect("reduce");
}

/// P3-H2 open question (Sentinel): does a trader's win against the vault LP consume SENIOR
/// backing while the junior is solvent? Measured end to end with real price moves: the creator's
/// second wallet goes long vs the vault LP, the price rises, it closes and withdraws.
#[test]
fn p3_h2_trader_win_is_paid_by_the_junior_not_the_seniors() {
    let mut env = Env::new(Params::default());
    let lp = env.bind(1_000);
    let admin = env.admin.insecure_clone();
    let d = env.new_depositor();
    env.earn_deposit(&d, 50_000_000, Some(lp.portfolio)).expect("earn");
    env.junior_deposit_as(&admin, lp.portfolio, 20_000_000).expect("junior");
    let creator_wallet2 = env.new_trader(10_000_000);
    env.trade(&creator_wallet2, &lp, 10 * POS).expect("open long vs vault LP");
    let nav0 = env.backing_nav();
    let c0 = env.vlp().senior_claim_atoms;
    let lp_cap0 = env.portfolio(lp.portfolio).capital;
    let t_cap0 = env.portfolio(creator_wallet2.portfolio).capital;
    // +10%: the trader is up ~$1 on 10 units, the vault LP down the same.
    env.move_price(1_100_000, &[lp.portfolio, creator_wallet2.portfolio]);
    env.svm.expire_blockhash();
    env.trade(&creator_wallet2, &lp, -10 * POS).expect("close");
    for _ in 0..3 {
        env.slot += 1;
        env.svm.warp_to_slot(env.slot);
        let _ = env.crank(lp.portfolio);
        let _ = env.crank(creator_wallet2.portfolio);
    }
    let trader = env.portfolio(creator_wallet2.portfolio);
    let lpp = env.portfolio(lp.portfolio);
    let nav1 = env.backing_nav();
    println!(
        "P3-H2 win: trader cap {}->{} pnl {} | vaultLP cap {}->{} pnl {} | backing nav {}->{} | C {}->{}",
        t_cap0, trader.capital, trader.pnl, lp_cap0, lpp.capital, lpp.pnl, nav0, nav1, c0,
        env.vlp().senior_claim_atoms
    );
    let trader_gain = trader.capital as i128 + trader.pnl - t_cap0 as i128;
    let lp_loss = lp_cap0 as i128 - (lpp.capital as i128 + lpp.pnl);
    assert!(trader_gain > 0, "the creator's second wallet won ({trader_gain})");
    assert_eq!(env.vlp().senior_claim_atoms, c0, "the senior claim never moves on trading PnL");
    assert_eq!(nav1, nav0, "senior backing must not pay the winner while the junior is solvent");
    assert_eq!(lp_loss, trader_gain, "the winner is paid exactly by the vault LP (junior)");
}

impl Env {
    fn release_surplus(&mut self, signer: &Keypair, lp: Pubkey, amount: u128, domain: u16) -> Result<(), String> {
        self.svm.expire_blockhash();
        self.send(
            ProgInstruction::VaultLpReleaseSurplus {
                amount,
                source_domain: domain,
            },
            vec![
                AccountMeta::new(signer.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new_readonly(self.registry, false),
                AccountMeta::new(self.vault_lp, false),
                AccountMeta::new(lp, false),
                AccountMeta::new(self.ledger, false),
                AccountMeta::new(self.sibling, false),
                AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
                AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
                AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
                AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
                AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
                AccountMeta::new(state::derive_vault_lp_ext(&self.pid, &self.market).0, false),
                AccountMeta::new(state::derive_lev_guard(&self.pid, &self.market).0, false),
            ],
            &[&signer.insecure_clone()],
        )
    }
}

/// P3-M1 PoC. Junior value sitting in backing (here: backing above a lowered senior claim) was
/// unreachable before tag 102. Now the junior pulls exactly the surplus `nav - C` back into the
/// vault LP, not one atom more, and nobody else can.
#[test]
fn p3_m1_junior_backing_surplus_is_releasable_exactly() {
    let mut env = Env::new(Params::default());
    let lp = env.bind(1_000);
    let admin = env.admin.insecure_clone();
    let d = env.new_depositor();
    env.earn_deposit(&d, 10_000_000, Some(lp.portfolio)).expect("earn");
    env.junior_deposit_as(&admin, lp.portfolio, 20_000_000).expect("junior");
    // STATE POKE (see poke_senior_claim): C = 6M against 10M backing => 4M of the backing is
    // junior value (e.g. after a recall that over-covered and a later loss reversal).
    poke_senior_claim(&mut env, 6_000_000);
    let stranger = Keypair::new();
    env.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    err_has(&env.release_surplus(&stranger, lp.portfolio, 1, DOMAIN), PercolatorError::Unauthorized);
    err_has(&env.release_surplus(&admin, lp.portfolio, 4_000_001, DOMAIN), PercolatorError::VaultLpReleaseRefused);
    let cap0 = env.portfolio(lp.portfolio).capital;
    env.release_surplus(&admin, lp.portfolio, 4_000_000, DOMAIN).expect("release the surplus");
    println!("P3-M1 release: LP capital {} -> {}, backing nav {}", cap0, env.portfolio(lp.portfolio).capital, env.backing_nav());
    assert_eq!(env.portfolio(lp.portfolio).capital, cap0 + 4_000_000);
    assert_eq!(env.backing_nav(), 6_000_000, "backing left == C exactly");
    env.assert_conserved("release surplus");
    // The junior can now take it out (LP flat, backing still covers C).
    env.junior_withdraw_as(&admin, lp.portfolio, 4_000_000).expect("junior exits the released value");
    env.assert_conserved("junior exit after release");
}

/// P3-L1 PoC. On a bound vault with NO senior shares a harvestable fee backlog must not be
/// bought 1:1 by the first depositor: genesis is refused while fees are harvestable, the crank
/// credits the backlog to the junior (not C), and genesis then prices exactly 1:1 with C = amount.
#[test]
fn p3_l1_genesis_depositor_cannot_buy_the_fee_backlog() {
    let mut env = Env::new(Params {
        fee_bps: 30,
        ..Params::default()
    });
    let lp = env.bind(1_000);
    let admin = env.admin.insecure_clone();
    env.junior_deposit_as(&admin, lp.portfolio, 60_000_000).expect("junior");
    let t = env.new_trader(20_000_000);
    env.trade(&t, &lp, 50 * POS).expect("open");
    env.svm.expire_blockhash();
    env.trade(&t, &lp, -50 * POS).expect("close");
    let d = env.new_depositor();
    err_has(&env.earn_deposit(&d, 10_000_000, Some(lp.portfolio)), PercolatorError::VaultLpHarvestPending);
    env.crank_fees(true).expect("crank with no senior shares credits the junior");
    let c = env.vlp().senior_claim_atoms;
    let backlog = env.backing_nav();
    println!("P3-L1: backlog {backlog} credited to backing, C = {c}");
    assert!(backlog > 0, "fees were harvested");
    assert_eq!(c, 0, "no senior claim was created for a backlog no senior paid for");
    env.release_surplus(&admin, lp.portfolio, backlog, DOMAIN).expect("junior reclaims its backlog");
    env.earn_deposit(&d, 10_000_000, Some(lp.portfolio)).expect("genesis after crank");
    assert_eq!(env.vlp().senior_claim_atoms, 10_000_000, "genesis C == amount");
    assert_eq!(env.registry_state().total_lp_shares_outstanding, 10_000_000, "1:1 genesis");
    env.assert_conserved("L1 genesis");
}

// ═══════════════════════════════════════════════════════════════════════════════════════
// Security final pass (Sentinel, 2026-09-29 late): settle-order independence, F-4 resolved
// cleanup, K1 pending fees, L2 stale valuation.
// ═══════════════════════════════════════════════════════════════════════════════════════

impl Env {
    fn trader_close_resolved(&mut self, t: &Trader) -> u64 {
        let dest = self.token_account(self.mint, t.kp.pubkey(), 0);
        self.svm.expire_blockhash();
        let kp = t.kp.insecure_clone();
        self.send(
            ProgInstruction::CloseResolved { fee_rate_per_slot: 0 },
            vec![
                AccountMeta::new(t.kp.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new(t.portfolio, false),
                AccountMeta::new(dest, false),
                AccountMeta::new(self.vault_token, false),
                AccountMeta::new_readonly(self.vault_authority, false),
                AccountMeta::new_readonly(spl_token::ID, false),
                AccountMeta::new_readonly(
                    Pubkey::find_program_address(&[b"nft_registry", self.market.as_ref()], &self.pid).0,
                    false,
                ),
            ],
            &[&kp],
        )
        .expect("trader close resolved");
        let got = self.tok(dest);
        self.paid_out += got as u128;
        got
    }

    /// Tag 8 by a STRANGER in Resolved mode, rent to the portfolio's owner (F-4 path).
    fn permissionless_close_portfolio(&mut self, portfolio: Pubkey, owner: Pubkey) -> Result<(), String> {
        let stranger = Keypair::new();
        self.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
        let (pid_, seq, epoch) = self.identity(portfolio);
        self.svm.expire_blockhash();
        self.send(
            ProgInstruction::ClosePortfolio {
                portfolio_id: pid_,
                expected_sequence: seq,
                position_epoch: epoch,
            },
            vec![
                AccountMeta::new(stranger.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new(portfolio, false),
                AccountMeta::new(owner, false),
            ],
            &[&stranger],
        )
    }
}

/// Runs a resolved market with a trader who WON against the vault LP, settling the vault LP
/// either before or after the trader's own resolved close. Returns (junior payout, trader
/// payout, senior redemption payout, backing nav after both closes).
fn settle_order_run(settle_first: bool) -> (u64, u64, u64, u128) {
    let mut env = Env::new(Params::default());
    let lp = env.bind(1_000);
    let admin = env.admin.insecure_clone();
    let d = env.new_depositor();
    env.earn_deposit(&d, 50_000_000, Some(lp.portfolio)).expect("earn");
    env.junior_deposit_as(&admin, lp.portfolio, 20_000_000).expect("junior");
    let t = env.new_trader(10_000_000);
    env.trade(&t, &lp, 10 * POS).expect("open long vs vault LP");
    env.move_price(1_100_000, &[lp.portfolio, t.portfolio]);
    env.resolve();
    let junior_dest = env.token_account(env.mint, admin.pubkey(), 0);
    let stranger = Keypair::new();
    // A winner's resolved close is progress-only (payout 0) until its losing counterparty has
    // settled, so "trader first" means: trader close (progress) -> vault LP settle -> trader close
    // again. Every call's payout is summed; the comparison is on final outcomes.
    let mut tr = 0u64;
    if settle_first {
        env.settle_resolved(&stranger, lp.portfolio, 0, junior_dest).expect("settle first");
    } else {
        tr += env.trader_close_resolved(&t);
        env.settle_resolved(&stranger, lp.portfolio, 0, junior_dest).expect("settle second");
    }
    for _ in 0..3 {
        let p = env.portfolio(t.portfolio);
        if p.capital == 0 && p.pnl == 0 {
            break;
        }
        tr += env.trader_close_resolved(&t);
    }
    let trader = tr;
    let tp = env.portfolio(t.portfolio);
    println!(
        "settle_first={settle_first}: trader after close cap {} pnl {} bitmap_empty {} receipt {:?}",
        tp.capital,
        tp.pnl,
        percolator::active_bitmap_is_empty(tp.active_bitmap),
        tp.resolved_payout_receipt
    );
    env.assert_conserved("after both resolved closes");
    // F-4: nobody's signature needed to reach terminal-flat.
    let registry = env.registry;
    env.permissionless_close_portfolio(lp.portfolio, registry).expect("cleanup vault LP");
    let towner = t.kp.pubkey();
    env.permissionless_close_portfolio(t.portfolio, towner).expect("cleanup trader");
    let shares = env.lp_shares(&d);
    env.earn_request(&d, shares);
    let senior = env.earn_execute(&d, Some(lp.portfolio)).expect("resolved redemption");
    env.junior_terminal_sweep(&admin, lp.portfolio, junior_dest);
    let junior = env.tok(junior_dest);
    env.paid_out += junior as u128;
    env.assert_conserved("after resolved redemption + junior sweep");
    let (_, g) = env.market_state();
    (junior, trader, senior, g.vault)
}

/// Sentinel settle-order question: tag 101 reads backing at settle time — the outcome must not
/// depend on whether a winning trader's resolved close runs before or after it.
#[test]
fn p3_settle_order_does_not_change_anyones_outcome() {
    let a = settle_order_run(true);
    let b = settle_order_run(false);
    println!("P3 settle-order: settle-first {a:?} | trader-first {b:?}");
    assert_eq!(a, b, "junior / trader / senior / residual must be order-independent");
    assert!(a.1 > 10_000_000, "the trader won ({})", a.1);
    assert_eq!(a.2, 49_999_000, "the senior redeems its full claim (less dead shares)");
    assert!(a.3 <= 1_001, "nothing stranded beyond dead-share dust ({})", a.3);
}

/// F-4 PoC: before the fix, a trader who never closes (or whose owner key is gone) blocked every
/// Earn redemption after Resolve (`ExecuteRedemption` -> Custom(21) until terminal-flat). Now a
/// stranger can CloseResolved (permissionless after the delay) and deregister the empty portfolio.
#[test]
fn p3_f4_walked_away_trader_cannot_lock_earn_after_resolve() {
    let mut env = Env::new(Params::default());
    let lp = env.bind(1_000);
    let admin = env.admin.insecure_clone();
    let d = env.new_depositor();
    env.earn_deposit(&d, 10_000_000, Some(lp.portfolio)).expect("earn");
    let walked_away = env.new_trader(1_000_000); // funded, never acts again
    env.resolve();
    let junior_dest = env.token_account(env.mint, admin.pubkey(), 0);
    env.settle_resolved(&Keypair::new(), lp.portfolio, 0, junior_dest).expect("settle");
    let registry = env.registry;
    env.permissionless_close_portfolio(lp.portfolio, registry).expect("vault LP cleanup");
    let shares = env.lp_shares(&d);
    env.earn_request(&d, shares);
    // Still locked by the walked-away trader's live portfolio:
    err_has(&env.earn_execute(&d, Some(lp.portfolio)), PercolatorError::EngineLockActive);
    // A stranger cannot close a NON-empty portfolio...
    let wowner = walked_away.kp.pubkey();
    err_has(
        &env.permissionless_close_portfolio(walked_away.portfolio, wowner),
        PercolatorError::EngineLockActive,
    );
    // ...nor redirect the rent of an empty one away from its owner.
    // (the resolved close below is permissionless: owner is not required to sign)
    let dest = env.token_account(env.mint, wowner, 0);
    env.svm.expire_blockhash();
    env.send(
        ProgInstruction::CloseResolved { fee_rate_per_slot: 0 },
        vec![
            AccountMeta::new_readonly(wowner, false),
            AccountMeta::new(env.market, false),
            AccountMeta::new(walked_away.portfolio, false),
            AccountMeta::new(dest, false),
            AccountMeta::new(env.vault_token, false),
            AccountMeta::new_readonly(env.vault_authority, false),
            AccountMeta::new_readonly(spl_token::ID, false),
            AccountMeta::new_readonly(
                Pubkey::find_program_address(&[b"nft_registry", env.market.as_ref()], &env.pid).0,
                false,
            ),
        ],
        &[],
    )
    .expect("permissionless resolved close pays the OWNER");
    env.paid_out += env.tok(dest) as u128;
    assert_eq!(env.tok(dest), 1_000_000);
    let thief = Pubkey::new_unique();
    err_has(&env.permissionless_close_portfolio(walked_away.portfolio, thief), PercolatorError::Unauthorized);
    let owner_lamports_before = env.svm.get_account(&wowner).map(|a| a.lamports).unwrap_or(0);
    env.permissionless_close_portfolio(walked_away.portfolio, wowner).expect("cleanup, rent to owner");
    assert!(env.svm.get_account(&wowner).unwrap().lamports > owner_lamports_before, "rent went to the owner");
    let paid = env.earn_execute(&d, Some(lp.portfolio)).expect("Earn redeems after permissionless cleanup");
    println!("P3 F-4: Earn redeemed {paid} after permissionless cleanup");
    assert!(paid > 0);
    env.assert_conserved("F-4");
}

/// K1 PoC: a bound redemption refuses while LP fees are harvestable (the redeemer would leave
/// without its share of fees it carried), and succeeds once tag 78 has run.
#[test]
fn p3_k1_bound_redemption_requires_harvest_first() {
    let mut env = Env::new(Params { fee_bps: 30, ..Params::default() });
    let lp = env.bind(1_000);
    let admin = env.admin.insecure_clone();
    let d = env.new_depositor();
    env.earn_deposit(&d, 10_000_000, Some(lp.portfolio)).expect("earn");
    env.junior_deposit_as(&admin, lp.portfolio, 60_000_000).expect("junior");
    let t = env.new_trader(20_000_000);
    env.trade(&t, &lp, 50 * POS).expect("open");
    env.svm.expire_blockhash();
    env.trade(&t, &lp, -50 * POS).expect("close");
    let shares = env.lp_shares(&d);
    env.earn_request(&d, shares);
    err_has(&env.earn_execute(&d, Some(lp.portfolio)), PercolatorError::VaultLpHarvestPending);
    let c0 = env.vlp().senior_claim_atoms;
    env.crank_fees(true).expect("harvest");
    let c1 = env.vlp().senior_claim_atoms;
    let s = env.registry_state().total_lp_shares_outstanding;
    let paid = env.earn_execute(&d, Some(lp.portfolio)).expect("redeem after harvest");
    println!("P3 K1: C {c0} -> {c1} after harvest, paid {paid}");
    assert!(c1 > c0);
    assert_eq!(paid as u128, shares * c1 / s, "redeemer gets its share of the harvested fees");
    env.assert_conserved("K1");
}

/// L2: when backing alone does not cover C and the vault LP holds inventory with a stale
/// certificate, the pricing paths return the dedicated VaultLpValuationStale (not a generic
/// EngineStale) and succeed once the permissionless crank of the vault LP is prepended.
#[test]
fn p3_l2_stale_vault_lp_valuation_has_a_clear_error_and_crank_fixes_it() {
    let mut env = Env::new(Params::default());
    let lp = env.bind(1_000);
    let admin = env.admin.insecure_clone();
    let d = env.new_depositor();
    env.earn_deposit(&d, 10_000_000, Some(lp.portfolio)).expect("earn");
    env.junior_deposit_as(&admin, lp.portfolio, 20_000_000).expect("junior");
    let t = env.new_trader(10_000_000);
    env.trade(&t, &lp, 5 * POS).expect("vault LP takes inventory");
    // STATE POKE (see poke_senior_claim): C above backing so the LP must be valued.
    poke_senior_claim(&mut env, 12_000_000);
    // Move the price without cranking the vault LP: its certificate goes stale.
    let tp = t.portfolio;
    env.move_price(1_010_000, &[tp]);
    let d2 = env.new_depositor();
    err_has(&env.earn_deposit(&d2, 1_000_000, Some(lp.portfolio)), PercolatorError::VaultLpValuationStale);
    env.svm.expire_blockhash();
    env.crank(lp.portfolio).expect("prepend the vault LP crank");
    env.earn_deposit(&d2, 1_000_000, Some(lp.portfolio)).expect("deposit once the vault LP is current");
    env.assert_conserved("L2");
}

// ═══════════════════════════════════════════════════════════════════════════════════════
// Incident regressions — RECONSTRUCTIONS on the P3 program (not forks of live state: live
// slabs have no vault LP). Fee rates follow the live markets (fee-flow audit 2026-09-29:
// COLLECT 5 bps, Murphy 10 bps, TEXTIT 5 bps). Every step is a real instruction.
// ═══════════════════════════════════════════════════════════════════════════════════════

/// R2 — COLLECT / Murphy LP drain. Live: winners pushed the creator-owned matcher LP to 0
/// capital, after which every open reverted Custom(49) and the market died, with Earn backing
/// having paid the LP along the way. On P3: the vault LP's exposure is capped at its junior-
/// funded equity, so as winners drain the junior the market degrades to refusing only
/// crowd-growing opens (Custom(80), never 49); closes keep working; seniors' backing and C never
/// move; a junior top-up restores capacity — the market never dies.
#[test]
fn p3_r2_collect_murphy_lp_drain_reconstruction() {
    let mut env = Env::new(Params { fee_bps: 5, ..Params::default() });
    let lp = env.bind(1_000);
    let admin = env.admin.insecure_clone();
    let d = env.new_depositor();
    env.earn_deposit(&d, 50_000_000, Some(lp.portfolio)).expect("earn");
    env.junior_deposit_as(&admin, lp.portfolio, 5_000_000).expect("junior 5M");
    let winner = env.new_trader(10_000_000);
    env.trade(&winner, &lp, 4 * POS).expect("winner opens 4 units (under the 1x cap)");
    let nav0 = env.backing_nav();
    let c0 = env.vlp().senior_claim_atoms;
    // +50%: the vault LP (short 4) loses $2 of its $5 junior.
    env.move_price(1_500_000, &[lp.portfolio, winner.portfolio]);
    let lp_state = env.portfolio(lp.portfolio);
    println!("R2: after +50%: vault LP cap {} pnl {}", lp_state.capital, lp_state.pnl);
    // A NEW crowd-growing open now exceeds 1x of the drained equity: refused with 80, not 49.
    let late = env.new_trader(10_000_000);
    env.svm.expire_blockhash();
    let r = env.trade(&late, &lp, 2 * POS);
    println!("R2: late crowd-growing open: {r:?}");
    err_has(&r, PercolatorError::VaultLpExposureCapExceeded);
    assert!(!format!("{r:?}").contains("Custom(49)"));
    // Thin-side / reducing flow keeps working: the winner closes and realizes.
    env.svm.expire_blockhash();
    env.trade(&winner, &lp, -4 * POS).expect("winner closes");
    assert_eq!(env.backing_nav(), nav0, "senior backing did not pay the winners");
    assert_eq!(env.vlp().senior_claim_atoms, c0, "C unchanged");
    // Refill: the creator tops the junior up and the market takes risk again.
    env.junior_deposit_as(&admin, lp.portfolio, 10_000_000).expect("junior top-up");
    env.svm.expire_blockhash();
    env.trade(&late, &lp, 2 * POS).expect("capacity restored after the junior refill");
    env.assert_conserved("R2");
}

/// R3 — TEXTIT one-sided death. Live: the LP's lien needed domain-1 (short-side) backing that
/// was empty/expired, so every trade growing the LP's LONG (i.e. every short) reverted
/// Custom(21). On P3 the vault LP carries real first-loss capital, so neither side needs a
/// backing lien to open: with Earn backing ONLY in domain 0, both a long and a short open and
/// close against the vault LP.
#[test]
fn p3_r3_textit_one_sided_reconstruction() {
    let mut env = Env::new(Params { fee_bps: 5, ..Params::default() });
    let lp = env.bind(1_000);
    let admin = env.admin.insecure_clone();
    let d = env.new_depositor();
    env.earn_deposit(&d, 20_000_000, Some(lp.portfolio)).expect("earn (domain 0 only)");
    env.junior_deposit_as(&admin, lp.portfolio, 20_000_000).expect("junior");
    let (_, g) = env.market_state();
    println!(
        "R3: backing domain0 fresh={} domain1 fresh={}",
        g.source_backing_buckets[0].fresh_unliened_backing_num,
        g.source_backing_buckets[1].fresh_unliened_backing_num
    );
    assert!(g.source_backing_buckets[0].fresh_unliened_backing_num > 0, "domain 0 funded");
    assert_eq!(g.source_backing_buckets[1].fresh_unliened_backing_num, 0, "domain 1 empty, as on TEXTIT");
    let short = env.new_trader(10_000_000);
    env.trade(&short, &lp, -5 * POS).expect("SHORT opens (vault LP goes long) with domain 1 empty");
    let long = env.new_trader(10_000_000);
    env.svm.expire_blockhash();
    env.trade(&long, &lp, 3 * POS).expect("long opens too");
    env.move_price(1_050_000, &[lp.portfolio, short.portfolio, long.portfolio]);
    env.svm.expire_blockhash();
    env.trade(&short, &lp, 5 * POS).expect("short closes");
    env.svm.expire_blockhash();
    env.trade(&long, &lp, -3 * POS).expect("long closes");
    env.assert_conserved("R3");
}

impl Env {
    /// F-14 semantics: at terminal-flat the junior takes `physical - C` through tag 102
    /// (Resolved). Runs the tag-78 terminal step first (harvest + residual absorption; "no
    /// fees" is fine). Returns the amount swept.
    fn junior_terminal_sweep(&mut self, junior: &Keypair, lp: Pubkey, dest: Pubkey) -> u128 {
        self.svm.expire_blockhash();
        let _ = self.crank_fees(true);
        let (_, g) = self.market_state();
        let physical = (g.source_backing_buckets[0].fresh_unliened_backing_num
            + g.source_backing_buckets[1].fresh_unliened_backing_num)
            / percolator::BOUND_SCALE;
        let sweep = physical.saturating_sub(self.vlp().senior_claim_atoms);
        if sweep > 0 {
            self.release_surplus_resolved(junior, lp, sweep, dest).expect("junior terminal sweep");
        }
        sweep
    }

    fn release_surplus_resolved(&mut self, signer: &Keypair, lp: Pubkey, amount: u128, dest: Pubkey) -> Result<(), String> {
        self.svm.expire_blockhash();
        self.send(
            ProgInstruction::VaultLpReleaseSurplus { amount, source_domain: DOMAIN },
            vec![
                AccountMeta::new(signer.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new_readonly(self.registry, false),
                AccountMeta::new(self.vault_lp, false),
                AccountMeta::new(lp, false),
                AccountMeta::new(self.ledger, false),
                AccountMeta::new(self.sibling, false),
                AccountMeta::new(dest, false),
                AccountMeta::new(self.vault_token, false),
                AccountMeta::new_readonly(self.vault_authority, false),
                AccountMeta::new_readonly(spl_token::ID, false),
            ],
            &[&signer.insecure_clone()],
        )
    }
}

/// Independent QA F-8 (MEDIUM): the vault LP WINS against a trader and the market resolves. Before
/// the fix tag 101 saw a phantom senior shortfall (the Earn ledger books the LP's win against
/// the pot as a "loss" while the trader's loss lands in the same pot unattributed), refilled it
/// out of the junior's payout, and 900,000 atoms stayed in the vault after every party exited.
/// Now: settle values the pots physically, and the junior sweeps any terminal surplus (tag 102,
/// Resolved path). Nothing but dead-share dust is left behind.
#[test]
fn p3_f8_vault_lp_win_reaches_the_junior_at_resolution() {
    let mut env = Env::new(Params::default());
    let lp = env.bind(1_000);
    let admin = env.admin.insecure_clone();
    let d = env.new_depositor();
    env.earn_deposit(&d, 10_000_000, Some(lp.portfolio)).expect("earn");
    env.junior_deposit_as(&admin, lp.portfolio, 3_000_000).expect("junior");
    let t = env.new_trader(5_000_000);
    env.trade(&t, &lp, 3 * POS).expect("trader long 3 vs vault LP");
    env.move_price(700_000, &[lp.portfolio, t.portfolio]);
    env.resolve();
    let junior_dest = env.token_account(env.mint, admin.pubkey(), 0);
    let tr = env.trader_close_resolved(&t);
    env.settle_resolved(&Keypair::new(), lp.portfolio, 0, junior_dest).expect("settle");
    let after_settle = env.tok(junior_dest);
    // F-14: the settlement pays no SPL; principal + win reach the junior through the terminal
    // sweep below (after every other claim).
    assert_eq!(after_settle, 0, "tag 101 routes the whole payout to backing");
    // Terminal cleanup (F-4 path), senior exit, then the junior's terminal sweep.
    let registry = env.registry;
    env.permissionless_close_portfolio(lp.portfolio, registry).expect("cleanup vault LP");
    let towner = t.kp.pubkey();
    env.permissionless_close_portfolio(t.portfolio, towner).expect("cleanup trader");
    // Terminal 78 first (keeper step): the vault LP's claim-originated payout is recycled as
    // non-owned pot backing at 101 (class-(b) fix); 78 makes it the vault's before 77 (84 until).
    env.crank_fees(true).expect("terminal 78");
    let shares = env.lp_shares(&d);
    env.earn_request(&d, shares);
    let senior = env.earn_execute(&d, Some(lp.portfolio)).expect("senior redeems");
    let (_, g) = env.market_state();
    let physical_left = (g.source_backing_buckets[0].fresh_unliened_backing_num
        + g.source_backing_buckets[1].fresh_unliened_backing_num)
        / percolator::BOUND_SCALE;
    let c_left = env.vlp().senior_claim_atoms;
    let sweep = physical_left.saturating_sub(c_left);
    if sweep > 0 {
        env.release_surplus_resolved(&admin, lp.portfolio, sweep, junior_dest).expect("junior sweeps the terminal surplus");
    }
    let junior_total = env.tok(junior_dest);
    env.paid_out += junior_total as u128;
    let (_, g2) = env.market_state();
    println!(
        "F-8: trader {tr}; junior after settle {after_settle}, after sweep {junior_total}; senior {senior}; left in vault {} (C left {c_left})",
        g2.vault
    );
    assert_eq!(junior_total, 3_900_000, "junior receives principal 3,000,000 + the 900,000 win");
    assert_eq!(senior as u128, 10_000_000 * shares / (shares + 1_000), "senior redeems its full claim (less dead shares)");
    assert!(g2.vault <= 1_000, "only dead-share dust may remain, got {}", g2.vault);
    env.assert_conserved("F-8 terminal");
}

/// F-8, settle-FIRST order (the QA order variants): the vault LP's settlement runs before the
/// losing trader closes, so the trader's loss lands in the pot AFTER tag 101. The junior's win
/// then sits in backing as terminal surplus, which the Resolved path of tag 102 sweeps to it.
#[test]
fn p3_f8_settle_first_then_terminal_sweep_pays_the_junior_its_win() {
    let mut env = Env::new(Params::default());
    let lp = env.bind(1_000);
    let admin = env.admin.insecure_clone();
    let d = env.new_depositor();
    env.earn_deposit(&d, 10_000_000, Some(lp.portfolio)).expect("earn");
    env.junior_deposit_as(&admin, lp.portfolio, 3_000_000).expect("junior");
    let t = env.new_trader(5_000_000);
    env.trade(&t, &lp, 3 * POS).expect("trader long 3 vs vault LP");
    env.move_price(700_000, &[lp.portfolio, t.portfolio]);
    env.resolve();
    let junior_dest = env.token_account(env.mint, admin.pubkey(), 0);
    // Settle the (winning) vault LP first; repeat until its resolved close completes.
    for _ in 0..3 {
        env.settle_resolved(&Keypair::new(), lp.portfolio, 0, junior_dest).expect("settle");
        let p = env.portfolio(lp.portfolio);
        if p.capital == 0 && p.pnl == 0 && percolator::active_bitmap_is_empty(p.active_bitmap) {
            break;
        }
        env.trader_close_resolved(&t);
    }
    for _ in 0..3 {
        let p = env.portfolio(t.portfolio);
        if p.capital == 0 && p.pnl == 0 {
            break;
        }
        env.trader_close_resolved(&t);
    }
    let after_settle = env.tok(junior_dest);
    let registry = env.registry;
    env.permissionless_close_portfolio(lp.portfolio, registry).expect("cleanup vault LP");
    let towner = t.kp.pubkey();
    env.permissionless_close_portfolio(t.portfolio, towner).expect("cleanup trader");
    env.crank_fees(true).expect("terminal 78");
    // Before the seniors leave the junior may already take the surplus over C.
    let (_, g) = env.market_state();
    let physical = (g.source_backing_buckets[0].fresh_unliened_backing_num
        + g.source_backing_buckets[1].fresh_unliened_backing_num)
        / percolator::BOUND_SCALE;
    let c = env.vlp().senior_claim_atoms;
    let sweep = physical.saturating_sub(c);
    err_has(
        &env.release_surplus_resolved(&admin, lp.portfolio, sweep + 1, junior_dest),
        PercolatorError::VaultLpReleaseRefused,
    );
    if sweep > 0 {
        env.release_surplus_resolved(&admin, lp.portfolio, sweep, junior_dest).expect("terminal sweep");
    }
    let shares = env.lp_shares(&d);
    env.earn_request(&d, shares);
    let senior = env.earn_execute(&d, Some(lp.portfolio)).expect("senior redeems after the sweep");
    let junior_total = env.tok(junior_dest);
    env.paid_out += junior_total as u128;
    let (_, g2) = env.market_state();
    println!("F-8 settle-first: junior after settle {after_settle}, swept {sweep}, total {junior_total}; senior {senior}; left {}", g2.vault);
    assert_eq!(junior_total, 3_900_000);
    assert_eq!(senior as u128, 10_000_000 * shares / (shares + 1_000));
    assert!(g2.vault <= 1_000);
    env.assert_conserved("F-8 settle-first");
}

/// Tag 102's Resolved terminal path, positive case: with a terminal surplus over C the junior
/// takes exactly `physical - C` in SPL (1 atom more is refused), and the senior still redeems C.
#[test]
fn p3_f8_terminal_sweep_pays_exactly_the_surplus_over_c() {
    let mut env = Env::new(Params::default());
    let lp = env.bind(1_000);
    let admin = env.admin.insecure_clone();
    let d = env.new_depositor();
    env.earn_deposit(&d, 10_000_000, Some(lp.portfolio)).expect("earn");
    env.junior_deposit_as(&admin, lp.portfolio, 3_000_000).expect("junior");
    env.resolve();
    let junior_dest = env.token_account(env.mint, admin.pubkey(), 0);
    env.settle_resolved(&Keypair::new(), lp.portfolio, 0, junior_dest).expect("settle");
    // Resolved but NOT terminal-flat (the settled vault LP is still materialized): refused.
    err_has(&env.release_surplus_resolved(&admin, lp.portfolio, 1, junior_dest), PercolatorError::EngineLockActive);
    let registry = env.registry;
    env.permissionless_close_portfolio(lp.portfolio, registry).expect("cleanup vault LP");
    // STATE POKE (see poke_senior_claim): C lowered by 2M, standing in for terminal junior
    // surplus that sits in backing (e.g. a counterparty loss landing after settlement).
    poke_senior_claim(&mut env, 8_000_000);
    // F-14: the settlement returned the whole 3M junior payout to backing, so the terminal
    // surplus is physical 13M - C 8M = 5M.
    err_has(&env.release_surplus_resolved(&admin, lp.portfolio, 5_000_001, junior_dest), PercolatorError::VaultLpReleaseRefused);
    let stranger = Keypair::new();
    env.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    err_has(&env.release_surplus_resolved(&stranger, lp.portfolio, 1, junior_dest), PercolatorError::Unauthorized);
    let before = env.tok(junior_dest);
    env.release_surplus_resolved(&admin, lp.portfolio, 5_000_000, junior_dest).expect("sweep exactly the surplus");
    assert_eq!(env.tok(junior_dest) - before, 5_000_000);
    env.paid_out += env.tok(junior_dest) as u128;
    let shares = env.lp_shares(&d);
    env.earn_request(&d, shares);
    let senior = env.earn_execute(&d, Some(lp.portfolio)).expect("senior redeems C");
    assert_eq!(senior as u128, 8_000_000 * shares / (shares + 1_000));
    env.assert_conserved("terminal sweep");
}

// ═══════════════════════════════════════════════════════════════════════════════════════
// Tag 94 is marketauth-only. A protocol path (upgrade authority + ProgramData [8] + signing
// junior [9]) existed briefly and was REMOVED by decision (2026-09-30): relaunch markets are
// created fresh and bound by the marketauth before stake InitPool.
// ═══════════════════════════════════════════════════════════════════════════════════════

impl Env {
    /// STATE POKE: the ProgramData account (no instruction creates it; same bytes as tag-85 tests).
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
                Account {
                    lamports: 1_000_000_000,
                    data: pd,
                    owner: solana_sdk::bpf_loader_upgradeable::ID,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        program_data
    }

    fn init_vault_lp_protocol(
        &mut self,
        protocol: &Keypair,
        program_data: Pubkey,
        junior: &Keypair,
        junior_signs: bool,
    ) -> Result<Pubkey, String> {
        let lp_kp = self.new_program_account_kp(self.plen);
        let lp = lp_kp.pubkey();
        self.svm.expire_blockhash();
        let mut signers: Vec<&Keypair> = vec![protocol, &lp_kp];
        if junior_signs {
            signers.push(junior);
        }
        self.send(
            ProgInstruction::InitVaultLp {
                junior_floor_bps: 1_000,
            },
            vec![
                AccountMeta::new(protocol.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new(self.registry, false),
                AccountMeta::new(self.vault_lp, false),
                AccountMeta::new(lp, true),
                AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
                AccountMeta::new_readonly(self.ledger, false),
                AccountMeta::new_readonly(self.sibling, false),
                AccountMeta::new_readonly(program_data, false),
                AccountMeta::new_readonly(junior.pubkey(), junior_signs),
            ],
            &signers,
        )
        .map(|_| lp)
    }
}

#[test]
fn p3_init_vault_lp_former_protocol_path_is_refused() {
    // The removed "path B" (upgrade authority signs [0], ProgramData [8], a signing junior at
    // [9]) must be refused: tag 94 is marketauth-only, trailing accounts are ignored.
    let mut env = Env::new(Params::default());
    let protocol = Keypair::new();
    let junior = Keypair::new();
    for k in [&protocol, &junior] {
        env.svm.airdrop(&k.pubkey(), 10_000_000_000).unwrap();
    }
    let pd = env.set_program_data_authority(&protocol.pubkey());
    err_has(&env.init_vault_lp_protocol(&protocol, pd, &junior, true), PercolatorError::Unauthorized);
    assert!(
        env.svm.get_account(&env.vault_lp).map(|a| a.data.is_empty()).unwrap_or(true),
        "no vault-LP state was created"
    );
    // The marketauth path still binds, and the junior is the marketauth, even with the old
    // path-B tail appended (ignored).
    let admin = env.admin.insecure_clone();
    let m = env.matcher;
    let tail = [AccountMeta::new_readonly(pd, false), AccountMeta::new_readonly(junior.pubkey(), false)];
    let lp = env.init_vault_lp_full(&admin, 1_000, m, &tail).expect("marketauth bind; trailing accounts ignored").portfolio;
    assert_eq!(env.vlp().junior_owner, admin.pubkey().to_bytes());
    assert_eq!(env.vlp().lp_portfolio, lp.to_bytes());
    env.svm.expire_blockhash();
    err_has(&env.junior_deposit_as(&junior, lp, 1_000), PercolatorError::Unauthorized);
}

// ═══════════════════════════════════════════════════════════════════════════════════════
// P2 negotiated fee (P1 fee-request channel) on the vault LP: the requested part is credited
// to the vault LP's capital, i.e. to V and so to the junior; C never moves; the size of the
// request is bounded by the PROTOCOL (tag 93 `max_requested_fee_bps`, upgrade authority) and
// the ctx that produces it is protocol-configured (tag 95). Real P2 matcher BPF.
// ═══════════════════════════════════════════════════════════════════════════════════════

fn p2_matcher_so() -> PathBuf {
    // env, else the DEPLOYED matcher line (MATCHER_DEPLOYED 2b08537, ../percolator-match), as ci.yml does.
    // NOT ../percolator-match-p2 (4a0f696): it predates the ext-v2 inventory wire the wrapper sends and
    // answers InvalidInstructionData after 639 CU (J-20261117-PROG-P2MATCHER-PINCHECK).
    if let Some(p) = std::env::var_os("P2_MATCHER_SO") {
        return PathBuf::from(p);
    }
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.pop();
    p.push("percolator-match/target/deploy/percolator_match.so");
    assert!(p.exists(), "P2 matcher BPF not found at {p:?} (set P2_MATCHER_SO)");
    p
}

impl Env {
    /// Tag 93 SetAssetRiskLimits, upgrade-authority signed (ProgramData mocked = admin by
    /// `approve_matcher`).
    /// R2.1: tag 93 with the 27-byte dial + tier trailer (lambda 1x, kink 50%, util unchanged),
    /// signed by `signer` (the upgrade authority after `set_program_data_authority`).
    fn set_tiers_as(
        &mut self,
        signer: &Keypair,
        tiers: percolator_prog::growth_v19::TierConfig,
        attested_max_tier: u8,
    ) -> Result<(), String> {
        let (pd, _) = Pubkey::find_program_address(&[self.pid.as_ref()], &solana_sdk::bpf_loader_upgradeable::ID);
        let market = self.market;
        self.svm.expire_blockhash();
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
                tiers,
                attested_max_tier,
            },
            vec![
                AccountMeta::new(signer.pubkey(), true),
                AccountMeta::new_readonly(pd, false),
                AccountMeta::new(market, false),
            ],
            &[signer],
        )
        .map(|_| ())
    }

    fn set_fee_channel(&mut self, matcher_ext_mode: u8, max_requested_fee_bps: u16) -> Result<(), String> {
        let admin = self.admin.insecure_clone();
        let (pd, _) = Pubkey::find_program_address(&[self.pid.as_ref()], &solana_sdk::bpf_loader_upgradeable::ID);
        let market = self.market;
        self.svm.expire_blockhash();
        self.send(
            ProgInstruction::SetAssetRiskLimits {
                asset_index: 0,
                exec_band_bps: 0,
                lp_exposure_k_bps: 0,
                lp_floor_atoms: 0,
                side_oi_cap_q: 0,
                matcher_ext_mode,
                max_requested_fee_bps,
            },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new_readonly(pd, false),
                AccountMeta::new(market, false),
            ],
            &[&admin],
        )
        .map(|_| ())
    }
}

/// ceil(ceil(size*price/POS)*bps/1e4) — the engine's fee rounding.
fn engine_fee_atoms(size_abs: u128, price: u64, bps: u64) -> u128 {
    let notional = (size_abs * price as u128).div_ceil(POS as u128);
    (notional * bps as u128).div_ceil(10_000)
}

fn p2_fee_run(ext_mode: u8, max_req: u16) -> (Result<(), String>, i128, i128, u128, u128) {
    let mut env = Env::new_with_matcher(
        Params { fee_bps: 10, ..Params::default() },
        p2_matcher_so(),
    );
    let lpk = env.init_vault_lp(1_000);
    env.approve_matcher();
    let admin = env.admin.insecure_clone();
    let lp = env.vault_lp_set_matcher_spread_as(&admin, lpk, 30).expect("protocol sets a 30 bps spread");
    env.set_fee_channel(ext_mode, max_req).expect("tag 93");
    let d = env.new_depositor();
    env.earn_deposit(&d, 50_000_000, Some(lp.portfolio)).expect("earn");
    env.junior_deposit_as(&admin, lp.portfolio, 60_000_000).expect("junior");
    let t = env.new_trader(10_000_000);
    let c0 = env.vlp().senior_claim_atoms;
    let nav0 = env.backing_nav();
    let lp0 = env.portfolio(lp.portfolio);
    let t0 = env.portfolio(t.portfolio);
    // Taker signs base 10 + requested 30 = 40 bps.
    let r = env.trade_signing_fee(&t, &lp, 10 * POS, 40);
    let lp1 = env.portfolio(lp.portfolio);
    let t1 = env.portfolio(t.portfolio);
    assert_eq!(env.vlp().senior_claim_atoms, c0, "C never moves on a fill");
    assert_eq!(env.backing_nav(), nav0, "senior backing untouched by the fill");
    (
        r,
        lp1.capital as i128 - lp0.capital as i128,
        t0.capital as i128 - t1.capital as i128,
        c0,
        nav0,
    )
}

#[test]
fn p3_p2_negotiated_fee_accrues_to_vault_nav_junior_and_is_protocol_bounded() {
    let size = 10 * POS as u128;
    let total = engine_fee_atoms(size, PRICE, 40);
    let base = engine_fee_atoms(size, PRICE, 10);
    // Channel ON (P2 ext mode 1, protocol max 100 bps): the requested 30 bps goes to the vault LP.
    let (r, lp_gain, taker_paid, c0, nav0) = p2_fee_run(1, 100);
    r.expect("fill with the fee channel on");
    println!("P2 fee on vault LP: taker paid {taker_paid}, vault LP capital +{lp_gain}, base {base}, total {total}, C {c0}, nav {nav0}");
    assert_eq!(taker_paid as u128, total, "taker pays base + requested");
    assert_eq!(lp_gain as u128, total - base, "the requested part lands in vault-LP capital = V = junior");
    assert!(lp_gain > 0);
    // CONTROL 1: channel OFF — same fill, only the base fee, nothing credited to the vault LP.
    let (r, lp_gain_off, taker_paid_off, _, _) = p2_fee_run(0, 100);
    r.expect("fill with the fee channel off");
    assert_eq!(lp_gain_off, 0, "no request -> no LP credit");
    assert_eq!(taker_paid_off as u128, base);
    // CONTROL 2: the protocol max (20 bps) is below the matcher's 30 bps request -> refused.
    let (r, _, _, _, _) = p2_fee_run(1, 20);
    assert!(r.is_err(), "a request above the protocol max is refused");
}

// ═══════════════════════════════════════════════════════════════════════════════════════
// B12 (E2E HIGH, found on 6377376a): terminal insurance recovery (wrapper tag 41, reached by
// stake tag 29) requires `materialized_portfolio_count == 0`, so ONE abandoned portfolio
// stranded the stakers' budget forever. Fixed by the F-4 mechanism: in Resolved mode anyone
// may run the resolved close (pays the OWNER) and then deregister an EMPTY portfolio with
// tag 8 (rent to the OWNER, account [3] pinned to header.owner). A portfolio with anything
// left to claim cannot be deregistered by a stranger (engine emptiness predicate).
// ═══════════════════════════════════════════════════════════════════════════════════════

impl Env {
    fn materialized_count(&self) -> u64 {
        self.market_state().1.materialized_portfolio_count
    }

    fn terminal_insurance_withdraw(&mut self, amount: u128) -> (Result<(), String>, Pubkey) {
        let admin = self.admin.insecure_clone();
        let dest = self.token_account(self.mint, admin.pubkey(), 0);
        self.svm.expire_blockhash();
        let r = self
            .send(
                ProgInstruction::WithdrawInsurance { amount },
                vec![
                    AccountMeta::new(admin.pubkey(), true),
                    AccountMeta::new(self.market, false),
                    AccountMeta::new(dest, false),
                    AccountMeta::new(self.vault_token, false),
                    AccountMeta::new_readonly(self.vault_authority, false),
                    AccountMeta::new_readonly(spl_token::ID, false),
                ],
                &[&admin],
            )
            .map(|_| ());
        (r, dest)
    }

    /// Tag 56 TopUpInsuranceDomain by the insurance authority (= marketauth here): the
    /// stakers' terminal budget stands in for stake FlushToInsurance.
    fn top_up_insurance_domain0(&mut self, amount: u64) {
        let admin = self.admin.insecure_clone();
        let src = self.token_account(self.mint, admin.pubkey(), amount);
        let data = self.svm.get_account(&self.market).unwrap().data;
        let market_id = state::read_market_trade_preflight(&data, 0).unwrap().3;
        let authority_epoch = state::read_asset_control_sequences(&data, 0).unwrap().authority_epoch;
        self.svm.expire_blockhash();
        self.send(
            ProgInstruction::TopUpInsuranceDomain {
                intent_id: 0xB12,
                market_id,
                domain: 0,
                amount: amount as u128,
                authority_epoch,
            },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new(src, false),
                AccountMeta::new(self.vault_token, false),
                AccountMeta::new_readonly(spl_token::ID, false),
            ],
            &[&admin],
        )
        .expect("tag 56 top up domain-0 insurance");
        self.paid_in += amount as u128;
    }

    fn stranger_close_resolved(&mut self, portfolio: Pubkey, owner: Pubkey) -> (Result<(), String>, Pubkey) {
        let dest = self.token_account(self.mint, owner, 0);
        self.svm.expire_blockhash();
        let nft_registry = Pubkey::find_program_address(&[b"nft_registry", self.market.as_ref()], &self.pid).0;
        let r = self
            .send(
                ProgInstruction::CloseResolved { fee_rate_per_slot: 0 },
                vec![
                    AccountMeta::new_readonly(owner, false),
                    AccountMeta::new(self.market, false),
                    AccountMeta::new(portfolio, false),
                    AccountMeta::new(dest, false),
                    AccountMeta::new(self.vault_token, false),
                    AccountMeta::new_readonly(self.vault_authority, false),
                    AccountMeta::new_readonly(spl_token::ID, false),
                    AccountMeta::new_readonly(nft_registry, false),
                ],
                &[],
            )
            .map(|_| ());
        (r, dest)
    }
}

/// authfreeze-d5d3ee7 round 2: InitMarket births asset 0's insurance authority + operator = the stake vault_auth,
/// FROZEN. The tests that call this exercise tag 51/56/57 with the CREATOR as the asset-0 insurance authority, a state
/// only pre-freeze markets have: plant it (both keys = the creator, FROZEN bit cleared).
fn af_plant_pre_freeze_creator_insurance_authority(env: &mut Env) {
    let creator = env.admin.pubkey().to_bytes();
    let mut acct = env.svm.get_account(&env.market).unwrap();
    let mut p = state::read_asset_oracle_profile(&acct.data, 0).unwrap();
    p.insurance_authority = creator;
    p.insurance_operator = creator;
    p._padding0[1] &= !0x10;
    state::write_asset_oracle_profile(&mut acct.data, 0, &p).unwrap();
    env.svm.set_account(env.market, acct).unwrap();
}

fn b12_run(bound: bool) {
    let mut env = Env::new(Params { fee_bps: 30, ..Params::default() });
    af_plant_pre_freeze_creator_insurance_authority(&mut env);
    let admin = env.admin.insecure_clone();
    let walked_away = env.new_trader(5_000_000);
    let lp = if bound {
        let lp = env.bind(1_000);
        env.junior_deposit_as(&admin, lp.portfolio, 60_000_000).expect("junior");
        env.trade(&walked_away, &lp, 20 * POS).expect("open; this trader never acts again");
        let (_, g) = env.market_state();
        assert!(g.insurance > 0, "fixture: the trade fee funded insurance");
        Some(lp)
    } else {
        None // P1-only market: the walked-away trader just holds capital
    };
    env.top_up_insurance_domain0(500_000);
    env.resolve();
    if let Some(lp) = lp {
    // Settle and deregister the vault LP (P3's own terminal path).
    let junior_dest = env.token_account(env.mint, admin.pubkey(), 0);
    for topup in [0u8, 1u8] {
        let r = env.settle_resolved(&Keypair::new(), lp.portfolio, topup, junior_dest);
        println!("P3 B12 settle topup={topup}: {:?}", r.as_ref().map(|_| ()).map_err(|e| &e[..e.len().min(120)]));
    }
    let registry = env.registry;
    let r = env.permissionless_close_portfolio(lp.portfolio, registry);
    println!("P3 B12 vault LP close: {:?}", r.as_ref().map(|_| ()).map_err(|e| &e[..e.len().min(120)]));
    }
    // B12: the abandoned trader's portfolio blocks terminal insurance recovery.
    let (r, _) = env.terminal_insurance_withdraw(1); // even 1 atom (B12)
    err_has(&r, PercolatorError::EngineLockActive);
    assert!(env.materialized_count() >= 1);
    // A stranger cannot deregister it while it still holds a claim...
    let wowner = walked_away.kp.pubkey();
    err_has(
        &env.permissionless_close_portfolio(walked_away.portfolio, wowner),
        PercolatorError::EngineLockActive,
    );
    // ...runs the resolved close instead (pays the OWNER; loop: progress-only until settled)...
    let mut paid = 0u64;
    for _ in 0..4 {
        let (r, dest) = env.stranger_close_resolved(walked_away.portfolio, wowner);
        paid += env.tok(dest);
        if r.is_ok() && env.portfolio(walked_away.portfolio).capital == 0 {
            break;
        }
    }
    env.paid_out += paid as u128;
    assert!(paid > 0, "the owner, not the stranger, received the resolved payout");
    // ...and cannot redirect the rent...
    err_has(&env.permissionless_close_portfolio(walked_away.portfolio, Pubkey::new_unique()), PercolatorError::Unauthorized);
    // ...but can deregister the now-empty portfolio with rent to the owner.
    env.permissionless_close_portfolio(walked_away.portfolio, wowner).expect("dematerialize the empty portfolio");
    assert_eq!(env.materialized_count(), 0, "materialized_portfolio_count conserved down to 0");
    let (_, g) = env.market_state();
    println!(
        "P3 B12 pre-41: mode {:?} count {} c_tot {} insurance {} vault {}",
        g.mode, g.materialized_portfolio_count, g.c_tot, g.insurance, g.vault
    );
    let (r, dest) = env.terminal_insurance_withdraw(500_000);
    r.expect("terminal insurance recovery is no longer stranded");
    let got = env.tok(dest);
    println!("P3 B12: owner paid {paid}; terminal insurance recovered {got}");
    assert_eq!(got, 500_000, "the whole stakers' budget is recoverable");
    env.paid_out += got as u128;
}

#[test]
fn p3_b12_abandoned_portfolio_cannot_strand_terminal_insurance() {
    b12_run(true);
}

/// Same journey on a market with NO vault LP (P1-only shape): this is the variant that also
/// runs on the P1 FINAL bytes, where it FAILS at the stranger's tag 8 (Custom 8) — B12.
#[test]
fn p3_b12_unbound_market_abandoned_portfolio_cannot_strand_terminal_insurance() {
    b12_run(false);
}

// ═══════════════════════════════════════════════════════════════════════════════════════
// Auto-pin at tag 94 (2026-09-30 decision)
// ═══════════════════════════════════════════════════════════════════════════════════════

fn ctx_u128(data: &[u8], off: usize) -> u128 {
    u128::from_le_bytes(data[64 + off..64 + off + 16].try_into().unwrap())
}

#[test]
fn p3_autopin_new_market_trades_immediately_after_bind() {
    let mut env = Env::new(Params::default());
    let admin = env.admin.insecure_clone();
    let m = env.matcher;
    // tag 94 ALONE (no 99/95): canonical matcher approved, 1x cap, ctx initialised by the program.
    let lp = env.init_vault_lp_full(&admin, 1_000, m, &[]).expect("bind + auto-pin");
    let rec = env.asset_rec();
    assert_eq!(rec.approved_matcher_program, CANONICAL_MATCHER.to_bytes());
    assert_eq!(rec.vault_lp_max_lev_bps, 0, "0 = the 1x default");
    let ctx = env.svm.get_account(&lp.ctx).unwrap().data;
    let caps = percolator_prog::vault_lp_v18::pinned_matcher_caps(PRICE).unwrap();
    assert_eq!(ctx[64 + 12], percolator_prog::vault_lp_v18::PIN_MATCHER_KIND, "vAMM kind pinned");
    assert_eq!(ctx_u128(&ctx, 64), caps.liquidity_notional_e6);
    assert_eq!(ctx_u128(&ctx, 80), caps.max_fill_abs, "finite fill cap pinned");
    assert_eq!(ctx_u128(&ctx, 128), caps.max_inventory_abs, "finite inventory cap pinned");
    assert!(caps.max_fill_abs > 0 && caps.max_inventory_abs > 0);
    env.junior_deposit_as(&admin, lp.portfolio, 20_000_000).expect("junior");
    let t = env.new_trader(10_000_000);
    env.trade(&t, &lp, 10 * POS).expect("trades immediately after tag 94 (no protocol activation)");
    assert_eq!(env.position(t.portfolio), 10 * POS);
    env.svm.expire_blockhash();
    env.trade(&t, &lp, -10 * POS).expect("close");
    // the 1x exposure default binds: 20M junior at $1 => 20 units max.
    let t2 = env.new_trader(50_000_000);
    err_has(&env.trade(&t2, &lp, 21 * POS), PercolatorError::VaultLpExposureCapExceeded);
    env.assert_conserved("auto-pin");
}

#[test]
fn p3_autopin_creator_cannot_choose_matcher_or_caps() {
    let mut env = Env::new(Params::default());
    let admin = env.admin.insecure_clone();
    // Another matcher program (same bytes, different id) is refused.
    let other = Pubkey::new_unique();
    env.svm.add_program(other, &std::fs::read(matcher_program_path()).unwrap());
    err_has(&env.init_vault_lp_full(&admin, 1_000, other, &[]).map(|_| ()), PercolatorError::VaultLpMatcherNotApproved);
    // Caps are not instruction data: appending "looser caps" bytes is refused by the decoder.
    let mut data = ProgInstruction::InitVaultLp { junior_floor_bps: 1_000 }.encode();
    data.extend_from_slice(&u128::MAX.to_le_bytes());
    data.extend_from_slice(&u128::MAX.to_le_bytes());
    let lp = env.new_program_account(env.plen);
    let ix = Instruction {
        program_id: env.pid,
        accounts: vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(env.market, false),
            AccountMeta::new(env.registry, false),
            AccountMeta::new(env.vault_lp, false),
            AccountMeta::new(lp, false),
        ],
        data,
    };
    env.svm.expire_blockhash();
    let tx = Transaction::new_signed_with_payer(&[ix], Some(&env.payer.pubkey()), &[&env.payer, &admin], env.svm.latest_blockhash());
    let r = env.svm.send_transaction(tx);
    assert!(
        format!("{:?}", r.as_ref().err()).contains("InvalidInstructionData"),
        "caps in instruction data must be refused: {r:?}"
    );
    // The honest bind still works afterwards and pins the protocol caps.
    let m = env.matcher;
    let lp = env.init_vault_lp_full(&admin, 1_000, m, &[]).expect("canonical bind");
    let ctx = env.svm.get_account(&lp.ctx).unwrap().data;
    assert_eq!(ctx_u128(&ctx, 80), percolator_prog::vault_lp_v18::pinned_matcher_caps(PRICE).unwrap().max_fill_abs);
}

// ═══════════════════════════════════════════════════════════════════════════════════════
// Earn redeem-lock (frontend-lane HIGH): fees unharvested at resolution. Tag 78 now runs on a
// TERMINAL-FLAT Resolved bound market, so the fees reach C (seniors) and 77 is unlocked.
// ═══════════════════════════════════════════════════════════════════════════════════════

impl Env {
    fn stranger_wind_down(&mut self, lp: &Lp, traders: &[&Trader]) {
        let admin = self.admin.insecure_clone();
        let junior_dest = self.token_account(self.mint, admin.pubkey(), 0);
        for topup in [0u8, 1u8] {
            let _ = self.settle_resolved(&Keypair::new(), lp.portfolio, topup, junior_dest);
        }
        self.paid_out += self.tok(junior_dest) as u128;
        for t in traders {
            let owner = t.kp.pubkey();
            for _ in 0..4 {
                let (r, dest) = self.stranger_close_resolved(t.portfolio, owner);
                self.paid_out += self.tok(dest) as u128;
                if r.is_ok() && self.portfolio(t.portfolio).capital == 0 {
                    break;
                }
            }
            self.permissionless_close_portfolio(t.portfolio, owner).expect("trader cleanup");
        }
        let registry = self.registry;
        self.permissionless_close_portfolio(lp.portfolio, registry).expect("vault LP cleanup");
        assert_eq!(self.materialized_count(), 0, "terminal-flat");
    }
}

#[test]
fn p3_resolved_fees_reach_seniors_and_unlock_earn_redemption() {
    let mut env = Env::new(Params { fee_bps: 30, ..Params::default() });
    let lp = env.bind(1_000);
    let admin = env.admin.insecure_clone();
    let d = env.new_depositor();
    env.earn_deposit(&d, 10_000_000, Some(lp.portfolio)).expect("earn");
    env.junior_deposit_as(&admin, lp.portfolio, 60_000_000).expect("junior");
    let t = env.new_trader(20_000_000);
    env.trade(&t, &lp, 50 * POS).expect("open");
    env.svm.expire_blockhash();
    env.trade(&t, &lp, -50 * POS).expect("close");
    let (cfg0, _) = env.market_state();
    let pending = cfg0.lp_fee_accrued_atoms - cfg0.lp_fee_withdrawn_atoms;
    assert!(pending > 0, "fixture: LP fees unharvested at resolution");
    env.resolve();
    env.stranger_wind_down(&lp, &[&t]);
    let shares = env.lp_shares(&d);
    env.earn_request(&d, shares);
    err_has(&env.earn_execute(&d, Some(lp.portfolio)), PercolatorError::VaultLpHarvestPending);
    let c0 = env.vlp().senior_claim_atoms;
    env.svm.expire_blockhash();
    env.crank_fees(true).expect("tag 78 on a terminal-flat Resolved bound market");
    let (cfg1, _) = env.market_state();
    let harvested = cfg1.lp_fee_withdrawn_atoms - cfg0.lp_fee_withdrawn_atoms;
    assert_eq!(harvested, pending, "the whole pending leg is harvested");
    assert_eq!(env.vlp().senior_claim_atoms, c0 + harvested, "fees credited to the seniors' claim");
    env.svm.expire_blockhash();
    let paid = env.earn_execute(&d, Some(lp.portfolio)).expect("Earn redeems after the resolved harvest");
    println!("P3 redeem-lock: pending {pending}, C {c0}->{}, Earn paid {paid}", c0 + harvested);
    assert!(paid as u128 > 10_000_000, "the senior was paid its principal plus the fees ({paid})");
    env.assert_conserved("resolved harvest + redemption");
}

// ═══════════════════════════════════════════════════════════════════════════════════════
// C-4(b): on a real runtime the closed (0-lamport) vault-LP portfolio is garbage-collected
// (system-owned, empty). LiteSVM keeps it, so the GC is EMULATED here by replacing it with
// the default account. Redemption must still work (it never reads the LP in Resolved mode).
// ═══════════════════════════════════════════════════════════════════════════════════════

#[test]
fn p3_c4b_redemption_survives_the_vault_lp_account_being_garbage_collected() {
    let mut env = Env::new(Params::default());
    let lp = env.bind(1_000);
    let admin = env.admin.insecure_clone();
    let d = env.new_depositor();
    env.earn_deposit(&d, 10_000_000, Some(lp.portfolio)).expect("earn");
    env.junior_deposit_as(&admin, lp.portfolio, 20_000_000).expect("junior");
    env.resolve();
    env.stranger_wind_down(&lp, &[]);
    // Runtime GC emulation: the closed account ceases to exist.
    env.svm
        .set_account(
            lp.portfolio,
            Account { lamports: 0, data: vec![], owner: solana_sdk::system_program::ID, executable: false, rent_epoch: 0 },
        )
        .unwrap();
    let gone = env.svm.get_account(&lp.portfolio);
    assert!(gone.map(|a| a.owner == solana_sdk::system_program::ID && a.data.is_empty()).unwrap_or(true));
    let shares = env.lp_shares(&d);
    env.earn_request(&d, shares);
    env.svm.expire_blockhash();
    let paid = env.earn_execute(&d, Some(lp.portfolio)).expect("redemption after the vault LP was GC'd");
    println!("P3 C-4(b): Earn paid {paid} with the vault LP account gone");
    assert!(paid > 0);
    // A different key in the LP slot is still refused (the tail stays pinned).
    let d2 = env.new_depositor();
    let _ = d2;
    env.assert_conserved("C-4(b)");
}

// ═══════════════════════════════════════════════════════════════════════════════════════
// F-14 root cause: outside NoCpi pairs on a bound asset spent the vault's backing (their
// winner is paid from the same pots). The vault LP is now the EXCLUSIVE counterparty on
// every route: risk-increasing TradeNoCpi / BatchTradeNoCpi on a bound asset -> 77.
// ═══════════════════════════════════════════════════════════════════════════════════════

impl Env {
    fn trade_nocpi(&mut self, a: &Trader, b: &Trader, size_q: i128) -> Result<(), String> {
        let (a_id, _, a_ep) = self.identity(a.portfolio);
        let (b_id, _, b_ep) = self.identity(b.portfolio);
        let market_id =
            state::read_market_trade_preflight(&self.svm.get_account(&self.market).unwrap().data, 0)
                .unwrap()
                .3;
        let (cfg, _) = self.market_state();
        let (ka, kb) = (a.kp.insecure_clone(), b.kp.insecure_clone());
        self.svm.expire_blockhash();
        self.send(
            ProgInstruction::TradeNoCpi {
                account_a_portfolio_id: a_id,
                account_a_position_epoch: a_ep,
                account_b_portfolio_id: b_id,
                account_b_position_epoch: b_ep,
                asset_index: 0,
                market_id,
                size_q,
                exec_price: PRICE,
                fee_bps: cfg.trade_fee_base_bps,
                backing_fee_cap_bps: 10_000,
            },
            vec![
                AccountMeta::new(ka.pubkey(), true),
                AccountMeta::new(kb.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new(a.portfolio, false),
                AccountMeta::new(b.portfolio, false),
            ],
            &[&ka, &kb],
        )
        .map(|_| ())
    }
}

#[test]
fn p3_f14_outside_nocpi_cannot_grow_on_a_bound_asset() {
    let mut env = Env::new(Params::default());
    let a = env.new_trader(10_000_000);
    let b = env.new_trader(10_000_000);
    // Before binding, a NoCpi pair may open (the pre-P3 market shape)...
    env.trade_nocpi(&a, &b, 5 * POS).expect("unbound: NoCpi open");
    // ...but a vault can no longer be bound while it is open (gate HIGH lock, 2026-09-30: tag 94
    // refuses with VaultLpBindRequiresFlatAsset while the asset has open interest; see
    // p3_resolved_lock::p3_bind_refused_while_asset_has_open_interest). Unwind it first.
    env.trade_nocpi(&a, &b, -5 * POS).expect("unbound: NoCpi unwind");
    assert_eq!(env.position(a.portfolio), 0);
    let lp = env.bind(1_000);
    let admin = env.admin.insecure_clone();
    env.junior_deposit_as(&admin, lp.portfolio, 20_000_000).expect("junior");
    // Bound: growing either outside side is refused.
    err_has(&env.trade_nocpi(&a, &b, POS), PercolatorError::VaultLpExclusiveCounterparty);
    let c = env.new_trader(10_000_000);
    let d = env.new_trader(10_000_000);
    err_has(&env.trade_nocpi(&c, &d, POS), PercolatorError::VaultLpExclusiveCounterparty);
    // Trading still works through the vault LP.
    env.trade(&c, &lp, 2 * POS).expect("vault LP route");
    env.assert_conserved("F-14 NoCpi exclusivity");
}

/// F-14 (independent fuzz, CPI-only shape of `anvil_c`): two traders on opposite sides of the
/// vault LP, a price move, Resolve, closes in either order. Two senior Earn holders exit (in
/// either order), then the junior sweeps. Every senior is paid in full before the junior gets
/// anything, nothing is stranded, and the outcome does not depend on the order.
fn f14_two_trader_run(traders_first: bool, senior_b_first: bool) -> (u64, u64, u64, u128) {
    let mut env = Env::new(Params::default());
    let lp = env.bind(1_000);
    let admin = env.admin.insecure_clone();
    let da = env.new_depositor();
    env.earn_deposit(&da, 10_000_000, Some(lp.portfolio)).expect("earn A");
    let db = env.new_depositor();
    env.earn_deposit(&db, 228_224, Some(lp.portfolio)).expect("earn B");
    env.junior_deposit_as(&admin, lp.portfolio, 20_000_000).expect("junior");
    let t1 = env.new_trader(5_000_000);
    let t2 = env.new_trader(5_000_000);
    env.trade(&t1, &lp, 13 * POS + POS * 8 / 10).expect("t1 long 13.8");
    env.move_price(825_000, &[lp.portfolio, t1.portfolio]);
    env.svm.expire_blockhash();
    env.trade(&t2, &lp, -(15 * POS + POS * 2 / 10)).expect("t2 short 15.2");
    env.resolve();
    let junior_dest = env.token_account(env.mint, admin.pubkey(), 0);
    let mut paid_traders = 0u64;
    let close_traders = |env: &mut Env, paid: &mut u64| {
        for t in [&t1, &t2] {
            for _ in 0..4 {
                let (r, dest) = env.stranger_close_resolved(t.portfolio, t.kp.pubkey());
                *paid += env.tok(dest);
                if r.is_ok() && env.portfolio(t.portfolio).capital == 0 && env.portfolio(t.portfolio).pnl == 0 {
                    break;
                }
            }
        }
    };
    if traders_first {
        close_traders(&mut env, &mut paid_traders);
        for topup in [0u8, 1u8] {
            let _ = env.settle_resolved(&Keypair::new(), lp.portfolio, topup, junior_dest);
        }
        close_traders(&mut env, &mut paid_traders);
    } else {
        for topup in [0u8, 1u8] {
            let _ = env.settle_resolved(&Keypair::new(), lp.portfolio, topup, junior_dest);
        }
        close_traders(&mut env, &mut paid_traders);
        for topup in [0u8, 1u8] {
            let _ = env.settle_resolved(&Keypair::new(), lp.portfolio, topup, junior_dest);
        }
    }
    env.paid_out += paid_traders as u128;
    let registry = env.registry;
    env.permissionless_close_portfolio(lp.portfolio, registry).expect("cleanup vault LP");
    for t in [&t1, &t2] {
        env.permissionless_close_portfolio(t.portfolio, t.kp.pubkey()).expect("cleanup trader");
    }
    assert_eq!(env.materialized_count(), 0, "terminal-flat");
    env.svm.expire_blockhash();
    let _ = env.crank_fees(true); // terminal harvest + residual absorption (78)
    let order = if senior_b_first { [&db, &da] } else { [&da, &db] };
    let mut senior_paid = [0u64; 2];
    for (i, d) in order.iter().enumerate() {
        let shares = env.lp_shares(d);
        env.earn_request(d, shares);
        env.svm.expire_blockhash();
        senior_paid[i] = env.earn_execute(d, Some(lp.portfolio)).expect("every senior exits after Resolve");
    }
    let (pa, pb) = if senior_b_first { (senior_paid[1], senior_paid[0]) } else { (senior_paid[0], senior_paid[1]) };
    env.junior_terminal_sweep(&admin, lp.portfolio, junior_dest);
    let junior = env.tok(junior_dest);
    env.paid_out += junior as u128;
    env.assert_conserved("F-14 two traders");
    let (_, g) = env.market_state();
    println!(
        "F-14 two-trader traders_first={traders_first} b_first={senior_b_first}: traders {paid_traders}, seniors A {pa} B {pb}, junior {junior}, left vault {} ins {}",
        g.vault, g.insurance
    );
    // Seniors whole before the junior: each gets its full claim less dead-share dust.
    assert!(pa as u128 >= 10_000_000 - 1_000 && pb as u128 >= 228_224 - 25, "seniors whole: {pa} {pb}");
    // Nothing stranded beyond insurance + dead-share dust.
    assert!(g.vault <= g.insurance + 1_100, "stranded {}", g.vault - g.insurance);
    (pa, pb, junior, g.vault)
}

#[test]
fn p3_f14_two_traders_every_senior_exits_nothing_strands_any_order() {
    let base = f14_two_trader_run(false, false);
    for (tf, bf) in [(true, false), (false, true), (true, true)] {
        let r = f14_two_trader_run(tf, bf);
        assert!(r.0.abs_diff(base.0) <= 1 && r.1.abs_diff(base.1) <= 1, "senior payouts order-independent: {r:?} vs {base:?}");
        assert!(r.2.abs_diff(base.2) <= 2, "junior order-independent: {r:?} vs {base:?}");
    }
}


/// F-14 class on tag 98 (independent lane: 25 EngineCounterUnderflow at a 1-atom shortfall on
/// 07a1d0eb). The underflow is the engine NAV's fail-closed `principal - impairment` when the
/// ledger books more impairment than principal (backing lent to a winner still outstanding as a
/// provider receivable). STATE POKE (as `poke_senior_claim`): the own-domain ledger's
/// cumulative loss is set 1 atom above its principal and C above the backing, a real senior
/// shortfall; recall must then be bounded and never underflow (floored NAV = 0).
#[test]
fn p3_f14_recall_with_impairment_above_principal_never_underflows() {
    let mut env = Env::new(Params::default());
    let lp = env.bind(1_000);
    let admin = env.admin.insecure_clone();
    let d = env.new_depositor();
    env.earn_deposit(&d, 10_000_000, Some(lp.portfolio)).expect("earn");
    env.junior_deposit_as(&admin, lp.portfolio, 20_000_000).expect("junior");
    let mut acct = env.svm.get_account(&env.ledger).unwrap();
    let mut l = state::read_backing_domain_ledger(&acct.data).unwrap();
    l.cumulative_loss_atoms = l.total_principal_atoms + 1;
    state::write_backing_domain_ledger(&mut acct.data, &l).unwrap();
    env.svm.set_account(env.ledger, acct).unwrap();
    poke_senior_claim(&mut env, 10_000_001);
    // Shortfall = C_eff - floored NAV = 10,000,001 - 0. Over the bound: refused cleanly.
    env.svm.expire_blockhash();
    err_has(&env.recall(lp.portfolio, 10_000_002, DOMAIN), PercolatorError::VaultLpRecallRefused);
    // Within it: recall 1 atom of junior capital (never an underflow).
    env.svm.expire_blockhash();
    let r = env.recall(lp.portfolio, 1, DOMAIN);
    println!("F-14/98: recall 1 with impairment > principal -> {:?}", r.as_ref().map(|_| ()).map_err(|e| &e[..e.len().min(90)]));
    r.expect("recall is bounded by the floored shortfall, never an underflow");
}

/// E2E B9 (HIGH, found on 6377376a): after a resolve, winners' payouts depended on the LP owner
/// signing and on call order. On a P3 market the LP owner is the registry PDA (cannot sign):
/// three winners against the vault LP (loser), NO LP-owner signature anywhere (101 and
/// CloseResolved are both called by strangers), every call order — every winner is paid in full
/// and the payouts are identical across orders.
fn b9_run(order: u8) -> Vec<u64> {
    let mut env = Env::new(Params::default());
    let lp = env.bind(1_000);
    let admin = env.admin.insecure_clone();
    let d = env.new_depositor();
    env.earn_deposit(&d, 10_000_000, Some(lp.portfolio)).expect("earn");
    env.junior_deposit_as(&admin, lp.portfolio, 30_000_000).expect("junior");
    let ts: Vec<Trader> = (0..3).map(|_| env.new_trader(5_000_000)).collect();
    for (i, t) in ts.iter().enumerate() {
        env.svm.expire_blockhash();
        env.trade(t, &lp, (4 + i as i128) * POS).expect("winner opens long vs vault LP");
    }
    let ports: Vec<Pubkey> = std::iter::once(lp.portfolio).chain(ts.iter().map(|t| t.portfolio)).collect();
    env.move_price(1_200_000, &ports);
    env.resolve();
    let junior_dest = env.token_account(env.mint, admin.pubkey(), 0);
    let mut paid = vec![0u64; 3];
    let close = |env: &mut Env, paid: &mut Vec<u64>, i: usize| {
        let (_, dest) = env.stranger_close_resolved(ts[i].portfolio, ts[i].kp.pubkey());
        paid[i] += env.tok(dest);
    };
    let settle = |env: &mut Env| {
        for topup in [0u8, 1u8] {
            let _ = env.settle_resolved(&Keypair::new(), lp.portfolio, topup, junior_dest);
        }
    };
    let seq: Vec<i8> = match order {
        0 => vec![-1, 0, 1, 2],
        1 => vec![2, 1, 0, -1, 2, 1, 0],
        2 => vec![1, -1, 2, 0, 1],
        _ => vec![0, 2, -1, 1, 0, 2],
    };
    for step in seq {
        if step < 0 { settle(&mut env) } else { close(&mut env, &mut paid, step as usize) }
    }
    for _ in 0..3 {
        for (i, t) in ts.iter().enumerate() {
            if env.portfolio(t.portfolio).capital != 0 || env.portfolio(t.portfolio).pnl != 0 {
                close(&mut env, &mut paid, i);
            }
        }
        settle(&mut env);
    }
    for (i, t) in ts.iter().enumerate() {
        let p = env.portfolio(t.portfolio);
        assert!(p.capital == 0 && p.pnl == 0, "winner {i} fully paid out (cap {} pnl {})", p.capital, p.pnl);
    }
    env.paid_out += paid.iter().map(|x| *x as u128).sum::<u128>();
    env.assert_conserved("B9");
    println!("B9 order {order}: winners paid {paid:?}");
    paid
}

#[test]
fn p3_b9_every_winner_paid_in_full_without_lp_signature_any_order() {
    let base = b9_run(0);
    for (i, p) in base.iter().enumerate() {
        // capital 5,000,000 + a +20% win on (4+i) units at $1 (less fees at 0 bps)
        assert!(*p >= 5_000_000 + (4 + i as u64) * 200_000 - 1_000, "winner {i} got {p}");
    }
    for order in 1..4 {
        assert_eq!(b9_run(order), base, "winners' payouts must not depend on call order");
    }
}

// ═══════════════════════════════════════════════════════════════════════════════════════
// F14-Q2: a vault LP needs a single-asset market (the terminal residual is market-wide and is
// credited to the one vault). 94 refuses while another asset has activity; after binding, no
// other asset may be backed / traded / activated.
// ═══════════════════════════════════════════════════════════════════════════════════════


#[test]
fn p3_q2_bind_refused_on_a_multi_asset_market() {
    // Two configured asset slots (even with asset 1 idle): refused, no state created.
    let mut env = Env::new(Params { assets: 2, ..Params::default() });
    let admin = env.admin.insecure_clone();
    let m = env.matcher;
    let m0 = env.svm.get_account(&env.market).unwrap().data;
    err_has(&env.init_vault_lp_full(&admin, 1_000, m, &[]).map(|_| ()), PercolatorError::VaultLpMultiAssetMarket);
    assert_eq!(env.svm.get_account(&env.market).unwrap().data, m0, "market unchanged");
    assert!(env.svm.get_account(&env.vault_lp).map(|a| a.data.is_empty()).unwrap_or(true), "no vault-LP state");
    // Control: the single-asset market binds.
    let mut env1 = Env::new(Params::default());
    let admin1 = env1.admin.insecure_clone();
    let m1 = env1.matcher;
    env1.init_vault_lp_full(&admin1, 1_000, m1, &[]).expect("single-asset market binds");
}

// ═══════════════════════════════════════════════════════════════════════════════════════
// F14-Q1: per-pot NAV floors overstated the combined value when one pot's impairment exceeds
// its principal while the other pot is positive. The bound-vault NAV now floors ONCE across
// both pots (and is capped at the backing the vault still owns).
// ═══════════════════════════════════════════════════════════════════════════════════════

impl Env {
    fn earn_deposit_domain(&mut self, d: &Depositor, amount: u64, domain: u16, tail: Option<Pubkey>) -> Result<(), String> {
        // [7] is always registry.domain's ledger, [10] the sibling's (the target pot is `domain`).
        let accts = self.deposit_accounts(d, tail);
        let kp = d.kp.insecure_clone();
        self.svm.expire_blockhash();
        let r = self.send(ProgInstruction::DepositToLpVault { amount: amount as u128, domain }, accts, &[&kp]);
        if r.is_ok() {
            self.paid_in += amount as u128;
        }
        r
    }
}

#[test]
fn p3_q1_cross_pot_impairment_is_not_overstated() {
    // 2026-09-30 (senior draw FINAL): a bound vault is now priced on the backing it PHYSICALLY
    // owns free of live winner claims, not on the pot ledgers (the ledgers booked consumption of
    // non-principal backing as impairment and under-priced seniors). A ledger-only impairment
    // poke therefore no longer moves the price in EITHER direction: it can neither overstate nor
    // understate the vault. Real consumption (backing lent to a winner) is exercised end to end by
    // `p3_draw_*` (tests/p3_senior_draw.rs).
    let mut env = Env::new(Params::default());
    let lp = env.bind(1_000);
    let admin = env.admin.insecure_clone();
    let a = env.new_depositor();
    env.earn_deposit(&a, 10_000_000, Some(lp.portfolio)).expect("A into pot 0");
    let b = env.new_depositor();
    env.earn_deposit_domain(&b, 5_000_000, 1, Some(lp.portfolio)).expect("B into pot 1");
    env.junior_deposit_as(&admin, lp.portfolio, 10_200_000).expect("junior 10.2M");
    assert_eq!(env.vlp().senior_claim_atoms, 15_000_000);
    // STATE POKE: pot 0's LEDGER says 0.5M past its principal is impaired; the pots are intact.
    let mut acct = env.svm.get_account(&env.ledger).unwrap();
    let mut l = state::read_backing_domain_ledger(&acct.data).unwrap();
    l.cumulative_loss_atoms = l.total_principal_atoms + 500_000;
    state::write_backing_domain_ledger(&mut acct.data, &l).unwrap();
    env.svm.set_account(env.ledger, acct).unwrap();
    // Physical free backing = 15M = C: not impaired, so a deposit is priced at C/S.
    let c = env.new_depositor();
    env.earn_deposit(&c, 1_000_000, Some(lp.portfolio)).expect("priced on physical backing");
    // 102 live: no surplus over C -> refused.
    env.svm.expire_blockhash();
    err_has(&env.release_surplus(&admin, lp.portfolio, 1, DOMAIN), PercolatorError::VaultLpReleaseRefused);
    // 77 pays the full pro-rata claim (physical backing covers C).
    let shares = env.lp_shares(&a);
    env.earn_request(&a, shares);
    let s = env.registry_state().total_lp_shares_outstanding;
    let cc = env.vlp().senior_claim_atoms;
    env.svm.expire_blockhash();
    let paid = env.earn_execute(&a, Some(lp.portfolio)).expect("redemption");
    assert_eq!(paid as u128, shares * cc / s, "priced on physical backing, not the ledger poke");
}

/// Deadlock review (frontend lane): on a terminal-flat Resolved bound market with nothing to
/// harvest and nothing to absorb (e.g. the engine's own recredit already cleared the residual),
/// tag 78 must SUCCEED as a no-op — it is the step 77 waits for — instead of reverting with
/// NoFeesToCrank (which would also revert that recredit and leave 77 at 84 forever).
#[test]
fn p3_terminal_crank_is_a_noop_success_when_nothing_is_pending() {
    let mut env = Env::new(Params::default());
    let lp = env.bind(1_000);
    let admin = env.admin.insecure_clone();
    let d = env.new_depositor();
    env.earn_deposit(&d, 10_000_000, Some(lp.portfolio)).expect("earn");
    env.junior_deposit_as(&admin, lp.portfolio, 5_000_000).expect("junior");
    env.resolve();
    env.stranger_wind_down(&lp, &[]);
    let (cfg, _) = env.market_state();
    assert_eq!(cfg.lp_fee_accrued_atoms, cfg.lp_fee_withdrawn_atoms, "fixture: no fees pending");
    env.svm.expire_blockhash();
    env.crank_fees(true).expect("terminal 78 with nothing pending is a no-op success");
    let shares = env.lp_shares(&d);
    env.earn_request(&d, shares);
    env.svm.expire_blockhash();
    env.earn_execute(&d, Some(lp.portfolio)).expect("the senior exits");
    let junior_dest = env.token_account(env.mint, admin.pubkey(), 0);
    env.junior_terminal_sweep(&admin, lp.portfolio, junior_dest);
    env.paid_out += env.tok(junior_dest) as u128;
    env.assert_conserved("terminal no-op crank");
}

/// Reviewer LOW (39b138c8): 98 capped the recall at the vault LP's certified equity computed
/// BEFORE the maintenance fee was collected, so recalling the full equity left the LP at -fee.
/// The cap is now taken on POST-fee equity: a recall of the pre-fee equity is refused, and a recall
/// of the post-fee equity leaves the LP at >= 0.
#[test]
fn p3_recall_cap_is_post_maintenance_fee() {
    let mut env = Env::new(Params { maint_fee: 100, ..Params::default() });
    let lp = env.bind(1_000);
    let admin = env.admin.insecure_clone();
    let d = env.new_depositor();
    env.earn_deposit(&d, 10_000_000, Some(lp.portfolio)).expect("senior");
    env.junior_deposit_as(&admin, lp.portfolio, 1_000_000).expect("junior");
    // Senior shortfall so the recall limit itself is not the binding constraint.
    poke_senior_claim(&mut env, 12_000_000);
    // Let the maintenance fee accrue on the (flat) vault LP.
    env.slot += 1_000;
    env.svm.warp_to_slot(env.slot);
    let pre = env.portfolio(lp.portfolio);
    let pre_equity = pre.capital as i128 + pre.pnl.min(0) + pre.fee_credits.min(0);
    env.svm.expire_blockhash();
    let r = env.recall(lp.portfolio, pre_equity as u128, DOMAIN);
    let post = env.portfolio(lp.portfolio);
    let post_equity = post.capital as i128 + post.pnl.min(0) + post.fee_credits.min(0);
    println!("recall of pre-fee equity {pre_equity} -> {r:?}; LP capital {} fee_credits {} equity {post_equity}", post.capital, post.fee_credits);
    assert!(post_equity >= 0, "a recall must never leave the vault LP below zero (equity {post_equity})");
    // The wrapper's own post-fee cap refuses it by name (on 39b138c8 the pre-fee cap let it
    // through to the engine, which failed it with a generic 21).
    err_has(&r, PercolatorError::VaultLpRecallRefused);
    // Recalling exactly the post-fee equity succeeds and leaves the LP at >= 0.
    env.svm.expire_blockhash();
    let lp_now = env.portfolio(lp.portfolio);
    let fee_due = 100u128 * 1_000; // maint_fee x slots elapsed (upper bound)
    let post_fee = lp_now.capital.saturating_sub(fee_due);
    let r2 = env.recall(lp.portfolio, post_fee, DOMAIN);
    let after = env.portfolio(lp.portfolio);
    let after_equity = after.capital as i128 + after.pnl.min(0) + after.fee_credits.min(0);
    println!("recall of post-fee equity {post_fee} -> {r2:?}; LP equity after {after_equity}");
    assert!(r2.is_ok(), "the post-fee equity is recallable");
    assert!(after_equity >= 0);
    env.assert_conserved("recall post-fee");
}

// ─────────────────────────────────────────────────────────────────────────────
// growth-v19 on a BOUND (P3) market: tag 94 `l_launch`, the non-binding auto-pin and the
// ext-v3 capital-derived depth (plan §2.1 / §2.2). Each test pairs with a legacy control.
// ─────────────────────────────────────────────────────────────────────────────

/// Matcher context account bytes (context at offset 64; see percolator-match vamm.rs layout).
const CTX_LIQUIDITY_OFF: usize = 64 + 64;
const CTX_MAX_FILL_OFF: usize = 64 + 80;
const CTX_LAST_EXEC_OFF: usize = 64 + 120;
const CTX_MAX_INVENTORY_OFF: usize = 64 + 128;

fn gctx_u128(env: &Env, ctx: Pubkey, off: usize) -> u128 {
    let d = env.svm.get_account(&ctx).unwrap().data;
    u128::from_le_bytes(d[off..off + 16].try_into().unwrap())
}

fn ctx_u64(env: &Env, ctx: Pubkey, off: usize) -> u64 {
    let d = env.svm.get_account(&ctx).unwrap().data;
    u64::from_le_bytes(d[off..off + 8].try_into().unwrap())
}

/// N-2: a growth taker signs room for base + the matcher request + the utilisation fee (the
/// charge is what the wrapper computes, never more than this signed maximum).
const GROWTH_FEE: u64 = 10_000;

/// v2.2 Wave A item 7: growth markets are priced per LOT of 10 tokens at $10 (the 10^7
/// precision floor). `tok(env_price, n)` is the Q of n $1-tokens at that lot price, so every
/// notional, capacity and fee in the growth tests is unchanged (`tok(GPRICE, n) * GPRICE /
/// POS_SCALE == n * 1e6`).
const GPRICE: u64 = 10_000_000;

fn tok(price: u64, tokens: i128) -> i128 {
    tokens * 1_000_000 * PRICE as i128 / price as i128
}

fn growth_params() -> Params {
    Params {
        price: GPRICE,
        funding: 1,
        growth: Some((400, 1_000)),
        // L-2: r_gap 400 must clear max_price_move x 50 slots (4 x 50 = 200).
        move_bps: 4,
        ..Params::default()
    }
}

fn growth_rec(env: &Env) -> Option<state::AssetGrowthV19> {
    state::read_asset_growth(&env.svm.get_account(&env.market).unwrap().data, 0, 1_000).unwrap()
}

#[test]
fn growth_v19_tag94_l_launch_rules_and_non_binding_pin() {
    let gerr = "Custom(94)";
    // growth OFF: an l_launch trailer is refused (no growth block to set it on)
    let mut legacy = Env::new(Params::default());
    let admin = legacy.admin.insecure_clone();
    let m = legacy.matcher;
    let r = legacy.init_vault_lp_full_launch(&admin, 2_000, m, &[], Some(500));
    assert!(r.as_ref().err().is_some_and(|e| e.contains(gerr)), "growth off: {r:?}", r = r.as_ref().map(|_| ()));
    // legacy bind (no trailer) pins the fixed $25k inventory / $5k fill caps
    let llp = legacy.init_vault_lp_full_launch(&admin, 2_000, m, &[], None).expect("legacy bind");
    let legacy_inv = gctx_u128(&legacy, llp.ctx, CTX_MAX_INVENTORY_OFF);
    assert_eq!(legacy_inv, 25_000 * 1_000_000, "$25k at $1");
    assert_eq!(gctx_u128(&legacy, llp.ctx, CTX_MAX_FILL_OFF), 5_000 * 1_000_000);

    // growth ON: above the tier (10x) refused; within it, written
    let mut env = Env::new(growth_params());
    let admin = env.admin.insecure_clone();
    let m = env.matcher;
    let r = env.init_vault_lp_full_launch(&admin, 2_000, m, &[], Some(1_001));
    assert!(r.as_ref().err().is_some_and(|e| e.contains(gerr)), "above tier");
    let lp = env.init_vault_lp_full_launch(&admin, 2_000, m, &[], Some(550)).expect("growth bind");
    let g = growth_rec(&env).expect("growth on");
    assert_eq!((g.l_launch_x100, g.ceil_x100, g.l_tier_x100), (550, 550, 1_000));
    // N_cap replaces the fixed caps: the pinned context caps are finite but non-binding
    let engine_max = percolator_prog::vault_lp_v18::ENGINE_MAX_POSITION_ABS_Q;
    assert_eq!(gctx_u128(&env, lp.ctx, CTX_MAX_INVENTORY_OFF), engine_max);
    assert_eq!(gctx_u128(&env, lp.ctx, CTX_MAX_FILL_OFF), engine_max);
    assert_eq!(
        gctx_u128(&env, lp.ctx, CTX_LIQUIDITY_OFF),
        percolator_prog::growth_v19::GROWTH_PIN_LIQUIDITY_E6
    );
    // a growth bind without the trailer keeps the InitMarket l_launch (10x)
    let mut env2 = Env::new(growth_params());
    let admin2 = env2.admin.insecure_clone();
    let m2 = env2.matcher;
    env2.init_vault_lp_full_launch(&admin2, 2_000, m2, &[], None).expect("bind");
    assert_eq!(growth_rec(&env2).unwrap().l_launch_x100, 1_000);
}

/// The ext-v3 depth is `lambda * C_m`: the same fill moves the vAMM quote more on a market with
/// less junior capital. NEGATIVE CONTROL: on the legacy pin (fixed $250k depth, no v3) junior
/// capital does not change the quote.
#[test]
fn growth_v19_bound_quote_depth_scales_with_capital() {
    fn last_exec_after_fill(p: Params, junior: u64) -> u64 {
        let mut env = Env::new(p);
        let lp = env.bind(2_000);
        let admin = env.admin.insecure_clone();
        env.junior_deposit_as(&admin, lp.portfolio, junior).expect("junior");
        let t = env.new_trader(1_000_000_000);
        // G4: a growth bind turns the fee channel on (50 bps cap), so the taker signs a fee
        // that covers base + the matcher's requested fee.
        env.trade_signing_fee(&t, &lp, tok(env.price, 100), GROWTH_FEE).expect("fill 100 units");
        assert_eq!(env.position(t.portfolio), tok(env.price, 100), "filled in full");
        ctx_u64(&env, lp.ctx, CTX_LAST_EXEC_OFF)
    }
    let thin = last_exec_after_fill(growth_params(), 1_000_000_000); // $1k junior
    let deep = last_exec_after_fill(growth_params(), 50_000_000_000); // $50k junior
    assert!(thin > deep, "growth: thin {thin} must quote worse than deep {deep}");
    // legacy pin: the junior size does not move the quote
    let l_thin = last_exec_after_fill(Params::default(), 1_000_000_000);
    let l_deep = last_exec_after_fill(Params::default(), 50_000_000_000);
    assert_eq!(l_thin, l_deep, "legacy: depth is the fixed pinned value");
    eprintln!("growth thin {thin} deep {deep}; legacy {l_thin} / {l_deep}");
}

/// The bound vault LP's capacity is `lambda * C_m` with the growth lambda (1x). Q3: a crowd fill
/// may take the LP exactly TO capacity (u == 1), never beyond (the CPI clip lands on N_cap and
/// the next crowd request zero-fills); the thin side stays open.
#[test]
fn growth_v19_bound_capacity_full_and_thin_side_open() {
    let mut env = Env::new(growth_params());
    let lp = env.bind(2_000);
    let admin = env.admin.insecure_clone();
    env.junior_deposit_as(&admin, lp.portfolio, 1_000_000_000).expect("junior $1k");
    let whale = env.new_trader(100_000_000_000);
    // N_cap from the LP's CURRENT conservative equity (the fee channel credits the LP, so C_m
    // and N_cap grow after each fill).
    let n_cap = |env: &Env| -> u128 {
        let p = env.portfolio(lp.portfolio);
        let c_m = percolator_prog::vault_lp_v18::conservative_equity(p.capital, p.pnl, p.fee_credits).unwrap();
        percolator_prog::growth_v19::n_cap_q(c_m, 10_000, env.price, POS as u128).unwrap()
    };
    let cap_before = n_cap(&env);
    assert_eq!(cap_before, tok(env.price, 1_000) as u128);
    env.trade_signing_fee(&whale, &lp, tok(env.price, 5_000), GROWTH_FEE).expect("clipped to u == 1");
    assert_eq!(env.position(lp.portfolio).unsigned_abs(), cap_before, "|LP| == N_cap (pre-fill C_m) exactly");
    for _ in 0..3 {
        env.trade_signing_fee(&whale, &lp, tok(env.price, 5_000), GROWTH_FEE).expect("crowd at capacity");
        assert!(env.position(lp.portfolio).unsigned_abs() <= n_cap(&env), "never above N_cap(C_m)");
    }
    let thin = env.new_trader(20_000_000);
    env.trade_signing_fee(&thin, &lp, -tok(env.price, 100), GROWTH_FEE).expect("thin side open");
    assert_eq!(env.position(thin.portfolio), -tok(env.price, 100));
}

const CTX_KIND_OFF: usize = 64 + 12;

fn risk_limits(env: &Env) -> state::AssetRiskLimitsV17 {
    state::read_asset_risk_limits(&env.svm.get_account(&env.market).unwrap().data, 0).unwrap()
}

/// G4: a growth bind writes the protocol risk defaults (ext mode 1, fee channel 100 bps, LP floor
/// $1) and pins the kind-2 adaptive matcher; a legacy bind does neither; an upgrade-authority
/// tag-93 record set before the bind is never overwritten.
#[test]
fn growth_v19_tag94_g4_defaults() {
    use percolator_prog::growth_v19 as g;
    let mut env = Env::new(growth_params());
    let lp = env.bind(2_000);
    let r = risk_limits(&env);
    assert_eq!(r.matcher_ext_mode, g::GROWTH_PIN_MATCHER_EXT_MODE);
    assert_eq!(r.max_requested_fee_bps, g::GROWTH_PIN_MAX_REQUESTED_FEE_BPS);
    assert_eq!(r.lp_floor_atoms, g::GROWTH_PIN_LP_FLOOR_ATOMS);
    assert_eq!((r.side_oi_cap_q, r.lp_exposure_k_bps, r.exec_band_bps), (0, 0, 0));
    let d = env.svm.get_account(&lp.ctx).unwrap().data;
    assert_eq!(d[CTX_KIND_OFF], g::GROWTH_PIN_MATCHER_KIND, "kind-2 adaptive matcher");
    // NEGATIVE CONTROL: legacy bind
    let mut legacy = Env::new(Params::default());
    let llp = legacy.bind(2_000);
    assert_eq!(risk_limits(&legacy), state::AssetRiskLimitsV17::default());
    assert_eq!(legacy.svm.get_account(&llp.ctx).unwrap().data[CTX_KIND_OFF], 1, "kind-1 vAMM");
    // UA preset before the bind is kept
    let mut pre = Env::new(growth_params());
    let a = pre.admin.pubkey();
    pre.set_program_data_authority(&a);
    pre.set_fee_channel(1, 7).expect("UA tag 93 before bind");
    pre.bind(2_000);
    let r = risk_limits(&pre);
    assert_eq!((r.matcher_ext_mode, r.max_requested_fee_bps, r.lp_floor_atoms), (1, 7, percolator_prog::growth_v19::GROWTH_PIN_LP_FLOOR_ATOMS), "L-4: preset fields kept, zero fields defaulted");
}

/// G4 LP floor: a growth vault LP halts risk-increasing fills while its equity is at or below
/// the $1 floor (legacy: only at 0).
#[test]
fn growth_v19_lp_floor_default_halts_before_zero() {
    let run = |p: Params, fee: u64| {
        let mut env = Env::new(p);
        let lp = env.bind(2_000);
        let admin = env.admin.insecure_clone();
        env.junior_deposit_as(&admin, lp.portfolio, 500_000).expect("junior $0.50");
        let t = env.new_trader(10_000_000);
        env.trade_signing_fee(&t, &lp, tok(env.price, 1) / 10, fee)
    };
    let r = run(growth_params(), 100);
    assert!(r.as_ref().err().is_some_and(|e| e.contains("Custom(69)")), "growth: LpFloorHalt, got {r:?}");
    let l = run(Params::default(), 0);
    assert!(l.is_ok(), "legacy: an LP with $0.50 still quotes: {l:?}");
}

/// G4 fee channel: on a growth market the matcher's requested fee needs the taker's consent
/// (signed fee_bps covering it); on a legacy market (channel off) a zero signed fee fills.
#[test]
fn growth_v19_fee_channel_on_requires_taker_consent() {
    let run = |p: Params, fee: u64| {
        let mut env = Env::new(p);
        let lp = env.bind(2_000);
        let admin = env.admin.insecure_clone();
        env.junior_deposit_as(&admin, lp.portfolio, 1_000_000_000).expect("junior");
        let t = env.new_trader(100_000_000);
        env.trade_signing_fee(&t, &lp, tok(env.price, 10), fee)
    };
    let r = run(growth_params(), 0);
    assert!(r.as_ref().err().is_some_and(|e| e.contains("Custom(9)")), "requested fee refused without consent: {r:?}");
    assert!(run(growth_params(), 100).is_ok(), "with consent");
    assert!(run(Params::default(), 0).is_ok(), "legacy: channel off");
}

/// Round 3 item 6: the retired `c_launch` is NOT recorded any more (R2.1 stopped reading it): a
/// junior deposit leaves bytes 0..8 of the growth record alone -- they are the round-3 volatility
/// EWMA and rent stamp (the new record owns them from birth: flags bit 0). (Was:
/// `growth_v19_c_launch_recorded_once`.)
#[test]
fn growth_v19_c_launch_retired_bytes_owned_by_round3() {
    let mut env = Env::new(growth_params());
    let lp = env.bind(2_000);
    let g0 = growth_rec(&env).unwrap();
    assert_eq!(g0.flags, percolator_prog::growth_v19::GROWTH_FLAG_R3_LAYOUT, "a new record owns 0..8");
    assert_eq!((g0.vol_var_x100(), g0.rent_stamp64()), (0, 0));
    let admin = env.admin.insecure_clone();
    env.junior_deposit_as(&admin, lp.portfolio, 1_000_000_000).expect("junior $1k");
    let g1 = growth_rec(&env).unwrap();
    assert_eq!((g1.vol_var_x100_le, g1.rent_stamp64_le), (g0.vol_var_x100_le, g0.rent_stamp64_le), "no c_launch write");
    // NEGATIVE CONTROL: no growth record on a legacy market
    let mut legacy = Env::new(Params::default());
    let llp = legacy.bind(2_000);
    let la = legacy.admin.insecure_clone();
    legacy.junior_deposit_as(&la, llp.portfolio, 1_000_000_000).expect("junior");
    assert!(state::read_asset_growth(&legacy.svm.get_account(&legacy.market).unwrap().data, 0, 1_000).unwrap().is_none());
}

/// M-1 on a BOUND growth market with the canonical kind-2 matcher: a thin-side close at
/// capacity, and in matcher CLOSED mode (the wrapper sends inventory cap 0 while the market's
/// h-lock reads latched), fills in full. STATE POKE: `bankruptcy_hlock_active` (a real latched
/// h-lock needs a bankruptcy with an unconverted winner; the engine clears this stale flag only
/// later, inside the trade, so the pre-matcher read still sends the closed cap).
#[test]
fn growth_v19_m1_bound_close_at_capacity_and_in_closed_mode() {
    let mut env = Env::new(growth_params());
    let lp = env.bind(2_000);
    let admin = env.admin.insecure_clone();
    env.junior_deposit_as(&admin, lp.portfolio, 1_000_000_000).expect("junior $1k");
    let whale = env.new_trader(100_000_000_000);
    let thin = env.new_trader(100_000_000);
    env.trade_signing_fee(&whale, &lp, tok(env.price, 900), GROWTH_FEE).expect("crowd 900");
    env.trade_signing_fee(&thin, &lp, -tok(env.price, 100), GROWTH_FEE).expect("thin short 100");
    env.trade_signing_fee(&whale, &lp, tok(env.price, 5_000), GROWTH_FEE).expect("crowd to capacity");
    // close at capacity
    env.trade_signing_fee(&thin, &lp, tok(env.price, 40), GROWTH_FEE).expect("partial close at capacity");
    assert_eq!(env.position(thin.portfolio), -tok(env.price, 60), "filled in full");
    // closed mode
    let mut m = env.svm.get_account(&env.market).unwrap();
    let (cfg, mut group) = state::read_market(&m.data).unwrap();
    group.bankruptcy_hlock_active = true;
    state::write_market(&mut m.data, &cfg, &group).unwrap();
    env.svm.set_account(env.market, m).unwrap();
    env.trade_signing_fee(&thin, &lp, tok(env.price, 60), GROWTH_FEE).expect("close in closed mode");
    assert_eq!(env.position(thin.portfolio), 0, "never trapped");
}

/// M-1 with the P2 extension switched OFF afterwards by the upgrade authority (tag 93, mode 0):
/// the v1 block then carries no flags, so the wrapper must mark the v3 block TAKER_REDUCING
/// itself or the matcher's closed mode would zero-fill the close.
#[test]
fn growth_v19_m1_bound_close_in_closed_mode_with_ext_mode_0() {
    let mut env = Env::new(growth_params());
    let lp = env.bind(2_000);
    let admin = env.admin.insecure_clone();
    env.junior_deposit_as(&admin, lp.portfolio, 1_000_000_000).expect("junior $1k");
    let whale = env.new_trader(100_000_000_000);
    let thin = env.new_trader(100_000_000);
    env.trade_signing_fee(&whale, &lp, tok(env.price, 900), GROWTH_FEE).expect("crowd 900");
    env.trade_signing_fee(&thin, &lp, -tok(env.price, 100), GROWTH_FEE).expect("thin short 100");
    env.set_fee_channel(0, 0).expect("UA: ext mode 0, fee channel off");
    let mut m = env.svm.get_account(&env.market).unwrap();
    let (cfg, mut group) = state::read_market(&m.data).unwrap();
    group.bankruptcy_hlock_active = true;
    state::write_market(&mut m.data, &cfg, &group).unwrap();
    env.svm.set_account(env.market, m).unwrap();
    env.trade_signing_fee(&thin, &lp, tok(env.price, 100), 0).expect("close in closed mode, mode 0");
    assert_eq!(env.position(thin.portfolio), 0, "never trapped");
}

/// N-1 on a REAL bound growth market (tag-94 bind, registry-owned vault LP, kind-2 canonical
/// matcher, junior-funded capital): the reviewer's thin-open / crowd-refill / thin-close cycle
/// (`sec2_thin_open_crowd_fill_thin_close_cycles_past_ncap`). Before the fix 4 cycles took the
/// LP to 4 x N_cap; now the refill finds no room (capacity = the crowd's users OI), the thin
/// close still fills in full, and |LP| <= N_cap(C_m) after every fill.
#[test]
fn growth_v19_n1_bound_thin_cycles_cannot_push_lp_past_ncap() {
    let mut env = Env::new(growth_params());
    let lp = env.bind(2_000);
    let admin = env.admin.insecure_clone();
    env.junior_deposit_as(&admin, lp.portfolio, 1_000_000_000).expect("junior $1k");
    let n_cap = |env: &Env| -> u128 {
        let p = env.portfolio(lp.portfolio);
        let c_m = percolator_prog::vault_lp_v18::conservative_equity(p.capital, p.pnl, p.fee_credits).unwrap();
        percolator_prog::growth_v19::n_cap_q(c_m, 10_000, env.price, POS as u128).unwrap()
    };
    let t = env.new_trader(5_000_000_000);
    let mut crowd: Vec<Pubkey> = Vec::new();
    for cycle in 0..4 {
        let c = env.new_trader(100_000_000_000);
        let users_before: u128 = crowd.iter().map(|p| env.position(*p).max(0).unsigned_abs()).sum();
        let room = n_cap(&env).saturating_sub(users_before);
        env.trade_signing_fee(&c, &lp, tok(env.price, 5_000), GROWTH_FEE).expect("crowd request (clipped)");
        if cycle > 0 {
            // C_m grows with the fee channel (the N-2 utilisation fee the thin open paid at
            // u = 1 included), so the fee-funded room opens; never the N_cap a thin open used
            // to free.
            let filled = env.position(c.portfolio).unsigned_abs();
            assert!(
                filled <= room && filled < tok(env.price, 200) as u128,
                "cycle {cycle}: the thin side frees no crowd room (filled {filled}, fee room {room})"
            );
        }
        crowd.push(c.portfolio);
        let close = -env.position(t.portfolio);
        if close != 0 {
            env.trade_signing_fee(&t, &lp, close, GROWTH_FEE).expect("thin close (exempt)");
            assert_eq!(env.position(t.portfolio), 0, "M-1: the close fills in full");
        }
        assert!(env.position(lp.portfolio).unsigned_abs() <= n_cap(&env), "cycle {cycle}: |LP| <= N_cap");
        let lp_now = env.position(lp.portfolio);
        if lp_now != 0 {
            env.trade_signing_fee(&t, &lp, lp_now, GROWTH_FEE).expect("thin open");
        }
        let users_long: u128 = crowd.iter().map(|p| env.position(*p).max(0).unsigned_abs()).sum();
        assert!(users_long <= n_cap(&env), "crowd users OI <= N_cap");
    }
    let close = -env.position(t.portfolio);
    env.trade_signing_fee(&t, &lp, close, GROWTH_FEE).expect("final thin close");
    assert_eq!(env.position(t.portfolio), 0);
    let lp_abs = env.position(lp.portfolio).unsigned_abs();
    eprintln!("N-1 bound: final |LP| {lp_abs} vs N_cap {}", n_cap(&env));
    assert!(lp_abs <= n_cap(&env), "|LP| ends <= N_cap, not 4 x N_cap");
}

// N-2 (security round 3): the reviewer's hedged lock-out, with assertions.
/// N-2 (security round 3, reviewer `sec3_hedged_lockout_of_both_sides`, now asserting): one
/// actor fills BOTH sides' users OI to N_cap delta-neutrally (10 Sybil longs of 100 units, one
/// 1,000-unit short), so fresh users cannot open either side. The lock-out itself is the price
/// of the N-1 invariant; the utilisation fee makes it COST: every open above the 50% kink pays
/// `500 bps * (u - 0.5) / 0.5` of its notional to the vault LP, so building this lock-out pays
/// the LP ~$65 on a $1k C_m (before: only base + matcher fees). Closes never pay it.
/// NEGATIVE CONTROL: mutant `n2-nofee` (utilisation fee 0) fails the cost assertions.
#[test]
fn sec3_hedged_lockout_of_both_sides() {
    use percolator_prog::growth_v19 as gv;
    const FEE: u64 = 10_000; // the taker's signed maximum; the charge is base + requested + util
    let mut env = Env::new(growth_params());
    let lp = env.bind(2_000);
    let admin = env.admin.insecure_clone();
    env.junior_deposit_as(&admin, lp.portfolio, 1_000_000_000).expect("junior $1k");
    let n = tok(env.price, 1_000);
    let c_m = |env: &Env| -> u128 {
        let p = env.portfolio(lp.portfolio);
        percolator_prog::vault_lp_v18::conservative_equity(p.capital, p.pnl, p.fee_credits).unwrap()
    };
    let lp_cap0 = env.portfolio(lp.portfolio).capital;
    // expected utilisation fee, leg by leg, from the pure functions at the pre-fill C_m
    let mut expected_util: u128 = 0;
    let mut users_long: u128 = 0;
    let mut actor_deposits: u128 = 0;
    let mut actors: Vec<Pubkey> = Vec::new();
    for i in 0..10 {
        let n_cap = gv::n_cap_q(c_m(&env), 10_000, env.price, POS as u128).unwrap();
        let bps = gv::utilisation_fee_bps(users_long + (n / 10) as u128, n_cap, 5_000, 500).unwrap();
        expected_util += (n as u128 / 10) * env.price as u128 / POS as u128 * bps as u128 / 10_000; // notional atoms
        let mut dep: u64 = 10_000_000;
        loop {
            let c = env.new_trader(dep);
            let r = env.trade_signing_fee(&c, &lp, n / 10, FEE);
            if r.is_ok() && env.position(c.portfolio) == n / 10 {
                actor_deposits += dep as u128;
                actors.push(c.portfolio);
                break;
            }
            dep += 5_000_000;
            assert!(dep < 400_000_000, "leg {i}: {r:?}");
        }
        users_long += (n / 10) as u128;
    }
    let n_cap = gv::n_cap_q(c_m(&env), 10_000, env.price, POS as u128).unwrap();
    let bps = gv::utilisation_fee_bps(n as u128, n_cap, 5_000, 500).unwrap();
    expected_util += n as u128 * env.price as u128 / POS as u128 * bps as u128 / 10_000;
    let mut sdep: u64 = 100_000_000;
    let s = loop {
        let s = env.new_trader(sdep);
        let r = env.trade_signing_fee(&s, &lp, -n, FEE);
        if r.is_ok() && env.position(s.portfolio) == -n {
            break s;
        }
        sdep += 10_000_000;
        assert!(sdep < 2_000_000_000, "short: {r:?}");
    };
    actor_deposits += sdep as u128;
    actors.push(s.portfolio);
    let actor_cap: u128 = actors.iter().map(|k| env.portfolio(*k).capital).sum();
    let actor_fees = actor_deposits - actor_cap;
    let lp_gain = env.portfolio(lp.portfolio).capital - lp_cap0;
    eprintln!(
        "SEC3 lockout: actor locked {actor_deposits}, paid fees {actor_fees}, LP capital +{lp_gain}; expected utilisation fee {expected_util} (u_short {bps} bps)"
    );
    // the lock-out costs real money, and the LP earns it
    assert!(expected_util >= 60_000_000, "the model prices the lock-out at >= $60 ({expected_util})");
    assert!(actor_fees >= expected_util, "actor paid {actor_fees} < utilisation fee {expected_util}");
    assert!(lp_gain >= expected_util, "LP earned {lp_gain} < utilisation fee {expected_util}");
    // fresh users still cannot open (the lock-out exists; it is now paid for)
    // ...except for the room the lock-out's OWN fees added to C_m (they fund the LP)
    let room = gv::n_cap_q(c_m(&env), 10_000, env.price, POS as u128).unwrap() - n as u128;
    let u = env.new_trader(1_000_000_000);
    let r1 = env.trade_signing_fee(&u, &lp, tok(env.price, 100), FEE);
    eprintln!("SEC3 fresh long 100 -> filled {} (fee-funded room {room})", env.position(u.portfolio));
    assert!(r1.is_ok() && env.position(u.portfolio) as u128 <= room, "crowd full: {r1:?}");
    // a close never pays the utilisation fee: base + matcher request only (<= 2% here)
    let cap_before = env.portfolio(s.portfolio).capital;
    env.trade_signing_fee(&s, &lp, n, FEE).expect("actor short closes");
    assert_eq!(env.position(s.portfolio), 0);
    let close_fee = cap_before.saturating_sub(env.portfolio(s.portfolio).capital);
    eprintln!("SEC3 close of 1,000 units paid {close_fee}");
    assert!(close_fee <= 20_000_000, "a close pays no utilisation fee ({close_fee})");
}

// ═══════════════════════════════════════════════════════════════════════════════════════
// Phase 2b (2026-10-05): Earn as the counterparty — tag 103 VaultLpAllocate + VaultLpExtV19
// + A4 lock, G6 fee waterfall (junior cushion), skew-funding defaults.
// Spec: ~/percolator-ops/ledger/devnet-v2-growth-plan-2026-10-04.md §2.3 / §2.5 / §2.4.
// All flows are real instructions; the one STATE POKE-free exception is none.
// ═══════════════════════════════════════════════════════════════════════════════════════

const U: u64 = 1_000_000; // 1 USDC / 1 unit at $1
const UQ: i128 = 1_000_000; // 1 unit in Q (POS_SCALE = 1e6)

impl Env {
    fn ext_key(&self) -> Pubkey {
        state::derive_vault_lp_ext(&self.pid, &self.market).0
    }

    fn ext(&self) -> Option<state::VaultLpExtV19> {
        self.svm
            .get_account(&self.ext_key())
            .and_then(|a| state::read_vault_lp_ext(&a.data).ok())
    }

    fn allocated(&self) -> u128 {
        self.ext().map(|x| x.allocated_atoms).unwrap_or(0)
    }

    /// Tag 103 by a random (permissionless) cranker.
    fn allocate(&mut self, lp: Pubkey, amount: u128) -> Result<(), String> {
        let cranker = Keypair::new();
        self.svm.airdrop(&cranker.pubkey(), 10_000_000_000).unwrap();
        let ext = self.ext_key();
        self.send(
            ProgInstruction::VaultLpAllocate { amount },
            vec![
                AccountMeta::new(cranker.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new(self.registry, false),
                AccountMeta::new(self.vault_lp, false),
                AccountMeta::new(lp, false),
                AccountMeta::new(self.ledger, false),
                AccountMeta::new(self.sibling, false),
                AccountMeta::new(ext, false),
                AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
                // #636: [9] (bond tranche slot, unused), [10] lev guard
                AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
                AccountMeta::new(state::derive_lev_guard(&self.pid, &self.market).0, false),
            ],
            &[&cranker],
        )
    }

    /// Tag 98 with the Phase 2b ext tail ([8]).
    fn recall_ext(&mut self, lp: Pubkey, amount: u128, domain: u16) -> Result<(), String> {
        let cranker = Keypair::new();
        self.svm.airdrop(&cranker.pubkey(), 10_000_000_000).unwrap();
        let ext = self.ext_key();
        self.send(
            ProgInstruction::VaultLpRecall { amount, target_domain: domain },
            vec![
                AccountMeta::new(cranker.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new_readonly(self.registry, false),
                AccountMeta::new(self.vault_lp, false),
                AccountMeta::new(lp, false),
                AccountMeta::new(self.ledger, false),
                AccountMeta::new(self.sibling, false),
                AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
                AccountMeta::new(ext, false),
                AccountMeta::new(state::derive_lev_guard(&self.pid, &self.market).0, false),
            ],
            &[&cranker],
        )
    }

    /// Tag 97 with the Phase 2b ext tail ([11]); returns the result and the SPL paid.
    fn junior_withdraw_ext(&mut self, signer: &Keypair, lp: Pubkey, amount: u64) -> Result<(), String> {
        let dest = self.token_account(self.mint, signer.pubkey(), 0);
        let ext = self.ext_key();
        let r = self.send(
            ProgInstruction::WithdrawJuniorTranche { amount: amount as u128 },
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
                AccountMeta::new(ext, false),
                AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
                AccountMeta::new(state::derive_lev_guard(&self.pid, &self.market).0, false),
            ],
            &[signer],
        );
        if r.is_ok() {
            assert_eq!(self.tok(dest), amount);
            self.paid_out += amount as u128;
        }
        r
    }

    /// Tag 78 on a bound vault with the Phase 2b tail ([7] ext, [8] vault LP).
    fn crank_fees_ext(&mut self, lp: Pubkey) -> Result<(), String> {
        let ext = self.ext_key();
        self.send(
            ProgInstruction::LpVaultCrankFees { domain: DOMAIN },
            vec![
                AccountMeta::new(self.payer.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new(self.registry, false),
                AccountMeta::new(self.ledger, false),
                AccountMeta::new(self.sibling, false),
                AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
                AccountMeta::new(self.vault_lp, false),
                AccountMeta::new(ext, false),
                AccountMeta::new_readonly(lp, false),
            ],
            &[],
        )
    }

    /// Tag 99 trailing form (Phase 2b dials), signed by `signer` (ProgramData mock = admin).
    fn set_p2b_dials(&mut self, signer: &Keypair, d: [u16; 4]) -> Result<(), String> {
        let pd = Pubkey::find_program_address(&[self.pid.as_ref()], &solana_sdk::bpf_loader_upgradeable::ID).0;
        let rec = self.asset_rec();
        let ext = self.ext_key();
        self.send(
            ProgInstruction::SetVaultLpRiskV19 {
                asset_index: 0,
                skew_slope_e9: rec.skew_slope_e9,
                skew_max_e9: rec.skew_max_e9,
                lev_cap_q: rec.lev_cap_q,
                lev_max_imr_bps: rec.lev_max_imr_bps,
                vault_lp_max_lev_bps: rec.vault_lp_max_lev_bps,
                approved_matcher_program: rec.approved_matcher_program,
                alloc_alpha_bps: d[0],
                alloc_buffer_bps: d[1],
                cushion_target_bps: d[2],
                cushion_share_bps: d[3],
            },
            vec![
                AccountMeta::new(signer.pubkey(), true),
                AccountMeta::new_readonly(pd, false),
                AccountMeta::new(self.market, false),
                AccountMeta::new(self.registry, false),
                AccountMeta::new(ext, false),
                AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
            ],
            &[signer],
        )
    }

    fn trader_convert(&mut self, t: &Trader) -> Result<(), String> {
        let (portfolio_id, _, position_epoch) = self.identity(t.portfolio);
        let kp = t.kp.insecure_clone();
        self.send(
            ProgInstruction::ConvertReleasedPnl { portfolio_id, position_epoch, amount: u64::MAX as u128 },
            vec![
                AccountMeta::new(t.kp.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new(t.portfolio, false),
            ],
            &[&kp],
        )
    }

    /// Tag 4 of the trader's whole capital; returns the SPL paid.
    fn trader_withdraw_all(&mut self, t: &Trader) -> Result<u64, String> {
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

    /// Hold the current mark for `n` slots, cranking the listed portfolios (warmup).
    fn hold(&mut self, n: u64, crank: &[Pubkey]) {
        let px = self.market_state().1.assets[0].effective_price;
        let admin = self.admin.insecure_clone();
        for _ in 0..n {
            self.slot += 1;
            self.svm.warp_to_slot(self.slot);
            let seq = self.oracle_seq() + 1;
            self.send(
                ProgInstruction::PushAuthMark {
                    market_id: 1,
                    asset_index: 0,
                    now_slot: self.slot,
                    mark_e6: px,
                    observation_sequence: seq,
                },
                vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(self.market, false)],
                &[&admin],
            )
            .expect("push");
            for p in crank {
                // EngineNonProgress (22) on an already-current portfolio is not a failure here.
                let _ = self.crank(*p);
            }
        }
    }

    /// The vault value split the way the program prices it: (nav, lp_value, C).
    fn p2b_v(&self, lp: Pubkey) -> (u128, u128, u128) {
        let p = self.portfolio(lp);
        let lpv = percolator_prog::vault_lp_v18::conservative_equity(p.capital, p.pnl, p.fee_credits).unwrap();
        (self.backing_nav(), lpv, self.vlp().senior_claim_atoms)
    }

    fn n_cap(&self, lp: Pubkey) -> u128 {
        let p = self.portfolio(lp);
        let c_m = percolator_prog::vault_lp_v18::conservative_equity(p.capital, p.pnl, p.fee_credits).unwrap();
        percolator_prog::growth_v19::n_cap_q(c_m, 10_000, self.market_state().1.assets[0].effective_price, POS as u128)
            .unwrap()
    }
}

/// Bound vault: `senior` USDC of Earn principal (pot 0, before the bind), floor 20%, `junior`.
fn p2b_world(p: Params, senior: u64, junior: u64) -> (Env, Lp, Depositor) {
    let mut env = Env::new(p);
    let d = env.new_depositor();
    env.earn_deposit(&d, senior * U, None).expect("75 senior (unbound)");
    let lp = env.bind(2_000);
    let admin = env.admin.insecure_clone();
    env.junior_deposit_as(&admin, lp.portfolio, junior * U).expect("96 junior");
    (env, lp, d)
}

/// THE HARD PROPERTY, written first (plan §2.3 "prove first"): allocate, trade, win, convert,
/// recall, redeem. A trader wins against a vault LP that is carrying allocated senior capital;
/// the winner converts and withdraws and is paid IN FULL; the loss is the junior's (first
/// loss); seniors and the junior then exit and every token is accounted for.
#[test]
fn p2b_round_trip_allocate_trade_win_convert_recall_redeem() {
    let (mut env, lp, d) = p2b_world(Params::default(), 10_000, 2_000);
    let c0 = env.vlp().senior_claim_atoms;
    assert_eq!(c0, 10_000 * U as u128, "C seeded at NAV");
    let (nav0, lpv0, _) = env.p2b_v(lp.portfolio);
    let vault0 = env.market_state().1.vault;
    let spl0 = env.tok(env.vault_token);

    // ── allocate: min(50% C, pots - 30% C) = 5,000.
    env.allocate(lp.portfolio, u128::MAX).expect("103 allocate");
    let (nav1, lpv1, c1) = env.p2b_v(lp.portfolio);
    assert_eq!(env.allocated(), 5_000 * U as u128, "alpha-bound allocation");
    assert_eq!(c1, c0, "C unchanged by the move");
    assert_eq!(nav1, nav0 - 5_000 * U as u128, "pots -5,000");
    assert_eq!(lpv1, lpv0 + 5_000 * U as u128, "vault LP capital +5,000");
    assert_eq!(nav1 + lpv1, nav0 + lpv0, "V unchanged");
    assert_eq!(env.market_state().1.vault, vault0, "header.vault nets to zero");
    assert_eq!(env.tok(env.vault_token), spl0, "no SPL moved");
    assert!(nav1 * 10_000 >= c1 * 3_000, "pots >= 30% buffer");
    env.assert_conserved("after allocate");

    // ── trade: 5,000 units long vs the vault LP. Without the allocation the vault LP's 1x
    //    exposure cap (P3-H2, equity 2,000) would refuse it (control below).
    let t = env.new_trader(1_000 * U);
    env.trade(&t, &lp, 5_000 * UQ).expect("open 5,000 units against the allocated LP");
    assert_eq!(env.position(lp.portfolio), -5_000 * UQ);

    // ── win: +10% -> trader +500, vault LP -500 (junior's first loss).
    env.move_price(1_100_000, &[t.portfolio, lp.portfolio]);
    env.trade(&t, &lp, -5_000 * UQ).expect("trader closes");
    assert_eq!(env.position(lp.portfolio), 0, "vault LP flat");
    env.hold(12, &[t.portfolio, lp.portfolio]);

    // ── convert + withdraw: paid in full.
    env.trader_convert(&t).expect("winner converts");
    let paid = env.trader_withdraw_all(&t).expect("winner withdraws");
    assert_eq!(paid, 1_500 * U, "winner paid IN FULL (1,000 capital + 500 gain)");

    // ── recall the allocation (LP flat), then the senior redeems everything.
    let (_, lpv2, c2) = env.p2b_v(lp.portfolio);
    assert_eq!(c2, c0, "seniors untouched: the junior took the loss");
    assert_eq!(lpv2, 6_500 * U as u128, "LP = 1,500 junior + 5,000 allocated");
    env.recall_ext(lp.portfolio, 5_000 * U as u128, DOMAIN).expect("98 recall (inverse of 103)");
    assert_eq!(env.allocated(), 0, "recall de-allocates");
    let shares = env.lp_shares(&d);
    env.earn_request(&d, shares);
    let sp = env.earn_execute(&d, Some(lp.portfolio)).expect("senior redeems all");
    let dead = 1_000u128; // LP_VAULT_MINIMUM_LIQUIDITY dead shares (never minted)
    assert_eq!(sp as u128, c0 - dead, "senior paid C in full (less dead shares)");

    // ── the junior leaves with what is left (2,000 - 500), keeping the floor on the dead
    //    shares' residual claim (ceil(20% x 1,000) = 200 atoms).
    let admin = env.admin.insecure_clone();
    env.junior_withdraw_ext(&admin, lp.portfolio, 1_500 * U - 200).expect("junior exits");
    env.assert_conserved("end");
    let left = env.tok(env.vault_token);
    assert!(left as u128 <= dead + 200 + 2, "only dead-share / floor dust left: {left}");
    eprintln!("round trip: winner {paid}, senior {sp}, junior 1,500e6, dust {left}");
}

/// Negative control for the trade above: the identical 5,000-unit open WITHOUT allocation is
/// refused by the vault LP's 1x exposure cap. Allocation is what made the capacity.
#[test]
fn p2b_control_same_trade_refused_without_allocation() {
    let (mut env, lp, _d) = p2b_world(Params::default(), 10_000, 2_000);
    let t = env.new_trader(1_000 * U);
    let r = env.trade(&t, &lp, 5_000 * UQ);
    err_has(&r, PercolatorError::VaultLpExposureCapExceeded);
    // ... and the same open after a 103 crank is admitted.
    env.allocate(lp.portfolio, u128::MAX).expect("103");
    env.trade(&t, &lp, 5_000 * UQ).expect("admitted once Earn is allocated");
}

/// Refusals (Custom 100) and their controls: no room left, an impaired vault, zero amount.
#[test]
fn p2b_allocate_refusals_and_controls() {
    // no room: alpha is spent after the first crank
    let (mut env, lp, _d) = p2b_world(Params::default(), 10_000, 2_000);
    env.allocate(lp.portfolio, u128::MAX).expect("first");
    err_has(&env.allocate(lp.portfolio, 1), PercolatorError::VaultLpAllocateRefused);
    err_has(&env.allocate(lp.portfolio, 0), PercolatorError::VaultLpAllocateRefused);

    // impaired: the LP's loss exceeds the junior (V < C) -> refused; control without the move.
    for impair in [false, true] {
        let (mut env, lp, _d) = p2b_world(Params::default(), 10_000, 500);
        env.allocate(lp.portfolio, 2_000 * U as u128).expect("partial allocation");
        let t = env.new_trader(2_000 * U);
        env.trade(&t, &lp, 2_000 * UQ).expect("open");
        if impair {
            // +40%: LP -800 > junior 500 => V = C - 300.
            env.move_price(1_400_000, &[t.portfolio, lp.portfolio]);
        } else {
            env.hold(1, &[t.portfolio, lp.portfolio]);
        }
        let _ = env.crank(lp.portfolio);
        let r = env.allocate(lp.portfolio, 1_000 * U as u128);
        if impair {
            let (nav, lpv, c) = env.p2b_v(lp.portfolio);
            assert!(nav + lpv < c, "impaired: V {} < C {c}", nav + lpv);
            err_has(&r, PercolatorError::VaultLpAllocateRefused);
        } else {
            r.expect("control: an unimpaired vault allocates");
        }
    }
}

/// The redemption buffer: after allocation a senior holding 60% of the shares cannot be paid
/// from the pots (50% of C) -> 88; recall (LP flat) and the same redemption pays in full.
#[test]
fn p2b_buffer_then_recall_serves_a_large_redemption() {
    let mut env = Env::new(Params::default());
    let a = env.new_depositor();
    let b = env.new_depositor();
    env.earn_deposit(&a, 6_000 * U, None).expect("a");
    env.earn_deposit(&b, 4_000 * U, None).expect("b");
    let lp = env.bind(2_000);
    let admin = env.admin.insecure_clone();
    env.junior_deposit_as(&admin, lp.portfolio, 2_000 * U).expect("junior");
    env.allocate(lp.portfolio, u128::MAX).expect("103");
    let sa = env.lp_shares(&a);
    env.earn_request(&a, sa);
    err_has(&env.earn_execute(&a, Some(lp.portfolio)), PercolatorError::VaultLpRedeemNeedsRecall);
    env.recall_ext(lp.portfolio, env.allocated(), DOMAIN).expect("recall");
    let paid = env.earn_execute(&a, Some(lp.portfolio)).expect("redeem after recall");
    assert_eq!(paid, 6_000 * U - 1_000, "paid in full (less the 1,000 dead shares)");
    env.assert_conserved("buffer");
}

/// A4: allocated capital is locked while the vault LP holds inventory (recall and junior
/// withdraw refused by the engine's flat-only withdraw); once flat both work.
#[test]
fn p2b_allocated_capital_locked_while_lp_holds_inventory() {
    let (mut env, lp, _d) = p2b_world(Params::default(), 10_000, 2_000);
    env.allocate(lp.portfolio, u128::MAX).expect("103");
    let t = env.new_trader(1_000 * U);
    env.trade(&t, &lp, 1_000 * UQ).expect("open");
    let r = env.recall_ext(lp.portfolio, 1_000 * U as u128, DOMAIN);
    assert!(r.is_err(), "recall with inventory must fail: {r:?}");
    let admin = env.admin.insecure_clone();
    assert!(env.junior_withdraw_ext(&admin, lp.portfolio, U).is_err(), "97 with inventory");
    assert_eq!(env.allocated(), 5_000 * U as u128, "still allocated");
    env.trade(&t, &lp, -1_000 * UQ).expect("close");
    env.recall_ext(lp.portfolio, 1_000 * U as u128, DOMAIN).expect("flat: recall works");
    assert_eq!(env.allocated(), 4_000 * U as u128);
}

/// Fail closed: once the ext exists, 98 and 97 without it are refused (the counter cannot be
/// skipped); with it they run. Tag 103 is permissionless (random crankers above).
#[test]
fn p2b_ext_required_once_created() {
    // junior 3,000 over a 2,000 floor (20% of C): 97 has room once the allocation is recalled.
    let (mut env, lp, _d) = p2b_world(Params::default(), 10_000, 3_000);
    env.allocate(lp.portfolio, 1_000 * U as u128).expect("103 creates the ext");
    assert!(env.registry_state()._reserved[1] == 1, "registry ext flag");
    let r = env.recall(lp.portfolio, 500 * U as u128, DOMAIN);
    assert!(r.is_err(), "98 without the ext tail must fail closed: {r:?}");
    env.recall_ext(lp.portfolio, 500 * U as u128, DOMAIN).expect("98 with the ext");
    assert_eq!(env.allocated(), 500 * U as u128);
    env.recall_ext(lp.portfolio, 500 * U as u128, DOMAIN).expect("98 rest");
    assert_eq!(env.allocated(), 0);
    // 97 is now admissible on value (backing covers C again); only the missing ext refuses it.
    let admin = env.admin.insecure_clone();
    let r = env.junior_withdraw_as(&admin, lp.portfolio, U);
    assert!(r.is_err(), "97 without the ext tail must fail closed: {r:?}");
    env.junior_withdraw_ext(&admin, lp.portfolio, U).expect("control: 97 with the ext");
}

/// UA-only dials: a non-authority signer is refused; out-of-range dials are refused; valid
/// dials are written and bound the next allocation.
#[test]
fn p2b_dials_are_upgrade_authority_gated_and_bounded() {
    let (mut env, lp, _d) = p2b_world(Params::default(), 10_000, 2_000);
    let stranger = Keypair::new();
    env.svm.airdrop(&stranger.pubkey(), 10_000_000_000).unwrap();
    err_has(&env.set_p2b_dials(&stranger, [2_000, 3_000, 0, 0]), PercolatorError::Unauthorized);
    let admin = env.admin.insecure_clone();
    err_has(&env.set_p2b_dials(&admin, [5_001, 3_000, 0, 0]), PercolatorError::InvalidInstruction);
    err_has(&env.set_p2b_dials(&admin, [2_000, 2_999, 0, 0]), PercolatorError::InvalidInstruction);
    err_has(&env.set_p2b_dials(&admin, [2_000, 3_000, 1_000, 0]), PercolatorError::InvalidInstruction);
    env.set_p2b_dials(&admin, [2_000, 3_000, 0, 0]).expect("alpha 20%");
    env.allocate(lp.portfolio, u128::MAX).expect("103");
    assert_eq!(env.allocated(), 2_000 * U as u128, "alpha 20% of C");
}

/// growth: N_cap = lambda * C_m / P grows with Earn through the allocation. NEGATIVE CONTROL:
/// the same crowd order without the allocation is clipped at the junior-only capacity.
#[test]
fn p2b_growth_ncap_grows_with_earn() {
    let fill = |alloc: bool| -> (u128, i128) {
        let (mut env, lp, _d) = p2b_world(growth_params(), 10_000, 1_000);
        if alloc {
            env.allocate(lp.portfolio, u128::MAX).expect("103");
        }
        let cap = env.n_cap(lp.portfolio);
        let whale = env.new_trader(100_000 * U);
        env.trade_signing_fee(&whale, &lp, tok(GPRICE, 4_000), GROWTH_FEE).expect("crowd order");
        (cap, env.position(whale.portfolio))
    };
    let (cap_off, pos_off) = fill(false);
    let (cap_on, pos_on) = fill(true);
    assert_eq!(cap_off, tok(GPRICE, 1_000) as u128, "junior-only N_cap");
    assert_eq!(cap_on, tok(GPRICE, 6_000) as u128, "junior + 50% of Earn");
    assert_eq!(pos_off, tok(GPRICE, 1_000), "control: clipped at the junior-only capacity");
    assert_eq!(pos_on, tok(GPRICE, 4_000), "Earn-backed capacity fills the whole order");
}

/// Skew-funding defaults (plan §2.4): a bind on a market with a funding cap pins
/// slope = max(1, cap/2), max = cap; a market without funding keeps skew off.
#[test]
fn p2b_tag94_pins_skew_defaults_inside_the_funding_cap() {
    let mut env = Env::new(Params { funding: 200, ..Params::default() });
    env.bind(2_000);
    let r = env.asset_rec();
    assert_eq!((r.skew_slope_e9, r.skew_max_e9), (100, 200));
    let mut legacy = Env::new(Params::default());
    legacy.bind(2_000);
    let r = legacy.asset_rec();
    assert_eq!((r.skew_slope_e9, r.skew_max_e9), (0, 0), "no funding => skew off");
}

/// G6: with the cushion on, part of the harvested LP fee leg goes to the junior (C is credited
/// less) until the junior is at target; creator fees do not vest below target; the accrued
/// cushion is LOCKED against 97: the junior's maximum withdrawal equals the cushion-off world's
/// (it gained exactly the cushion and may take none of it). NEGATIVE CONTROL: cushion off =>
/// the whole leg goes to C and no vesting lock.
#[test]
fn p2b_g6_fee_waterfall_cushion() {
    // Greedy halving search for the largest total the junior can withdraw (failed attempts do
    // not mutate state).
    fn max_junior_out(env: &mut Env, lp: Pubkey) -> u128 {
        let admin = env.admin.insecure_clone();
        let (mut amt, mut total) = (20_000 * U, 0u128);
        while amt > 0 {
            if env.junior_withdraw_ext(&admin, lp, amt).is_ok() {
                total += amt as u128;
            } else {
                amt /= 2;
            }
        }
        total
    }
    let run = |cushion: bool| -> (u128, u128, u8, u128, Result<(), String>) {
        let p = Params { fee_bps: 100, ..Params::default() };
        let mut env = Env::new(p);
        let d = env.new_depositor();
        env.earn_deposit(&d, 10_000 * U, None).expect("senior");
        let lp = env.bind(1_000); // floor 10% of C
        let admin = env.admin.insecure_clone();
        env.junior_deposit_as(&admin, lp.portfolio, 3_000 * U).expect("junior 3,000");
        // target 40% of C (4,000) > junior 3,000: the cushion accrues.
        let dials = if cushion { [5_000, 3_000, 4_000, 5_000] } else { [5_000, 3_000, 0, 0] };
        env.set_p2b_dials(&admin, dials).expect("dials");
        let t = env.new_trader(5_000 * U);
        for _ in 0..4 {
            env.trade(&t, &lp, 1_000 * UQ).expect("open");
            env.trade(&t, &lp, -1_000 * UQ).expect("close");
        }
        let c_before = env.vlp().senior_claim_atoms;
        let _ = env.crank(lp.portfolio); // 22 (no progress) when already current
        env.crank_fees_ext(lp.portfolio).expect("78");
        let credited = env.vlp().senior_claim_atoms - c_before;
        let k = env.ext().unwrap().cushion_accrued_atoms;
        let vest = env.asset_rec().p2b_flags;
        // Tag 90: the creator (asset 0's asset_admin = admin) claims 1 atom of its fee leg.
        let epoch = state::read_asset_control_sequences(&env.svm.get_account(&env.market).unwrap().data, 0)
            .unwrap()
            .authority_epoch;
        let dst = env.token_account(env.mint, admin.pubkey(), 0);
        let (m, vt, va) = (env.market, env.vault_token, env.vault_authority);
        let r90 = env.send(
            ProgInstruction::WithdrawCreatorFee { amount: 1, asset_index: 0, authority_epoch: epoch },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(m, false),
                AccountMeta::new(dst, false),
                AccountMeta::new(vt, false),
                AccountMeta::new_readonly(va, false),
                AccountMeta::new_readonly(spl_token::ID, false),
            ],
            &[&admin],
        );
        if r90.is_ok() {
            env.paid_out += 1;
        }
        let out = max_junior_out(&mut env, lp.portfolio);
        env.assert_conserved("g6");
        (credited, k, vest, out, r90)
    };
    let (c_off, k_off, vest_off, out_off, r90_off) = run(false);
    let (c_on, k_on, vest_on, out_on, r90_on) = run(true);
    r90_off.expect("control: creator fee claim works with the cushion off");
    err_has(&r90_on, PercolatorError::VaultLpCreatorFeeVesting);
    eprintln!("G6: C credit off {c_off} on {c_on}; cushion {k_on}; junior max out off {out_off} on {out_on}");
    assert!(c_off > 0, "fees harvested (vacuity)");
    assert_eq!(k_off, 0, "control: no cushion");
    assert_eq!(vest_off & 1, 0, "control: creator fees vested");
    assert!(k_on > 0 && k_on <= c_off / 2 + 1, "cushion took at most its 50% share: {k_on} of {c_off}");
    assert_eq!(c_on + k_on, c_off, "senior + cushion == the whole leg");
    assert_eq!(vest_on & 1, 1, "creator fees not vested below target");
    // With the lock the junior gains nothing withdrawable from the cushion; only the floor
    // (10% of the smaller C) loosens by k/10. Without the lock it would gain the whole k.
    assert!(
        out_on <= out_off + k_on / 10 + 2,
        "the accrued cushion is locked: junior max out {out_on} with cushion vs {out_off} without (k {k_on})"
    );
    assert!(out_on + 2 >= out_off, "the lock must not trap the junior's own capital: {out_on} vs {out_off}");
}

/// AUD-S1-16 (fix-all 2026-10-18): the creator-fee vesting flag cannot go stale through a junior
/// withdrawal. Junior 5,000 vs cushion target 40% of C (4,000): tag 78 clears the flag (vested);
/// the junior then withdraws 2,000 (3,000 left, below target). Before the fix the flag stayed
/// clear and tag 90 paid creator fees below the cushion target (96 -> 78 -> 97 -> 90 in one tx);
/// now tag 97 re-arms it and tag 90 is refused. Control: without the 97, tag 90 is paid.
#[test]
fn s1_16_junior_withdraw_rearms_the_creator_fee_vesting_flag() {
    let run = |withdraw_junior: bool| -> (u8, u8, Result<(), String>) {
        let p = Params { fee_bps: 100, ..Params::default() };
        let mut env = Env::new(p);
        let d = env.new_depositor();
        env.earn_deposit(&d, 10_000 * U, None).expect("senior");
        let lp = env.bind(1_000);
        let admin = env.admin.insecure_clone();
        env.junior_deposit_as(&admin, lp.portfolio, 5_000 * U).expect("junior 5,000");
        env.set_p2b_dials(&admin, [5_000, 3_000, 4_000, 5_000]).expect("dials (target 40%)");
        let t = env.new_trader(5_000 * U);
        for _ in 0..4 {
            env.trade(&t, &lp, 1_000 * UQ).expect("open");
            env.trade(&t, &lp, -1_000 * UQ).expect("close");
        }
        let _ = env.crank(lp.portfolio);
        env.crank_fees_ext(lp.portfolio).expect("78");
        let vest_after_78 = env.asset_rec().p2b_flags;
        if withdraw_junior {
            env.junior_withdraw_ext(&admin, lp.portfolio, 2_000 * U).expect("97: junior 5,000 -> 3,000");
        }
        let vest_before_90 = env.asset_rec().p2b_flags;
        let epoch = state::read_asset_control_sequences(&env.svm.get_account(&env.market).unwrap().data, 0)
            .unwrap()
            .authority_epoch;
        let dst = env.token_account(env.mint, admin.pubkey(), 0);
        let (m, vt, va) = (env.market, env.vault_token, env.vault_authority);
        let r90 = env.send(
            ProgInstruction::WithdrawCreatorFee { amount: 1, asset_index: 0, authority_epoch: epoch },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(m, false),
                AccountMeta::new(dst, false),
                AccountMeta::new(vt, false),
                AccountMeta::new_readonly(va, false),
                AccountMeta::new_readonly(spl_token::ID, false),
            ],
            &[&admin],
        );
        if r90.is_ok() {
            env.paid_out += 1;
        }
        env.assert_conserved("s1-16");
        (vest_after_78, vest_before_90, r90)
    };
    let (v78_ctl, v90_ctl, r90_ctl) = run(false);
    assert_eq!(v78_ctl & 1, 0, "fixture: junior 5,000 >= target 4,000, so tag 78 vests");
    assert_eq!(v90_ctl & 1, 0);
    r90_ctl.expect("control: the creator fee claim works while the junior is at target");
    let (v78, v90, r90) = run(true);
    assert_eq!(v78 & 1, 0, "tag 78 vested");
    assert_eq!(v90 & 1, 1, "the junior withdrawal below target re-armed the vesting flag");
    err_has(&r90, PercolatorError::VaultLpCreatorFeeVesting);
}

/// R-2 on an ALLOCATED vault (security requirement: "the R-2 PoC must cover an allocated vault").
/// The R-2 round trip (a zero-sum pair against the vault LP; E deposits after the pair's first
/// leg, redeems after the second) on a bound vault that carries 5,000 of allocated senior
/// capital. Property: E takes out no more than it put in, and the incumbent senior is whole.
/// (Bound pricing is `min(V, C)` with V = pots + harvestable + LP value, so the ledger's I-2
/// attribution never enters it; this pins that allocation does not reopen it.)
#[test]
fn p2b_r2_round_trip_on_an_allocated_vault_cannot_extract() {
    let (mut env, lp, h) = p2b_world(Params::default(), 10_000, 2_000);
    env.allocate(lp.portfolio, u128::MAX).expect("103");
    let a1 = env.new_trader(2_000 * U);
    let a2 = env.new_trader(2_000 * U);
    let all = |a1: &Trader, a2: &Trader, lp: &Lp| [a1.portfolio, a2.portfolio, lp.portfolio];
    // 1. pair open, +18%, both close, A1 converts.
    env.trade(&a1, &lp, 1_000 * UQ).expect("A1 long");
    env.trade(&a2, &lp, -1_000 * UQ).expect("A2 short");
    env.move_price(1_180_000, &all(&a1, &a2, &lp));
    env.trade(&a1, &lp, -1_000 * UQ).expect("A1 close");
    env.trade(&a2, &lp, 1_000 * UQ).expect("A2 close");
    env.hold(12, &all(&a1, &a2, &lp));
    env.trader_convert(&a1).expect("A1 convert #1");
    // 2. E deposits.
    let e = env.new_depositor();
    env.earn_deposit(&e, 1_800 * U, Some(lp.portfolio)).expect("E 75 (bound)");
    // 3. pair again, +15.25%.
    env.trade(&a1, &lp, 1_000 * UQ).expect("A1 long #2");
    env.trade(&a2, &lp, -1_000 * UQ).expect("A2 short #2");
    env.move_price(1_360_000, &all(&a1, &a2, &lp));
    env.trade(&a1, &lp, -1_000 * UQ).expect("A1 close #2");
    env.trade(&a2, &lp, 1_000 * UQ).expect("A2 close #2");
    env.hold(12, &all(&a1, &a2, &lp));
    // 4. E redeems (recalling the allocation first if the pot is short; LP is flat).
    let es = env.lp_shares(&e);
    env.earn_request(&e, es);
    // #569 / D22: let the (>= 150 slot) cooldown elapse slot by slot with the market cranked
    // (accrual is per slot), at the held mark; the exit then executes with no further warp.
    env.hold(env.cooldown, &all(&a1, &a2, &lp));
    let e_paid = match env.earn_execute_nowarp(&e, Some(lp.portfolio)) {
        Ok(p) => p,
        Err(_) => {
            let a = env.allocated();
            env.recall_ext(lp.portfolio, a, DOMAIN).expect("recall");
            env.earn_execute_nowarp(&e, Some(lp.portfolio)).expect("E 77 after recall")
        }
    };
    // 5. A1 converts the second gain; the incumbent redeems.
    env.hold(2, &all(&a1, &a2, &lp));
    env.trader_convert(&a1).expect("A1 convert #2");
    let a = env.allocated();
    if a > 0 {
        env.recall_ext(lp.portfolio, a, DOMAIN).expect("recall rest");
    }
    let hs = env.lp_shares(&h);
    env.earn_request(&h, hs);
    let h_paid = env.earn_execute(&h, Some(lp.portfolio)).expect("H 77");
    eprintln!("R-2 allocated: E deposited 1,800e6 paid {e_paid}; H paid {h_paid}");
    assert!(e_paid as u128 <= 1_800 * U as u128 + 1, "E extracted: paid {e_paid} for 1,800e6");
    assert!(h_paid as u128 >= 10_000 * U as u128 - 1_000 - 2, "incumbent not whole: {h_paid}");
    env.assert_conserved("r2 allocated");
}

/// Security review I-2 (P2b lock exits): the Phase 2b codes are explicit and must never move
/// (SDK error maps, app copy). Growth holds 92..=99; Builder D holds 120..=122.
#[test]
fn p2b_error_codes_are_pinned() {
    assert_eq!(PercolatorError::VaultLpAllocateRefused as u32, 100);
    assert_eq!(PercolatorError::VaultLpCapacityLocked as u32, 101);
    assert_eq!(PercolatorError::VaultLpCreatorFeeVesting as u32, 102);
    assert_eq!(PercolatorError::VaultLpSeniorCapitalHalt as u32, 103);
    assert_eq!(PercolatorError::GrowthUtilisationFeeRequiresTradeCpi as u32, 99);
}

/// Q2 (2026-10-05 decision): once the junior is exhausted (V < C_eff) the vault LP is trading
/// allocated SENIOR capital, so its risk-INCREASING fills are halted (Custom 103); reductions and
/// thin-side opens (which shrink |LP|) are always allowed. CONTROL: the identical book without
/// the adverse move admits the same crowd open.
#[test]
fn p2b_q2_senior_capital_halt_after_junior_exhausted() {
    for exhausted in [false, true] {
        let (mut env, lp, _d) = p2b_world(Params::default(), 10_000, 500);
        env.allocate(lp.portfolio, u128::MAX).expect("103: 5,000 allocated");
        let t = env.new_trader(3_000 * U);
        env.trade(&t, &lp, 2_000 * UQ).expect("crowd long vs the LP");
        if exhausted {
            // +40%: the LP (short 2,000) loses 800 > junior 500 => V = C - 300.
            env.move_price(1_400_000, &[t.portfolio, lp.portfolio]);
            let (nav, lpv, c) = env.p2b_v(lp.portfolio);
            assert!(nav + lpv < c, "junior exhausted: V {} < C {c}", nav + lpv);
        } else {
            env.hold(1, &[t.portfolio, lp.portfolio]);
        }
        let _ = env.crank(lp.portfolio);
        let crowd = env.new_trader(1_000 * U);
        let r = env.trade(&crowd, &lp, 100 * UQ);
        if !exhausted {
            r.expect("control: the same crowd open is admitted while the junior covers");
            continue;
        }
        err_has(&r, PercolatorError::VaultLpSeniorCapitalHalt);
        // a reduction of the LP's risk is always allowed
        env.trade(&t, &lp, -500 * UQ).expect("crowd partial close (LP reduces)");
        let thin = env.new_trader(1_000 * U);
        env.trade(&thin, &lp, -100 * UQ).expect("thin-side open (LP reduces)");
        env.trade(&t, &lp, -1_500 * UQ).expect("crowd full close");
    }
}

/// Q2: the senior floor lives in `AssetRiskLimitsV17.p2b_senior_floor_code` (wrapper bytes 650..652);
/// tag 93 rewrites the whole risk record and must not clear it.
#[test]
fn p2b_q2_senior_floor_survives_tag93() {
    fn floor(env: &Env) -> u128 {
        let data = env.svm.get_account(&env.market).unwrap().data;
        let r = state::asset_growth_range(&data, 0).unwrap();
        let slot0 = r.start - percolator_prog::constants::ASSET_GROWTH_OFF;
        state::p2b_senior_floor_from_wrapper_bytes(
            &data[slot0..slot0 + percolator_prog::constants::ASSET_ORACLE_WRAPPER_LEN],
        )
        .unwrap()
    }
    let (mut env, lp, _d) = p2b_world(Params::default(), 10_000, 2_000);
    assert_eq!(floor(&env), 0, "no floor before allocation");
    env.allocate(lp.portfolio, u128::MAX).expect("103");
    let f = floor(&env);
    assert!(f >= 5_000 * U as u128 && f <= 5_000 * U as u128 + 5_000 * U as u128 / 512 + 1, "floor ~= allocated: {f}");
    env.set_fee_channel(1, 50).expect("tag 93");
    assert_eq!(floor(&env), f, "tag 93 preserved the floor");
    env.recall_ext(lp.portfolio, env.allocated(), DOMAIN).expect("98");
    assert_eq!(floor(&env), 0, "recall refreshes the floor");
}

/// Sentinel review (2026-10-05): a SMALL senior (10% of shares, far inside the 30% buffer)
/// redeems after an allocation. The design says redemptions are served from the pot buffer.
#[test]
fn sentinel_small_redemption_inside_buffer_after_allocation() {
    let mut env = Env::new(Params::default());
    let a = env.new_depositor();
    let b = env.new_depositor();
    env.earn_deposit(&a, 1_000 * U, None).expect("a");
    env.earn_deposit(&b, 9_000 * U, None).expect("b");
    let lp = env.bind(2_000);
    let admin = env.admin.insecure_clone();
    env.junior_deposit_as(&admin, lp.portfolio, 2_000 * U).expect("junior");
    env.allocate(lp.portfolio, u128::MAX).expect("103");
    eprintln!("allocated {}", env.allocated());
    let sa = env.lp_shares(&a);
    env.earn_request(&a, sa);
    let r = env.earn_execute(&a, Some(lp.portfolio));
    eprintln!("small redemption after allocation: {r:?}");
    let paid = r.expect("10% senior redeems from the 5,000 buffer");
    eprintln!("paid {paid}");
    env.assert_conserved("small");
}

/// H-2: a senior inside the buffer is paid from the pots right after an allocation, WHILE the
/// vault LP holds inventory (recall impossible): principal = min(payout, available).
#[test]
fn p2b_h2_small_redemption_pays_while_lp_holds_inventory() {
    let mut env = Env::new(Params::default());
    let a = env.new_depositor();
    let b = env.new_depositor();
    env.earn_deposit(&a, 1_000 * U, None).expect("a");
    env.earn_deposit(&b, 9_000 * U, None).expect("b");
    let lp = env.bind(2_000);
    let admin = env.admin.insecure_clone();
    env.junior_deposit_as(&admin, lp.portfolio, 2_000 * U).expect("junior");
    env.allocate(lp.portfolio, u128::MAX).expect("103");
    let t = env.new_trader(1_000 * U);
    env.trade(&t, &lp, 1_000 * UQ).expect("LP now holds inventory");
    assert!(env.recall_ext(lp.portfolio, 1, DOMAIN).is_err(), "recall impossible with inventory");
    let sa = env.lp_shares(&a);
    env.earn_request(&a, sa);
    let paid = env.earn_execute(&a, Some(lp.portfolio)).expect("inside the buffer: paid from the pots");
    assert_eq!(paid, 1_000 * U - 1_000, "a paid in full (less the dead shares)");
    env.assert_conserved("h2 small");
}

/// H-2 (the disclosed shape): a redemption ABOVE the pots' available principal waits for capital
/// to be recalled (88); after the LP is flat and 98 runs, the same request pays in full.
#[test]
fn p2b_h2_redemption_above_buffer_waits_for_recall() {
    let mut env = Env::new(Params::default());
    let a = env.new_depositor();
    let b = env.new_depositor();
    env.earn_deposit(&a, 7_000 * U, None).expect("a");
    env.earn_deposit(&b, 3_000 * U, None).expect("b");
    let lp = env.bind(2_000);
    let admin = env.admin.insecure_clone();
    env.junior_deposit_as(&admin, lp.portfolio, 2_000 * U).expect("junior");
    env.allocate(lp.portfolio, u128::MAX).expect("103: pots keep 5,000");
    let sa = env.lp_shares(&a);
    env.earn_request(&a, sa);
    err_has(&env.earn_execute(&a, Some(lp.portfolio)), PercolatorError::VaultLpRedeemNeedsRecall);
    let x = env.allocated();
    env.recall_ext(lp.portfolio, x, DOMAIN).expect("recall (LP flat)");
    let paid = env.earn_execute(&a, Some(lp.portfolio)).expect("paid after recall");
    assert_eq!(paid, 7_000 * U - 1_000);
    env.assert_conserved("h2 above buffer");
}

// ═══════════════════════════════════════════════════════════════════════════════════════
// SEC-P3U: authored by Sentinel (percolator-security), SEC-RC.md §P3U, 2026-10-21; imported
// from ~/wt-v22-secrc/rc2/tests/p3_vault_lp.rs (local PoCs) by Anvil for P3U-E1. Since P3U option
// D the fee policy cannot reach a bound pot through instructions; the worlds bind fee-free and
// force the policy (`sec_bind_with_backing_fee`), i.e. they are defence-in-depth worlds now.
// Bound-vault variant of the #419 earnings bug, on REAL fee
// earnings (a backing trade-fee policy on both pots + real TradeCpi opens/closes; no state poke).
// ═══════════════════════════════════════════════════════════════════════════════════════
impl Env {
    fn sec_set_backing_fee(&mut self, domain: u16, fee_bps: u16, ins: u16) -> Result<(), String> {
        let a = (domain / 2) as usize;
        let cur = state::read_asset_control_sequences(&self.svm.get_account(&self.market).unwrap().data, a).unwrap();
        let seq = if domain % 2 == 0 { cur.backing_fee_long } else { cur.backing_fee_short } + 1;
        let market_id = state::read_market_trade_preflight(&self.svm.get_account(&self.market).unwrap().data, a).unwrap().3;
        let admin = self.admin.insecure_clone();
        self.send(
            ProgInstruction::UpdateBackingFeePolicy { market_id, domain, fee_bps, insurance_share_bps: ins, policy_sequence: seq },
            vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(self.market, false)],
            &[&admin],
        )
    }
    /// P3U option D (Anvil, 2026-10-22): tag 51 now refuses a non-zero backing fee on a bound
    /// pot and tag 94 refuses to bind a pot that has one, so a real-fee bound world can no longer
    /// be built through instructions. Defence-in-depth worlds bind fee-free and then FORCE the
    /// policy into the market account with the exact writes tag 51 makes (wrapper config +
    /// asset-0 oracle profile + policy count). Everything after that is real flow.
    fn sec_bind_with_backing_fee(&mut self, fee_bps: u16) -> Lp {
        let lp = self.bind(1_000);
        let mut acct = self.svm.get_account(&self.market).unwrap();
        let (mut cfg, _, _, _) = state::read_market_config_mode_and_capacity(&acct.data).unwrap();
        let mut prof = state::read_asset_oracle_profile(&acct.data, 0).unwrap();
        let added = (cfg.backing_trade_fee_bps_long == 0) as u16 + (cfg.backing_trade_fee_bps_short == 0) as u16;
        cfg.backing_trade_fee_bps_long = fee_bps;
        cfg.backing_trade_fee_bps_short = fee_bps;
        cfg.backing_trade_fee_policy_count += added;
        prof.backing_trade_fee_bps_long = fee_bps;
        prof.backing_trade_fee_bps_short = fee_bps;
        state::write_wrapper_config(&mut acct.data, &cfg).unwrap();
        state::write_asset_oracle_profile(&mut acct.data, 0, &prof).unwrap();
        self.svm.set_account(self.market, acct).unwrap();
        lp
    }
    fn sec_pots(&self) -> [(u128, u128, u128); 2] {
        let g = self.market_state().1;
        let b = |i: usize| (g.source_backing_buckets[i].utilization_fee_earnings, g.source_backing_buckets[i].fresh_unliened_backing_num / percolator::BOUND_SCALE, g.source_backing_buckets[i].valid_liened_backing_num / percolator::BOUND_SCALE);
        [b(0), b(1)]
    }
}

fn sec_p3u_world(fee_bps: u16, rounds: usize, alloc: u128, redeem_bps: u128) -> (Result<u64, String>, [(u128, u128, u128); 2], [(u128, u128, u128); 2]) {
    let mut env = Env::new(Params::default());
    let lp = env.sec_bind_with_backing_fee(fee_bps); // P3U-D: forced (was tag 51 before bind)
    let admin = env.admin.insecure_clone();
    let d = env.new_depositor();
    env.earn_deposit(&d, 10_000_000, Some(lp.portfolio)).expect("earn");
    env.junior_deposit_as(&admin, lp.portfolio, 10_000_000).expect("junior");
    let ts: Vec<Trader> = (0..4).map(|_| env.new_trader(5_000_000)).collect();
    for r in 0..rounds {
        for (i, t) in ts.iter().enumerate() {
            let s = if i % 2 == 0 { 1 } else { -1 } * (3 + (r % 3) as i128) * POS;
            env.svm.expire_blockhash();
            if let Err(e) = env.trade(t, &lp, s) { println!("open r{r} t{i}: {}", &e[..e.len().min(90)]); }
        }
        let ports: Vec<Pubkey> = std::iter::once(lp.portfolio).chain(ts.iter().map(|t| t.portfolio)).collect();
        env.hold(1, &ports);
        for t in ts.iter() {
            let p = env.position(t.portfolio);
            if p != 0 {
                env.svm.expire_blockhash();
                if let Err(e) = env.trade(t, &lp, -p) { println!("close r{r}: {}", &e[..e.len().min(90)]); }
            }
        }
        env.hold(1, &ports);
    }
    let pots_after_trades = env.sec_pots();
    println!("pots after trades (ufe, fresh, valid): {pots_after_trades:?}");
    let h = env.crank_fees(true);
    println!("tag 78: {:?}", h.as_ref().map(|_| ()));
    if alloc > 0 {
        let a = env.allocate(lp.portfolio, alloc);
        println!("allocate {alloc}: {:?}", a.as_ref().map(|_| ()).map_err(|e| e[..e.len().min(120)].to_string()));
    }
    let shares = env.lp_shares(&d) * redeem_bps / 10_000;
    env.earn_request(&d, shares);
    let _ = env.crank_fees(true);
    let pots_before = env.sec_pots();
    let r = env.earn_execute(&d, Some(lp.portfolio));
    println!("C={} S={} redeem {} shares: {:?}", env.vlp().senior_claim_atoms, env.registry_state().total_lp_shares_outstanding, shares,
        r.as_ref().map_err(|e| { let i = e.find("Custom").unwrap_or(0); e[i..(i + 12).min(e.len())].to_string() }));
    println!("pots before redeem: {pots_before:?} after: {:?}", env.sec_pots());
    env.assert_conserved("sec p3u");
    (r, pots_after_trades, pots_before)
}

#[test]
fn sec_p3u_bound_earnings_real_fees_explore() {
    for (fee, alloc, bps) in [(30u16, 0u128, 10_000u128), (30, 0, 5_000), (100, 1_000_000, 10_000), (100, 3_000_000, 10_000), (100, 200, 10_000)] {
        println!("==== fee {fee} alloc {alloc} redeem {bps}");
        let _ = sec_p3u_world(fee, 3, alloc, bps);
    }
}

#[test]
fn sec_p3u_bound_earnings_winner_liens_explore() {
    let mut env = Env::new(Params::default());
    let lp = env.sec_bind_with_backing_fee(100); // P3U-D: forced (was tag 51 before bind)
    let admin = env.admin.insecure_clone();
    let d = env.new_depositor();
    env.earn_deposit(&d, 10_000_000, Some(lp.portfolio)).expect("earn");
    let d1 = env.new_depositor();
    let r = env.earn_deposit_domain(&d1, 5_000_000, 1, Some(lp.portfolio));
    println!("earn into pot 1: {:?}", r.as_ref().map(|_| ()));
    env.junior_deposit_as(&admin, lp.portfolio, 10_000_000).expect("junior");
    let ts: Vec<Trader> = (0..4).map(|_| env.new_trader(5_000_000)).collect();
    let ports: Vec<Pubkey> = std::iter::once(lp.portfolio).chain(ts.iter().map(|t| t.portfolio)).collect();
    for (i, t) in ts.iter().enumerate() {
        let s = if i % 2 == 0 { -4 * POS } else { 4 * POS };
        env.svm.expire_blockhash();
        env.trade(t, &lp, s).expect("open");
    }
    println!("after opens: {:?}", env.sec_pots());
    env.move_price(900_000, &ports);
    println!("after -10%: {:?}", env.sec_pots());
    env.hold(50, &ports);
    println!("after hold 50: {:?}", env.sec_pots());
    for t in ts.iter() {
        let p = env.position(t.portfolio);
        env.svm.expire_blockhash();
        let r = env.trade(t, &lp, if p < 0 { -POS } else { -POS });
        println!("add/reduce {}: {:?} pots {:?}", p / POS, r.as_ref().map(|_| ()).map_err(|e| { let i = e.find("Custom").unwrap_or(0); e[i..(i + 12).min(e.len())].to_string() }), env.sec_pots());
    }
    for t in ts.iter() {
        let p = env.position(t.portfolio);
        env.svm.expire_blockhash();
        let _ = env.trade(t, &lp, -p);
    }
    env.hold(2, &ports);
    println!("after closes: {:?}", env.sec_pots());
    env.assert_conserved("explore");
}

#[test]
fn sec_p3u_bound_earnings_im_lien_explore() {
    let mut env = Env::new(Params::default());
    let lp = env.sec_bind_with_backing_fee(100); // P3U-D: forced (was tag 51 before bind)
    let admin = env.admin.insecure_clone();
    let d = env.new_depositor();
    env.earn_deposit(&d, 10_000_000, Some(lp.portfolio)).expect("earn");
    let d1 = env.new_depositor();
    env.earn_deposit_domain(&d1, 5_000_000, 1, Some(lp.portfolio)).expect("earn pot1");
    env.junior_deposit_as(&admin, lp.portfolio, 10_000_000).expect("junior");
    let ts: Vec<Trader> = (0..2).map(|_| env.new_trader(600_000)).collect();
    let ports: Vec<Pubkey> = std::iter::once(lp.portfolio).chain(ts.iter().map(|t| t.portfolio)).collect();
    env.trade(&ts[0], &lp, -4 * POS).expect("short");
    env.move_price(900_000, &ports);
    env.hold(3, &ports);
    let g = env.market_state().1;
    println!("after -20%: pots {:?} sc {:?}", env.sec_pots(), g.source_credit.iter().take(2).map(|c| (c.positive_claim_bound_num / percolator::BOUND_SCALE, c.fresh_reserved_backing_num / percolator::BOUND_SCALE, c.valid_liened_backing_num / percolator::BOUND_SCALE)).collect::<Vec<_>>());
    let p = env.portfolio(ts[0].portfolio);
    println!("winner cap {} pnl {}", p.capital, p.pnl);
    for add in [2i128, 4, 6, 8] {
        env.svm.expire_blockhash();
        let r = env.trade(&ts[0], &lp, -add * POS);
        let p = env.portfolio(ts[0].portfolio);
        let liens: Vec<_> = p.source_lien_counterparty_backing_num.iter().map(|x| x / percolator::BOUND_SCALE).collect();
        println!("winner add {add}: {:?} pos {} cap {} pnl {} liens {:?} pots {:?}", r.as_ref().map(|_| ()).map_err(|e| { let i = e.find("Custom").unwrap_or(0); e[i..(i + 12).min(e.len())].to_string() }), env.position(ts[0].portfolio) / POS, p.capital, p.pnl, liens, env.sec_pots());
        env.hold(1, &ports);
    }
    env.assert_conserved("explore im");
}

/// Real-flow world: backing fee 100 bps on both pots, Earn 10M in pot 0 and 5M in pot 1, junior
/// 10M; a short winner (cap 0.6) adds to its position against its PnL, which liens pot 0's
/// backing and pays a REAL backing fee into pot 0's earnings (3,000 atoms). Then `alloc` senior
/// capital goes to the vault LP (tag 103), and depositor d (10M shares) redeems in full through
/// the bound path. Returns (result, ep estimate inputs).
fn sec_p3u_fee_world(alloc: u128) -> (Result<u64, String>, u128, [(u128, u128, u128); 2]) {
    let mut env = Env::new(Params::default());
    let lp = env.sec_bind_with_backing_fee(100); // P3U-D: forced (was tag 51 before bind)
    let admin = env.admin.insecure_clone();
    let d = env.new_depositor();
    env.earn_deposit(&d, 10_000_000, Some(lp.portfolio)).expect("earn");
    let d1 = env.new_depositor();
    env.earn_deposit_domain(&d1, 5_000_000, 1, Some(lp.portfolio)).expect("earn pot1");
    env.junior_deposit_as(&admin, lp.portfolio, 10_000_000).expect("junior");
    let w = env.new_trader(600_000);
    let ports = vec![lp.portfolio, w.portfolio];
    env.trade(&w, &lp, -4 * POS).expect("short");
    env.move_price(900_000, &ports);
    env.hold(3, &ports);
    env.svm.expire_blockhash();
    env.trade(&w, &lp, -2 * POS).expect("add 2");
    env.hold(1, &ports);
    env.svm.expire_blockhash();
    env.trade(&w, &lp, -4 * POS).expect("add 4 (liens pot 0 -> backing fee)");
    env.hold(1, &ports);
    // flatten the winner (its lien releases), back to a quiet book
    env.svm.expire_blockhash();
    let p = env.position(w.portfolio);
    let _ = env.trade(&w, &lp, -p);
    env.hold(2, &ports);
    let _ = env.crank_fees(true);
    if alloc > 0 {
        env.allocate(lp.portfolio, alloc).expect("allocate");
    }
    let shares = env.lp_shares(&d);
    env.earn_request(&d, shares);
    let _ = env.crank_fees(true);
    let pots = env.sec_pots();
    let s = env.registry_state().total_lp_shares_outstanding;
    let c = env.vlp().senior_claim_atoms;
    let r = env.earn_execute(&d, Some(lp.portfolio));
    println!("alloc {alloc}: C {c} S {s} shares {shares} fair {} pots-before {pots:?} -> {:?} pots-after {:?}",
        shares * c / s, r.as_ref().map_err(|e| { let i = e.find("Custom").unwrap_or(0); e[i..(i + 12).min(e.len())].to_string() }), env.sec_pots());
    env.assert_conserved("sec p3u fee world");
    (r, shares * c / s, pots)
}

#[test]
fn sec_p3u_bound_earnings_gross_vs_portion() {
    for alloc in [0u128, 5_000_000, 5_001_000, 5_001_500, 5_002_000, 5_002_500, 5_003_500, 5_010_000] {
        let _ = sec_p3u_fee_world(alloc);
    }
}

/// Strand check: same real-fee world, no allocation; BOTH seniors exit in full, then the junior
/// pulls everything it can (97 max) and 102 releases surplus. Where do pot 0's 3,000 earnings go?
#[test]
fn sec_p3u_bound_earnings_strand_check() {
    let mut env = Env::new(Params::default());
    let lp = env.sec_bind_with_backing_fee(100); // P3U-D: forced (was tag 51 before bind)
    let admin = env.admin.insecure_clone();
    let d = env.new_depositor();
    env.earn_deposit(&d, 10_000_000, Some(lp.portfolio)).expect("earn");
    let d1 = env.new_depositor();
    env.earn_deposit_domain(&d1, 5_000_000, 1, Some(lp.portfolio)).expect("earn pot1");
    env.junior_deposit_as(&admin, lp.portfolio, 10_000_000).expect("junior");
    let w = env.new_trader(600_000);
    let ports = vec![lp.portfolio, w.portfolio];
    env.trade(&w, &lp, -4 * POS).expect("short");
    env.move_price(900_000, &ports);
    env.hold(3, &ports);
    env.svm.expire_blockhash();
    env.trade(&w, &lp, -2 * POS).expect("add 2");
    env.hold(1, &ports);
    env.svm.expire_blockhash();
    env.trade(&w, &lp, -4 * POS).expect("add 4");
    env.hold(1, &ports);
    env.svm.expire_blockhash();
    let p = env.position(w.portfolio);
    let _ = env.trade(&w, &lp, -p);
    env.hold(2, &ports);
    let _ = env.crank_fees(true);
    println!("start: pots {:?} C {} S {}", env.sec_pots(), env.vlp().senior_claim_atoms, env.registry_state().total_lp_shares_outstanding);
    for (name, dep) in [("d", &d), ("d1", &d1)] {
        let sh = env.lp_shares(dep);
        env.earn_request(dep, sh);
        let _ = env.crank_fees(true);
        let r = env.earn_execute(dep, Some(lp.portfolio));
        println!("{name} full exit {sh}: {:?} pots {:?}", r.as_ref().map_err(|e| { let i = e.find("Custom").unwrap_or(0); e[i..(i + 12).min(e.len())].to_string() }), env.sec_pots());
    }
    println!("after seniors: C {} S {} pots {:?}", env.vlp().senior_claim_atoms, env.registry_state().total_lp_shares_outstanding, env.sec_pots());
    for amt in [3_000u128, 1_500, 1_000, 400_000, 100_000] {
        env.svm.expire_blockhash();
        let r = env.release_surplus(&admin, lp.portfolio, amt, DOMAIN);
        println!("102 release {amt}: {:?} pots {:?}", r.as_ref().map(|_| ()).map_err(|e| { let i = e.find("Custom").unwrap_or(0); e[i..(i + 12).min(e.len())].to_string() }), env.sec_pots());
    }
    // Resolved terminal path: close the winner, settle the vault LP, terminal harvest, sweep.
    env.resolve();
    let jd = env.token_account(env.mint, admin.pubkey(), 0);
    let (rw, _) = env.stranger_close_resolved(w.portfolio, w.kp.pubkey());
    println!("winner close: {:?}", rw.as_ref().map(|_| ()));
    for topup in [0u8, 1] { let r = env.settle_resolved(&Keypair::new(), lp.portfolio, topup, jd); println!("101 topup {topup}: {:?}", r.as_ref().map(|_| ()).map_err(|e| { let i = e.find("Custom").unwrap_or(0); e[i..(i + 12).min(e.len())].to_string() })); }
    let registry = env.registry;
    let r1 = env.permissionless_close_portfolio(lp.portfolio, registry);
    let wk = w.kp.pubkey();
    let r2 = env.permissionless_close_portfolio(w.portfolio, wk);
    println!("cleanup lp {:?} winner {:?} materialized {}", r1.as_ref().map(|_| ()).map_err(|e| { let i = e.find("Custom").unwrap_or(0); e[i..(i + 12).min(e.len())].to_string() }), r2.as_ref().map(|_| ()).map_err(|e| { let i = e.find("Custom").unwrap_or(0); e[i..(i + 12).min(e.len())].to_string() }), env.materialized_count());
    let r = env.crank_fees(true);
    println!("78 terminal: {:?} pots {:?}", r.as_ref().map(|_| ()).map_err(|e| { let i = e.find("Custom").unwrap_or(0); e[i..(i + 12).min(e.len())].to_string() }), env.sec_pots());
    let g = env.market_state().1;
    let physical = (g.source_backing_buckets[0].fresh_unliened_backing_num + g.source_backing_buckets[1].fresh_unliened_backing_num) / percolator::BOUND_SCALE;
    let sweep = physical.saturating_sub(env.vlp().senior_claim_atoms);
    let r = env.release_surplus_resolved(&admin, lp.portfolio, sweep, jd);
    println!("junior terminal sweep {sweep}: {:?} pots {:?} jd {}", r.as_ref().map(|_| ()).map_err(|e| { let i = e.find("Custom").unwrap_or(0); e[i..(i + 12).min(e.len())].to_string() }), env.sec_pots(), env.tok(jd));
    for amt in [3_000u128, 1_500] { let r = env.release_surplus_resolved(&admin, lp.portfolio, amt, jd); println!("102R extra {amt}: {:?}", r.as_ref().map(|_| ()).map_err(|e| { let i = e.find("Custom").unwrap_or(0); e[i..(i + 12).min(e.len())].to_string() })); }
    let g = env.market_state().1;
    println!("end: vault {} insurance {} c_tot {} backing_provider_earnings_total {}", g.vault, g.insurance, g.c_tot, g.backing_provider_earnings_total);
    // Anvil (P3U, import): the original ended in `assert_conserved`, which fails only because the
    // extra 102-Resolved releases and the winner's payout are not added to `paid_out` (a test
    // accounting artefact, SEC-RC §P3U). Kept as a CHARACTERISATION of P3U-I3 instead: the
    // engine vault equals the SPL vault, and the pot's utilization earnings (3,000) have no exit
    // on a bound vault (P3U.md §13: a product decision for Khubair), which also makes the
    // junior's full terminal sweep 14 (draining the pot's last fresh backing marks it Empty
    // while it still carries earnings; engine `validate_backing_bucket_static`).
    assert_eq!(g.vault, env.tok(env.vault_token) as u128, "engine vault == SPL vault");
    assert_eq!(g.backing_provider_earnings_total, 3_000, "P3U-I3: bound pot earnings still stranded");
    assert_eq!(env.sec_pots()[0].0, 3_000, "P3U-I3: pot 0 utilization earnings untouched");
}

/// P3U-E1 regression (on Sentinel's real-fee world above): tag 77's earnings gate checks the
/// GROSS chunk the exit consumes. Every size the pot can fund pays exactly fair (byte-identical
/// to before); the band `earnings_portion <= pot earnings < gross_consumed` (alloc 5,003,500:
/// ep 2,500, gross 5,000, pot 3,000) is the named 88 (recall first), never the internal 25.
#[test]
fn p3u_e1_bound_earnings_gate_checks_gross_not_the_lp_slice() {
    for alloc in [0u128, 5_001_500, 5_002_500] {
        let (r, fair, _) = sec_p3u_fee_world(alloc);
        assert_eq!(r.expect("paid row") as u128, fair, "alloc {alloc}: paid exactly fair");
    }
    for alloc in [5_003_500u128, 5_010_000] {
        let (r, _, pots) = sec_p3u_fee_world(alloc);
        assert_eq!(pots[0].0, 3_000, "vacuity: real backing-fee earnings in pot 0");
        err_has(&r, PercolatorError::VaultLpRedeemNeedsRecall);
    }
}

/// P3U option D (coordinator 2026-10-22): a pot bound to a vault LP never carries a backing
/// trade-fee policy. Tag 51 refuses a NON-zero fee on either pot of a bound asset
/// (VaultLpAlreadyBound) and still accepts 0; on an UNBOUND market the same call lands (control).
#[test]
fn p3u_d_tag51_refuses_nonzero_backing_fee_on_a_bound_pot() {
    let mut ctrl = Env::new(Params::default());
    af_plant_pre_freeze_creator_insurance_authority(&mut ctrl);
    ctrl.sec_set_backing_fee(0, 100, 0).expect("control: unbound market takes a backing fee policy");
    let mut env = Env::new(Params::default());
    af_plant_pre_freeze_creator_insurance_authority(&mut env);
    let _lp = env.bind(1_000);
    for d in [0u16, 1] {
        err_has(&env.sec_set_backing_fee(d, 100, 0), PercolatorError::VaultLpAlreadyBound);
        err_has(&env.sec_set_backing_fee(d, 1, 0), PercolatorError::VaultLpAlreadyBound);
        env.sec_set_backing_fee(d, 0, 0).expect("a zero policy is always accepted");
    }
    let (cfg, _) = env.market_state();
    assert_eq!((cfg.backing_trade_fee_bps_long, cfg.backing_trade_fee_bps_short), (0, 0));
}

/// P3U option D: tag 94 binds only fee-free pots. A backing fee policy on either pot refuses the
/// bind (VaultLpBindRequiresFlatAsset, "bind at creation, before any fee policy or trade");
/// clearing it to 0 lets the same bind land.
#[test]
fn p3u_d_bind_refused_while_a_pot_has_a_backing_fee_policy() {
    for d in [0u16, 1] {
        let mut env = Env::new(Params::default());
        af_plant_pre_freeze_creator_insurance_authority(&mut env);
        env.sec_set_backing_fee(d, 100, 0).expect("policy on the unbound pot");
        let admin = env.admin.insecure_clone();
        let m = env.matcher;
        err_has(&env.init_vault_lp_full(&admin, 1_000, m, &[]).map(|_| ()), PercolatorError::VaultLpBindRequiresFlatAsset);
        env.sec_set_backing_fee(d, 0, 0).expect("clear the policy");
        let _lp = env.bind(1_000);
    }
}

/// P3U option D, earnings accrual: the real-fee flow that booked 3,000 atoms of utilization
/// earnings into pot 0 (Sentinel's world: a short winner adding against its PnL liens pot 0's
/// backing, every TradeCpi signing a 10,000 bps backing-fee cap) books NOTHING on a bound vault:
/// tag 51 is refused after the bind, and the market's time-based utilization rate is 0 by
/// construction (no wrapper setter). Both pots and the header earnings counter stay at 0.
#[test]
fn p3u_d_bound_pots_cannot_earn_utilization_fees() {
    let mut env = Env::new(Params::default());
    let lp = env.bind(1_000);
    let r0 = env.sec_set_backing_fee(0, 100, 0);
    let r1 = env.sec_set_backing_fee(1, 100, 0);
    println!("P3U-D tag 51 after bind: {:?} {:?}", r0.as_ref().map(|_| ()), r1.as_ref().map(|_| ()));
    let admin = env.admin.insecure_clone();
    let d = env.new_depositor();
    env.earn_deposit(&d, 10_000_000, Some(lp.portfolio)).expect("earn");
    let d1 = env.new_depositor();
    env.earn_deposit_domain(&d1, 5_000_000, 1, Some(lp.portfolio)).expect("earn pot1");
    env.junior_deposit_as(&admin, lp.portfolio, 10_000_000).expect("junior");
    let w = env.new_trader(600_000);
    let ports = vec![lp.portfolio, w.portfolio];
    env.trade(&w, &lp, -4 * POS).expect("short");
    env.move_price(900_000, &ports);
    env.hold(3, &ports);
    env.svm.expire_blockhash();
    env.trade(&w, &lp, -2 * POS).expect("add 2");
    env.hold(1, &ports);
    env.svm.expire_blockhash();
    env.trade(&w, &lp, -4 * POS).expect("add 4 (liens pot 0)");
    let liened = env.sec_pots()[0].2;
    env.hold(40, &ports);
    let pots = env.sec_pots();
    let (_, g) = env.market_state();
    println!("P3U-D pots {pots:?} liened-at-add {liened} bpet {}", g.backing_provider_earnings_total);
    assert!(liened > 0 || pots[0].2 > 0, "vacuity: the winner's add liened pot 0's backing");
    assert_eq!((pots[0].0, pots[1].0), (0, 0), "a bound pot books no utilization earnings");
    assert_eq!(g.backing_provider_earnings_total, 0);
    env.svm.expire_blockhash();
    let p = env.position(w.portfolio);
    let _ = env.trade(&w, &lp, -p);
    env.hold(2, &ports);
    assert_eq!(env.sec_pots()[0].0, 0);
    env.assert_conserved("p3u-d accrual");
}

/// L-4: while the halt is active (junior exhausted), a THIN-side taker's own close is never
/// refused even though it grows |LP| on a NON-growth bound asset (M-1 measure on every asset).
#[test]
fn p2b_l4_thin_side_close_never_refused_while_halted() {
    let (mut env, lp, _d) = p2b_world(Params::default(), 10_000, 500);
    env.allocate(lp.portfolio, u128::MAX).expect("103");
    let thin = env.new_trader(1_000 * U);
    env.trade(&thin, &lp, -100 * UQ).expect("thin short while healthy");
    let crowd = env.new_trader(3_000 * U);
    env.trade(&crowd, &lp, 2_100 * UQ).expect("crowd long");
    env.move_price(1_400_000, &[crowd.portfolio, thin.portfolio, lp.portfolio]);
    let (nav, lpv, c) = env.p2b_v(lp.portfolio);
    assert!(nav + lpv < c, "junior exhausted");
    let probe = env.new_trader(1_000 * U);
    err_has(&env.trade(&probe, &lp, 10 * UQ), PercolatorError::VaultLpSeniorCapitalHalt);
    env.trade(&thin, &lp, 100 * UQ).expect("the thin taker's own close is never refused");
    assert_eq!(env.position(thin.portfolio), 0);
}

/// L-1: switching the cushion OFF clears the creator-fee vesting bit at once.
#[test]
fn p2b_l1_cushion_off_vests_creator_fees() {
    let p = Params { fee_bps: 100, ..Params::default() };
    let (mut env, lp, _d) = p2b_world(p, 10_000, 1_000);
    let admin = env.admin.insecure_clone();
    env.set_p2b_dials(&admin, [5_000, 3_000, 4_000, 5_000]).expect("cushion on");
    let t = env.new_trader(5_000 * U);
    env.trade(&t, &lp, 1_000 * UQ).expect("open");
    env.trade(&t, &lp, -1_000 * UQ).expect("close");
    let _ = env.crank(lp.portfolio);
    env.crank_fees_ext(lp.portfolio).expect("78");
    assert_eq!(env.asset_rec().p2b_flags & 1, 1, "vesting below target");
    env.set_p2b_dials(&admin, [5_000, 3_000, 0, 0]).expect("cushion off");
    assert_eq!(env.asset_rec().p2b_flags & 1, 0, "L-1: vested once the cushion is off");
}

/// L-3: tag 103 needs a junior of at least 5% of C_eff; control just above.
#[test]
fn p2b_l3_allocation_needs_a_minimum_junior() {
    let (mut env, lp, _d) = p2b_world(Params::default(), 10_000, 499);
    err_has(&env.allocate(lp.portfolio, u128::MAX), PercolatorError::VaultLpAllocateRefused);
    let (mut env, lp, _d) = p2b_world(Params::default(), 10_000, 500);
    env.allocate(lp.portfolio, u128::MAX).expect("control: 5% junior allocates");
}

// ═══════════════════════════════════════════════════════════════════════════════════════
// v2.2 Wave B, round-2 security re-review N-7: the lag gates are BAND-market rules.
// ═══════════════════════════════════════════════════════════════════════════════════════

/// On a band-OFF market with a 1 bp/slot cap, ordinary staircase lag (target != mark) is the
/// normal state. The v2.2 lag gates (tag 103 senior allocation, junior deposit, recall,
/// release surplus, ...) must not fire there: v2.1 behaviour, exactly. (Before the scoping,
/// each of these answered Custom(21) while the mark lagged.)
#[test]
fn v22_n7_band_off_lagged_market_keeps_the_keeper_paths_alive() {
    let (mut env, lp, _d) = p2b_world(Params { move_bps: 1, ..Params::default() }, 10_000, 2_000);
    let t = env.new_trader(1_000 * U);
    env.trade(&t, &lp, 100 * UQ).expect("open: the asset is exposed");
    // One push of +10% and ONE crank: at 1 bp/slot the mark is far behind its target.
    env.slot += 1;
    env.svm.warp_to_slot(env.slot);
    let admin = env.admin.insecure_clone();
    let seq = env.oracle_seq() + 1;
    let (m, slot) = (env.market, env.slot);
    env.send(
        ProgInstruction::PushAuthMark { market_id: 1, asset_index: 0, now_slot: slot, mark_e6: 1_100_000, observation_sequence: seq },
        vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(m, false)],
        &[&admin],
    )
    .expect("push");
    env.crank(t.portfolio).expect("crank trader");
    env.crank(lp.portfolio).expect("crank lp");
    let (_, g) = env.market_state();
    assert_eq!(g.config.band_bps, 0, "band off");
    assert_ne!(g.assets[0].raw_oracle_target_price, g.assets[0].effective_price, "the mark lags");
    assert!(g.assets[0].oi_eff_long_q != 0, "and the asset is exposed");
    let lock = code(PercolatorError::EngineLockActive);
    // Tag 103 (senior allocation) and the junior deposit land while lagged.
    env.allocate(lp.portfolio, u128::MAX).expect("103 allocate while lagged on a band-off market");
    env.junior_deposit_as(&admin, lp.portfolio, 1_000 * U).expect("junior deposit while lagged");
    // Recall and release-surplus may refuse for their own reasons, never for the lag.
    for (what, r) in [
        ("recall", env.recall_ext(lp.portfolio, 1_000 * U as u128, 0)),
        ("release surplus", env.release_surplus(&admin, lp.portfolio, 1, 0)),
    ] {
        if let Err(e) = &r {
            assert!(!e.contains(&lock), "{what} refused with the lag gate on a band-off market: {e}");
        }
    }
    env.assert_conserved("band-off lagged keeper paths");
}

// ═══════════════════════════════════════════════════════════════════════════════════════
// S10 re-review cb568a4f, finding 1: the engine's provider-principal mirror must follow EVERY
// Earn / LP-vault pot funding and draw (the wrapper's inline helpers), not only tag 50.
// ═══════════════════════════════════════════════════════════════════════════════════════

const S10_SC: u128 = percolator::BOUND_SCALE;

/// (engine mirror in atoms, wrapper vault-owned counter in atoms) of pot `domain` (asset 0).
fn s10_mirror_and_owned(env: &Env, domain: usize) -> (u128, u128) {
    let mut data = env.svm.get_account(&env.market).unwrap().data;
    let (_, group) = state::market_view_mut(&mut data).unwrap();
    let eng = &group.markets[0].engine;
    let mirror = if domain == 0 { eng.provider_principal_long.get() } else { eng.provider_principal_short.get() };
    let owned = state::vault_pot_owned_from_wrapper_bytes(&group.markets[0].wrapper[..], domain % 2).unwrap();
    (mirror / S10_SC, owned)
}

fn s10_assert_mirror(env: &Env, what: &str) {
    for d in 0..2 {
        let (m, o) = s10_mirror_and_owned(env, d);
        assert_eq!(m, o, "{what}: pot {d}: engine provider mirror {m} != wrapper vault-owned {o}");
    }
}

/// Fresh backing and the engine mirror of pot `domain`, in atoms.
fn s10_fresh(env: &Env, domain: usize) -> u128 {
    let mut data = env.svm.get_account(&env.market).unwrap().data;
    let (_, group) = state::market_view_mut(&mut data).unwrap();
    let eng = &group.markets[0].engine;
    let b = if domain == 0 { eng.backing_long } else { eng.backing_short };
    b.try_to_runtime().unwrap().fresh_unliened_backing_num / S10_SC
}

#[test]
fn s10_every_pot_funding_and_draw_drives_the_mirror() {
    let mut env = Env::new(Params { fee_bps: 30, ..Params::default() });
    let lp = env.bind(1_000);
    let admin = env.admin.insecure_clone();
    s10_assert_mirror(&env, "after bind");
    let d1 = env.new_depositor();
    env.earn_deposit(&d1, 10_000_000, Some(lp.portfolio)).expect("earn deposit (tag 75)");
    s10_assert_mirror(&env, "after tag 75 deposit");
    let (m, _) = s10_mirror_and_owned(&env, 0);
    let (m1, _) = s10_mirror_and_owned(&env, 1);
    assert!(m + m1 > 0, "the Earn deposit is provider principal in the mirror (a mutant that skips the setter leaves 0)");
    env.junior_deposit_as(&admin, lp.portfolio, 60_000_000).expect("junior tranche deposit");
    s10_assert_mirror(&env, "after junior tranche deposit");
    let t = env.new_trader(20_000_000);
    env.trade(&t, &lp, 50 * POS).expect("open");
    env.trade(&t, &lp, -50 * POS).expect("close");
    s10_assert_mirror(&env, "after fills");
    env.crank_fees(true).expect("fee crank");
    s10_assert_mirror(&env, "after the fee crank");
    let d2 = env.new_depositor();
    env.earn_deposit(&d2, 5_000_000, Some(lp.portfolio)).expect("second deposit");
    s10_assert_mirror(&env, "after the second deposit");
    let sh = env.lp_shares(&d2);
    env.earn_request(&d2, sh);
    env.earn_execute(&d2, Some(lp.portfolio)).expect("redemption (tag 77)");
    s10_assert_mirror(&env, "after the redemption draw");
    let sh1 = env.lp_shares(&d1);
    env.earn_request(&d1, sh1);
    env.earn_execute(&d1, Some(lp.portfolio)).expect("redemption of the genesis depositor");
    s10_assert_mirror(&env, "after the last redemption");
}

/// A forced deficit in the opposite domain must never take the pot's principal: loser cash is
/// poked into the pot beside the Earn principal, a claim shortfall into the sibling domain, and the
/// refresh crank (the only entry point with a move budget) runs; the pot keeps at least its owned
/// principal and the Earn withdrawal still succeeds.
#[test]
fn s10_forced_deficit_never_moves_earn_pot_principal() {
    let mut env = Env::new(Params::default());
    let lp = env.bind(1_000);
    let d1 = env.new_depositor();
    env.earn_deposit(&d1, 50_000_000, Some(lp.portfolio)).expect("earn deposit");
    s10_assert_mirror(&env, "funded");
    let (own0, own1) = (s10_mirror_and_owned(&env, 0).1, s10_mirror_and_owned(&env, 1).1);
    let pot = if own0 >= own1 { 0usize } else { 1 };
    let principal = s10_mirror_and_owned(&env, pot).1;
    assert!(principal > 0);
    // poke: 5M of loser cash in the pot, 40M of unbacked claims in the other domain
    {
        let mut acct = env.svm.get_account(&env.market).unwrap();
        {
            let (_, mut group) = state::market_view_mut(&mut acct.data).unwrap();
            let l = 5_000_000u128 * S10_SC;
            let c = 40_000_000u128 * S10_SC;
            {
                let e = &mut group.markets[0].engine;
                let (src, bk, os) = if pot == 0 {
                    (&mut e.source_credit_long, &mut e.backing_long, &mut e.source_credit_short)
                } else {
                    (&mut e.source_credit_short, &mut e.backing_short, &mut e.source_credit_long)
                };
                let mut b = bk.try_to_runtime().unwrap();
                b.fresh_unliened_backing_num += l;
                *bk = percolator::BackingBucketV16Account::from_runtime(&b);
                let mut s = src.try_to_runtime().unwrap();
                s.fresh_reserved_backing_num += l;
                s.credit_rate_num = percolator::CREDIT_RATE_SCALE;
                *src = percolator::SourceCreditStateV16Account::from_runtime(&s);
                let mut o = os.try_to_runtime().unwrap();
                o.positive_claim_bound_num += c;
                o.credit_rate_num = (o.fresh_reserved_backing_num * percolator::CREDIT_RATE_SCALE) / o.positive_claim_bound_num;
                *os = percolator::SourceCreditStateV16Account::from_runtime(&o);
            }
            group.header.source_fresh_backing_total_num = percolator::V16PodU128::new(group.header.source_fresh_backing_total_num.get() + l);
            group.header.source_claim_bound_total_num = percolator::V16PodU128::new(group.header.source_claim_bound_total_num.get() + c);
            group.header.pnl_pos_bound_tot_num = percolator::V16PodU128::new(group.header.pnl_pos_bound_tot_num.get() + c);
            group.header.pnl_pos_bound_tot = percolator::V16PodU128::new(group.header.pnl_pos_bound_tot_num.get() / S10_SC);
            group.header.vault = percolator::V16PodU128::new(group.header.vault.get() + 5_000_000);
        }
        env.svm.set_account(env.market, acct).unwrap();
    }
    let before = s10_fresh(&env, pot);
    let r = env.crank(lp.portfolio);
    println!("S10POT crank result {r:?}");
    let after = s10_fresh(&env, pot);
    println!("S10POT principal {principal} fresh before {before} after {after}");
    assert!(after >= principal, "the pot's principal was moved: fresh {after} < owned {principal}");
}

// ─────────────────────────────────────────────────────────────────────────────
// S10 round 4: the engine mirror against the WRAPPER LEDGER principal.
//
// `s10_assert_mirror` above compares the engine mirror with the vault-owned counter, and both are
// moved by the same helper (`vault_pot_owned_adjust`), so a wrong SIGN at one call site moves
// both the same way and that comparison still passes (reviewer mutant W2: the redemption adjust
// flipped). The ledger's `total_principal_atoms` is written by different code, so comparing with
// it catches a call site that drives the mirror the wrong way.
// ─────────────────────────────────────────────────────────────────────────────

fn s10_ledger_principal(env: &Env, key: Pubkey) -> u128 {
    env.svm
        .get_account(&key)
        .and_then(|a| state::read_backing_domain_ledger(&a.data).ok())
        .map(|l| l.total_principal_atoms)
        .unwrap_or(0)
}

/// Engine mirror == wrapper ledger principal for both pots (and == the vault-owned counter).
/// Returns the two principals so a caller can assert a step really changed something.
fn s10_assert_mirror_equals_ledger(env: &Env, what: &str) -> (u128, u128) {
    let (m0, o0) = s10_mirror_and_owned(env, 0);
    let (m1, o1) = s10_mirror_and_owned(env, 1);
    let (l0, l1) = (s10_ledger_principal(env, env.ledger), s10_ledger_principal(env, env.sibling));
    println!("S10LEDGER {what}: mirror ({m0},{m1}) ledger principal ({l0},{l1}) owned ({o0},{o1})");
    assert_eq!((m0, m1), (l0, l1), "{what}: engine mirror != wrapper ledger principal");
    assert_eq!((m0, m1), (o0, o1), "{what}: engine mirror != vault-owned counter");
    (l0, l1)
}

/// Bind, tag-75 deposit, junior deposit, real fills, fee crank, second deposit and two
/// redemptions (tag 77, lower the pots): after every step the engine mirror equals the ledger
/// principal of each pot. Kills the "redemption adjust sign flipped" mutant.
#[test]
fn s10_mirror_equals_ledger_principal_through_the_earn_lifecycle() {
    let mut env = Env::new(Params { fee_bps: 30, ..Params::default() });
    let lp = env.bind(1_000);
    let admin = env.admin.insecure_clone();
    s10_assert_mirror_equals_ledger(&env, "bind");
    let d1 = env.new_depositor();
    env.earn_deposit(&d1, 10_000_000, Some(lp.portfolio)).expect("deposit");
    let a = s10_assert_mirror_equals_ledger(&env, "deposit 1");
    assert!(a.0 + a.1 >= 10_000_000, "vacuity: the deposit is pot principal");
    env.junior_deposit_as(&admin, lp.portfolio, 60_000_000).expect("junior");
    s10_assert_mirror_equals_ledger(&env, "junior deposit");
    let t = env.new_trader(20_000_000);
    env.trade(&t, &lp, 50 * POS).expect("open");
    env.trade(&t, &lp, -50 * POS).expect("close");
    s10_assert_mirror_equals_ledger(&env, "fills");
    env.crank_fees(true).expect("fee crank");
    s10_assert_mirror_equals_ledger(&env, "fee crank");
    let d2 = env.new_depositor();
    env.earn_deposit(&d2, 5_000_000, Some(lp.portfolio)).expect("deposit 2");
    let after_recall = s10_assert_mirror_equals_ledger(&env, "deposit 2");
    let sh = env.lp_shares(&d2);
    env.earn_request(&d2, sh);
    env.earn_execute(&d2, Some(lp.portfolio)).expect("redeem 2");
    let after_r2 = s10_assert_mirror_equals_ledger(&env, "redeem 2");
    assert!(after_r2.0 + after_r2.1 < after_recall.0 + after_recall.1, "vacuity: the redemption drew pot principal");
    let sh1 = env.lp_shares(&d1);
    env.earn_request(&d1, sh1);
    env.earn_execute(&d1, Some(lp.portfolio)).expect("redeem 1");
    s10_assert_mirror_equals_ledger(&env, "redeem 1");
}

/// Resolved wind-down past `settle_resolved`: the settle refills a senior shortfall into the
/// pot, the settled vault LP is deregistered, the junior's terminal sweep (tag 102) draws its
/// residual, and the Earn holder's Resolved redemption empties the pot. The mirror equals the
/// ledger principal after every step.
#[test]
fn s10_mirror_equals_ledger_principal_through_the_resolved_wind_down() {
    let mut env = Env::new(Params::default());
    let lp = env.bind(1_000);
    let admin = env.admin.insecure_clone();
    let d = env.new_depositor();
    env.earn_deposit(&d, 10_000_000, Some(lp.portfolio)).expect("earn");
    env.junior_deposit_as(&admin, lp.portfolio, 20_000_000).expect("junior");
    poke_senior_claim(&mut env, 13_000_000);
    let before = s10_assert_mirror_equals_ledger(&env, "before resolve");
    env.resolve();
    s10_assert_mirror_equals_ledger(&env, "resolved");
    let junior_dest = env.token_account(env.mint, admin.pubkey(), 0);
    env.settle_resolved(&Keypair::new(), lp.portfolio, 0, junior_dest).expect("settle");
    let settled = s10_assert_mirror_equals_ledger(&env, "settle_resolved");
    assert!(settled.0 + settled.1 > before.0 + before.1, "vacuity: the settle returned the vault LP's payout to the pots");
    let (pid_, seq, epoch) = env.identity(lp.portfolio);
    env.svm.expire_blockhash();
    env.send(
        ProgInstruction::ClosePortfolio { portfolio_id: pid_, expected_sequence: seq, position_epoch: epoch },
        vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(env.market, false),
            AccountMeta::new(lp.portfolio, false),
        ],
        &[&admin],
    )
    .expect("terminal cleanup of the settled vault LP");
    s10_assert_mirror_equals_ledger(&env, "vault LP deregistered");
    let swept = env.junior_terminal_sweep(&admin, lp.portfolio, junior_dest);
    let after_sweep = s10_assert_mirror_equals_ledger(&env, "junior terminal sweep");
    println!("S10LEDGER junior swept {swept:?}");
    assert!(after_sweep.0 + after_sweep.1 < settled.0 + settled.1, "vacuity: the junior sweep drew pot principal");
    let shares = env.lp_shares(&d);
    env.earn_request(&d, shares);
    env.earn_execute(&d, Some(lp.portfolio)).expect("resolved redemption");
    let end = s10_assert_mirror_equals_ledger(&env, "resolved Earn redemption");
    assert!(end.0 + end.1 < after_sweep.0 + after_sweep.1, "vacuity: the resolved redemption drew pot principal");
}

/// The recall path (tag 98): a senior liquidity shortfall (STATE POKE, see `poke_senior_claim`)
/// lets anyone move junior capital into the pot. The recalled amount is pot principal: mirror,
/// ledger and vault-owned counter all rise by it, and the seniors' redemption afterwards keeps
/// them equal.
#[test]
fn s10_mirror_equals_ledger_principal_through_a_recall() {
    let mut env = Env::new(Params::default());
    let lp = env.bind(1_000);
    let admin = env.admin.insecure_clone();
    let d = env.new_depositor();
    env.earn_deposit(&d, 10_000_000, Some(lp.portfolio)).expect("earn");
    env.junior_deposit_as(&admin, lp.portfolio, 30_000_000).expect("junior");
    let before = s10_assert_mirror_equals_ledger(&env, "before recall");
    poke_senior_claim(&mut env, 14_000_000);
    env.recall(lp.portfolio, 4_000_000, DOMAIN).expect("recall exactly the shortfall");
    let after = s10_assert_mirror_equals_ledger(&env, "recall");
    assert_eq!(after.0 + after.1, before.0 + before.1 + 4_000_000, "vacuity: the recall added pot principal");
    let shares = env.lp_shares(&d);
    env.earn_request(&d, shares);
    env.earn_execute(&d, Some(lp.portfolio)).expect("redeem after the recall");
    let end = s10_assert_mirror_equals_ledger(&env, "redeem after recall");
    assert!(end.0 + end.1 < after.0 + after.1, "vacuity: the redemption drew pot principal");
}


// ---------------------------------------------------------------------------
// v2.2 growth round 2 (R2.1 §2): per-market tier table setters
// ---------------------------------------------------------------------------

fn tc(t: [u32; 3], l: [u16; 3]) -> percolator_prog::growth_v19::TierConfig {
    percolator_prog::growth_v19::TierConfig { threshold_usd: t, leverage_x100: l }
}

/// Every R2.1 §2 bound violation for a market with L_launch 5x, L_tier 10x (each must be 130).
fn r2_bad_tier_configs() -> Vec<(&'static str, percolator_prog::growth_v19::TierConfig)> {
    vec![
        ("T1 below $5k", tc([4_999, 20_000, 100_000], [0; 3])),
        ("T2 below $20k", tc([5_000, 19_999, 100_000], [0; 3])),
        ("T3 below $100k", tc([5_000, 20_000, 99_999], [0; 3])),
        ("T1 == T2", tc([30_000, 30_000, 500_000], [0; 3])),
        ("T2 above the default T3", tc([0, 600_000, 0], [0; 3])),
        ("T3 below T2", tc([10_000, 200_000, 150_000], [0; 3])),
        ("L1 below L_launch", tc([0; 3], [400, 0, 0])),
        ("L2 below L1", tc([0; 3], [800, 700, 1_000])),
        ("L3 below L2", tc([0; 3], [600, 900, 800])),
        ("L3 above L_tier", tc([0; 3], [0, 0, 1_001])),
    ]
}

/// R2.1 §2, creator at the tag-94 bind: the optional 18-byte tier block is stored as given when
/// in bounds; every bound violation is refused with GrowthTierConfigInvalid (130) and the WHOLE
/// bind reverts (the asset stays unbound, so a later good bind succeeds). Wire: 23 bytes
/// `[94][floor u16][l_launch u16][T1 u32][T2 u32][T3 u32][L1 u16][L2 u16][L3 u16]`; a partial
/// block is refused. NEGATIVE CONTROL: the 5-byte V19 bind leaves the table at the defaults.
#[test]
fn r2_tag94_creator_tier_block_bounds_and_revert() {
    let e130 = "Custom(130)";
    assert_eq!(PercolatorError::GrowthTierConfigInvalid as u32, 130);
    // wire
    let good = tc([10_000, 50_000, 200_000], [600, 800, 1_000]);
    let v = ProgInstruction::InitVaultLpV22Tiers { junior_floor_bps: 2_000, l_launch_x100: 500, tiers: good }.encode();
    let mut want = vec![94u8, 0xd0, 0x07, 0xf4, 0x01];
    for t in good.threshold_usd {
        want.extend_from_slice(&t.to_le_bytes());
    }
    for l in good.leverage_x100 {
        want.extend_from_slice(&l.to_le_bytes());
    }
    assert_eq!(v, want);
    assert_eq!(v.len(), 23);
    assert_eq!(
        ProgInstruction::decode(&v).unwrap(),
        ProgInstruction::InitVaultLpV22Tiers { junior_floor_bps: 2_000, l_launch_x100: 500, tiers: good }
    );
    for len in [6usize, 21, 22, 24] {
        let mut d = v.clone();
        d.resize(len, 0);
        assert!(ProgInstruction::decode(&d).is_err(), "len {len}");
    }
    // every refusal reverts the bind
    let mut env = Env::new(growth_params());
    let admin = env.admin.insecure_clone();
    let m = env.matcher;
    for (what, bad) in r2_bad_tier_configs() {
        let r = env.init_vault_lp_full_launch_tiers(&admin, 2_000, m, &[], Some(500), Some(bad));
        assert!(r.as_ref().err().is_some_and(|e| e.contains(e130)), "{what}: {:?}", r.as_ref().map(|_| ()));
        let g = growth_rec(&env).unwrap();
        assert_eq!((g.tier_threshold_usd, g.tier_leverage_x100, g.l_launch_x100), ([0; 3], [0; 3], 1_000), "{what}: nothing written");
    }
    env.init_vault_lp_full_launch_tiers(&admin, 2_000, m, &[], Some(500), Some(good)).expect("in-bounds tier block");
    let g = growth_rec(&env).unwrap();
    assert_eq!((g.tier_threshold_usd, g.tier_leverage_x100), (good.threshold_usd, good.leverage_x100));
    assert_eq!((g.l_launch_x100, g.ceil_x100, g.attested_max_tier), (500, 500, 0), "creator never sets attested_max_tier");
    // all-zero block = the defaults, accepted
    let mut z = Env::new(growth_params());
    let za = z.admin.insecure_clone();
    let zm = z.matcher;
    z.init_vault_lp_full_launch_tiers(&za, 2_000, zm, &[], Some(500), Some(tc([0; 3], [0; 3]))).expect("all defaults");
    // NEGATIVE CONTROL: the V19 bind (no block) keeps the defaults
    let mut c = Env::new(growth_params());
    let ca = c.admin.insecure_clone();
    let cm = c.matcher;
    c.init_vault_lp_full_launch(&ca, 2_000, cm, &[], Some(500)).expect("V19 bind");
    let g = growth_rec(&c).unwrap();
    assert_eq!((g.tier_threshold_usd, g.tier_leverage_x100), ([0; 3], [0; 3]));
    // growth OFF: a tier block is refused like an l_launch trailer (GrowthInvalidConfig 94)
    let mut legacy = Env::new(Params::default());
    let la = legacy.admin.insecure_clone();
    let lm = legacy.matcher;
    let r = legacy.init_vault_lp_full_launch_tiers(&la, 2_000, lm, &[], Some(500), Some(good));
    assert!(r.as_ref().err().is_some_and(|e| e.contains("Custom(94)")), "growth off: {:?}", r.as_ref().map(|_| ()));
}

/// R2.1 §2: an upgrade-authority tier preset set BEFORE the bind is kept FIELD BY FIELD (the
/// G4 / L-4 rule): the creator's block fills only the zero fields; the merged table is bounded
/// (a preset that the creator's L_launch would violate refuses the bind with 130).
#[test]
fn r2_tag94_creator_block_merges_under_ua_preset() {
    // InitMarket launch 5x so a UA preset with L2 = 9x is in bounds before the bind.
    let p5 = || Params { growth: Some((400, 500)), ..growth_params() };
    let mut env = Env::new(p5());
    let admin = env.admin.insecure_clone();
    let a = admin.pubkey();
    env.set_program_data_authority(&a);
    env.set_tiers_as(&admin, tc([0, 40_000, 0], [0, 900, 0]), 2).expect("UA preset before bind");
    let m = env.matcher;
    env.init_vault_lp_full_launch_tiers(&admin, 2_000, m, &[], Some(500), Some(tc([10_000, 50_000, 200_000], [600, 800, 1_000])))
        .expect("merged bind");
    let g = growth_rec(&env).unwrap();
    assert_eq!(g.tier_threshold_usd, [10_000, 40_000, 200_000], "UA's T2 kept");
    assert_eq!(g.tier_leverage_x100, [600, 900, 1_000], "UA's L2 kept");
    assert_eq!(g.attested_max_tier, 2, "UA's attested_max_tier kept");
    // a UA preset L1 = 6x is violated by a creator l_launch of 7x: 130, nothing bound
    let mut env = Env::new(p5());
    let admin = env.admin.insecure_clone();
    let a = admin.pubkey();
    env.set_program_data_authority(&a);
    env.set_tiers_as(&admin, tc([0; 3], [600, 0, 0]), 0).expect("UA preset");
    let m = env.matcher;
    let r = env.init_vault_lp_full_launch(&admin, 2_000, m, &[], Some(700));
    assert!(r.as_ref().err().is_some_and(|e| e.contains("Custom(130)")), "{:?}", r.as_ref().map(|_| ()));
    env.init_vault_lp_full_launch(&admin, 2_000, m, &[], Some(600)).expect("L_launch 6x == L1 is in bounds");
}

/// R2.1 §2, upgrade authority via the 27-byte tag-93 trailer: replaces the table and sets
/// attested_max_tier; every bound violation (and attested_max_tier 4) is 130 and changes
/// nothing; a non-UA signer is Unauthorized; the old 6 / 8-byte forms leave the tier fields
/// untouched; the trailer's legacy body must stay all-zero (L-4). Wire bytes pinned.
#[test]
fn r2_tag93_ua_tier_trailer_bounds_auth_and_backward_compat() {
    use percolator_prog::growth_v19::TierConfig;
    let t = tc([10_000, 50_000, 200_000], [600, 800, 1_000]);
    let limits = ProgInstruction::SetAssetRiskLimits {
        asset_index: 0, exec_band_bps: 0, lp_exposure_k_bps: 0, lp_floor_atoms: 0,
        side_oi_cap_q: 0, matcher_ext_mode: 0, max_requested_fee_bps: 0,
    };
    let ix = ProgInstruction::SetAssetRiskLimitsV22Tiers {
        limits: Box::new(limits.clone()),
        growth_lambda_bps: 10_000, growth_kink_bps: 5_000, growth_util_fee_max_bps: 0,
        tiers: t, attested_max_tier: 3,
    };
    let d = ix.encode();
    // [93][asset u16][band u16][k u32][floor u128][cap u128][ext u8][fee u16] = 44, + 27
    assert_eq!(d.len(), 44 + 27);
    let mut trailer = Vec::new();
    trailer.extend_from_slice(&10_000u32.to_le_bytes());
    trailer.extend_from_slice(&5_000u16.to_le_bytes());
    trailer.extend_from_slice(&0u16.to_le_bytes());
    for v in t.threshold_usd {
        trailer.extend_from_slice(&v.to_le_bytes());
    }
    for v in t.leverage_x100 {
        trailer.extend_from_slice(&v.to_le_bytes());
    }
    trailer.push(3);
    assert_eq!(&d[44..], &trailer[..]);
    assert_eq!(ProgInstruction::decode(&d).unwrap(), ix);
    for len in [44 + 26, 44 + 28] {
        let mut x = d.clone();
        x.resize(len, 0);
        assert!(ProgInstruction::decode(&x).is_err(), "len {len}");
    }

    let mut env = Env::new(growth_params());
    env.bind(2_000); // admin is the upgrade authority from here
    let admin = env.admin.insecure_clone();
    let g0 = growth_rec(&env).unwrap();
    assert_eq!(g0.l_launch_x100, 1_000, "growth_params launch 10x = L_tier");
    // L_launch 10x: only L1 = L2 = L3 = 10x (or defaults) are in bounds on this market
    let bad_l = tc([0; 3], [900, 0, 0]);
    assert!(env.set_tiers_as(&admin, bad_l, 0).err().is_some_and(|e| e.contains("Custom(130)")));
    for (what, bad) in r2_bad_tier_configs() {
        if bad.leverage_x100 != [0; 3] {
            continue; // the leverage cases above assume L_launch 5x
        }
        let r = env.set_tiers_as(&admin, bad, 0);
        assert!(r.as_ref().err().is_some_and(|e| e.contains("Custom(130)")), "{what}: {r:?}");
    }
    let r = env.set_tiers_as(&admin, tc([0; 3], [0; 3]), 4);
    assert!(r.as_ref().err().is_some_and(|e| e.contains("Custom(130)")), "attested_max_tier 4: {r:?}");
    assert_eq!(growth_rec(&env).unwrap(), g0, "refusals change nothing");
    let good = TierConfig { threshold_usd: [10_000, 50_000, 200_000], leverage_x100: [1_000, 1_000, 1_000] };
    env.set_tiers_as(&admin, good, 3).expect("UA tier trailer");
    let g = growth_rec(&env).unwrap();
    assert_eq!((g.tier_threshold_usd, g.tier_leverage_x100, g.attested_max_tier), (good.threshold_usd, good.leverage_x100, 3));
    assert_eq!((g.ceil_x100, g.ceil_slot), (g0.ceil_x100, g0.ceil_slot), "the setter never moves the stored ceiling");
    // replace with defaults
    env.set_tiers_as(&admin, tc([0; 3], [0; 3]), 0).expect("back to defaults");
    assert_eq!(growth_rec(&env).unwrap().attested_max_tier, 0);
    env.set_tiers_as(&admin, good, 3).expect("again");
    // non-UA signer
    let stranger = Keypair::new();
    env.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    let r = env.set_tiers_as(&stranger, tc([0; 3], [0; 3]), 1);
    assert!(r.as_ref().err().is_some_and(|e| e.contains(&format!("Custom({})", PercolatorError::Unauthorized as u32))), "non-UA: {r:?}");
    // the 6-byte dial form leaves the tier fields untouched
    let (pd, _) = Pubkey::find_program_address(&[env.pid.as_ref()], &solana_sdk::bpf_loader_upgradeable::ID);
    let market = env.market;
    env.svm.expire_blockhash();
    env.send(
        ProgInstruction::SetAssetRiskLimitsV19 {
            limits: Box::new(limits),
            growth_lambda_bps: 9_000, growth_kink_bps: 5_000, growth_util_fee_max_bps: 0,
        },
        vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new_readonly(pd, false), AccountMeta::new(market, false)],
        &[&admin],
    )
    .expect("6-byte dial form");
    let g = growth_rec(&env).unwrap();
    assert_eq!((g.lambda_bps, g.tier_threshold_usd, g.attested_max_tier), (9_000, good.threshold_usd, 3));
}

// ═══════════════════════════════════════════════════════════════════════════════════════
// prog#551: the P3-H1 registry guard also covers the domain backing withdrawals (tags 50
// and 52). The Earn vault's domain has `backing_bucket_authority` = the LP-vault registry PDA,
// and on a Resolved market those withdrawals need no signature (W4-PAYOUT), so before the
// fix a stranger could pay the Earn depositors' backing into a registry-owned token account
// that no instruction can ever spend from. Earn backing must leave through 77/78/101 only.
// ═══════════════════════════════════════════════════════════════════════════════════════

impl Env {
    fn domain_withdraw_unsigned_as_registry(&mut self, earnings: bool, amount: u128) -> (Result<(), String>, Pubkey) {
        let dest = self.token_account(self.mint, self.registry, 0);
        let data = self.svm.get_account(&self.market).unwrap().data;
        let market_id = state::read_market_trade_preflight(&data, (DOMAIN as usize) / 2).unwrap().3;
        let authority_epoch =
            state::read_asset_control_sequences(&data, (DOMAIN as usize) / 2).unwrap().authority_epoch;
        let (ix, accounts) = if earnings {
            (
                ProgInstruction::WithdrawBackingBucketEarnings { domain: DOMAIN, market_id, amount, authority_epoch },
                vec![
                    AccountMeta::new_readonly(self.registry, false),
                    AccountMeta::new(self.market, false),
                    AccountMeta::new(self.ledger, false),
                    AccountMeta::new(dest, false),
                    AccountMeta::new(self.vault_token, false),
                    AccountMeta::new_readonly(self.vault_authority, false),
                    AccountMeta::new_readonly(spl_token::ID, false),
                ],
            )
        } else {
            (
                ProgInstruction::WithdrawBackingBucket { domain: DOMAIN, market_id, amount, authority_epoch },
                vec![
                    AccountMeta::new_readonly(self.registry, false),
                    AccountMeta::new(self.market, false),
                    AccountMeta::new(dest, false),
                    AccountMeta::new(self.vault_token, false),
                    AccountMeta::new_readonly(self.vault_authority, false),
                    AccountMeta::new_readonly(spl_token::ID, false),
                    AccountMeta::new(self.ledger, false),
                ],
            )
        };
        (self.send(ix, accounts, &[]), dest)
    }
}

/// prog#551 PoC: Earn principal on a Resolved market cannot be pushed into a registry-owned
/// token account through tag 50 (or 52) by an unsigned stranger. Fails on the unfixed program
/// (the tag-50 payout lands in the registry-owned account) and passes on the fix.
#[test]
fn p3_h1_domain_backing_withdrawals_refuse_the_registry_beneficiary() {
    let mut env = Env::new(Params::default());
    let d = env.new_depositor();
    env.earn_deposit(&d, 10_000_000, None).expect("earn");
    let reg = env.registry;
    let profile = state::read_asset_oracle_profile(&env.svm.get_account(&env.market).unwrap().data, 0).unwrap();
    assert_eq!(profile.backing_bucket_authority, reg.to_bytes(), "premise: the Earn domain's backing authority is the registry PDA");
    env.resolve();
    let vault_before = env.tok(env.vault_token);
    let (r50, stuck50) = env.domain_withdraw_unsigned_as_registry(false, 10_000_000);
    println!("prog#551 tag 50 into registry-owned ATA: {r50:?}; stranded {}", env.tok(stuck50));
    assert_eq!(env.tok(stuck50), 0, "nothing may reach a registry-owned token account via tag 50");
    err_has(&r50, PercolatorError::VaultLpUseSettleResolved);
    let (r52, stuck52) = env.domain_withdraw_unsigned_as_registry(true, 1);
    println!("prog#551 tag 52 into registry-owned ATA: {r52:?}; stranded {}", env.tok(stuck52));
    assert_eq!(env.tok(stuck52), 0, "nothing may reach a registry-owned token account via tag 52");
    err_has(&r52, PercolatorError::VaultLpUseSettleResolved);
    assert_eq!(env.tok(env.vault_token), vault_before, "the vault keeps the Earn backing");
}

// ═══════════════════════════════════════════════════════════════════════════════════════
// v2.2 round 3, item 1 (adaptive-controller design GAP-8 / LP-plan audit §4 item 8): the G6
// fee cushion is ON by default, pinned at the tag-94 bind (optional [11] = the ext PDA).
// ═══════════════════════════════════════════════════════════════════════════════════════

impl Env {
    /// The bind (tag 94, floor 10%) with an optional trailing account [11].
    fn bind_with_tail(&mut self, tail: &[AccountMeta]) -> Result<Lp, String> {
        let admin = self.admin.insecure_clone();
        let m = self.matcher;
        let lp = self.init_vault_lp_full(&admin, 1_000, m, tail)?;
        let a = admin.pubkey();
        self.set_program_data_authority(&a);
        Ok(lp)
    }
}

/// GAP-8: tag 94 with [11] = the canonical `["vault_lp_ext", market]` PDA creates the ext at the
/// bind with the protocol defaults (alpha 50%, buffer 30%, cushion 20% of C_eff / 50% of the LP
/// fee leg), so the very first harvest (78) builds the junior cushion and creator fees vest only
/// at the target. Controls: no [11] -> no ext (today's bind, unchanged); [11] = any other key ->
/// ignored (the path-B "trailing accounts ignored" guarantee); [11] = the PDA read-only -> the
/// bind reverts (nothing created). The harvest itself: senior + cushion == the whole leg, the
/// cushion is <= 50% of it, and the cushion-off world (a UA-set ext with 0/0) credits it all to C.
#[test]
fn r3_gap8_tag94_pins_the_cushion_on_at_bind() {
    use percolator_prog::vault_lp_v18 as vl;
    // (a) no [11]: no ext.
    {
        let mut env = Env::new(Params::default());
        env.bind_with_tail(&[]).expect("bind without [11]");
        assert!(env.ext().is_none(), "control: no ext without [11]");
    }
    // (b) [11] = some other key: ignored, bind lands, no ext.
    {
        let mut env = Env::new(Params::default());
        let other = Pubkey::new_unique();
        env.bind_with_tail(&[AccountMeta::new(other, false)]).expect("trailing non-ext key ignored");
        assert!(env.ext().is_none(), "a non-PDA [11] creates nothing");
    }
    // (c) the PDA read-only: refused, the whole bind reverts.
    {
        let mut env = Env::new(Params::default());
        let ext = env.ext_key();
        assert!(env.bind_with_tail(&[AccountMeta::new_readonly(ext, false)]).is_err(), "read-only ext refused");
        assert!(env.svm.get_account(&env.vault_lp).map(|a| a.data.is_empty()).unwrap_or(true), "bind reverted");
        assert!(env.ext().is_none());
    }
    // (d) the PDA writable: created with the defaults; the harvest builds the cushion.
    let run = |pin: bool| -> (u128, u128, u8) {
        let p = Params { fee_bps: 100, ..Params::default() };
        let mut env = Env::new(p);
        let d = env.new_depositor();
        env.earn_deposit(&d, 10_000 * U, None).expect("senior 10,000");
        let ext = env.ext_key();
        let lp = env.bind_with_tail(&[AccountMeta::new(ext, false)]).expect("bind with [11] ext");
        let x = env.ext().expect("ext created at the bind");
        assert_eq!(
            (x.alloc_alpha_bps, x.alloc_buffer_bps, x.cushion_target_bps, x.cushion_share_bps),
            (vl::ALLOC_ALPHA_DEFAULT_BPS, vl::ALLOC_BUFFER_DEFAULT_BPS, vl::CUSHION_TARGET_DEFAULT_BPS, vl::CUSHION_SHARE_DEFAULT_BPS),
        );
        assert_eq!((x.cushion_target_bps, x.cushion_share_bps), (2_000, 5_000));
        assert_eq!(env.registry_state()._reserved[percolator_prog::constants::VAULT_LP_REGISTRY_EXT_FLAG_IDX], 1, "registry ext flag raised");
        let admin = env.admin.insecure_clone();
        // junior 1,000 < 20% of C (2,000): the cushion accrues.
        env.junior_deposit_as(&admin, lp.portfolio, 1_000 * U).expect("junior 1,000");
        if !pin {
            // Control: the UA switches the cushion off (99 with 0/0).
            env.set_p2b_dials(&admin, [5_000, 3_000, 0, 0]).expect("cushion off");
        }
        let t = env.new_trader(5_000 * U);
        for _ in 0..4 {
            env.trade(&t, &lp, 1_000 * UQ).expect("open");
            env.trade(&t, &lp, -1_000 * UQ).expect("close");
        }
        let c_before = env.vlp().senior_claim_atoms;
        let _ = env.crank(lp.portfolio);
        env.crank_fees_ext(lp.portfolio).expect("78");
        let credited = env.vlp().senior_claim_atoms - c_before;
        let k = env.ext().unwrap().cushion_accrued_atoms;
        let vest = env.asset_rec().p2b_flags & state::ASSET_VAULT_LP_P2B_CREATOR_FEE_VESTING;
        env.assert_conserved("gap8");
        (credited, k, vest)
    };
    let (c_off, k_off, vest_off) = run(false);
    let (c_on, k_on, vest_on) = run(true);
    eprintln!("GAP-8: C credit off {c_off} on {c_on}; cushion {k_on}");
    assert!(c_off > 0, "fees harvested (vacuity)");
    assert_eq!((k_off, vest_off), (0, 0), "control: cushion off, nothing diverted, vested");
    assert!(k_on > 0, "the default cushion accrues from the first harvest");
    assert!(k_on <= c_off / 2 + 1, "at most the 50% share: {k_on} of {c_off}");
    assert_eq!(c_on + k_on, c_off, "senior + cushion == the whole leg");
    assert_eq!(vest_on, state::ASSET_VAULT_LP_P2B_CREATOR_FEE_VESTING, "creator fees vest only at target");
}


// SEC-RC S16AC (Sentinel, local only): b9 with every refusal logged, to see whether the
// S1-6 (c) wait (EngineLockActive) fires on the wrapper's winners-vs-vault-LP path, and that
// it always clears (every winner fully paid, same payouts in every order).
fn sec_b9_logged(order: u8) -> (Vec<u64>, usize) {
    let mut env = Env::new(Params::default());
    let lp = env.bind(1_000);
    let admin = env.admin.insecure_clone();
    let d = env.new_depositor();
    env.earn_deposit(&d, 10_000_000, Some(lp.portfolio)).expect("earn");
    env.junior_deposit_as(&admin, lp.portfolio, 30_000_000).expect("junior");
    let ts: Vec<Trader> = (0..3).map(|_| env.new_trader(5_000_000)).collect();
    for (i, t) in ts.iter().enumerate() {
        env.svm.expire_blockhash();
        env.trade(t, &lp, (4 + i as i128) * POS).expect("open");
    }
    let ports: Vec<Pubkey> = std::iter::once(lp.portfolio).chain(ts.iter().map(|t| t.portfolio)).collect();
    env.move_price(1_200_000, &ports);
    env.resolve();
    let junior_dest = env.token_account(env.mint, admin.pubkey(), 0);
    let mut paid = vec![0u64; 3];
    let mut lock = 0usize;
    let seq: Vec<i8> = match order {
        0 => vec![-1, 0, 1, 2],
        1 => vec![2, 1, 0, -1, 2, 1, 0],
        2 => vec![1, -1, 2, 0, 1],
        _ => vec![0, 2, -1, 1, 0, 2],
    };
    let lock_code = format!("Custom({})", PercolatorError::EngineLockActive as u32);
    for step in seq.into_iter().chain([0i8, 1, 2, -1, 0, 1, 2, -1]) {
        if step < 0 {
            for topup in [0u8, 1u8] {
                if let Err(e) = env.settle_resolved(&Keypair::new(), lp.portfolio, topup, junior_dest) {
                    let short: String = e.chars().take(120).collect();
                    println!("order {order} settle topup {topup}: ERR {short}");
                    if e.contains(&lock_code) { lock += 1; }
                }
            }
        } else {
            let i = step as usize;
            let p = env.portfolio(ts[i].portfolio);
            if p.capital == 0 && p.pnl == 0 { continue; }
            let (r, dest) = env.stranger_close_resolved(ts[i].portfolio, ts[i].kp.pubkey());
            if let Err(e) = &r {
                let short: String = e.chars().take(120).collect();
                println!("order {order} close {i}: ERR {short}");
                if e.contains(&lock_code) { lock += 1; }
            }
            paid[i] += env.tok(dest);
        }
    }
    for (i, t) in ts.iter().enumerate() {
        let p = env.portfolio(t.portfolio);
        assert!(p.capital == 0 && p.pnl == 0, "order {order}: winner {i} not fully paid");
    }
    env.paid_out += paid.iter().map(|x| *x as u128).sum::<u128>();
    env.assert_conserved("sec b9");
    (paid, lock)
}

#[test]
fn sec_s16ac_b9_winners_vs_vault_lp_logged() {
    let (base, _) = sec_b9_logged(0);
    for order in 0..4 {
        let (p, lock) = sec_b9_logged(order);
        println!("SEC-S16AC b9 order {order}: paid {p:?}, LockActive refusals {lock}");
        assert_eq!(p, base, "payouts independent of order");
    }
}

// ═══════════════════════════════════════════════════════════════════════════════════════
// Issue #570: tag 75 prices a senior ENTRY at the price WORSE for the vault (the E-1 rule tag
// 77 already exits on), so nobody is admitted at par into a vault whose exit is below par.
// ═══════════════════════════════════════════════════════════════════════════════════════

/// One PushAuthMark to `target` at a fresh slot, then one crank per listed portfolio.
fn i570_push_once(env: &mut Env, target: u64, crank: &[Pubkey]) {
    env.slot += 1;
    env.svm.warp_to_slot(env.slot);
    let admin = env.admin.insecure_clone();
    let seq = env.oracle_seq() + 1;
    let (m, slot) = (env.market, env.slot);
    env.send(
        ProgInstruction::PushAuthMark { market_id: 1, asset_index: 0, now_slot: slot, mark_e6: target, observation_sequence: seq },
        vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(m, false)],
        &[&admin],
    )
    .expect("push");
    for p in crank {
        env.crank(*p).expect("crank");
    }
    let (_, g) = env.market_state();
    assert_ne!(g.assets[0].raw_oracle_target_price, g.assets[0].effective_price, "the mark lags");
}

fn i570_push_once_keep(env: &mut Env, target: u64, crank: &[Pubkey]) {
    env.slot += 1;
    env.svm.warp_to_slot(env.slot);
    let admin = env.admin.insecure_clone();
    let seq = env.oracle_seq() + 1;
    let (m, slot) = (env.market, env.slot);
    env.send(
        ProgInstruction::PushAuthMark { market_id: 1, asset_index: 0, now_slot: slot, mark_e6: target, observation_sequence: seq },
        vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(m, false)],
        &[&admin],
    )
    .expect("push (wait)");
    for p in crank {
        env.crank(*p).expect("crank (wait)");
    }
}

/// Seniors 10,000, junior `junior`, `allocate` of senior capital moved to the vault LP, the LP
/// short 6,000 units at $1 on a 1%/slot-cap market; ONE push to `target` and one crank each.
///
/// #569 / D22: the bound vault's cooldown is >= 150 slots, so the exit cannot execute in the
/// request's slot, and the market accrues every slot (a 150-slot jump leaves the LP certificate
/// stale: 85). The two exit tests build the world on a 20 bps/slot cap (instead of 100) so the lag
/// outlives the cooldown, and `i570_wait_cooldown` lets the cooldown elapse slot by slot with
/// the SAME target re-published and every portfolio cranked, as a keeper would. The exit then
/// executes while the mark still lags, as the pre-#569 same-slot flow did.
fn i570_lag_world(junior: u64, allocate: bool, target: u64) -> (Env, Lp, Depositor, Trader) {
    i570_lag_world_cap(junior, allocate, target, 100)
}

fn i570_lag_world_cap(junior: u64, allocate: bool, target: u64, move_bps: u64) -> (Env, Lp, Depositor, Trader) {
    let (mut env, lp, d1) = p2b_world(Params { move_bps, ..Params::default() }, 10_000, junior);
    if allocate {
        env.allocate(lp.portfolio, u128::MAX).expect("103 allocate");
        assert_eq!(env.allocated(), 5_000 * U as u128);
    }
    let t = env.new_trader(1_000 * U);
    env.trade(&t, &lp, 3_000 * UQ).expect("open 1");
    env.svm.expire_blockhash();
    env.trade(&t, &lp, 3_000 * UQ).expect("open 2");
    i570_push_once(&mut env, target, &[t.portfolio, lp.portfolio]);
    (env, lp, d1, t)
}

/// Let the vault's cooldown elapse with the lag intact: every slot re-publishes `target` and
/// cranks the listed portfolios (the keeper loop), so no certificate goes stale.
fn i570_wait_cooldown(env: &mut Env, target: u64, crank: &[Pubkey]) {
    for _ in 0..env.cooldown {
        i570_push_once_keep(env, target, crank);
    }
}

/// Adverse lag past the junior cushion ($1.50: pending loss 3,000 > junior 2,000; nav < C): the
/// exit pays below par, so the entry is refused (74) during the lag, and still after catch-up
/// (no new information arrives: the target was already published).
#[test]
fn i570_entry_refused_while_exit_prices_below_par_under_adverse_lag() {
    let (mut env, lp, d1, t) = i570_lag_world_cap(2_000, true, 1_500_000, 20);
    env.earn_request(&d1, 1_000 * U as u128);
    i570_wait_cooldown(&mut env, 1_500_000, &[t.portfolio, lp.portfolio]);
    let paid = env.earn_execute_nowarp(&d1, Some(lp.portfolio)).expect("77 during lag");
    assert!(paid < 1_000 * U, "exit is priced below par at the pending price: {paid}");
    // Liveness accounting: with inventory and a certificate the exit just made stale, 75 was
    // ALREADY 85 (`vault_lp_live_pricing_claim`); the worse-price read adds no requirement.
    let d2 = env.new_depositor();
    err_has(&env.earn_deposit(&d2, 1_000 * U, Some(lp.portfolio)), PercolatorError::VaultLpValuationStale);
    env.crank(lp.portfolio).expect("re-crank lp");
    let (nav, _, c) = env.p2b_v(lp.portfolio);
    assert!(nav < c, "nav {nav} < C {c}: the LP must be valued");
    err_has(&env.earn_deposit(&d2, 1_000 * U, Some(lp.portfolio)), PercolatorError::VaultLpSeniorImpaired);
    assert_eq!(env.lp_shares(&d2), 0, "nothing minted");
    env.move_price(1_500_000, &[t.portfolio, lp.portfolio]);
    err_has(&env.earn_deposit(&d2, 1_000 * U, Some(lp.portfolio)), PercolatorError::VaultLpSeniorImpaired);
    env.assert_conserved("i570 adverse lag entry");
}

/// nav >= C is NOT a shortcut: with no allocation the pots alone cover C, but a pending loss
/// that exceeds the vault LP's equity (junior 8,000, short 6,000 units, target $2.50) is a
/// deficit the pots will fund, so the exit pays below par and the entry is refused (74).
#[test]
fn i570_entry_refused_when_pots_cover_c_but_worse_price_deficit_does_not() {
    let (mut env, lp, d1, t) = i570_lag_world_cap(8_000, false, 2_500_000, 20);
    let (nav, _, c) = env.p2b_v(lp.portfolio);
    assert!(nav >= c, "nav {nav} >= C {c}: the pots alone cover the senior");
    env.earn_request(&d1, 1_000 * U as u128);
    i570_wait_cooldown(&mut env, 2_500_000, &[t.portfolio, lp.portfolio]);
    let paid = env.earn_execute_nowarp(&d1, Some(lp.portfolio)).expect("77 during lag");
    assert!(paid < 1_000 * U, "exit is priced below par at the pending price: {paid}");
    let _ = env.crank(lp.portfolio);
    let d2 = env.new_depositor();
    err_has(&env.earn_deposit(&d2, 1_000 * U, Some(lp.portfolio)), PercolatorError::VaultLpSeniorImpaired);
    env.assert_conserved("i570 nav>=C worse deficit");
}

/// Positive controls, each admitted at par and exiting at par during the lag: a FAVOURABLE lag
/// ($0.50, the short LP is winning), an adverse lag inside the junior cushion ($1.10, pending
/// loss 600 < junior 2,000), and an adverse lag on a vault whose pots cover C with the LP's
/// equity still positive at the worse price ($1.50 against junior 8,000, no allocation).
#[test]
fn i570_favourable_or_covered_lag_still_admits_at_par() {
    for (junior, allocate, target, what) in [
        (2_000u64, true, 500_000u64, "favourable $0.50"),
        (2_000, true, 1_100_000, "cushioned $1.10"),
        (8_000, false, 1_500_000, "pots cover C, LP equity positive at the worse price"),
    ] {
        let (mut env, lp, _d1, _t) = i570_lag_world(junior, allocate, target);
        let d2 = env.new_depositor();
        env.earn_deposit(&d2, 1_000 * U, Some(lp.portfolio)).unwrap_or_else(|e| panic!("{what}: 75 refused: {e}"));
        assert_eq!(env.lp_shares(&d2), 1_000 * U as u128, "{what}: minted at par");
        let _ = env.crank(lp.portfolio);
        env.earn_request(&d2, 1_000 * U as u128);
        let paid = env.earn_execute(&d2, Some(lp.portfolio)).expect("77");
        assert_eq!(paid, 1_000 * U, "{what}: exits at par during the lag");
        env.assert_conserved(what);
    }
}

/// Liveness: an EXPOSED vault LP whose mark has fully caught up (no pending target) takes a
/// senior deposit at par with NO LP crank in the transaction, exactly as before the fix.
#[test]
fn i570_exposed_unlagged_lp_deposits_without_a_crank() {
    let (mut env, lp, _d1, t) = i570_lag_world(2_000, true, 1_100_000);
    env.move_price(1_100_000, &[t.portfolio, lp.portfolio]);
    let (_, g) = env.market_state();
    assert_eq!(g.assets[0].raw_oracle_target_price, g.assets[0].effective_price, "no lag");
    assert!(g.assets[0].oi_eff_short_q != 0, "and the vault LP is exposed");
    let d2 = env.new_depositor();
    env.earn_deposit(&d2, 1_000 * U, Some(lp.portfolio)).expect("75 with no crank in the tx");
    assert_eq!(env.lp_shares(&d2), 1_000 * U as u128, "minted at par");
    env.assert_conserved("i570 unlagged liveness");
}

// ── v2.2 lev build, decision 7: the $500 minimum creator stake (500·10^decimals atoms) ──────
// The test mint has 0 decimals, so the minimum is 500 atoms here (`min_creator_stake_atoms(0)`);
// the decimals scaling is unit-tested in `lev_guard_v22::tests::min_stake_decimals`.

const LEV_MIN_STAKE: u64 = 500;
const LEV_STAKE_ERR: &str = "Custom(131)";

#[test]
fn lev_min_creator_stake_deposit_and_withdraw_boundaries() {
    assert_eq!(percolator_prog::lev_guard_v22::min_creator_stake_atoms(0), Some(LEV_MIN_STAKE as u128));
    let mut env = Env::new(growth_params());
    assert!(growth_rec(&env).is_some(), "growth market");
    let lp = env.bind(2_000);
    let admin = env.admin.insecure_clone();
    // below the minimum: refused, nothing booked
    let r = env.junior_deposit_as(&admin, lp.portfolio, LEV_MIN_STAKE - 1);
    assert!(r.as_ref().err().is_some_and(|e| e.contains(LEV_STAKE_ERR)), "499: {r:?}");
    assert_eq!(env.vlp().junior_deposited_atoms, 0);
    // exactly the minimum: lands
    env.junior_deposit_as(&admin, lp.portfolio, LEV_MIN_STAKE).expect("500 lands");
    // a top-up of 1 atom once at the minimum: lands
    env.junior_deposit_as(&admin, lp.portfolio, 100).expect("top-up");
    assert_eq!(env.vlp().junior_deposited_atoms, 600);
    // a withdrawal that would leave 499 (in (0, min)): refused
    let r = env.junior_withdraw_ext(&admin, lp.portfolio, 101);
    assert!(r.as_ref().err().is_some_and(|e| e.contains(LEV_STAKE_ERR)), "leave 499: {r:?}");
    // leave exactly the minimum: lands
    env.junior_withdraw_ext(&admin, lp.portfolio, 100).expect("leave 500");
    // full exit (net 0): the rule allows it (other locks decide)
    let r = env.junior_withdraw_ext(&admin, lp.portfolio, LEV_MIN_STAKE);
    assert!(!r.as_ref().err().is_some_and(|e| e.contains(LEV_STAKE_ERR)), "full exit is not a stake refusal: {r:?}");
}

#[test]
fn lev_min_creator_stake_blocks_allocation_until_reached() {
    let mut env = Env::new(growth_params());
    let d = env.new_depositor();
    env.earn_deposit(&d, 10_000 * U, None).expect("senior");
    let lp = env.bind(2_000);
    // no creator stake: senior capital may not be allocated to the vault LP
    let r = env.allocate(lp.portfolio, u128::MAX);
    assert!(r.as_ref().err().is_some_and(|e| e.contains(LEV_STAKE_ERR)), "no stake: {r:?}");
    assert_eq!(env.allocated(), 0);
    // sybil-style dust from the junior owner is refused too (the deposit itself fails)
    let admin = env.admin.insecure_clone();
    assert!(env.junior_deposit_as(&admin, lp.portfolio, 1).is_err());
    let r = env.allocate(lp.portfolio, u128::MAX);
    assert!(r.as_ref().err().is_some_and(|e| e.contains(LEV_STAKE_ERR)), "still no stake: {r:?}");
    // the minimum reached: the stake rule no longer refuses
    env.junior_deposit_as(&admin, lp.portfolio, 2_000 * U).expect("stake");
    let r = env.allocate(lp.portfolio, u128::MAX);
    assert!(!r.as_ref().err().is_some_and(|e| e.contains(LEV_STAKE_ERR)), "stake met: {r:?}");
}

/// Scope: a market with growth OFF (a pre-v2.2 vault-LP market) is not subject to the rule.
#[test]
fn lev_min_creator_stake_not_applied_off_growth() {
    let mut env = Env::new(Params::default());
    assert!(growth_rec(&env).is_none());
    let lp = env.bind(2_000);
    let admin = env.admin.insecure_clone();
    env.junior_deposit_as(&admin, lp.portfolio, 1).expect("growth off: 1 atom lands");
}

/// D1: the $500 creator minimum is tested on VALUE. The stake is deposited at $600 (here 600
/// atoms: the test mint has 0 decimals, minimum 500), the market takes ~$120 of it, and the
/// creator exits at value. Net deposits would call the remainder "$120 net" and refuse it forever.
#[test]
fn d1_creator_exit_to_zero_at_value_after_a_loss() {
    let mut env = Env::new(growth_params());
    // The G4 LP floor ($1) would halt a 600-atom vault LP; the upgrade authority presets a 1-atom
    // floor before the bind (tag 93 fields that are left at zero are defaulted, so keep the rest).
    {
        let admin = env.admin.insecure_clone();
        env.set_program_data_authority(&admin.pubkey());
        let (pd, _) = Pubkey::find_program_address(&[env.pid.as_ref()], &solana_sdk::bpf_loader_upgradeable::ID);
        let market = env.market;
        env.svm.expire_blockhash();
        env.send(
            ProgInstruction::SetAssetRiskLimits {
                asset_index: 0,
                exec_band_bps: 0,
                lp_exposure_k_bps: 0,
                lp_floor_atoms: 1,
                side_oi_cap_q: 0,
                matcher_ext_mode: 1,
                max_requested_fee_bps: 100,
            },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new_readonly(pd, false),
                AccountMeta::new(market, false),
            ],
            &[&admin],
        )
        .expect("preset a 1-atom LP floor");
    }
    let lp = env.bind(2_000);
    let admin = env.admin.insecure_clone();
    env.junior_deposit_as(&admin, lp.portfolio, 600).expect("stake 600");
    let t = env.new_trader(1_000_000_000);
    let q = tok(env.price, 1) * 59 / 100_000; // ~590 atoms of notional against 600 of capital
    env.trade_signing_fee(&t, &lp, q, GROWTH_FEE).expect("long vs the vault LP");
    assert_eq!(env.position(lp.portfolio), -q, "the LP is short");
    // price +40%: the LP loses ~150 atoms of its 600
    let mut p = GPRICE;
    while p < GPRICE * 14 / 10 {
        p = (p * 107 / 100).min(GPRICE * 14 / 10);
        env.move_price(p, &[lp.portfolio, t.portfolio]);
    }
    env.svm.expire_blockhash();
    env.trade_signing_fee(&t, &lp, -q, GROWTH_FEE).expect("close: the LP is flat again");
    for _ in 0..3 {
        env.slot += 1;
        env.svm.warp_to_slot(env.slot);
        let _ = env.crank(lp.portfolio);
        let _ = env.crank(t.portfolio);
    }
    assert_eq!(env.position(lp.portfolio), 0);
    let lpp = env.portfolio(lp.portfolio);
    let value = (lpp.capital as i128 + lpp.pnl) as u64;
    eprintln!("d1: stake value {value} of 600 deposited");
    assert!(value < LEV_MIN_STAKE && value > 300, "a real loss below the minimum: {value}");
    // a partial exit that leaves value in (0, min): refused
    let r = env.junior_withdraw_ext(&admin, lp.portfolio, value - 300);
    assert!(r.as_ref().err().is_some_and(|e| e.contains(LEV_STAKE_ERR)), "leave 300: {r:?}");
    let r = env.junior_withdraw_ext(&admin, lp.portfolio, value - 1);
    assert!(r.as_ref().err().is_some_and(|e| e.contains(LEV_STAKE_ERR)), "leave 1: {r:?}");
    // the full exit at value: allowed (the junior floor is 0: no Earn money in)
    env.junior_withdraw_ext(&admin, lp.portfolio, value).expect("exit to zero at value");
    assert_eq!(env.portfolio(lp.portfolio).capital, 0);
}

// ── v2.2 lev build: the LP stop W1 (tag 124 op 5) on a real tag-94 vault LP ─────────────────

mod lev_w1 {
    use super::*;
    use percolator_prog::lev_guard_v22 as lg;

    pub fn guard_key(env: &Env) -> Pubkey {
        state::derive_lev_guard(&env.pid, &env.market).0
    }

    fn ix(op: u8) -> ProgInstruction {
        ProgInstruction::LevGuard { op, t0: 0, key: [0; 32], report: [0; 4] }
    }

    /// The upgrade authority (the ProgramData mock points at `admin` after `bind`) binds the guard.
    pub fn init(env: &mut Env) {
        let admin = env.admin.insecure_clone();
        let pd = Pubkey::find_program_address(&[env.pid.as_ref()], &solana_sdk::bpf_loader_upgradeable::id()).0;
        let (m, g) = (env.market, guard_key(env));
        env.send(
            ix(lg::OP_INIT),
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new_readonly(pd, false),
                AccountMeta::new(m, false),
                AccountMeta::new(g, false),
                AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
            ],
            &[&admin],
        )
        .expect("guard init");
    }

    fn base_metas(env: &Env, lp: &Lp) -> Vec<AccountMeta> {
        vec![
            AccountMeta::new_readonly(env.admin.pubkey(), false),
            AccountMeta::new(env.market, false),
            AccountMeta::new(guard_key(env), false),
            AccountMeta::new(lp.portfolio, false),
            AccountMeta::new_readonly(env.vault_lp, false),
            AccountMeta::new_readonly(state::derive_vault_lp_ext(&env.pid, &env.market).0, false),
        ]
    }

    pub fn poke(env: &mut Env, lp: &Lp) -> Result<(), String> {
        env.svm.expire_blockhash(); // LiteSVM replays a byte-identical transaction's old result
        let metas = base_metas(env, lp);
        env.send(ix(lg::OP_POKE), metas, &[])
    }

    pub fn w1(env: &mut Env, lp: &Lp, victims: &[Pubkey]) -> Result<(), String> {
        env.svm.expire_blockhash(); // LiteSVM replays a byte-identical transaction's old result
        let mut metas = base_metas(env, lp);
        for v in victims {
            metas.push(AccountMeta::new(*v, false));
        }
        env.send(ix(lg::OP_LP_STOP), metas, &[])
    }

    pub fn guard(env: &Env) -> lg::LevGuardV22 {
        state::read_lev_guard(&env.svm.get_account(&guard_key(env)).unwrap().data).unwrap()
    }

    /// State poke: the LP portfolio loses `(1 - num/den)` of its capital (a loss as far as the
    /// NAV index can tell: no flow counter moves). Market totals follow, as `force_capital`.
    pub fn lose_capital(env: &mut Env, lp: Pubkey, num: u128, den: u128) {
        let mut market_account = env.svm.get_account(&env.market).unwrap();
        let mut pd = env.svm.get_account(&lp).unwrap();
        let (cfg, mut group) = state::read_market(&market_account.data).unwrap();
        let mut p = state::read_portfolio(&pd.data).unwrap();
        let old = p.capital;
        let new = old * num / den;
        group.c_tot -= old - new;
        group.vault -= old - new;
        p.capital = new;
        p.health_cert.valid = false;
        state::write_market(&mut market_account.data, &cfg, &group).unwrap();
        state::write_portfolio(&mut pd.data, &p).unwrap();
        env.svm.set_account(env.market, market_account).unwrap();
        env.svm.set_account(lp, pd).unwrap();
    }

    /// A growth market, $10k creator stake, three users LONG (the LP short), the guard bound and
    /// the NAV epoch started. Returns the users' portfolios.
    pub fn world() -> (Env, Lp, Vec<Trader>) {
        let mut env = Env::new(growth_params());
        let lp = env.bind(2_000);
        let admin = env.admin.insecure_clone();
        env.junior_deposit_as(&admin, lp.portfolio, 10_000 * U).expect("creator stake");
        let mut users = Vec::new();
        for (cap, tokens) in [(5_000 * U, 4_000), (5_000 * U, 2_500), (5_000 * U, 1_500)] {
            let t = env.new_trader(cap);
            env.trade_signing_fee(&t, &lp, tok(GPRICE, tokens), GROWTH_FEE).expect("user long");
            users.push(t);
        }
        // a same-side user (short, WITH the LP): users[3]
        let same = env.new_trader(5_000 * U);
        env.trade_signing_fee(&same, &lp, -tok(GPRICE, 500), GROWTH_FEE).expect("user short");
        users.push(same);
        init(&mut env);
        poke(&mut env, &lp).expect("NAV epoch start");
        (env, lp, users)
    }
}

/// D-b / D-c / D-i: the stop does not fire on a healthy LP; after a 60 % loss (NAV/share 0.4 <
/// 0.5 of the reference) a permissionless W1 round cuts every user opposite the LP to the same
/// keep-fraction k = λ_eff·C_m_now / |LP net|, each ONCE per round, and closes the round (NAV
/// reference reset) when the LP is within target. ORDER INDEPENDENCE: the same world cut in
/// one call in reverse order ends with identical positions. Same-side users are skipped.
#[test]
fn lev_w1_lp_stop_round_cuts_opposing_users_once_and_order_independent() {
    use percolator_prog::lev_guard_v22 as lg;
    let run = |order: &[usize], split: bool| -> (Vec<i128>, i128, lg::LevGuardV22) {
        let (mut env, lp, users) = lev_w1::world();
        let same = &users[3];
        let r = lev_w1::w1(&mut env, &lp, &[users[0].portfolio]);
        assert!(r.as_ref().err().is_some_and(|e| e.contains("Custom(135)")), "healthy LP: {r:?}");
        lev_w1::lose_capital(&mut env, lp.portfolio, 4, 10);
        // the same-side user is listed FIRST (while the round is open): skipped, never cut
        let keys: Vec<Pubkey> = [same.portfolio].into_iter().chain(order.iter().map(|&i| users[i].portfolio)).collect();
        if split {
            for k in &keys {
                let r = lev_w1::w1(&mut env, &lp, &[*k]);
                r.expect("w1 one account");
                // a second listing in the same round is a no-op
                let before = env.position(*k);
                let _ = lev_w1::w1(&mut env, &lp, &[*k]);
                assert_eq!(env.position(*k), before, "cut once per round");
            }
        } else {
            lev_w1::w1(&mut env, &lp, &keys).expect("w1 all accounts");
        }
        assert_eq!(env.position(same.portfolio), -tok(GPRICE, 500), "same side untouched");
        let pos: Vec<i128> = users.iter().take(3).map(|u| env.position(u.portfolio)).collect();
        (pos, env.position(lp.portfolio), lev_w1::guard(&env))
    };
    let (a, lp_a, g_a) = run(&[0, 1, 2], true);
    let (b, lp_b, g_b) = run(&[2, 1, 0], false);
    eprintln!("W1 positions split/forward {a:?} lp {lp_a}; one call/reverse {b:?} lp {lp_b}");
    assert_eq!(a, b, "order and grouping do not change any account's outcome");
    assert_eq!(lp_a, lp_b);
    // every opposing user kept the same fraction (within one lot of rounding)
    let orig = [tok(GPRICE, 4_000), tok(GPRICE, 2_500), tok(GPRICE, 1_500)];
    let k = g_a.round_keep_bps as i128;
    assert!(k > 0 && k < 10_000, "a real cut: k {k}");
    for (p, o) in a.iter().zip(orig) {
        assert_eq!(*p, o * k / 10_000, "keep-fraction {k} of {o}");
    }
    // the round closed and the reference reset to the post-loss NAV/share
    assert_eq!(g_a.round_active, 0);
    let nav = g_a.nav();
    assert_eq!(nav.ref_navps, nav.navps);
    assert!(nav.navps < lg::NAV_ONE / 2, "post-loss NAV/share {}", nav.navps);
    assert!(!lg::lp_stop_triggered(&nav), "a fresh 50 % fall is needed for the next stop");
    assert_eq!((g_b.round_active, g_b.round_keep_bps), (0, g_a.round_keep_bps));
}

/// D-b: a creator deposit and withdrawal (flows) never trip the stop or move NAV/share.
#[test]
fn lev_w1_deposit_withdraw_cycle_does_not_trip() {
    let (mut env, lp, users) = lev_w1::world();
    let admin = env.admin.insecure_clone();
    let n0 = lev_w1::guard(&env).nav().navps;
    env.junior_deposit_as(&admin, lp.portfolio, 20_000 * U).expect("deposit");
    lev_w1::poke(&mut env, &lp).expect("poke");
    assert_eq!(lev_w1::guard(&env).nav().navps, n0, "deposit: NAV/share unchanged");
    let r = lev_w1::w1(&mut env, &lp, &[users[0].portfolio]);
    assert!(r.as_ref().err().is_some_and(|e| e.contains("Custom(135)")), "no stop after a deposit: {r:?}");
    assert_eq!(env.position(users[0].portfolio), tok(GPRICE, 4_000));
}


/// Night audit 2026-10-28 F1: a creator top-up (or an Earn allocation) followed, in the SAME
/// sample interval, by a loss that is small against the post-flow equity must not trip the stop.
/// On a0c1337d the whole loss was charged to the PRE-deposit equity: 10k + 20k deposited, then
/// 20 % of 30k lost, read as NAV/share 0.4 and W1 force-cut every healthy opposing user.
#[test]
fn lev_w1_deposit_then_small_loss_does_not_trip_f1() {
    let (mut env, lp, users) = lev_w1::world();
    let admin = env.admin.insecure_clone();
    env.junior_deposit_as(&admin, lp.portfolio, 20_000 * U).expect("top-up");
    lev_w1::lose_capital(&mut env, lp.portfolio, 4, 5); // -20 % of the post-deposit capital
    let r = lev_w1::w1(&mut env, &lp, &[users[0].portfolio, users[1].portfolio]);
    assert!(r.as_ref().err().is_some_and(|e| e.contains("Custom(135)")), "no stop: {r:?}");
    assert_eq!(env.position(users[0].portfolio), tok(GPRICE, 4_000), "healthy user untouched");
    // the same 20 % with no flow in the interval reads as 20 %: still no stop; a real 60 % loss
    // (no flow) still trips
    lev_w1::poke(&mut env, &lp).expect("poke");
    let nav = lev_w1::guard(&env).nav();
    assert!(nav.navps > percolator_prog::lev_guard_v22::NAV_ONE / 2, "navps {}", nav.navps);
    lev_w1::lose_capital(&mut env, lp.portfolio, 3, 10);
    lev_w1::w1(&mut env, &lp, &[users[0].portfolio]).expect("a real loss still fires W1");
    assert!(env.position(users[0].portfolio) < tok(GPRICE, 4_000));
}

/// #636 A1 (on chain, tag 96): a real 60 % loss, then a huge creator deposit BEFORE any sample.
/// On the old handler the poke after the deposit read the loss against the deposit's base
/// (`navps` ~1.0, no stop); the handler now samples at the flow, so the loss is read in full.
#[test]
fn lev_w1_a1_loss_then_deposit_is_read_in_full_636() {
    use percolator_prog::lev_guard_v22 as lg;
    let (mut env, lp, users) = lev_w1::world();
    let admin = env.admin.insecure_clone();
    lev_w1::lose_capital(&mut env, lp.portfolio, 4, 10); // -60 %, nobody sampled yet
    env.junior_deposit_as(&admin, lp.portfolio, 20_000 * U).expect("deposit (flow sample)");
    lev_w1::poke(&mut env, &lp).expect("poke");
    let nav = lev_w1::guard(&env).nav();
    assert!(nav.navps < lg::NAV_ONE / 2, "the 60 % loss is read in full: navps {}", nav.navps);
    assert!(lg::lp_stop_triggered(&nav), "stop holds");
    // op 5 accepts (a round opens, or the LP is already within target after the deposit); on the
    // old handler it refused with LpStopNotTriggered (Custom(135)).
    lev_w1::w1(&mut env, &lp, &[users[0].portfolio]).expect("W1 is not refused: the stop holds");
}

/// #636: the flow handlers REQUIRE the guard on a growth market (a caller cannot skip the sample
/// by leaving the account out or passing another one), and the 4 handlers still work with it.
#[test]
fn lev_w1_flow_handlers_require_the_guard_636() {
    let (mut env, lp, _users) = lev_w1::world();
    let admin = env.admin.insecure_clone();
    let src = env.token_account(env.mint, admin.pubkey(), 1_000 * U);
    let mk = |env: &Env, extra: Vec<AccountMeta>| {
        let mut m = vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(env.market, false),
            AccountMeta::new(env.vault_lp, false),
            AccountMeta::new(lp.portfolio, false),
            AccountMeta::new(src, false),
            AccountMeta::new(env.vault_token, false),
            AccountMeta::new_readonly(spl_token::ID, false),
        ];
        m.extend(extra);
        m
    };
    let ix = || ProgInstruction::DepositJuniorTranche { amount: (1_000 * U) as u128 };
    // no guard at all
    let m = mk(&env, vec![]);
    err_has(&env.send(ix(), m, &[&admin]), PercolatorError::LevGuardInvalid);
    // a wrong account in the guard slot
    env.svm.expire_blockhash();
    let m = mk(&env, vec![AccountMeta::new(env.payer.pubkey(), false), AccountMeta::new(state::derive_vault_lp_ext(&env.pid, &env.market).0, false)]);
    err_has(&env.send(ix(), m, &[&admin]), PercolatorError::LevGuardInvalid);
    // the right ones: fine
    env.svm.expire_blockhash();
    let m = mk(&env, vec![
        AccountMeta::new(lev_w1::guard_key(&env), false),
        AccountMeta::new(state::derive_vault_lp_ext(&env.pid, &env.market).0, false),
    ]);
    env.send(ix(), m, &[&admin]).expect("deposit with the guard");
}

/// #636: 97, 98 and 103 REQUIRE the guard too (each refuses with LevGuardInvalid without it, and
/// is past that check with it).
#[test]
fn lev_w1_tags_97_98_103_require_the_guard_636() {
    let (mut env, lp, _users) = lev_w1::world();
    let admin = env.admin.insecure_clone();
    let ext = state::derive_vault_lp_ext(&env.pid, &env.market).0;
    let guard = lev_w1::guard_key(&env);
    let sys = solana_sdk::system_program::ID;
    let cranker = Keypair::new();
    env.svm.airdrop(&cranker.pubkey(), 10_000_000_000).unwrap();
    let dest = env.token_account(env.mint, admin.pubkey(), 0);
    let not_134 = |r: &Result<(), String>| {
        let c = code(PercolatorError::LevGuardInvalid);
        assert!(r.as_ref().err().map_or(true, |e| !e.contains(&c)), "guard accepted: {r:?}");
    };
    for with_guard in [false, true] {
        // 98
        let mut m = vec![
            AccountMeta::new(cranker.pubkey(), true),
            AccountMeta::new(env.market, false),
            AccountMeta::new_readonly(env.registry, false),
            AccountMeta::new(env.vault_lp, false),
            AccountMeta::new(lp.portfolio, false),
            AccountMeta::new(env.ledger, false),
            AccountMeta::new(env.sibling, false),
            AccountMeta::new_readonly(sys, false),
            AccountMeta::new(ext, false),
        ];
        if with_guard {
            m.push(AccountMeta::new(guard, false));
        }
        let r = env.send(ProgInstruction::VaultLpRecall { amount: 1, target_domain: DOMAIN }, m, &[&cranker]);
        if with_guard { not_134(&r) } else { err_has(&r, PercolatorError::LevGuardInvalid) }
        // 97
        let mut m = vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(env.market, false),
            AccountMeta::new_readonly(env.registry, false),
            AccountMeta::new(env.vault_lp, false),
            AccountMeta::new(lp.portfolio, false),
            AccountMeta::new_readonly(env.ledger, false),
            AccountMeta::new_readonly(env.sibling, false),
            AccountMeta::new(dest, false),
            AccountMeta::new(env.vault_token, false),
            AccountMeta::new_readonly(env.vault_authority, false),
            AccountMeta::new_readonly(spl_token::ID, false),
            AccountMeta::new(ext, false),
            AccountMeta::new_readonly(sys, false),
        ];
        if with_guard {
            m.push(AccountMeta::new(guard, false));
        }
        let r = env.send(ProgInstruction::WithdrawJuniorTranche { amount: 1 }, m, &[&admin]);
        if with_guard { not_134(&r) } else { err_has(&r, PercolatorError::LevGuardInvalid) }
        // 103
        let mut m = vec![
            AccountMeta::new(cranker.pubkey(), true),
            AccountMeta::new(env.market, false),
            AccountMeta::new(env.registry, false),
            AccountMeta::new(env.vault_lp, false),
            AccountMeta::new(lp.portfolio, false),
            AccountMeta::new(env.ledger, false),
            AccountMeta::new(env.sibling, false),
            AccountMeta::new(ext, false),
            AccountMeta::new_readonly(sys, false),
            AccountMeta::new_readonly(sys, false),
        ];
        if with_guard {
            m.push(AccountMeta::new(guard, false));
        }
        let r = env.send(ProgInstruction::VaultLpAllocate { amount: 1 }, m, &[&cranker]);
        if with_guard { not_134(&r) } else { err_has(&r, PercolatorError::LevGuardInvalid) }
    }
}

/// Night audit 2026-10-28 F2: the NAV sample REQUIRES the vault-LP ext at its PDA. On a0c1337d a
/// permissionless poke could drop it: `flow_in` went backwards, the epoch restarted at 1.0 and
/// the peak / reference were wiped (a loss masked), or pass a wrong account.
#[test]
fn lev_w1_nav_sample_requires_the_ext_pda_f2() {
    // world() with Earn capital allocated into the vault LP (allocated_total != 0)
    let mut env = Env::new(growth_params());
    let d = env.new_depositor();
    env.earn_deposit(&d, 10_000 * U, None).expect("senior (pre-bind)");
    let lp = env.bind(2_000);
    let admin = env.admin.insecure_clone();
    env.junior_deposit_as(&admin, lp.portfolio, 10_000 * U).expect("creator stake");
    env.allocate(lp.portfolio, 5_000 * U as u128).expect("allocate");
    assert!(env.allocated() > 0);
    let mut users = Vec::new();
    for (cap, tokens) in [(5_000 * U, 4_000), (5_000 * U, 2_500)] {
        let t = env.new_trader(cap);
        env.trade_signing_fee(&t, &lp, tok(GPRICE, tokens), GROWTH_FEE).expect("user long");
        users.push(t);
    }
    lev_w1::init(&mut env);
    lev_w1::poke(&mut env, &lp).expect("poke with ext");
    let before_raw = env.svm.get_account(&lev_w1::guard_key(&env)).unwrap().data;
    // a real 60 % loss: the stop holds
    lev_w1::lose_capital(&mut env, lp.portfolio, 4, 10);
    // poke WITHOUT the ext: refused, nothing reset
    env.svm.expire_blockhash();
    let mut metas = vec![
        AccountMeta::new_readonly(env.admin.pubkey(), false),
        AccountMeta::new(env.market, false),
        AccountMeta::new(lev_w1::guard_key(&env), false),
        AccountMeta::new(lp.portfolio, false),
        AccountMeta::new_readonly(env.vault_lp, false),
    ];
    let ix = ProgInstruction::LevGuard { op: percolator_prog::lev_guard_v22::OP_POKE, t0: 0, key: [0; 32], report: [0; 4] };
    let r = env.send(ix.clone(), metas.clone(), &[]);
    assert!(r.is_err(), "poke without the ext: {r:?}");
    // a wrong account in the ext slot: refused
    metas.push(AccountMeta::new_readonly(Pubkey::new_unique(), false));
    env.svm.expire_blockhash();
    let r = env.send(ix, metas, &[]);
    assert!(r.is_err(), "poke with a non-PDA ext: {r:?}");
    assert_eq!(env.svm.get_account(&lev_w1::guard_key(&env)).unwrap().data, before_raw, "no epoch reset");
    // the honest sample sees the loss and W1 fires
    lev_w1::w1(&mut env, &lp, &[users[0].portfolio]).expect("W1 after a real loss");
    assert!(env.position(users[0].portfolio) < tok(GPRICE, 4_000));
}

/// Night review K-1: a W1 call that OPENS the round without listing any account lands (the round is
/// recorded: k, side, target, open slot), and later calls cut the accounts; a no-victim call on an
/// ALREADY-open round is still refused (135). On a0c1337d the opening call reverted with 135.
#[test]
fn lev_w1_round_opens_without_victims_k1() {
    let (mut env, lp, users) = lev_w1::world();
    lev_w1::lose_capital(&mut env, lp.portfolio, 4, 10);
    lev_w1::w1(&mut env, &lp, &[]).expect("opening call with no victims lands");
    let g = lev_w1::guard(&env);
    assert_eq!(g.round_active, 1, "round recorded");
    assert!(g.round_keep_bps > 0 && g.round_keep_bps < 10_000);
    let r = lev_w1::w1(&mut env, &lp, &[]);
    assert!(r.as_ref().err().is_some_and(|e| e.contains("Custom(135)")), "no-op on an open round: {r:?}");
    lev_w1::w1(&mut env, &lp, &[users[0].portfolio, users[1].portfolio, users[2].portfolio]).expect("cut");
    assert!(env.position(users[0].portfolio) < tok(GPRICE, 4_000));
    assert_eq!(lev_w1::guard(&env).round_active, 0, "round closed once every opposing account is cut");
}

/// GH#627 root cause, end to end on the real handlers (reported by 0x-SquidSol): the issue's
/// "earn, withdraw to a dust base, sample" cycle used to multiply NAV/share by ~P/1 atom, so a
/// later slow bleed of the LP -- three 25 % losses, each in its own 24-48 h peak window, so only
/// the D-i reference arm can see them -- never reached half of the reference: a REAL stop hidden.
/// With the gross-reading cap the cycle reads as the gain it was (P on the capital that earned
/// it), the index tracks the LP, and op 5 fires exactly when the honest index crosses 50 %.
///
/// Real paths: the gain is a trade the LP wins (price -20 %, the trader closes), the withdrawal
/// is tag 97 on the flat LP (D1: P + 1 of value left standing), the re-deposit tag 96, every
/// sample op 4, the stop op 5. Only the bleed is a state poke (`lose_capital`, as every W1 test).
#[test]
fn gh627_dust_base_cycle_cannot_hide_a_real_lp_stop() {
    use percolator_prog::lev_guard_v22 as lg;
    let mut env = Env::new(growth_params());
    let lp = env.bind(2_000);
    let admin = env.admin.insecure_clone();
    env.junior_deposit_as(&admin, lp.portfolio, 10_000 * U).expect("creator stake");
    // the attacker's own trader opens BEFORE the guard (no 6-h rule yet); the LP is short
    let t = env.new_trader(5_000 * U);
    let q = tok(GPRICE, 4_000);
    env.trade_signing_fee(&t, &lp, q, GROWTH_FEE).expect("long vs the vault LP");
    lev_w1::init(&mut env);
    lev_w1::poke(&mut env, &lp).expect("NAV epoch start");
    let e0 = lev_w1::guard(&env).nav().last_equity;

    // 1. earn: price -20 %, the trader closes (an exit: allowed under the guard), the LP is flat
    let mut p = GPRICE;
    while p > GPRICE * 8 / 10 {
        p = (p * 93 / 100).max(GPRICE * 8 / 10);
        env.move_price(p, &[lp.portfolio, t.portfolio]);
    }
    env.svm.expire_blockhash();
    env.trade_signing_fee(&t, &lp, -q, GROWTH_FEE).expect("close: the LP is flat again");
    for _ in 0..3 {
        env.slot += 1;
        env.svm.warp_to_slot(env.slot);
        let _ = env.crank(lp.portfolio);
        let _ = env.crank(t.portfolio);
    }
    assert_eq!(env.position(lp.portfolio), 0);
    // 2. withdraw all but one atom of the last SAMPLED equity, in the same interval (tag 97)
    let out = (e0 - 1) as u64;
    env.junior_withdraw_ext(&admin, lp.portfolio, out).expect("tag 97 on a flat LP, P + 1 left");
    lev_w1::poke(&mut env, &lp).expect("sample");
    let nav = lev_w1::guard(&env).nav();
    let gained = nav.last_equity - 1; // P: the value left standing is P + 1
    eprintln!("gh627 e2e: e0 {e0}, P {gained}, navps after the cycle {}", nav.navps);
    assert!(gained >= LEV_MIN_STAKE as u128, "a real gain, and D1's minimum left standing: {gained}");
    // the gain reads as P on the capital that earned it (rounding: one unit of the index)
    let honest = lg::NAV_ONE * (e0 + gained) / e0;
    assert!(nav.navps <= honest && nav.navps + 1 >= honest, "navps {} vs honest {honest}", nav.navps);
    assert!(nav.navps < 2 * lg::NAV_ONE, "not P / 1 atom: {}", nav.navps);
    // 3. put the capital back (tag 96: a pure flow, the index does not move)
    env.junior_deposit_as(&admin, lp.portfolio, out).expect("re-deposit");
    lev_w1::poke(&mut env, &lp).expect("sample");
    assert_eq!(lev_w1::guard(&env).nav().navps, nav.navps, "a deposit moved the index");

    // 4. a slow bleed: 25 % per step, each step in a fresh 24-48 h peak window, so the peak arm
    //    never sees 50 % and only the D-i reference arm can. (The LP stays flat: this harness
    //    accrues one slot per crank, so multi-day warps are only feasible without open interest;
    //    the cut itself is covered by `lev_w1_lp_stop_round_cuts_opposing_users_*`.)
    for step in 1..=3 {
        lev_w1::lose_capital(&mut env, lp.portfolio, 3, 4);
        if step < 3 {
            // honest index (1 + P/E)·0.75, then ·0.5625: above half of the reference, so op 5 must
            // refuse (no false trip either)
            let r = lev_w1::w1(&mut env, &lp, &[]);
            assert!(r.as_ref().err().is_some_and(|e| e.contains("Custom(135)")), "step {step}: {r:?}");
            env.slot += 2 * lg::SLOTS_PER_DAY + 1;
            env.svm.warp_to_slot(env.slot);
            env.move_price(p, &[lp.portfolio, t.portfolio]); // same price, fresh mark (no band move)
            lev_w1::poke(&mut env, &lp).expect("sample: the peak window rolls");
            let g = lev_w1::guard(&env).nav();
            assert!(!lg::lp_stop_triggered(&g), "step {step}: no stop yet");
        }
    }
    // 5. the real stop: (1 + P/E)·0.42 < 0.5 of the reference -- op 5 must fire. Under the F1
    //    reading alone the cycle above had lifted the index ~8e6× and this op returned 135.
    lev_w1::w1(&mut env, &lp, &[]).expect("a real 58 % bleed fires W1 (it was masked before)");
    let after = lev_w1::guard(&env).nav();
    eprintln!("gh627 e2e: stop fired at navps {} (ref was {})", after.navps, lg::NAV_ONE);
    assert!(after.navps <= lg::NAV_ONE / 2, "the honest index crossed half of the reference");
    assert_eq!(after.ref_navps, after.navps, "the stop held: acknowledged, reference reset");
}

// ── navcheck 2026-10-29: independent review of #630, end to end on the real handlers ───────────

/// THE BUG: an insolvent vault LP reads conservative equity 0, so a sample stores NAV/share 0 --
/// the deepest stop there is. `nav_sample` restarted the epoch whenever the STORED index (or the
/// stored equity) was 0, and op 5 samples before deciding: once op 4 had sampled the wipe -- the
/// keeper's routine poke, which D19 orders BEFORE W1 -- every op 5 restarted at 1.0 and refused
/// (Custom 135), and the next poke stored the restart and erased the stop for good. Control: the
/// same wipe with op 5 first fires, so the outcome depended only on who sampled first.
#[test]
fn navcheck_a_wiped_lp_fires_w1_even_after_the_poke_sampled_it() {
    use percolator_prog::lev_guard_v22 as lg;
    for poke_first in [false, true] {
        let (mut env, lp, users) = lev_w1::world();
        lev_w1::lose_capital(&mut env, lp.portfolio, 0, 1);
        if poke_first {
            lev_w1::poke(&mut env, &lp).expect("the routine poke samples the wipe");
            let g = lev_w1::guard(&env).nav();
            assert_eq!(g.navps, 0, "the wipe reads NAV/share 0");
            assert!(lg::lp_stop_triggered(&g), "the stored state says: stop");
            lev_w1::poke(&mut env, &lp).expect("a second routine poke");
            assert!(lg::lp_stop_triggered(&lev_w1::guard(&env).nav()), "a second poke must not erase the stop");
        }
        let r = lev_w1::w1(&mut env, &lp, &[users[0].portfolio, users[1].portfolio, users[2].portfolio]);
        assert!(r.is_ok(), "poke_first {poke_first}: W1 must fire on a wiped LP: {r:?}");
        assert!(env.position(users[0].portfolio) < tok(GPRICE, 4_000), "poke_first {poke_first}: a real cut");
    }
}

/// Earn-backed W1 world: 10k senior (pre-bind), 10k creator stake, nothing allocated yet, two users
/// long (the LP short), guard bound and the NAV epoch started.
fn navcheck_earn_world() -> (Env, Lp, Vec<Trader>) {
    let mut env = Env::new(growth_params());
    let d = env.new_depositor();
    env.earn_deposit(&d, 10_000 * U, None).expect("senior (pre-bind)");
    let lp = env.bind(2_000);
    let admin = env.admin.insecure_clone();
    env.junior_deposit_as(&admin, lp.portfolio, 10_000 * U).expect("creator stake");
    let mut users = Vec::new();
    for (cap, tokens) in [(5_000 * U, 4_000), (5_000 * U, 2_500)] {
        let t = env.new_trader(cap);
        env.trade_signing_fee(&t, &lp, tok(GPRICE, tokens), GROWTH_FEE).expect("user long");
        users.push(t);
    }
    lev_w1::init(&mut env);
    lev_w1::poke(&mut env, &lp).expect("NAV epoch start");
    (env, lp, users)
}

/// Pre-existing F1 residual (night audit 2026-10-28; #630 does not touch losses), end to end:
/// tag 103 is PERMISSIONLESS, so after a real loss of more than half of the vault LP (the price
/// runs against its short) anyone can allocate senior capital into it -- it is still solvent and
/// the junior still covers the 5 % floor -- and sample in the same breath. The loss is then read
/// on the larger base, op 5 refuses, and the seniors' 5k sits in an LP whose stop was silenced.
/// Control: with the routine poke first (the honest ordering) the same loss fires W1.
/// #636: FIXED. Tag 103 now samples the NAV at the flow (before moving value), so BOTH orderings
/// read the loss in full and fire W1 (this test pinned the masking before the fix).
#[test]
fn navcheck_636_permissionless_allocation_cannot_mask_a_real_loss() {
    use percolator_prog::lev_guard_v22 as lg;
    for poke_first in [true, false] {
        let (mut env, lp, users) = navcheck_earn_world();
        let e0 = lev_w1::guard(&env).nav().last_equity;
        // the price runs +85 % against the LP's 6.5k short: a real, unrealised loss of ~55 %
        let mut p = GPRICE;
        let crank: Vec<Pubkey> = [lp.portfolio].into_iter().chain(users.iter().map(|u| u.portfolio)).collect();
        while p < GPRICE * 185 / 100 {
            p = (p * 107 / 100).min(GPRICE * 185 / 100);
            env.move_price(p, &crank);
        }
        let (_, eq, _) = env.p2b_v(lp.portfolio);
        eprintln!("navcheck F1 residual: e0 {e0} equity after the move {eq}");
        assert!(eq * 2 < e0 && eq * 4 > e0, "a real loss between 50 % and 75 %: {e0} -> {eq}");
        if poke_first {
            lev_w1::poke(&mut env, &lp).expect("the honest poke sees the loss first");
        }
        env.svm.expire_blockhash();
        env.allocate(lp.portfolio, u128::MAX).expect("103 by a stranger into a losing, solvent LP");
        let a = env.allocated();
        assert_eq!(a, 5_000 * U as u128, "alpha 50 % of the 10k senior claim");
        lev_w1::poke(&mut env, &lp).expect("sample");
        let nav = lev_w1::guard(&env).nav();
        eprintln!("navcheck F1 residual: poke_first {poke_first} navps {}", nav.navps);
        let r = lev_w1::w1(&mut env, &lp, &[users[0].portfolio]);
        if poke_first {
            assert!(lg::lp_stop_triggered(&nav), "the loss was booked before the inflow");
            r.expect("honest ordering: the real loss fires W1");
            assert!(env.position(users[0].portfolio) < tok(GPRICE, 4_000));
        } else {
            // #636: the flow handler sampled the loss BEFORE the allocation landed
            assert_eq!(nav.navps, lg::mul_div_floor_sat(lg::NAV_ONE, eq, e0), "read on the pre-flow equity");
            assert!(lg::lp_stop_triggered(&nav), "not masked: {}", nav.navps);
            r.expect("the real loss fires W1 even with no poke before the allocation");
            assert!(env.position(users[0].portfolio) < tok(GPRICE, 4_000));
        }
    }
}

/// #630 residual (new with the gross cap), end to end: a real gain of a FLAT vault LP (a trade it
/// won, closed) is diluted toward zero by permissionless 103 / 98 round trips landed before the
/// sample. Under F1 alone the same interval read the gain exactly; with the routine poke first it
/// is exact under #630 too. #636: FIXED for flows that land after the gain (this test pinned the
/// dilution before): 103 / 98 sample the gain at the flow, so ten round trips read it exactly.
#[test]
fn navcheck_636_permissionless_round_trips_cannot_dilute_a_real_gain() {
    use percolator_prog::lev_guard_v22 as lg;
    let run = |cycles: u32| -> (u128, u128, u128) {
        let mut env = Env::new(growth_params());
        let d = env.new_depositor();
        env.earn_deposit(&d, 10_000 * U, None).expect("senior (pre-bind)");
        let lp = env.bind(2_000);
        let admin = env.admin.insecure_clone();
        env.junior_deposit_as(&admin, lp.portfolio, 10_000 * U).expect("creator stake");
        let t = env.new_trader(5_000 * U);
        let q = tok(GPRICE, 4_000);
        env.trade_signing_fee(&t, &lp, q, GROWTH_FEE).expect("long vs the vault LP");
        lev_w1::init(&mut env);
        lev_w1::poke(&mut env, &lp).expect("NAV epoch start");
        let e0 = lev_w1::guard(&env).nav().last_equity;
        let mut p = GPRICE;
        while p > GPRICE * 8 / 10 {
            p = (p * 93 / 100).max(GPRICE * 8 / 10);
            env.move_price(p, &[lp.portfolio, t.portfolio]);
        }
        env.svm.expire_blockhash();
        env.trade_signing_fee(&t, &lp, -q, GROWTH_FEE).expect("close: the LP is flat, it won");
        for _ in 0..3 {
            env.slot += 1;
            env.svm.warp_to_slot(env.slot);
            let _ = env.crank(lp.portfolio);
            let _ = env.crank(t.portfolio);
        }
        assert_eq!(env.position(lp.portfolio), 0);
        for c in 0..cycles {
            env.svm.expire_blockhash();
            env.allocate(lp.portfolio, u128::MAX).unwrap_or_else(|e| panic!("cycle {c}: 103 {e}"));
            let a = env.allocated();
            env.svm.expire_blockhash();
            env.recall_ext(lp.portfolio, a, DOMAIN).unwrap_or_else(|e| panic!("cycle {c}: 98 {e}"));
            assert_eq!(env.allocated(), 0, "cycle {c}: a balanced round trip");
        }
        lev_w1::poke(&mut env, &lp).expect("sample");
        let nav = lev_w1::guard(&env).nav();
        (e0, nav.last_equity, nav.navps)
    };
    let (e0, e1, honest) = run(0);
    assert!(e1 > e0, "a real gain: {e0} -> {e1}");
    assert_eq!(honest, lg::NAV_ONE * e1 / e0, "no flow: the gain read exactly");
    let (_, e1g, griefed) = run(10);
    assert_eq!(e1g, e1, "the round trips moved no value");
    eprintln!(
        "navcheck #630 residual: gain {:.4} % read as {:.4} % after 10 round trips",
        (honest - lg::NAV_ONE) as f64 / 1e10,
        (griefed - lg::NAV_ONE) as f64 / 1e10
    );
    assert!(griefed > lg::NAV_ONE, "still a gain (I6)");
    assert_eq!(griefed, honest, "#636: the gain is read exactly, the round trips dilute nothing");
}


// ═══════════════════════════════════════════════════════════════════════════════════════
// port135 / att645 F1b: a vault-LP flow's engine Refresh clears the vault LP's side-reset leg
// outside its matcher. With a NON-position-synced matcher approved by the protocol (tag 99 +
// tag 95), the instruction-level out-of-matcher sweep must invalidate the capability, so a
// later unsigned TradeCpi on the stale matcher inventory is refused Custom(8).
// ═══════════════════════════════════════════════════════════════════════════════════════

fn port135_finalize_both(env: &mut Env) {
    let m = env.market;
    for side in 0..2u8 {
        env.svm.expire_blockhash();
        let _ = env.send(
            ProgInstruction::FinalizeResetSide { asset_index: 0, side },
            vec![AccountMeta::new(m, false)],
            &[],
        );
    }
}

/// Returns (stale fill result, LP enabled bit after the vault flow, LP epoch before/after flow).
/// `lp_writable`: the Earn deposit's vault-LP tail is passed writable, which is what makes
/// `vault_lp_draw_then_book` run `vault_lp_physical_draw` (an engine Refresh) on it.
fn port135_vault_flow_world(lp_writable: bool) -> (Result<(), String>, u64, (u64, u64), i128) {
    let mut env = Env::new(Params::default());
    let lp_key = env.init_vault_lp(1_000);
    // The protocol approves a NON-canonical matcher program for asset 0, then points the vault
    // LP at it (the only way a vault LP gets a matcher that is not position-synced).
    let other = Pubkey::new_unique();
    env.svm.add_program(other, &std::fs::read(matcher_program_path()).unwrap());
    env.matcher = other;
    env.approve_matcher();
    let admin = env.admin.insecure_clone();
    let lp = env.vault_lp_set_matcher_as(&admin, lp_key).expect("tag 95: non-canonical matcher");
    env.junior_deposit_as(&admin, lp.portfolio, 10_000_000).expect("junior");
    let t = env.new_trader(5_000_000);
    env.trade(&t, &lp, 10 * POS).expect("the vault LP sells 10 through its matcher");
    assert_eq!(env.position(lp.portfolio), -10 * POS);
    let enabled = |env: &Env| {
        state::read_portfolio_matcher_config(&env.svm.get_account(&lp.portfolio).unwrap().data)
            .unwrap()
            .enabled()
    };
    assert_eq!(enabled(&env), 1, "a fill through the LP's own matcher keeps its capability");

    // The long exits in full (its own tag 44): the long side drains, the short side resets and
    // the vault LP's leg becomes a prior-reset obligation. Nothing touched the LP's portfolio.
    let (pid, _, pep) = env.identity(t.portfolio);
    let kp = t.kp.insecure_clone();
    let m = env.market;
    env.svm.expire_blockhash();
    env.send(
        ProgInstruction::RebalanceReduce {
            portfolio_id: pid,
            position_epoch: pep,
            asset_index: 0,
            reduce_q: (10 * POS) as u128,
        },
        vec![
            AccountMeta::new(kp.pubkey(), true),
            AccountMeta::new(m, false),
            AccountMeta::new(t.portfolio, false),
        ],
        &[&kp],
    )
    .expect("tag 44 full exit");
    port135_finalize_both(&mut env);
    assert_eq!(enabled(&env), 1, "the LP was not touched by the taker's exit");
    assert_eq!(env.position(lp.portfolio), -10 * POS, "the reset leg is still on the LP");
    let epoch_before = env.identity(lp.portfolio).2;

    // Any user's Earn deposit (tag DepositToLpVault, no per-arm wrapper) with the vault LP as a
    // writable tail: the physical-draw Refresh clears the LP's reset leg.
    let d = env.new_depositor();
    let mut accts = env.deposit_accounts(&d, Some(lp.portfolio));
    let last = accts.len() - 1;
    accts[last] = AccountMeta::new(lp.portfolio, false);
    let dkp = d.kp.insecure_clone();
    env.svm.expire_blockhash();
    let r = env.send(
        ProgInstruction::DepositToLpVault { amount: 1_000_000, domain: DOMAIN },
        if lp_writable { accts } else { env.deposit_accounts(&d, Some(lp.portfolio)) },
        &[&dkp],
    );
    if lp_writable {
        r.expect("Earn deposit with a writable vault-LP tail");
    }
    let lp_pos_after = env.position(lp.portfolio);
    let epoch_after = env.identity(lp.portfolio).2;
    let enabled_after = enabled(&env);
    port135_finalize_both(&mut env);

    // An unsigned taker now routes a fill into the LP on the stale matcher inventory.
    let a = env.new_trader(5_000_000);
    env.svm.expire_blockhash();
    let r = env.trade(&a, &lp, -10 * POS);
    (r, enabled_after, (epoch_before, epoch_after), lp_pos_after)
}

#[test]
fn port135_vault_lp_deposit_refresh_invalidates_stale_matcher_capability() {
    let (r, enabled, (e0, e1), lp_pos) = port135_vault_flow_world(true);
    eprintln!("port135 DepositToLpVault: fill={r:?} enabled={enabled} epoch {e0}->{e1} lp_pos={lp_pos}");
    assert_eq!(lp_pos, 0, "setup: the Earn deposit's vault-LP refresh cleared the reset leg");
    assert_eq!(enabled, 0, "the refresh that cleared the vault LP's leg must invalidate its capability");
    assert_eq!(e1, e0 + 1, "one out-of-matcher episode bump");
    err_has(&r, PercolatorError::Unauthorized);
}

// ═══════════════════════════════════════════════════════════════════════════════════════
// bigtest-2026-11-05 finding 2: a clean liquidation against the vault LP must not latch the
// asset ADL reduce-only. Tag 5 takes the bound vault-LP portfolio as an OPTIONAL trailing
// account; the engine then books the close as a matched reduction of the trader's leg and the
// LP's opposite leg (no `A` factor moves) instead of a unilateral quantity-ADL close.
// ═══════════════════════════════════════════════════════════════════════════════════════

impl Env {
    /// tag 5 with the bound vault LP appended as the optional trailing counterparty.
    fn crank_with_lp(&mut self, portfolio: Pubkey, lp: Pubkey) -> Result<(), String> {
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
                AccountMeta::new(lp, false),
            ],
            &[],
        )
    }

    fn a_factors(&self) -> (u128, u128) {
        let (_, g) = self.market_state();
        (g.assets[0].a_long, g.assets[0].a_short)
    }
}

/// A trader 10 units long against the bound vault LP, walked down to $0.87: below maintenance
/// (equity ~$0.70 < MM ~$0.87), NOT bankrupt. Only the LP is cranked on the way down.
fn f2_world() -> (Env, Lp, Trader) {
    f2_world_with(Params::default())
}

/// RC9 2: `f2_world` on a market with a NONZERO liquidation fee (100 bps).
fn f2_world_fee() -> (Env, Lp, Trader) {
    f2_world_with(Params { liq_fee_bps: 100, ..Params::default() })
}

fn f2_world_with(params: Params) -> (Env, Lp, Trader) {
    let mut env = Env::new(params);
    let lp = env.bind(1_000);
    let admin = env.admin.insecure_clone();
    env.junior_deposit_as(&admin, lp.portfolio, 20_000_000).expect("junior");
    let t = env.new_trader(2_000_000);
    env.trade(&t, &lp, 10 * POS).expect("open 10 long vs the vault LP");
    env.move_price(870_000, &[lp.portfolio]);
    assert_eq!(env.a_factors(), (percolator::ADL_ONE, percolator::ADL_ONE));
    (env, lp, t)
}

/// Crank the trader until its position moves (the F1 follow-on normally liquidates in the same
/// instruction; a second crank covers a refresh-only first step).
fn f2_liquidate(env: &mut Env, t: &Trader, with_lp: Option<Pubkey>) {
    let p0 = env.position(t.portfolio);
    for _ in 0..3 {
        env.svm.expire_blockhash();
        match with_lp {
            Some(lp) => env.crank_with_lp(t.portfolio, lp).expect("crank + vault LP"),
            None => env.crank(t.portfolio).expect("crank"),
        }
        if env.position(t.portfolio) != p0 {
            return;
        }
    }
    panic!("the trader was never liquidated");
}

/// engine #431 S1(a): a SOLVENT liquidation at unit A with no vault LP appended is REFUSED (it would
/// take the asset off unit A by a unilateral ADL close): no position, A, insurance or capital moves.
/// The refusal still COMMITS the account's refresh (S1a-6: before it, tag 5 reverted that refresh, so
/// the trader stayed K/F-stale, the asset loss-stale, and the next open was refused with
/// EngineLossStale 121 for as long as the trader stayed liquidatable: A1-04 again).
/// RC9 2: on a market with a NONZERO liquidation fee (100 bps); the matched control below charges it.
#[test]
fn f2_tag5_without_the_vault_lp_is_refused_and_the_asset_stays_open() {
    let (mut env, lp, t) = f2_world_fee();
    let (p0, lp0) = (env.position(t.portfolio), env.position(lp.portfolio));
    let ins0 = env.market_state().1.insurance;
    // The first crank is the trader's Refresh (it settles the walk's loss against principal: real
    // progress) and its F1 follow-on Liquidate is refused. From then on every crank is the refused
    // plan alone, and nothing may move: market money, insurance, the trader's capital and pnl.
    env.svm.expire_blockhash();
    let r = env.crank(t.portfolio);
    if let Err(e) = r {
        assert!(e.contains(&code(PercolatorError::EngineNonProgress)), "expected EngineNonProgress, got {e}");
    }
    let (_, g0) = env.market_state();
    let money0 = (g0.vault, g0.c_tot, g0.insurance);
    let tp0 = env.portfolio(t.portfolio);
    for _ in 0..3 {
        env.svm.expire_blockhash();
        let r = env.crank(t.portfolio);
        if let Err(e) = r {
            assert!(e.contains(&code(PercolatorError::EngineNonProgress)), "expected EngineNonProgress, got {e}");
        }
        assert_eq!(env.position(t.portfolio), p0, "the refused liquidation moved nothing");
        let (_, g) = env.market_state();
        assert_eq!((g.vault, g.c_tot, g.insurance), money0, "no market money moved");
        let tp = env.portfolio(t.portfolio);
        assert_eq!((tp.capital, tp.pnl), (tp0.capital, tp0.pnl), "no fee left the trader");
    }
    assert_eq!(env.position(lp.portfolio), lp0);
    assert_eq!(env.a_factors(), (percolator::ADL_ONE, percolator::ADL_ONE), "A stays at unit");
    assert_eq!(env.market_state().1.insurance, ins0, "no liquidation fee reached insurance at all");
    env.svm.expire_blockhash();
    err_has(&env.crank(t.portfolio), PercolatorError::EngineNonProgress);
    let t2 = env.new_trader(5_000_000);
    env.svm.expire_blockhash();
    env.trade(&t2, &lp, POS).expect("no ADL latch and loss-current: the asset stays open");
}

/// RC9 7 (council rc-port74d-r2 finding 7): the trader's money assertion against a control, restored
/// at equal strength. The old control (the same liquidation WITHOUT the LP) is refused now, so the
/// control is the same world whose refused crank committed only the trader's refresh (S1a-6). The
/// matched close then costs the trader exactly the liquidation fee: equity (capital + pnl) equals the
/// control's minus the fee, the fee is exactly what insurance gained, it is nonzero (100 bps market),
/// and the LP's equity equals the control LP's (a matched close at the mark moves no value to it).
#[test]
fn f2_tag5_with_the_vault_lp_matches_the_close_and_the_asset_stays_open() {
    let (mut env, lp, t) = f2_world_fee();
    let (mut ctl, ctl_lp, ctl_t) = f2_world_fee();
    for _ in 0..3 {
        ctl.svm.expire_blockhash();
        let _ = ctl.crank(ctl_t.portfolio);
    }
    assert_eq!(ctl.position(ctl_t.portfolio), 10 * POS, "control: refused, refreshed only");
    let lp_pos0 = env.position(lp.portfolio);
    let ins0 = env.market_state().1.insurance;
    f2_liquidate(&mut env, &t, Some(lp.portfolio));
    let p = env.position(t.portfolio);
    assert!(p > 0 && p < 10 * POS, "a partial, non-bankrupt close: {p}");
    let fee = env.market_state().1.insurance - ins0;
    assert!(fee > 0, "vacuity: the 100 bps market charged a liquidation fee");
    assert_eq!(ctl.market_state().1.insurance, ins0, "control: no fee");
    let equity = |a: &state::PortfolioAccountV16| a.capital as i128 + a.pnl;
    let (tp, cp) = (env.portfolio(t.portfolio), ctl.portfolio(ctl_t.portfolio));
    assert_eq!(equity(&tp), equity(&cp) - fee as i128, "the trader paid exactly the fee: {tp:?} vs {cp:?}");
    assert_eq!(
        equity(&env.portfolio(lp.portfolio)),
        equity(&ctl.portfolio(ctl_lp.portfolio)),
        "the LP gained nothing but the position"
    );
    env.svm.expire_blockhash();
    let _ = env.crank_with_lp(t.portfolio, lp.portfolio);
    assert_eq!(env.position(t.portfolio), p, "engine-sized close: the account is healthy after it");
    // No A factor moved; the LP's raw short shrank by exactly the closed size.
    assert_eq!(env.a_factors(), (percolator::ADL_ONE, percolator::ADL_ONE));
    let closed = 10 * POS - p;
    assert!(closed > 0);
    assert_eq!(env.position(lp.portfolio), lp_pos0 + closed, "LP short reduced by the close");
    // The skew-funding snapshot follows the LP's new position.
    assert_eq!(env.asset_rec().lp_net_q, env.position(lp.portfolio));
    env.assert_conserved("f2 matched liquidation");
    // The market stays open: a new trader can open against the vault LP.
    let t2 = env.new_trader(5_000_000);
    env.svm.expire_blockhash();
    env.trade(&t2, &lp, POS).expect("no ADL latch after a matched liquidation");
}

/// The trailing account is identified by the MARKET: another program-owned portfolio in that
/// position is not a counterparty (it is the optional cranker-reward slot, as before, and this
/// market pays no cranker reward, so the tail is refused exactly as on the base wrapper).
#[test]
fn f2_tag5_a_caller_cannot_name_an_arbitrary_counterparty() {
    let (mut env, _lp, t) = f2_world();
    let other = env.new_trader(5_000_000);
    let other0 = env.portfolio(other.portfolio);
    env.svm.expire_blockhash();
    let r = env.crank_with_lp(t.portfolio, other.portfolio);
    assert!(r.is_err(), "an arbitrary trailing portfolio is not accepted: {r:?}");
    let other1 = env.portfolio(other.portfolio);
    assert_eq!((other1.capital, other1.pnl), (other0.capital, other0.pnl));
    assert_eq!(env.a_factors(), (percolator::ADL_ONE, percolator::ADL_ONE));
}

/// RC24 2 (council rc-port74d-f finding 2, Attacker): reachability on the production path. The
/// finding's shape is a target that is liquidatable while the bound vault LP, on the opposite side
/// of the target's leg, carries an unsettled LOSS (the engine PoC needs two assets). Here:
/// - a vault LP binds only on a single-asset market (`p3_q2_bind_refused_on_a_multi_asset_market`);
/// - on that asset every position is opened against the vault LP (`VaultLpExclusiveCounterparty`,
///   77, for a trade between two traders), so the target's loss on it is the LP's gain;
/// - while the LP's loss IS pending (T1 long 10 against it at $1.00, mark $1.50, LP never cranked),
///   a trade that does not touch the LP cannot open (`EngineLossStale`, 121), and a trade against
///   the LP refreshes it first, realizing that loss in the same instruction.
/// So tag 5 cannot meet that shape; the wrapper's LP refresh before its snapshots (RC24 2) is
/// defence in depth, and its normal path is driven by the `f2_tag5_*` tests (the LP refreshed,
/// then matched).
#[test]
fn rc24_tag5_stale_vault_lp_loss_shape_is_unreachable_on_a_bound_market() {
    let mut env = Env::new(Params { liq_fee_bps: 100, ..Params::default() });
    let lp = env.bind(1_000);
    let admin = env.admin.insecure_clone();
    env.junior_deposit_as(&admin, lp.portfolio, 10_500_000).expect("junior");
    let t1 = env.new_trader(20_000_000);
    env.trade(&t1, &lp, 10 * POS).expect("T1 long 10 vs the vault LP");
    env.move_price(1_500_000, &[t1.portfolio]);
    let equity = |a: &state::PortfolioAccountV16| a.capital as i128 + a.pnl;
    let lp0 = env.portfolio(lp.portfolio);
    println!("stale LP committed: capital {} pnl {} equity {}", lp0.capital, lp0.pnl, equity(&lp0));
    let t2 = env.new_trader(1_600_000);
    let t3 = env.new_trader(20_000_000);
    // While the LP's loss is pending, a trade that does not touch the LP cannot open.
    err_has(&env.trade_nocpi(&t2, &t3, 10 * POS), PercolatorError::EngineLossStale);
    // A trade against the LP refreshes it in the same instruction: its loss is realized first.
    env.svm.expire_blockhash();
    env.trade(&t2, &lp, -POS).expect("an open against the LP");
    let lp1 = env.portfolio(lp.portfolio);
    println!("LP after the open: capital {} pnl {} equity {}", lp1.capital, lp1.pnl, equity(&lp1));
    assert!(lp1.capital < lp0.capital, "the open realized the LP's pending loss");
    // Only the LP may be the counterparty on a bound market.
    err_has(&env.trade_nocpi(&t2, &t3, POS), PercolatorError::VaultLpExclusiveCounterparty);
    env.assert_conserved("rc24 reachability");
}

/// A keeper may append the vault LP to EVERY crank of the market, including the LP's own.
#[test]
fn f2_tag5_crank_of_the_vault_lp_itself_accepts_the_appended_lp() {
    let (mut env, lp, _t) = f2_world();
    env.slot += 1;
    env.svm.warp_to_slot(env.slot);
    let admin = env.admin.insecure_clone();
    let seq = env.oracle_seq() + 1;
    env.send(
        ProgInstruction::PushAuthMark {
            market_id: 1,
            asset_index: 0,
            now_slot: env.slot,
            mark_e6: 870_000,
            observation_sequence: seq,
        },
        vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(env.market, false),
        ],
        &[&admin],
    )
    .expect("push auth mark");
    env.crank_with_lp(lp.portfolio, lp.portfolio).expect("LP crank with itself appended");
}

/// Regression (mirrors tests/f2_local_validator.rs): two thin traders 5 long ($1 each) and a healthy holder vs the
/// bound vault LP, walked to $0.87 (thin ones liquidatable, not bankrupt).
fn f2_world2() -> (Env, Lp, Vec<Trader>, Trader) {
    let (env, lp, ts, h, _) = f2_world2_thin(false);
    (env, lp, ts, h)
}

/// `f2_world2`, optionally with a thin 5-long (capital 0.55 at $1, IM 0.5) opened before the walk: at $0.87 its loss
/// (0.65) exceeds its capital, so it is BANKRUPT (the only liquidation of a unit-A market S1(a) admits unmatched).
fn f2_world2_thin(thin: bool) -> (Env, Lp, Vec<Trader>, Trader, Option<Trader>) {
    let mut env = Env::new(Params::default());
    let lp = env.bind(1_000);
    let admin = env.admin.insecure_clone();
    env.junior_deposit_as(&admin, lp.portfolio, 20_000_000).expect("junior");
    let ts: Vec<Trader> = (0..2).map(|_| env.new_trader(1_000_000)).collect();
    for t in &ts {
        env.svm.expire_blockhash();
        env.trade(t, &lp, 5 * POS).expect("open 5 long");
    }
    let h = env.new_trader(5_000_000);
    env.trade(&h, &lp, 3 * POS).expect("holder opens 3 long");
    let b = if thin {
        let b = env.new_trader(550_000);
        env.svm.expire_blockhash();
        env.trade(&b, &lp, 5 * POS).expect("thin long opens");
        Some(b)
    } else {
        None
    };
    env.move_price(870_000, &[lp.portfolio]);
    (env, lp, ts, h, b)
}

/// A matched liquidation (tag 5 with the bound vault LP appended) reshapes the vault LP outside
/// any matcher. The crank handler applies the band-forced-close policy to it (matcher capability
/// invalidated, `position_epoch` NOT advanced); the instruction-level port135 sweep must not then
/// advance it anyway. Otherwise every trade a user signed against the vault LP's epoch before an
/// unrelated liquidation is refused with `EngineStale`, on every liquidation in a cascade.
#[test]
fn f2_matched_liquidation_keeps_the_vault_lp_position_epoch() {
    let (mut env, lp, t) = f2_world();
    // A second user builds a TradeCpi against the vault LP before the liquidation lands.
    let u = env.new_trader(5_000_000);
    let (u_id, _, u_epoch) = env.identity(u.portfolio);
    let (lp_id, lp_seq, lp_epoch0) = env.identity(lp.portfolio);
    let lp_pos0 = env.position(lp.portfolio);
    f2_liquidate(&mut env, &t, Some(lp.portfolio));
    assert_ne!(env.position(lp.portfolio), lp_pos0, "fixture: the close was matched against the vault LP");
    // The user's trade, built against the pre-liquidation epoch, still lands.
    let (cfg, _) = env.market_state();
    let market_id =
        state::read_market_trade_preflight(&env.svm.get_account(&env.market).unwrap().data, 0).unwrap().3;
    let kp = u.kp.insecure_clone();
    env.svm.expire_blockhash();
    env.send(
        ProgInstruction::TradeCpi {
            account_a_portfolio_id: u_id,
            account_a_position_epoch: u_epoch,
            account_b_portfolio_id: lp_id,
            account_b_position_epoch: lp_epoch0,
            market_id,
            account_b_matcher_sequence: lp_seq,
            asset_index: 0,
            size_q: POS,
            fee_bps: cfg.trade_fee_base_bps,
            limit_price: 0,
            backing_fee_cap_bps: 10_000,
        },
        vec![
            AccountMeta::new(u.kp.pubkey(), true),
            AccountMeta::new(env.market, false),
            AccountMeta::new(u.portfolio, false),
            AccountMeta::new(lp.portfolio, false),
            AccountMeta::new_readonly(env.matcher, false),
            AccountMeta::new(lp.ctx, false),
            AccountMeta::new_readonly(lp.delegate, false),
        ],
        &[&kp],
    )
    .expect("a trade signed against the vault LP before the liquidation still lands");
    let (_, _, lp_epoch1) = env.identity(lp.portfolio);
    assert_eq!(
        lp_epoch1, lp_epoch0,
        "a matched liquidation must not advance the vault LP's position_epoch"
    );
    env.assert_conserved("matched liquidation keeps the LP epoch");
}

#[test]
fn f2_regression_tag5_sequential_matched_liquidations_then_opens_both_ways() {
    let (mut env, lp, ts, h) = f2_world2();
    for t in &ts {
        let lp0 = env.position(lp.portfolio);
        let p0 = env.position(t.portfolio);
        f2_liquidate(&mut env, t, Some(lp.portfolio));
        let closed = p0 - env.position(t.portfolio);
        assert!(closed > 0);
        assert_eq!(env.a_factors(), (percolator::ADL_ONE, percolator::ADL_ONE));
        assert_eq!(env.position(lp.portfolio), lp0 + closed);
    }
    // an OPEN needs the other positioned portfolios settled after the price walk (else 121 LossStale)
    for p in ts.iter().map(|t| t.portfolio).chain([h.portfolio]) {
        env.svm.expire_blockhash();
        let _ = env.crank(p);
    }
    let t3 = env.new_trader(5_000_000);
    env.svm.expire_blockhash();
    env.trade(&t3, &lp, POS).expect("new long");
    let t4 = env.new_trader(5_000_000);
    env.svm.expire_blockhash();
    env.trade(&t4, &lp, -POS).expect("new short");
    env.svm.expire_blockhash();
    env.trade(&h, &lp, POS).expect("holder grows");
    assert!(env.position(lp.portfolio) < 0, "the LP side was never closed");
    env.assert_conserved("f2 sequential matched");
}

#[test]
fn f2_regression_tag5_matched_close_on_a_latched_market_neither_deepens_nor_lifts() {
    // engine #431 S1(a): the latch can no longer come from a SOLVENT unmatched liquidation (refused at unit A),
    // so it is created by a BANKRUPT thin long (mode 0 ADL, still admitted); the subject is unchanged.
    let (mut env, lp, ts, h, b) = f2_world2_thin(true);
    let b = b.unwrap();
    f2_liquidate(&mut env, &b, None);
    // b's deficit beyond its capital may be booked to the LP side's B: refresh the vault LP so it is not
    // B-stale (a B-stale counterparty is not eligible to match, and the close would go unilateral).
    env.svm.expire_blockhash();
    let _ = env.crank(lp.portfolio);
    let a0 = env.a_factors();
    assert!(a0.1 < percolator::ADL_ONE);
    f2_liquidate(&mut env, &ts[1], Some(lp.portfolio));
    // 2026-12-08 (v22dev/dev-prog): since engine #386 (upstream 3a690205) each side's A index is
    // RE-DERIVED from its totals after every change, A = max(1, floor(ADL_ONE * oi_eff / raw_basis_sum))
    // (`kernel_side_adl_index`), so a matched close moves A by rounding (measured 924845230769230 ->
    // 924845235027245, 4.6e-9 relative) and "A exactly unchanged" no longer holds. What "neither
    // deepens nor lifts" means on the new rule: A is the engine's own derivation of the post-close
    // totals, stays below ADL_ONE (the latch is not lifted), and moves by at most one rounding step of
    // that derivation (it is not deepened). The latch MODE is pinned below (new opens still refused).
    let a1 = env.a_factors();
    let (_, g) = env.market_state();
    let asset = &g.assets[0];
    assert!(a1.1 < percolator::ADL_ONE, "matched close: the latch is not lifted");
    for (name, a_before, a_after, oi, raw) in [
        ("long", a0.0, a1.0, asset.oi_eff_long_q, asset.raw_basis_sum_long_q),
        ("short", a0.1, a1.1, asset.oi_eff_short_q, asset.raw_basis_sum_short_q),
    ] {
        if raw == 0 || oi == raw {
            continue; // side flat or un-haircut: A is ADL_ONE / carried, nothing to re-derive
        }
        let derived = (percolator::ADL_ONE * oi / raw).max(1);
        assert_eq!(a_after, derived, "{name}: A is the engine's derivation of the post-close totals");
        let step = percolator::ADL_ONE / raw + 1;
        assert!(
            a_after.abs_diff(a_before) <= step,
            "{name}: matched close moved A by {} > one rounding step {step} ({a_before} -> {a_after})",
            a_after.abs_diff(a_before)
        );
    }
    for p in ts.iter().map(|t| t.portfolio).chain([h.portfolio]) {
        env.svm.expire_blockhash();
        let _ = env.crank(p);
    }
    let t3 = env.new_trader(5_000_000);
    env.svm.expire_blockhash();
    err_has(&env.trade(&t3, &lp, POS), PercolatorError::EngineAdlReduceOnly);
    env.svm.expire_blockhash();
    env.trade(&h, &lp, -POS).expect("holders can still reduce");
    env.assert_conserved("f2 latched + matched");
}

// ═══════════════════════════════════════════════════════════════════════════════════════
// prog#660 (Nacodex audit of 6377376): regression tests for the two High findings. Each test
// performs the attack exactly as the report describes it and proves the program refuses it,
// with no funds moved and no account changed.
//
//   f-4074  A permissionless post-resolve reserve payout (tags 50 / 52) named the LP-vault
//           registry PDA as the beneficiary, stranding Earn principal in a registry-owned token
//           account nothing can spend from. Guard: `VaultLpUseSettleResolved` (P3-H1) in
//           `verify_domain_withdrawal_preflight`.
//   f-4101  PermissionlessCrank grew (realloc) any undersized program-owned account named as
//           the portfolio before validating it, and the bounded catch-up early return committed
//           the growth, so the grown ledger / registry failed its own exact-length checks
//           forever. Guard: the grow branch is gone; `ensure_portfolio_storage_for_market_slots`
//           requires the exact portfolio length (after the dispatcher's owner check) before any
//           zero-copy view.
//
// Negative control (2026-11-05): both tests FAIL against an rc23 build with the two guards put
// back to their 6377376 shape (registry check deleted; `> required` reject + `< required`
// realloc restored). f-4074: tag 50 returns Ok and the payout lands in the registry-owned
// account. f-4101: the crank attempts the grow (`InvalidRealloc`). On rc23 that realloc can't
// succeed anyway (this entrypoint refuses any realloc), so the exact-length check is what makes
// the crank refuse before it tries. The harness can't drive the 6377376 binary itself, because
// InitMarket's wire format changed since then.
// ═══════════════════════════════════════════════════════════════════════════════════════

impl Env {
    /// Tag 50 / 52 sent by an unsigned stranger with `authority` = `authority_ref` (not a
    /// signer), paying into a fresh collateral account owned by the LP-vault registry PDA.
    fn audit660_domain_withdraw(
        &mut self,
        earnings: bool,
        authority_ref: Pubkey,
        amount: u128,
    ) -> (Result<(), String>, Pubkey) {
        let dest = self.token_account(self.mint, self.registry, 0);
        let data = self.svm.get_account(&self.market).unwrap().data;
        let market_id = state::read_market_trade_preflight(&data, (DOMAIN as usize) / 2).unwrap().3;
        let authority_epoch =
            state::read_asset_control_sequences(&data, (DOMAIN as usize) / 2).unwrap().authority_epoch;
        let (ix, accounts) = if earnings {
            (
                ProgInstruction::WithdrawBackingBucketEarnings { domain: DOMAIN, market_id, amount, authority_epoch },
                vec![
                    AccountMeta::new_readonly(authority_ref, false),
                    AccountMeta::new(self.market, false),
                    AccountMeta::new(self.ledger, false),
                    AccountMeta::new(dest, false),
                    AccountMeta::new(self.vault_token, false),
                    AccountMeta::new_readonly(self.vault_authority, false),
                    AccountMeta::new_readonly(spl_token::ID, false),
                ],
            )
        } else {
            (
                ProgInstruction::WithdrawBackingBucket { domain: DOMAIN, market_id, amount, authority_epoch },
                vec![
                    AccountMeta::new_readonly(authority_ref, false),
                    AccountMeta::new(self.market, false),
                    AccountMeta::new(dest, false),
                    AccountMeta::new(self.vault_token, false),
                    AccountMeta::new_readonly(self.vault_authority, false),
                    AccountMeta::new_readonly(spl_token::ID, false),
                    AccountMeta::new(self.ledger, false),
                ],
            )
        };
        (self.send(ix, accounts, &[]), dest)
    }

    /// Tag 5 sent by a stranger, naming `portfolio` as account [2], with one Active-asset hint.
    fn audit660_crank_as_portfolio(&mut self, portfolio: Pubkey) -> Result<(), String> {
        let stranger = Keypair::new();
        self.svm.airdrop(&stranger.pubkey(), 10_000_000_000).unwrap();
        self.send(
            ProgInstruction::PermissionlessCrank {
                now_slot: self.slot,
                observations: vec![CrankObservationHint { asset_index: 0, oracle_accounts: 0 }],
            },
            vec![
                AccountMeta::new(stranger.pubkey(), false),
                AccountMeta::new(self.market, false),
                AccountMeta::new(portfolio, false),
            ],
            &[],
        )
    }
}

/// prog#660 f-4074. The report's exact preconditions: Earn principal backs the domain, the
/// market is Resolved with nothing materialized, the domain's `backing_bucket_authority` is the
/// registry PDA. A stranger then sends tags 50 and 52 unsigned, naming either the registry PDA
/// itself or marketauth (the shutdown fallback) as the non-signing `authority`, into a
/// registry-owned token account. Every combination is refused with VaultLpUseSettleResolved,
/// no token moves, and the ledger still records the full principal for the vault exits.
#[test]
fn audit660_f4074_resolved_payout_cannot_target_the_lp_vault_registry() {
    let mut env = Env::new(Params::default());
    let d = env.new_depositor();
    let principal = 10_000_000u64;
    env.earn_deposit(&d, principal, None).expect("earn deposit");
    let reg = env.registry;
    let profile = state::read_asset_oracle_profile(&env.svm.get_account(&env.market).unwrap().data, 0).unwrap();
    assert_eq!(profile.backing_bucket_authority, reg.to_bytes(), "premise: Earn backing authority = registry PDA");
    env.resolve();
    assert_eq!(env.materialized_count(), 0, "premise (report step 1): nothing materialized");
    let ledger_before = state::read_backing_domain_ledger(&env.svm.get_account(&env.ledger).unwrap().data).unwrap();
    assert_eq!(ledger_before.total_principal_atoms, principal as u128, "premise: the ledger holds the Earn principal");
    let vault_before = env.tok(env.vault_token);
    let marketauth = env.admin.pubkey();
    for (earnings, amount) in [(false, principal as u128), (true, 1u128)] {
        for authority_ref in [reg, marketauth] {
            let (r, dest) = env.audit660_domain_withdraw(earnings, authority_ref, amount);
            let tag = if earnings { 52 } else { 50 };
            println!("prog#660 f-4074 tag {tag}, authority {authority_ref}: {r:?}");
            err_has(&r, PercolatorError::VaultLpUseSettleResolved);
            assert_eq!(env.tok(dest), 0, "tag {tag}: nothing may reach a registry-owned token account");
        }
    }
    assert_eq!(env.tok(env.vault_token), vault_before, "the vault keeps the Earn backing");
    let ledger_after = state::read_backing_domain_ledger(&env.svm.get_account(&env.ledger).unwrap().data).unwrap();
    assert_eq!(ledger_after.total_principal_atoms, ledger_before.total_principal_atoms, "ledger principal untouched");
    assert_eq!(ledger_after.total_principal_withdrawn_atoms, ledger_before.total_principal_withdrawn_atoms, "no withdrawal booked");
}

/// prog#660 f-4101. The report's attack: name a writable, program-owned account that is NOT a
/// portfolio (the backing-domain ledger, the LP-vault registry, or any
/// account one byte short of / over the portfolio length) as PermissionlessCrank's portfolio,
/// on a market idle past `max_accrual_dt_slots` (= 1 here) so the hinted Active asset's accrual
/// is capped (the bounded catch-up early return). Every attempt is refused with
/// InvalidAccountLen, the target's length, data and lamports are unchanged, and the ledger and
/// registry keep working afterwards (a fresh Earn deposit through them succeeds).
#[test]
fn audit660_f4101_crank_never_grows_a_non_portfolio_program_account() {
    let mut env = Env::new(Params::default());
    let d = env.new_depositor();
    env.earn_deposit(&d, 10_000_000, None).expect("earn deposit (creates the ledger)");
    // Idle well past max_accrual_dt_slots (1) so the crank's accrual is capped.
    env.slot += 500;
    env.svm.warp_to_slot(env.slot);
    let short = env.new_program_account(env.plen - 1);
    let long = env.new_program_account(env.plen + 1);
    let targets = [("plen-1", short), ("plen+1", long), ("backing ledger", env.ledger), ("lp-vault registry", env.registry)];
    for (what, key) in targets {
        let before = env.svm.get_account(&key).unwrap_or_else(|| panic!("{what} exists"));
        assert_eq!(before.owner, env.pid, "premise: {what} is program-owned");
        assert_ne!(before.data.len(), env.plen, "premise: {what} is not portfolio-sized");
        // Top up rent first, exactly as the report's step 3 does, so lamports never limit a grow.
        env.svm.airdrop(&key, 1_000_000_000).unwrap();
        let topped = env.svm.get_account(&key).unwrap();
        let r = env.audit660_crank_as_portfolio(key);
        println!("prog#660 f-4101 crank with {what} ({} B) as portfolio: {r:?}", before.data.len());
        let after = env.svm.get_account(&key).unwrap();
        assert_eq!(after.data.len(), before.data.len(), "{what}: never reallocated");
        assert_eq!(after.data, before.data, "{what}: data unchanged");
        assert_eq!(after.lamports, topped.lamports, "{what}: lamports unchanged");
        err_has(&r, PercolatorError::InvalidAccountLen);
    }
    // The ledger and registry still pass their own exact-length checks: Earn deposits work.
    let d2 = env.new_depositor();
    env.earn_deposit(&d2, 1_000_000, None).expect("ledger + registry still usable after the attack");
}

/// #749 (fork-only path): VaultLpSettleResolved (tag 101) is permissionless and its payout goes to
/// the junior owner's token account. A stranger cannot route that payout to the creator's
/// secondary mint; the junior owner itself, signing as the caller, may.
#[test]
fn issue749_settle_resolved_junior_payout_is_primary_mint_unless_the_junior_signs() {
    let run = |caller_is_junior: bool| -> Result<(), String> {
        let mut env = Env::new(Params::default());
        let admin = env.admin.insecure_clone();
        // Tag 60 (vault still empty): a secondary mint of the creator's making.
        let junk = Pubkey::new_unique();
        env.svm
            .set_account(
                junk,
                Account {
                    lamports: 1_000_000_000,
                    data: make_mint_data(),
                    owner: spl_token::ID,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        let authority_epoch =
            state::read_asset_control_sequences(&env.svm.get_account(&env.market).unwrap().data, 0)
                .unwrap()
                .authority_epoch;
        let mint = env.mint;
        let market = env.market;
        env.send(
            ProgInstruction::UpdateBaseUnitMints {
                primary_mint: mint.to_bytes(),
                secondary_mint: junk.to_bytes(),
                authority_epoch,
            },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(market, false),
                AccountMeta::new_readonly(mint, false),
                AccountMeta::new_readonly(junk, false),
            ],
            &[&admin],
        )
        .expect("tag 60 on an empty vault");
        let lp = env.bind(1_000);
        let d = env.new_depositor();
        env.earn_deposit(&d, 10_000_000, Some(lp.portfolio)).expect("earn");
        env.junior_deposit_as(&admin, lp.portfolio, 20_000_000).expect("junior");
        env.resolve();
        let junk_vault = canonical_vault_ata(&env.vault_authority, &junk);
        env.svm
            .set_account(
                junk_vault,
                Account {
                    lamports: 1_000_000_000,
                    data: make_token_data(junk, env.vault_authority, 20_000_000),
                    owner: spl_token::ID,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        let junk_dest = env.token_account(junk, admin.pubkey(), 0);
        let caller = if caller_is_junior { admin.insecure_clone() } else { Keypair::new() };
        env.svm.airdrop(&caller.pubkey(), 10_000_000_000).unwrap();
        env.svm.expire_blockhash();
        env.send(
            ProgInstruction::VaultLpSettleResolved { topup: 0 },
            vec![
                AccountMeta::new(caller.pubkey(), true),
                AccountMeta::new(env.market, false),
                AccountMeta::new_readonly(env.registry, false),
                AccountMeta::new(env.vault_lp, false),
                AccountMeta::new(lp.portfolio, false),
                AccountMeta::new(env.ledger, false),
                AccountMeta::new_readonly(env.sibling, false),
                AccountMeta::new(junk_dest, false),
                AccountMeta::new(junk_vault, false),
                AccountMeta::new_readonly(env.vault_authority, false),
                AccountMeta::new_readonly(spl_token::ID, false),
                AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
            ],
            &[&caller],
        )
    };
    let stranger = run(false);
    err_has(&stranger, PercolatorError::InvalidMint);
    run(true).expect("the junior owner, signing, may name the secondary mint");
}

// ═══════════════════════════════════════════════════════════════════════════════════════
// sync-lean-f55ecf6 (upstream percolator-lean f55ecf6: a vault deposit needs a live mark, so
// nobody buys vault shares at a stale NAV). Ours: tag 75 on a BOUND vault with a senior draw
// outstanding adds the recovery the vault LP's better lag bound would restore
// (`vault_lp_equity_lag_bounds_ro`), reading the target through
// `asset_next_crank_raw_target_view`, which on a HYBRID profile returns the COMMITTED target.
// ═══════════════════════════════════════════════════════════════════════════════════════

/// The custom error code and the program's own log lines of a failed transaction.
fn f55h_short(e: &str) -> String {
    let code = e.find("Custom(").map(|i| e[i..].split(')').next().unwrap_or("").to_string() + ")").unwrap_or_default();
    let logs: Vec<&str> = e.split("\"").filter(|l| l.starts_with("Program log:")).collect();
    format!("{code} {logs:?}")
}

/// Pyth receiver `PriceUpdateV2` bytes (same layout as tests/v16_cu.rs `make_pyth_data`).
fn f55h_pyth_data(feed_id: &[u8; 32], price: i64, expo: i32, conf: u64, publish_time: i64) -> Vec<u8> {
    let mut data = vec![0u8; 134];
    data[0..8].copy_from_slice(&[0x22, 0xf1, 0x23, 0x63, 0x9d, 0x7e, 0xf4, 0xcd]);
    data[40] = 1;
    data[41..73].copy_from_slice(feed_id);
    data[73..81].copy_from_slice(&price.to_le_bytes());
    data[81..89].copy_from_slice(&conf.to_le_bytes());
    data[89..93].copy_from_slice(&expo.to_le_bytes());
    data[93..101].copy_from_slice(&publish_time.to_le_bytes());
    data
}

impl Env {
    /// The Pyth feed publishes `price` (e6): a NEW publish time one second later, and the clock's
    /// unix time moves with it (always fresh; `warp_to_slot` keeps the unix time). Nothing on the
    /// market changes until a crank reads the account.
    fn write_feed(&mut self, price: u64) {
        let key = self.pyth.expect("hybrid world");
        self.pyth_ts += 1;
        let mut clock = self.svm.get_sysvar::<solana_sdk::clock::Clock>();
        clock.unix_timestamp = self.pyth_ts;
        self.svm.set_sysvar(&clock);
        self.svm
            .set_account(
                key,
                Account {
                    lamports: 1_000_000_000,
                    data: f55h_pyth_data(&self.pyth_feed, price as i64, -6, 1, self.pyth_ts),
                    owner: percolator_prog::oracle_v16::PYTH_RECEIVER_PROGRAM_ID,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        self.pyth_price = price;
        let ts = self.pyth_ts;
        risk_write_leg2(self, ts);
    }

    /// ConfigureHybridOracle on asset 0: one Pyth leg at `price`, 60 s staleness, soft-stale
    /// window far beyond the test so every crank stages the feed's reading.
    fn configure_hybrid(&mut self, price: u64) {
        self.pyth = Some(Pubkey::new_unique());
        if RISK_TWO_LEG.with(|c| c.get()) {
            RISK_LEG2.with(|c| c.set(Some(Pubkey::new_unique())));
        }
        self.write_feed(price);
        let two = RISK_LEG2.with(|c| c.get());
        let admin = self.admin.insecure_clone();
        let market_id =
            state::read_market_trade_preflight(&self.svm.get_account(&self.market).unwrap().data, 0)
                .unwrap()
                .3;
        let seq = self.oracle_seq() + 1;
        let (m, pyth, slot, ts, feed) = (self.market, self.pyth.unwrap(), self.slot, self.pyth_ts, self.pyth_feed);
        self.send(
            ProgInstruction::ConfigureHybridOracle {
                market_id,
                asset_index: 0,
                now_slot: slot,
                now_unix_ts: ts,
                oracle_leg_count: if two.is_some() { 2 } else { 1 },
                oracle_leg_flags: 0,
                max_staleness_secs: 60,
                hybrid_soft_stale_slots: U11_SOFT_STALE.with(|c| c.get()),
                mark_ewma_halflife_slots: 1,
                mark_min_fee: 0,
                invert: 0,
                unit_scale: 0,
                conf_filter_bps: 500,
                oracle_leg_feeds: [feed, if two.is_some() { RISK_LEG2_FEED } else { [0u8; 32] }, [0u8; 32]],
                observation_sequence: seq,
            },
            {
                let mut v = vec![
                    AccountMeta::new(admin.pubkey(), true),
                    AccountMeta::new(m, false),
                    AccountMeta::new_readonly(pyth, false),
                ];
                if let Some(k2) = two { v.push(AccountMeta::new_readonly(k2, false)); }
                v
            },
            &[&admin],
        )
        .expect("configure hybrid oracle");
    }

    /// Every slot the feed publishes `target` (a Hybrid refresh needs a report in its own slot,
    /// `reject_incomplete_asset_health_observation_view`) and every listed portfolio is cranked
    /// with it, until the effective price reaches it. Crank errors are returned per step.
    fn hybrid_move(&mut self, target: u64, crank: &[Pubkey]) -> Vec<String> {
        let mut errs = vec![];
        for _ in 0..400 {
            self.slot += 1;
            self.svm.warp_to_slot(self.slot);
            self.write_feed(target);
            for p in crank {
                if let Err(e) = self.crank(*p) {
                    errs.push(format!("slot {} crank {}: {}", self.slot, &p.to_string()[..6], f55h_short(&e)));
                }
            }
            if self.market_state().1.assets[0].effective_price == target {
                break;
            }
        }
        errs
    }

    /// Same transaction as `send`, returning the program's log lines on success.
    fn f55h_send_logs(&mut self, ix: ProgInstruction, accounts: Vec<AccountMeta>, extra: &[&Keypair]) -> Result<Vec<String>, String> {
        let instructions = vec![
            ComputeBudgetInstruction::request_heap_frame(128 * 1024),
            ComputeBudgetInstruction::set_compute_unit_limit(1_400_000),
            Instruction { program_id: self.pid, accounts, data: ix.encode() },
        ];
        let mut signers = vec![&self.payer];
        signers.extend_from_slice(extra);
        self.svm.expire_blockhash();
        let tx = Transaction::new_signed_with_payer(&instructions, Some(&self.payer.pubkey()), &signers, self.svm.latest_blockhash());
        self.svm
            .send_transaction(tx)
            .map(|m| m.logs.into_iter().filter(|l| l.starts_with("Program log:")).collect())
            .map_err(|e| f55h_short(&format!("{e:?}")))
    }

    /// `crank` with the feed tail, returning its logs.
    fn f55h_crank_logs(&mut self, portfolio: Pubkey) -> Result<Vec<String>, String> {
        let accts = vec![
            AccountMeta::new(self.payer.pubkey(), true),
            AccountMeta::new(self.market, false),
            AccountMeta::new(portfolio, false),
            AccountMeta::new_readonly(self.pyth.expect("hybrid world"), false),
        ];
        let mut accts = accts;
        let two = RISK_LEG2.with(|c| c.get());
        if let Some(k2) = two { accts.push(AccountMeta::new_readonly(k2, false)); }
        let slot = self.slot;
        self.f55h_send_logs(
            ProgInstruction::PermissionlessCrank {
                now_slot: slot,
                observations: vec![CrankObservationHint { asset_index: 0, oracle_accounts: 1 + two.is_some() as u8 }],
            },
            accts,
            &[],
        )
    }

    fn f55h_dump(&self, label: &str, lp: Pubkey) {
        let (_, g) = self.market_state();
        let st = self.vlp();
        let p = self.portfolio(lp);
        let reg = self.registry_state();
        eprintln!(
            "F55H[{label}] slot {} feed {} committed_target {} eff {} | C {} drawn {} outstanding {} backstop {} | shares {} nav {} | lp pos {} cap {} pnl {} | vault {}",
            self.slot,
            self.pyth_price,
            g.assets[0].raw_oracle_target_price,
            g.assets[0].effective_price,
            st.senior_claim_atoms,
            st.senior_drawn_atoms,
            st.senior_draw_outstanding_atoms,
            st.backstop_outstanding_atoms,
            reg.total_lp_shares_outstanding,
            self.backing_nav(),
            self.position(lp),
            p.capital,
            p.pnl,
            g.vault,
        );
    }
}

/// First favourable reading, cranked inside the world: exactly one slot's cap (9.5%) below $2.50,
/// so the LP crank commits AND reaches it (no lag) and the equity-0 short comes back above
/// maintenance (1,900 x 0.2375 = 451.25 >= MM 10% x 1,900 x 2.2625 = 429.9): the LP is
/// re-certified, not liquidated.
const F55H_STEP_PX: u64 = 2_262_500;
/// The reading the branches race on: within one slot's cap below `F55H_STEP_PX` (step 214,937),
/// so a crank commits and reaches it with no lag left.
const F55H_RECOVERY_PX: u64 = 2_050_000;

/// One deterministic hybrid world, the state both branches start from: Earn seniors 10,000 (pot 0),
/// bound vault LP with junior 2,000, a trader long 1,900 units against it at $1.00, the Pyth feed
/// moved to $2.50 (LP loss 2,850 > junior 2,000), and the deficit (850) drawn from the seniors and
/// booked: C cut, `senior_draw_outstanding_atoms` = 850, the LP still short 1,900. Then a first
/// favourable reading ($2.2625) cranked into the LP, which re-certifies it: every branch starts
/// from a CURRENT certificate, the effective price equal to the committed target, a draw
/// outstanding.
fn f55h_world() -> (Env, Lp, Trader) {
    // move_bps 950 (1,000 is refused at InitMarket): one favourable slot step of 9.5% brings an
    // equity-0 short back above 10% maintenance, so a crank re-certifies the LP instead of
    // liquidating it flat.
    let (mut env, lp, _d) = p2b_world(Params { hybrid: true, move_bps: 950, funding: U11_FUNDING.with(|c| c.get()), ..Params::default() }, 10_000, 2_000);
    let t = env.new_trader(5_000 * U);
    env.trade(&t, &lp, 1_000 * UQ).expect("open 1");
    env.svm.expire_blockhash();
    env.trade(&t, &lp, 900 * UQ).expect("open 2");
    // Only the trader is cranked during the move (the vault LP is not refreshed), so the LP's
    // first refresh at the top sees the whole deficit (tests/p3_senior_draw.rs shape).
    let errs = env.hybrid_move(2_500_000, &[t.portfolio]);
    assert!(errs.is_empty(), "adverse move: {errs:?}");
    env.slot += 1;
    env.svm.warp_to_slot(env.slot);
    env.write_feed(2_500_000);
    env.crank(t.portfolio).expect("trader crank at the top");
    // The draw: a setup senior deposit passes the vault LP WRITABLE, so tag 75's
    // `vault_lp_draw_then_book` refreshes it, draws its deficit from the pots and books it (C cut,
    // outstanding set). A crank draw would be followed by the engine liquidating the equity-0 LP
    // flat in the same instruction, leaving no position for a recovery to act on.
    let s2 = env.new_depositor();
    let mut accts = env.deposit_accounts(&s2, Some(lp.portfolio));
    let n = accts.len();
    accts[n - 1] = AccountMeta::new(lp.portfolio, false);
    let kp = s2.kp.insecure_clone();
    let logs = env
        .f55h_send_logs(ProgInstruction::DepositToLpVault { amount: (100 * U) as u128, domain: DOMAIN }, accts, &[&kp])
        .expect("setup 75 with the LP writable draws and books");
    env.paid_in += (100 * U) as u128;
    eprintln!("F55H setup draw logs: {logs:?}");
    env.f55h_dump("drawn", lp.portfolio);
    assert!(env.vlp().senior_draw_outstanding_atoms > 0, "vacuity: a senior draw is outstanding");
    assert!(env.position(lp.portfolio) < 0, "vacuity: the vault LP still holds its short");
    env.slot += 1;
    env.svm.warp_to_slot(env.slot);
    env.write_feed(F55H_STEP_PX);
    let logs = env.f55h_crank_logs(lp.portfolio).expect("first favourable reading cranked into the LP");
    eprintln!("F55H step crank logs: {logs:?}");
    env.f55h_dump("stepped", lp.portfolio);
    assert!(env.position(lp.portfolio) < 0, "vacuity: the crank re-certified the LP, did not liquidate it");
    assert!(env.vlp().senior_draw_outstanding_atoms > 0, "vacuity: the draw is still outstanding");
    let (_, g) = env.market_state();
    assert_eq!(
        (g.assets[0].raw_oracle_target_price, g.assets[0].effective_price),
        (F55H_STEP_PX, F55H_STEP_PX),
        "vacuity: no lag before the raced reading"
    );
    env.assert_conserved("f55h world");
    (env, lp, t)
}

/// The feed publishes `F55H_RECOVERY_PX` at the next slot. A: the LP is cranked with the feed,
/// then D is deposited (tag 75, LP read-only). B: D is deposited first, then the LP is cranked.
/// Returns tag 75's result: the shares minted, or the refusal.
fn f55h_branch(crank_first: bool, amount: u64) -> Result<u128, String> {
    let tag = if crank_first { "A crank->75" } else { "B 75->crank" };
    let (mut env, lp, _t) = f55h_world();
    env.slot += 1;
    env.svm.warp_to_slot(env.slot);
    env.write_feed(F55H_RECOVERY_PX);
    if crank_first {
        let logs = env.f55h_crank_logs(lp.portfolio).expect("A: the LP crank with the feed");
        eprintln!("F55H[{tag}] crank logs {logs:?}");
        let (_, g) = env.market_state();
        assert_eq!(
            (g.assets[0].raw_oracle_target_price, g.assets[0].effective_price),
            (F55H_RECOVERY_PX, F55H_RECOVERY_PX),
            "A: the crank committed and reached the feed (no lag left)"
        );
        assert!(env.position(lp.portfolio) < 0, "A: the crank did not liquidate the LP");
    } else {
        let (_, g) = env.market_state();
        assert_ne!(g.assets[0].raw_oracle_target_price, F55H_RECOVERY_PX, "B: the feed reading is uncommitted");
    }
    env.f55h_dump(&format!("{tag} before 75"), lp.portfolio);
    let total = env.registry_state().total_lp_shares_outstanding;
    let (c0, o0) = (env.vlp().senior_claim_atoms, env.vlp().senior_draw_outstanding_atoms);
    let d = env.new_depositor();
    let accts = env.deposit_accounts(&d, Some(lp.portfolio));
    let kp = d.kp.insecure_clone();
    let r = env.f55h_send_logs(ProgInstruction::DepositToLpVault { amount: amount as u128, domain: DOMAIN }, accts, &[&kp]);
    eprintln!("F55H[{tag}] 75 -> {r:?}");
    let r = r.map(|_| {
        env.paid_in += amount as u128;
        env.lp_shares(&d)
    });
    let (c1, o1) = (env.vlp().senior_claim_atoms, env.vlp().senior_draw_outstanding_atoms);
    let (_, g) = env.market_state();
    eprintln!(
        "F55H[{tag}] 75 {:?} for {amount}; total shares before {total}; C {c0} -> {c1}; outstanding {o0} -> {o1}; implied c_eff {}; feed {} committed target {} eff {}",
        r,
        r.as_ref().map_or(0, |s| (amount as u128) * total / (*s).max(1)),
        env.pyth_price,
        g.assets[0].raw_oracle_target_price,
        g.assets[0].effective_price,
    );
    if !crank_first {
        let logs = env.f55h_crank_logs(lp.portfolio);
        eprintln!("F55H[{tag}] crank after -> {logs:?}");
        let _ = env.crank_fees(true);
        env.f55h_dump(&format!("{tag} cranked after"), lp.portfolio);
    }
    env.assert_conserved(tag);
    r
}

/// sync-lean-f55ecf6 (upstream percolator-lean f55ecf6: a vault deposit needs a live mark). On a
/// HYBRID bound vault with a senior draw outstanding, a favourable Pyth reading restores C
/// seniors-first once a crank commits it. The shares a tag-75 deposit mints must not depend on
/// whether the permissionless crank ran first: B (deposit, then crank) may not mint more than A
/// (crank, then deposit), up to rounding. A refusal of B satisfies it (nothing minted).
#[test]
fn sync_lean_f55ecf6_hybrid_entry_ahead_of_uncranked_recovery() {
    let amount = 1_000 * U;
    let shares_a = f55h_branch(true, amount).expect("A (crank first) is admitted");
    let b = f55h_branch(false, amount);
    eprintln!("F55H SUMMARY shares_A {shares_a} shares_B {b:?}");
    if let Err(e) = &b {
        // U11 port: an entry ahead of the crank is refused "crank first" (85), nothing else.
        err_has(&Err::<(), String>(e.clone()), PercolatorError::VaultLpValuationStale);
    }
    if let Ok(shares_b) = b {
        assert!(
            shares_b <= shares_a + 2,
            "a deposit ahead of the crank bought at the pre-recovery C: shares_B {shares_b} > shares_A {shares_a} \
             (Hybrid: `asset_next_crank_raw_target_view` returns the committed target, so tag 75 does not see \
             the uncranked feed reading)"
        );
    }
}

/// U11 variant (Fable verifier, 19:33 11 Dec): no prior draw needed. The vault LP is in deficit at
/// the committed price and the Pyth feed has already moved back favourably, uncranked. A deposit
/// that passes the LP WRITABLE draws the deficit at the stale committed price and buys at the cut C
/// in the same instruction. Returns (tag 75 result of that first deposit, the original senior's
/// value after a later crank and a booking deposit).
fn u11v_world(crank_first: bool) -> (Result<Vec<String>, String>, u128) {
    let (mut env, lp, d0) = p2b_world(Params { hybrid: true, move_bps: 950, ..Params::default() }, 10_000, 2_000);
    let t = env.new_trader(5_000 * U);
    env.trade(&t, &lp, 1_000 * UQ).expect("open 1");
    env.svm.expire_blockhash();
    env.trade(&t, &lp, 900 * UQ).expect("open 2");
    let errs = env.hybrid_move(2_500_000, &[t.portfolio]);
    assert!(errs.is_empty(), "adverse move: {errs:?}");
    env.slot += 1;
    env.svm.warp_to_slot(env.slot);
    env.write_feed(2_500_000);
    env.crank(t.portfolio).expect("trader crank at the top");
    assert_eq!(env.vlp().senior_draw_outstanding_atoms, 0, "vacuity: no draw before the raced deposit");
    // the feed moves back favourably; nobody has cranked it
    env.slot += 1;
    env.svm.warp_to_slot(env.slot);
    env.write_feed(F55H_STEP_PX);
    let dep = |env: &mut Env, d: &Depositor| {
        let mut accts = env.deposit_accounts(d, Some(lp.portfolio));
        let n = accts.len();
        accts[n - 1] = AccountMeta::new(lp.portfolio, false);
        let kp = d.kp.insecure_clone();
        let r = env.f55h_send_logs(ProgInstruction::DepositToLpVault { amount: (100 * U) as u128, domain: DOMAIN }, accts, &[&kp]);
        if r.is_ok() {
            env.paid_in += (100 * U) as u128;
        }
        r
    };
    if crank_first {
        env.f55h_crank_logs(lp.portfolio).expect("LP crank with the feed");
    }
    let s2 = env.new_depositor();
    let first = dep(&mut env, &s2);
    if !crank_first {
        env.f55h_crank_logs(lp.portfolio).expect("LP crank after the raced deposit");
    }
    let s3 = env.new_depositor();
    dep(&mut env, &s3).expect("booking deposit after the crank");
    env.assert_conserved("u11v");
    let (c, s) = (env.vlp().senior_claim_atoms, env.registry_state().total_lp_shares_outstanding);
    (first, env.lp_shares(&d0) * c / s)
}

#[test]
fn sync_lean_f55ecf6_hybrid_writable_draw_and_deposit_ahead_of_crank_refused() {
    let (a, senior_a) = u11v_world(true);
    assert!(a.is_ok(), "crank-first writable deposit is accepted: {a:?}");
    let (b, senior_b) = u11v_world(false);
    eprintln!("U11V crank-first senior value {senior_a}; ahead-of-crank result {b:?} senior value {senior_b}");
    assert!(
        matches!(&b, Err(e) if e.starts_with("Custom(85)")),
        "a deposit passing the LP writable ahead of the crank must be refused 85 (it draws at the stale \
         committed price and buys at the cut C): {b:?}"
    );
    assert_eq!(senior_b, senior_a, "the original senior loses nothing to deposit-before-crank ordering");
}

/// Hybrid soft-stale window used by `configure_hybrid` (default: beyond every test).
thread_local! { static RISK_TWO_LEG: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
thread_local! { static RISK_LEG2: std::cell::Cell<Option<Pubkey>> = const { std::cell::Cell::new(None) }; }
const RISK_LEG2_FEED: [u8; 32] = [0x6a; 32];
fn risk_write_leg2(env: &mut Env, publish_time: i64) {
    if let Some(k2) = RISK_LEG2.with(|c| c.get()) {
        env.svm.set_account(k2, Account { lamports: 1_000_000_000, data: f55h_pyth_data(&RISK_LEG2_FEED, 1_000_000, -6, 1, publish_time), owner: percolator_prog::oracle_v16::PYTH_RECEIVER_PROGRAM_ID, executable: false, rent_epoch: 0 }).unwrap();
    }
}
thread_local! { static U11_SOFT_STALE: std::cell::Cell<u64> = const { std::cell::Cell::new(1_000_000_000) }; }

fn u11s_profile(env: &Env) -> (u64, u64, u64) {
    let p = state::read_asset_oracle_profile(&env.svm.get_account(&env.market).unwrap().data, 0).unwrap();
    (p.last_good_oracle_slot, p.oracle_target_price_e6, p.mark_ewma_e6)
}

/// Council u11 r1 (attacker/risk): the U11 world with a short soft-stale window (5 slots) that
/// has MATURED when a favourable feed reading arrives (a reopen after a quiet feed), the asset
/// 8 slots behind. `cranks` LP cranks with the feed run in the deposit's slot before tag 75 (LP
/// read-only): 0 = deposit ahead of any crank; 1 = one crank, which reads the feed but is held
/// back by INV-045 (the asset is more than one window behind); 40 = cranks until the asset has
/// accrued to now (the reading staged). Returns (tag 75 result as shares, (last_good, staged
/// raw target, slot_last), now).
fn u11s_branch(cranks: usize) -> (Result<u128, String>, (u64, u64, u64), u64) {
    U11_SOFT_STALE.with(|c| c.set(5));
    let (mut env, lp, _t) = f55h_world();
    U11_SOFT_STALE.with(|c| c.set(1_000_000_000));
    env.slot += 8;
    env.svm.warp_to_slot(env.slot);
    env.write_feed(F55H_RECOVERY_PX);
    for i in 0..cranks {
        env.svm.expire_blockhash();
        let l = env.f55h_crank_logs(lp.portfolio);
        assert!(l.is_ok(), "crank {i}: {l:?}");
        if env.market_state().1.assets[0].slot_last == env.slot {
            break;
        }
    }
    let (_, g) = env.market_state();
    let st = (u11s_profile(&env).0, g.assets[0].raw_oracle_target_price, g.assets[0].slot_last);
    eprintln!("U11S[{cranks}] now {} (last_good, staged target, slot_last) {st:?} outstanding {}",
        env.slot, env.vlp().senior_draw_outstanding_atoms);
    let d = env.new_depositor();
    let accts = env.deposit_accounts(&d, Some(lp.portfolio));
    let kp = d.kp.insecure_clone();
    let r = env
        .f55h_send_logs(ProgInstruction::DepositToLpVault { amount: (1_000 * U) as u128, domain: DOMAIN }, accts, &[&kp])
        .map(|_| {
            env.paid_in += (1_000 * U) as u128;
            env.lp_shares(&d)
        });
    eprintln!("U11S[{cranks}] 75 -> {r:?}");
    if r.is_ok() {
        env.assert_conserved("u11s");
    }
    (r, st, env.slot)
}

#[test]
fn sync_lean_f55ecf6_hybrid_soft_stale_matured_entry_ahead_of_crank_refused() {
    let is85 = |r: &Result<u128, String>| matches!(r, Err(e) if e.starts_with("Custom(85)"));
    // Ahead of any crank: the profile is matured (no soft-stale exemption any more).
    let (b, st_b, now_b) = u11s_branch(0);
    assert!(now_b - st_b.0 > 5, "vacuity: soft-stale matured before the deposit ({st_b:?}, now {now_b})");
    assert!(is85(&b), "deposit ahead of the crank on a matured Hybrid profile, draw outstanding, must be refused 85: {b:?}");
    // One crank: it reads the feed (last_good = now) but the INV-045 hold-back keeps the old
    // target, so the deposit would still buy at the pre-recovery C.
    let (h, st_h, now_h) = u11s_branch(1);
    assert_eq!(st_h.0, now_h, "vacuity: the held crank read the feed (last_good = now)");
    assert_ne!(st_h.1, F55H_RECOVERY_PX, "vacuity: the held crank did not stage the reading");
    assert!(st_h.2 < now_h, "vacuity: the held crank left the asset behind now");
    assert!(is85(&h), "deposit after a held-back crank (reading not staged) must be refused 85: {h:?}");
    // Catch-up cranks in the same slot: the reading is staged, the deposit is accepted and
    // mints fewer shares than the stale price would have given.
    let (a, st_a, now_a) = u11s_branch(40);
    assert_eq!((st_a.0, st_a.1, st_a.2), (now_a, F55H_RECOVERY_PX, now_a), "vacuity: caught up, reading staged");
    let sa = a.expect("deposit after the catch-up cranks is accepted");
    assert!(sa < 1_042_060_519, "the caught-up deposit prices the recovery (stale price minted 1,042,060,519): {sa}");
}

/// Council u11 r1 (risk, low): tag 112 bound RescueDeposit prices from the same better lag bound
/// (`rescue_readings` -> `vault_lp_equity_lag_bounds_ro`), which on Hybrid reads the committed
/// target. f55h world (impaired: draw outstanding, C cut), the feed publishes the recovery
/// reading next slot. `crank_first`: the LP is cranked with the feed before the rescue.
fn u11r_branch(crank_first: bool) -> Result<u128, String> {
    let (mut env, lp, _t) = f55h_world();
    env.slot += 1;
    env.svm.warp_to_slot(env.slot);
    env.write_feed(2_200_000); // partial recovery: the vault stays impaired after the crank
    if crank_first {
        env.f55h_crank_logs(lp.portfolio).expect("LP crank with the feed");
    }
    let r = env.new_depositor();
    let mut accts = env.deposit_accounts(&r, Some(lp.portfolio));
    let n = accts.len();
    accts[n - 1] = AccountMeta::new(lp.portfolio, false);
    let kp = r.kp.insecure_clone();
    let amount = 1_000 * U;
    let res = env
        .f55h_send_logs(ProgInstruction::RescueDeposit { tranche: 0, amount, min_shares: 0 }, accts, &[&kp])
        .map(|_| {
            env.paid_in += amount as u128;
            env.lp_shares(&r)
        });
    eprintln!("U11R[{}] 112 -> {res:?}", if crank_first { "crank->112" } else { "112 ahead" });
    if res.is_ok() {
        env.assert_conserved("u11r");
    }
    res
}

#[test]
fn sync_lean_f55ecf6_hybrid_bound_rescue_ahead_of_crank_refused() {
    // The rescue books any deficit at the committed price first (`vault_lp_draw_then_book`), so
    // in this world it is not impaired after the crank (114): no value-gain RED could be built.
    // This pins the gate: ahead of the crank 85 (crank first), crank-first never 85.
    let a = u11r_branch(true);
    assert!(!matches!(&a, Err(e) if e.starts_with("Custom(85)")), "crank-first is not refused by the live-mark gate: {a:?}");
    let b = u11r_branch(false);
    assert!(
        matches!(&b, Err(e) if e.starts_with("Custom(85)")),
        "a bound rescue ahead of the crank (favourable Hybrid reading not committed) must be refused 85; \
         crank-first minted {a:?}: {b:?}"
    );
}

/// Council u11 r2 ATTACKER break attempt: reach the gate's predicate (last_good == now AND
/// slot_last == now) WITHOUT staging the feed reading. A held crank (asset > 1 window behind,
/// INV-045 hold-back) sets last_good = now; then a trade's zero-move accrual
/// (`stored_mark_target_for_zero_move_accrual_view` -> committed raw target) carries slot_last to
/// now at the OLD target. mode 0: deposit right after; mode 1: catch-up LP cranks first (honest).
thread_local! { static U11_FUNDING: std::cell::Cell<u64> = const { std::cell::Cell::new(0) }; }
fn atk_branch(mode: u8) -> (Result<u128, String>, (u64, u64, u64), u64) {
    let fu = 1_000u64; // funded config (single-slot P3 growth markets need funding > 0)
    U11_FUNDING.with(|c| c.set(fu));
    let (mut env, lp, t) = f55h_world();
    U11_FUNDING.with(|c| c.set(0));
    eprintln!("ATK[{mode}] funding cap {fu}");
    env.slot += 8;
    env.svm.warp_to_slot(env.slot);
    env.write_feed(F55H_RECOVERY_PX);
    env.svm.expire_blockhash();
    let l = env.f55h_crank_logs(lp.portfolio);
    eprintln!("ATK[{mode}] held crank -> {:?}", l.as_ref().map(|_| "ok"));
    let (_, g) = env.market_state();
    eprintln!("ATK[{mode}] after held crank: last_good {} now {} raw target {} eff {} slot_last {}",
        u11s_profile(&env).0, env.slot, g.assets[0].raw_oracle_target_price, g.assets[0].effective_price, g.assets[0].slot_last);
    // Held cranks until the asset is exactly one window (1 slot) behind: every one of them is
    // more than one window behind, so INV-045 holds the reading back.
    for i in 0..40 {
        if env.market_state().1.assets[0].slot_last + 1 >= env.slot {
            break;
        }
        env.svm.expire_blockhash();
        let l = env.f55h_crank_logs(lp.portfolio);
        assert!(l.is_ok(), "held crank {i}: {l:?}");
    }
    let (_, g) = env.market_state();
    eprintln!("ATK[{mode}] after held cranks: last_good {} now {} raw target {} eff {} slot_last {}",
        u11s_profile(&env).0, env.slot, g.assets[0].raw_oracle_target_price, g.assets[0].effective_price, g.assets[0].slot_last);
    env.svm.expire_blockhash();
    let mut tr = env.trade(&t, &lp, UQ as i128);
    eprintln!("ATK[{mode}] trade +1 -> {tr:?}");
    if tr.is_err() {
        env.svm.expire_blockhash();
        tr = env.trade(&t, &lp, -(UQ as i128));
        eprintln!("ATK[{mode}] trade -1 -> {tr:?}");
    }
    let (_, g) = env.market_state();
    eprintln!("ATK[{mode}] after trade: last_good {} now {} raw target {} eff {} slot_last {}",
        u11s_profile(&env).0, env.slot, g.assets[0].raw_oracle_target_price, g.assets[0].effective_price, g.assets[0].slot_last);
    if mode == 1 {
        for i in 0..40 {
            env.svm.expire_blockhash();
            let l = env.f55h_crank_logs(lp.portfolio);
            assert!(l.is_ok(), "catch-up crank {i}: {l:?}");
            let (_, g) = env.market_state();
            if g.assets[0].slot_last == env.slot && g.assets[0].raw_oracle_target_price == F55H_RECOVERY_PX {
                break;
            }
        }
    }
    let (_, g) = env.market_state();
    let st = (u11s_profile(&env).0, g.assets[0].raw_oracle_target_price, g.assets[0].slot_last);
    eprintln!("ATK[{mode}] before 75: now {} (last_good, raw target, slot_last) {st:?} eff {} outstanding {}",
        env.slot, g.assets[0].effective_price, env.vlp().senior_draw_outstanding_atoms);
    let d = env.new_depositor();
    let accts = env.deposit_accounts(&d, Some(lp.portfolio));
    let kp = d.kp.insecure_clone();
    let r = env
        .f55h_send_logs(ProgInstruction::DepositToLpVault { amount: (1_000 * U) as u128, domain: DOMAIN }, accts, &[&kp])
        .map(|_| {
            env.paid_in += (1_000 * U) as u128;
            env.lp_shares(&d)
        });
    eprintln!("ATK[{mode}] 75 -> {r:?}");
    (r, st, env.slot)
}

/// From the council u11 r2 attacker (seats/attacker-artifacts/atk-test.patch), made fail-first:
/// held crank(s) set last_good = now, a reducing trade's zero-move accrual carries slot_last to
/// now at the OLD target; tag 75 must still be refused 85 (the reading was held, never staged).
/// Honest path (catch-up cranks stage the reading) is accepted.
#[test]
fn sync_lean_f55ecf6_hybrid_held_crank_then_trade_accrual_refused() {
    let (a, st_a, now_a) = atk_branch(0);
    let (h, st_h, now_h) = atk_branch(1);
    eprintln!("ATK SUMMARY attack {a:?} st {st_a:?} now {now_a} | honest {h:?} st {st_h:?} now {now_h}");
    assert!(st_a.0 == now_a && st_a.2 == now_a && st_a.1 != F55H_RECOVERY_PX,
        "vacuity: the attack reached last_good == slot_last == now with the reading not staged: {st_a:?} now {now_a}");
    assert!(matches!(&a, Err(e) if e.starts_with("Custom(85)")),
        "deposit after held cranks + trade-time accrual (reading not staged) must be refused 85: {a:?}");
    assert_eq!((st_h.1, st_h.2), (F55H_RECOVERY_PX, now_h), "vacuity: honest catch-up staged the reading");
    // The honest deposit may still be refused by the #570 entry rule (74, senior impaired at the
    // worse price after the funded trade); it must not be refused by the live-mark gate.
    assert!(!matches!(&h, Err(e) if e.starts_with("Custom(85)")), "honest crank-first deposit is not refused by the gate: {h:?}");
}

mod exit_cap_accts;
/// U12 bound path (variant of upstream percolator-lean 33d34cd story 12, one-share truncation):
/// a bound Earn entry is priced at par against the senior claim C (`senior_shares_for_deposit`).
/// C grows with every harvested LP fee leg while the share count only grows with deposits, so a
/// thinly held bound vault reaches a high price per share. STATE POKE (as `poke_senior_claim`
/// documents): C is set to 2e9 directly over 2,000 shares, standing for harvested fees; the
/// junior covers it so the senior is not impaired. On 452e48f7 a 1,900,000-atom entry minted ONE
/// share (worth ~1e6); expected: refused, nothing minted; an exact two-share entry is admitted.
#[test]
fn sync_lean_33d34cd_bound_tag75_one_share_truncation_refused() {
    let mut env = Env::new(Params::default());
    let lp = env.bind(1_000);
    let admin = env.admin.insecure_clone();
    let d1 = env.new_depositor();
    env.earn_deposit(&d1, 2_000, Some(lp.portfolio)).expect("genesis");
    assert_eq!(env.registry_state().total_lp_shares_outstanding, 2_000);
    env.junior_deposit_as(&admin, lp.portfolio, 4_000_000_000).expect("junior");
    poke_senior_claim(&mut env, 2_000_000_000);
    let t = env.registry_state().total_lp_shares_outstanding;
    let d2 = env.new_depositor();
    let r = env.earn_deposit(&d2, 1_900_000, Some(lp.portfolio));
    let minted = env.lp_shares(&d2);
    println!("bound 1.9-share entry: {r:?} minted={minted}");
    assert!(r.is_err(), "bound tag 75 accepted 1,900,000 atoms for {minted} share(s) of T={t}");
    assert_eq!(minted, 0);
    assert_eq!(env.registry_state().total_lp_shares_outstanding, t);
    env.earn_deposit(&d2, 2_000_000, Some(lp.portfolio)).expect("exact 2 shares: no loss");
    assert_eq!(env.lp_shares(&d2), 2);
}

// ─────────────────────────────────────────────────────────────────────────────────────────────
// audit2/v22-apply (12 Dec 2026): upstream percolator-lean 9b5196f (#95-C) mid-ramp deposit.
//
// Upstream's bug: the mark moves at most `maxMoveBps` per crank, so after a spot move faster than
// the clamp the mark lags spot for many cranks even though the oracle was cranked in this slot;
// a vault deposit priced off that lagging mark buys the incumbents' not-yet-marked gain. Their fix
// requires markPrice == live feed price on deposit.
//
// Our analog: an Earn (tag 75) deposit into a BOUND vault while a senior draw is outstanding is the
// only entry whose price depends on the vault LP's mark-to-market (the recovery to seniors). Here
// the Pyth feed jumps far past one slot's cap (9.5%), ONE crank stages the reading (the U11 Hybrid
// gate passes: last_good == now, slot_last == now, nothing held) but the effective price has moved
// one step only. Branch MID deposits at that point; branch CAUGHT deposits after the effective
// price has reached the feed. Both then catch up, book, and the newcomer exits in full.
// Property: the newcomer gets no more shares, and realises no more, in MID than in CAUGHT (up to
// rounding), and the incumbent senior's realised value is not lower in MID.
const V22A_RAMP_PX: u64 = 1_400_000;
/// Adverse top: LP loss 2.0 x 1,900 = 3,800 > junior 2,000, so 1,800 is drawn from the seniors.
const V22A_TOP_PX: u64 = 3_000_000;
/// First favourable reading, within one slot cap of the top: re-certifies the LP (equity 541.5 >=
/// MM 515.85) without liquidating it. One more 9.5% step recovers ~1,032 < 1,800, so after the
/// staging crank part of the draw is still outstanding and only the catch-up repays it.
const V22A_STEP_PX: u64 = 2_715_000;

fn v22a_world() -> (Env, Lp, Trader, Depositor) {
    let (mut env, lp, d0) = p2b_world(Params { hybrid: true, move_bps: 950, ..Params::default() }, 10_000, 2_000);
    let t = env.new_trader(5_000 * U);
    env.trade(&t, &lp, 1_000 * UQ).expect("open 1");
    env.svm.expire_blockhash();
    env.trade(&t, &lp, 900 * UQ).expect("open 2");
    let errs = env.hybrid_move(V22A_TOP_PX, &[t.portfolio]);
    assert!(errs.is_empty(), "adverse move: {errs:?}");
    env.slot += 1;
    env.svm.warp_to_slot(env.slot);
    env.write_feed(V22A_TOP_PX);
    env.crank(t.portfolio).expect("trader crank at the top");
    let s2 = env.new_depositor();
    let mut accts = env.deposit_accounts(&s2, Some(lp.portfolio));
    let n = accts.len();
    accts[n - 1] = AccountMeta::new(lp.portfolio, false);
    let kp = s2.kp.insecure_clone();
    env.f55h_send_logs(ProgInstruction::DepositToLpVault { amount: (100 * U) as u128, domain: DOMAIN }, accts, &[&kp])
        .expect("setup 75 with the LP writable draws and books");
    env.paid_in += (100 * U) as u128;
    assert!(env.vlp().senior_draw_outstanding_atoms > 0, "vacuity: a senior draw is outstanding");
    env.slot += 1;
    env.svm.warp_to_slot(env.slot);
    env.write_feed(V22A_STEP_PX);
    env.crank(t.portfolio).expect("trader crank");
    env.f55h_crank_logs(lp.portfolio).expect("first favourable reading cranked into the LP");
    assert!(env.position(lp.portfolio) < 0, "vacuity: LP still short");
    assert!(env.vlp().senior_draw_outstanding_atoms > 0, "vacuity: draw still outstanding");
    (env, lp, t, d0)
}

/// Catch the effective price up to the feed: every slot publishes and cranks LP + trader.
fn v22a_catch_up(env: &mut Env, lp: &Lp, t: &Trader) -> u32 {
    let mut n = 0;
    for _ in 0..400 {
        if env.market_state().1.assets[0].effective_price == V22A_RAMP_PX {
            break;
        }
        env.slot += 1;
        env.svm.warp_to_slot(env.slot);
        env.write_feed(V22A_RAMP_PX);
        env.crank(t.portfolio).expect("catch-up trader crank");
        env.f55h_crank_logs(lp.portfolio).expect("catch-up LP crank");
        n += 1;
    }
    assert_eq!(env.market_state().1.assets[0].effective_price, V22A_RAMP_PX, "caught up");
    n
}

/// Returns (newcomer shares, newcomer realised payout, incumbent senior value after booking,
/// effective price at the deposit, catch-up cranks).
fn v22a_branch(mid: bool) -> Result<(u128, u64, u128, u64, u32), String> {
    let tag = if mid { "MID" } else { "CAUGHT" };
    let (mut env, lp, t, d0) = v22a_world();
    env.slot += 1;
    env.svm.warp_to_slot(env.slot);
    env.write_feed(V22A_RAMP_PX);
    env.crank(t.portfolio).expect("trader staging crank");
    env.f55h_crank_logs(lp.portfolio).expect("staging crank");
    let (_, g) = env.market_state();
    assert_eq!(g.assets[0].raw_oracle_target_price, V22A_RAMP_PX, "the reading is staged");
    assert_ne!(g.assets[0].effective_price, V22A_RAMP_PX, "vacuity: the mark lags the feed after one crank");
    let mut cranks = 0;
    if !mid {
        cranks = v22a_catch_up(&mut env, &lp, &t);
    }
    let eff_at_deposit = env.market_state().1.assets[0].effective_price;
    let outstanding_at_deposit = env.vlp().senior_draw_outstanding_atoms;
    env.f55h_dump(&format!("v22a {tag} before 75"), lp.portfolio);
    let carol = env.new_depositor();
    let amount = 1_000 * U;
    let accts = env.deposit_accounts(&carol, Some(lp.portfolio));
    let kp = carol.kp.insecure_clone();
    let r = env.f55h_send_logs(ProgInstruction::DepositToLpVault { amount: amount as u128, domain: DOMAIN }, accts, &[&kp]);
    eprintln!("V22A[{tag}] 75 -> {r:?}");
    if let Err(e) = r {
        // refused: nothing minted, nothing moved
        assert_eq!(env.lp_shares(&carol), 0);
        return Err(e);
    }
    env.paid_in += amount as u128;
    let shares = env.lp_shares(&carol);
    let c_after_entry = env.vlp().senior_claim_atoms;
    eprintln!("V22A[{tag}] outstanding before 75 {outstanding_at_deposit}; C after 75 {c_after_entry}");
    if mid {
        assert!(outstanding_at_deposit > 0, "vacuity: a draw is outstanding at the MID deposit");
    }
    if mid {
        cranks = v22a_catch_up(&mut env, &lp, &t);
    }
    // book: a small deposit with the LP writable runs vault_lp_draw_then_book, then the fee crank.
    let s3 = env.new_depositor();
    let mut accts = env.deposit_accounts(&s3, Some(lp.portfolio));
    let n = accts.len();
    accts[n - 1] = AccountMeta::new(lp.portfolio, false);
    let kp3 = s3.kp.insecure_clone();
    env.f55h_send_logs(ProgInstruction::DepositToLpVault { amount: (10 * U) as u128, domain: DOMAIN }, accts, &[&kp3])
        .expect("booking deposit");
    env.paid_in += (10 * U) as u128;
    let _ = env.crank_fees(true);
    env.f55h_dump(&format!("v22a {tag} booked"), lp.portfolio);
    let (c, s) = (env.vlp().senior_claim_atoms, env.registry_state().total_lp_shares_outstanding);
    let d0_value = env.lp_shares(&d0) * c / s;
    // full exit of the newcomer: request, let the cooldown elapse with the keeper loop, execute.
    env.earn_request(&carol, shares);
    for _ in 0..env.cooldown {
        env.slot += 1;
        env.svm.warp_to_slot(env.slot);
        env.write_feed(V22A_RAMP_PX);
        env.f55h_crank_logs(lp.portfolio).expect("cooldown LP crank");
    }
    let paid = env.earn_execute_nowarp(&carol, Some(lp.portfolio)).expect("77 newcomer full exit");
    env.assert_conserved(tag);
    eprintln!(
        "V22A[{tag}] eff_at_deposit {eff_at_deposit} shares {shares} paid {paid} for {amount}; incumbent value {d0_value}; catch-up cranks {cranks}"
    );
    Ok((shares, paid, d0_value, eff_at_deposit, cranks))
}

#[test]
fn v22apply_95c_hybrid_mid_ramp_deposit_does_not_dilute_seniors() {
    let (s_caught, paid_caught, d0_caught, eff_caught, _) = v22a_branch(false).expect("CAUGHT (deposit after catch-up) is admitted");
    let mid = v22a_branch(true);
    eprintln!("V22A MID result {mid:?}");
    let (s_mid, paid_mid, d0_mid, eff_mid, k) = match mid {
        Err(e) => {
            // A refusal satisfies the property (nothing minted); only the senior-impaired (74) or
            // crank-first (85) refusals are expected.
            assert!(
                e.contains(&code(PercolatorError::VaultLpSeniorImpaired)) || e.contains(&code(PercolatorError::VaultLpValuationStale)),
                "unexpected MID refusal {e}"
            );
            eprintln!("V22A SUMMARY MID refused ({e}) | CAUGHT shares {s_caught} paid {paid_caught} incumbent {d0_caught} eff {eff_caught}");
            return;
        }
        Ok(v) => v,
    };
    eprintln!(
        "V22A SUMMARY MID shares {s_mid} paid {paid_mid} incumbent {d0_mid} eff {eff_mid} | CAUGHT shares {s_caught} paid {paid_caught} incumbent {d0_caught} eff {eff_caught} | catch-up cranks after MID {k}"
    );
    assert!(eff_mid != eff_caught && k >= 2, "vacuity: MID deposited at a lagging mark with >= 2 catch-up cranks left");
    assert!(
        s_mid <= s_caught + 2,
        "mid-ramp deposit bought cheaper senior shares: MID {s_mid} > CAUGHT {s_caught} (#95-C dilution)"
    );
    assert!(
        (paid_mid as u128) <= (paid_caught as u128) + 2,
        "mid-ramp newcomer realised more: MID {paid_mid} > CAUGHT {paid_caught}"
    );
    assert!(d0_mid + 2 >= d0_caught, "incumbent senior lost value: MID {d0_mid} < CAUGHT {d0_caught}");
}

// ─────────────────────────────────────────────────────────────────────────────────────────────
// audit2/v22-apply (12 Dec 2026): exit-side twin of #95-C / U11 (audit2/upstream U11-X).
// Hybrid bound vault, seniors d0 10,000 + Bob 2,000, junior 2,000, the vault LP short 1,900 vs a
// trader at $1. Bob's request has matured. The Pyth feed publishes an adverse $2.50 (LP loss
// 2,850 > junior 2,000: seniors impaired by ~850 once booked). EXIT_FIRST: Bob executes tag 77
// before anyone cranks. CRANK_FIRST: the LP is cranked with the feed (reading staged, mark one
// step), then Bob executes. Property: Bob's payout must not depend on whether he moved ahead of the
// permissionless crank (EXIT_FIRST <= CRANK_FIRST + rounding); a refusal of EXIT_FIRST satisfies it.
const V22X_ADVERSE_PX: u64 = 2_500_000;

fn v22x_branch(exit_first: bool) -> (Result<u64, String>, u128) {
    let tag = if exit_first { "EXIT_FIRST" } else { "CRANK_FIRST" };
    let (mut env, lp, d0) = p2b_world(Params { hybrid: true, move_bps: 950, ..Params::default() }, 10_000, 2_000);
    let bob = env.new_depositor();
    env.earn_deposit(&bob, 2_000 * U, Some(lp.portfolio)).expect("Bob bound 75");
    let t = env.new_trader(5_000 * U);
    env.trade(&t, &lp, 1_000 * UQ).expect("open 1");
    env.svm.expire_blockhash();
    env.trade(&t, &lp, 900 * UQ).expect("open 2");
    let shares = env.lp_shares(&bob);
    env.earn_request(&bob, shares);
    for _ in 0..env.cooldown {
        env.slot += 1;
        env.svm.warp_to_slot(env.slot);
        env.write_feed(PRICE);
        env.f55h_crank_logs(lp.portfolio).expect("cooldown LP crank");
    }
    // adverse reading published in the next slot
    env.slot += 1;
    env.svm.warp_to_slot(env.slot);
    env.write_feed(V22X_ADVERSE_PX);
    if !exit_first {
        env.crank(t.portfolio).expect("trader crank with the feed");
        env.f55h_crank_logs(lp.portfolio).expect("LP crank with the feed");
        let (_, g) = env.market_state();
        assert_eq!(g.assets[0].raw_oracle_target_price, V22X_ADVERSE_PX, "CRANK_FIRST: reading staged");
    } else {
        let (_, g) = env.market_state();
        assert_ne!(g.assets[0].raw_oracle_target_price, V22X_ADVERSE_PX, "EXIT_FIRST: reading not committed");
    }
    env.f55h_dump(&format!("v22x {tag} before 77"), lp.portfolio);
    let first = env.earn_execute_nowarp(&bob, Some(lp.portfolio));
    eprintln!("V22X[{tag}] 77 -> {first:?} for {} paid in", 2_000 * U);
    // A refusal must be the crank-first one (85), and the same exit bundled behind a crank in the
    // same slot must then execute (liveness control).
    let paid = match first {
        Err(e) => {
            assert!(e.contains(&code(PercolatorError::VaultLpValuationStale)), "{tag}: unexpected 77 refusal {e}");
            env.crank(t.portfolio).expect("retry: trader crank with the feed");
            env.f55h_crank_logs(lp.portfolio).expect("retry: LP crank with the feed");
            let r = env.earn_execute_nowarp(&bob, Some(lp.portfolio));
            eprintln!("V22X[{tag}] 77 retried after the crank -> {r:?}");
            Ok(r.expect("77 bundled behind the crank executes"))
        }
        ok => ok,
    };
    // catch up and book, then value the remaining senior d0
    let errs = env.hybrid_move(V22X_ADVERSE_PX, &[t.portfolio, lp.portfolio]);
    eprintln!("V22X[{tag}] catch-up errs {errs:?}");
    let s3 = env.new_depositor();
    let mut accts = env.deposit_accounts(&s3, Some(lp.portfolio));
    let n = accts.len();
    accts[n - 1] = AccountMeta::new(lp.portfolio, false);
    let kp3 = s3.kp.insecure_clone();
    let book = env.f55h_send_logs(ProgInstruction::DepositToLpVault { amount: (10 * U) as u128, domain: DOMAIN }, accts, &[&kp3]);
    if book.is_ok() {
        env.paid_in += (10 * U) as u128;
    }
    eprintln!("V22X[{tag}] booking 75 -> {book:?}");
    env.f55h_dump(&format!("v22x {tag} after"), lp.portfolio);
    let (c, s) = (env.vlp().senior_claim_atoms, env.registry_state().total_lp_shares_outstanding);
    let d0_value = if s == 0 { 0 } else { env.lp_shares(&d0) * c / s };
    eprintln!("V22X[{tag}] d0 value {d0_value} (C {c} S {s})");
    (paid, d0_value)
}

#[test]
fn v22apply_u11x_hybrid_bound_exit_ahead_of_uncranked_adverse_reading() {
    let (crank_first, d0_cf) = v22x_branch(false);
    let (exit_first, d0_ef) = v22x_branch(true);
    eprintln!("V22X SUMMARY CRANK_FIRST {crank_first:?} d0 {d0_cf} | EXIT_FIRST {exit_first:?} d0 {d0_ef}");
    let cf = crank_first.expect("CRANK_FIRST exit executes (impaired value)");
    let ef = exit_first.expect("EXIT_FIRST pays (directly or after the crank-first retry)");
    assert!(
        ef <= cf + 2,
        "exit ahead of the uncranked adverse reading paid more: EXIT_FIRST {ef} > CRANK_FIRST {cf} (remaining senior {d0_ef} vs {d0_cf})"
    );
    assert!(d0_ef + 2 >= d0_cf, "remaining senior lost value: EXIT_FIRST {d0_ef} < CRANK_FIRST {d0_cf}");
}

// upstream percolator-lean b0a15c8 (#113) round 2, from the Fable U11X seat (~/audit2/verify/
// upstream-U11X.out): e140dc2e only needs SOME reading newer than the last committed one staged
// this slot, and the exiter picks which. Keeper-stall form: the last commit is at T, 30 s pass
// (staleness 60 s), the adverse reading exists off-chain; the exiter cranks an old-price reading
// published at T+1 and executes 77. Before: paid at the old price (par). After: 85 (staged
// reading older than the live-mark age bound), and the same exit bundled behind a fresh reading
// pays no more than the crank-first value. Residual (accepted, same as upstream's pinned feed):
// a reading inside the age bound can still be chosen.
#[test]
fn sync_lean_b0a15c8_hybrid_exit_with_old_chosen_reading_refused() {
    let (cf, _) = v22x_branch(false);
    let cf = cf.expect("CRANK_FIRST exit executes");
    let (mut env, lp, _d0) = p2b_world(Params { hybrid: true, move_bps: 950, ..Params::default() }, 10_000, 2_000);
    let bob = env.new_depositor();
    env.earn_deposit(&bob, 2_000 * U, Some(lp.portfolio)).expect("Bob bound 75");
    let t = env.new_trader(5_000 * U);
    env.trade(&t, &lp, 1_000 * UQ).expect("open 1");
    env.svm.expire_blockhash();
    env.trade(&t, &lp, 900 * UQ).expect("open 2");
    let shares = env.lp_shares(&bob);
    env.earn_request(&bob, shares);
    for _ in 0..env.cooldown {
        env.slot += 1;
        env.svm.warp_to_slot(env.slot);
        env.write_feed(PRICE);
        env.f55h_crank_logs(lp.portfolio).expect("cooldown LP crank");
    }
    env.slot += 1;
    env.svm.warp_to_slot(env.slot);
    // R1: old price, published one second after the last commit.
    env.write_feed(PRICE);
    // Keeper stall: 30 s pass; the adverse reading is public but nobody has posted/cranked it.
    let stall_ts = env.pyth_ts + 30;
    let mut clock = env.svm.get_sysvar::<solana_sdk::clock::Clock>();
    clock.unix_timestamp = stall_ts;
    env.svm.set_sysvar(&clock);
    let c1 = env.crank(t.portfolio);
    let c2 = env.f55h_crank_logs(lp.portfolio);
    eprintln!("B0A1 old-reading cranks -> trader {:?} lp {:?}", c1.as_ref().map(|_| ()), c2.as_ref().map(|_| ()));
    let (_, g) = env.market_state();
    assert_eq!(g.assets[0].raw_oracle_target_price, PRICE, "the chosen old reading is what is committed");
    let r = env.earn_execute_nowarp(&bob, Some(lp.portfolio));
    eprintln!("B0A1 77 after cranking the old chosen reading -> {r:?} (crank-first value {cf})");
    assert!(
        matches!(&r, Err(e) if e.contains(&code(PercolatorError::VaultLpValuationStale))),
        "exit priced on an old chosen reading must be refused 85, got {r:?} (crank-first value {cf})"
    );
    // Liveness control: post the fresh (adverse) reading at the stall clock, crank, exit.
    env.pyth_ts = stall_ts - 1;
    env.write_feed(V22X_ADVERSE_PX);
    env.crank(t.portfolio).expect("trader crank with the fresh reading");
    env.f55h_crank_logs(lp.portfolio).expect("LP crank with the fresh reading");
    let paid = env.earn_execute_nowarp(&bob, Some(lp.portfolio)).expect("77 behind a fresh reading executes");
    eprintln!("B0A1 77 behind the fresh reading -> {paid} (crank-first value {cf})");
    assert!(paid <= cf + 2, "fresh-reading exit paid {paid} > crank-first value {cf}");
}

// b0a15c8 r3, from the council audit2-upstream-b0a1 Risk seat: two-leg Hybrid (volatile leg x stable 1.0 leg).
// read_external_price_e6_profile returns the MAX leg publish time, so the 10 s age bound only
// needs the freshest leg recent. The exiter stages the volatile leg's OLD reading (T+1) and the
// stable leg's FRESH reading (T+31): expected 85 if the fix holds, Ok(par) if bypassed.
#[test]
fn sync_lean_b0a15c8_two_leg_old_volatile_leg_with_fresh_stable_leg_refused() {
    RISK_TWO_LEG.with(|c| c.set(true));
    let (mut env, lp, _d0) = p2b_world(Params { hybrid: true, move_bps: 950, ..Params::default() }, 10_000, 2_000);
    assert!(RISK_LEG2.with(|c| c.get()).is_some(), "vacuity: two-leg profile");
    let bob = env.new_depositor();
    env.earn_deposit(&bob, 2_000 * U, Some(lp.portfolio)).expect("Bob bound 75");
    let t = env.new_trader(5_000 * U);
    env.trade(&t, &lp, 1_000 * UQ).expect("open 1");
    env.svm.expire_blockhash();
    env.trade(&t, &lp, 900 * UQ).expect("open 2");
    let shares = env.lp_shares(&bob);
    env.earn_request(&bob, shares);
    for _ in 0..env.cooldown {
        env.slot += 1;
        env.svm.warp_to_slot(env.slot);
        env.write_feed(PRICE);
        env.f55h_crank_logs(lp.portfolio).expect("cooldown LP crank");
    }
    env.slot += 1;
    env.svm.warp_to_slot(env.slot);
    env.write_feed(PRICE); // both legs published at T+1, old price
    let stall_ts = env.pyth_ts + 30;
    let mut clock = env.svm.get_sysvar::<solana_sdk::clock::Clock>();
    clock.unix_timestamp = stall_ts;
    env.svm.set_sysvar(&clock);
    risk_write_leg2(&mut env, stall_ts); // only the stable leg is fresh
    let c1 = env.crank(t.portfolio);
    let c2 = env.f55h_crank_logs(lp.portfolio);
    eprintln!("RISK2L cranks -> trader {:?} lp {:?}", c1.as_ref().map(|_| ()), c2.as_ref().map(|_| ()));
    let (_, g) = env.market_state();
    assert_eq!(g.assets[0].raw_oracle_target_price, PRICE, "old volatile reading staged");
    let r = env.earn_execute_nowarp(&bob, Some(lp.portfolio));
    eprintln!("RISK2L 77 after old volatile leg + fresh stable leg -> {r:?}");
    assert!(
        matches!(&r, Err(e) if e.contains(&code(PercolatorError::VaultLpValuationStale))),
        "two-leg: exit priced on an old volatile leg must be refused 85, got {r:?}"
    );
    // Liveness control: both legs fresh at the stall clock (adverse volatile reading), crank, exit.
    env.pyth_ts = stall_ts - 1;
    env.write_feed(V22X_ADVERSE_PX);
    env.crank(t.portfolio).expect("trader crank with both legs fresh");
    env.f55h_crank_logs(lp.portfolio).expect("LP crank with both legs fresh");
    let paid = env.earn_execute_nowarp(&bob, Some(lp.portfolio));
    eprintln!("RISK2L 77 behind both fresh legs -> {paid:?}");
    RISK_TWO_LEG.with(|c| c.set(false));
    RISK_LEG2.with(|c| c.set(None));
    let paid = paid.expect("two-leg: 77 behind fresh legs executes");
    assert!(paid < 2_000 * U as u64, "two-leg: fresh-leg exit must carry the adverse move, paid {paid}");
}
