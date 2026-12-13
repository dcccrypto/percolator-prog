// Skip this integration-test binary when Kani builds the test suite.
#![cfg(not(kani))]
#![allow(dead_code)]
//! J45: off-band AUTH_MARK market (band_bps = 0): the kappa*depth cap does not bind; the \S9.7 lag gate does.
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
        let ctx = Pubkey::new_unique();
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
        let lp_kp = Keypair::new();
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
        let ctx = Pubkey::new_unique();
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

    /// INV-045 setup: crank asset 0 (through `p`) until its accrual reaches the clock (bounded;
    /// each crank call accrues at most one window).
    fn crank_to_clock(&mut self, p: Pubkey) {
        for _ in 0..8 {
            if self.market_state().1.assets[0].slot_last >= self.slot {
                return;
            }
            let r = self.crank(p);
            assert!(r.is_ok() || r.as_ref().unwrap_err().contains("Custom(22)"), "crank_to_clock: {r:?}");
        }
        let a0 = self.market_state().1.assets[0];
        assert!(a0.slot_last >= self.slot, "asset 0 at slot_last {} vs slot {}", a0.slot_last, self.slot);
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

const DEPTH_250: u64 = 250_000_000; // $250 of +-2% depth, e6
const TAKER_CAP: u64 = 30_000_000_000; // $30k margin: the kinked IMR_dyn at u~0.9 needs far more than 10x

#[test]
// NOTE: this was the pre-fix behaviour test (off-band: kappa*depth did NOT bind, the $9k open
// filled in full). After j45 the cap binds on an off-band market with a depth source.
fn j45_offband_depth_cap_now_binds() {
    let mut env = Env::new(growth_params());
    let lp = env.bind(2_000);
    let admin = env.admin.insecure_clone();
    let c_m_atoms: u64 = 10_000_000_000; // $10,000
    env.junior_deposit_as(&admin, lp.portfolio, c_m_atoms).expect("junior $10k");

    // engine band is off on this market (as on every live devnet / app-created market)
    let (_, g0) = env.market_state();
    let band = g0.config.band_bps;
    let gr = growth_rec(&env).expect("growth record");
    println!("J45 band_bps={band} r_gap_bps={} clamp_enforced_for={}", gr.r_gap_bps,
        percolator_prog::growth_v19::clamp_enforced_for(band, gr.r_gap_bps));
    assert_eq!(band, 0, "setup: off-band market");
    assert!(!percolator_prog::growth_v19::clamp_enforced_for(band, gr.r_gap_bps), "setup: clamp NOT enforced");

    // keeper pushes a tiny attested depth (twice, so min(depth, depth_prev) is also $250)
    let p0 = env.eff_price();
    for _ in 0..2 {
        env.next_slot();
        env.push_depth(p0, DEPTH_250).expect("PushAuthMarkDepth mode 1 depth $250");
    }
    let gr = growth_rec(&env).unwrap();
    println!("J45 growth depth_e6={} prev={} last_good={} source_bits={:#x}", gr.depth_e6, gr.depth_prev_e6, gr.depth_last_good_e6, gr.depth_source);
    let kappa_eff_bps = percolator_prog::growth_v19::kappa_eff_bps(5_000, None) as u128;
    let kappa_cap_usd = kappa_eff_bps * (DEPTH_250 as u128) / 10_000 / 1_000_000;
    println!("J45 kappa_eff(0.5-tier, fallback fee)={kappa_eff_bps} bps => kappa*depth would cap at about ${kappa_cap_usd}");

    // ---- 1. (post-fix) taker opens ~0.9 * C_m: clipped by kappa_eff*depth => refused ------------
    let t = env.new_trader(TAKER_CAP);
    let q_open = tokq(env.price, 9_000);
    env.next_slot();
    let r = env.trade_signing_fee(&t, &lp, q_open, GROWTH_FEE);
    println!("J45 [1-fixed] open long $9000 with attested depth $250: {r:?}");
    let capq = percolator_prog::growth_v19::depth_cap_q_kappa(
        percolator_prog::growth_v19::kappa_eff_bps(5_000, None), Some(DEPTH_250), env.price, POS as u128);
    let pos = env.position(t.portfolio);
    println!("J45 [1-fixed] kappa*depth cap {capq} q = ${}; filled {pos}", capq as i128 * env.price as i128 / POS / 1_000_000);
    assert!(pos < q_open, "off-band + depth source: the $9k open must no longer fill in full");
    assert!(pos as u128 <= capq, "filled {pos} above kappa*depth cap {capq}");
    // observed: the TradeCpi clip fills dust (the usable depth is the rate-limited last_good, seeded
    // at T1-1 on the first reading, so the live cap is far below kappa*$250) and returns Ok.
    assert!(pos < q_open / 1_000, "clipped to dust, got {pos}");

    // ---- control: same off-band market, NO depth reading ever (depth_source 0): fills 0.9*C_m ---
    let mut env2 = Env::new(growth_params());
    let lp2 = env2.bind(2_000);
    let admin2 = env2.admin.insecure_clone();
    env2.junior_deposit_as(&admin2, lp2.portfolio, c_m_atoms).expect("junior $10k");
    let gr2 = growth_rec(&env2).expect("growth record");
    assert!(!percolator_prog::growth_v19::depth_ever(gr2.depth_source), "setup: never had depth");
    let t2 = env2.new_trader(TAKER_CAP);
    let q2 = tokq(env2.price, 9_000);
    env2.next_slot();
    let r2 = env2.trade_signing_fee(&t2, &lp2, q2, GROWTH_FEE);
    println!("J45 [control] open $9000 with no depth source: {r2:?}");
    assert!(r2.is_ok(), "never-had-depth off-band market must be unchanged: {r2:?}");
    assert_eq!(env2.position(t2.portfolio), q2, "filled in full");
}

// Lag-gate / round-trip part of the original J45 test, on an off-band market that never had a
// depth reading (mark-only pushes, depth_source 0): byte-for-byte unchanged by the j45 fix.
#[test]
fn j45_offband_depth_cap_and_lag_gate() {
    let mut env = Env::new(growth_params());
    let lp = env.bind(2_000);
    let admin = env.admin.insecure_clone();
    let c_m_atoms: u64 = 10_000_000_000; // $10,000
    env.junior_deposit_as(&admin, lp.portfolio, c_m_atoms).expect("junior $10k");

    // engine band is off on this market (as on every live devnet / app-created market)
    let (_, g0) = env.market_state();
    let band = g0.config.band_bps;
    let gr = growth_rec(&env).expect("growth record");
    println!("J45 band_bps={band} r_gap_bps={} clamp_enforced_for={}", gr.r_gap_bps,
        percolator_prog::growth_v19::clamp_enforced_for(band, gr.r_gap_bps));
    assert_eq!(band, 0, "setup: off-band market");
    assert!(!percolator_prog::growth_v19::clamp_enforced_for(band, gr.r_gap_bps), "setup: clamp NOT enforced");

    // mark-only pushes (no depth reading)
    let p0 = env.eff_price();
    for _ in 0..2 {
        env.next_slot();
        env.push_mark_only(p0).expect("PushAuthMarkDepth mode 1 depth $250");
    }
    let gr = growth_rec(&env).unwrap();
    assert!(!percolator_prog::growth_v19::depth_ever(gr.depth_source), "no depth ever");
    println!("J45 growth depth_e6={} prev={} last_good={} source_bits={:#x}", gr.depth_e6, gr.depth_prev_e6, gr.depth_last_good_e6, gr.depth_source);
    let kappa_eff_bps = percolator_prog::growth_v19::kappa_eff_bps(5_000, None) as u128;
    let kappa_cap_usd = kappa_eff_bps * 0;
    println!("J45 kappa_eff(0.5-tier, fallback fee)={kappa_eff_bps} bps => kappa*depth would cap at about ${kappa_cap_usd}");

    // ---- 1. taker opens a long of ~0.9 * C_m: must SUCCEED -----------------------------------
    let t = env.new_trader(TAKER_CAP);
    let notional_usd: i128 = 9_000;
    let q_open = tokq(env.price, notional_usd);
    env.next_slot();
    let eq_t0 = env.equity_of(t.portfolio);
    let r = env.trade_signing_fee(&t, &lp, q_open, GROWTH_FEE);
    println!("J45 [1] open long ${notional_usd} (0.9*C_m) with no depth source: {r:?}");
    assert!(r.is_ok(), "off-band: an open of 0.9*C_m must not be capped by kappa*depth (~${kappa_cap_usd}); got {r:?}");
    let pos = env.position(t.portfolio);
    println!("J45 [1] taker position q={pos} (requested {q_open}); LP position {}", env.position(lp.portfolio));
    assert_eq!(pos, q_open, "filled in FULL, not clipped to kappa*depth");
    let lp_pf = env.portfolio(lp.portfolio);
    let c_m = percolator_prog::vault_lp_v18::conservative_equity(lp_pf.capital, lp_pf.pnl, lp_pf.fee_credits).unwrap();
    let n_cap = percolator_prog::growth_v19::n_cap_q(c_m, gr.lambda_bps, env.price, POS as u128).unwrap();
    println!("J45 [1] N_cap (lambda*C_m formula, same as the program's off-clamp cap): {n_cap} q = ${} notional ; kappa*depth cap would be ${kappa_cap_usd}; filled ${}",
        n_cap as i128 * env.price as i128 / POS / 1_000_000, pos * env.price as i128 / POS / 1_000_000);
    assert!((pos as u128) <= n_cap, "within the lambda*C_m capacity");
    env.assert_conserved("after open");
    let entry_price = env.eff_price();
    let exec_open = u64::from_le_bytes(env.svm.get_account(&lp.ctx).unwrap().data[CTX_LAST_EXEC_OFF..CTX_LAST_EXEC_OFF + 8].try_into().unwrap());
    let slip_open = pos * (exec_open as i128 - entry_price as i128) / POS;
    println!("J45 [1] matcher exec price at open {exec_open} vs mark {entry_price}: price impact/spread = {slip_open} atoms ({} bps); remaining of the cost is fees", (exec_open as i128 - entry_price as i128) * 10_000 / entry_price as i128);
    let fee_after_open = eq_t0 - env.equity_of(t.portfolio);
    println!("J45 [1] taker equity change on open (fee paid, entry mark {entry_price}): -{fee_after_open} atoms");

    // ---- 2. mark +10%; lag gate ---------------------------------------------------------------
    let target = entry_price + entry_price / 10;
    // INV-045 setup: a changed push needs the asset at most one window (max_accrual_dt_slots = 1)
    // behind, and the same-mark pushes and the open above did not accrue it. Crank it to the clock
    // at the open's slot (price unchanged), so the +10% push one slot later is one window behind.
    env.crank_to_clock(lp.portfolio);
    env.next_slot();
    env.push_mark_only(target).expect("push +10% mark");
    env.crank(lp.portfolio).expect("crank lp");
    env.crank(t.portfolio).expect("crank taker");
    let lagged = env.eff_price();
    println!("J45 [2] target {target}, committed P_last {lagged} (lag {} bps of entry)", (target - lagged) as u128 * 10_000 / entry_price as u128);
    assert!(lagged < target, "P_last lags the target right after the push");

    // new risk-increasing open during the lag: refused
    env.next_slot();
    env.push_mark_only(target).expect("keep depth fresh");
    env.crank(lp.portfolio).expect("crank lp");
    env.crank(t.portfolio).expect("crank taker");
    assert!(env.eff_price() < target, "still lagging");
    let more = env.trade_signing_fee(&t, &lp, tokq(env.price, 100), GROWTH_FEE);
    println!("J45 [2] NEW risk-increasing open during lag: {more:?}");
    assert!(more.is_err(), "a new risk-increasing open must be refused while P_last lags the target");
    let msg = more.clone().unwrap_err();
    println!("J45 [2] observed refusal code: {}", msg.split("Custom(").nth(1).map(|s| format!("Custom({}", s.split(')').next().unwrap_or(""))+")").unwrap_or(msg.clone()));
    assert!(msg.contains("Custom(21)"), "expected Custom(21) lag gate, got {msg}");
    assert_eq!(env.position(t.portfolio), q_open, "refused open changed nothing");

    // taker may CLOSE a slice during the lag (unfavourable side: exits at the lagging price)
    let slice = q_open / 10;
    env.next_slot();
    env.push_mark_only(target).expect("keep depth fresh");
    env.crank(lp.portfolio).expect("crank lp");
    env.crank(t.portfolio).expect("crank taker");
    let slice_exit_price = env.eff_price();
    let closed = env.trade_signing_fee(&t, &lp, -slice, GROWTH_FEE);
    let exec_slice = u64::from_le_bytes(env.svm.get_account(&lp.ctx).unwrap().data[CTX_LAST_EXEC_OFF..CTX_LAST_EXEC_OFF + 8].try_into().unwrap());
    println!("J45 [2] matcher exec price for the slice close {exec_slice} (P_last {slice_exit_price})");
    println!("J45 [2] close 10% slice during lag at P_last {slice_exit_price}: {closed:?}");
    assert!(closed.is_ok(), "closing (reducing) must stay allowed during the lag: {closed:?}");
    assert_eq!(env.position(t.portfolio), q_open - slice, "slice closed");

    // ---- warp until P_last reaches the target ---------------------------------------------------
    let mut steps = 0;
    while env.eff_price() != target && steps < 1_000 {
        env.next_slot();
        env.push_mark_only(target).expect("push");
        env.crank(lp.portfolio).expect("crank lp");
        env.crank(t.portfolio).expect("crank taker");
        steps += 1;
    }
    println!("J45 [2] P_last reached target {} after {steps} more slots", env.eff_price());
    assert_eq!(env.eff_price(), target, "P_last converged to the target");

    // new open is allowed again once P_last == target (control for the gate)
    env.next_slot();
    env.push_mark_only(target).expect("push");
    env.crank(lp.portfolio).expect("crank");
    env.crank(t.portfolio).expect("crank");
    let rest = q_open - slice;
    let r = env.trade_signing_fee(&t, &lp, -rest, GROWTH_FEE);
    let exec_rest = u64::from_le_bytes(env.svm.get_account(&lp.ctx).unwrap().data[CTX_LAST_EXEC_OFF..CTX_LAST_EXEC_OFF + 8].try_into().unwrap());
    println!("J45 [2] matcher exec price for the final close {exec_rest} (P_last {target})");
    println!("J45 [2] close remaining long at target: {r:?}");
    r.expect("close remaining long");
    assert_eq!(env.position(t.portfolio), 0, "flat");
    for _ in 0..3 {
        env.next_slot();
        env.push_mark_only(target).expect("push");
        env.crank(lp.portfolio).expect("crank");
        let _ = env.crank(t.portfolio); // flat taker: the crank may report nothing to do
    }
    env.assert_conserved("after close");

    // realised gain: slice at slice_exit_price, rest at target; entry at entry_price
    let eq_t1 = env.equity_of(t.portfolio);
    let gain = eq_t1 - eq_t0;
    let val = |q: i128, px: u64, ent: u64| q * (px as i128 - ent as i128) / POS; // atoms (6-dec) per q at lot price
    let expect_gross = val(slice, slice_exit_price, entry_price) + val(rest, target, entry_price);
    let full_gross = val(q_open, target, entry_price);
    println!("J45 [2] taker equity {eq_t0} -> {eq_t1}: realised gain {gain} atoms (${:.2})", gain as f64 / 1e6);
    println!("J45 [2] gross at 10% on full notional = {full_gross} ; gross with slice closed at lagging {slice_exit_price} = {expect_gross}; total fees+slippage = {}", expect_gross - gain);
    // Decompose with the matcher's REAL exec prices (the taker trades at exec price, not at the mark).
    let open_fee = fee_after_open - slip_open; // equity paid on open that is not price impact
    let exec_gross = val(slice, exec_slice, exec_open) + val(rest, exec_rest, exec_open);
    let close_fees = exec_gross - open_fee - gain; // whatever is left: close-side fees + rounding
    println!("J45 [2] open fee (non-impact) {open_fee} atoms = {} bps of notional; exec-price gross {exec_gross}; close-side fees+rounding {close_fees}",
        open_fee * 10_000 / (notional_usd * 1_000_000));
    println!("J45 [2] SUMMARY gain {gain} vs notional*10% {full_gross}: shortfall {} = open fee {open_fee} + impact(open) {slip_open} + impact(close)/lag {} + close fees {close_fees}",
        full_gross - gain, full_gross - exec_gross - slip_open);
    assert!(gain > 0 && gain <= full_gross, "gain {gain} must be positive and below the gross 10% ({full_gross})");
    // tolerance: close-side fees + rounding <= $5 (observed value printed above)
    let tol_close = 5_000_000;
    assert!(close_fees.abs() <= tol_close, "close fees+rounding {close_fees} exceed tolerance {tol_close}");
    // the open fee is the 4% utilisation toll at u~0.87; cap it at 5% of notional
    assert!(open_fee >= 0 && open_fee <= notional_usd * 1_000_000 * 5 / 100, "open fee {open_fee} above 5% of notional");
    // and the whole round trip within 6% of notional of the ideal 10% (fee 4% + 2 x ~0.36% impact + lag slice)
    assert!(full_gross - gain <= notional_usd * 1_000_000 * 6 / 100, "shortfall {} above 6% of notional", full_gross - gain);
}

#[test]
fn j45_band_market_depth_cap_binds() {
    // 3. BAND market (band_bps = 100, r_gap == G(band) => clamp enforced): same tiny depth.
    let mut env = Env::new(Params { band: Some(100), ..growth_params() });
    let lp = env.bind(2_000);
    let admin = env.admin.insecure_clone();
    env.junior_deposit_as(&admin, lp.portfolio, 10_000_000_000).expect("junior $10k");
    let (_, g0) = env.market_state();
    let band = g0.config.band_bps;
    let gr = growth_rec(&env).expect("growth record");
    let enforced = percolator_prog::growth_v19::clamp_enforced_for(band, gr.r_gap_bps);
    println!("J45-band band_bps={band} r_gap_bps={} (G(band)={:?}) clamp_enforced_for={enforced}", gr.r_gap_bps, percolator_prog::growth_v19::band_r_gap_bps(band));
    assert!(enforced, "setup: clamp-enforced band market");
    let p0 = env.eff_price();
    for _ in 0..2 {
        env.next_slot();
        env.push_depth(p0, DEPTH_250).expect("PushAuthMarkDepth mode 1 depth $250");
    }
    let gr = growth_rec(&env).unwrap();
    println!("J45-band growth depth_e6={} prev={} last_good={} source_bits={:#x}", gr.depth_e6, gr.depth_prev_e6, gr.depth_last_good_e6, gr.depth_source);
    let t = env.new_trader(TAKER_CAP);
    let q_open = tokq(env.price, 9_000);
    env.next_slot();
    let r = env.trade_signing_fee(&t, &lp, q_open, GROWTH_FEE);
    println!("J45-band open long $9000 (0.9*C_m) with depth $250: {}", match &r { Ok(()) => "Ok".to_string(), Err(e) => e.split("InstructionError").nth(1).unwrap_or(e).chars().take(40).collect() });
    let pos = env.position(t.portfolio);
    println!("J45-band taker position after attempt: q={pos} = ${} notional (requested ${})", pos * env.price as i128 / POS / 1_000_000, 9_000);
    // kappa*depth cap = kappa_eff * depth / price, kappa_eff = min(kappa_tier 50%, 0.5*101.5*fee) ~ 2.53% => ~$6
    let capq = percolator_prog::growth_v19::depth_cap_q_kappa(
        percolator_prog::growth_v19::kappa_eff_bps(5_000, None), Some(DEPTH_250), env.price, POS as u128);
    println!("J45-band kappa*depth cap = {capq} q = ${}", capq as i128 * env.price as i128 / POS / 1_000_000);
    // the open must NOT go through in full: either refused, or clipped to <= kappa*depth cap
    assert!(pos < q_open, "band market: the 0.9*C_m open must be clipped/refused by kappa*depth; got the full {pos}");
    assert!(pos as u128 <= capq as u128, "filled {pos} above kappa*depth cap {capq}");
    // the refusal is the clip landing below the band minimum leg (10 tokens): Custom(113)
    let msg = r.clone().unwrap_err();
    assert!(msg.contains("Custom(113)"), "expected PriceBandLegBelowMinNotional (113): clip to ~$6 < $10 min leg; got {msg}");
    assert_eq!(PercolatorError::PriceBandLegBelowMinNotional as u32, 113);
}
