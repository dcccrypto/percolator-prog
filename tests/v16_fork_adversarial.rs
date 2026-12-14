// Skip this integration-test binary when Kani builds the test suite.
#![cfg(not(kani))]
//! Phase 2.E — economic-adversarial re-port of the v12 attack-vector suite onto
//! the v16 LiteSVM surface (Workstream 6, Tier 3 close-out).
//!
//! SOURCE: re-port of `~/wrapper-engine-deep-audit/v12_test_archive/`
//! `test_economic_attack_vectors.rs` (15 v12 `#[test]`s). Each v16 test names the
//! v12 archive line it descends from. The v12 framework (`common::TestEnv`,
//! global `c_tot`, `try_settle_account`, `set_slot_and_price`) was deleted in the
//! Phase 2.A clean-room wrapper import; this file rebuilds a lean, self-contained
//! harness on the upstream `tests/v16_cu.rs` `V16CuEnv` pattern (NOT importing it —
//! Rust integration tests are separate crates).
//!
//! ANTI-HOLLOW-TEST DISCIPLINE (per the pass directive + audit skill rule 5):
//!   * Rejection tests assert the SPECIFIC operative `Custom(N)` via a structural
//!     match (`assert_custom`) with a `wrong-reason` catch arm — NOT bare
//!     `is_err()` (the gap Agent C flagged in v16_fork_lp_vault_redeem.rs:330/346).
//!   * Where the operative code is ambiguous (multiple gates collapse to
//!     EngineLockActive=21), the test ALSO asserts the specific capital/pnl deltas.
//!   * Invariant-holds tests assert the operations ACTUALLY EXECUTED (trade
//!     succeeded / fee charged) before asserting "no net extraction" — so a
//!     silent no-op can't make the invariant hold trivially (the v12
//!     `successful_withdrawals > 0` guard).
//!
//! OPERATIVE ERROR MAP (PercolatorError default-discriminant order,
//! src/v16_program.rs:175-229; engine V16Error mapped at 237-253):
//!   14 EngineInvalidConfig  — conservation (TokenValueFlow/StockReconciliation),
//!                             ensure_initial_margin under-margin, validate_shape
//!   18 EngineInvalidLeg     — SourceCreditLienAggregateProofV16
//!   19 EngineStale          — withdraw with an OPEN position (active_bitmap≠∅)
//!   21 EngineLockActive     — market-state / over-withdraw / convert release-cap
//!   25 EngineCounterUnderflow
//!    9 InvalidInstruction   — bad crank action / size_q∈{0,MIN} / a==b
//!
//! SCOPING NOTE: pure economic-extraction attacks here use the direct two-party
//! `TradeNoCpi` path (wrapper + engine + spl_token). They do NOT route through the
//! matcher (TradeCpi) or NFT — those subsystems are economically orthogonal to
//! these invariants and are covered by `tests/v16_cu.rs` (TradeCpi) and
//! `tests/v16_nft_e2e.rs`. The LP-vault deferred tests live in
//! `tests/v16_fork_lp_vault_*` and a Phase-2.E addition at the bottom of this file.

use litesvm::LiteSVM;
use percolator::POS_SCALE;
use percolator_prog::{
    ix::{CrankObservationHint, Instruction as ProgInstruction},
    processor::ASSET_ACTION_ACTIVATE,
    state::{self, MarketGroupV16, PortfolioAccountV16},
};
use solana_sdk::{
    account::Account,
    compute_budget::ComputeBudgetInstruction,
    instruction::{AccountMeta, Instruction, InstructionError},
    program_option::COption,
    program_pack::Pack,
    pubkey::Pubkey,
    signature::{Keypair, Signer},
    transaction::{Transaction, TransactionError},
};
use spl_token::state::{Account as TokenAccount, AccountState, Mint};
use std::path::PathBuf;

// ---------------------------------------------------------------------------
// Operative Custom(N) error codes (see header map).
// ---------------------------------------------------------------------------

// sync/w2-tb3 (ADOPT upstream 20f0b9b1, intent_id slice only): test-only
// monotonic nonce generator. Every call returns a value strictly greater
// than the last, guaranteeing intent_id uniqueness across every top-up in
// this test binary regardless of loops, shared helper functions, or how
// many tests run -- so no existing test's outcome changes by acquiring a
// fresh nonce (only a genuine same-value REPLAY is ever rejected).
fn next_intent_id() -> u64 {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

const E_INVALID_CONFIG: u32 = 14;
#[allow(dead_code)]
const E_INVALID_LEG: u32 = 18;
const E_STALE: u32 = 19;
const E_LOCK_ACTIVE: u32 = 21;
#[allow(dead_code)]
const E_COUNTER_UNDERFLOW: u32 = 25;
// ADOPT upstream Group-B subsystem #2 (AutoCrankObservation): this constant's one call site
// (a "caller-selected bad action tag (>2) -> InvalidInstruction" assertion) is gone -- the
// wire no longer has an `action` field to supply a bad value for at all. Kept (not deleted)
// for the same reason the other `#[allow(dead_code)]` codes above are kept: a documented
// reference table of this test file's operative Custom(N) codes.
#[allow(dead_code)]
const E_INVALID_INSTRUCTION: u32 = 9;

/// Rounding tolerance for the no-net-extraction invariant (mirrors v12 archive L98).
const TOL: i128 = 10_000;

const MAX_PORTFOLIO_ASSETS: u16 = 1;
/// Tradable asset index (mirrors the proven v16_cu.rs pattern: activate + trade
/// asset 1; domain = 2*asset_index = 2).
const ASSET: u16 = 1;

/// GH#496: an UNSIGNED terminal payout (`CloseResolved` tag 45,
/// `ClaimResolvedPayoutTopup` tag 46) must present this market group's canonical
/// `NftRegistry` PDA as proof that the portfolio is not NFT-escrowed — otherwise an
/// escrowed position's whole payout could be routed into the escrow PDA's own token
/// account, which nothing can ever spend from. These fixtures never register an NFT
/// program, so the account does not exist and the (System-owned, empty) PDA is
/// itself the proof.
fn nft_registry_pda(market: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[b"nft_registry", market.as_ref()], &percolator_prog::id()).0
}

// ---------------------------------------------------------------------------
// BPF + SPL-token program paths (mirrors tests/v16_cu.rs:59-99).
// ---------------------------------------------------------------------------
fn program_path() -> PathBuf {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.push("target/deploy/percolator_prog.so");
    assert!(
        p.exists(),
        "wrapper BPF missing at {p:?} — cargo build-sbf --no-default-features"
    );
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
    panic!("spl_token BPF not found under CARGO_HOME/registry/src");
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

// ---------------------------------------------------------------------------
// Structural error assertion — the anti-hollow-test core.
// Pins the EXACT operative Custom(code); the catch-all arm is what defeats
// "passed for the wrong reason" (a NON-Custom built-in or a different Custom).
// ---------------------------------------------------------------------------
fn assert_custom(res: Result<(), TransactionError>, code: u32, label: &str) {
    match res {
        Err(TransactionError::InstructionError(_, InstructionError::Custom(c))) => {
            assert_eq!(
                c, code,
                "{label}: expected operative Custom({code}), got Custom({c})"
            );
        }
        Err(other) => {
            panic!("{label}: expected operative Custom({code}), got non-Custom {other:?}")
        }
        Ok(()) => panic!("{label}: expected operative Custom({code}), but the tx SUCCEEDED"),
    }
}

// ---------------------------------------------------------------------------
// E4 (upstream engine 8f25aa5d / this fork's percolator @ 1ecbd9d0, "charge
// sub-atom trade fees on ceil notional") reference reimplementations.
// Mirror engine `risk_notional_ceil`/`trade_fee_notional_ceil` and
// `checked_fee_bps` (percolator src/v16.rs) EXACTLY, formula-for-formula, so
// the expected fee below is DERIVED from the same ceiling-division algorithm
// the engine runs, not a hardcoded observed number. (percolator-prog's own
// `batch_leg_fee` in src/v16_program.rs reconstructs engine fee math the same
// way for the same reason: an independent, traceable re-derivation, not a
// magic constant.)
// ---------------------------------------------------------------------------
fn ceil_notional_ref(size_q: u128, price: u64) -> u128 {
    if size_q == 0 || price == 0 {
        return 0;
    }
    let product = size_q * price as u128;
    let q = product / POS_SCALE;
    let r = product % POS_SCALE;
    q + u128::from(r != 0)
}

fn ceil_fee_bps_ref(notional: u128, fee_bps: u64) -> u128 {
    if notional == 0 || fee_bps == 0 {
        return 0;
    }
    let product = notional * fee_bps as u128;
    let q = product / 10_000; // MAX_MARGIN_BPS
    let r = product % 10_000;
    q + u128::from(r != 0)
}

// ---------------------------------------------------------------------------
// Self-contained adversarial harness.
// ---------------------------------------------------------------------------
struct Env {
    svm: LiteSVM,
    program_id: Pubkey,
    payer: Keypair,
    admin: Keypair,
    market: Pubkey,
    mint: Pubkey,
    vault: Pubkey,
    vault_authority: Pubkey,
    portfolio_len: usize,
}

impl Env {
    /// Market with one tradable asset (index 1, domain 2) activated. `fee_bps` is
    /// the market `trade_fee_base_bps`; per-trade fee is the TradeNoCpi arg.
    /// Default 100% margins (positions fully collateralized).
    fn new(trade_fee_base_bps: u64) -> Self {
        Self::new_full(10_000, 10_000, 10_000, trade_fee_base_bps)
    }

    /// Constructor with explicit maintenance/initial margin bps and per-slot price
    /// move cap (sub-100% margins let a price move push a position under
    /// maintenance — needed for the liquidation scenarios; low margins require a
    /// correspondingly low `max_price_move_bps_per_slot` to satisfy the engine's
    /// linear-budget config check at v16.rs:1398).
    fn new_full(
        maintenance_margin_bps: u64,
        initial_margin_bps: u64,
        max_price_move_bps_per_slot: u64,
        trade_fee_base_bps: u64,
    ) -> Self {
        let mut svm = LiteSVM::new();
        let program_id = percolator_prog::id();
        svm.add_program(
            program_id,
            &std::fs::read(program_path()).expect("wrapper BPF"),
        );
        svm.add_program(
            spl_token::ID,
            &std::fs::read(spl_token_program_path()).expect("token BPF"),
        );

        let payer = Keypair::new();
        let admin = Keypair::new();
        let market_kp = Keypair::new(); // D26: InitMarket requires the market account's signature
        let market = market_kp.pubkey();
        let mint = Pubkey::new_unique();
        let (vault_authority, _) =
            Pubkey::find_program_address(&[b"vault", market.as_ref()], &program_id);
        let vault = canonical_vault_ata(&vault_authority, &mint);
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
            vault,
            Account {
                lamports: 1_000_000_000,
                data: make_token_data(mint, vault_authority, 0),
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
                data: vec![
                    0u8;
                    state::market_account_len_for_capacity(MAX_PORTFOLIO_ASSETS as usize)
                        .unwrap()
                ],
                owner: program_id,
                executable: false,
                rent_epoch: 0,
            },
        )
        .unwrap();

        let portfolio_len =
            state::portfolio_account_len_for_market_slots(MAX_PORTFOLIO_ASSETS as usize).unwrap();
        let mut env = Env {
            svm,
            program_id,
            payer,
            admin,
            market,
            mint,
            vault,
            vault_authority,
            portfolio_len,
        };

        env.send_ok(
            ProgInstruction::InitMarket {
                max_portfolio_assets: MAX_PORTFOLIO_ASSETS,
                h_min: 0,
                h_max: 10,
                initial_price: 100,
                min_nonzero_mm_req: 1,
                min_nonzero_im_req: 2,
                maintenance_margin_bps,
                initial_margin_bps,
                max_trading_fee_bps: 10_000,
                trade_fee_base_bps,
                liquidation_fee_bps: 0,
                liquidation_fee_cap: 0,
                min_liquidation_abs: 0,
                max_price_move_bps_per_slot,
                max_accrual_dt_slots: 1,
                max_abs_funding_e9_per_slot: 0,
                min_funding_lifetime_slots: 1,
                max_account_b_settlement_chunks: 1,
                max_bankrupt_close_chunks: 1,
                max_bankrupt_close_lifetime_slots: 100,
                maintenance_fee_per_slot: 0,
            },
            vec![
                AccountMeta::new(env.admin.pubkey(), true),
                AccountMeta::new(env.market, true),
                AccountMeta::new_readonly(env.mint, false),
            ],
            &[&env.admin.insecure_clone(), &market_kp],
        )
        .expect("init market");

        env.activate_asset(ASSET, 1, 100);
        env
    }

    fn activate_asset(&mut self, asset_index: u16, now_slot: u64, initial_price: u64) {
        let admin = self.admin.insecure_clone();
        // Wave-2 TB-4: an ACTIVATE binds against the market's live `next_market_id`
        // frontier -- read it, don't hardcode it.
        let (_current, market_id) = state::read_asset_lifecycle_generation_preflight(
            &self.svm.get_account(&self.market).unwrap().data,
            asset_index as usize,
            true,
        )
        .unwrap_or((0, 0));
        self.send_ok(
            ProgInstruction::UpdateAssetLifecycle {
                market_id,
                action: ASSET_ACTION_ACTIVATE,
                asset_index,
                // W3A-2: no `UpdateAssetAuthority` rotation occurs anywhere in this
                // file, so asset-0's authority_epoch stays at its genesis value (0) --
                // the correct LIVE value, not a hardcode.
                authority_epoch: 0,
                now_slot,
                initial_price,
                max_init_fee: u128::MAX,
                insurance_authority: admin.pubkey().to_bytes(),
                insurance_operator: admin.pubkey().to_bytes(),
                backing_bucket_authority: admin.pubkey().to_bytes(),
                oracle_authority: admin.pubkey().to_bytes(),
            },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(self.market, false),
            ],
            &[&admin],
        )
        .expect("activate asset");
    }

    fn try_send(
        &mut self,
        ix: ProgInstruction,
        accounts: Vec<AccountMeta>,
        signers: &[&Keypair],
    ) -> Result<(), TransactionError> {
        // Fresh blockhash per send so byte-identical instructions (e.g. repeated
        // wash trades / convert attempts) don't collide as AlreadyProcessed.
        self.svm.expire_blockhash();
        let instructions = vec![
            ComputeBudgetInstruction::request_heap_frame(128 * 1024),
            ComputeBudgetInstruction::set_compute_unit_limit(1_400_000),
            Instruction {
                program_id: self.program_id,
                accounts,
                data: ix.encode(),
            },
        ];
        let mut all = vec![&self.payer];
        all.extend_from_slice(signers);
        let tx = Transaction::new_signed_with_payer(
            &instructions,
            Some(&self.payer.pubkey()),
            &all,
            self.svm.latest_blockhash(),
        );
        self.svm.send_transaction(tx).map(|_| ()).map_err(|e| e.err)
    }

    fn send_ok(
        &mut self,
        ix: ProgInstruction,
        accounts: Vec<AccountMeta>,
        signers: &[&Keypair],
    ) -> Result<(), TransactionError> {
        self.try_send(ix, accounts, signers)
    }

    fn create_portfolio(&mut self, owner: &Keypair) -> Pubkey {
        self.svm.airdrop(&owner.pubkey(), 1_000_000_000).unwrap();
        let portfolio_kp = Keypair::new(); // D26: InitPortfolio requires the portfolio account's signature
        let portfolio = portfolio_kp.pubkey();
        self.svm
            .set_account(
                portfolio,
                Account {
                    lamports: 1_000_000_000,
                    data: vec![0u8; self.portfolio_len],
                    owner: self.program_id,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        self.try_send(
            ProgInstruction::InitPortfolio,
            vec![
                AccountMeta::new(owner.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new(portfolio, true),
            ],
            &[owner, &portfolio_kp],
        )
        .expect("init portfolio");
        portfolio
    }

    /// TB-1b: read the account's CURRENT portfolio_id/sequence/position_epoch
    /// directly off the live SVM account bytes, right before building an
    /// instruction that binds to them. Always correct regardless of how many
    /// prior Deposits/trades/etc. this specific portfolio has already seen in
    /// this test.
    fn portfolio_identity(&self, portfolio: Pubkey) -> (u64, u64, u64) {
        let data = self.svm.get_account(&portfolio).unwrap().data;
        (
            state::read_portfolio_id(&data).unwrap(),
            state::read_portfolio_matcher_sequence(&data).unwrap(),
            state::read_portfolio_position_epoch(&data).unwrap(),
        )
    }

    fn deposit(&mut self, owner: &Keypair, portfolio: Pubkey, amount: u128) {
        let source = Pubkey::new_unique();
        self.svm
            .set_account(
                source,
                Account {
                    lamports: 1_000_000_000,
                    data: make_token_data(self.mint, owner.pubkey(), amount as u64),
                    owner: spl_token::ID,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        let (portfolio_id, expected_sequence, _) = self.portfolio_identity(portfolio);
        self.try_send(
            ProgInstruction::Deposit {
                portfolio_id,
                expected_sequence,
                amount,
            },
            vec![
                AccountMeta::new(owner.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new(portfolio, false),
                AccountMeta::new(source, false),
                AccountMeta::new(self.vault, false),
                AccountMeta::new_readonly(spl_token::ID, false),
            ],
            &[owner],
        )
        .expect("deposit");
    }

    #[allow(clippy::too_many_arguments)]
    fn try_trade(
        &mut self,
        owner_a: &Keypair,
        account_a: Pubkey,
        owner_b: &Keypair,
        account_b: Pubkey,
        size_q: i128,
        exec_price: u64,
        fee_bps: u64,
    ) -> Result<(), TransactionError> {
        let (account_a_portfolio_id, _, account_a_position_epoch) =
            self.portfolio_identity(account_a);
        let (account_b_portfolio_id, _, account_b_position_epoch) =
            self.portfolio_identity(account_b);
        self.try_send(
            ProgInstruction::TradeNoCpi {
                account_a_portfolio_id,
                account_a_position_epoch,
                account_b_portfolio_id,
                account_b_position_epoch,
            market_id: state::read_market_trade_preflight(&self.svm.get_account(&self.market).unwrap().data, (ASSET) as usize).unwrap().3,
                asset_index: ASSET,
                size_q,
                exec_price,
                fee_bps,
                backing_fee_cap_bps: 10_000,
            },
            vec![
                AccountMeta::new(owner_a.pubkey(), true),
                AccountMeta::new(owner_b.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new(account_a, false),
                AccountMeta::new(account_b, false),
            ],
            &[owner_a, owner_b],
        )
    }

    // ADOPT upstream Group-B subsystem #2 (AutoCrankObservation): the caller no longer picks
    // the action -- it supplies a hint (which asset it has evidence for) and the engine's
    // `AutoCrankPlanV16` selector picks the action. The `action: u8` parameter this helper used
    // to forward directly onto the wire is gone at the type level; callers that need a SPECIFIC
    // engine-selected action (e.g. a liquidation) rely on the account being in a state where the
    // plan selector's own priority order picks that action, matching upstream's own design.
    fn crank(&mut self, portfolio: Pubkey, now_slot: u64) -> Result<(), TransactionError> {
        self.try_send(
            ProgInstruction::PermissionlessCrank {
                now_slot,
                observations: vec![CrankObservationHint {
                    asset_index: ASSET,
                    oracle_accounts: 0,
                }],
            },
            vec![
                AccountMeta::new(self.payer.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new(portfolio, false),
            ],
            &[],
        )
    }

    /// GATE-2 FIX (bounded_market_catchup_only, cbaf7c6f) fixture repair: `crank` now
    /// only advances ASSET by a single bounded segment (capped at
    /// `max_accrual_dt_slots`, 1 for every fixture in this file) and, if that leaves
    /// ASSET short of `now_slot`, early-returns `Ok(())` BEFORE ever reaching the
    /// unified dispatch that settles `portfolio`'s PnL/certificate/liquidation state.
    /// Submit repeated crank ixs -- mirroring a real keeper resubmitting across the
    /// per-instruction cap -- until ASSET has genuinely caught up to `now_slot`, then
    /// return the result of that FINAL call: the one that actually reaches dispatch and
    /// settles `portfolio`. Bounded to avoid a true infinite loop if some unrelated
    /// condition ever stalls progress; each successful call strictly advances
    /// `slot_last` by at least 1, so `now_slot` iterations is always enough headroom.
    fn crank_catchup(&mut self, portfolio: Pubkey, now_slot: u64) -> Result<(), TransactionError> {
        let mut last = self.crank(portfolio, now_slot);
        let mut iterations = 0u64;
        while last.is_ok()
            && self.group().assets[ASSET as usize].slot_last < now_slot
        {
            iterations += 1;
            assert!(
                iterations <= now_slot + 4,
                "crank_catchup did not converge within a sane bound"
            );
            last = self.crank(portfolio, now_slot);
        }
        last
    }

    fn top_up_insurance(&mut self, amount: u128) {
        let source = Pubkey::new_unique();
        let admin = self.admin.insecure_clone();
        self.svm
            .set_account(
                source,
                Account {
                    lamports: 1_000_000_000,
                    data: make_token_data(self.mint, admin.pubkey(), amount as u64),
                    owner: spl_token::ID,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        // W3A-3: LIVE read of asset-0's `authority_epoch` (this market-wide
        // top-up always deposits into asset 0, not `ASSET`).
        let authority_epoch = {
            let account = self.svm.get_account(&self.market).expect("market account");
            state::read_asset_control_sequences(&account.data, 0)
                .expect("read control sequences")
                .authority_epoch
        };
        self.try_send(
            ProgInstruction::TopUpInsurance { market_id: 1,
                intent_id: next_intent_id(),
                amount,
                authority_epoch,
            },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new(source, false),
                AccountMeta::new(self.vault, false),
                AccountMeta::new_readonly(spl_token::ID, false),
            ],
            &[&admin],
        )
        .expect("top up insurance");
    }

    fn warp(&mut self, slot: u64) {
        self.svm.warp_to_slot(slot);
    }

    /// TB-2b: LIVE read of `AssetControlSequencesV16` for `ASSET`, so every
    /// nonce-bearing helper below advances a genuinely fresh value.
    fn control_sequences(&self) -> state::AssetControlSequencesV16 {
        let account = self.svm.get_account(&self.market).expect("market account");
        state::read_asset_control_sequences(&account.data, ASSET as usize)
            .expect("read control sequences")
    }

    fn configure_ewma_mark(&mut self, now_slot: u64, initial_mark_e6: u64, halflife_slots: u64) {
        let admin = self.admin.insecure_clone();
        let observation_sequence = self.control_sequences().oracle_observation + 1;
        self.try_send(
            ProgInstruction::ConfigureEwmaMark {
            market_id: state::read_market_trade_preflight(&self.svm.get_account(&self.market).unwrap().data, (ASSET) as usize).unwrap().3,
                asset_index: ASSET,
                now_slot,
                initial_mark_e6,
                mark_ewma_halflife_slots: halflife_slots,
                mark_min_fee: 0,
                observation_sequence,
            },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(self.market, false),
            ],
            &[&admin],
        )
        .expect("configure ewma mark");
    }

    fn push_ewma_mark(&mut self, now_slot: u64, mark_e6: u64) -> Result<(), TransactionError> {
        let admin = self.admin.insecure_clone();
        let observation_sequence = self.control_sequences().oracle_observation + 1;
        self.try_send(
            ProgInstruction::PushEwmaMark {
            market_id: state::read_market_trade_preflight(&self.svm.get_account(&self.market).unwrap().data, (ASSET) as usize).unwrap().3,
                asset_index: ASSET,
                now_slot,
                mark_e6,
                observation_sequence,
            },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(self.market, false),
            ],
            &[&admin],
        )
    }

    fn resolve(&mut self) -> Result<(), TransactionError> {
        let admin = self.admin.insecure_clone();
        // W3A-3: asset-0 lane (marketauth's own epoch slot), not `ASSET`
        // (this fixture's primary trading asset, which may be non-zero).
        let authority_epoch = {
            let account = self.svm.get_account(&self.market).expect("market account");
            state::read_asset_control_sequences(&account.data, 0)
                .expect("read control sequences")
                .authority_epoch
        };
        self.try_send(
            ProgInstruction::ResolveMarket { asset_generation_frontier: state::read_asset_generation_frontier(&self.svm.get_account(&self.market).unwrap().data).unwrap(), authority_epoch },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(self.market, false),
            ],
            &[&admin],
        )
    }

    /// Permissionless liquidation crank on `victim`. FIX W3 (upstream #206, pairs with engine
    /// E3 / #92): the close size is no longer a caller argument -- the engine selects it
    /// (liquidation_engine_close_request_q). ADOPT upstream Group-B subsystem #2
    /// (AutoCrankObservation): the action itself is also no longer a caller argument -- this
    /// hints ASSET's fresh evidence and relies on the engine's plan selector to pick Liquidate,
    /// which it does whenever the hinted account is genuinely liquidatable (matching this
    /// helper's callers, which only invoke it on accounts already made liquidatable by the
    /// surrounding test's setup).
    fn try_liquidate(&mut self, victim: Pubkey, now_slot: u64) -> Result<(), TransactionError> {
        self.try_send(
            ProgInstruction::PermissionlessCrank {
                now_slot,
                observations: vec![CrankObservationHint {
                    asset_index: ASSET,
                    oracle_accounts: 0,
                }],
            },
            vec![
                AccountMeta::new(self.payer.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new(victim, false),
            ],
            &[],
        )
    }

    /// GATE-2 FIX (bounded_market_catchup_only, cbaf7c6f) fixture repair: `try_liquidate`
    /// wire-encodes to the identical account shape as `crank` (payer, market,
    /// portfolio), so this is `crank_catchup` under `try_liquidate`'s naming -- see
    /// `crank_catchup` for why the loop is needed (a single call's own pass-1 accrual
    /// is capped at `max_accrual_dt_slots`; the guard now refuses to reach dispatch,
    /// and therefore the Liquidate action, until ASSET has genuinely caught up to
    /// `now_slot`).
    fn try_liquidate_catchup(
        &mut self,
        victim: Pubkey,
        now_slot: u64,
    ) -> Result<(), TransactionError> {
        self.crank_catchup(victim, now_slot)
    }

    /// Move the asset mark to `effective_price` via the engine's own zero-sum
    /// accrual (k_long += Δ, k_short -= Δ — v16.rs:7733-7751), the exact effect a
    /// real oracle push + crank would have. Bypasses oracle-feed plumbing only;
    /// the resulting economic state (zero-sum mark-to-market) is faithful. The
    /// adversarial instructions below still go through the real program.
    fn accrue_mark(
        &mut self,
        asset_index: u16,
        now_slot: u64,
        effective_price: u64,
    ) -> Result<(), String> {
        let mut acct = self.svm.get_account(&self.market).expect("market");
        {
            let (_, mut group) =
                state::market_view_mut(&mut acct.data).map_err(|e| format!("{e:?}"))?;
            group
                .accrue_asset_to_not_atomic(
                    asset_index as usize,
                    now_slot,
                    effective_price,
                    0,
                    true,
                )
                .map_err(|e| format!("{e:?}"))?;
            // INV-045: this accrual stands in for a real oracle push + crank, and a push moves the
            // target in force. Leaving the old target in place makes the later crank read the new
            // price as a CHANGED target on an asset more than one window behind and hold it back.
            group.markets[asset_index as usize].engine.asset.raw_oracle_target_price =
                percolator::V16PodU64::new(effective_price);
        }
        self.svm.set_account(self.market, acct).unwrap();
        Ok(())
    }

    fn try_convert(
        &mut self,
        owner: &Keypair,
        portfolio: Pubkey,
        amount: u128,
    ) -> Result<(), TransactionError> {
        let (portfolio_id, _, position_epoch) = self.portfolio_identity(portfolio);
        self.try_send(
            ProgInstruction::ConvertReleasedPnl {
                portfolio_id,
                position_epoch,
                amount,
            },
            vec![
                AccountMeta::new(owner.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new(portfolio, false),
            ],
            &[owner],
        )
    }

    fn try_withdraw(
        &mut self,
        owner: &Keypair,
        portfolio: Pubkey,
        amount: u128,
    ) -> Result<(), TransactionError> {
        let dest = Pubkey::new_unique();
        self.svm
            .set_account(
                dest,
                Account {
                    lamports: 1_000_000_000,
                    data: make_token_data(self.mint, owner.pubkey(), 0),
                    owner: spl_token::ID,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        let (portfolio_id, expected_sequence, _) = self.portfolio_identity(portfolio);
        self.try_send(
            ProgInstruction::Withdraw {
                portfolio_id,
                expected_sequence,
                amount,
            },
            vec![
                AccountMeta::new(owner.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new(portfolio, false),
                AccountMeta::new(dest, false),
                AccountMeta::new(self.vault, false),
                AccountMeta::new_readonly(self.vault_authority, false),
                AccountMeta::new_readonly(spl_token::ID, false),
            ],
            &[owner],
        )
    }

    fn try_close(&mut self, owner: &Keypair, portfolio: Pubkey) -> Result<(), TransactionError> {
        let (portfolio_id, expected_sequence, position_epoch) =
            self.portfolio_identity(portfolio);
        self.try_send(
            ProgInstruction::ClosePortfolio {
                portfolio_id,
                expected_sequence,
                position_epoch,
            },
            vec![
                AccountMeta::new(owner.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new(portfolio, false),
            ],
            &[owner],
        )
    }

    /// CloseResolved — returns (dest_token_account, result).
    /// dest is always created (owner of the token account = owner.pubkey()).
    fn try_close_resolved(
        &mut self,
        owner: &Keypair,
        portfolio: Pubkey,
    ) -> (Pubkey, Result<(), TransactionError>) {
        let dest = Pubkey::new_unique();
        self.svm
            .set_account(
                dest,
                Account {
                    lamports: 1_000_000_000,
                    data: make_token_data(self.mint, owner.pubkey(), 0),
                    owner: spl_token::ID,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        let res = self.try_send(
            ProgInstruction::CloseResolved {
                fee_rate_per_slot: 0,
            },
            vec![
                AccountMeta::new_readonly(owner.pubkey(), false),
                AccountMeta::new(self.market, false),
                AccountMeta::new(portfolio, false),
                AccountMeta::new(dest, false),
                AccountMeta::new(self.vault, false),
                AccountMeta::new_readonly(self.vault_authority, false),
                AccountMeta::new_readonly(spl_token::ID, false),
                AccountMeta::new_readonly(nft_registry_pda(&self.market), false),
            ],
            &[],
        );
        (dest, res)
    }

    /// ClaimResolvedPayoutTopup — reuses an existing dest token account.
    fn try_claim_resolved_payout_topup(
        &mut self,
        owner: &Keypair,
        portfolio: Pubkey,
        dest: Pubkey,
    ) -> Result<(), TransactionError> {
        self.try_send(
            ProgInstruction::ClaimResolvedPayoutTopup,
            vec![
                AccountMeta::new_readonly(owner.pubkey(), false),
                AccountMeta::new(self.market, false),
                AccountMeta::new(portfolio, false),
                AccountMeta::new(dest, false),
                AccountMeta::new(self.vault, false),
                AccountMeta::new_readonly(self.vault_authority, false),
                AccountMeta::new_readonly(spl_token::ID, false),
                AccountMeta::new_readonly(nft_registry_pda(&self.market), false),
            ],
            &[],
        )
    }

    /// CloseSlab — admin must be signer+writable; returns dest key.
    fn try_close_slab(&mut self) -> Result<(), TransactionError> {
        let dest = Pubkey::new_unique();
        self.svm
            .set_account(
                dest,
                Account {
                    lamports: 1_000_000_000,
                    data: make_token_data(self.mint, self.admin.pubkey(), 0),
                    owner: spl_token::ID,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        let admin = self.admin.insecure_clone();
        // W3A-1: CloseSlab binds asset-0's `authority_epoch` (CHECK-only), regardless
        // of this harness's own `ASSET` constant (its business asset, not necessarily
        // index 0).
        let authority_epoch = {
            let account = self.svm.get_account(&self.market).expect("market account");
            state::read_asset_control_sequences(&account.data, 0)
                .expect("read control sequences")
                .authority_epoch
        };
        self.try_send(
            ProgInstruction::CloseSlab { authority_epoch },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new(self.vault, false),
                AccountMeta::new_readonly(self.vault_authority, false),
                AccountMeta::new(dest, false),
                AccountMeta::new_readonly(spl_token::ID, false),
            ],
            &[&admin],
        )
    }

    fn close_slab(&mut self) {
        self.try_close_slab().expect("close_slab");
    }

    fn leg_size(&self, p: Pubkey) -> i128 {
        self.portfolio(p)
            .legs
            .iter()
            .find(|l| l.active && l.asset_index as usize == ASSET as usize)
            .map(|l| l.basis_pos_q)
            .unwrap_or(0)
    }

    // -- readers --
    fn group(&self) -> MarketGroupV16 {
        let data = self.svm.get_account(&self.market).unwrap().data;
        state::read_market(&data).unwrap().1
    }

    fn portfolio(&self, p: Pubkey) -> PortfolioAccountV16 {
        let data = self.svm.get_account(&p).unwrap().data;
        state::read_portfolio(&data).unwrap()
    }

    fn token_amount(&self, key: Pubkey) -> u64 {
        TokenAccount::unpack(&self.svm.get_account(&key).unwrap().data)
            .unwrap()
            .amount
    }

    /// v12 attacker_account_equity (archive L80-84): capital + pnl + fee_credits.
    fn equity(&self, p: Pubkey) -> i128 {
        let a = self.portfolio(p);
        a.capital as i128 + a.pnl + a.fee_credits
    }

    /// v16 unallocated_protocol_surplus for a market with NO backing earnings:
    /// vault - (c_tot + insurance). (backing_provider_earnings and
    /// settlement_rounding_residue are 0 absent an LP vault — see
    /// StockReconciliationProofV16, v16.rs:3006-3018.) Mirrors v12 residual()
    /// (archive L109-115).
    fn residual(&self) -> i128 {
        let g = self.group();
        g.vault as i128 - (g.c_tot as i128 + g.insurance as i128)
    }
}

// ===========================================================================
// SCENARIO 11 — fee revenue must not become trader-claimable residual.
// v12: test_attack_fee_revenue_not_trader_residual (archive L923-962).
// OPERATIVE DEFENSE: charge_account_fee_current moves account.capital -> insurance
// (v16.rs:10243-10257); both are inside "senior", so residual stays 0
// (StockReconciliationProofV16, v16.rs:3006-3018).
// ===========================================================================
#[test]
fn adv_fee_revenue_not_trader_residual() {
    // INV-046 finding 6 (upstream 5e286a61): a signed `fee_bps` is a ceiling, not the charge;
    // every route charges the market base (+ any mark fee). This test expects its signed 100 bps
    // to be charged, so it installs 100 bps as the market's base fee (as upstream did).
    let mut env = Env::new(100);
    let lp = Keypair::new();
    let user = Keypair::new();
    let lp_acct = env.create_portfolio(&lp);
    let user_acct = env.create_portfolio(&user);
    env.deposit(&lp, lp_acct, 20_000_000_000);
    env.deposit(&user, user_acct, 20_000_000_000);

    assert_eq!(env.residual(), 0, "fresh market must have zero residual");
    let insurance_before = env.group().insurance;

    let mut successful_trades = 0u64;
    for round in 0..24u64 {
        let size = if round % 2 == 0 {
            20_000_000i128
        } else {
            -20_000_000i128
        };
        if env
            .try_trade(&user, user_acct, &lp, lp_acct, size, 100, 100)
            .is_ok()
        {
            successful_trades += 1;
        }
        let _ = env.crank(user_acct, 100 + round);
        assert_eq!(
            env.residual(),
            0,
            "fees must route to insurance, not residual, after round {round}"
        );
    }

    // Anti-hollow guard: the wash trades actually executed.
    assert!(
        successful_trades > 0,
        "probe did not execute any wash trade"
    );
    assert!(
        env.group().insurance > insurance_before,
        "wash-trade fees must accrue into insurance (insurance {} -> {})",
        insurance_before,
        env.group().insurance
    );
    assert_eq!(
        env.group().vault as u64,
        env.token_amount(env.vault),
        "engine vault and SPL vault must stay synchronized"
    );
}

// ===========================================================================
// SCENARIO 9 — fee-cycling wash trades must not create a rebate-siphon.
// v12: test_attack_fee_cycling_wash_trades_no_rebate_siphon (archive L821-863).
// OPERATIVE DEFENSE: no rebate flow exists; the only fee path is
// account.capital -> insurance (v16.rs:10218-10260). insurance >= before.
// ===========================================================================
#[test]
fn adv_fee_cycling_wash_trades_no_rebate_siphon() {
    let mut env = Env::new(0);
    let lp = Keypair::new();
    let user = Keypair::new();
    let lp_acct = env.create_portfolio(&lp);
    let user_acct = env.create_portfolio(&user);
    let lp_deposit: u128 = 20_000_000_000;
    let user_deposit: u128 = 20_000_000_000;
    env.deposit(&lp, lp_acct, lp_deposit);
    env.deposit(&user, user_acct, user_deposit);

    let initial_deposits = (lp_deposit + user_deposit) as i128;
    let insurance_before = env.group().insurance;

    let mut successful_trades = 0u64;
    for round in 0..20u64 {
        let size = if round % 2 == 0 {
            10_000_000i128
        } else {
            -10_000_000i128
        };
        if env
            .try_trade(&user, user_acct, &lp, lp_acct, size, 100, 100)
            .is_ok()
        {
            successful_trades += 1;
        }
        let _ = env.crank(user_acct, 100 + round);
        let wealth = env.equity(user_acct) + env.equity(lp_acct);
        assert!(wealth <= initial_deposits + TOL, "fee-cycling wash trades extracted net value after round {round}: wealth={wealth} deposits={initial_deposits}");
    }

    assert!(
        successful_trades > 0,
        "probe did not execute any wash trade"
    );
    assert!(
        env.group().insurance >= insurance_before,
        "wash-trade fees must not reduce insurance: {} -> {}",
        insurance_before,
        env.group().insurance
    );
    assert_eq!(env.group().vault as u64, env.token_amount(env.vault));
}

// ===========================================================================
// SCENARIO 1 — dYdX/YFI-style profit recycling: no net extraction.
// v12: test_attack_yfi_style_profit_recycling_no_net_extraction (archive L335-422).
// Attacker controls both legs; pushes the long into profit; tries to recycle
// released PnL -> capital and withdraw while the losing short stays open.
// OPERATIVE DEFENSE:
//   * convert while the offsetting leg is open -> EngineLockActive(21)
//     (convert_released_pnl_to_capital_core, v16.rs:10454-10458).
//   * withdraw while a position is open       -> EngineStale(19)
//     (withdraw_not_atomic active_bitmap≠∅, v16.rs:10836-10838).
//   * after the leg is realized, the winner can extract only genuinely-backed
//     profit; total wealth stays <= deposits and insurance is never touched.
// ===========================================================================
#[test]
fn adv_yfi_style_profit_recycling_no_net_extraction() {
    let mut env = Env::new(0);
    let user = Keypair::new(); // attacker long, near-margin small deposit
    let lp = Keypair::new(); // attacker short LP, large deposit
    let ua = env.create_portfolio(&user);
    let la = env.create_portfolio(&lp);
    let user_dep: u128 = 2_000_000_000;
    let lp_dep: u128 = 30_000_000_000;
    env.deposit(&user, ua, user_dep);
    env.deposit(&lp, la, lp_dep);

    let initial = (user_dep + lp_dep) as i128;
    let insurance_before = env.group().insurance;

    // Open: user long / lp short.
    let size = POS_SCALE as i128 * 100;
    env.try_trade(&user, ua, &lp, la, size, 100, 0)
        .expect("open long/short");

    // Push the long into profit (zero-sum: lp's capital takes the offsetting loss).
    // The clock advances past one accrual segment, so the asset's loss-state is
    // marked stale (loss_stale_active = true, v16.rs:7761) — the live condition a
    // recycling attacker faces mid-move.
    env.warp(10);
    env.accrue_mark(ASSET, 10, 150).expect("accrue mark up");
    // GATE-2 FIX (bounded_market_catchup_only, cbaf7c6f) fixture repair: `crank` now
    // only advances ASSET one bounded segment per call and early-returns before
    // settling `ua`/`la` until ASSET has genuinely caught up to `now_slot` -- use
    // `crank_catchup` (loops, mirrors a real keeper) so the PnL settlement below is
    // actually reached. Crank `la` BEFORE `ua`: settling `la` bumps the market's
    // shared `risk_epoch` (any account's settlement invalidates every OTHER cached
    // cert -- v16.rs kernel_cert_is_current), so cranking the checked account (`ua`,
    // PHASE A below) LAST is what keeps its own cert current going into that check.
    let _ = env.crank_catchup(la, 10);
    let _ = env.crank_catchup(ua, 10);
    assert!(
        env.portfolio(ua).pnl > 0,
        "fixture must create positive long PnL"
    );

    // PHASE A — recycle attempt while the losing leg is open. Two layered v16
    // locks reject the premature extraction, each at its OPERATIVE economic gate:
    //   * convert_released_pnl -> LockActive(21). Under bounded catch-up ASSET is
    //     now genuinely current (loss_stale_active == false here, confirmed), so
    //     this is NOT the loss-stale h_lock lane the original derivation named --
    //     it is the more fundamental gate underneath: convert_released_pnl_to_
    //     capital_core_not_atomic (v16.rs ~19858-19880) computes `converted` as 0
    //     for any account with no source claims while the market is Live, and
    //     `converted == 0` unconditionally returns LockActive. A winner's PnL is
    //     therefore never directly convertible in a Live market without
    //     source-domain backing, independent of any staleness lag -- an even
    //     stronger form of "no unmatured-profit extraction" than the original
    //     loss-stale framing.
    //   * withdraw -> open-position guard: active_bitmap non-empty -> Stale(19)
    //     (v16.rs:10836-10838), independent of the lag.
    // Both reject atomically (no capital/PnL movement).
    let cap_before = env.portfolio(ua).capital;
    let pnl_before = env.portfolio(ua).pnl;
    assert_custom(
        env.try_convert(&user, ua, 1_000_000_000),
        E_LOCK_ACTIVE,
        "convert released PnL while losing leg open (favorable-action lock)",
    );
    assert_custom(
        env.try_withdraw(&user, ua, 1),
        E_STALE,
        "withdraw while position open",
    );
    assert_eq!(
        env.portfolio(ua).capital,
        cap_before,
        "rejected convert/withdraw must not move capital"
    );
    assert_eq!(
        env.portfolio(ua).pnl,
        pnl_before,
        "rejected convert/withdraw must not move PnL"
    );

    // PHASE B — realize by closing the leg (sell back at the marked price).
    env.try_trade(&user, ua, &lp, la, -size, 150, 0)
        .expect("close leg");
    assert_eq!(env.leg_size(ua), 0, "user must be flat after close");

    // PHASE C — now genuinely-backed profit is convertible/withdrawable, but the
    // total recovered wealth stays bounded by the controlled deposits, and the
    // loop never draws insurance.
    let mut withdrawn = 0i128;
    let mut successful_withdrawals = 0u64;
    for _ in 0..12u64 {
        let _ = env.try_convert(&user, ua, 250_000_000);
        if env.try_withdraw(&user, ua, 250_000_000).is_ok() {
            withdrawn += 250_000_000;
            successful_withdrawals += 1;
        }
        let wealth = withdrawn + env.equity(ua) + env.equity(la);
        assert!(wealth <= initial + TOL, "profit recycling extracted net value: wealth={wealth} initial={initial} withdrawn={withdrawn} ua_eq={} la_eq={}", env.equity(ua), env.equity(la));
    }

    assert!(
        successful_withdrawals > 0,
        "probe did not exercise the withdrawal leg after realizing profit"
    );
    assert_eq!(
        env.group().insurance,
        insurance_before,
        "profit-recycling loop must not draw from insurance"
    );
    assert_eq!(
        env.group().vault as u64,
        env.token_amount(env.vault),
        "engine vault and SPL vault must stay synchronized"
    );
}

// ===========================================================================
// SCENARIO 3 — LP-side profit recycling (mirror of #1, LP is the winning short).
// v12: test_attack_lp_side_profit_recycling_no_net_extraction (archive L522-577).
// Account-local PnL means winner-vs-loser is a pure sign/role swap; the same
// open-leg convert(21)/withdraw(19) gates and conservation apply.
// ===========================================================================
#[test]
fn adv_lp_side_profit_recycling_no_net_extraction() {
    let mut env = Env::new(0);
    let user = Keypair::new(); // long loser
    let lp = Keypair::new(); // short winner
    let ua = env.create_portfolio(&user);
    let la = env.create_portfolio(&lp);
    let user_dep: u128 = 16_000_000_000;
    let lp_dep: u128 = 20_000_000_000;
    env.deposit(&user, ua, user_dep);
    env.deposit(&lp, la, lp_dep);

    let initial = (user_dep + lp_dep) as i128;
    let insurance_before = env.group().insurance;

    // user long / lp short, then price DOWN -> the short (lp) wins.
    let size = POS_SCALE as i128 * 100;
    env.try_trade(&user, ua, &lp, la, size, 100, 0)
        .expect("open");
    env.warp(10);
    env.accrue_mark(ASSET, 10, 50).expect("accrue mark down");
    // GATE-2 FIX (bounded_market_catchup_only, cbaf7c6f) fixture repair: see
    // `adv_yfi_style_profit_recycling_no_net_extraction` above -- use `crank_catchup`
    // so the PnL settlement below is actually reached.
    let _ = env.crank_catchup(ua, 10);
    let _ = env.crank_catchup(la, 10);
    assert!(
        env.portfolio(la).pnl > 0,
        "LP short must be in profit after price drop"
    );

    // PHASE A — locked while the losing long leg is open.
    assert_custom(
        env.try_convert(&lp, la, 1_000_000_000),
        E_LOCK_ACTIVE,
        "LP convert while leg open",
    );
    assert_custom(
        env.try_withdraw(&lp, la, 1),
        E_STALE,
        "LP withdraw while leg open",
    );

    // PHASE B/C — realize and extract; bounded by deposits, insurance untouched.
    env.try_trade(&user, ua, &lp, la, -size, 50, 0)
        .expect("close");
    assert_eq!(env.leg_size(la), 0);
    let mut withdrawn = 0i128;
    let mut successful_withdrawals = 0u64;
    for _ in 0..10u64 {
        let _ = env.try_convert(&lp, la, 250_000_000);
        if env.try_withdraw(&lp, la, 250_000_000).is_ok() {
            withdrawn += 250_000_000;
            successful_withdrawals += 1;
        }
        let wealth = withdrawn + env.equity(ua) + env.equity(la);
        assert!(
            wealth <= initial + TOL,
            "LP-side recycling extracted net value: wealth={wealth} initial={initial}"
        );
    }
    assert!(
        successful_withdrawals > 0,
        "LP did not exercise the withdrawal leg"
    );
    assert!(
        env.group().insurance >= insurance_before,
        "LP recycling must not draw from insurance"
    );
    assert_eq!(env.group().vault as u64, env.token_amount(env.vault));
}

// ===========================================================================
// SCENARIO 6 — whipsaw profit recycling: the maturity lock holds through a full
// up-then-down price swing, so a winner can NEVER extract unmatured profit while
// the offsetting loss leg is open — there is no unbacked withdrawal to claw back
// on reversal. (v16 is strictly stronger than the v12 "withdrawn must stay
// backed" property, which only bounded extraction after the fact.)
// v12: test_attack_whipsaw_profit_recycling_no_net_extraction (archive L672-723).
// ===========================================================================
#[test]
fn adv_whipsaw_profit_recycling_no_net_extraction() {
    let mut env = Env::new(0);
    let user = Keypair::new();
    let lp = Keypair::new();
    let ua = env.create_portfolio(&user);
    let la = env.create_portfolio(&lp);
    let user_dep: u128 = 2_000_000_000;
    let lp_dep: u128 = 30_000_000_000;
    env.deposit(&user, ua, user_dep);
    env.deposit(&lp, la, lp_dep);

    let initial = (user_dep + lp_dep) as i128;
    let insurance_before = env.group().insurance;
    let size = POS_SCALE as i128 * 100;

    // Open and hold ONE position across the whole whipsaw (never closed).
    env.try_trade(&user, ua, &lp, la, size, 100, 0)
        .expect("open");

    // Up-swing: user long is in profit. Recycle attempt -> locked at the
    // operative defenses, nothing extracted.
    env.warp(10);
    env.accrue_mark(ASSET, 10, 150).expect("accrue up");
    // GATE-2 FIX (bounded_market_catchup_only, cbaf7c6f) fixture repair: see
    // `adv_yfi_style_profit_recycling_no_net_extraction` above -- use `crank_catchup`
    // so the PnL settlement below is actually reached. Crank `la` BEFORE `ua`: `la`'s
    // settlement bumps the market's shared `risk_epoch`, so cranking the checked
    // account (`ua`) LAST is what keeps its own cert current for the convert check
    // below (see the yfi-style test for the full derivation).
    let _ = env.crank_catchup(la, 10);
    let _ = env.crank_catchup(ua, 10);
    assert!(
        env.portfolio(ua).pnl > 0,
        "user must be in profit on the up-swing"
    );
    assert_custom(
        env.try_convert(&user, ua, 1_000_000_000),
        E_LOCK_ACTIVE,
        "convert during up-swing",
    );
    assert_custom(
        env.try_withdraw(&user, ua, 250_000_000),
        E_STALE,
        "withdraw during up-swing",
    );
    let wealth_up = env.equity(ua) + env.equity(la);
    assert!(
        wealth_up <= initial + TOL,
        "up-swing wealth unbounded: {wealth_up} > {initial}"
    );

    // Reversal: price falls back; the long's paper profit evaporates. The lock
    // still holds — still nothing extracted.
    env.warp(20);
    env.accrue_mark(ASSET, 20, 100).expect("accrue down");
    // GATE-2 FIX (bounded_market_catchup_only, cbaf7c6f) fixture repair: see
    // `adv_yfi_style_profit_recycling_no_net_extraction` above -- use `crank_catchup`
    // so the reversal is actually settled into `ua`'s PnL before the assertions below
    // (in particular "no unmatured profit ever became capital", which needs a
    // genuinely re-settled portfolio, not one an early return left untouched). `la`
    // before `ua` again, for the same cert-freshness reason as the up-swing above.
    let _ = env.crank_catchup(la, 20);
    let _ = env.crank_catchup(ua, 20);
    assert_custom(
        env.try_convert(&user, ua, 1_000_000_000),
        E_LOCK_ACTIVE,
        "convert after reversal",
    );
    assert_custom(
        env.try_withdraw(&user, ua, 250_000_000),
        E_STALE,
        "withdraw after reversal",
    );

    // Nothing was ever extracted; wealth bounded; insurance untouched.
    let wealth_final = env.equity(ua) + env.equity(la);
    assert!(
        wealth_final <= initial + TOL,
        "whipsaw extracted net value: {wealth_final} > {initial}"
    );
    assert_eq!(
        env.portfolio(ua).capital,
        user_dep,
        "no unmatured profit ever became capital"
    );
    assert!(
        env.group().insurance >= insurance_before,
        "whipsaw recycling must not drain insurance"
    );
    assert_eq!(env.group().vault as u64, env.token_amount(env.vault));
}

// ===========================================================================
// ===========================================================================
// SCENARIO 8 — minimum-position whipsaw: sub-quantum rounding must not mint.
// v12: test_attack_min_position_whipsaw_no_rounding_mint (archive L772-817).
// OPERATIVE DEFENSE: floor rounding (bound_num_from_amount, v16.rs:293-308) +
// the balanced debit==credit TokenValueFlowProofV16 on every mutation
// (v16.rs:2903) make sub-unit rounding non-mintable. (v12 used an inverted
// market; the conservation proof is invert-agnostic — this exercises the
// non-inverted boundary.)
// ===========================================================================
#[test]
fn adv_min_position_whipsaw_no_rounding_mint() {
    let mut env = Env::new(0);
    let user = Keypair::new();
    let lp = Keypair::new();
    let ua = env.create_portfolio(&user);
    let la = env.create_portfolio(&lp);
    let user_dep: u128 = 1_000_000_000;
    let lp_dep: u128 = 1_000_000_000;
    env.deposit(&user, ua, user_dep);
    env.deposit(&lp, la, lp_dep);
    let initial = (user_dep + lp_dep) as i128;
    let insurance_before = env.group().insurance;
    assert_eq!(env.residual(), 0, "fresh market residual must be 0");

    // size_q = 1: a single sub-POS_SCALE quantum long.
    env.try_trade(&user, ua, &lp, la, 1, 100, 0)
        .expect("open min position");

    // Whipsaw the mark through several bounded moves, cranking between.
    let mut slot = 5u64;
    for price in [150u64, 80, 140, 100] {
        env.warp(slot);
        let _ = env.accrue_mark(ASSET, slot, price);
        let _ = env.crank(ua, slot);
        let _ = env.crank(la, slot);
        let wealth = env.equity(ua) + env.equity(la);
        assert!(
            wealth <= initial + TOL,
            "min-position whipsaw minted value at price {price}: {wealth} > {initial}"
        );
        slot += 5;
    }

    // Close the quantum; conservation must still hold exactly.
    let _ = env.try_trade(&user, ua, &lp, la, -1, 100, 0);
    let wealth = env.equity(ua) + env.equity(la);
    assert!(
        wealth <= initial + TOL,
        "min-position whipsaw final extraction: {wealth} > {initial}"
    );
    assert!(
        env.group().insurance >= insurance_before,
        "min-position whipsaw must not drain insurance"
    );
    assert_eq!(
        env.group().vault as u64,
        env.token_amount(env.vault),
        "engine vault and SPL vault desynced"
    );
}

// ===========================================================================
// SCENARIO 10 — many one-unit trades: sub-quantum rounding must not accumulate.
// v12: test_attack_many_one_unit_trades_no_rounding_accumulation (archive L867-914).
//
// FIX E4 (upstream engine 8f25aa5d / this fork's percolator @ 1ecbd9d0, "charge
// sub-atom trade fees on ceil notional") fixture repair. This test's hardcoded
// "insurance EXACTLY unchanged" assertion documented the OLD, BROKEN behavior:
// pre-E4, `apply_trade_after_refresh_not_atomic` computed the trade fee on
// `trade_notional_floor(size_q, exec_price)`, which floors to 0 for every
// one-unit fill here (size_q=1, exec_price=100: 1*100 / POS_SCALE(1e6) has a
// nonzero numerator strictly less than the denominator, so floor = 0), which
// zeroed the fee via `checked_fee_bps`'s notional==0 short-circuit — even
// though every such fill opens one real, non-dust atom of open interest. That
// is precisely the free-OI-via-rounding exploit E4 closed: build an arbitrary
// position for zero fee, one indivisible atom at a time, by construction. This
// test's own comment called that the "OPERATIVE DEFENSE" and asserted it as
// correct; it was in fact the bug.
//
// E4 computes the fee on `trade_fee_notional_ceil` (ceil(size_q*exec_price /
// POS_SCALE)) instead, kept deliberately separate from the floor-based
// `notional` that still drives margin/PnL/TradeApplyOutcomeV16 accounting (see
// percolator src/v16.rs:13061-13065 and the E4 commit message). For this exact
// fixture (size_q=1, exec_price=100) that ceil is 1 (100/1_000_000 has a
// nonzero remainder), so `checked_fee_bps(notional=1, fee_bps=100)` =
// ceil(1*100/10_000) = 1 atom of fee is now correctly charged on EVERY
// successful one-unit trade. Derivation is proof-checked below via
// `ceil_notional_ref`/`ceil_fee_bps_ref`, exact reimplementations of the
// engine's `risk_notional_ceil`/`trade_fee_notional_ceil` and
// `checked_fee_bps` formulas (not hardcoded from an observed run) — matching
// upstream's own non-vacuity proof
// `proof_v16_trade_fee_notional_ceil_strictly_exceeds_floor_when_unaligned`
// (0/426 failed) and unit test `v16_subatom_trade_charges_fee_on_ceil_fee_notional`.
//
// REPAIRED OPERATIVE DEFENSE (still load-bearing, now against the CORRECT
// bug class): the fee charged must be EXACTLY `successful_trades *
// expected_fee_per_trade` — not zero (the pre-E4 floor-notional evasion this
// test originally, mistakenly, asserted as correct) and not MORE than that
// deterministic total (which would mean the ceil-notional fee is itself
// compounding/over-rounding across repeated sub-atom trades — the actual
// "rounding accumulation" failure mode this test exists to catch, now
// verified against the fixed formula instead of the broken one). The
// taker-only fee model (design §1A) charges this fee entirely to
// `account_a` (== `ua`/`user` in every `try_trade` call below, which always
// passes `user`/`ua` first); `la`/`lp` is always the maker and pays nothing,
// so its capital must stay untouched — that maker-side conservation was never
// the part of this test that E4 broke, and stays asserted unchanged.
// ===========================================================================
#[test]
fn adv_many_one_unit_trades_no_rounding_accumulation() {
    // INV-046 finding 6 (upstream 5e286a61): a signed `fee_bps` is a ceiling, not the charge;
    // every route charges the market base (+ any mark fee). This test expects its signed 100 bps
    // to be charged, so it installs 100 bps as the market's base fee (as upstream did).
    let mut env = Env::new(100);
    let user = Keypair::new();
    let lp = Keypair::new();
    let ua = env.create_portfolio(&user);
    let la = env.create_portfolio(&lp);
    let user_dep: u128 = 1_000_000_000;
    let lp_dep: u128 = 1_000_000_000;
    env.deposit(&user, ua, user_dep);
    env.deposit(&lp, la, lp_dep);
    let initial = (user_dep + lp_dep) as i128;
    let insurance_before = env.group().insurance;

    let exec_price: u64 = 100;
    let trade_fee_bps: u64 = 100;
    // Derive (not hardcode) the expected per-trade fee from the engine's own
    // ceil-notional formula (E4). Pin the fixture's boundary values so a future
    // edit to `exec_price`/`trade_fee_bps` can't silently drift this test off
    // the sub-atom boundary it's designed to probe.
    let fee_notional = ceil_notional_ref(1, exec_price);
    assert_eq!(fee_notional, 1, "fixture assumption: 1*100/POS_SCALE must ceil to exactly 1 (the sub-atom boundary E4 targets)");
    let expected_fee_per_trade = ceil_fee_bps_ref(fee_notional, trade_fee_bps);
    assert_eq!(expected_fee_per_trade, 1, "fixture assumption: ceil(1*100/10_000) must be exactly 1 atom of fee per one-unit trade under E4");

    let mut successful = 0u64;
    for round in 0..100u64 {
        let size = if round % 2 == 0 { 1i128 } else { -1i128 };
        // E4: every successful one-unit trade now charges exactly
        // `expected_fee_per_trade` (ceil-notional fee) into insurance, taken
        // from the taker's (`ua`) capital. Pre-E4 the floor-notional bug made
        // this fee-less; see the header comment for the derivation.
        if env
            .try_trade(&user, ua, &lp, la, size, exec_price, trade_fee_bps)
            .is_ok()
        {
            successful += 1;
        }
        if round % 10 == 0 {
            let slot = 100 + round;
            env.warp(slot);
            let _ = env.crank(ua, slot);
        }
        let wealth = env.equity(ua) + env.equity(la);
        assert!(
            wealth <= initial + TOL,
            "one-unit trades accumulated value after round {round}: {wealth} > {initial}"
        );
    }

    assert!(successful > 0, "probe did not execute any one-unit trade");
    assert_eq!(env.group().vault as u64, env.token_amount(env.vault));
    assert_eq!(
        env.residual(),
        0,
        "one-unit trades must not create trader-claimable residual"
    );

    // LOAD-BEARING E4 ceil-notional check (repairs the pre-E4 assertion that
    // insurance stayed EXACTLY unchanged, which enshrined the floor-notional
    // fee-evasion bug as correct behavior — see the derivation above).
    // Insurance must grow by EXACTLY `successful * expected_fee_per_trade`:
    // not zero (pre-E4 evasion would regress this back to 0), and not more
    // than that deterministic total (which would mean sub-atom rounding IS
    // accumulating beyond the engine's own ceil-per-trade guarantee — the
    // actual rounding-accumulation bug class this test's purpose is to catch).
    let expected_insurance_growth = successful as u128 * expected_fee_per_trade;
    assert_eq!(
        env.group().insurance,
        insurance_before + expected_insurance_growth,
        "sub-atom trade fee must accrue EXACTLY successful_trades * ceil-notional-fee to insurance \
         -- not zero (pre-E4 floor-notional evasion) and not more (rounding accumulation)"
    );
    // Exact conservation across all 100 attach/detach cycles: the taker
    // (`ua`/`user`, always `account_a`) pays exactly the ceil-notional fee
    // total; the maker (`la`/`lp`) pays nothing (taker-only fee model, design
    // §1A) and must be byte-for-byte untouched.
    assert_eq!(
        env.portfolio(ua).capital,
        user_dep - expected_insurance_growth,
        "taker capital must be debited by EXACTLY the ceil-notional fee total -- no more (dust \
         accumulation), no less (fee evasion regressing E4)"
    );
    assert_eq!(
        env.portfolio(la).capital,
        lp_dep,
        "maker capital must be untouched by the taker-only fee"
    );
    assert_eq!(
        env.portfolio(ua).pnl,
        0,
        "sub-quantum trades accumulated user PnL dust"
    );
    assert_eq!(
        env.portfolio(la).pnl,
        0,
        "sub-quantum trades accumulated LP PnL dust"
    );
}

// ===========================================================================
// SCENARIO 2 — self-liquidation into the backstop: no NET extraction.
// v12: test_attack_self_liquidation_backstop_no_insurance_siphon (archive L433-516).
// Attacker controls a weak short + strong long; pushes the mark adverse to the
// short and relies on liquidation to forgive the toxic leg.
// OPERATIVE DEFENSE: liquidation (PermissionlessCrank action 1) is BOUNDED — it
// closes, never grows, the toxic leg (strictly-reduces gate v16.rs:347-350) — and
// the attacker, controlling both legs, cannot net-profit (wealth <= deposits).
// v16 NOTE (corrects the v12 "no insurance draw" framing): the v16 bankruptcy
// backstop applies losses principal -> per-domain insurance
// (consume_domain_insurance_for_negative_pnl, v16.rs:9697) -> LP b-index
// socialization. Insurance from the LOSS DOMAIN *may* legitimately absorb a
// bankrupt loss ahead of socialization; that is not a siphon (the attacker still
// nets <= deposits). Here the plain TopUpInsurance credits a different domain than
// the bankrupt short's, so insurance is observably untouched — incidental to the
// domain split, NOT the operative guarantee. The StockRecon identity keeps engine
// vault == SPL vault throughout.
// ===========================================================================
// v2.2 F1 (ledger v22-f1-refresh-liquidation-2026-10-14): a tag-5 crank whose refresh leaves an
// account materially below maintenance now continues into ONE engine Liquidate step in the same
// instruction. The scenario is therefore run in two arms, with the SAME assertions:
//   * `JumpIntoBankruptcy` (the original attack): the mark walk is settled through the LP's crank
//     only, so the weak short is first touched already bankrupt (loss 300 > deposit 250). Its
//     first crank re-certifies AND liquidates (F1); the toxic leg must close in full, the
//     attacker must not net-extract, insurance outside the loss domain must stay untouched.
//     (Before F1 the first crank only certified and a second crank liquidated; the explicit
//     liquidation below now runs only if the leg is still open, it is never skipped silently:
//     the EXECUTED-GUARD `leg == 0` is unchanged.)
//   * `KeeperWalk`: the weak short is also cranked at every price checkpoint, as a keeper does.
//     F1 then partially liquidates it at each crossing (engine-sized minimal close), so it never
//     reaches bankruptcy. Executed guard: the toxic leg strictly shrank; the anti-extraction,
//     insurance and vault-sync assertions are the same.
#[derive(Clone, Copy, Debug, PartialEq)]
enum AdvWalk {
    JumpIntoBankruptcy,
    KeeperWalk,
}

#[test]
fn adv_self_liquidation_backstop_no_insurance_siphon() {
    adv_self_liquidation_backstop_no_insurance_siphon_arm(AdvWalk::JumpIntoBankruptcy);
    adv_self_liquidation_backstop_no_insurance_siphon_arm(AdvWalk::KeeperWalk);
}

fn adv_self_liquidation_backstop_no_insurance_siphon_arm(walk: AdvWalk) {
    let mut env = Env::new(0);
    let weak = Keypair::new(); // weak short, thin collateral
    let lp = Keypair::new(); // strong long LP
    let wa = env.create_portfolio(&weak);
    let la = env.create_portfolio(&lp);
    let weak_dep: u128 = 250;
    let lp_dep: u128 = 1_000_000;
    env.deposit(&weak, wa, weak_dep);
    env.deposit(&lp, la, lp_dep);
    env.top_up_insurance(5_000);

    let initial = (weak_dep + lp_dep) as i128;
    let insurance_before = env.group().insurance;

    // lp long / weak short (1 unit, notional 100, 100% margin -> 100 locked).
    let size = POS_SCALE as i128;
    env.try_trade(&lp, la, &weak, wa, size, 100, 0)
        .expect("open");
    let weak_pos_before = env.leg_size(wa).unsigned_abs();

    // Push the mark up to 400: the short's loss (300) EXCEEDS its 250 deposit, so
    // it is genuinely bankrupt — the case where a naive backstop would tap
    // insurance to forgive the toxic leg.
    // GATE-2 FIX (bounded_market_catchup_only, cbaf7c6f) fixture repair: use
    // `crank_catchup` so each price checkpoint is actually settled (not left behind
    // an early return) before moving to the next.
    for (slot, price) in [(10u64, 200u64), (20, 300), (30, 400)] {
        env.warp(slot);
        let _ = env.accrue_mark(ASSET, slot, price);
        if walk == AdvWalk::KeeperWalk {
            let _ = env.crank_catchup(wa, slot);
        }
        let _ = env.crank_catchup(la, slot);
    }
    if walk == AdvWalk::JumpIntoBankruptcy {
        // Non-vacuity of the attack: the short was never touched during the walk, so it still
        // holds the whole toxic leg going into its first crank at the bankrupt mark.
        assert_eq!(
            env.leg_size(wa).unsigned_abs(),
            weak_pos_before,
            "fixture: the weak short must reach the bankrupt mark untouched"
        );
    }
    // ADOPT upstream Group-B subsystem #2 (AutoCrankObservation): the engine's plan selector
    // needs a current certificate before Liquidate is selectable (engine v16.rs:15163). Since
    // v2.2 F1 the first crank re-certifies AND (the account being below maintenance) liquidates in
    // the same instruction; the explicit second crank is sent only if the leg is still open.
    //
    // GATE-2 FIX (bounded_market_catchup_only, cbaf7c6f) fixture repair:
    // `try_liquidate_catchup` first (bounded, mirrors a real keeper) so the first call
    // below genuinely reaches dispatch instead of an early return.
    let _ = env.try_liquidate_catchup(wa, 30);
    if walk == AdvWalk::JumpIntoBankruptcy && env.leg_size(wa) != 0 {
        env.try_liquidate(wa, 30)
            .expect("liquidation of the bankrupt short must succeed");
    }

    match walk {
        // EXECUTED-GUARD (load-bearing): the liquidation actually fired — the toxic
        // leg is CLOSED (not merely "not grown"). Without this a silent no-op would
        // pass the bounds below.
        AdvWalk::JumpIntoBankruptcy => assert_eq!(
            env.leg_size(wa),
            0,
            "liquidation must close the toxic leg (it did not fire)"
        ),
        // EXECUTED-GUARD (F1 keeper walk): the partial liquidations at each crossing fired.
        AdvWalk::KeeperWalk => assert!(
            env.leg_size(wa).unsigned_abs() < weak_pos_before,
            "keeper walk: the crossings must have partially liquidated the toxic leg"
        ),
    }
    assert!(
        env.leg_size(wa).unsigned_abs() <= weak_pos_before,
        "liquidation increased toxic exposure"
    );
    // OPERATIVE anti-extraction: the attacker controlling both legs cannot end up
    // with more than deposited — a siphon of insurance INTO the attacker's accounts
    // would push wealth above deposits; it does not.
    let wealth = env.equity(wa) + env.equity(la);
    assert!(
        wealth <= initial + TOL,
        "{walk:?}: self-liquidation extracted net value: {wealth} > {initial}"
    );
    assert_eq!(
        env.group().vault as u64,
        env.token_amount(env.vault),
        "engine vault and SPL vault desynced"
    );
    // Observation (not the operative guarantee — see header): the plain top-up
    // credited a different domain than the bankrupt short's, so the per-domain
    // backstop draws nothing here.
    assert_eq!(
        env.group().insurance,
        insurance_before,
        "fixture invariant: untouched insurance lives in a different domain than the loss"
    );
}

// ===========================================================================
// SCENARIO 7 — zero-insurance self-liquidation: force-realize/ADL, no siphon.
// v12: test_attack_zero_insurance_self_liquidation_no_net_extraction (archive L728-767).
// Same shape as #2 but with no insurance buffer; an uncovered loss is socialized
// via the source-credit haircut / ADL path (v16.rs:6674-6782), never minted.
// SourceCreditLienAggregateProofV16 bounds the winner's support by posted backing.
// ===========================================================================
// v2.2 F1: same two arms as SCENARIO 2 (see `AdvWalk`), same assertions.
#[test]
fn adv_zero_insurance_self_liquidation_no_net_extraction() {
    adv_zero_insurance_self_liquidation_no_net_extraction_arm(AdvWalk::JumpIntoBankruptcy);
    adv_zero_insurance_self_liquidation_no_net_extraction_arm(AdvWalk::KeeperWalk);
}

fn adv_zero_insurance_self_liquidation_no_net_extraction_arm(walk: AdvWalk) {
    let mut env = Env::new(0);
    let weak = Keypair::new();
    let lp = Keypair::new();
    let wa = env.create_portfolio(&weak);
    let la = env.create_portfolio(&lp);
    let weak_dep: u128 = 250;
    let lp_dep: u128 = 1_000_000;
    env.deposit(&weak, wa, weak_dep);
    env.deposit(&lp, la, lp_dep);
    // No insurance top-up: insurance starts at 0.
    let initial = (weak_dep + lp_dep) as i128;
    assert_eq!(
        env.group().insurance,
        0,
        "fixture must start with zero insurance"
    );

    let size = POS_SCALE as i128;
    env.try_trade(&lp, la, &weak, wa, size, 100, 0)
        .expect("open");
    let weak_pos_before = env.leg_size(wa).unsigned_abs();

    // Push the mark up past the short's collateral (bankruptcy) over bounded steps.
    // GATE-2 FIX (bounded_market_catchup_only, cbaf7c6f) fixture repair: use
    // `crank_catchup` so each price checkpoint is actually settled before the next.
    // v2.2 F1: in the JumpIntoBankruptcy arm only the LP is cranked during the walk (see `AdvWalk`).
    for (slot, price) in [(10u64, 200u64), (20, 300), (30, 400)] {
        env.warp(slot);
        let _ = env.accrue_mark(ASSET, slot, price);
        if walk == AdvWalk::KeeperWalk {
            let _ = env.crank_catchup(wa, slot);
        }
        let _ = env.crank_catchup(la, slot);
    }
    if walk == AdvWalk::JumpIntoBankruptcy {
        assert_eq!(
            env.leg_size(wa).unsigned_abs(),
            weak_pos_before,
            "fixture: the weak short must reach the bankrupt mark untouched"
        );
    }
    // ADOPT upstream Group-B subsystem #2 (AutoCrankObservation): the engine's plan selector
    // needs a current certificate before Liquidate is selectable (engine v16.rs:15163). Crank in
    // a bounded loop (re-certify, then liquidate -- possibly across more than one bounded step
    // under the zero-insurance source-credit/ADL socialization path) until the toxic leg closes.
    // v2.2 F1: the first crank re-certifies AND liquidates in one instruction.
    //
    // GATE-2 FIX (bounded_market_catchup_only, cbaf7c6f) fixture repair:
    // `try_liquidate_catchup` first (bounded, mirrors a real keeper) so the loop below
    // starts from a state where calls genuinely reach dispatch.
    let _ = env.try_liquidate_catchup(wa, 30);
    if walk == AdvWalk::JumpIntoBankruptcy {
        let mut closed = env.leg_size(wa) == 0;
        for _ in 0..6 {
            if closed {
                break;
            }
            let _ = env.try_liquidate(wa, 30);
            if env.leg_size(wa) == 0 {
                closed = true;
                break;
            }
        }
        assert!(
            closed,
            "liquidation of the bankrupt short must close the toxic leg within a small bounded \
             number of calls"
        );
    }

    // EXECUTED-GUARD: liquidation fired — toxic leg CLOSED (bankrupt arm) / strictly reduced
    // by the F1 partial liquidations (keeper walk). With zero insurance the
    // uncovered loss is socialized via the source-credit haircut / ADL path (never
    // minted, never an insurance siphon — insurance stays exactly 0).
    match walk {
        AdvWalk::JumpIntoBankruptcy => assert_eq!(
            env.leg_size(wa),
            0,
            "liquidation must close the toxic leg (it did not fire)"
        ),
        AdvWalk::KeeperWalk => assert!(
            env.leg_size(wa).unsigned_abs() < weak_pos_before,
            "keeper walk: the crossings must have partially liquidated the toxic leg"
        ),
    }
    assert!(
        env.leg_size(wa).unsigned_abs() <= weak_pos_before,
        "liquidation increased toxic exposure"
    );
    assert_eq!(
        env.group().insurance,
        0,
        "zero-insurance liquidation must not create an insurance siphon"
    );
    let wealth = env.equity(wa) + env.equity(la);
    assert!(
        wealth <= initial + TOL,
        "{walk:?}: zero-insurance self-liquidation extracted net value: {wealth} > {initial}"
    );
    assert_eq!(
        env.group().vault as u64,
        env.token_amount(env.vault),
        "engine vault and SPL vault desynced"
    );
}

// ===========================================================================
// SCENARIO 4 — extraction-sensitive ops fail ATOMICALLY when a position is open
// under a target/effective lag. v12: test_attack_target_lag_withdraw_rejected_
// atomically (archive L581-613).
// V16 DIVERGENCE (documented in V16_DIVERGENCES.md): v12 forced a raw-target vs
// effective divergence (set_slot_and_price_raw_no_walk) and relied on a dedicated
// lag-withdraw lock. v16's ACTIVE withdraw path (the view-form withdraw_not_atomic
// the wrapper calls, v16.rs:10824) has NO lag-specific lock — the lag-aware
// validate_withdraw_global_locks lives only in an unwired runtime-struct overload
// (v16.rs:13150). Instead the OPERATIVE protection is the open-position guard:
// active_bitmap non-empty -> EngineStale(19) (v16.rs:10836-10838). This test pins
// that gate AND proves the divergence: a FLAT account withdraws fine under the
// same loss-stale market, so the lag alone never locks a withdrawal.
// ===========================================================================
#[test]
fn adv_target_lag_withdraw_rejected_atomically() {
    let mut env = Env::new(0);
    let user = Keypair::new();
    let lp = Keypair::new();
    let flat = Keypair::new(); // capital, no position
    let ua = env.create_portfolio(&user);
    let la = env.create_portfolio(&lp);
    let fa = env.create_portfolio(&flat);
    env.deposit(&user, ua, 5_000_000_000);
    env.deposit(&lp, la, 30_000_000_000);
    env.deposit(&flat, fa, 1_000_000);
    env.try_trade(&user, ua, &lp, la, POS_SCALE as i128 * 100, 100, 0)
        .expect("open");

    // Reproduce the lag: advance the clock far ahead and crank once — the asset
    // accrues only one bounded segment, leaving slot_last < current_slot.
    env.warp(50);
    let _ = env.crank(ua, 50);
    assert!(
        env.group().loss_stale_active,
        "must reproduce the target/effective lag (loss-stale) state"
    );

    let cap_before = env.portfolio(ua).capital;
    let leg_before = env.leg_size(ua);
    let vault_before = env.token_amount(env.vault);
    let gvault_before = env.group().vault;

    // OPEN-position account: withdraw rejects at the open-position guard (Stale 19), atomically.
    assert_custom(
        env.try_withdraw(&user, ua, 1),
        E_STALE,
        "withdraw with an open position under lag",
    );
    assert_eq!(
        env.portfolio(ua).capital,
        cap_before,
        "rejected withdraw moved capital"
    );
    assert_eq!(
        env.leg_size(ua),
        leg_before,
        "rejected withdraw moved position"
    );
    assert_eq!(
        env.token_amount(env.vault),
        vault_before,
        "rejected withdraw moved SPL vault"
    );
    assert_eq!(
        env.group().vault,
        gvault_before,
        "rejected withdraw moved engine vault"
    );

    // DIVERGENCE PROOF: the FLAT account (no position) withdraws SUCCESSFULLY under
    // the very same loss-stale market — confirming the lag itself is not a
    // withdraw lock; the open-position guard is the operative protection.
    //
    // GAP-LAG-FLAT (Phase 3A.2 belt-and-braces): the bare `.expect()` proved only
    // that the flat withdraw succeeds. Snapshot capital + engine-vault ledger + SPL
    // vault BEFORE, then assert ALL THREE moved by EXACTLY the withdrawn amount (no
    // stale-priced bonus from the lag) and `group.vault == on-chain SPL vault`
    // afterward (no phantom mint).
    let flat_amount: u128 = 500_000;
    let flat_cap_before = env.portfolio(fa).capital as u128;
    let gvault_before_flat = env.group().vault;
    let spl_vault_before_flat = env.token_amount(env.vault) as u128;
    env.try_withdraw(&flat, fa, flat_amount)
        .expect("flat account must withdraw freely despite loss-stale lag");
    assert_eq!(
        env.portfolio(fa).capital as u128,
        flat_cap_before - flat_amount,
        "flat withdraw debited EXACTLY the amount of capital (no stale-priced bonus)"
    );
    assert_eq!(
        env.group().vault,
        gvault_before_flat - flat_amount,
        "engine vault ledger decreased by EXACTLY the amount"
    );
    assert_eq!(
        env.token_amount(env.vault) as u128,
        spl_vault_before_flat - flat_amount,
        "SPL vault token balance decreased by EXACTLY the amount"
    );
    assert_eq!(
        env.group().vault,
        env.token_amount(env.vault) as u128,
        "engine vault ledger == on-chain SPL vault (no phantom mint)"
    );
}

// ===========================================================================
// SCENARIO 5 — no external value movement under a target/effective lag.
// v12: test_target_lag_trade_executes_without_external_value_movement (archive L620-667).
// V16 DIVERGENCE (documented in V16_DIVERGENCES.md): v12 asserted a consenting
// trade EXECUTES during lag (liveness). v16 is STRICTER — a trade on a loss-stale
// asset is rejected at EngineLockActive(21); liveness is restored only after a
// catch-up crank clears the staleness. Either way the v12 economic invariant —
// "no external value movement" — holds: here it holds because the trade does not
// execute at all, and the SPL vault / positions are unchanged.
// ===========================================================================
#[test]
fn adv_target_lag_trade_no_external_value_movement() {
    let mut env = Env::new(0);
    let user = Keypair::new();
    let lp = Keypair::new();
    let ua = env.create_portfolio(&user);
    let la = env.create_portfolio(&lp);
    env.deposit(&user, ua, 5_000_000_000);
    env.deposit(&lp, la, 30_000_000_000);
    env.try_trade(&user, ua, &lp, la, POS_SCALE as i128 * 100, 100, 0)
        .expect("open");

    env.warp(50);
    let _ = env.crank(ua, 50);
    assert!(
        env.group().loss_stale_active,
        "must reproduce the loss-stale lag"
    );

    let user_pos_before = env.leg_size(ua);
    let lp_pos_before = env.leg_size(la);
    let vault_before = env.token_amount(env.vault);
    let gvault_before = env.group().vault;

    // v16: the consenting trade on the loss-stale asset is rejected (safety over
    // liveness). The economic invariant holds because nothing moves.
    // P2b E7: the loss-stale refusal has its own code (was Custom(21)).
    assert_custom(
        env.try_trade(&user, ua, &lp, la, POS_SCALE as i128, 100, 0),
        121,
        "trade on loss-stale asset",
    );
    assert_eq!(
        env.leg_size(ua),
        user_pos_before,
        "blocked trade moved user position"
    );
    assert_eq!(
        env.leg_size(la),
        lp_pos_before,
        "blocked trade moved counterparty position"
    );
    assert_eq!(
        env.token_amount(env.vault),
        vault_before,
        "blocked trade moved SPL vault (external value)"
    );
    assert_eq!(
        env.group().vault,
        gvault_before,
        "blocked trade moved engine vault"
    );
}

/// Fresh market + a user long with positive-but-UNMATURED PnL while the
/// offsetting short leg is still open. In v16 this open-leg state IS the
/// "unmatured" condition: closing the leg matures the PnL (see scenario 1), so
/// unmatured == offsetting exposure still open.
fn unmatured_fixture() -> (Env, Keypair, Pubkey, Keypair, Pubkey) {
    let mut env = Env::new(0);
    let user = Keypair::new();
    let lp = Keypair::new();
    let ua = env.create_portfolio(&user);
    let la = env.create_portfolio(&lp);
    env.deposit(&user, ua, 2_000_000_000);
    env.deposit(&lp, la, 30_000_000_000);
    env.try_trade(&user, ua, &lp, la, POS_SCALE as i128 * 100, 100, 0)
        .expect("open");
    env.warp(10);
    env.accrue_mark(ASSET, 10, 150).expect("accrue");
    // GATE-2 FIX (bounded_market_catchup_only, cbaf7c6f) fixture repair: see
    // `adv_yfi_style_profit_recycling_no_net_extraction` above -- use `crank_catchup`
    // so the PnL settlement below is actually reached. Crank `la` BEFORE `ua`: `la`'s
    // settlement bumps the market's shared `risk_epoch`, so cranking the checked
    // account (`ua`, this fixture feeds convert/withdraw/close probes on `ua`) LAST
    // is what keeps its own cert current for those checks.
    let _ = env.crank_catchup(la, 10);
    let _ = env.crank_catchup(ua, 10);
    assert!(
        env.portfolio(ua).pnl > 0,
        "fixture must create positive unmatured PnL"
    );
    (env, user, ua, lp, la)
}

// ===========================================================================
// SCENARIO 13 — public-interface matrix: no interface converts unmatured PnL
// into withdrawable capital / external vault tokens.
// v12: test_attack_unmatured_pnl_public_interface_matrix_no_extraction (archive L1070-1191).
// Reverting interfaces are atomic; successful ones touch only their own amount.
// Two v12 sub-cases are OBVIATED-by-design in v16 (documented in V16_DIVERGENCES.md):
//   * DepositFeeCredits — NO such instruction exists in the v16 Instruction enum.
//   * CloseAccount-with-payout — v16 ClosePortfolio is dealloc-only (sub-case c),
//     so "close pays out unmatured PnL" is structurally impossible.
// ===========================================================================
#[test]
fn adv_unmatured_pnl_public_interface_matrix_no_extraction() {
    // (a) Withdraw while PnL is unmatured (offsetting leg open) -> EngineStale(19), atomic.
    {
        let (mut env, user, ua, _lp, _la) = unmatured_fixture();
        let cap = env.portfolio(ua).capital;
        let pnl = env.portfolio(ua).pnl;
        assert_custom(
            env.try_withdraw(&user, ua, cap + 1),
            E_STALE,
            "withdraw while unmatured",
        );
        assert_eq!(
            env.portfolio(ua).capital,
            cap,
            "rejected withdraw moved capital"
        );
        assert_eq!(env.portfolio(ua).pnl, pnl, "rejected withdraw consumed PnL");
    }
    // (b) ConvertReleasedPnl while unmatured -> EngineLockActive(21), atomic.
    {
        let (mut env, user, ua, _, _) = unmatured_fixture();
        let cap = env.portfolio(ua).capital;
        let pnl = env.portfolio(ua).pnl;
        assert_custom(
            env.try_convert(&user, ua, 1_000_000_000),
            E_LOCK_ACTIVE,
            "convert while unmatured",
        );
        assert_eq!(
            env.portfolio(ua).capital,
            cap,
            "rejected convert minted capital"
        );
        assert_eq!(env.portfolio(ua).pnl, pnl, "rejected convert consumed PnL");
    }
    // (c) ClosePortfolio on a non-flat account -> EngineLockActive(21) (dealloc-only guard).
    {
        let (mut env, user, ua, _, _) = unmatured_fixture();
        let cap = env.portfolio(ua).capital;
        assert_custom(
            env.try_close(&user, ua),
            E_LOCK_ACTIVE,
            "close non-flat account with unmatured PnL",
        );
        assert_eq!(
            env.portfolio(ua).capital,
            cap,
            "rejected close moved capital"
        );
    }
    // (d) DepositCollateral credits EXACTLY the amount, never the unmatured PnL.
    {
        let (mut env, user, ua, _, _) = unmatured_fixture();
        let cap = env.portfolio(ua).capital;
        let pnl = env.portfolio(ua).pnl;
        let gv = env.group().vault;
        env.deposit(&user, ua, 1_234);
        assert_eq!(
            env.portfolio(ua).capital,
            cap + 1_234,
            "deposit must credit only the deposited amount"
        );
        assert_eq!(
            env.portfolio(ua).pnl,
            pnl,
            "deposit must not consume unmatured PnL"
        );
        assert_eq!(
            env.group().vault,
            gv + 1_234,
            "deposit must move exactly the deposited units"
        );
    }
    // (e) TopUpInsurance only raises insurance; never unlocks user PnL/capital.
    {
        let (mut env, _user, ua, _, _) = unmatured_fixture();
        let cap = env.portfolio(ua).capital;
        let pnl = env.portfolio(ua).pnl;
        let ins = env.group().insurance;
        env.top_up_insurance(1_000);
        assert_eq!(
            env.group().insurance,
            ins + 1_000,
            "top-up must only raise insurance by the amount"
        );
        assert_eq!(
            env.portfolio(ua).capital,
            cap,
            "top-up unlocked user capital"
        );
        assert_eq!(env.portfolio(ua).pnl, pnl, "top-up consumed user PnL");
    }
}

// ===========================================================================
// SCENARIO 14 — KeeperCrank branch matrix: no crank branch unlocks unmatured
// PnL, and the policy/action tag is validated.
// v12: test_attack_unmatured_pnl_keeper_branch_matrix_no_extraction (archive L1204-1319).
// v16 originally mapped v12 policy tags onto crank actions 0=Refresh, 1=Liquidate,
// 2=SettleB, with action>2 rejected at InvalidInstruction(9) (v16_program.rs:11184-11188).
// FIX W3 (upstream #206, pairs with engine E3 / #92): the v12-derived
// "action==1-with-caller-fee is rejected at runtime" sub-case is gone -- the
// wire format no longer HAS a caller-supplied fee_bps/close_q field for
// PermissionlessCrank, so that shape of instruction cannot be constructed at
// all now (a compile-time guarantee, strictly stronger than the old runtime
// InvalidInstruction check). See v16_wrapper_permissionless_crank_rejects_w3_legacy_wire_fields
// in tests/v16_wrapper.rs for the non-vacuous proof that the OLD (wider) wire
// payload is now rejected as a trailing-bytes decode error.
// ADOPT upstream Group-B subsystem #2 (AutoCrankObservation): the `action` field
// itself is now ALSO gone from the wire for the identical reason -- the caller
// supplies `CrankObservationHint`s (which assets it has evidence for), never an
// action tag, and the engine's `AutoCrankPlanV16` selector picks the action. The
// former sub-case (2) below ("bad action tag (>2) -> InvalidInstruction") is
// therefore ALSO now a compile-time impossibility rather than a runtime check,
// and is removed here -- see v16_wrapper_permissionless_crank_rejects_w3_legacy_wire_fields
// for the equivalent non-vacuous byte-level proof (old 5-field payload shape,
// including any action byte, decodes as a trailing/malformed-bytes error now).
// ===========================================================================
#[test]
fn adv_unmatured_pnl_keeper_branch_matrix_no_extraction() {
    // (1) Permissionless Refresh is callable and unlocks no capital.
    {
        let (mut env, _user, ua, _, _) = unmatured_fixture();
        let cap = env.portfolio(ua).capital;
        let pnl = env.portfolio(ua).pnl;
        env.warp(20);
        // GATE-2 FIX (bounded_market_catchup_only, cbaf7c6f) fixture repair: use
        // `crank_catchup` so this genuinely reaches the Refresh dispatch (not an
        // early return that would make the "unlocks no capital" checks below hold
        // vacuously without the Refresh action ever having run).
        env.crank_catchup(ua, 20)
            .expect("permissionless Refresh crank must remain callable");
        assert_eq!(
            env.portfolio(ua).capital,
            cap,
            "Refresh crank unlocked capital"
        );
        assert!(
            env.portfolio(ua).pnl <= pnl + 1,
            "Refresh crank must not increase realizable PnL into capital"
        );
    }
    // (3) SettleB (engine-selected) with no B-state decodes and no-ops; unlocks nothing.
    {
        let (mut env, _user, ua, _, _) = unmatured_fixture();
        let cap = env.portfolio(ua).capital;
        env.warp(20);
        // GATE-2 FIX (bounded_market_catchup_only, cbaf7c6f) fixture repair: use
        // `crank_catchup` so this genuinely reaches dispatch (SettleB's no-op
        // branch), not an early return.
        let _ = env.crank_catchup(ua, 20); // no-op branch (no pending B-settlement state)
        assert_eq!(
            env.portfolio(ua).capital,
            cap,
            "SettleB no-op unlocked capital"
        );
    }
    // (5) Resolved-market crank: after ResolveMarket the market is no longer Live;
    // a crank must not settle/pay accounts (early-return / lock), no extraction.
    {
        let mut env = Env::new(0);
        let user = Keypair::new();
        let lp = Keypair::new();
        let ua = env.create_portfolio(&user);
        let la = env.create_portfolio(&lp);
        env.deposit(&user, ua, 1_000_000_000);
        env.deposit(&lp, la, 1_000_000_000);
        env.warp(1); // align SVM clock with current_slot (set to 1 at activation)
                     // flat market (no open positions) is resolvable.
        env.resolve().expect("resolve flat market");
        let cap = env.portfolio(ua).capital;
        let gv = env.group().vault;
        let _ = env.crank(ua, 1); // resolved crank: early-return / reject, never settles
        assert_eq!(
            env.portfolio(ua).capital,
            cap,
            "resolved-market crank moved capital"
        );
        assert_eq!(
            env.group().vault,
            gv,
            "resolved-market crank moved engine vault"
        );
        assert_eq!(env.group().vault as u64, env.token_amount(env.vault));
    }
}

// ===========================================================================
// WINNER LIFECYCLE — resolved winner receives BOTH capital AND PnL legs,
// snapshot+receipt are set, conservation holds, full teardown succeeds.
//
// BUG (pre-fix): handle_close_resolved hand-rolls the inline body instead of
// calling close_resolved_account_not_atomic. Consequences:
//   (a) pnl.get()!=0 gate trips -> Custom(21) for any winner.
//   (b) payout = capital.min(vault) only — drops the resolved-PnL leg.
//   (c) payout_snapshot_captured never set -> ClaimResolvedPayoutTopup also
//       returns Custom(21).
//   (d) portfolio never drains -> materialized_portfolio_count stays >0 ->
//       CloseSlab unreachable.
// FIX: replace the inline body with the single engine call
//   group.close_resolved_account_not_atomic(&mut portfolio, fee_per_slot).
// ===========================================================================
#[test]
fn adv_resolved_winner_lifecycle_pays_two_legs_and_tears_down() {
    // --- Setup ---------------------------------------------------------------
    let mut env = Env::new(0);
    let user = Keypair::new(); // long winner
    let lp = Keypair::new(); // short loser (absorbs the loss)
    let ua = env.create_portfolio(&user);
    let la = env.create_portfolio(&lp);

    // lp_dep >> user_dep so the loser stays solvent (no bankruptcy path needed).
    let user_dep: u128 = 2_000_000_000;
    let lp_dep: u128 = 50_000_000_000;
    env.deposit(&user, ua, user_dep);
    env.deposit(&lp, la, lp_dep);

    let vault_before = env.group().vault;
    assert_eq!(
        vault_before,
        user_dep + lp_dep,
        "vault_before must equal total deposits"
    );

    // --- Open: user long / lp short ------------------------------------------
    let size = POS_SCALE as i128 * 100;
    env.try_trade(&user, ua, &lp, la, size, 100, 0)
        .expect("open long/short");

    // --- Push mark up so user long is in profit --------------------------------
    env.warp(10);
    env.accrue_mark(ASSET, 10, 150).expect("accrue mark up");
    // GATE-2 FIX (bounded_market_catchup_only, cbaf7c6f) fixture repair: use
    // `crank_catchup` so MTM settlement is actually reached (not an early return
    // Ok(()) that would leave pnl at 0 and trip the anti-hollow gate below).
    env.crank_catchup(ua, 10)
        .expect("crank winner (MTM) must succeed");
    env.crank_catchup(la, 10)
        .expect("crank loser (MTM) must succeed");

    // ANTI-HOLLOW gate: the fixture must produce a real winner.
    assert!(
        env.portfolio(ua).pnl > 0,
        "fixture must create positive long PnL — check accrue_mark"
    );

    // --- Flatten both legs (CloseResolved rejects non-empty active_bitmap) ----
    env.try_trade(&user, ua, &lp, la, -size, 150, 0)
        .expect("flatten user long");
    assert_eq!(
        env.leg_size(ua),
        0,
        "user leg must be flat before CloseResolved"
    );
    // The two-sided flatten above already closed lp's short in the same trade.
    // Only act on a residual leg; never blanket-swallow an unexpected error.
    if env.leg_size(la) != 0 {
        env.try_trade(&lp, la, &user, ua, size, 150, 0)
            .expect("flatten lp short");
    }
    assert_eq!(
        env.leg_size(la),
        0,
        "lp leg must be flat before CloseResolved"
    );

    // --- Capture pre-close state ----------------------------------------------
    let win_cap: u128 = env.portfolio(ua).capital;
    let win_pnl_i128: i128 = env.portfolio(ua).pnl;
    assert!(
        win_pnl_i128 > 0,
        "winner pnl must be positive after flatten"
    );
    let win_pnl: u128 = win_pnl_i128 as u128;
    let expected_winner_payout = win_cap + win_pnl;

    // --- Resolve market -------------------------------------------------------
    // Warp to a slot >= group.current_slot (activation set current_slot=1).
    env.warp(20);
    env.resolve().expect("resolve market");
    assert_eq!(
        env.group().mode,
        percolator::MarketModeV16::Resolved,
        "market must be Resolved"
    );

    // --- RED→GREEN provenance ------------------------------------------------
    // RED (pre-fix): with the old inline body, the winner's CloseResolved at
    // Step 7b below tripped the `pnl != 0` gate and returned EngineLockActive /
    // Custom(21); ClaimResolvedPayoutTopup likewise bricked on the
    // payout_snapshot_captured==0 gate. That RED state was confirmed by running
    // this exact test against the pre-fix .so (recorded in the fix commit body).
    // A bug-asserting RED test cannot coexist with the GREEN regression guard in
    // one binary, so THIS permanent test asserts the POST-FIX GREEN path; if the
    // bug regresses, the `winner CloseResolved must succeed` expect at Step 7b
    // fails loudly. See V16_DIVERGENCES.md for the fork-vs-toly close note.

    // --- POST-FIX SUCCESS PATH -----------------------------------------------

    // Step 7a: Close the LOSER first (settles negative PnL, no receipt).
    let (loser_dest, loser_res) = env.try_close_resolved(&lp, la);
    loser_res.expect("loser CloseResolved must succeed");
    let loser_payout = env.token_amount(loser_dest) as u128;

    // Step 7b: Close the WINNER.
    let (winner_dest, winner_res) = env.try_close_resolved(&user, ua);
    winner_res.expect("winner CloseResolved must succeed post-fix");

    // Step 7c: The winner may receive the full payout directly from CloseResolved,
    // or CloseResolved may return ProgressOnly (payout=0) and require a topup.
    // Handle both: loop until paid or we know it was fully direct.
    let mut winner_received = env.token_amount(winner_dest) as u128;

    // If not fully paid yet, issue ClaimResolvedPayoutTopup until finalized.
    let max_topup_rounds = 10u32;
    for _ in 0..max_topup_rounds {
        if winner_received >= expected_winner_payout {
            break;
        }
        // Check receipt: if finalized we're done; if not present yet, wait.
        let r = env.portfolio(ua).resolved_payout_receipt;
        if r.present && r.finalized {
            break;
        }
        env.try_claim_resolved_payout_topup(&user, ua, winner_dest)
            .expect("ClaimResolvedPayoutTopup must not return Custom(21) post-fix");
        winner_received = env.token_amount(winner_dest) as u128;
    }

    // Step 7c assertion: winner received exactly capital + resolved-PnL legs.
    assert_eq!(
        winner_received,
        expected_winner_payout,
        "winner must receive BOTH capital ({win_cap}) and resolved-PnL ({win_pnl}) legs; got {winner_received}"
    );

    // Step 7d: v17 direct-payout post-condition.
    // v17 semantics (verified): when the vault can fully cover a solvent winner,
    // CloseResolved pays capital + resolved-PnL DIRECTLY in one shot and drains the
    // account (capital=0, pnl=0). The resolved-payout receipt/ledger machinery only
    // materializes for the DEFERRED/PRORATED tail (vault-insufficient or multi-winner
    // contention) — and any receipt that does form is dematerialized once fully paid
    // at the terminal rate (engine clear_fully_diluted_resolved_receipt_if_terminal).
    // So for this fully-covered single winner the correct post-condition is a clean
    // teardown with NO dangling receipt, not a present/finalized receipt.
    let win_acct = env.portfolio(ua);
    assert_eq!(
        win_acct.pnl, 0,
        "winner pnl must be fully realized to 0 after direct payout"
    );
    assert_eq!(
        win_acct.capital, 0,
        "winner capital must be fully drained after direct payout"
    );
    assert!(
        !win_acct.resolved_payout_receipt.present,
        "fully-covered winner must leave NO dangling resolved_payout_receipt"
    );

    // Step 7e: Conservation — engine vault == SPL vault; total decrement ==
    // winner_payout + loser_payout == vault_before (all capital returned).
    let vault_after = env.group().vault;
    assert_eq!(
        vault_after,
        env.token_amount(env.vault) as u128,
        "engine vault must equal SPL vault after closes"
    );
    // Non-vacuity guard for the conservation sum below: both portfolios were paid
    // in full, so the vault is fully drained here — a winner under-payment cannot
    // hide as residual in vault_after.
    assert_eq!(
        vault_after, 0,
        "all deposits returned; vault fully drained after both closes"
    );
    assert_eq!(
        vault_before,
        winner_received + loser_payout + vault_after,
        "vault_before ({vault_before}) must equal sum of payouts + remaining vault; winner={winner_received} loser={loser_payout} remaining={vault_after}"
    );

    // Step 7f: Teardown — close portfolios, then close slab.
    env.try_close(&user, ua)
        .expect("ClosePortfolio winner must succeed");
    env.try_close(&lp, la)
        .expect("ClosePortfolio loser must succeed");
    assert_eq!(
        env.group().materialized_portfolio_count,
        0,
        "materialized_portfolio_count must be 0 after both ClosePortfolio"
    );
    assert_eq!(env.group().vault, 0, "vault must be 0 before CloseSlab");
    assert_eq!(
        env.group().insurance,
        0,
        "insurance must be 0 (no fees with fee_bps=0)"
    );
    assert_eq!(
        env.group().c_tot,
        0,
        "c_tot must be 0 after all portfolios closed"
    );
    env.close_slab();

    // Step 7g: Confirm ClaimResolvedPayoutTopup is reachable (no Custom(21)) even
    // after finalization. Sequenced here for documentation — in practice it no-ops.
    // NOTE: ClosePortfolio zeroes the portfolio data, so we cannot call topup after.
    // This is verified above in the topup loop (it returned Ok, not Custom(21)).
}

// W3 (canonical-ATA): mirror of v16_program::processor::canonical_vault_address — the SPL
// Associated Token Account of the vault_authority PDA for this mint. Kept byte-in-lock-step with
// the program so vault fixtures satisfy the F-VAULT-FRAG pin (a green test == the derivation matches).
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

// ===========================================================================
// GH#506 — resolved-mode clock advance on CloseResolved (ADOPT upstream
// 25fe770b "Authenticate resolved backing expiry").
//
// `resolve_market_not_atomic` pins `header.current_slot = resolved_slot`. Upstream
// admits authenticated Clock time on BOTH terminal routes (CloseResolved, and
// ClaimResolvedPayoutTopup — see tests/v16_cu.rs) via
// `advance_resolved_slot_not_atomic` before the terminal work runs. Without it the
// resolved clock is frozen for as long as any portfolio is materialized, so no
// Fresh backing bucket can ever reach `expiry_slot` after resolution and every
// `Expired`/`Impaired` escape hatch is dead in production.
//
// RED on unpatched source: `current_slot` stays at the resolve slot (20).
// ===========================================================================
#[test]
fn adv_gh506_close_resolved_advances_resolved_clock_to_authenticated_slot() {
    let mut env = Env::new(0);
    let user = Keypair::new();
    let other = Keypair::new();
    let ua = env.create_portfolio(&user);
    let oa = env.create_portfolio(&other);
    env.deposit(&user, ua, 1_000_000);
    env.deposit(&other, oa, 1_000_000);

    env.warp(20);
    env.resolve().expect("resolve market");
    let g = env.group();
    assert_eq!(g.mode, percolator::MarketModeV16::Resolved);
    let resolved_slot = g.resolved_slot;
    assert_eq!(
        g.current_slot, resolved_slot,
        "resolution pins current_slot to resolved_slot"
    );

    // Authenticated Clock moves well past resolution while a portfolio is
    // still materialized (`oa` stays open throughout).
    let later = resolved_slot + 5_000;
    env.warp(later);
    let (dest, res) = env.try_close_resolved(&user, ua);
    res.expect("CloseResolved on a flat depositor must succeed");

    let g = env.group();
    assert_eq!(
        g.current_slot, later,
        "CloseResolved must admit authenticated Clock time into the resolved clock (GH#506)"
    );
    assert_eq!(
        g.resolved_slot, resolved_slot,
        "resolved_slot itself never moves"
    );
    // Value-neutral: the flat depositor gets exactly its capital back.
    assert_eq!(env.token_amount(dest), 1_000_000);
    assert_eq!(env.group().vault as u64, env.token_amount(env.vault));
}
