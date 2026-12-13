// Skip this integration-test binary when Kani builds the test suite.
#![cfg(not(kani))]
//! v22dev item 3 (dev-gate): OPENING A POSITION ON A STALE PRICE.
//!
//! Driven through the REAL wrapper BPF (`target/deploy/percolator_prog.so`, built
//! `cargo build-sbf -- --features devnet`) and the REAL v2.2 matcher BPF
//! (`dcccrypto/percolator-match` `release/v22-matcher`; 4bf1410 locally, the CI sibling
//! `MATCHER_DEPLOYED` 2b08537 in CI -- `git diff 2b08537 4bf1410 -- src` does not touch
//! `mark_state` / `execute_leg_caps`, the stale-mark code is identical) in LiteSVM.
//!
//! Matcher .so: `V22_MATCHER_SO`, else `../percolator-match/target/deploy/percolator_match.so`.
//!
//! The market is configured the way the devnet markets are run: oracle mode AUTH_MARK (the
//! keeper's auth-mark pusher is the only price source), `permissionless_resolve_stale_slots`
//! left at its InitMarket value 0, `matcher_ext_mode = 1` (the wrapper sends the mark slot),
//! and a kind-2 (Adaptive) matcher context, whose default v2 block has
//! `max_mark_age_slots = 150` and `STALE_ALLOW_REDUCING` on. "Stale" = the keeper stopped
//! pushing: the last PushAuthMark is 1,000 slots old.
//!
//! INVARIANT (item 3): an order that OPENS or GROWS the taker's position is refused while the
//! oracle / mark is stale; a reduction, a close and a withdrawal are never refused for it.
//!
//! Recorded result (2026-12-08, LiteSVM):
//!   * pre-fix wrapper (feat/v22-rc23-2026-10-22 @ 144d8a21, `.so` sha256 7e52320e...), v2.2
//!     matcher 4bf1410 (`.so` sha256 a222d173...): **7 RED / 5 GREEN.** Every stale taker OPEN
//!     FILLED:
//!       - mark age 0: TradeCpi +2, an LP-growing -2, BatchTradeCpi +2, a flip;
//!       - mark age 150 with an open that REDUCES the LP's inventory (STALE_ALLOW_REDUCING, the
//!         kind-2 default);
//!       - mark age 150 with `matcher_ext_mode = 0` (the InitMarket default: no mark slot sent);
//!       - TradeNoCpi (no matcher at all).
//!     Only mark age 150 + an open that GROWS the LP's inventory was refused (matcher 8002).
//!   * with the wrapper-level refusal: **12 / 12 GREEN**. Every stale open answers
//!     `PercolatorError::OracleStaleOpen` (Custom 140); reductions, the exact close, batch
//!     closes, withdrawals and a TradeNoCpi where both sides reduce still fill on the stale
//!     mark; a fresh push re-opens.
//!
//! The `*_open_refused` tests are therefore RED on the pre-fix wrapper and GREEN with the fix.
//! The exit / control tests are GREEN on both.
//!
//! (The builder's original fail-first log ran 11 of these tests, 6 RED / 5 GREEN, before the
//! flip test was added; the council skeptic reproduced 7 RED / 5 GREEN on base c7442467.)
//!
//! Re-recorded 2026-12-08 (fix seat fix831, after council prog831 finding 3), 17 tests, matcher
//! 2b08537 (`MATCHER_DEPLOYED`, `.so` sha256 97d167eb...):
//!   * base feat/v22-rc23-2026-10-22 @ c7442467 (`.so` 9255003d...): **13 RED / 4 GREEN**. Every
//!     RED is an open that FILLED on a stale mark (now incl. the 151-slot boundary, the
//!     TradeNoCpi / BatchTradeNoCpi B-only opens, EWMA_MARK, and the keeper-resume test, which
//!     now asserts the stale attempt is refused).
//!   * this branch (base merged + fix): **17 / 17 GREEN**.
//!   * mutants of the fix, one per build, each RED on exactly its pinning test:
//!     M1 `> bound` -> `>= bound`: `item3_bound_is_exactly_150_slots`;
//!     M2 TradeNoCpi B-side guard deleted: `item3_trade_nocpi_b_side_only_open_refused`;
//!     M3 BatchTradeNoCpi B-side guard deleted: `item3_batch_nocpi_stale_open_refused_on_either_side`;
//!     M4 EWMA_MARK dropped from the bound: both `item3_ewma_mark_*` tests.
//!
//! Round 3 (fix seat fix831, after council prog831r2; orchestrator product call of 8 Dec 2026
//! under Khubair's 7 Dec 21:30 delegation: Hybrid opens are bounded too, exits never refused).
//! 23 tests (6 new: 4 Hybrid, the Hybrid boundary, Manual), matcher 2b08537, test binary from
//! this file (logs: devnet/out/fix831-logs/r3/):
//!   * round-2 head b6555b7a (`.so` 39b76b56..., Hybrid exempt): **3 RED / 20 GREEN**.
//!     `item3_hybrid_stale_external_oracle_open_refused` (TradeCpi +2 FILLED at oracle age
//!     1,000) and `item3_hybrid_bound_is_exactly_150_slots` (+1 FILLED at age 151) are stale
//!     opens that went through; `item3_hybrid_after_hours_prints_and_a_frozen_feed_...` is RED
//!     because the open at age 151 is answered by the engine's EngineLossStale (121), not by
//!     the open guard (140).
//!   * round-3 head (`.so` 2fb91e15...): **23 / 23 GREEN**.
//!   * mutants of the round-3 source, one build each, every one RED:
//!     M1 `>=`: both `*_bound_is_exactly_150_slots`; M2: `item3_trade_nocpi_b_side_only_open_refused`
//!     + the Hybrid stale-open test; M3: `item3_batch_nocpi_stale_open_refused_on_either_side`;
//!     M4: both `item3_ewma_mark_*`; H1 (Hybrid dropped = round 2): the 3 Hybrid tests above;
//!     M6 (bound every mode, council prover's surviving mutant): `item3_manual_is_not_bound`;
//!     M7 (Hybrid keyed on max(last_good_oracle_slot, mark_ewma_last_slot), i.e. a trade print
//!     refreshes it): `item3_hybrid_bound_is_exactly_150_slots` (+1 FILLED at 151) and the
//!     after-hours test.
//!
//! Round 4 (fix seat fix831, after council prog831r3; orchestrator engineering/product call of
//! 8 Dec 2026 under Khubair's 7 Dec 21:30 delegation: per-leg publish-age bound, upstream
//! 8cc7741e ported, stalest leg decides, exits never refused). The Hybrid bound is now
//! `min(max_staleness_secs, 60)` SECONDS of each leg's own stored publish time (the test clock is
//! 1 s per slot); `item3_hybrid_bound_is_exactly_150_slots` is replaced by
//! `item3_hybrid_bound_is_exactly_60_seconds_of_publish_age`; 8 `r4_*` tests are added (the
//! council's risk / skeptic / upstream PoCs, the 8cc7741e public test, 60/61 s, creator
//! max_staleness 86,400 and 30, stalest stored leg). 31 tests (logs: devnet/out/fix831-logs/r4/):
//!   * round-3 head 8704fbd1 (`.so` 2fb91e15...): **9 RED / 22 GREEN**; every RED is a stale
//!     Hybrid open that FILLED (61 s, 209 s, 900 s, a 1,000 s-old leg, a stale stored leg, mss 30
//!     at 31 s) or the incoherent composite crank that was accepted.
//!   * round-4 head: **31 / 31 GREEN**.
//!   * mutants of the round-4 source, one build each, all RED: R4-M1 `>=` (4 tests), R4-M2
//!     freshest leg decides (stalest_stored_leg), R4-M3 8cc7741e coherence dropped (2), R4-M4
//!     flat 60 ignoring max_staleness (mss 30), R4-M5 max(max_staleness, 60) = prover P-MB (7),
//!     R4-M6 Hybrid back on the 150-slot bound = round 3 (7), R4-M7 bound every mode (Manual),
//!     R4-M8 Hybrid exempt (10), R4-M9 exits refused too (15).
use litesvm::LiteSVM;
use percolator::{SideV16, POS_SCALE};
use percolator_prog::{
    ix::{CrankObservationHint, Instruction as ProgInstruction},
    oracle_v16, state,
};
use solana_sdk::{
    account::Account,
    clock::Clock,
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

const MATCHER_CONTEXT_LEN: usize = 320;
const Q: i128 = POS_SCALE as i128;
const PRICE: u64 = 1_000_000;
/// The keeper's last push is this many slots old in every "stale" scenario.
const STALE_AGE: u64 = 1_000;

/// P2 matcher `ERR_STALE_MARK`.
const ERR_STALE_MARK: &str = "Custom(8002)";
/// The matcher context's v2 block in the ctx ACCOUNT: `CTX_VAMM_OFFSET` (64, after the 64-byte
/// matcher return) + `v2::V2_BLOCK_CTX_OFFSET` (178, inside `MatcherCtx`).
const V2_BLOCK_OFF: usize = 64 + 178;
const V2_FLAG_STALE_ALLOW_REDUCING: u8 = 1;

fn program_path() -> PathBuf {
    if let Some(p) = std::env::var_os("P1_WRAPPER_SO") {
        return PathBuf::from(p);
    }
    let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.push("target/deploy/percolator_prog.so");
    assert!(
        path.exists(),
        "BPF not found at {path:?}; run cargo build-sbf -- --features devnet"
    );
    path
}

fn matcher_path() -> PathBuf {
    if let Some(p) = std::env::var_os("V22_MATCHER_SO") {
        return PathBuf::from(p);
    }
    let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.pop();
    path.push("percolator-match/target/deploy/percolator_match.so");
    assert!(path.exists(), "v2.2 matcher BPF not found at {path:?}");
    path
}

fn spl_token_program_path() -> PathBuf {
    let cargo_home = std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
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
    let ata_program: Pubkey = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"
        .parse()
        .unwrap();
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

fn matcher_delegate(
    program_id: &Pubkey,
    market: &Pubkey,
    maker: &Pubkey,
    maker_owner: &Pubkey,
    matcher_program: &Pubkey,
    matcher_context: &Pubkey,
) -> (Pubkey, u8) {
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
}

/// `PercolatorError::OracleStaleOpen` (140, claimed in ledger/v22-allocations.md). Hard-coded so
/// this file compiles unchanged against the pre-fix wrapper (where nothing returns 140).
const ERR_STALE_OPEN: &str = "Custom(140)";

/// The refusal the item-3 invariant requires: the wrapper's named open-staleness error. On the
/// pre-fix wrapper (no such error) any outcome fails the assertion -- the test is RED there by
/// construction, and prints what actually happened.
fn assert_stale_open_refused(r: &Result<u64, String>, what: &str) {
    println!("{what}: {r:?}");
    let code = ERR_STALE_OPEN;
    match r {
        Err(e) => assert!(
            e.contains(&format!("InstructionError(2, {code})")),
            "{what}: expected the wrapper's stale-open refusal {code}, got {e}"
        ),
        Ok(_) => panic!("{what}: an OPEN on a stale mark FILLED"),
    }
}

struct Lp {
    owner: Keypair,
    account: Pubkey,
    ctx: Pubkey,
    delegate: Pubkey,
    delegate_bump: u8,
}

struct Env {
    svm: LiteSVM,
    program_id: Pubkey,
    payer: Keypair,
    admin: Keypair,
    market: Pubkey,
    mint: Pubkey,
    vault: Pubkey,
    vault_authority: Pubkey,
    matcher_program: Pubkey,
    upgrade_authority: Keypair,
    program_data: Pubkey,
    portfolio_account_len: usize,
    /// The asset's oracle mode (AUTH_MARK, EWMA_MARK, Hybrid or Manual) and how the keeper
    /// refreshes it.
    mode: Mode,
    /// Hybrid only: the crank's portfolio (PermissionlessCrank needs one).
    keeper_portfolio: Option<Pubkey>,
    /// Hybrid only: the configured leg feeds (leg 0 = `HYBRID_FEED`; round-4 multi-leg tests
    /// add `HYBRID_FEED2` = 1.0 as a multiplying leg). The keeper publishes EVERY leg at one
    /// common publish time (coherent, upstream 8cc7741e).
    hybrid_feeds: Vec<[u8; 32]>,
}

/// Oracle mode of the test asset.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    /// AUTH_MARK: the keeper pushes PushAuthMark (the devnet shape).
    AuthMark,
    /// EWMA_MARK: the keeper pushes PushEwmaMark.
    EwmaMark,
    /// ORACLE_MODE_HYBRID_AFTER_HOURS: one Pyth leg; the keeper cranks a NEWER Pyth publish
    /// (an ADVANCED external read is the only thing that refreshes `last_good_oracle_slot`).
    Hybrid,
    /// Manual (the InitMarket default): no external price, no keeper.
    Manual,
}

/// Hybrid: the Pyth feed id of the single leg.
const HYBRID_FEED: [u8; 32] = [0x83; 32];
/// Hybrid: the after-hours switch (past it the target follows the trade EWMA). Small, like the
/// existing hybrid suites, so every "stale" case below is also after-hours.
const HYBRID_SOFT_STALE_SLOTS: u64 = 10;
/// Hybrid: Pyth publish-age limit of the read (`max_staleness_secs`).
const HYBRID_MAX_STALENESS_SECS: u64 = 60;
/// Round 4: the second leg's Pyth feed id (a multiplying leg priced 1.0, so the composite is
/// leg 0's price).
const HYBRID_FEED2: [u8; 32] = [0x84; 32];
/// Round 4: the second leg's price (1.0 at e6).
const HYBRID_LEG2_PRICE: u64 = 1_000_000;
/// Round 4: the open bound in seconds of publish age (`OPEN_MAX_ORACLE_PUBLISH_AGE_SECS`).
const OPEN_PUBLISH_AGE_SECS: i64 = 60;
/// Round 4: a creator-set `max_staleness_secs` at the program's ceiling (1 day): it must NOT
/// loosen the open bound.
const CREATOR_MAX_STALENESS_SECS: u64 = 86_400;
/// Hybrid: the test clock's unix time is `HYBRID_TS0 + slot` (1 s per slot, so consecutive
/// slots have distinct publish times).
const HYBRID_TS0: i64 = 1_700_000_000;

impl Env {
    fn new() -> Self {
        Self::new_kind(Mode::AuthMark)
    }

    fn new_mode(ewma: bool) -> Self {
        Self::new_kind(if ewma { Mode::EwmaMark } else { Mode::AuthMark })
    }

    /// `ewma = true`: the asset is configured EWMA_MARK (ConfigureEwmaMark, halflife 10 slots,
    /// `mark_min_fee` 0 so every priced trade print moves the mark, price-move cap 1 bps/slot)
    /// and the keeper pushes PushEwmaMark; otherwise AUTH_MARK / PushAuthMark (the devnet shape).
    /// `Mode::Hybrid`: ConfigureHybridOracle with one Pyth leg (soft-stale 10 slots, same
    /// 1 bps/slot price-move cap as EWMA so after-hours exits stay under the fee cap), and the
    /// keeper cranks a newer Pyth publish. `Mode::Manual`: no oracle configured.
    fn new_kind(mode: Mode) -> Self {
        let ewma = mode == Mode::EwmaMark;
        let mut svm = LiteSVM::new();
        let program_id = percolator_prog::id();
        svm.add_program(
            program_id,
            &std::fs::read(program_path()).expect("read wrapper BPF"),
        );
        svm.add_program(
            spl_token::ID,
            &std::fs::read(spl_token_program_path()).expect("read token BPF"),
        );
        let matcher_program = Pubkey::new_unique();
        svm.add_program(
            matcher_program,
            &std::fs::read(matcher_path()).expect("read matcher BPF"),
        );
        let payer = Keypair::new();
        let admin = Keypair::new();
        let market_kp = Keypair::new();
        let market = market_kp.pubkey();
        let mint = Pubkey::new_unique();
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
        svm.set_account(mint, acct(make_mint_data(), spl_token::ID))
            .unwrap();
        svm.set_account(
            vault,
            acct(make_token_data(mint, vault_authority, 0), spl_token::ID),
        )
        .unwrap();
        svm.set_account(
            market,
            acct(
                vec![0u8; state::market_account_len_for_capacity(1).unwrap()],
                program_id,
            ),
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
            vault_authority,
            matcher_program,
            upgrade_authority: Keypair::new(),
            program_data: Pubkey::default(),
            portfolio_account_len: state::portfolio_account_len_for_market_slots(1).unwrap(),
            mode,
            keeper_portfolio: None,
            hybrid_feeds: vec![HYBRID_FEED],
        };
        let admin = env.admin.insecure_clone();
        env.send(
            ProgInstruction::InitMarket {
                max_portfolio_assets: 1,
                h_min: 0,
                h_max: 10,
                initial_price: PRICE,
                min_nonzero_mm_req: 1,
                min_nonzero_im_req: 2,
                maintenance_margin_bps: 10_000,
                initial_margin_bps: 10_000,
                max_trading_fee_bps: 10_000,
                trade_fee_base_bps: 0,
                liquidation_fee_bps: 0,
                liquidation_fee_cap: 0,
                min_liquidation_abs: 0,
                // EWMA_MARK charges a mark-externality fee floor of
                // `max_price_move_bps_per_slot * asset dt` (`dynamic_fee_bps_with_externality_floor`);
                // at 10_000 any EWMA trade after >= 2 idle slots exceeds `max_trading_fee_bps`
                // (EngineInvalidConfig, 14) -- exits included. 1 bps/slot keeps a 1,000-slot-stale
                // EWMA exit tradeable (floor 1,000 bps), so only the item-3 guard decides.
                max_price_move_bps_per_slot: if ewma || mode == Mode::Hybrid { 1 } else { 10_000 },
                max_accrual_dt_slots: 1,
                max_abs_funding_e9_per_slot: 0,
                min_funding_lifetime_slots: 1,
                max_account_b_settlement_chunks: 1,
                max_bankrupt_close_chunks: 1,
                max_bankrupt_close_lifetime_slots: 100,
                maintenance_fee_per_slot: 0,
            },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(market, true),
                AccountMeta::new_readonly(mint, false),
            ],
            &[&admin, &market_kp],
        )
        .expect("init market");
        // Then move to a realistic slot so "stale by 1,000 slots" never underflows.
        env.warp(10_000);
        // ProgramData mock for the tag-93 upgrade-authority gate.
        let ua = env.upgrade_authority.insecure_clone();
        env.svm.airdrop(&ua.pubkey(), 1_000_000_000).unwrap();
        let (program_data, _) = Pubkey::find_program_address(
            &[program_id.as_ref()],
            &solana_sdk::bpf_loader_upgradeable::id(),
        );
        let mut pd = vec![0u8; 45];
        pd[0..4].copy_from_slice(&3u32.to_le_bytes());
        pd[12] = 1;
        pd[13..45].copy_from_slice(ua.pubkey().as_ref());
        env.svm
            .set_account(
                program_data,
                acct(pd, solana_sdk::bpf_loader_upgradeable::id()),
            )
            .unwrap();
        env.program_data = program_data;
        // Devnet oracle shape: AUTH_MARK, the keeper (here: admin = oracle authority) pushes.
        match mode {
            Mode::EwmaMark => {
                env.configure_ewma_mark(PRICE).expect("configure ewma mark");
                assert_eq!(env.oracle_mode(), 2, "EWMA_MARK");
            }
            Mode::AuthMark => {
                env.configure_auth_mark(PRICE).expect("configure auth mark");
                assert_eq!(env.oracle_mode(), 3, "AUTH_MARK");
            }
            Mode::Hybrid => {
                env.configure_hybrid(PRICE).expect("configure hybrid oracle");
                assert_eq!(env.oracle_mode(), 1, "HYBRID_AFTER_HOURS");
                assert_eq!(env.last_good_oracle_slot(), env.slot());
                let owner = Keypair::new();
                let kp = env.portfolio(&owner, 0);
                env.keeper_portfolio = Some(kp);
            }
            Mode::Manual => {
                assert_eq!(env.oracle_mode(), 0, "MANUAL (InitMarket default)");
            }
        }
        env
    }

    /// A Pyth price-update account (receiver-owned) for `HYBRID_FEED` at `publish_time`.
    fn set_pyth(&mut self, price_e6: u64, publish_time: i64) -> Pubkey {
        self.set_pyth_feed(HYBRID_FEED, price_e6, publish_time)
    }

    /// A Pyth price-update account (receiver-owned) for `feed` at `publish_time`.
    fn set_pyth_feed(&mut self, feed: [u8; 32], price_e6: u64, publish_time: i64) -> Pubkey {
        let mut data = vec![0u8; 134];
        data[0..8].copy_from_slice(&[0x22, 0xf1, 0x23, 0x63, 0x9d, 0x7e, 0xf4, 0xcd]);
        data[40] = 1;
        data[41..73].copy_from_slice(&feed);
        data[73..81].copy_from_slice(&(price_e6 as i64).to_le_bytes());
        data[81..89].copy_from_slice(&1u64.to_le_bytes());
        data[89..93].copy_from_slice(&(-6i32).to_le_bytes());
        data[93..101].copy_from_slice(&publish_time.to_le_bytes());
        let key = Pubkey::new_unique();
        self.svm
            .set_account(
                key,
                Account {
                    lamports: 1_000_000_000,
                    data,
                    owner: oracle_v16::PYTH_RECEIVER_PROGRAM_ID,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        key
    }

    fn unix_ts(&self) -> i64 {
        self.svm.get_sysvar::<Clock>().unix_timestamp
    }

    fn configure_hybrid(&mut self, price: u64) -> Result<u64, String> {
        let (now_slot, now_unix_ts) = (self.slot(), self.unix_ts());
        let leg = self.set_pyth(price, now_unix_ts);
        let (observation_sequence, market_id) = (self.oracle_seq() + 1, self.market_id());
        let (admin, m) = (self.admin.insecure_clone(), self.market);
        self.send(
            ProgInstruction::ConfigureHybridOracle {
                market_id,
                asset_index: 0,
                now_slot,
                now_unix_ts,
                oracle_leg_count: 1,
                oracle_leg_flags: 0,
                max_staleness_secs: HYBRID_MAX_STALENESS_SECS,
                hybrid_soft_stale_slots: HYBRID_SOFT_STALE_SLOTS,
                mark_ewma_halflife_slots: 10,
                mark_min_fee: 0,
                invert: 0,
                unit_scale: 0,
                conf_filter_bps: 500,
                oracle_leg_feeds: [HYBRID_FEED, [0u8; 32], [0u8; 32]],
                observation_sequence,
            },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(m, false),
                AccountMeta::new_readonly(leg, false),
            ],
            &[&admin],
        )
    }

    /// Round 4: re-run ConfigureHybridOracle (before any position exists) with `feeds` as the
    /// legs (all published now, coherent) and a creator `max_staleness_secs`.
    fn reconfigure_hybrid(&mut self, feeds: &[[u8; 32]], max_staleness_secs: u64) -> Result<u64, String> {
        let (now_slot, now_unix_ts) = (self.slot(), self.unix_ts());
        let legs = self.publish_legs_at(now_unix_ts, &feeds.to_vec(), PRICE);
        let mut leg_feeds = [[0u8; 32]; 3];
        leg_feeds[..feeds.len()].copy_from_slice(feeds);
        let (observation_sequence, market_id) = (self.oracle_seq() + 1, self.market_id());
        let (admin, m) = (self.admin.insecure_clone(), self.market);
        let mut accounts = vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(m, false)];
        accounts.extend(legs.iter().map(|l| AccountMeta::new_readonly(*l, false)));
        let r = self.send(
            ProgInstruction::ConfigureHybridOracle {
                market_id,
                asset_index: 0,
                now_slot,
                now_unix_ts,
                oracle_leg_count: feeds.len() as u8,
                oracle_leg_flags: 0,
                max_staleness_secs,
                hybrid_soft_stale_slots: HYBRID_SOFT_STALE_SLOTS,
                mark_ewma_halflife_slots: 10,
                mark_min_fee: 0,
                invert: 0,
                unit_scale: 0,
                conf_filter_bps: 500,
                oracle_leg_feeds: leg_feeds,
                observation_sequence,
            },
            accounts,
            &[&admin],
        );
        if r.is_ok() {
            self.hybrid_feeds = feeds.to_vec();
        }
        r
    }

    /// Round 4: one Pyth account per feed, all at `publish_time` (leg 0 at `price`, the others
    /// at `HYBRID_LEG2_PRICE` = 1.0).
    fn publish_legs_at(&mut self, publish_time: i64, feeds: &Vec<[u8; 32]>, price: u64) -> Vec<Pubkey> {
        feeds
            .iter()
            .enumerate()
            .map(|(i, f)| self.set_pyth_feed(*f, if i == 0 { price } else { HYBRID_LEG2_PRICE }, publish_time))
            .collect()
    }

    /// Round 4: a PermissionlessCrank of asset 0 naming `kp`, with `legs` as its oracle tail.
    fn crank_legs(&mut self, kp: Pubkey, legs: &[Pubkey]) -> Result<u64, String> {
        let now_slot = self.slot();
        let (payer, m) = (self.payer.pubkey(), self.market);
        let mut accounts = vec![
            AccountMeta::new(payer, true),
            AccountMeta::new(m, false),
            AccountMeta::new(kp, false),
        ];
        accounts.extend(legs.iter().map(|l| AccountMeta::new_readonly(*l, false)));
        self.send(
            ProgInstruction::PermissionlessCrank {
                now_slot,
                observations: vec![CrankObservationHint { asset_index: 0, oracle_accounts: legs.len() as u8 }],
            },
            accounts,
            &[],
        )
    }

    /// Round 4: crank `legs` (whatever they hold), then keep cranking them until the engine has
    /// caught the asset up to the clock, then refresh `positioned` (22 = nothing to do is fine).
    /// Returns the first crank's result. Catch-up cranks may answer OracleStale when the set is
    /// incoherent inside the soft-stale window; past it they fall back to the after-hours EWMA.
    fn crank_legs_and_catch_up(&mut self, legs: &[Pubkey], positioned: &[Pubkey]) -> Result<u64, String> {
        let kp = self.keeper_portfolio.expect("hybrid keeper portfolio");
        let first = self.crank_legs(kp, legs);
        let now = self.slot();
        let mut cranks = 1;
        while self.asset_slot_last() < now {
            assert!(cranks < 3_000, "hybrid catch-up did not finish");
            if self.crank_legs(kp, legs).is_err() {
                break;
            }
            cranks += 1;
        }
        for p in positioned {
            let _ = self.crank_legs(*p, legs);
        }
        first
    }

    /// Round 4: the stored per-leg publish times (and leg count) of asset 0.
    fn leg_publish_times(&self) -> (u8, [i64; 3]) {
        let data = self.svm.get_account(&self.market).unwrap().data;
        let p = state::read_asset_oracle_profile(&data, 0).unwrap();
        (p.oracle_leg_count, p.oracle_leg_publish_times)
    }

    /// Hybrid: a PermissionlessCrank of asset 0 at the current slot, with `leg` as its oracle
    /// tail (or no tail: the after-hours fallback).
    fn crank_hybrid(&mut self, leg: Option<Pubkey>) -> Result<u64, String> {
        let kp = self.keeper_portfolio.expect("hybrid keeper portfolio");
        self.crank_hybrid_portfolio(kp, leg)
    }

    /// Hybrid: a PermissionlessCrank of asset 0 naming `kp` as its portfolio (refreshes it).
    fn crank_hybrid_portfolio(&mut self, kp: Pubkey, leg: Option<Pubkey>) -> Result<u64, String> {
        let now_slot = self.slot();
        let (payer, m) = (self.payer.pubkey(), self.market);
        let mut accounts = vec![
            AccountMeta::new(payer, true),
            AccountMeta::new(m, false),
            AccountMeta::new(kp, false),
        ];
        if let Some(leg) = leg {
            accounts.push(AccountMeta::new_readonly(leg, false));
        }
        self.send(
            ProgInstruction::PermissionlessCrank {
                now_slot,
                observations: vec![CrankObservationHint {
                    asset_index: 0,
                    oracle_accounts: leg.is_some() as u8,
                }],
            },
            accounts,
            &[],
        )
    }

    /// Hybrid keeper: the feed publishes a NEW price at the current unix time and the crank
    /// reads it (an advanced external read). Returns the Pyth account.
    fn publish_and_crank(&mut self, price: u64) -> Pubkey {
        let ts = self.unix_ts();
        if self.hybrid_feeds.len() > 1 {
            let feeds = self.hybrid_feeds.clone();
            let legs = self.publish_legs_at(ts, &feeds, price);
            let kp = self.keeper_portfolio.expect("hybrid keeper portfolio");
            self.crank_legs(kp, &legs).expect("hybrid crank of a fresh coherent publish");
            return legs[0];
        }
        let leg = self.set_pyth(price, ts);
        self.crank_hybrid(Some(leg)).expect("hybrid crank of a fresh Pyth publish");
        leg
    }

    /// Hybrid keeper after a long gap: crank a newer publish, then keep cranking (the same
    /// fresh read; it does not advance again) until the engine has caught the asset up to the
    /// clock, then refresh every positioned portfolio (a crank that finds nothing to do for
    /// one answers EngineNonProgress, 22, which is fine). Taking in a price after a gap leaves the
    /// asset loss-stale (`slot_last < now`) until the bounded catch-up (`max_accrual_dt_slots` =
    /// 1 here) completes; in that window EVERY trade on the asset, reduces and exact closes
    /// included, gets EngineLossStale (121) (round-4 correction of the R3-16 wording, which said
    /// only risk-increasing trades). That is pre-existing engine behaviour, independent of the
    /// open-staleness guard (which answers 140 for opens only).
    fn publish_and_catch_up(&mut self, price: u64, positioned: &[Pubkey]) {
        let leg = self.publish_and_crank(price);
        let now = self.slot();
        let mut cranks = 1;
        while self.asset_slot_last() < now {
            assert!(cranks < 2_000, "hybrid catch-up did not finish");
            self.crank_hybrid(Some(leg)).expect("hybrid catch-up crank");
            cranks += 1;
        }
        for p in positioned {
            if let Err(e) = self.crank_hybrid_portfolio(*p, Some(leg)) {
                assert!(e.contains("Custom(22)"), "refresh crank of a positioned portfolio: {e}");
            }
        }
        println!("hybrid catch-up: {cranks} cranks to reach slot {now}");
    }

    fn asset_slot_last(&self) -> u64 {
        let data = self.svm.get_account(&self.market).unwrap().data;
        let (_, group) = state::read_market(&data).unwrap();
        group.assets[0].slot_last
    }

    fn send(
        &mut self,
        ix: ProgInstruction,
        accounts: Vec<AccountMeta>,
        signers: &[&Keypair],
    ) -> Result<u64, String> {
        let instruction = Instruction {
            program_id: self.program_id,
            accounts,
            data: ix.encode(),
        };
        self.send_raw(instruction, signers)
    }

    fn send_raw(&mut self, instruction: Instruction, signers: &[&Keypair]) -> Result<u64, String> {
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
        self.svm
            .send_transaction(tx)
            .map(|meta| meta.compute_units_consumed)
            .map_err(|e| format!("{e:?}"))
    }

    fn slot(&self) -> u64 {
        self.svm.get_sysvar::<Clock>().slot
    }

    fn warp(&mut self, slot: u64) {
        let mut clock = self.svm.get_sysvar::<Clock>();
        clock.slot = slot;
        if self.mode == Mode::Hybrid {
            clock.unix_timestamp = HYBRID_TS0 + slot as i64;
        }
        self.svm.set_sysvar::<Clock>(&clock);
    }

    fn market_id(&self) -> u64 {
        state::read_market_trade_preflight(&self.svm.get_account(&self.market).unwrap().data, 0)
            .unwrap()
            .3
    }

    fn oracle_seq(&self) -> u64 {
        state::read_asset_control_sequences(&self.svm.get_account(&self.market).unwrap().data, 0)
            .unwrap()
            .oracle_observation
    }

    fn last_good_oracle_slot(&self) -> u64 {
        state::read_asset_oracle_profile(&self.svm.get_account(&self.market).unwrap().data, 0)
            .unwrap()
            .last_good_oracle_slot
    }

    fn oracle_mode(&self) -> u8 {
        state::read_asset_oracle_profile(&self.svm.get_account(&self.market).unwrap().data, 0)
            .unwrap()
            .oracle_mode
    }

    fn mark_ewma(&self) -> (u64, u64) {
        let p =
            state::read_asset_oracle_profile(&self.svm.get_account(&self.market).unwrap().data, 0)
                .unwrap();
        (p.mark_ewma_e6, p.mark_ewma_last_slot)
    }

    fn permissionless_resolve_stale_slots(&self) -> u64 {
        state::read_market_config_mode_and_capacity(
            &self.svm.get_account(&self.market).unwrap().data,
        )
        .unwrap()
        .0
        .permissionless_resolve_stale_slots
    }

    fn configure_auth_mark(&mut self, mark: u64) -> Result<u64, String> {
        let (now_slot, observation_sequence, market_id) =
            (self.slot(), self.oracle_seq() + 1, self.market_id());
        let (admin, m) = (self.admin.insecure_clone(), self.market);
        self.send(
            ProgInstruction::ConfigureAuthMark {
                asset_index: 0,
                market_id,
                now_slot,
                initial_mark_e6: mark,
                observation_sequence,
            },
            vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(m, false)],
            &[&admin],
        )
    }

    fn configure_ewma_mark(&mut self, mark: u64) -> Result<u64, String> {
        let (now_slot, observation_sequence, market_id) =
            (self.slot(), self.oracle_seq() + 1, self.market_id());
        let (admin, m) = (self.admin.insecure_clone(), self.market);
        self.send(
            ProgInstruction::ConfigureEwmaMark {
                asset_index: 0,
                market_id,
                now_slot,
                initial_mark_e6: mark,
                mark_ewma_halflife_slots: 10,
                mark_min_fee: 0,
                observation_sequence,
            },
            vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(m, false)],
            &[&admin],
        )
    }

    /// The keeper's PushEwmaMark at the current slot (EWMA_MARK assets).
    fn push_ewma_mark(&mut self, mark: u64) -> Result<u64, String> {
        let (now_slot, observation_sequence, market_id) =
            (self.slot(), self.oracle_seq() + 1, self.market_id());
        let (admin, m) = (self.admin.insecure_clone(), self.market);
        self.send(
            ProgInstruction::PushEwmaMark {
                asset_index: 0,
                market_id,
                now_slot,
                mark_e6: mark,
                observation_sequence,
            },
            vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(m, false)],
            &[&admin],
        )
    }

    /// The keeper's push at the current slot (PushAuthMark, or PushEwmaMark on EWMA_MARK).
    fn push_mark(&mut self, mark: u64) -> Result<u64, String> {
        match self.mode {
            Mode::EwmaMark => self.push_ewma_mark(mark),
            Mode::AuthMark => self.push_auth_mark(mark),
            Mode::Hybrid => {
                self.publish_and_crank(mark);
                Ok(0)
            }
            Mode::Manual => panic!("Manual has no keeper push"),
        }
    }

    /// The keeper's push at the current slot.
    fn push_auth_mark(&mut self, mark: u64) -> Result<u64, String> {
        let (now_slot, observation_sequence, market_id) =
            (self.slot(), self.oracle_seq() + 1, self.market_id());
        let (admin, m) = (self.admin.insecure_clone(), self.market);
        self.send(
            ProgInstruction::PushAuthMark {
                asset_index: 0,
                market_id,
                now_slot,
                mark_e6: mark,
                observation_sequence,
            },
            vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(m, false)],
            &[&admin],
        )
    }

    /// The keeper stops: the clock moves `STALE_AGE` slots past the last push.
    fn keeper_stalls(&mut self) {
        let last = self.last_good_oracle_slot();
        self.warp(last + STALE_AGE);
        assert_eq!(self.slot() - self.last_good_oracle_slot(), STALE_AGE);
    }

    /// The keeper resumes: a fresh push at the current slot.
    fn keeper_resumes(&mut self) {
        let s = self.slot() + 1;
        self.warp(s);
        self.push_mark(PRICE).expect("fresh push");
        assert_eq!(self.last_good_oracle_slot(), self.slot());
    }

    fn portfolio(&mut self, owner: &Keypair, deposit: u128) -> Pubkey {
        let portfolio_kp = Keypair::new();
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
        self.send(
            ProgInstruction::InitPortfolio,
            vec![
                AccountMeta::new(owner.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new(portfolio, true),
            ],
            &[owner, &portfolio_kp],
        )
        .expect("init portfolio");
        if deposit > 0 {
            self.deposit(owner, portfolio, deposit).expect("deposit");
        }
        portfolio
    }

    fn deposit(&mut self, owner: &Keypair, portfolio: Pubkey, amount: u128) -> Result<u64, String> {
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
        let (portfolio_id, expected_sequence, _) = self.identity(portfolio);
        let (market, vault) = (self.market, self.vault);
        self.send(
            ProgInstruction::Deposit {
                portfolio_id,
                expected_sequence,
                amount,
            },
            vec![
                AccountMeta::new(owner.pubkey(), true),
                AccountMeta::new(market, false),
                AccountMeta::new(portfolio, false),
                AccountMeta::new(source, false),
                AccountMeta::new(vault, false),
                AccountMeta::new_readonly(spl_token::ID, false),
            ],
            &[owner],
        )
    }

    fn withdraw(&mut self, owner: &Keypair, portfolio: Pubkey, amount: u128) -> Result<u64, String> {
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
        let (portfolio_id, expected_sequence, _) = self.identity(portfolio);
        let (market, vault, va) = (self.market, self.vault, self.vault_authority);
        let r = self.send(
            ProgInstruction::Withdraw {
                portfolio_id,
                expected_sequence,
                amount,
            },
            vec![
                AccountMeta::new(owner.pubkey(), true),
                AccountMeta::new(market, false),
                AccountMeta::new(portfolio, false),
                AccountMeta::new(dest, false),
                AccountMeta::new(vault, false),
                AccountMeta::new_readonly(va, false),
                AccountMeta::new_readonly(spl_token::ID, false),
            ],
            &[owner],
        );
        if r.is_ok() {
            let got = TokenAccount::unpack(&self.svm.get_account(&dest).unwrap().data)
                .unwrap()
                .amount;
            assert_eq!(got as u128, amount, "withdraw paid the amount");
        }
        r
    }

    fn identity(&self, portfolio: Pubkey) -> (u64, u64, u64) {
        let data = self.svm.get_account(&portfolio).unwrap().data;
        (
            state::read_portfolio_id(&data).unwrap(),
            state::read_portfolio_matcher_sequence(&data).unwrap(),
            state::read_portfolio_position_epoch(&data).unwrap(),
        )
    }

    fn pos(&self, portfolio: Pubkey) -> i128 {
        let p = state::read_portfolio(&self.svm.get_account(&portfolio).unwrap().data).unwrap();
        p.legs
            .iter()
            .find(|l| l.active && l.asset_index == 0)
            .map(|l| match l.side {
                SideV16::Long => l.basis_pos_q.unsigned_abs() as i128,
                SideV16::Short => -(l.basis_pos_q.unsigned_abs() as i128),
            })
            .unwrap_or(0)
    }

    /// Matcher LP: portfolio + SetMatcherConfig + wrapper tag 83 InitMatcherCtx, kind 2
    /// (Adaptive: the matcher writes its default v2 block, max_mark_age_slots = 150).
    fn lp(&mut self, deposit: u128) -> Lp {
        let owner = Keypair::new();
        let account = self.portfolio(&owner, deposit);
        let ctx = Pubkey::new_unique();
        let (delegate, delegate_bump) = matcher_delegate(
            &self.program_id,
            &self.market,
            &account,
            &owner.pubkey(),
            &self.matcher_program,
            &ctx,
        );
        self.svm
            .set_account(
                ctx,
                Account {
                    lamports: 1_000_000_000,
                    data: vec![0u8; MATCHER_CONTEXT_LEN],
                    owner: self.matcher_program,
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
        let (mp, market) = (self.matcher_program, self.market);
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
                AccountMeta::new_readonly(market, false),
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
                kind: 2,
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
                AccountMeta::new_readonly(market, false),
                AccountMeta::new(account, false),
                AccountMeta::new(ctx, false),
                AccountMeta::new_readonly(mp, false),
                AccountMeta::new_readonly(delegate, false),
            ],
            &[&owner],
        )
        .expect("init matcher ctx");
        let lp = Lp {
            owner,
            account,
            ctx,
            delegate,
            delegate_bump,
        };
        let (age, flags) = self.matcher_v2(&lp);
        assert_eq!(age, 150, "kind-2 default v2 block: max_mark_age_slots = 150");
        assert_eq!(
            flags & V2_FLAG_STALE_ALLOW_REDUCING,
            V2_FLAG_STALE_ALLOW_REDUCING,
            "kind-2 default v2 block: STALE_ALLOW_REDUCING on"
        );
        lp
    }

    /// (max_mark_age_slots, v2 flags) of the LP's matcher context.
    fn matcher_v2(&self, lp: &Lp) -> (u16, u8) {
        let d = self.svm.get_account(&lp.ctx).unwrap().data;
        let b = &d[V2_BLOCK_OFF..V2_BLOCK_OFF + 78];
        assert_eq!(b[0], 1, "v2 block present");
        (u16::from_le_bytes([b[24], b[25]]), b[1])
    }

    /// The LP owner retunes its matcher (matcher tag 5, owner-proof auth, op 1 SetParams): the
    /// same core params, the context's current v2 config, but `max_mark_age_slots = age`.
    fn set_matcher_mark_age(&mut self, lp: &Lp, age: u16) {
        let d = self.svm.get_account(&lp.ctx).unwrap().data;
        let b = d[V2_BLOCK_OFF..V2_BLOCK_OFF + 78].to_vec();
        let mut p = vec![0u8; 105];
        p[0] = 2; // kind
        p[9..13].copy_from_slice(&100u32.to_le_bytes()); // max_total_bps
        p[33..49].copy_from_slice(&u128::MAX.to_le_bytes()); // max_fill_abs
        p[69] = 1; // enable_v2
        p[70] = b[1]; // flags
        p[71..83].copy_from_slice(&b[2..14]); // fee lo/hi/cold, vol a/b/alpha
        p[83] = b[14]; // vol_warmup (block stores the remaining count)
        p[84] = b[15]; // vol_move_cap
        p[85..93].copy_from_slice(&b[16..24]); // vol_ref, thin_rebate, skew_cap, rebate_cap
        p[93..95].copy_from_slice(&age.to_le_bytes());
        p[95..97].copy_from_slice(&b[26..28]); // observed_stale_slots
        p[97..105].copy_from_slice(&b[30..38]); // skew_ref_inventory
        let mut data = vec![5u8, 1u8];
        data.extend_from_slice(self.program_id.as_ref());
        data.extend_from_slice(self.market.as_ref());
        data.extend_from_slice(lp.account.as_ref());
        data.push(lp.delegate_bump);
        data.push(1); // CONFIGURE_OP_SET_PARAMS
        data.extend_from_slice(&p);
        let ix = Instruction {
            program_id: self.matcher_program,
            accounts: vec![
                AccountMeta::new_readonly(lp.owner.pubkey(), true),
                AccountMeta::new(lp.ctx, false),
            ],
            data,
        };
        let owner = lp.owner.insecure_clone();
        self.send_raw(ix, &[&owner]).expect("matcher tag 5 SetParams");
        assert_eq!(self.matcher_v2(lp).0, age, "matcher mark age retuned");
    }

    /// Tag 93 SetAssetRiskLimits (upgrade-authority signed): P2 ext mode only.
    fn set_matcher_ext_mode(&mut self, matcher_ext_mode: u8) {
        let ua = self.upgrade_authority.insecure_clone();
        let (pd, market) = (self.program_data, self.market);
        self.send(
            ProgInstruction::SetAssetRiskLimits {
                asset_index: 0,
                exec_band_bps: 0,
                lp_exposure_k_bps: 0,
                lp_floor_atoms: 0,
                side_oi_cap_q: 0,
                matcher_ext_mode,
                max_requested_fee_bps: 0,
            },
            vec![
                AccountMeta::new(ua.pubkey(), true),
                AccountMeta::new_readonly(pd, false),
                AccountMeta::new(market, false),
            ],
            &[&ua],
        )
        .expect("tag 93 SetAssetRiskLimits");
    }

    fn trade_cpi(
        &mut self,
        taker: &Keypair,
        taker_account: Pubkey,
        lp: &Lp,
        size_q: i128,
    ) -> Result<u64, String> {
        let (a_id, _, a_epoch) = self.identity(taker_account);
        let (b_id, b_seq, b_epoch) = self.identity(lp.account);
        let market_id = self.market_id();
        let (mp, market) = (self.matcher_program, self.market);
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
                fee_bps: 0,
                limit_price: 0,
                backing_fee_cap_bps: 10_000,
            },
            vec![
                AccountMeta::new(taker.pubkey(), true),
                AccountMeta::new(market, false),
                AccountMeta::new(taker_account, false),
                AccountMeta::new(lp.account, false),
                AccountMeta::new_readonly(mp, false),
                AccountMeta::new(lp.ctx, false),
                AccountMeta::new_readonly(lp.delegate, false),
            ],
            &[taker],
        )
    }

    fn batch_cpi(
        &mut self,
        taker: &Keypair,
        taker_account: Pubkey,
        lp: &Lp,
        size_q: i128,
    ) -> Result<u64, String> {
        let (a_id, _, a_epoch) = self.identity(taker_account);
        let (b_id, b_seq, b_epoch) = self.identity(lp.account);
        let market_id = self.market_id();
        let (mp, market) = (self.matcher_program, self.market);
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
                    fee_bps: 0,
                    limit_price: 0,
                }],
            },
            vec![
                AccountMeta::new(taker.pubkey(), true),
                AccountMeta::new(market, false),
                AccountMeta::new(taker_account, false),
                AccountMeta::new(lp.account, false),
                AccountMeta::new_readonly(mp, false),
                AccountMeta::new(lp.ctx, false),
                AccountMeta::new_readonly(lp.delegate, false),
            ],
            &[taker],
        )
    }

    fn trade_nocpi(
        &mut self,
        a_owner: &Keypair,
        a: Pubkey,
        b_owner: &Keypair,
        b: Pubkey,
        size_q: i128,
    ) -> Result<u64, String> {
        self.trade_nocpi_at(a_owner, a, b_owner, b, size_q, PRICE)
    }

    fn trade_nocpi_at(
        &mut self,
        a_owner: &Keypair,
        a: Pubkey,
        b_owner: &Keypair,
        b: Pubkey,
        size_q: i128,
        exec_price: u64,
    ) -> Result<u64, String> {
        let (a_id, _, a_epoch) = self.identity(a);
        let (b_id, _, b_epoch) = self.identity(b);
        let market_id = self.market_id();
        let market = self.market;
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
                // INV-046: sign the market max (fixture max_trading_fee_bps); fee 0 pays for a zero mark move.
                fee_bps: 10_000,
                backing_fee_cap_bps: 10_000,
            },
            vec![
                AccountMeta::new(a_owner.pubkey(), true),
                AccountMeta::new(b_owner.pubkey(), true),
                AccountMeta::new(market, false),
                AccountMeta::new(a, false),
                AccountMeta::new(b, false),
            ],
            &[a_owner, b_owner],
        )
    }

    /// BatchTradeNoCpi with one leg (both owners sign; no matcher).
    fn batch_nocpi(
        &mut self,
        a_owner: &Keypair,
        a: Pubkey,
        b_owner: &Keypair,
        b: Pubkey,
        size_q: i128,
    ) -> Result<u64, String> {
        let (a_id, _, a_epoch) = self.identity(a);
        let (b_id, _, b_epoch) = self.identity(b);
        let market_id = self.market_id();
        let market = self.market;
        self.send(
            ProgInstruction::BatchTradeNoCpi {
                account_a_portfolio_id: a_id,
                account_a_position_epoch: a_epoch,
                account_b_portfolio_id: b_id,
                account_b_position_epoch: b_epoch,
                legs: vec![percolator_prog::ix::BatchTradeLeg {
                    asset_index: 0,
                    market_id,
                    size_q,
                    exec_price: PRICE,
                    fee_bps: 0,
                }],
            },
            vec![
                AccountMeta::new(a_owner.pubkey(), true),
                AccountMeta::new(b_owner.pubkey(), true),
                AccountMeta::new(market, false),
                AccountMeta::new(a, false),
                AccountMeta::new(b, false),
            ],
            &[a_owner, b_owner],
        )
    }

    fn snapshot(&self, keys: &[Pubkey]) -> Vec<Vec<u8>> {
        keys.iter()
            .map(|k| self.svm.get_account(k).unwrap().data)
            .collect()
    }
}

const DEPOSIT: u128 = 1_000_000_000;

/// Fresh market + kind-2 LP + two takers. With a FRESH mark: A long 5, B short 10, so the LP
/// (and its matcher inventory) is LONG 5. `matcher_ext_mode = 1`.
fn shaped() -> (Env, Keypair, Pubkey, Keypair, Pubkey, Lp) {
    shaped_mode(false)
}

/// `shaped()` on an AUTH_MARK (`ewma = false`) or EWMA_MARK (`ewma = true`) asset.
fn shaped_mode(ewma: bool) -> (Env, Keypair, Pubkey, Keypair, Pubkey, Lp) {
    shaped_kind(if ewma { Mode::EwmaMark } else { Mode::AuthMark })
}

/// `shaped()` on an asset of oracle mode `mode` (not Manual: it needs a keeper).
fn shaped_kind(mode: Mode) -> (Env, Keypair, Pubkey, Keypair, Pubkey, Lp) {
    shaped_env(Env::new_kind(mode))
}

/// Round 4: `shaped()` on a single-leg Hybrid asset whose creator set `max_staleness_secs`.
fn shaped_hybrid_mss(max_staleness_secs: u64) -> (Env, Keypair, Pubkey, Keypair, Pubkey, Lp) {
    let mut env = Env::new_kind(Mode::Hybrid);
    env.reconfigure_hybrid(&[HYBRID_FEED], max_staleness_secs)
        .expect("reconfigure single-leg hybrid");
    shaped_env(env)
}

/// `shaped()` on an already configured env.
fn shaped_env(mut env: Env) -> (Env, Keypair, Pubkey, Keypair, Pubkey, Lp) {
    assert_eq!(
        env.permissionless_resolve_stale_slots(),
        0,
        "InitMarket default: permissionless_resolve_stale_slots = 0 (never matures)"
    );
    let lp = env.lp(DEPOSIT);
    let ta = Keypair::new();
    let a = env.portfolio(&ta, DEPOSIT);
    let tb = Keypair::new();
    let b = env.portfolio(&tb, DEPOSIT);
    env.set_matcher_ext_mode(1);
    env.keeper_resumes();
    env.trade_cpi(&ta, a, &lp, 5 * Q).expect("fresh: A opens long 5");
    env.trade_cpi(&tb, b, &lp, -10 * Q).expect("fresh: B opens short 10");
    assert_eq!(env.pos(lp.account), 5 * Q, "LP long 5");
    (env, ta, a, tb, b, lp)
}

// ─────────────────────────────────────────────────────────────────────────────────────────
// Control: a FRESH mark never trips the guard (it must not over-refuse).
// ─────────────────────────────────────────────────────────────────────────────────────────
#[test]
fn item3_fresh_mark_open_fills() {
    let (mut env, ta, a, _tb, _b, lp) = shaped();
    env.keeper_resumes();
    env.trade_cpi(&ta, a, &lp, Q).expect("fresh mark: a taker open fills");
    assert_eq!(env.pos(a), 6 * Q);
    // Within the guard's bound (the keeper pushed 100 slots ago) an open still fills.
    let s = env.slot() + 100;
    env.warp(s);
    env.trade_cpi(&ta, a, &lp, Q).expect("100-slot-old mark: still fresh, open fills");
    assert_eq!(env.pos(a), 7 * Q);
}

// ─────────────────────────────────────────────────────────────────────────────────────────
// Matcher mark age 0: nothing in the matcher looks at the mark slot.
// ─────────────────────────────────────────────────────────────────────────────────────────
#[test]
fn item3_mark_age_0_stale_taker_open_refused() {
    let (mut env, ta, a, _tb, _b, lp) = shaped();
    env.set_matcher_mark_age(&lp, 0);
    env.keeper_stalls();
    let keys = [env.market, a, lp.account, lp.ctx];
    let before = env.snapshot(&keys);
    // A opens MORE long: grows A, and the LP sells -> LP inventory 5 -> 3 (also an LP-reduce).
    let r = env.trade_cpi(&ta, a, &lp, 2 * Q);
    let filled = r.is_ok();
    assert_stale_open_refused(&r, "mark age 0, stale 1000: taker A opens +2");
    assert!(!filled);
    assert_eq!(env.snapshot(&keys), before, "a refused open mutates nothing");
}

#[test]
fn item3_mark_age_0_stale_taker_open_that_grows_lp_refused() {
    let (mut env, _ta, _a, tb, b, lp) = shaped();
    env.set_matcher_mark_age(&lp, 0);
    env.keeper_stalls();
    // B opens MORE short: the LP buys -> LP inventory grows 5 -> 7.
    let r = env.trade_cpi(&tb, b, &lp, -2 * Q);
    assert_stale_open_refused(&r, "mark age 0, stale 1000: taker B opens -2 (LP grows)");
}

#[test]
fn item3_mark_age_0_stale_batch_open_refused() {
    let (mut env, ta, a, _tb, _b, lp) = shaped();
    env.set_matcher_mark_age(&lp, 0);
    env.keeper_stalls();
    let r = env.batch_cpi(&ta, a, &lp, 2 * Q);
    assert_stale_open_refused(&r, "mark age 0, stale 1000: BatchTradeCpi taker open");
}

// ─────────────────────────────────────────────────────────────────────────────────────────
// Matcher mark age 150 (its default): the matcher refuses an open that grows ITS inventory,
// but STALE_ALLOW_REDUCING lets an open through when it reduces the LP's inventory.
// ─────────────────────────────────────────────────────────────────────────────────────────
#[test]
fn item3_mark_age_150_stale_open_growing_lp_is_refused_by_matcher_8002() {
    let (mut env, _ta, _a, tb, b, lp) = shaped();
    env.keeper_stalls();
    let r = env.trade_cpi(&tb, b, &lp, -2 * Q);
    println!("mark age 150, stale 1000: taker B opens -2 (LP grows): {r:?}");
    // Either refusal is acceptable for the invariant; pre-fix it is the matcher's 8002, with
    // the wrapper guard the wrapper refuses first (before the matcher CPI is reached it would be
    // the matcher; the wrapper's post-fill gate is never reached).
    let e = r.expect_err("stale open that grows the LP must be refused");
    let wrapper = e.contains(&format!("InstructionError(2, {ERR_STALE_OPEN})"));
    assert!(
        e.contains(&format!("InstructionError(2, {ERR_STALE_MARK})")) || wrapper,
        "expected 8002 or the wrapper stale-open refusal, got {e}"
    );
}

#[test]
fn item3_mark_age_150_stale_taker_open_reducing_lp_refused() {
    let (mut env, ta, a, _tb, _b, lp) = shaped();
    env.keeper_stalls();
    assert_eq!(env.matcher_v2(&lp).0, 150);
    // A opens MORE long +2: the LP SELLS, its long inventory 5 -> 3 (lp_reduces under a stale
    // mark: the matcher clips to |inventory| and lets it through).
    let r = env.trade_cpi(&ta, a, &lp, 2 * Q);
    assert_stale_open_refused(&r, "mark age 150, stale 1000: taker A opens +2 (LP reduces)");
}

#[test]
fn item3_mark_age_150_ext_mode_0_stale_taker_open_refused() {
    let (mut env, _ta, _a, tb, b, lp) = shaped();
    // matcher_ext_mode 0 is the InitMarket default: the matcher is sent no mark slot at all.
    env.set_matcher_ext_mode(0);
    env.keeper_stalls();
    let r = env.trade_cpi(&tb, b, &lp, -2 * Q);
    assert_stale_open_refused(&r, "mark age 150, ext mode 0, stale 1000: taker B opens -2");
}

#[test]
fn item3_trade_nocpi_stale_open_refused() {
    let (mut env, ta, a, tb, b, _lp) = shaped();
    env.keeper_stalls();
    // A long 5 -> 6, B short 10 -> 11: both sides open, no matcher involved.
    let r = env.trade_nocpi(&ta, a, &tb, b, Q);
    assert_stale_open_refused(&r, "TradeNoCpi, stale 1000: both sides open");
}

// ─────────────────────────────────────────────────────────────────────────────────────────
// Exits on the same stale mark: never refused (GREEN before and after the fix).
// ─────────────────────────────────────────────────────────────────────────────────────────
#[test]
fn item3_stale_exit_reduce_close_and_withdraw_never_refused() {
    for age in [0u16, 150] {
        let (mut env, ta, a, tb, b, lp) = shaped();
        if age == 0 {
            env.set_matcher_mark_age(&lp, 0);
        }
        env.keeper_stalls();
        // A reduces its long 5 -> 2 (LP buys: grows; TAKER_REDUCING lets it through).
        env.trade_cpi(&ta, a, &lp, -3 * Q)
            .unwrap_or_else(|e| panic!("age {age}: stale reduce must fill: {e}"));
        assert_eq!(env.pos(a), 2 * Q);
        // A closes the rest.
        env.trade_cpi(&ta, a, &lp, -2 * Q)
            .unwrap_or_else(|e| panic!("age {age}: stale close must fill: {e}"));
        assert_eq!(env.pos(a), 0);
        // B reduces its short via a batch.
        env.batch_cpi(&tb, b, &lp, 4 * Q)
            .unwrap_or_else(|e| panic!("age {age}: stale batch reduce must fill: {e}"));
        assert_eq!(env.pos(b), -6 * Q);
        // A (flat) withdraws on the stale mark.
        env.withdraw(&ta, a, 1_000)
            .unwrap_or_else(|e| panic!("age {age}: stale withdraw must succeed: {e}"));
        // (A v2.2 Withdraw is flat-only by design -- `lag_policy` FlatOnly, engine Custom 19 with
        // any active leg -- so B, still short 6, has no withdraw exit until it closes.)
        env.batch_cpi(&tb, b, &lp, 6 * Q)
            .unwrap_or_else(|e| panic!("age {age}: stale batch close must fill: {e}"));
        env.withdraw(&tb, b, 1_000)
            .unwrap_or_else(|e| panic!("age {age}: stale withdraw after closing: {e}"));
    }
}

#[test]
fn item3_stale_nocpi_close_against_reducer_never_refused() {
    let (mut env, ta, a, tb, b, _lp) = shaped();
    env.keeper_stalls();
    // A long 5 sells 5 to B short 10: both REDUCE.
    env.trade_nocpi(&ta, a, &tb, b, -5 * Q)
        .expect("stale TradeNoCpi where both sides reduce must fill");
    assert_eq!(env.pos(a), 0);
    assert_eq!(env.pos(b), -5 * Q);
}

#[test]
fn item3_keeper_resume_reopens() {
    let (mut env, ta, a, _tb, _b, lp) = shaped();
    env.set_matcher_mark_age(&lp, 0);
    env.keeper_stalls();
    let r = env.trade_cpi(&ta, a, &lp, Q);
    assert_stale_open_refused(&r, "stale 1000: the open before the keeper resumes");
    assert_eq!(env.pos(a), 5 * Q, "refused open leaves the position");
    env.keeper_resumes();
    env.trade_cpi(&ta, a, &lp, Q)
        .expect("after a fresh push the same open fills");
}

#[test]
fn item3_stale_flip_is_an_open_and_refused_but_the_exact_close_fills() {
    let (mut env, ta, a, _tb, _b, lp) = shaped();
    env.set_matcher_mark_age(&lp, 0);
    env.keeper_stalls();
    // A long 5 sells 8: closes 5 and opens short 3 -- a flip opens risk.
    let r = env.trade_cpi(&ta, a, &lp, -8 * Q);
    assert_stale_open_refused(&r, "stale flip long 5 -> short 3");
    assert_eq!(env.pos(a), 5 * Q, "refused flip leaves the position");
    // The exact close is an exit.
    env.trade_cpi(&ta, a, &lp, -5 * Q)
        .expect("stale exact close must fill");
    assert_eq!(env.pos(a), 0);
}

// ─────────────────────────────────────────────────────────────────────────────────────────
// Council 2026-12-08-prog831 finding 3: tests that PIN the guard. Each one is RED against a
// mutant that survived the original suite (prover seat, mutant-run.log):
//   M1 `> bound` -> `>= bound`                     -> item3_bound_is_exactly_150_slots
//   M2 TradeNoCpi B-side guard deleted            -> item3_trade_nocpi_b_side_only_open_refused
//   M3 BatchTradeNoCpi B-side guard deleted       -> item3_batch_nocpi_stale_open_refused_on_either_side
//   M4 EWMA_MARK dropped from open_oracle_age_bound -> item3_ewma_mark_* (both)
// ─────────────────────────────────────────────────────────────────────────────────────────

/// The bound is EXACTLY `OPEN_MAX_ORACLE_AGE_SLOTS` = 150: an open whose mark is 150 slots old
/// fills, 151 is refused. Matcher mark age 0, so only the wrapper decides. A fill never refreshes
/// `last_good_oracle_slot` (only the authority's push does).
#[test]
fn item3_bound_is_exactly_150_slots() {
    let (mut env, ta, a, _tb, _b, lp) = shaped();
    env.set_matcher_mark_age(&lp, 0);
    env.keeper_resumes();
    let last = env.last_good_oracle_slot();
    env.warp(last + 150);
    env.trade_cpi(&ta, a, &lp, Q)
        .expect("mark age exactly 150: still inside the bound, the open fills");
    assert_eq!(env.pos(a), 6 * Q);
    assert_eq!(env.last_good_oracle_slot(), last, "a fill does not refresh the open bound");
    env.warp(last + 151);
    let r = env.trade_cpi(&ta, a, &lp, Q);
    assert_stale_open_refused(&r, "mark age 151: taker open +1");
    assert_eq!(env.pos(a), 6 * Q, "refused open leaves the position");
    // The same reduce at age 151 is an exit and fills.
    env.trade_cpi(&ta, a, &lp, -Q).expect("mark age 151: a reduce fills");
    assert_eq!(env.pos(a), 5 * Q);
}

/// TradeNoCpi where ONLY the second signer (account B) opens: A long 5 sells 2 to a flat C, so
/// A REDUCES 5 -> 3 and C OPENS 0 -> +2. The A-side check alone lets this through; the B-side
/// guard must refuse it. The mirror (C opens as A, A reduces as B) is refused by the A side.
#[test]
fn item3_trade_nocpi_b_side_only_open_refused() {
    let (mut env, ta, a, _tb, _b, _lp) = shaped();
    let tc = Keypair::new();
    let c = env.portfolio(&tc, DEPOSIT);
    env.keeper_stalls();
    let r = env.trade_nocpi(&ta, a, &tc, c, -2 * Q);
    assert_stale_open_refused(&r, "TradeNoCpi, stale: A reduces 5 -> 3, B opens 0 -> +2");
    assert_eq!((env.pos(a), env.pos(c)), (5 * Q, 0), "refused fill changes nothing");
    let r = env.trade_nocpi(&tc, c, &ta, a, 2 * Q);
    assert_stale_open_refused(&r, "TradeNoCpi, stale: A opens 0 -> +2, B reduces 5 -> 3");
    assert_eq!((env.pos(a), env.pos(c)), (5 * Q, 0), "refused fill changes nothing");
}

/// BatchTradeNoCpi (no test covered it before): a B-only open and an A-only open are both
/// refused on a stale mark; a batch where both sides reduce fills on the same stale mark.
#[test]
fn item3_batch_nocpi_stale_open_refused_on_either_side() {
    let (mut env, ta, a, tb, b, _lp) = shaped();
    let tc = Keypair::new();
    let c = env.portfolio(&tc, DEPOSIT);
    env.keeper_stalls();
    let r = env.batch_nocpi(&ta, a, &tc, c, -2 * Q);
    assert_stale_open_refused(&r, "BatchTradeNoCpi, stale: A reduces 5 -> 3, B opens 0 -> +2");
    assert_eq!((env.pos(a), env.pos(c)), (5 * Q, 0), "refused batch changes nothing");
    let r = env.batch_nocpi(&tc, c, &ta, a, 2 * Q);
    assert_stale_open_refused(&r, "BatchTradeNoCpi, stale: A opens 0 -> +2, B reduces 5 -> 3");
    assert_eq!((env.pos(a), env.pos(c)), (5 * Q, 0), "refused batch changes nothing");
    env.batch_nocpi(&ta, a, &tb, b, -2 * Q)
        .expect("stale BatchTradeNoCpi where both sides reduce must fill");
    assert_eq!((env.pos(a), env.pos(b)), (3 * Q, -8 * Q));
}

/// EWMA_MARK is bounded like AUTH_MARK: a stale open is refused (TradeCpi, matcher mark age 0),
/// a reduce fills, and the keeper's PushEwmaMark re-opens.
#[test]
fn item3_ewma_mark_stale_open_refused_exit_fills_push_reopens() {
    let (mut env, ta, a, _tb, _b, lp) = shaped_mode(true);
    assert_eq!(env.oracle_mode(), 2, "EWMA_MARK");
    env.set_matcher_mark_age(&lp, 0);
    env.keeper_stalls();
    let r = env.trade_cpi(&ta, a, &lp, Q);
    assert_stale_open_refused(&r, "EWMA_MARK, stale 1000: taker open +1");
    assert_eq!(env.pos(a), 5 * Q);
    env.trade_cpi(&ta, a, &lp, -2 * Q)
        .expect("EWMA_MARK, stale: a reduce fills");
    assert_eq!(env.pos(a), 3 * Q);
    env.keeper_resumes();
    env.trade_cpi(&ta, a, &lp, Q)
        .expect("EWMA_MARK: after a fresh PushEwmaMark the open fills");
    assert_eq!(env.pos(a), 4 * Q);
}

/// Product call (council finding 5, recorded in dev-gate-decisions.md #831): on EWMA_MARK a
/// trade print moves `mark_ewma_e6` / `mark_ewma_last_slot`, but ONLY the authority's
/// PushEwmaMark refreshes the open bound (`last_good_oracle_slot`). Traders cannot keep opens
/// alive by printing to each other; a trading EWMA_MARK market without pushes stops OPENS
/// 150 slots after the last push (exits keep working).
#[test]
fn item3_ewma_mark_trade_prints_do_not_refresh_the_open_bound() {
    let (mut env, ta, a, tb, b, _lp) = shaped_mode(true);
    env.keeper_resumes();
    let last = env.last_good_oracle_slot();
    // 100 slots after the push, a priced print 1% above the mark (both sides reduce) moves
    // the EWMA mark and its slot.
    env.warp(last + 100);
    let (m0, _) = env.mark_ewma();
    env.trade_nocpi_at(&ta, a, &tb, b, -Q, PRICE + PRICE / 100)
        .expect("fresh: a reduce at a new print fills");
    let (m1, s1) = env.mark_ewma();
    assert_ne!(m1, m0, "the trade print moved the EWMA mark");
    assert_eq!(s1, last + 100, "mark_ewma_last_slot follows the print");
    assert_eq!(env.last_good_oracle_slot(), last, "a print does not refresh the open bound");
    // 151 slots after the last PUSH (only 51 after the print): opens are refused.
    env.warp(last + 151);
    let r = env.trade_nocpi(&ta, a, &tb, b, Q);
    assert_stale_open_refused(&r, "EWMA_MARK, 151 after push / 51 after print: both open");
    assert_eq!((env.pos(a), env.pos(b)), (4 * Q, -9 * Q));
    // Exits still fill.
    env.trade_nocpi(&ta, a, &tb, b, -Q)
        .expect("EWMA_MARK, 151 after push: both reduce, fills");
    assert_eq!((env.pos(a), env.pos(b)), (3 * Q, -8 * Q));
}

// ─────────────────────────────────────────────────────────────────────────────────────────
// Round 3 (council prog831r2, Clerk: goal part 1 "stale oracle or mark"). Orchestrator product
// call, 8 Dec 2026, under Khubair's 7 Dec 21:30 delegation (dev-gate-decisions.md #831 D1
// superseded): Hybrid opens are bounded too. A Hybrid open is refused (140) when the last
// ADVANCED external oracle read is more than 150 slots old; reductions, closes, withdrawals,
// margin and forced closes are never refused. After-hours trade prints and a crank that re-reads
// an unchanged / rejected feed are NOT fresh observations. Manual (no external price) is not
// bound.
//   H1   Hybrid dropped from `open_oracle_age_bound` (= the round-2 tree)
//        -> every `item3_hybrid_*_refused` test and `item3_hybrid_bound_is_exactly_150_slots`
//   M6   bound EVERY mode (Manual too)             -> item3_manual_is_not_bound
//   M7   Hybrid keyed on max(last_good_oracle_slot, mark_ewma_last_slot) (trade prints refresh)
//        -> item3_hybrid_after_hours_prints_and_a_frozen_feed_do_not_refresh_the_open_bound
// ─────────────────────────────────────────────────────────────────────────────────────────

/// (b) Hybrid with a FRESH external oracle: opens fill on every route (the guard must not
/// over-refuse Hybrid).
#[test]
fn item3_hybrid_fresh_oracle_open_fills() {
    // shaped_kind already opened A long 5 and B short 10 via TradeCpi on a fresh read.
    let (mut env, ta, a, tb, b, lp) = shaped_kind(Mode::Hybrid);
    env.set_matcher_mark_age(&lp, 0);
    let last = env.last_good_oracle_slot();
    env.warp(last + 1);
    env.trade_cpi(&ta, a, &lp, Q).expect("fresh Hybrid: TradeCpi open fills");
    env.batch_cpi(&ta, a, &lp, Q).expect("fresh Hybrid: BatchTradeCpi open fills");
    assert_eq!(env.pos(a), 7 * Q);
    let tc = Keypair::new();
    let c = env.portfolio(&tc, DEPOSIT);
    env.trade_nocpi(&tc, c, &tb, b, -Q)
        .expect("fresh Hybrid: TradeNoCpi where C opens short (B reduces) fills");
    env.batch_nocpi(&tc, c, &ta, a, -Q)
        .expect("fresh Hybrid: BatchTradeNoCpi where C grows short fills");
    assert_eq!((env.pos(c), env.pos(b)), (-2 * Q, -9 * Q));
}

/// (a) Hybrid with a STALE external oracle (no advanced read for 1,000 slots: far past the
/// soft-stale switch, i.e. after-hours): every OPEN route answers OracleStaleOpen (140).
/// RED on the round-2 tree (Hybrid exempt: every one of these opens FILLED).
#[test]
fn item3_hybrid_stale_external_oracle_open_refused() {
    let (mut env, ta, a, tb, b, lp) = shaped_kind(Mode::Hybrid);
    env.set_matcher_mark_age(&lp, 0);
    env.keeper_stalls();
    assert!(env.slot() - env.last_good_oracle_slot() > HYBRID_SOFT_STALE_SLOTS);
    let r = env.trade_cpi(&ta, a, &lp, 2 * Q);
    assert_stale_open_refused(&r, "Hybrid stale 1000: TradeCpi taker open +2");
    let r = env.batch_cpi(&ta, a, &lp, 2 * Q);
    assert_stale_open_refused(&r, "Hybrid stale 1000: BatchTradeCpi taker open +2");
    let r = env.trade_cpi(&tb, b, &lp, -2 * Q);
    assert_stale_open_refused(&r, "Hybrid stale 1000: TradeCpi short grows -2");
    let tc = Keypair::new();
    let c = env.portfolio(&tc, DEPOSIT);
    let td = Keypair::new();
    let d = env.portfolio(&td, DEPOSIT);
    let r = env.trade_nocpi(&tc, c, &td, d, Q);
    assert_stale_open_refused(&r, "Hybrid stale 1000: TradeNoCpi both open");
    let r = env.trade_nocpi(&ta, a, &tc, c, -Q);
    assert_stale_open_refused(&r, "Hybrid stale 1000: TradeNoCpi B-only open");
    let r = env.batch_nocpi(&tc, c, &ta, a, Q);
    assert_stale_open_refused(&r, "Hybrid stale 1000: BatchTradeNoCpi A-only open");
    assert_eq!(
        (env.pos(a), env.pos(b), env.pos(c), env.pos(d)),
        (5 * Q, -10 * Q, 0, 0),
        "refused opens leave every position"
    );
}

/// (c) Hybrid with a STALE external oracle: reductions, the exact close, batch reduces / closes,
/// a TradeNoCpi where both sides reduce, and withdrawals all still go through (after-hours
/// exits keep working).
#[test]
fn item3_hybrid_stale_reduce_close_and_withdraw_never_refused() {
    let (mut env, ta, a, tb, b, lp) = shaped_kind(Mode::Hybrid);
    env.set_matcher_mark_age(&lp, 0);
    env.keeper_stalls();
    env.trade_cpi(&ta, a, &lp, -3 * Q)
        .expect("Hybrid stale: TradeCpi reduce 5 -> 2 fills");
    assert_eq!(env.pos(a), 2 * Q);
    env.trade_nocpi(&ta, a, &tb, b, -Q)
        .expect("Hybrid stale: TradeNoCpi where both sides reduce fills");
    assert_eq!((env.pos(a), env.pos(b)), (Q, -9 * Q));
    env.trade_cpi(&ta, a, &lp, -Q)
        .expect("Hybrid stale: TradeCpi exact close fills");
    assert_eq!(env.pos(a), 0);
    env.withdraw(&ta, a, 1_000)
        .expect("Hybrid stale: a flat account withdraws");
    env.batch_cpi(&tb, b, &lp, 4 * Q)
        .expect("Hybrid stale: BatchTradeCpi reduce fills");
    env.batch_cpi(&tb, b, &lp, 5 * Q)
        .expect("Hybrid stale: BatchTradeCpi close fills");
    assert_eq!(env.pos(b), 0);
    env.withdraw(&tb, b, 1_000)
        .expect("Hybrid stale: withdraw after closing");
}

/// The Hybrid bound is EXACTLY 60 s of the price's own publish age (round 4; the round-3
/// version of this test pinned 150 slots since the last advanced read): with a fresh publish
/// cranked at `last`, an open at publish age 60 fills (in after-hours: 60 > soft-stale 10), 61 is
/// refused although only 61 slots (< 150) have passed, a reduce at 61 fills, and a fresh Pyth
/// publish cranked in re-opens. RED on 8704fbd1 (the open at 61 s FILLED: slot bound 150).
#[test]
fn item3_hybrid_bound_is_exactly_60_seconds_of_publish_age() {
    let (mut env, ta, a, _tb, b, lp) = shaped_kind(Mode::Hybrid);
    env.set_matcher_mark_age(&lp, 0);
    env.keeper_resumes();
    let last = env.last_good_oracle_slot();
    let published = env.unix_ts();
    env.warp(last + 60);
    assert_eq!(env.unix_ts() - published, OPEN_PUBLISH_AGE_SECS);
    env.trade_cpi(&ta, a, &lp, Q)
        .expect("Hybrid publish age exactly 60 s: the open fills");
    assert_eq!(env.pos(a), 6 * Q);
    assert_eq!(env.last_good_oracle_slot(), last, "a fill does not refresh the open bound");
    env.warp(last + 61);
    let r = env.trade_cpi(&ta, a, &lp, Q);
    assert_stale_open_refused(&r, "Hybrid publish age 61 s (61 slots): taker open +1");
    assert_eq!(env.pos(a), 6 * Q, "refused open leaves the position");
    env.trade_cpi(&ta, a, &lp, -Q).expect("Hybrid publish age 61 s: a reduce fills");
    assert_eq!(env.pos(a), 5 * Q);
    let s = env.slot() + 1;
    env.warp(s);
    env.publish_and_catch_up(PRICE, &[a, b, lp.account]);
    assert_eq!(env.last_good_oracle_slot(), s, "a newer publish IS a fresh read");
    env.trade_cpi(&ta, a, &lp, Q)
        .expect("after a fresh Pyth publish is cranked in, the same open fills");
    assert_eq!(env.pos(a), 6 * Q);
}

/// Hybrid after-hours: neither a trade print (it moves the fallback EWMA mark and its slot)
/// nor a crank that re-reads an UNCHANGED feed (inside the publish-age limit: read OK but not
/// advanced; past it: rejected, after-hours fallback) refreshes the open bound. Only a NEWER
/// publish does.
#[test]
fn item3_hybrid_after_hours_prints_and_a_frozen_feed_do_not_refresh_the_open_bound() {
    let (mut env, ta, a, tb, b, lp) = shaped_kind(Mode::Hybrid);
    env.set_matcher_mark_age(&lp, 0);
    // A fresh publish one slot later is the last ADVANCED read; `frozen` keeps its account.
    let s0 = env.slot() + 1;
    env.warp(s0);
    let frozen = env.publish_and_crank(PRICE);
    let last = env.last_good_oracle_slot();
    assert_eq!(last, s0, "the newer publish advanced the read");
    // Crank the SAME (unchanged) publish 20 slots later: inside the 60 s publish-age limit,
    // the read succeeds but has not advanced.
    env.warp(last + 20);
    env.crank_hybrid(Some(frozen)).expect("crank of an unchanged feed");
    assert_eq!(env.last_good_oracle_slot(), last, "an unchanged feed is not a fresh read");
    // After-hours (past soft-stale 10): a priced print 1% above the mark (both sides reduce)
    // moves the fallback EWMA mark and its slot.
    env.warp(last + 100);
    let (m0, _) = env.mark_ewma();
    env.trade_nocpi_at(&ta, a, &tb, b, -Q, PRICE + PRICE / 100)
        .expect("after-hours: a reduce at a new print fills");
    let (m1, s1) = env.mark_ewma();
    assert_ne!(m1, m0, "the after-hours print moved the EWMA mark");
    assert_eq!(s1, last + 100, "mark_ewma_last_slot follows the print");
    assert_eq!(env.last_good_oracle_slot(), last, "a trade print is not a fresh oracle read");
    // Past the publish-age limit the same frozen feed is rejected; the crank falls back to the
    // EWMA (after-hours) and still does not refresh the bound.
    env.warp(last + 140);
    env.crank_hybrid(Some(frozen)).expect("after-hours crank of a too-old feed falls back");
    env.crank_hybrid(None).expect("after-hours crank without an oracle tail");
    assert_eq!(env.last_good_oracle_slot(), last, "a rejected / absent read is not fresh");
    // 151 slots after the last ADVANCED read (51 after the print, 11 after the cranks).
    env.warp(last + 151);
    let r = env.trade_cpi(&ta, a, &lp, Q);
    assert_stale_open_refused(&r, "Hybrid 151 after the last advanced read: taker open");
    let r = env.trade_nocpi(&ta, a, &tb, b, Q);
    assert_stale_open_refused(&r, "Hybrid 151 after the last advanced read: both open");
    assert_eq!((env.pos(a), env.pos(b)), (4 * Q, -9 * Q));
    // Exits still fill; a NEWER publish re-opens.
    env.trade_nocpi(&ta, a, &tb, b, -Q)
        .expect("Hybrid 151: both reduce, fills");
    env.publish_and_catch_up(PRICE, &[a, b, lp.account]);
    assert_eq!(env.last_good_oracle_slot(), last + 151, "a newer publish IS a fresh read");
    env.trade_cpi(&ta, a, &lp, Q).expect("after a newer publish the open fills");
}

/// Manual (the InitMarket default) has no external price and no observation to age: it is not
/// bound. Its `last_good_oracle_slot` is 10,000 slots old here and opens still fill. Kills
/// prover mutant M6 ("bound every mode").
#[test]
fn item3_manual_is_not_bound() {
    let mut env = Env::new_kind(Mode::Manual);
    assert!(
        env.slot() - env.last_good_oracle_slot() > 150,
        "Manual: the stored observation slot is far older than the bound"
    );
    let ta = Keypair::new();
    let a = env.portfolio(&ta, DEPOSIT);
    let tb = Keypair::new();
    let b = env.portfolio(&tb, DEPOSIT);
    env.trade_nocpi(&ta, a, &tb, b, 2 * Q)
        .expect("Manual: TradeNoCpi open fills (not bound)");
    env.batch_nocpi(&ta, a, &tb, b, Q)
        .expect("Manual: BatchTradeNoCpi open fills (not bound)");
    assert_eq!((env.pos(a), env.pos(b)), (3 * Q, -3 * Q));
}

// ─────────────────────────────────────────────────────────────────────────────────────────
// Round 4 (fix seat fix831, after council prog831r3 finding 1; orchestrator engineering/product
// call of 8 Dec 2026 under Khubair's 7 Dec 21:30 delegation): the Hybrid open bound is the OWN
// publish age of each leg's price (stalest leg decides, min(max_staleness_secs, 60 s)), and
// upstream 8cc7741e is ported (a composite whose legs disagree on publish time is rejected and
// commits nothing). Exits are never refused.
// ─────────────────────────────────────────────────────────────────────────────────────────

/// A fresh two-leg Hybrid (leg 0 * leg 1, leg 1 = 1.0, both published at one time) with the
/// creator ceiling `max_staleness_secs` = 86,400, two takers A long 2 / B short 2 (TradeNoCpi).
fn two_leg_env() -> (Env, Keypair, Pubkey, Keypair, Pubkey) {
    let mut env = Env::new_kind(Mode::Hybrid);
    env.reconfigure_hybrid(&[HYBRID_FEED, HYBRID_FEED2], CREATOR_MAX_STALENESS_SECS)
        .expect("configure two-leg hybrid (coherent legs)");
    assert_eq!(env.leg_publish_times().0, 2);
    let ta = Keypair::new();
    let a = env.portfolio(&ta, DEPOSIT);
    let tb = Keypair::new();
    let b = env.portfolio(&tb, DEPOSIT);
    env.keeper_resumes();
    env.trade_nocpi(&ta, a, &tb, b, 2 * Q).expect("fresh two-leg hybrid: open fills");
    (env, ta, a, tb, b)
}

/// RISK SEAT PoC (council prog831r3, seats/risk/run-poc.log), as a fail-first test: a two-leg
/// Hybrid whose leg 1 is FROZEN while leg 0 keeps publishing. On 8704fbd1 the crank of a fresh
/// leg 0 next to a 1,000 s old leg 1 counted as ADVANCED and the OPEN FILLED with leg 1 1,001 s
/// old. Now: the incoherent leg set commits nothing (8cc7741e) AND the stalest leg's own age
/// refuses the open (140). The exits still fill.
#[test]
fn r4_hybrid_two_leg_frozen_leg_does_not_refresh_the_open_bound() {
    let (mut env, ta, a, tb, b) = two_leg_env();
    let frozen_ts = env.unix_ts();
    let frozen_leg = env.set_pyth_feed(HYBRID_FEED2, HYBRID_LEG2_PRICE, frozen_ts);
    // 1,000 slots (= 1,000 s) later: leg 0 publishes fresh, leg 1 stays at frozen_ts.
    let last = env.last_good_oracle_slot();
    env.warp(last + 1_000);
    let r = env.trade_nocpi(&ta, a, &tb, b, Q);
    assert_stale_open_refused(&r, "control: no leg advanced for 1,000 s");
    let fresh_leg0 = env.set_pyth(PRICE, env.unix_ts());
    let (_, before) = env.leg_publish_times();
    let crank = env.crank_legs_and_catch_up(&[fresh_leg0, frozen_leg], &[a, b]);
    println!("crank of fresh leg 0 + frozen leg 1: {crank:?}");
    let (_, after) = env.leg_publish_times();
    let leg1_age = env.unix_ts() - after[1];
    println!("leg 1 age {leg1_age} s, last_good {} now {}", env.last_good_oracle_slot(), env.slot());
    assert!(leg1_age >= 1_000);
    let r = env.trade_nocpi(&ta, a, &tb, b, Q);
    assert_stale_open_refused(&r, "two-leg hybrid, leg 1 1,000 s old, leg 0 fresh: open");
    assert_eq!(after, before, "an incoherent leg set commits no leg (8cc7741e)");
    let r = env.batch_nocpi(&ta, a, &tb, b, Q);
    assert_stale_open_refused(&r, "two-leg hybrid, leg 1 1,000 s old: batch open");
    assert_eq!((env.pos(a), env.pos(b)), (2 * Q, -2 * Q), "refused opens leave positions");
    // Exits: reduce, exact close, withdraw.
    env.trade_nocpi(&ta, a, &tb, b, -Q).expect("stale two-leg: both reduce, fills");
    env.batch_nocpi(&ta, a, &tb, b, -Q).expect("stale two-leg: batch exact close fills");
    assert_eq!((env.pos(a), env.pos(b)), (0, 0));
    env.withdraw(&ta, a, 1_000).expect("stale two-leg: withdraw after close");
    env.withdraw(&tb, b, 1_000).expect("stale two-leg: withdraw after close");
}

/// Port of upstream 8cc7741e (`v16_program_temporally_skewed_composite_rejects_atomically_and_
/// exit_stays_live`, adapted to this suite): inside the soft-stale window a crank whose two legs
/// disagree on publish time (numerator-only, denominator-only-fresh, both-fresh-but-different)
/// is rejected with OracleStale and changes no leg, no `last_good_oracle_slot`; an exit still
/// fills meanwhile; a coherent report then lands and the open fills. RED on 8704fbd1 (the
/// incoherent crank succeeded).
#[test]
fn r4_hybrid_incoherent_composite_crank_rejected_atomically_exit_stays_live() {
    let (mut env, ta, a, tb, b) = two_leg_env();
    let stale = format!("Custom({})", percolator_prog::error::PercolatorError::OracleStale as u32);
    let kp = env.keeper_portfolio.unwrap();
    let last = env.last_good_oracle_slot();
    let t0 = env.unix_ts();
    env.warp(last + 3); // inside the soft-stale window (10 slots)
    let now = env.unix_ts();
    let (_, before) = env.leg_publish_times();
    let cases = [("leg 0 only fresh", now, t0), ("leg 1 only fresh", t0, now), ("both fresh, different", now, now - 1)];
    for (what, t_leg0, t_leg1) in cases {
        let l0 = env.set_pyth(PRICE, t_leg0);
        let l1 = env.set_pyth_feed(HYBRID_FEED2, HYBRID_LEG2_PRICE, t_leg1);
        let r = env.crank_legs(kp, &[l0, l1]);
        println!("incoherent crank ({what}): {r:?}");
        let e = r.expect_err("an incoherent composite crank is rejected");
        assert!(e.contains(&stale), "{what}: expected OracleStale {stale}, got {e}");
        assert_eq!(env.leg_publish_times().1, before, "{what}: no leg committed");
        assert_eq!(env.last_good_oracle_slot(), last, "{what}: not a fresh read");
    }
    env.trade_nocpi(&ta, a, &tb, b, -Q).expect("exit while the legs are incoherent fills");
    let l0 = env.set_pyth(PRICE, now);
    let l1 = env.set_pyth_feed(HYBRID_FEED2, HYBRID_LEG2_PRICE, now);
    env.crank_legs_and_catch_up(&[l0, l1], &[a, b]).expect("coherent report lands");
    assert_eq!(env.leg_publish_times().1[..2], [now, now]);
    assert_eq!(env.last_good_oracle_slot(), env.slot());
    env.trade_nocpi(&ta, a, &tb, b, 2 * Q).expect("coherent fresh two-leg: open fills");
    assert_eq!(env.pos(a), 3 * Q);
}

/// A FRESH two-leg Hybrid opens on every NoCpi route (the bound must not over-refuse multi-leg).
#[test]
fn r4_hybrid_fresh_two_leg_open_fills() {
    let (mut env, ta, a, tb, b) = two_leg_env();
    let s = env.slot() + 1;
    env.warp(s);
    env.trade_nocpi(&ta, a, &tb, b, Q).expect("fresh two-leg: TradeNoCpi open fills");
    env.batch_nocpi(&ta, a, &tb, b, Q).expect("fresh two-leg: BatchTradeNoCpi open fills");
    assert_eq!((env.pos(a), env.pos(b)), (4 * Q, -4 * Q));
    // 60 s after the coherent publish still opens; 61 s refuses.
    let last = env.last_good_oracle_slot();
    env.warp(last + 60);
    env.trade_nocpi(&ta, a, &tb, b, Q).expect("two-leg, publish age 60 s: open fills");
    env.warp(last + 61);
    let r = env.trade_nocpi(&ta, a, &tb, b, Q);
    assert_stale_open_refused(&r, "two-leg, publish age 61 s: open");
}

/// The stalest leg decides even when the STORED leg times differ (a market whose legs were
/// stored before the 8cc7741e port, or any future writer): leg 0 stored fresh, leg 1 stored
/// 1,000 s old -> the open is refused; the exit fills. Written straight into the profile (no
/// instruction can produce it any more). Kills the "freshest leg decides" mutant R4-M2.
#[test]
fn r4_hybrid_stalest_stored_leg_decides() {
    let (mut env, ta, a, tb, b) = two_leg_env();
    let s = env.slot() + 1;
    env.warp(s);
    let now = env.unix_ts();
    let mut acct = env.svm.get_account(&env.market).unwrap();
    let mut p = state::read_asset_oracle_profile(&acct.data, 0).unwrap();
    p.oracle_leg_publish_times[0] = now;
    p.oracle_leg_publish_times[1] = now - 1_000;
    state::write_asset_oracle_profile(&mut acct.data, 0, &p).unwrap();
    env.svm.set_account(env.market, acct).unwrap();
    let r = env.trade_nocpi(&ta, a, &tb, b, Q);
    assert_stale_open_refused(&r, "leg 0 stored fresh, leg 1 stored 1,000 s old: open");
    env.trade_nocpi(&ta, a, &tb, b, -Q).expect("stalest-leg stale: reduce fills");
    // And the mirror image: leg 1 fresh, leg 0 old.
    let mut acct = env.svm.get_account(&env.market).unwrap();
    let mut p = state::read_asset_oracle_profile(&acct.data, 0).unwrap();
    p.oracle_leg_publish_times[0] = now - 1_000;
    p.oracle_leg_publish_times[1] = now;
    state::write_asset_oracle_profile(&mut acct.data, 0, &p).unwrap();
    env.svm.set_account(env.market, acct).unwrap();
    let r = env.trade_nocpi(&ta, a, &tb, b, Q);
    assert_stale_open_refused(&r, "leg 0 stored 1,000 s old, leg 1 fresh: open");
}

/// SKEPTIC SEAT PoC (council prog831r3, seats/skeptic/run-poc-so-r3.log), as a fail-first
/// test: creator `max_staleness_secs` = 86,400. After a 1,000 s keeper stall anyone cranks a
/// genuine but 900 s old (never observed, so "newer") Pyth publish. On 8704fbd1 that re-armed
/// the bound and the open FILLED on a 900 s old price. Now the stored publish time is 900 s old,
/// so the open is refused; exits fill.
#[test]
fn r4_hybrid_old_but_newer_900s_publish_does_not_rearm_opens() {
    let (mut env, ta, a, _tb, b, lp) = shaped_hybrid_mss(CREATOR_MAX_STALENESS_SECS);
    env.set_matcher_mark_age(&lp, 0);
    env.keeper_stalls();
    let r = env.trade_cpi(&ta, a, &lp, Q);
    assert_stale_open_refused(&r, "stale 1,000 s, before the old publish: open");
    let old = env.set_pyth(PRICE, env.unix_ts() - 900);
    env.crank_legs_and_catch_up(&[old], &[a, b, lp.account])
        .expect("crank of a 900 s old but newer publish is accepted (inside 86,400)");
    assert_eq!(env.last_good_oracle_slot(), env.slot(), "the read advanced");
    assert_eq!(env.unix_ts() - env.leg_publish_times().1[0], 900, "the stored publish is 900 s old");
    let r = env.trade_cpi(&ta, a, &lp, Q);
    assert_stale_open_refused(&r, "after cranking a 900 s old publish: TradeCpi open");
    let r = env.batch_cpi(&ta, a, &lp, Q);
    assert_stale_open_refused(&r, "after cranking a 900 s old publish: BatchTradeCpi open");
    env.trade_cpi(&ta, a, &lp, -Q).expect("900 s old price: a reduce fills");
    env.trade_cpi(&ta, a, &lp, -4 * Q).expect("900 s old price: the exact close fills");
    assert_eq!(env.pos(a), 0);
    env.withdraw(&ta, a, 1_000).expect("900 s old price: withdraw after close");
}

/// UPSTREAM SEAT PoC (council prog831r3, seats/upstream/poc-run.log), as a fail-first test:
/// after a stall, a 59 s old (never observed) publish at a cherry-picked price 1% lower is cranked
/// in. It IS 59 s old, so an open right then is inside the 60 s bound and fills; 2 s later
/// (61 s) and 150 slots later (209 s, where 8704fbd1 FILLED) the open is refused.
#[test]
fn r4_hybrid_old_but_newer_59s_publish_expires_by_its_own_age() {
    let (mut env, ta, a, _tb, b, lp) = shaped_hybrid_mss(CREATOR_MAX_STALENESS_SECS);
    env.set_matcher_mark_age(&lp, 0);
    // INV-045 re-spec: after the stall the asset is ~1,000 windows behind, so a crank of a
    // CHANGED target is held back and only the last catch-up window (1 bps at this cap) moves
    // toward it; the open then sees a mark that lags its target and is refused for that lag
    // (21), not for the publish age. Isolate the age bound: the keeper first walks the staged
    // target and the mark to the cherry-picked price (fresh publishes, one slot each, so every
    // crank is within one window), and only then stalls. The 59 s old publish below carries the
    // same price, so it is not held back and the catch-up leaves no mark lag.
    let cherry = PRICE - PRICE / 100;
    let mut walk = 0;
    loop {
        let data = env.svm.get_account(&env.market).unwrap().data;
        let (_, group) = state::read_market(&data).unwrap();
        let asset = &group.assets[0];
        if asset.raw_oracle_target_price == cherry && asset.effective_price == cherry {
            break;
        }
        walk += 1;
        assert!(walk < 2_000, "keeper walk to the cherry-picked price did not finish");
        let s = env.slot() + 1;
        env.warp(s);
        env.publish_and_crank(cherry);
    }
    for p in [a, b, lp.account] {
        // 22 (nothing to do) is fine, as in `crank_legs_and_catch_up`.
        let _ = env.crank_hybrid_portfolio(p, None);
    }
    env.keeper_stalls();
    let now = env.slot();
    let published = env.unix_ts() - 59;
    let old = env.set_pyth(PRICE - PRICE / 100, published);
    env.crank_legs_and_catch_up(&[old], &[a, b, lp.account])
        .expect("crank of a 59 s old but newer publish");
    assert_eq!(env.last_good_oracle_slot(), now);
    env.trade_cpi(&ta, a, &lp, Q).expect("publish age 59 s: the open fills");
    env.warp(now + 2);
    assert_eq!(env.unix_ts() - published, 61);
    let r = env.trade_cpi(&ta, a, &lp, Q);
    assert_stale_open_refused(&r, "publish age 61 s (2 slots after the crank): open");
    env.warp(now + 150);
    assert_eq!(env.unix_ts() - published, 209);
    let r = env.trade_cpi(&ta, a, &lp, Q);
    assert_stale_open_refused(&r, "publish age 209 s (150 slots after the crank): open");
    env.trade_cpi(&ta, a, &lp, -Q).expect("publish age 209 s: a reduce fills");
}

/// INV-045 sibling of the test above (prog#848, council inv045-pr848-r1 finding 5): the rc23
/// scenario WITHOUT the pre-walk. Alice is long; the keeper stalls 1,000 slots; someone cranks a
/// genuine but 59 s old (never observed) publish at a cherry-picked price 1% lower, a CHANGED
/// target. The catch-up holds that target back for every window but the last (INV-045), so after
/// it the mark still lags the staged target. Alice's open at publish age 59 s is then refused for
/// that lag (21 EngineLockActive, engine `trade_preflight_risk_gate`: risk-increasing with
/// target/effective lag), and writes nothing; at 61 s and 209 s the open is refused 140 (age); a
/// reduce that shrinks both legs fills. Nobody opens on the cherry-picked, lagging price.
#[test]
fn r4_hybrid_old_but_newer_59s_changed_publish_after_stall_cannot_open() {
    let (mut env, ta, a, tb, b, lp) = shaped_hybrid_mss(CREATOR_MAX_STALENESS_SECS);
    env.set_matcher_mark_age(&lp, 0);
    env.keeper_stalls();
    let now = env.slot();
    let published = env.unix_ts() - 59;
    let cherry = PRICE - PRICE / 100;
    let before_stall_asset = {
        let data = env.svm.get_account(&env.market).unwrap().data;
        state::read_market(&data).unwrap().1.assets[0]
    };
    assert_eq!(before_stall_asset.raw_oracle_target_price, PRICE, "the target before the stall");
    let old = env.set_pyth(cherry, published);
    env.crank_legs_and_catch_up(&[old], &[a, b, lp.account])
        .expect("crank of a 59 s old but newer publish");
    assert_eq!(env.last_good_oracle_slot(), now, "the read advanced");
    let asset = {
        let data = env.svm.get_account(&env.market).unwrap().data;
        state::read_market(&data).unwrap().1.assets[0]
    };
    println!(
        "after catch-up: slot_last={} effective_price={} raw_target={} now={now}",
        asset.slot_last, asset.effective_price, asset.raw_oracle_target_price
    );
    assert_eq!(asset.slot_last, now, "the catch-up reached the clock");
    assert_eq!(asset.raw_oracle_target_price, cherry, "the last window staged the changed target");
    assert!(
        asset.effective_price > cherry && asset.effective_price < PRICE,
        "INV-045: only the last window moved the mark toward the held target, so it still lags"
    );
    let keys = [env.market, a, lp.account, lp.ctx];
    let snap = env.snapshot(&keys);
    let r = env.trade_cpi(&ta, a, &lp, Q);
    println!("publish age 59 s, lagging mark: open: {r:?}");
    assert!(
        r.as_ref().is_err_and(|e| e.contains("InstructionError(2, Custom(21))")),
        "publish age 59 s after a stall, changed price: the open must be refused for mark lag \
         (21 EngineLockActive), got {r:?}"
    );
    assert_eq!(env.snapshot(&keys), snap, "the refused open writes nothing");
    env.warp(now + 2);
    assert_eq!(env.unix_ts() - published, 61);
    let r = env.trade_cpi(&ta, a, &lp, Q);
    assert_stale_open_refused(&r, "lagging mark, publish age 61 s: open");
    env.warp(now + 150);
    assert_eq!(env.unix_ts() - published, 209);
    let r = env.trade_cpi(&ta, a, &lp, Q);
    assert_stale_open_refused(&r, "lagging mark, publish age 209 s: open");
    // Exit: B (short 10) buys back; the LP (long 5) sells, so both legs reduce and the lag gate
    // (risk-increasing only) does not apply. (A's own -Q would grow the LP's long, which the
    // lag gate refuses 21 until a crank closes the lag; not asserted here.)
    let b_before = env.pos(b);
    env.trade_cpi(&tb, b, &lp, Q).expect("lagging mark, publish age 209 s: a reduce fills");
    assert_eq!(env.pos(b), b_before + Q);
}

/// A creator's `max_staleness_secs` = 86,400 does NOT loosen the 60 s open bound (kills council
/// prover mutant P-MB, "the creator value loosens the bound", in its round-4 form
/// max(60, max_staleness_secs)): a fresh publish, 60 s opens, 61 s refused.
#[test]
fn r4_hybrid_creator_max_staleness_does_not_loosen_the_60s_bound() {
    let (mut env, ta, a, _tb, _b, lp) = shaped_hybrid_mss(CREATOR_MAX_STALENESS_SECS);
    env.set_matcher_mark_age(&lp, 0);
    env.keeper_resumes();
    let last = env.last_good_oracle_slot();
    env.warp(last + 60);
    env.trade_cpi(&ta, a, &lp, Q).expect("max_staleness 86,400, publish age 60 s: open fills");
    env.warp(last + 61);
    let r = env.trade_cpi(&ta, a, &lp, Q);
    assert_stale_open_refused(&r, "max_staleness 86,400, publish age 61 s: open");
}

/// A creator's `max_staleness_secs` BELOW 60 tightens the bound: with 30, a publish 30 s old
/// opens and 31 s old is refused (kills the "flat 60, ignore max_staleness_secs" mutant).
#[test]
fn r4_hybrid_creator_max_staleness_below_60_tightens_the_bound() {
    let (mut env, ta, a, _tb, _b, lp) = shaped_hybrid_mss(30);
    env.set_matcher_mark_age(&lp, 0);
    env.keeper_resumes();
    let last = env.last_good_oracle_slot();
    env.warp(last + 30);
    env.trade_cpi(&ta, a, &lp, Q).expect("max_staleness 30, publish age 30 s: open fills");
    env.warp(last + 31);
    let r = env.trade_cpi(&ta, a, &lp, Q);
    assert_stale_open_refused(&r, "max_staleness 30, publish age 31 s: open");
    env.trade_cpi(&ta, a, &lp, -Q).expect("max_staleness 30, publish age 31 s: reduce fills");
}
