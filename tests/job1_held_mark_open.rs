// Skip this integration-test binary when Kani builds the test suite.
#![cfg(not(kani))]
#![allow(dead_code)]
//! job1: keeper "hold" policies vs #831 (`OracleStaleOpen`, Custom 140), AUTH_MARK asset.
//!
//! Harness (Env, LP, trade helpers) copied from tests/dev_gate_stale_open.rs (unchanged).
//! Binaries via `P1_WRAPPER_SO` / `V22_MATCHER_SO`.
//!
//! Keeper traces: embedded hand-written equivalents of the keeper's "base" (re-push the held mark
//! every 1.5 s cycle) and "head" (no push during hold/clamp/frozen) policies, plus every `*.json` in
//! `J1_TRACE_DIR` when set. `J1_FORCE_POLICY=base` makes the head-assertion tests replay the base
//! trace (fail-first: they must then fail with "open filled").
//!
//! Time -> slots: `slot = start_slot + t_ms / 400` (400 ms/slot, the slowest-refusal mapping).
//! Price units: the harness pushes per-lot marks with initial mark PRICE = 1_000_000 (1.0). Trace
//! `price_e6` is scaled by a constant: `mark = price_e6 * PRICE / price_e6_of_first_push`
//! (first push 100_000_000 -> mark 1_000_000, i.e. divide by 100).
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
                fee_bps: 0,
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
// job1 traces
// ─────────────────────────────────────────────────────────────────────────────────────────
const MS_PER_SLOT: u64 = 400;
const OPEN_BOUND_SLOTS: u64 = 150;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Policy {
    Head,
    Base,
}

#[derive(Clone, Debug)]
struct Ev {
    t_ms: u64,
    push: bool,
    price_e6: u64,
    reason: Option<String>,
}

#[derive(Clone, Debug)]
struct Trace {
    name: String,
    policy: Policy,
    events: Vec<Ev>,
}

fn is_hold_reason(r: &Option<String>) -> bool {
    matches!(r.as_deref(), Some("hold") | Some("clamp") | Some("source-frozen"))
}

impl Trace {
    fn ref_price(&self) -> u64 {
        self.events.iter().find(|e| e.push).expect("trace has a push").price_e6
    }
    fn mark(&self, price_e6: u64) -> u64 {
        ((price_e6 as u128 * PRICE as u128 / self.ref_price() as u128) as u64).max(1)
    }
    /// First event of the hold / clamp / frozen-source period.
    fn hold_start(&self) -> u64 {
        self.events
            .iter()
            .find(|e| is_hold_reason(&e.reason))
            .expect("trace has a hold/clamp/frozen event")
            .t_ms
    }
    /// Last push at or before `hold_start`.
    fn last_push_at_or_before(&self, t: u64) -> u64 {
        self.events.iter().filter(|e| e.push && e.t_ms <= t).map(|e| e.t_ms).max().unwrap()
    }
    /// First push after `t` (the snap for head traces).
    fn next_push_after(&self, t: u64) -> Option<u64> {
        self.events.iter().filter(|e| e.push && e.t_ms > t).map(|e| e.t_ms).min()
    }
    fn end(&self) -> u64 {
        self.events.last().unwrap().t_ms
    }
}

/// Hand-written equivalent of the keeper policies for a rug at t = 60 s: pre-rug pushes at 100,
/// then hold (price held at 100), then a snap push at t = 360 s to 50 (the rug price).
fn embedded(policy: Policy) -> Trace {
    let mut events = vec![];
    let mut t = 0u64;
    while t <= 540_000 {
        let (push, price, reason) = if t <= 60_000 {
            (true, 100_000_000, None)
        } else if t < 360_000 {
            (policy == Policy::Base, 100_000_000, Some("hold".to_string()))
        } else if t == 360_000 {
            (true, 50_000_000, Some("snap".to_string()))
        } else {
            (true, 50_000_000, None)
        };
        events.push(Ev { t_ms: t, push, price_e6: price, reason });
        t += 1_500;
    }
    Trace { name: format!("embedded-rug-{policy:?}"), policy, events }
}

fn load_trace_file(path: &std::path::Path) -> Trace {
    let v: serde_json::Value =
        serde_json::from_slice(&std::fs::read(path).expect("read trace")).expect("parse trace");
    let policy = match v["policy"].as_str().expect("policy") {
        "head" => Policy::Head,
        "base" => Policy::Base,
        p => panic!("unknown policy {p}"),
    };
    let events = v["events"]
        .as_array()
        .expect("events")
        .iter()
        .map(|e| Ev {
            t_ms: e["t_ms"].as_u64().unwrap(),
            push: e["push"].as_bool().unwrap(),
            price_e6: e["price_e6"].as_u64().unwrap(),
            reason: e["reason"].as_str().map(|s| s.to_string()),
        })
        .collect();
    Trace {
        name: path.file_name().unwrap().to_string_lossy().to_string(),
        policy,
        events,
    }
}

fn file_traces() -> Vec<Trace> {
    let Some(dir) = std::env::var_os("J1_TRACE_DIR") else { return vec![] };
    let mut paths: Vec<_> = std::fs::read_dir(dir)
        .expect("J1_TRACE_DIR")
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().map(|x| x == "json").unwrap_or(false))
        .collect();
    paths.sort();
    paths.iter().map(|p| load_trace_file(p)).collect()
}

/// Fail-first switch: head-assertion tests replay the base trace instead.
fn forced_base() -> bool {
    std::env::var("J1_FORCE_POLICY").map(|v| v == "base").unwrap_or(false)
}

struct World {
    env: Env,
    ta: Keypair,
    a: Pubkey,
    tb: Keypair, // short 10 (the NoCpi counterparty)
    b_short: Pubkey,
    tfb: Keypair, // trader "B": flat, with collateral
    fb: Pubkey,
    lp: Lp,
    start_slot: u64,
}

/// Fresh market, LP, A long 5 (opened fresh), a flat collateralised B.
fn world(matcher_age: u16) -> World {
    let (mut env, ta, a, tb, b_short, lp) = shaped_kind(Mode::AuthMark);
    assert_eq!(env.oracle_mode(), 3);
    env.set_matcher_mark_age(&lp, matcher_age);
    let tfb = Keypair::new();
    let fb = env.portfolio(&tfb, DEPOSIT);
    let start_slot = env.slot() + 1;
    World { env, ta, a, tb, b_short, tfb, fb, lp, start_slot }
}

impl World {
    fn slot_at(&self, t_ms: u64) -> u64 {
        self.start_slot + t_ms / MS_PER_SLOT
    }
    /// Replay every push with t_ms <= upto, then warp to the slot of `upto`.
    fn replay_to(&mut self, tr: &Trace, upto: u64) {
        for e in tr.events.iter().filter(|e| e.push && e.t_ms <= upto) {
            let s = self.slot_at(e.t_ms);
            self.env.warp(s);
            self.env
                .push_auth_mark(tr.mark(e.price_e6))
                .unwrap_or_else(|er| panic!("{}: push at t={} failed: {er}", tr.name, e.t_ms));
            assert_eq!(self.env.last_good_oracle_slot(), s);
        }
        let s = self.slot_at(upto);
        self.env.warp(s);
    }
    fn open_b_cpi(&mut self) -> Result<u64, String> {
        let (tfb, fb) = (self.tfb.insecure_clone(), self.fb);
        let lp = Lp {
            owner: self.lp.owner.insecure_clone(),
            account: self.lp.account,
            ctx: self.lp.ctx,
            delegate: self.lp.delegate,
            delegate_bump: self.lp.delegate_bump,
        };
        self.env.trade_cpi(&tfb, fb, &lp, Q)
    }
    fn open_b_nocpi(&mut self) -> Result<u64, String> {
        let (tfb, fb, tb, bs) = (self.tfb.insecure_clone(), self.fb, self.tb.insecure_clone(), self.b_short);
        self.env.trade_nocpi(&tfb, fb, &tb, bs, Q)
    }
    fn a_cpi(&mut self, size: i128) -> Result<u64, String> {
        let (ta, a) = (self.ta.insecure_clone(), self.a);
        let lp = Lp {
            owner: self.lp.owner.insecure_clone(),
            account: self.lp.account,
            ctx: self.lp.ctx,
            delegate: self.lp.delegate,
            delegate_bump: self.lp.delegate_bump,
        };
        self.env.trade_cpi(&ta, a, &lp, size)
    }
}

fn expect_refused(r: &Result<u64, String>, what: &str) {
    println!("{what}: {r:?}");
    match r {
        Err(e) => assert!(
            e.contains(&format!("InstructionError(2, {ERR_STALE_OPEN})")),
            "{what}: expected OracleStaleOpen {ERR_STALE_OPEN}, got {e}"
        ),
        Ok(_) => panic!("{what}: open filled (expected OracleStaleOpen {ERR_STALE_OPEN})"),
    }
}

/// Probe times for a trace: hold start + 60 s and + 200 s.
fn probes(tr: &Trace) -> [u64; 2] {
    let h = tr.hold_start();
    [h + 60_000, h + 200_000]
}

/// Head-policy assertions at one probe time: stale-mark opens refused, exits never refused.
fn assert_head_at(tr: &Trace, probe: u64, matcher_age: u16) {
    let mut w = world(matcher_age);
    let last = tr.last_push_at_or_before(tr.hold_start());
    w.replay_to(tr, probe);
    let age = w.env.slot() - w.env.last_good_oracle_slot();
    println!(
        "{} probe t={probe} matcher_age={matcher_age}: mark age {age} slots (last push t={last})",
        tr.name
    );
    let r = w.open_b_cpi();
    expect_refused(&r, &format!("{} t={probe}: B open via TradeCpi", tr.name));
    let r = w.open_b_nocpi();
    expect_refused(&r, &format!("{} t={probe}: B open via TradeNoCpi", tr.name));
    assert_eq!(w.env.pos(w.fb), 0, "refused opens leave B flat");
    assert!(
        age > OPEN_BOUND_SLOTS,
        "{}: precondition: mark age {age} must exceed {OPEN_BOUND_SLOTS} at t={probe}",
        tr.name
    );
    w.a_cpi(-3 * Q).unwrap_or_else(|e| panic!("{} t={probe}: A reduce refused: {e}", tr.name));
    assert_eq!(w.env.pos(w.a), 2 * Q);
    w.a_cpi(-2 * Q).unwrap_or_else(|e| panic!("{} t={probe}: A close refused: {e}", tr.name));
    assert_eq!(w.env.pos(w.a), 0);
    let (ta, a, tfb, fb) = (w.ta.insecure_clone(), w.a, w.tfb.insecure_clone(), w.fb);
    w.env
        .withdraw(&ta, a, 1_000)
        .unwrap_or_else(|e| panic!("{} t={probe}: A withdraw after close refused: {e}", tr.name));
    w.env
        .withdraw(&tfb, fb, 1_000)
        .unwrap_or_else(|e| panic!("{} t={probe}: flat B withdraw refused: {e}", tr.name));
}

/// Base-policy assertions: the held mark is re-pushed, so the open FILLS during the hold.
fn assert_base_at(tr: &Trace, probe: u64, matcher_age: u16) {
    let mut w = world(matcher_age);
    w.replay_to(tr, probe);
    let age = w.env.slot() - w.env.last_good_oracle_slot();
    println!("{} probe t={probe} matcher_age={matcher_age}: mark age {age} slots", tr.name);
    assert!(age <= OPEN_BOUND_SLOTS, "{}: base keeps the mark fresh, age {age}", tr.name);
    let r = w.open_b_cpi();
    println!("{} t={probe}: B open via TradeCpi: {r:?}", tr.name);
    r.unwrap_or_else(|e| panic!("{} t={probe}: base open must fill: {e}", tr.name));
    assert_eq!(w.env.pos(w.fb), Q);
    let r = w.open_b_nocpi();
    println!("{} t={probe}: B open via TradeNoCpi: {r:?}", tr.name);
    r.unwrap_or_else(|e| panic!("{} t={probe}: base NoCpi open must fill: {e}", tr.name));
}

/// Exactly 150 slots after the last push an open fills; at 151 it is refused.
fn assert_head_boundary(tr: &Trace) {
    let last_t = tr.last_push_at_or_before(tr.hold_start());
    if let (Some(next), false) = (tr.next_push_after(last_t), forced_base()) {
        assert!(
            next / MS_PER_SLOT > last_t / MS_PER_SLOT + OPEN_BOUND_SLOTS + 1,
            "{}: another push inside the boundary window",
            tr.name
        );
    }
    let mut w = world(0);
    w.replay_to(tr, last_t);
    let last = w.env.last_good_oracle_slot();
    assert_eq!(last, w.slot_at(last_t));
    w.env.warp(last + OPEN_BOUND_SLOTS);
    let r = w.open_b_cpi();
    println!("{} age 150: {r:?}", tr.name);
    r.unwrap_or_else(|e| panic!("{}: age exactly 150 must fill: {e}", tr.name));
    assert_eq!(w.env.pos(w.fb), Q);
    assert_eq!(w.env.last_good_oracle_slot(), last, "a fill does not refresh the bound");
    w.env.warp(last + OPEN_BOUND_SLOTS + 1);
    let r = w.open_b_cpi();
    expect_refused(&r, &format!("{} age 151: B open", tr.name));
    assert_eq!(w.env.pos(w.fb), Q);
}

/// After the snap push the open fills again.
fn assert_head_snap_reopens(tr: &Trace) {
    let last_t = tr.last_push_at_or_before(tr.hold_start());
    let snap = tr.next_push_after(last_t).expect("trace has a snap push");
    let mut w = world(0);
    w.replay_to(tr, snap - 1);
    let r = w.open_b_cpi();
    expect_refused(&r, &format!("{} just before the snap: B open", tr.name));
    w.replay_to(tr, snap);
    assert_eq!(w.env.last_good_oracle_slot(), w.slot_at(snap));
    let r = w.open_b_cpi();
    println!("{} after snap t={snap}: {r:?}", tr.name);
    r.unwrap_or_else(|e| panic!("{}: after the snap push the open must fill: {e}", tr.name));
    assert_eq!(w.env.pos(w.fb), Q);
}

/// Trace the head-assertion tests replay (base under J1_FORCE_POLICY=base).
fn head_trace() -> Trace {
    embedded(if forced_base() { Policy::Base } else { Policy::Head })
}

fn assert_policy(tr: &Trace) {
    for probe in probes(tr) {
        for age in [0u16, 150] {
            match tr.policy {
                Policy::Head => assert_head_at(tr, probe, age),
                Policy::Base => assert_base_at(tr, probe, age),
            }
        }
    }
    if tr.policy == Policy::Head {
        assert_head_boundary(tr);
        if tr.next_push_after(tr.last_push_at_or_before(tr.hold_start())).is_some() {
            assert_head_snap_reopens(tr);
        }
    }
}

#[test]
fn job1_head_hold_refuses_open_and_never_refuses_exits() {
    let tr = head_trace();
    for probe in probes(&tr) {
        for age in [0u16, 150] {
            assert_head_at(&tr, probe, age);
        }
    }
}

#[test]
fn job1_head_boundary_150_fills_151_refused() {
    assert_head_boundary(&head_trace());
}

#[test]
fn job1_head_snap_push_reopens() {
    assert_head_snap_reopens(&head_trace());
}

#[test]
fn job1_base_keeper_repush_lets_open_fill_during_hold() {
    let tr = embedded(Policy::Base);
    for probe in probes(&tr) {
        for age in [0u16, 150] {
            assert_base_at(&tr, probe, age);
        }
    }
}

/// Replays every *.json in J1_TRACE_DIR (no-op when unset).
#[test]
fn job1_replay_trace_files() {
    let traces = file_traces();
    if traces.is_empty() {
        println!("J1_TRACE_DIR unset or empty: skipped");
        return;
    }
    let mut failed = vec![];
    for tr in &traces {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| assert_policy(tr)));
        println!("TRACE {} ({:?}): {}", tr.name, tr.policy, if r.is_ok() { "PASS" } else { "FAIL" });
        if r.is_err() {
            failed.push(tr.name.clone());
        }
    }
    assert!(failed.is_empty(), "trace replays failed: {failed:?}");
}

// ─────────────────────────────────────────────────────────────────────────────────────────
// D6 (2026-12-10): what stays open during a hold, and what a pushed clamp edge re-arms
// ─────────────────────────────────────────────────────────────────────────────────────────
//
// D6 changes the keeper policy: a NEW clamp band edge is pushed once (so the mark steps toward the
// source), an unchanged edge / held value is withheld, and a frozen source is withheld. These cases
// pin the on-chain consequences against the merged #831 bound:
//   * liquidation is an exit: it keeps working during a hold, past the 150-slot open bound;
//   * the ADL wind-down force-close (tag 104) pauses once the mark is more than 150 slots old: that
//     case needs the live-market fork harness and lives in tests/p2b_adl_wind_down.rs
//     (`job1_tag104_pauses_in_a_hold_past_150_slots_and_resumes_on_a_push`);
//   * a pushed clamp edge re-arms opens for at most 150 slots (the recorded residual).

/// Keeper trace of a rug under D6: pushes at 100 until t = 60 s, then the breaker's FIRST band edge
/// (70) is pushed once at 61.5 s, every later cycle is a withheld hold, and a NEW edge (49) is pushed
/// once at 300 s, then withheld again.
fn clamp_edge_trace() -> Trace {
    let mut events = vec![];
    let mut t = 0u64;
    while t <= 540_000 {
        let (push, price, reason) = if t <= 60_000 {
            (true, 100_000_000, None)
        } else if t == 61_500 {
            (true, 70_000_000, Some("clamp".to_string()))
        } else if t == 300_000 {
            (true, 49_000_000, Some("clamp".to_string()))
        } else if t < 300_000 {
            (false, 70_000_000, Some("hold".to_string()))
        } else {
            (false, 49_000_000, Some("hold".to_string()))
        };
        events.push(Ev { t_ms: t, push, price_e6: price, reason });
        t += 1_500;
    }
    Trace { name: "d6-clamp-edge".to_string(), policy: Policy::Head, events }
}

/// Liquidation is not an open: during a hold (no push for far more than 150 slots) the permissionless
/// crank still liquidates an unhealthy account, while an open on the same stale mark is refused (140).
#[test]
fn job1_d6_liquidation_during_a_hold_is_allowed() {
    let mut w = world(0);
    assert_eq!(w.env.pos(w.b_short), -10 * Q, "fixture: B is short 10");
    assert_eq!(w.env.pos(w.a), 5 * Q, "fixture: A is long 5");
    // The keeper pushes the pump's first band edge ONCE (D6), then withholds. maintenance_margin_bps is
    // 100%, so B (short 10, deposit 1e9) is unhealthy once the mark passes ~50.5x.
    let s = w.env.slot() + 20;
    w.env.warp(s);
    w.env.push_auth_mark(60 * PRICE).expect("the pushed clamp edge");
    let last = w.env.last_good_oracle_slot();
    // The hold: no push for 400 slots, well past the 150-slot open bound.
    w.env.warp(last + 400);
    assert!(w.env.slot() - w.env.last_good_oracle_slot() > OPEN_BOUND_SLOTS);
    let r = w.open_b_cpi();
    expect_refused(&r, "hold: a fresh open on the stale mark");
    // NEGATIVE CONTROL: the healthy long (A) is cranked the same way and is NOT liquidated.
    let (a, b) = (w.a, w.b_short);
    let mut cranks = 0u32;
    let mut refused_140 = false;
    // The crank liquidates B step by step until B is healthy again at the mark; the engine then answers
    // EngineNonProgress (Custom(22)): nothing left to do. That is the end of the liquidation, not a refusal.
    while w.env.asset_slot_last() < w.env.slot() || w.env.pos(b) != 0 {
        cranks += 1;
        assert!(cranks < 3_000, "liquidation did not finish: pos(B) = {}", w.env.pos(b));
        match w.env.crank_hybrid_portfolio(b, None) {
            Ok(_) => {}
            Err(e) => {
                refused_140 |= e.contains(ERR_STALE_OPEN);
                if !e.contains("Custom(22)") {
                    panic!("crank of the unhealthy short during a hold failed: {e}");
                }
                break;
            }
        }
    }
    println!("liquidation during a hold: {cranks} cranks, pos(B) = {}", w.env.pos(b));
    assert!(!refused_140, "liquidation must never answer OracleStaleOpen (140)");
    assert!(
        w.env.pos(b) > -10 * Q && w.env.pos(b) <= 0,
        "B (short 10) was liquidated down during the hold, on a mark {} slots old: pos(B) = {}",
        w.env.slot() - w.env.last_good_oracle_slot(),
        w.env.pos(b)
    );
    assert!(w.env.slot() - w.env.last_good_oracle_slot() > OPEN_BOUND_SLOTS, "still a hold");
    assert_eq!(w.env.pos(a), 5 * Q, "NEGATIVE CONTROL: the healthy long is untouched");
    let r = w.open_b_cpi();
    expect_refused(&r, "after the liquidation the mark is still stale: opens stay refused");
    assert_eq!(w.env.pos(w.fb), 0, "the refused open left the flat account flat");
}

/// The recorded residual: a pushed clamp edge is a push, so it re-arms opens for up to 150 slots at
/// the edge price (and again after each NEW edge); between edges the withheld hold refuses opens.
#[test]
fn job1_d6_clamp_edge_push_rearms_opens_for_at_most_150_slots() {
    let tr = clamp_edge_trace();
    let (edge1, edge2) = (61_500u64, 300_000u64);

    // (a) Right after the first edge push the open FILLS, at the edge mark (the residual), and still
    // fills at exactly 150 slots; at 151 it is refused.
    let mut w = world(0);
    w.replay_to(&tr, edge1);
    let last = w.env.last_good_oracle_slot();
    assert_eq!(last, w.slot_at(edge1), "the edge push refreshed the open bound");
    assert_eq!(w.env.mark_ewma().0, tr.mark(70_000_000), "the mark stepped to the band edge");
    let r = w.open_b_cpi();
    r.unwrap_or_else(|e| panic!("open right after a pushed clamp edge must fill (residual): {e}"));
    assert_eq!(w.env.pos(w.fb), Q);
    w.env.warp(last + OPEN_BOUND_SLOTS);
    let r = w.open_b_cpi();
    r.unwrap_or_else(|e| panic!("open at age exactly 150 must fill: {e}"));
    assert_eq!(w.env.pos(w.fb), 2 * Q);
    assert_eq!(w.env.last_good_oracle_slot(), last, "fills do not refresh the bound");
    w.env.warp(last + OPEN_BOUND_SLOTS + 1);
    let r = w.open_b_cpi();
    expect_refused(&r, "age 151 after the clamp edge push");
    assert_eq!(w.env.pos(w.fb), 2 * Q);

    // (b) The unchanged held value is withheld, so between the two edges opens are refused for the
    // whole hold; the NEW edge push at t = 300 s re-arms them for another <= 150 slots.
    let mut w = world(0);
    w.replay_to(&tr, edge1);
    w.env.warp(w.slot_at(edge2) - 1);
    assert!(w.env.slot() - w.env.last_good_oracle_slot() > OPEN_BOUND_SLOTS);
    let r = w.open_b_cpi();
    expect_refused(&r, "hold between the two edges");
    w.env.warp(w.slot_at(edge2));
    w.env.push_auth_mark(tr.mark(49_000_000)).expect("the second, NEW edge");
    assert_eq!(w.env.last_good_oracle_slot(), w.slot_at(edge2));
    let r = w.open_b_cpi();
    r.unwrap_or_else(|e| panic!("open right after the second clamp edge must fill: {e}"));
    assert_eq!(w.env.pos(w.fb), Q);
    w.env.warp(w.env.last_good_oracle_slot() + OPEN_BOUND_SLOTS + 1);
    let r = w.open_b_cpi();
    expect_refused(&r, "age 151 after the second edge");
}
