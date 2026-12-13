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
    /// D8: the push carried PushAuthMark's HELD flag byte (moves the mark, not `last_good_oracle_slot`).
    held: bool,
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
    /// Last UNHELD push at or before `t` (a HELD push does not refresh the open bound).
    fn last_push_at_or_before(&self, t: u64) -> u64 {
        self.events.iter().filter(|e| e.push && !e.held && e.t_ms <= t).map(|e| e.t_ms).max().unwrap()
    }
    /// First UNHELD push after `t` (the snap for head traces).
    fn next_push_after(&self, t: u64) -> Option<u64> {
        self.events.iter().filter(|e| e.push && !e.held && e.t_ms > t).map(|e| e.t_ms).min()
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
        events.push(Ev { t_ms: t, push, price_e6: price, reason, held: false });
        t += 1_500;
    }
    Trace { name: format!("embedded-rug-{policy:?}"), policy, events }
}

fn load_trace_file(path: &std::path::Path) -> Trace {
    let v: serde_json::Value =
        serde_json::from_slice(&std::fs::read(path).expect("read trace")).expect("parse trace");
    let policy = match v["policy"].as_str().expect("policy") {
        // D8: "held" = head (withhold on) + the HELD flag on clamp edges; the per-event `held` carries it.
        "head" | "held" => Policy::Head,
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
            held: e["held"].as_bool().unwrap_or(false),
        })
        .collect();
    Trace {
        name: path.file_name().unwrap().to_string_lossy().to_string(),
        policy,
        events,
    }
}

/// `J1_TRACE_DIR`, else the committed keeper traces (tests/fixtures/j1-traces, generated by keeper#545
/// scripts/j1-held-mark-trace.ts), so CI replays them (council r2 LOW: the replay was a no-op in CI).
fn file_traces() -> Vec<Trace> {
    let dir = std::env::var_os("J1_TRACE_DIR").map(PathBuf::from).unwrap_or_else(|| {
        let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        p.push("tests/fixtures/j1-traces");
        p
    });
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
    /// Pushes with t_ms below this were already replayed (replay_to never re-sends an old push).
    next_t: u64,
}

/// Fresh market, LP, A long 5 (opened fresh), a flat collateralised B.
fn world(matcher_age: u16) -> World {
    let (mut env, ta, a, tb, b_short, lp) = shaped_kind(Mode::AuthMark);
    assert_eq!(env.oracle_mode(), 3);
    env.set_matcher_mark_age(&lp, matcher_age);
    let tfb = Keypair::new();
    let fb = env.portfolio(&tfb, DEPOSIT);
    let start_slot = env.slot() + 1;
    World { env, ta, a, tb, b_short, tfb, fb, lp, start_slot, next_t: 0 }
}

impl World {
    fn slot_at(&self, t_ms: u64) -> u64 {
        self.start_slot + t_ms / MS_PER_SLOT
    }
    /// Replay every push with t_ms <= upto, then warp to the slot of `upto`.
    fn replay_to(&mut self, tr: &Trace, upto: u64) {
        let from = self.next_t;
        for e in tr.events.iter().filter(|e| e.push && e.t_ms >= from && e.t_ms <= upto) {
            let s = self.slot_at(e.t_ms);
            self.env.warp(s);
            let before = self.env.last_good_oracle_slot();
            // INV-045: every trace push is the honest keeper's push (observation cranks around it,
            // `Env::keeper_push`); the trace records pushes only, the cranks are implied.
            let r = self.env.keeper_push(tr.mark(e.price_e6), e.held);
            r.unwrap_or_else(|er| panic!("{}: push at t={} (held {}) failed: {er}", tr.name, e.t_ms, e.held));
            // D8: a HELD push moves the mark, never the open-freshness slot.
            assert_eq!(self.env.last_good_oracle_slot(), if e.held { before } else { s });
        }
        self.next_t = upto + 1;
        let s = self.slot_at(upto);
        self.env.warp(s);
    }
    /// INV-045 re-spec: the honest market before a trade. The keeper has cranked the asset to the
    /// clock and refreshed every positioned portfolio. A crank that moves the price starts a new K/F
    /// cohort (`kernel_mark_kf_stale_cohorts`), and until every positioned account on the side is
    /// settled a risk-increasing trade (e.g. the LP side of A's reduce) is refused EngineLossStale
    /// (121); before INV-045 these tests never cranked, so the engine price never moved. 22 = nothing
    /// to do. Does not touch `last_good_oracle_slot` (the open bound).
    fn refresh(&mut self) {
        let now = self.env.slot();
        self.env.keeper_crank_until(now);
        // Measured: the refresh of one account can answer EngineLockActive (21) until another
        // positioned account has been refreshed first (staircase k = 9: A before the LP / B side);
        // the keeper retries those after the others. Every account must end current (Ok / 22).
        let mut pending: Vec<(usize, Pubkey)> =
            [self.a, self.b_short, self.fb, self.lp.account].into_iter().enumerate().collect();
        for _pass in 0..4 {
            let mut deferred = vec![];
            for (i, p) in pending {
                match self.env.crank_hybrid_portfolio(p, None) {
                    Ok(_) => {}
                    Err(e) if e.contains("Custom(22)") => {}
                    Err(e) if e.contains("Custom(21)") => {
                        println!("refresh at slot {now}: portfolio #{i} (a, b_short, fb, lp) answered 21, retried after the others");
                        deferred.push((i, p));
                    }
                    Err(e) => panic!("refresh crank of positioned portfolio #{i} (a, b_short, fb, lp) at slot {now}: {e}"),
                }
            }
            pending = deferred;
            if pending.is_empty() {
                return;
            }
        }
        panic!("refresh at slot {now}: portfolios {pending:?} still answer EngineLockActive (21)");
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
    w.refresh();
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
    w.refresh();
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
    w.refresh();
    let r = w.open_b_cpi();
    println!("{} age 150: {r:?}", tr.name);
    r.unwrap_or_else(|e| panic!("{}: age exactly 150 must fill: {e}", tr.name));
    assert_eq!(w.env.pos(w.fb), Q);
    assert_eq!(w.env.last_good_oracle_slot(), last, "a fill does not refresh the bound");
    w.env.warp(last + OPEN_BOUND_SLOTS + 1);
    w.refresh();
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
    w.refresh();
    let r = w.open_b_cpi();
    expect_refused(&r, &format!("{} just before the snap: B open", tr.name));
    w.replay_to(tr, snap);
    assert_eq!(w.env.last_good_oracle_slot(), w.slot_at(snap));
    w.refresh();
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
    assert!(!traces.is_empty(), "no J1 traces (J1_TRACE_DIR or tests/fixtures/j1-traces)");
    if std::env::var_os("J1_TRACE_DIR").is_none() {
        // The committed set: base (pre-J1) and D8 held for rug / pump / frozen, plus the r2 staircase (held). D6-only head
        // traces are not committed: a pushed clamp edge re-arms opens (the r2 residual D8 closes), so they fail here.
        let names: Vec<&str> = traces.iter().map(|t| t.name.as_str()).collect();
        for want in ["rug-base.json", "rug-held.json", "pump-held.json", "frozen-held.json", "staircase-held.json"] {
            assert!(names.contains(&want), "committed trace {want} missing: {names:?}");
        }
        let stair = traces.iter().find(|t| t.name == "staircase-held.json").unwrap();
        assert!(stair.events.iter().filter(|e| e.held).count() > 50, "staircase-held carries the HELD edge pushes");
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
        events.push(Ev { t_ms: t, push, price_e6: price, reason, held: false });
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
    // 100%, so B (short 10, deposit 1e9) is unhealthy once the mark passes ~50.5x and bankrupt past
    // ~100x. S1(a) (engine 74d0e1b port): with no bound vault LP to match, a solvent B at unit A is no
    // longer liquidated (22), so the edge is 150x and the hold liquidates a bankrupt B.
    let s = w.env.slot() + 20;
    w.env.warp(s);
    w.env.keeper_push(150 * PRICE, false).expect("the pushed clamp edge");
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
    w.refresh();
    let r = w.open_b_cpi();
    r.unwrap_or_else(|e| panic!("open right after a pushed clamp edge must fill (residual): {e}"));
    assert_eq!(w.env.pos(w.fb), Q);
    w.env.warp(last + OPEN_BOUND_SLOTS);
    w.refresh();
    let r = w.open_b_cpi();
    r.unwrap_or_else(|e| panic!("open at age exactly 150 must fill: {e}"));
    assert_eq!(w.env.pos(w.fb), 2 * Q);
    assert_eq!(w.env.last_good_oracle_slot(), last, "fills do not refresh the bound");
    w.env.warp(last + OPEN_BOUND_SLOTS + 1);
    w.refresh();
    let r = w.open_b_cpi();
    expect_refused(&r, "age 151 after the clamp edge push");
    assert_eq!(w.env.pos(w.fb), 2 * Q);

    // (b) The unchanged held value is withheld, so between the two edges opens are refused for the
    // whole hold; the NEW edge push at t = 300 s re-arms them for another <= 150 slots.
    let mut w = world(0);
    w.replay_to(&tr, edge1);
    w.env.warp(w.slot_at(edge2) - 1);
    assert!(w.env.slot() - w.env.last_good_oracle_slot() > OPEN_BOUND_SLOTS);
    w.refresh();
    let r = w.open_b_cpi();
    expect_refused(&r, "hold between the two edges");
    w.env.warp(w.slot_at(edge2));
    w.env.keeper_push(tr.mark(49_000_000), false).expect("the second, NEW edge");
    assert_eq!(w.env.last_good_oracle_slot(), w.slot_at(edge2));
    w.refresh();
    let r = w.open_b_cpi();
    r.unwrap_or_else(|e| panic!("open right after the second clamp edge must fill: {e}"));
    assert_eq!(w.env.pos(w.fb), Q);
    w.env.warp(w.env.last_good_oracle_slot() + OPEN_BOUND_SLOTS + 1);
    w.refresh();
    let r = w.open_b_cpi();
    expect_refused(&r, "age 151 after the second edge");
}

// ─────────────────────────────────────────────────────────────────────────────────────────
// D8 (2026-12-10, council j1-838-545 r2 staircase): PushAuthMark's trailing HELD flag byte
// ─────────────────────────────────────────────────────────────────────────────────────────
//
// Tag 63 + one flag byte (36 B; 45 B after the depth form): 0 = an ordinary push, 1 = HELD. A HELD
// push writes the mark exactly as today but leaves `last_good_oracle_slot` (profile and config), so
// the #831 open bound counts from the last UNHELD push however many HELD pushes follow. These tests
// send RAW bytes (the unflagged encoding plus the flag), so against a wrapper without D8 the HELD
// push itself is refused (InvalidInstructionData) and every test here is red.

/// The staircase cadence of the council r2 Attacker PoC: 66 edge pushes, one every 4.5 s, over the
/// 300 s clamp. 4.5 s = 11.25 slots at 400 ms.
const D8_STAIR_PUSHES: u64 = 66;
const D8_STAIR_STEP_MS: u64 = 4_500;

/// Tag 63 with the trailing flag byte, built from the unflagged encoding (so the bytes are the
/// old 35-byte form plus exactly one byte).
fn d8_flagged_bytes(asset_index: u16, market_id: u64, now_slot: u64, mark_e6: u64, seq: u64, flag: u8) -> Vec<u8> {
    let mut data = ProgInstruction::PushAuthMark {
        asset_index,
        market_id,
        now_slot,
        mark_e6,
        observation_sequence: seq,
    }
    .encode();
    assert_eq!(data.len(), 35, "the unflagged tag 63 body is 35 bytes");
    data.push(flag);
    data
}

impl Env {
    /// A tag-63 push carrying the flag byte `flag`, signed by `signer` (the oracle authority is
    /// `self.admin`).
    fn push_auth_mark_flag_as(&mut self, mark: u64, flag: u8, signer: &Keypair) -> Result<u64, String> {
        let data = d8_flagged_bytes(0, self.market_id(), self.slot(), mark, self.oracle_seq() + 1, flag);
        let m = self.market;
        let ix = Instruction {
            program_id: self.program_id,
            accounts: vec![AccountMeta::new(signer.pubkey(), true), AccountMeta::new(m, false)],
            data,
        };
        self.send_raw(ix, &[signer])
    }
    /// The keeper's HELD push at the current slot.
    fn push_auth_mark_held(&mut self, mark: u64) -> Result<u64, String> {
        let admin = self.admin.insecure_clone();
        self.push_auth_mark_flag_as(mark, 1, &admin)
    }
    /// INV-045 (upstream f6d0bc57): the asset's accrual window (`max_accrual_dt_slots`, 1 here).
    fn accrual_window(&self) -> u64 {
        state::read_market(&self.svm.get_account(&self.market).unwrap().data).unwrap().1.config.max_accrual_dt_slots
    }
    /// The keeper's own flat portfolio, named by its observation cranks (so no trader is touched).
    fn keeper_crank_portfolio(&mut self) -> Pubkey {
        if let Some(kp) = self.keeper_portfolio {
            return kp;
        }
        let owner = Keypair::new();
        let kp = self.portfolio(&owner, 0);
        self.keeper_portfolio = Some(kp);
        kp
    }
    /// Keeper observation cranks (no oracle tail) until the asset has accrued to `upto`.
    fn keeper_crank_until(&mut self, upto: u64) {
        let kp = self.keeper_crank_portfolio();
        let mut cranks = 0u32;
        while self.asset_slot_last() < upto {
            cranks += 1;
            assert!(cranks < 5_000, "keeper catch-up did not finish");
            self.crank_hybrid_portfolio(kp, None)
                .unwrap_or_else(|e| panic!("keeper observation crank at slot {}: {e}", self.slot()));
        }
    }
    /// INV-045 honest keeper push (one transaction in production; here consecutive transactions in
    /// the same slot): (1) observation cranks until the asset is at most one accrual window behind
    /// the clock (the push gate, EngineStale 19 otherwise); (2) the push (`held` = the D8 flag byte);
    /// (3) one more observation crank, which applies the pushed mark to that last window, so the
    /// new mark is the engine's price in the push slot.
    /// `held = false` sends the 35-byte form (as `push_auth_mark`), `held = true` the HELD flag byte.
    fn keeper_push(&mut self, mark: u64, held: bool) -> Result<u64, String> {
        self.keeper_push_with(|env| if held { env.push_auth_mark_held(mark) } else { env.push_auth_mark(mark) })
    }
    fn keeper_push_with(&mut self, push: impl FnOnce(&mut Self) -> Result<u64, String>) -> Result<u64, String> {
        let now = self.slot();
        let window = self.accrual_window();
        self.keeper_crank_until(now.saturating_sub(window));
        let r = push(self)?;
        self.keeper_crank_until(now);
        Ok(r)
    }
    fn cfg_last_good_oracle_slot(&self) -> u64 {
        state::read_market_config_mode_and_capacity(&self.svm.get_account(&self.market).unwrap().data)
            .unwrap()
            .0
            .last_good_oracle_slot
    }
}

/// The edge of push `k` of the staircase: 0.70 then a few E6 units lower every push (the r2 PoC:
/// the trailing-window edge moves a little every cycle, so each one is NEW).
fn d8_stair_edge(k: u64) -> u64 {
    PRICE * 70 / 100 - 7 * k
}

/// Council r2 HIGH (staircase): 66 HELD edge pushes over 300 s. Every push moves the mark (exits and
/// liquidations price at the edge), none advances the open bound: from 151 slots after the last
/// unheld push every open is refused (CPI and NoCpi, also right after a HELD push), and reduce,
/// close and withdraw succeed during the run. Runs with the matcher's own mark-age check off (0)
/// and on (150).
#[test]
fn j1_d8_staircase_held_edges_refuse_opens_after_150_slots_exits_succeed() {
    for matcher_age in [0u16, 150] {
        let mut w = world(matcher_age);
        let tr_start = w.start_slot;
        w.env.warp(tr_start);
        w.env.push_auth_mark(PRICE).expect("last unheld push before the rug");
        let unheld = w.env.last_good_oracle_slot();
        let cfg_unheld = w.env.cfg_last_good_oracle_slot();
        assert_eq!(unheld, tr_start);
        let mut refused = 0u32;
        let mut last_ok_open_age = 0u64;
        for k in 0..D8_STAIR_PUSHES {
            let s = tr_start + 1 + (k * D8_STAIR_STEP_MS) / MS_PER_SLOT;
            w.env.warp(s);
            let edge = d8_stair_edge(k);
            w.env
                .keeper_push(edge, true)
                .unwrap_or_else(|e| panic!("HELD edge push {k} at slot {s} refused: {e}"));
            assert_eq!(w.env.mark_ewma(), (edge, s), "push {k}: the HELD push wrote the mark and its slot");
            assert_eq!(w.env.last_good_oracle_slot(), unheld, "push {k}: HELD left the profile slot");
            assert_eq!(w.env.cfg_last_good_oracle_slot(), cfg_unheld, "push {k}: HELD left the config slot");
            let age = w.env.slot() - unheld;
            w.refresh();
            let r = w.open_b_cpi();
            if age > OPEN_BOUND_SLOTS {
                // Via the matcher: the wrapper's 140, or (matcher mark-age check on) the matcher's own stale-mark
                // refusal of the same held slot, whichever runs first. Both are refusals; NoCpi must be 140.
                match &r {
                    Err(e) if matcher_age != 0 && e.contains(ERR_STALE_MARK) => {}
                    _ => expect_refused(&r, &format!("staircase push {k} (age {age}): B open via TradeCpi")),
                }
                let r = w.open_b_nocpi();
                expect_refused(&r, &format!("staircase push {k} (age {age}): B open via TradeNoCpi"));
                refused += 1;
            } else if r.is_ok() {
                last_ok_open_age = age;
            }
        }
        let end = w.env.slot();
        println!(
            "D8 staircase matcher_age={matcher_age}: {D8_STAIR_PUSHES} HELD pushes over {} slots, \
             opens refused after every push past age 150: {refused}, last filled open at age {last_ok_open_age}",
            end - tr_start
        );
        assert!(refused >= 50, "most of the clamp lies past the 150-slot bound: {refused}");
        assert!(last_ok_open_age <= OPEN_BOUND_SLOTS);
        // Exits during the HELD run, at the stepped mark.
        w.refresh();
        w.a_cpi(-3 * Q).unwrap_or_else(|e| panic!("A reduce during the HELD run refused: {e}"));
        assert_eq!(w.env.pos(w.a), 2 * Q);
        w.a_cpi(-2 * Q).unwrap_or_else(|e| panic!("A close during the HELD run refused: {e}"));
        assert_eq!(w.env.pos(w.a), 0);
        let (ta, a, tfb, fb) = (w.ta.insecure_clone(), w.a, w.tfb.insecure_clone(), w.fb);
        w.env.withdraw(&ta, a, 1_000).unwrap_or_else(|e| panic!("A withdraw (flat) during the HELD run refused: {e}"));
        // B holds what it opened inside the first 150 slots (the residual). Withdraw is a flat-account exit in the engine
        // (`withdraw_not_atomic` refuses any active leg), so B first CLOSES at the HELD mark via TradeCpi, then withdraws.
        let b_pos = w.env.pos(fb);
        if b_pos != 0 {
            let lp = Lp {
                owner: w.lp.owner.insecure_clone(),
                account: w.lp.account,
                ctx: w.lp.ctx,
                delegate: w.lp.delegate,
                delegate_bump: w.lp.delegate_bump,
            };
            w.env
                .trade_cpi(&tfb, fb, &lp, -b_pos)
                .unwrap_or_else(|e| panic!("B close ({b_pos}) during the HELD run refused: {e}"));
            assert_eq!(w.env.pos(fb), 0);
        }
        w.env.withdraw(&tfb, fb, 1_000).unwrap_or_else(|e| panic!("B withdraw after its close during the HELD run refused: {e}"));
        assert_eq!(w.env.last_good_oracle_slot(), unheld, "exits do not refresh the bound");
        // The snap: the next UNHELD push re-arms opens.
        let s = w.env.slot() + 1;
        w.env.warp(s);
        w.env.keeper_push(PRICE / 10, false).expect("unheld snap push");
        assert_eq!(w.env.last_good_oracle_slot(), s);
        assert_eq!(w.env.cfg_last_good_oracle_slot(), s);
        w.refresh();
        w.open_b_cpi().unwrap_or_else(|e| panic!("open after the unheld snap must fill: {e}"));
    }
}

// ─────────────────────────────────────────────────────────────────────────────────────────
// PROBE 6 (council inv045-pr848-r1 finding 6): does the order of the keeper's refresh cranks matter?
// ─────────────────────────────────────────────────────────────────────────────────────────

/// The "Program ..." log lines inside a failed transaction's Debug string.
fn p6_logs(e: &str) -> Vec<String> {
    e.split('"').filter(|s| s.starts_with("Program ")).map(|s| s.to_string()).collect()
}

/// Short outcome of one refresh crank: "Ok", "22", "21", or the raw error.
fn p6_code(r: &Result<u64, String>) -> String {
    match r {
        Ok(_) => "Ok".into(),
        Err(e) if e.contains("Custom(22)") => "22".into(),
        Err(e) if e.contains("Custom(21)") => "21".into(),
        Err(e) => format!("other:{e}"),
    }
}

const P6_NAMES: [&str; 4] = ["A", "Bshort", "fb", "LP"];

impl World {
    fn p6_portfolio(&self, i: usize) -> Pubkey {
        [self.a, self.b_short, self.fb, self.lp.account][i]
    }
    /// One single pass of refresh cranks in `order` (indices into P6_NAMES), no retry.
    fn p6_pass(&mut self, order: &[usize]) -> Vec<(usize, Result<u64, String>)> {
        order
            .iter()
            .map(|&i| {
                let p = self.p6_portfolio(i);
                (i, self.env.crank_hybrid_portfolio(p, None))
            })
            .collect()
    }
    /// The staircase step `k`: warp, HELD edge push (keeper_push), no refresh yet.
    fn p6_stair_push(&mut self, tr_start: u64, k: u64) {
        let s = tr_start + 1 + (k * D8_STAIR_STEP_MS) / MS_PER_SLOT;
        self.env.warp(s);
        self.env.keeper_push(d8_stair_edge(k), true).unwrap_or_else(|e| panic!("HELD edge push {k}: {e}"));
    }
}

/// Replay the staircase exactly as `j1_d8_staircase_...` does up to and including the HELD push `k`,
/// stopping BEFORE the refresh of step `k`. Returns the world and the slot of the unheld push.
fn p6_stair_to(matcher_age: u16, k: u64) -> (World, u64) {
    let mut w = world(matcher_age);
    let tr_start = w.start_slot;
    w.env.warp(tr_start);
    w.env.push_auth_mark(PRICE).expect("last unheld push");
    let unheld = w.env.last_good_oracle_slot();
    for j in 0..=k {
        w.p6_stair_push(tr_start, j);
        if j == k {
            break;
        }
        let age = w.env.slot() - unheld;
        w.refresh();
        let _ = w.open_b_cpi();
        if age > OPEN_BOUND_SLOTS {
            let _ = w.open_b_nocpi();
        }
    }
    (w, unheld)
}

impl World {
    /// Diagnostic one-liner of a portfolio's engine state.
    fn p6_dump(&self, i: usize) -> String {
        let p = state::read_portfolio(&self.env.svm.get_account(&self.p6_portfolio(i)).unwrap().data).unwrap();
        let c = &p.health_cert;
        let mut doms: Vec<String> = vec![];
        for d in 0..p.source_claim_bound_num.len() {
            if p.source_claim_bound_num[d] != 0
                || p.source_claim_liened_num[d] != 0
                || p.source_lien_effective_reserved[d] != 0
                || p.source_lien_fee_last_slot[d] != 0
                || p.source_claim_impaired_num[d] != 0
            {
                doms.push(format!(
                    "d{d}[mkt={} bound={} liened={} cp_l={} ins_l={} eff_res={} feeslot={} impaired={}]",
                    p.source_claim_market_id[d],
                    p.source_claim_bound_num[d],
                    p.source_claim_liened_num[d],
                    p.source_claim_counterparty_liened_num[d],
                    p.source_claim_insurance_liened_num[d],
                    p.source_lien_effective_reserved[d],
                    p.source_lien_fee_last_slot[d],
                    p.source_claim_impaired_num[d]
                ));
            }
        }
        format!(
            "{} cap={} pnl={} res_pnl={} fee_cr={} last_fee_slot={} cert[eq={} imr={} mmr={} liqdef={} valid={} epochs={}/{}/{}/{}] stale={} bstale={} reblock={} liqlock={} {:?}",
            P6_NAMES[i],
            p.capital,
            p.pnl,
            p.reserved_pnl,
            p.fee_credits,
            p.last_fee_slot,
            c.certified_equity,
            c.certified_initial_req,
            c.certified_maintenance_req,
            c.certified_liq_deficit,
            c.valid,
            c.cert_oracle_epoch,
            c.cert_funding_epoch,
            c.cert_risk_epoch,
            c.cert_asset_set_epoch,
            p.stale_state,
            p.b_stale_state,
            p.rebalance_lock,
            p.liquidation_lock,
            doms
        )
    }
    fn p6_dump_all(&self, tag: &str) {
        println!("P6D {tag}: slot={} asset_slot_last={} mark={:?}", self.env.slot(), self.env.asset_slot_last(), self.env.mark_ewma());
        for i in 0..4 {
            println!("P6D {tag}:   {}", self.p6_dump(i));
        }
    }
}

impl World {
    /// (status, expiry_slot, fresh_unliened_backing_num) of backing bucket `d` (domain 0 = asset 0 long side).
    fn p6_bucket(&self, d: usize) -> (String, u64, u128) {
        let g = state::read_market(&self.env.svm.get_account(&self.env.market).unwrap().data).unwrap().1;
        let b = g.source_backing_buckets[d];
        (format!("{:?}", b.status), b.expiry_slot, b.fresh_unliened_backing_num)
    }
    /// A backing bucket that is still `Fresh` although its expiry slot has passed (nobody ran the expiry).
    fn p6_lapsed_domains(&self) -> Vec<usize> {
        let now = self.env.slot();
        (0..2).filter(|&d| {
            let (st, exp, _) = self.p6_bucket(d);
            st == "Fresh" && exp <= now
        }).collect()
    }
    /// ExpireBackingBucket (tag 89): permissionless, names only the market.
    fn p6_expire_bucket(&mut self, domain: u16) -> Result<u64, String> {
        let m = self.env.market;
        self.env.send(ProgInstruction::ExpireBackingBucket { domain }, vec![AccountMeta::new(m, false)], &[])
    }
    /// Walk the whole staircase. Each step: HELD edge push, then ONE pass of refresh cranks in `order`
    /// (no retry), then the opens as in the real test. Returns the (step, portfolio index) of every 21.
    /// With `tag89` the keeper first sends ExpireBackingBucket for each lapsed Fresh bucket.
    fn p6_walk(matcher_age: u16, order: &[usize], tag89: bool) -> Vec<(u64, usize)> {
        let mut w = world(matcher_age);
        let tr_start = w.start_slot;
        w.env.warp(tr_start);
        w.env.push_auth_mark(PRICE).expect("last unheld push");
        let unheld = w.env.last_good_oracle_slot();
        let mut hits = vec![];
        for k in 0..D8_STAIR_PUSHES {
            w.p6_stair_push(tr_start, k);
            let now = w.env.slot();
            let age = now - unheld;
            w.env.keeper_crank_until(now);
            if tag89 {
                for d in w.p6_lapsed_domains() {
                    w.p6_expire_bucket(d as u16).unwrap_or_else(|e| panic!("tag 89 domain {d} at k={k}: {e}"));
                }
            }
            for (i, r) in w.p6_pass(order) {
                match p6_code(&r).as_str() {
                    "Ok" | "22" => {}
                    "21" => hits.push((k, i)),
                    other => panic!("k={k} {}: {other}", P6_NAMES[i]),
                }
            }
            let _ = w.open_b_cpi();
            if age > OPEN_BOUND_SLOTS {
                let _ = w.open_b_nocpi();
            }
        }
        hits
    }
}

fn p6_permutations() -> Vec<Vec<usize>> {
    let mut out = vec![];
    for a in 0..4 {
        for b in 0..4 {
            for c in 0..4 {
                for d in 0..4 {
                    let v = vec![a, b, c, d];
                    if (0..4).all(|x| v.contains(&x)) {
                        out.push(v);
                    }
                }
            }
        }
    }
    out
}

/// (1)+(2) At staircase step 9 (slot 10104) the refresh of A is refused EngineLockActive (21) when it runs
/// before any other positioned portfolio, under program logs that show only the plain failure. The
/// state the other refreshes change is the source-backing bucket of the long-side domain: it is still
/// `Fresh` but past its expiry slot, A's realized loss cannot be reserved against it
/// (`prepare_counterparty_backing_add_delta`, engine v16.rs:5217), and a refresh of an account that
/// holds a claim on that domain first commits the expiry transition (v16.rs:14096, called at :20245).
#[test]
fn p6_order_matrix_at_step_9() {
    let mut table = vec![];
    for order in p6_permutations() {
        let (mut w, _) = p6_stair_to(0, 9);
        let now = w.env.slot();
        w.env.keeper_crank_until(now);
        assert_eq!(now, 10104);
        let before = (w.p6_bucket(0), w.p6_bucket(1));
        let res = w.p6_pass(&order);
        let codes: Vec<String> = res.iter().map(|(i, r)| format!("{}={}", P6_NAMES[*i], p6_code(r))).collect();
        println!("P6 order {order:?} {} -> {codes:?}; buckets before {before:?}; after {:?}", order.iter().map(|i| P6_NAMES[*i]).collect::<Vec<_>>().join(","), (w.p6_bucket(0), w.p6_bucket(1)));
        table.push((order, res.iter().map(|(i, r)| (*i, p6_code(r))).collect::<Vec<_>>(), before));
    }
    // Before any refresh the long-side bucket is Fresh and lapsed (expiry <= now).
    for (_, _, before) in &table {
        assert_eq!(before.0 .0, "Fresh");
        assert!(before.0 .1 <= 10104, "expiry {} must be <= the slot 10104", before.0 .1);
    }
    // The rule, for all 24 orders: a LOSER (A, fb) is refused 21 exactly when it runs before BOTH
    // claim-holders (Bshort, LP); a claim-holder is never refused.
    for (order, res, _) in &table {
        let pos = |x: usize| order.iter().position(|&i| i == x).unwrap();
        let first_holder = pos(1).min(pos(3));
        for (i, c) in res {
            let expect_21 = (*i == 0 || *i == 2) && pos(*i) < first_holder;
            assert_eq!(c == "21", expect_21, "order {order:?}: {} answered {c}", P6_NAMES[*i]);
            assert!(c == "21" || c == "Ok" || c == "22", "order {order:?}: {} answered {c}", P6_NAMES[*i]);
        }
    }
    let refused = table.iter().filter(|(_, res, _)| res.iter().any(|(_, c)| c == "21")).count();
    println!("P6 step 9: {refused} of 24 orders contain a 21");
    assert_eq!(refused, 12, "the 12 orders that start with a claim-holder are never refused");
}

/// A claim-holder's refresh at the lapse only commits the expiry transition (engine v16.rs:20231, returns
/// `SourceBackingExpired` before valuation): Ok, but its own certificate is NOT renewed; a second crank is.
#[test]
fn p6_claim_holder_refresh_at_the_lapse_only_expires_the_bucket() {
    let (mut w, _) = p6_stair_to(0, 9);
    let now = w.env.slot();
    w.env.keeper_crank_until(now);
    let lp = w.lp.account;
    let lp_before = w.env.snapshot(&[lp]);
    assert_eq!(w.p6_lapsed_domains(), vec![0]);
    assert_eq!(p6_code(&w.p6_pass(&[3])[0].1), "Ok");
    assert_eq!(w.p6_bucket(0).0, "Expired", "the LP refresh expired the lapsed bucket");
    assert_eq!(w.env.snapshot(&[lp]), lp_before, "...and wrote nothing to the LP portfolio (cert not renewed)");
    let second = p6_code(&w.p6_pass(&[3])[0].1);
    println!("P6 second LP crank: {second}; LP bytes changed: {}", w.env.snapshot(&[lp]) != lp_before);
    assert!(second == "Ok" && w.env.snapshot(&[lp]) != lp_before, "the second crank renews the LP certificate");
}

/// A's own trade at the lapse with nothing refreshed is refused EngineStale (19, A's certificate is old),
/// not 21; the refresh that would fix that is the one refused 21 (A first, lapsed bucket).
#[test]
fn p6_user_trade_of_a_at_the_lapse() {
    let (mut w, _) = p6_stair_to(0, 9);
    let now = w.env.slot();
    w.env.keeper_crank_until(now);
    let r = w.a_cpi(-Q);
    match &r {
        Err(e) => assert!(e.contains("InstructionError(2, Custom(19))"), "expected EngineStale 19: {}", e.chars().take(200).collect::<String>()),
        Ok(_) => panic!("A's reduce filled with nothing refreshed"),
    }
    assert_eq!(p6_code(&w.p6_pass(&[0])[0].1), "21");
}

/// (3) A alone cannot clear the lapse: time passing does not either; tag 89 (permissionless, names only
/// the market) does, and afterwards A refreshes first with Ok and reopens a fresh bucket.
#[test]
fn p6_lapsed_bucket_blocks_a_until_someone_expires_it() {
    let (mut w, _) = p6_stair_to(0, 9);
    let now = w.env.slot();
    w.env.keeper_crank_until(now);
    let lapsed = w.p6_lapsed_domains();
    println!("P6 lapsed domains at slot {now}: {lapsed:?}; buckets {:?} {:?}", w.p6_bucket(0), w.p6_bucket(1));
    assert_eq!(lapsed, vec![0], "exactly the long-side bucket is Fresh past its expiry");
    let logs_state_before = w.env.snapshot(&[w.a, w.env.market]);
    for _ in 0..3 {
        assert_eq!(p6_code(&w.p6_pass(&[0])[0].1), "21", "A alone stays refused");
    }
    assert_eq!(w.env.snapshot(&[w.a, w.env.market]), logs_state_before, "refusals are atomic: no state change");
    // 50 more slots (keeper cranks the asset to the clock): the bucket is still lapsed, A still refused.
    let later = now + 50;
    w.env.warp(later);
    w.env.keeper_crank_until(later);
    assert_eq!(w.p6_lapsed_domains(), vec![0]);
    assert_eq!(p6_code(&w.p6_pass(&[0])[0].1), "21", "50 slots later A is still refused");
    // Tag 89, no signer, only the market account.
    w.p6_expire_bucket(0).expect("tag 89 on the lapsed bucket");
    assert_eq!(w.p6_bucket(0).0, "Expired");
    assert_eq!(w.p6_lapsed_domains(), Vec::<usize>::new());
    assert_eq!(p6_code(&w.p6_pass(&[0])[0].1), "Ok", "A first now succeeds");
    let (st, exp, _) = w.p6_bucket(0);
    println!("P6 after A: bucket 0 = {st} expiry {exp} (now {later})");
    assert_eq!(st, "Fresh");
    assert!(exp > later, "A's loss opened a new bucket with a future expiry");
}

/// (3) Keeper rules over the whole 66-step staircase (7 lapses): the plain order A,Bshort,fb,LP is refused at
/// every lapse; any order that refreshes a claim-holder (LP or Bshort) before A never is; and
/// "tag 89 for every lapsed bucket, then A first" never is.
#[test]
fn p6_fixed_keeper_orders_over_the_whole_staircase() {
    const A: usize = 0;
    const BS: usize = 1;
    const FB: usize = 2;
    const LP: usize = 3;
    let plain = World::p6_walk(0, &[A, BS, FB, LP], false);
    println!("P6 walk A,Bshort,fb,LP: {plain:?}");
    assert!(!plain.is_empty() && plain.iter().all(|&(_, i)| i == A), "only A is ever refused: {plain:?}");
    assert_eq!(plain.iter().map(|x| x.0).collect::<Vec<_>>(), vec![9, 18, 27, 36, 45, 54, 63]);
    // A claim-holder (LP or Bshort) refreshed before every loser: no refusal at any of the 7 lapses.
    for order in [[LP, FB, BS, A], [BS, A, FB, LP], [LP, A, BS, FB]] {
        let hits = World::p6_walk(0, &order, false);
        println!("P6 walk {order:?}: {hits:?}");
        assert!(hits.is_empty(), "order {order:?}: {hits:?}");
    }
    // fb (the other loser) first: fb is the one refused, at every lapse.
    let fb_first = World::p6_walk(0, &[FB, BS, A, LP], false);
    println!("P6 walk [FB, BS, A, LP]: {fb_first:?}");
    assert_eq!(fb_first, vec![(9, FB), (18, FB), (27, FB), (36, FB), (45, FB), (54, FB), (63, FB)]);
    let t89 = World::p6_walk(0, &[A, BS, FB, LP], true);
    println!("P6 walk tag89-first then A,Bshort,fb,LP: {t89:?}");
    assert!(t89.is_empty(), "tag 89 first, then A first: no refusal at any step: {t89:?}");
}

/// One HELD push after a fresh push does not extend the open window: the open still fills at age
/// 150 from the fresh push and is refused at 151, although the HELD push was 100 slots later. Control:
/// the same push UNHELD extends it (age 151 from the first push fills).
#[test]
fn j1_d8_one_held_push_does_not_extend_the_open_window() {
    let mut w = world(0);
    let s0 = w.start_slot;
    w.env.warp(s0);
    w.env.push_auth_mark(PRICE).expect("fresh push");
    w.env.warp(s0 + 100);
    w.env.keeper_push(PRICE * 70 / 100, true).expect("HELD push 100 slots later");
    assert_eq!(w.env.last_good_oracle_slot(), s0);
    assert_eq!(w.env.mark_ewma(), (PRICE * 70 / 100, s0 + 100));
    w.env.warp(s0 + OPEN_BOUND_SLOTS);
    w.refresh();
    w.open_b_cpi().unwrap_or_else(|e| panic!("age 150 from the fresh push must fill: {e}"));
    assert_eq!(w.env.pos(w.fb), Q);
    w.env.warp(s0 + OPEN_BOUND_SLOTS + 1);
    w.refresh();
    let r = w.open_b_cpi();
    expect_refused(&r, "age 151 from the fresh push, 51 after a HELD push");
    let r = w.open_b_nocpi();
    expect_refused(&r, "age 151 (NoCpi)");
    assert_eq!(w.env.pos(w.fb), Q);

    // Control: flag byte 0 (and the 35-byte form) is an ordinary push: it extends the window.
    let mut w = world(0);
    let s0 = w.start_slot;
    w.env.warp(s0);
    w.env.push_auth_mark(PRICE).expect("fresh push");
    w.env.warp(s0 + 100);
    let admin = w.env.admin.insecure_clone();
    w.env
        .keeper_push_with(|env| env.push_auth_mark_flag_as(PRICE * 70 / 100, 0, &admin))
        .expect("flag 0 push");
    assert_eq!(w.env.last_good_oracle_slot(), s0 + 100, "flag 0 advances the slot like the 35-byte form");
    assert_eq!(w.env.cfg_last_good_oracle_slot(), s0 + 100);
    w.env.warp(s0 + OPEN_BOUND_SLOTS + 1);
    w.refresh();
    w.open_b_cpi().unwrap_or_else(|e| panic!("control: an unheld push re-arms opens: {e}"));
}

/// Only the oracle authority can send a HELD push: another signer is refused and nothing moves.
/// A flag byte other than 0/1 is refused for the authority too.
#[test]
fn j1_d8_held_push_only_by_the_oracle_authority_and_flag_is_0_or_1() {
    let mut w = world(0);
    let s0 = w.start_slot;
    w.env.warp(s0);
    w.env.push_auth_mark(PRICE).expect("fresh push");
    w.env.warp(s0 + 10);
    let before = w.env.snapshot(&[w.env.market]);
    let (mark0, seq0) = (w.env.mark_ewma(), w.env.oracle_seq());
    let mallory = Keypair::new();
    w.env.svm.airdrop(&mallory.pubkey(), 1_000_000_000).unwrap();
    let r = w.env.push_auth_mark_flag_as(PRICE / 2, 1, &mallory);
    println!("non-authority HELD push: {r:?}");
    let e = r.expect_err("a non-authority HELD push must be refused");
    assert!(e.contains("InstructionError(2,"), "refused by the wrapper: {e}");
    let r = w.env.push_auth_mark_flag_as(PRICE / 2, 0, &mallory);
    assert!(r.is_err(), "a non-authority flag-0 push is refused too: {r:?}");
    assert_eq!(w.env.snapshot(&[w.env.market]), before, "refused pushes changed nothing");
    assert_eq!((w.env.mark_ewma(), w.env.oracle_seq()), (mark0, seq0));
    let admin = w.env.admin.insecure_clone();
    for bad in [2u8, 0xff] {
        let r = w.env.push_auth_mark_flag_as(PRICE / 2, bad, &admin);
        println!("authority flag {bad}: {r:?}");
        let e = r.expect_err("flag byte other than 0/1 must be refused");
        assert!(e.contains("InvalidInstructionData"), "flag {bad}: {e}");
    }
    assert_eq!(w.env.snapshot(&[w.env.market]), before);
}

/// The old forms are unchanged: the 35-byte and 44-byte encodings are byte-for-byte the pre-D8
/// layout and decode to the old variants; 36 / 45 bytes decode to the flagged variant; any other
/// length or flag value is refused.
#[test]
fn j1_d8_old_forms_unchanged_and_flag_decode() {
    let old35 = ProgInstruction::PushAuthMark {
        asset_index: 0x0102,
        market_id: 3,
        now_slot: 4,
        mark_e6: 5,
        observation_sequence: 6,
    };
    let mut want35 = vec![63u8, 0x02, 0x01];
    for v in [3u64, 4, 5, 6] {
        want35.extend_from_slice(&v.to_le_bytes());
    }
    assert_eq!(old35.encode(), want35, "35-byte form is the pre-D8 layout");
    assert_eq!(ProgInstruction::decode(&want35).unwrap(), old35);
    let old44 = ProgInstruction::PushAuthMarkDepth {
        asset_index: 0x0102,
        market_id: 3,
        now_slot: 4,
        mark_e6: 5,
        observation_sequence: 6,
        depth_mode: 1,
        depth_e6: 7,
    };
    let mut want44 = want35.clone();
    want44.push(1);
    want44.extend_from_slice(&7u64.to_le_bytes());
    assert_eq!(old44.encode(), want44, "44-byte form is the pre-D8 layout");
    assert_eq!(ProgInstruction::decode(&want44).unwrap(), old44);
    for (flag, held) in [(0u8, false), (1u8, true)] {
        let mut b36 = want35.clone();
        b36.push(flag);
        let ix = ProgInstruction::decode(&b36).unwrap();
        assert_eq!(
            ix,
            ProgInstruction::PushAuthMarkFlagged {
                asset_index: 0x0102,
                market_id: 3,
                now_slot: 4,
                mark_e6: 5,
                observation_sequence: 6,
                depth: None,
                held,
            }
        );
        assert_eq!(ix.encode(), b36, "36-byte round trip");
        let mut b45 = want44.clone();
        b45.push(flag);
        let ix = ProgInstruction::decode(&b45).unwrap();
        assert_eq!(
            ix,
            ProgInstruction::PushAuthMarkFlagged {
                asset_index: 0x0102,
                market_id: 3,
                now_slot: 4,
                mark_e6: 5,
                observation_sequence: 6,
                depth: Some((1, 7)),
                held,
            }
        );
        assert_eq!(ix.encode(), b45, "45-byte round trip");
    }
    // Every flag value other than 0 / 1 (exhaustive).
    for bad in 2u8..=255 {
        let mut b = want35.clone();
        b.push(bad);
        assert!(ProgInstruction::decode(&b).is_err(), "36 B flag {bad} refused");
        let mut b = want44.clone();
        b.push(bad);
        assert!(ProgInstruction::decode(&b).is_err(), "45 B flag {bad} refused");
    }
    for len in [37usize, 43, 46, 47] {
        let mut b = want44.clone();
        b.push(1);
        b.push(0);
        b.resize(len, 0);
        assert!(ProgInstruction::decode(&b).is_err(), "{len} bytes refused");
    }
}

/// Liquidation runs during a HELD run: the mark climbs by HELD pushes only (the open bound is long
/// past), the crank liquidates the short at the HELD mark, the healthy long is untouched, and opens
/// stay refused.
#[test]
fn j1_d8_liquidation_runs_during_a_held_run() {
    let mut w = world(0);
    assert_eq!(w.env.pos(w.b_short), -10 * Q);
    let s0 = w.start_slot;
    w.env.warp(s0);
    w.env.push_auth_mark(PRICE).expect("last unheld push");
    let unheld = w.env.last_good_oracle_slot();
    // HELD edges climbing 1x -> 151x, one every 11 slots (each a NEW edge), well past the bound. The
    // top edges make B bankrupt: S1(a) refuses a solvent liquidation at unit A with no bound vault LP.
    let mut s = s0;
    for k in 1..=75u64 {
        s += 11;
        w.env.warp(s);
        w.env.keeper_push(PRICE * (1 + 2 * k), true).expect("HELD edge");
    }
    assert_eq!(w.env.last_good_oracle_slot(), unheld);
    assert!(w.env.slot() - unheld > OPEN_BOUND_SLOTS);
    let r = w.open_b_cpi();
    expect_refused(&r, "HELD run: open");
    let b = w.b_short;
    let mut cranks = 0u32;
    while w.env.asset_slot_last() < w.env.slot() || w.env.pos(b) != 0 {
        cranks += 1;
        assert!(cranks < 3_000, "liquidation did not finish: pos(B) = {}", w.env.pos(b));
        match w.env.crank_hybrid_portfolio(b, None) {
            Ok(_) => {}
            Err(e) => {
                assert!(!e.contains(ERR_STALE_OPEN), "liquidation answered 140: {e}");
                assert!(e.contains("Custom(22)"), "crank of the unhealthy short during a HELD run failed: {e}");
                break;
            }
        }
    }
    println!("D8 liquidation during a HELD run: {cranks} cranks, pos(B) = {}", w.env.pos(b));
    assert!(w.env.pos(b) > -10 * Q && w.env.pos(b) <= 0, "B was liquidated down: {}", w.env.pos(b));
    assert_eq!(w.env.pos(w.a), 5 * Q, "NEGATIVE CONTROL: the healthy long is untouched");
    assert_eq!(w.env.last_good_oracle_slot(), unheld, "still held");
    let r = w.open_b_cpi();
    expect_refused(&r, "after the liquidation: open");
}
