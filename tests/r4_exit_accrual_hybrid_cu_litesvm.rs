//! R4 wrapper pins for the held-asset accrual before a Recovery-leg exit (tag 130 / tag 43), on the
//! real wrapper .so in LiteSVM.
//! * Hybrid other asset: before soft-stale it accrues only when the caller appends the oracle
//!   account (its key = the profile's first leg feed) as accounts[3]; without it, it is skipped and
//!   the exit still succeeds.
//! * Worst-case CU: 4 held assets (the wrapper's cap, WRAPPER_MAX_PORTFOLIO_ASSETS; the engine
//!   allows 16), one in Recovery, the other 3 each four capped slots behind. The Hybrid tests also
//!   print the exit CU with and without the Hybrid oracle parse (one Hybrid other asset).
//! * Worst case with pending B on the 3 other legs, with and without lapsed backing buckets (RC23-4).
//! Helpers are a trimmed copy of `tests/r2_tag130_cross_margin_litesvm.rs` (Env) and
//! `tests/job1_held_mark_open.rs` (Hybrid / Pyth fixture).
#![allow(dead_code)]
use litesvm::LiteSVM;
use percolator::{AssetLifecycleV16, POS_SCALE};
use percolator_prog::{
    ix::{CrankObservationHint, Instruction as ProgInstruction},
    oracle_v16,
    processor::{ASSET_ACTION_ACTIVATE, ASSET_ACTION_SHUTDOWN},
    state,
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

const PRICE: u64 = 1_000_000;
const Q: i128 = POS_SCALE as i128;
const RA: u16 = 1; // the asset that goes to Recovery
const STALE_SLOTS: u64 = 9_000;
const FORCE_CLOSE_DELAY: u64 = 5;
const USDC: u128 = 1_000_000;
const HYBRID_FEED: [u8; 32] = [0x83; 32];
const HYBRID_SOFT_STALE_SLOTS: u64 = 10;
const HYBRID_MAX_STALENESS_SECS: u64 = 60;
const TS0: i64 = 1_700_000_000;

fn wrapper_path() -> PathBuf {
    if let Some(p) = std::env::var_os("P1_WRAPPER_SO") {
        return PathBuf::from(p);
    }
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.push("target/deploy/percolator_prog.so");
    assert!(
        p.exists(),
        "wrapper BPF not found at {p:?}; cargo build-sbf --features devnet"
    );
    p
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
        let candidate = registry
            .expect("registry entry")
            .path()
            .join("litesvm-0.1.0/src/spl/programs/spl_token-3.5.0.so");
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
        &[
            vault_authority.as_ref(),
            spl_token::ID.as_ref(),
            mint.as_ref(),
        ],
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

fn code(r: &Result<u64, String>) -> String {
    match r {
        Ok(_) => "Ok".into(),
        Err(e) => e
            .split("err: ")
            .nth(1)
            .unwrap_or(e)
            .chars()
            .take(120)
            .collect(),
    }
}

struct Env {
    svm: LiteSVM,
    program_id: Pubkey,
    payer: Keypair,
    admin: Keypair,
    market: Pubkey,
    mint: Pubkey,
    vault: Pubkey,
    n_assets: u16,
    portfolio_len: usize,
}

impl Env {
    /// `n_assets` market slots. `hybrid0`: asset 0 is a one-leg Hybrid (Pyth) asset instead of
    /// AUTH_MARK. Every other asset is AUTH_MARK.
    fn new(n_assets: u16, max_held: u16, hybrid0: bool, margin_bps: u64, move_bps: u64) -> Self {
        let mut svm = LiteSVM::new();
        let program_id = percolator_prog::id();
        svm.add_program(
            program_id,
            &std::fs::read(wrapper_path()).expect("wrapper BPF"),
        );
        svm.add_program(
            spl_token::ID,
            &std::fs::read(spl_token_program_path()).expect("token BPF"),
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
                vec![0u8; state::market_account_len_for_capacity(n_assets as usize).unwrap()],
                program_id,
            ),
        )
        .unwrap();
        let mut env = Self {
            svm,
            program_id,
            payer,
            admin: admin.insecure_clone(),
            market,
            mint,
            vault,
            n_assets,
            portfolio_len: state::portfolio_account_len_for_market_slots(n_assets as usize)
                .unwrap(),
        };
        env.set_clock(1);
        env.send(
            ProgInstruction::InitMarket {
                max_portfolio_assets: max_held,
                h_min: 0,
                h_max: 10,
                initial_price: PRICE,
                min_nonzero_mm_req: 1,
                min_nonzero_im_req: 2,
                maintenance_margin_bps: margin_bps,
                initial_margin_bps: margin_bps,
                max_trading_fee_bps: 10_000,
                trade_fee_base_bps: 0,
                liquidation_fee_bps: 0,
                liquidation_fee_cap: 0,
                min_liquidation_abs: 0,
                max_price_move_bps_per_slot: move_bps,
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
        // Slots >= max_portfolio_assets stay Disabled (activating them fails: InvalidAccountData).
        for a in 0..max_held {
            if env.lifecycle(a) != AssetLifecycleV16::Active {
                eprintln!("[r4] activating asset {a} (was {:?})", env.lifecycle(a));
                env.activate(a);
            }
        }
        env.configure_resolve()
            .expect("configure permissionless resolve");
        if hybrid0 {
            env.configure_hybrid(0).expect("configure hybrid asset 0");
        }
        for a in (hybrid0 as u16)..max_held {
            env.configure_auth_mark(a)
                .unwrap_or_else(|e| panic!("auth mark asset {a}: {e}"));
        }
        env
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
            .map(|m| m.compute_units_consumed)
            .map_err(|e| format!("{e:?}"))
    }

    fn slot(&self) -> u64 {
        self.svm.get_sysvar::<Clock>().slot
    }

    fn unix_ts(&self) -> i64 {
        self.svm.get_sysvar::<Clock>().unix_timestamp
    }

    /// The clock moves 1 s per slot (Pyth publish times).
    fn set_clock(&mut self, slot: u64) {
        let mut c = self.svm.get_sysvar::<Clock>();
        c.slot = slot;
        c.unix_timestamp = TS0 + slot as i64;
        self.svm.set_sysvar::<Clock>(&c);
    }

    fn warp(&mut self, by: u64) {
        let s = self.slot() + by;
        self.set_clock(s);
    }

    fn mdata(&self) -> Vec<u8> {
        self.svm.get_account(&self.market).unwrap().data
    }

    fn lifecycle(&self, asset: u16) -> AssetLifecycleV16 {
        state::read_market(&self.mdata()).unwrap().1.assets[asset as usize].lifecycle
    }

    fn mark_of(&self, asset: u16) -> u64 {
        state::read_market(&self.mdata()).unwrap().1.assets[asset as usize].effective_price
    }

    fn activate(&mut self, asset_index: u16) {
        let (_, market_id) = state::read_asset_lifecycle_generation_preflight(
            &self.mdata(),
            asset_index as usize,
            true,
        )
        .unwrap();
        let admin = self.admin.insecure_clone();
        let now_slot = self.slot();
        let m = self.market;
        self.send(
            ProgInstruction::UpdateAssetLifecycle {
                market_id,
                action: ASSET_ACTION_ACTIVATE,
                asset_index,
                authority_epoch: 0,
                now_slot,
                initial_price: PRICE,
                max_init_fee: u128::MAX,
                insurance_authority: admin.pubkey().to_bytes(),
                insurance_operator: admin.pubkey().to_bytes(),
                backing_bucket_authority: admin.pubkey().to_bytes(),
                oracle_authority: admin.pubkey().to_bytes(),
            },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(m, false),
            ],
            &[&admin],
        )
        .expect("activate asset");
    }

    /// Admin SHUTDOWN of asset `RA`.
    fn shutdown(&mut self) -> Result<u64, String> {
        let data = self.mdata();
        let (market_id, _) =
            state::read_asset_lifecycle_generation_preflight(&data, RA as usize, false).unwrap();
        let authority_epoch = state::read_asset_control_sequences(&data, 0)
            .unwrap()
            .authority_epoch;
        let admin = self.admin.insecure_clone();
        let now_slot = self.slot();
        let m = self.market;
        self.send(
            ProgInstruction::UpdateAssetLifecycle {
                market_id,
                action: ASSET_ACTION_SHUTDOWN,
                asset_index: RA,
                authority_epoch,
                now_slot,
                initial_price: 0,
                max_init_fee: u128::MAX,
                insurance_authority: admin.pubkey().to_bytes(),
                insurance_operator: admin.pubkey().to_bytes(),
                backing_bucket_authority: admin.pubkey().to_bytes(),
                oracle_authority: admin.pubkey().to_bytes(),
            },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(m, false),
            ],
            &[&admin],
        )
    }

    fn configure_resolve(&mut self) -> Result<u64, String> {
        let data = self.mdata();
        let asset_generation_frontier = state::read_asset_generation_frontier(&data).unwrap();
        let policy_sequence = state::read_asset_control_sequences(&data, 0)
            .unwrap()
            .permissionless_resolve
            + 1;
        let admin = self.admin.insecure_clone();
        let m = self.market;
        self.send(
            ProgInstruction::ConfigurePermissionlessResolve {
                asset_generation_frontier,
                stale_slots: STALE_SLOTS,
                force_close_delay_slots: FORCE_CLOSE_DELAY,
                policy_sequence,
            },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(m, false),
            ],
            &[&admin],
        )
    }

    fn market_id(&self, asset: u16) -> u64 {
        state::read_market_trade_preflight(&self.mdata(), asset as usize)
            .unwrap()
            .3
    }

    fn oracle_seq(&self, asset: u16) -> u64 {
        state::read_asset_control_sequences(&self.mdata(), asset as usize)
            .unwrap()
            .oracle_observation
    }

    fn configure_auth_mark(&mut self, asset: u16) -> Result<u64, String> {
        let (now_slot, observation_sequence, market_id) = (
            self.slot(),
            self.oracle_seq(asset) + 1,
            self.market_id(asset),
        );
        let (admin, m) = (self.admin.insecure_clone(), self.market);
        self.send(
            ProgInstruction::ConfigureAuthMark {
                asset_index: asset,
                market_id,
                now_slot,
                initial_mark_e6: PRICE,
                observation_sequence,
            },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(m, false),
            ],
            &[&admin],
        )
    }

    fn push(&mut self, asset: u16, mark_e6: u64) -> Result<u64, String> {
        let (now_slot, observation_sequence, market_id) = (
            self.slot(),
            self.oracle_seq(asset) + 1,
            self.market_id(asset),
        );
        let (admin, m) = (self.admin.insecure_clone(), self.market);
        self.send(
            ProgInstruction::PushAuthMark {
                asset_index: asset,
                market_id,
                now_slot,
                mark_e6,
                observation_sequence,
            },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(m, false),
            ],
            &[&admin],
        )
    }

    /// The Pyth price-update account of the Hybrid leg at the address EQUAL TO the leg's feed id:
    /// the exit's accrual finds the oracle window by `account key == profile.oracle_leg_feeds[0]`.
    fn feed_key() -> Pubkey {
        Pubkey::new_from_array(HYBRID_FEED)
    }

    fn set_pyth(&mut self, price_e6: u64, publish_time: i64) -> Pubkey {
        let mut data = vec![0u8; 134];
        data[0..8].copy_from_slice(&[0x22, 0xf1, 0x23, 0x63, 0x9d, 0x7e, 0xf4, 0xcd]);
        data[40] = 1;
        data[41..73].copy_from_slice(&HYBRID_FEED);
        data[73..81].copy_from_slice(&(price_e6 as i64).to_le_bytes());
        data[81..89].copy_from_slice(&1u64.to_le_bytes());
        data[89..93].copy_from_slice(&(-6i32).to_le_bytes());
        data[93..101].copy_from_slice(&publish_time.to_le_bytes());
        let key = Self::feed_key();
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

    fn configure_hybrid(&mut self, asset: u16) -> Result<u64, String> {
        let (now_slot, now_unix_ts) = (self.slot(), self.unix_ts());
        let leg = self.set_pyth(PRICE, now_unix_ts);
        let (observation_sequence, market_id) = (self.oracle_seq(asset) + 1, self.market_id(asset));
        let (admin, m) = (self.admin.insecure_clone(), self.market);
        self.send(
            ProgInstruction::ConfigureHybridOracle {
                market_id,
                asset_index: asset,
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

    /// Hybrid keeper: publish `price` now and crank asset 0 with it through portfolio `p`.
    fn crank_hybrid(&mut self, p: Pubkey, price: u64) -> Result<u64, String> {
        let ts = self.unix_ts();
        let leg = self.set_pyth(price, ts);
        let now_slot = self.slot();
        let (payer, m) = (self.payer.pubkey(), self.market);
        self.send(
            ProgInstruction::PermissionlessCrank {
                now_slot,
                observations: vec![CrankObservationHint {
                    asset_index: 0,
                    oracle_accounts: 1,
                }],
            },
            vec![
                AccountMeta::new(payer, true),
                AccountMeta::new(m, false),
                AccountMeta::new(p, false),
                AccountMeta::new_readonly(leg, false),
            ],
            &[],
        )
    }

    fn identity(&self, portfolio: Pubkey) -> (u64, u64, u64) {
        let data = self.svm.get_account(&portfolio).unwrap().data;
        (
            state::read_portfolio_id(&data).unwrap(),
            state::read_portfolio_matcher_sequence(&data).unwrap(),
            state::read_portfolio_position_epoch(&data).unwrap(),
        )
    }

    fn portfolio(&mut self, owner: &Keypair, deposit: u128) -> Pubkey {
        let kp = Keypair::new();
        let portfolio = kp.pubkey();
        self.svm.airdrop(&owner.pubkey(), 1_000_000_000).unwrap();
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
        let m = self.market;
        self.send(
            ProgInstruction::InitPortfolio,
            vec![
                AccountMeta::new(owner.pubkey(), true),
                AccountMeta::new(m, false),
                AccountMeta::new(portfolio, true),
            ],
            &[owner, &kp],
        )
        .expect("init portfolio");
        let source = Pubkey::new_unique();
        self.svm
            .set_account(
                source,
                Account {
                    lamports: 1_000_000_000,
                    data: make_token_data(self.mint, owner.pubkey(), deposit as u64),
                    owner: spl_token::ID,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        let (portfolio_id, expected_sequence, _) = self.identity(portfolio);
        let vault = self.vault;
        self.send(
            ProgInstruction::Deposit {
                portfolio_id,
                expected_sequence,
                amount: deposit,
            },
            vec![
                AccountMeta::new(owner.pubkey(), true),
                AccountMeta::new(m, false),
                AccountMeta::new(portfolio, false),
                AccountMeta::new(source, false),
                AccountMeta::new(vault, false),
                AccountMeta::new_readonly(spl_token::ID, false),
            ],
            &[owner],
        )
        .expect("deposit");
        portfolio
    }

    fn trade(
        &mut self,
        la: (&Keypair, Pubkey),
        sb: (&Keypair, Pubkey),
        size_q: i128,
        asset: u16,
        exec_price: u64,
    ) -> Result<u64, String> {
        let (a_id, _, a_ep) = self.identity(la.1);
        let (b_id, _, b_ep) = self.identity(sb.1);
        let market_id = self.market_id(asset);
        let m = self.market;
        self.send(
            ProgInstruction::TradeNoCpi {
                account_a_portfolio_id: a_id,
                account_a_position_epoch: a_ep,
                account_b_portfolio_id: b_id,
                account_b_position_epoch: b_ep,
                market_id,
                asset_index: asset,
                size_q,
                exec_price,
                fee_bps: 0,
                backing_fee_cap_bps: 10_000,
            },
            vec![
                AccountMeta::new(la.0.pubkey(), true),
                AccountMeta::new(sb.0.pubkey(), true),
                AccountMeta::new(m, false),
                AccountMeta::new(la.1, false),
                AccountMeta::new(sb.1, false),
            ],
            &[la.0, sb.0],
        )
    }

    /// Tag 43, signed by the owner; `trailing` = oracle accounts appended as accounts[3..].
    fn forfeit(
        &mut self,
        signer: &Keypair,
        portfolio: Pubkey,
        trailing: &[Pubkey],
    ) -> Result<u64, String> {
        let (pid, _, pep) = self.identity(portfolio);
        let m = self.market;
        let mut metas = vec![
            AccountMeta::new(signer.pubkey(), true),
            AccountMeta::new(m, false),
            AccountMeta::new(portfolio, false),
        ];
        metas.extend(
            trailing
                .iter()
                .map(|k| AccountMeta::new_readonly(*k, false)),
        );
        self.send(
            ProgInstruction::ForfeitRecoveryLeg {
                portfolio_id: pid,
                position_epoch: pep,
                asset_index: RA,
                b_loss_atom_budget: 1_000_000_000_000,
            },
            metas,
            &[signer],
        )
    }

    /// Tag 130, permissionless; `trailing` = oracle accounts appended as accounts[3..].
    fn tag130(&mut self, p: Pubkey, trailing: &[Pubkey]) -> Result<u64, String> {
        let cranker = Keypair::new();
        let now_slot = self.slot();
        let m = self.market;
        let mut metas = vec![
            AccountMeta::new(cranker.pubkey(), true),
            AccountMeta::new(m, false),
            AccountMeta::new(p, false),
        ];
        metas.extend(
            trailing
                .iter()
                .map(|k| AccountMeta::new_readonly(*k, false)),
        );
        self.send(
            ProgInstruction::CloseRecoveryLegAtMark {
                asset_index: RA,
                now_slot,
            },
            metas,
            &[&cranker],
        )
    }

    /// Tag 5, permissionless (fee payer only), no oracle accounts (AUTH_MARK assets).
    fn crank(&mut self, portfolio: Pubkey, hint: u16) -> Result<u64, String> {
        let now_slot = self.slot();
        let (payer, m) = (self.payer.pubkey(), self.market);
        self.send(
            ProgInstruction::PermissionlessCrank {
                now_slot,
                observations: vec![CrankObservationHint {
                    asset_index: hint,
                    oracle_accounts: 0,
                }],
            },
            vec![
                AccountMeta::new(payer, true),
                AccountMeta::new(m, false),
                AccountMeta::new(portfolio, false),
            ],
            &[],
        )
    }

    /// (engine `slot_last`, engine staged `raw_oracle_target_price`) of `asset`.
    fn accrual_of(&self, asset: u16) -> (u64, u64) {
        let a = state::read_market(&self.mdata()).unwrap().1.assets[asset as usize];
        (a.slot_last, a.raw_oracle_target_price)
    }

    /// INV-045 setup: crank `asset` through `p` until its accrual reaches the clock (bounded; each
    /// crank call accrues at most `max_accrual_dt_slots` = 1).
    fn crank_to_clock(&mut self, p: Pubkey, asset: u16) {
        for _ in 0..8 {
            if self.accrual_of(asset).0 >= self.slot() {
                return;
            }
            let r = self.crank(p, asset);
            assert!(
                r.is_ok() || code(&r).contains("Custom(22)"),
                "crank_to_clock {p} asset {asset}: {}",
                code(&r)
            );
        }
        assert!(
            self.accrual_of(asset).0 >= self.slot(),
            "asset {asset} not at the clock: {:?} vs slot {}",
            self.accrual_of(asset),
            self.slot()
        );
    }

    fn has_leg_on(&self, p: Pubkey, asset: u16) -> bool {
        state::read_portfolio(&self.svm.get_account(&p).unwrap().data)
            .unwrap()
            .legs
            .iter()
            .any(|l| l.active && l.asset_index == asset as u32 && l.basis_pos_q != 0)
    }
}

// ---------------------------------------------------------------------------------------------
// Test 1: Hybrid other asset, trailing oracle account.
// ---------------------------------------------------------------------------------------------

/// Asset 0 = Hybrid (price held at PRICE by a keeper crank each slot through S0), asset 1 = AUTH_MARK
/// that goes to Recovery. L is long on both. In the exit's slot the Pyth price of asset 0 is one
/// capped step (5%) higher and nobody cranks asset 0.
fn hybrid_other_asset(owner_forfeit: bool, with_oracle: bool) {
    let mut env = Env::new(2, 2, true, 1_000, 500);
    let (lo, s0o, s1o) = (Keypair::new(), Keypair::new(), Keypair::new());
    let l = env.portfolio(&lo, 1_000 * USDC);
    let s0 = env.portfolio(&s0o, 1_000 * USDC);
    let s1 = env.portfolio(&s1o, 1_000 * USDC);

    // One slot: keeper publishes asset 0 at `p0` and cranks it (through S0), asset 1 is pushed and
    // cranked while it is live. L is never cranked.
    let hstep = |env: &mut Env, p0: u64| {
        env.warp(1);
        env.crank_hybrid(s0, p0)
            .unwrap_or_else(|e| panic!("hybrid keeper crank: {}", code(&Err(e))));
        if env.lifecycle(RA) != AssetLifecycleV16::Recovery {
            env.push(RA, PRICE).expect("push asset 1");
            let r = env.crank(s1, RA);
            assert!(r.is_ok() || code(&r).contains("Custom(22)"), "{}", code(&r));
        }
    };
    hstep(&mut env, PRICE);
    env.trade((&lo, l), (&s0o, s0), 10 * Q, 0, PRICE)
        .unwrap_or_else(|e| panic!("L long asset 0: {}", code(&Err(e))));
    env.trade((&lo, l), (&s1o, s1), 10 * Q, RA, PRICE)
        .unwrap_or_else(|e| panic!("L long asset 1: {}", code(&Err(e))));

    env.shutdown().expect("shutdown asset 1");
    assert_eq!(env.lifecycle(RA), AssetLifecycleV16::Recovery);
    // tag 130's window is max(delay, 10) slots; asset 0 stays fresh (< soft-stale) throughout.
    for _ in 0..12 {
        hstep(&mut env, PRICE);
    }
    assert_eq!(env.mark_of(0), PRICE);

    // The exit's slot: the oracle moves asset 0 up one capped step; nobody cranks it.
    env.warp(1);
    let new_price = PRICE + PRICE / 20;
    let ts = env.unix_ts();
    let leg = env.set_pyth(new_price, ts);
    assert_eq!(
        env.mark_of(0),
        PRICE,
        "publishing alone does not accrue asset 0"
    );
    let trailing: Vec<Pubkey> = if with_oracle { vec![leg] } else { vec![] };
    let r = if owner_forfeit {
        env.forfeit(&lo, l, &trailing)
    } else {
        env.tag130(l, &trailing)
    };
    eprintln!(
        "[r4-hybrid] owner_forfeit={owner_forfeit} with_oracle={with_oracle} exit -> {} mark0 {} (oracle {new_price})",
        code(&r),
        env.mark_of(0)
    );
    let cu = r.expect("the exit clears the dead leg in one call");
    let tag = if owner_forfeit { "tag43" } else { "tag130" };
    println!("[r4-cu] {tag} hybrid_other_asset with_oracle_parse={with_oracle} CU={cu}");
    assert!(!env.has_leg_on(l, RA), "L's asset-1 leg closed");
    assert!(env.has_leg_on(l, 0), "L's asset-0 leg stays open");
    if with_oracle {
        assert_eq!(
            env.mark_of(0),
            new_price,
            "the exit accrued the Hybrid asset from the trailing oracle account"
        );
    } else {
        assert_eq!(
            env.mark_of(0),
            PRICE,
            "without the trailing oracle account the Hybrid asset is skipped"
        );
    }
}

#[test]
fn r4_wrapper_tag130_accrues_hybrid_other_asset_with_trailing_oracle() {
    hybrid_other_asset(false, true);
}

#[test]
fn r4_wrapper_tag43_accrues_hybrid_other_asset_with_trailing_oracle() {
    hybrid_other_asset(true, true);
}

#[test]
fn r4_wrapper_tag130_skips_hybrid_other_asset_without_trailing_oracle() {
    hybrid_other_asset(false, false);
}

#[test]
fn r4_wrapper_tag43_skips_hybrid_other_asset_without_trailing_oracle() {
    hybrid_other_asset(true, false);
}

// ---------------------------------------------------------------------------------------------
// Test 2: worst-case CU at the wrapper's max held assets (4).
// ---------------------------------------------------------------------------------------------

const MAX_HELD: u16 = 4;

fn exit_cu_at_max_held_assets(owner_forfeit: bool) -> u64 {
    // The wrapper's InitMarket caps max_portfolio_assets at WRAPPER_MAX_PORTFOLIO_ASSETS = 4
    // (Custom(14) above that, even though the engine allows V16_MAX_PORTFOLIO_ASSETS_N = 16), so
    // the most legs a portfolio can hold is 4. The market is still sized for 16 slots.
    let n = 16u16;
    let held = MAX_HELD;
    assert_eq!(percolator::V16_MAX_PORTFOLIO_ASSETS_N, 16);
    let mut env = Env::new(n, held, false, 1_000, 500);
    let (lo, so) = (Keypair::new(), Keypair::new());
    let l = env.portfolio(&lo, 1_000 * USDC);
    let s = env.portfolio(&so, 1_000 * USDC);
    env.warp(1);
    for a in 0..held {
        env.trade((&lo, l), (&so, s), Q, a, PRICE)
            .unwrap_or_else(|e| panic!("L long asset {a}: {}", code(&Err(e))));
    }
    for a in 0..held {
        assert!(env.has_leg_on(l, a), "L holds a leg on asset {a}");
    }
    env.shutdown().expect("shutdown asset 1");
    assert_eq!(env.lifecycle(RA), AssetLifecycleV16::Recovery);
    // Window: every live asset is cranked each slot (through S only; L is never cranked).
    for _ in 0..8 {
        env.warp(1);
        for a in 0..held {
            if a == RA {
                continue;
            }
            let r = env.crank(s, a);
            assert!(
                r.is_ok() || code(&r).contains("Custom(22)"),
                "crank asset {a}: {}",
                code(&r)
            );
        }
    }
    // Four slots without a crank; every other asset is pushed four capped (5%) steps away.
    let mut target = PRICE;
    for _ in 0..4 {
        target += target / 20;
    }
    // INV-045 setup: a changed push needs the asset at most one window behind, and a crank more
    // than one window behind holds a changed target back. So each other asset is brought to the
    // clock, pushed, and cranked in the same slot (dt = 0: the target is staged in the engine, the
    // price does not move); then four slots pass with no crank.
    for a in 0..held {
        if a != RA {
            env.crank_to_clock(s, a);
            env.push(a, target)
                .unwrap_or_else(|e| panic!("push asset {a}: {}", code(&Err(e))));
            let r = env.crank(s, a);
            assert!(r.is_ok(), "same-slot staging crank asset {a}: {}", code(&r));
            assert_eq!(
                env.accrual_of(a),
                (env.slot(), target),
                "asset {a} at the clock with the pushed target staged"
            );
            assert_eq!(env.mark_of(a), PRICE, "the staging crank (dt = 0) does not move asset {a}");
        }
    }
    env.warp(4);
    let r = if owner_forfeit {
        env.forfeit(&lo, l, &[])
    } else {
        env.tag130(l, &[])
    };
    let tag = if owner_forfeit { "tag43" } else { "tag130" };
    eprintln!("[r4-cu-debug] {tag} exit -> {}", code(&r));
    let moved = (0..held)
        .filter(|a| *a != RA && env.mark_of(*a) == target)
        .count();
    eprintln!(
        "[r4-cu-debug] {tag} assets accrued to target: {moved} of {}",
        held - 1
    );
    let cu = r.unwrap_or_else(|e| panic!("{tag} exit failed: {}", code(&Err(e))));
    println!("[r4-cu] {tag} max_assets={held} market_slots={n} CU={cu}");
    assert!(!env.has_leg_on(l, RA), "L's asset-1 leg closed");
    assert_eq!(
        moved,
        (held - 1) as usize,
        "every other asset was caught up"
    );
    assert!(cu <= 1_400_000, "{tag} CU {cu} over the 1.4M limit");
    cu
}

#[test]
fn r4_wrapper_exit_cu_at_max_held_assets() {
    exit_cu_at_max_held_assets(false);
    exit_cu_at_max_held_assets(true);
}

// ---------------------------------------------------------------------------------------------
// Test 3 (RC23-4): worst-case CU of the Recovery-leg exits when the 3 OTHER legs carry pending B
// loss (a bankrupt short X_a liquidated on each), optionally with every backing bucket lapsed.
// ---------------------------------------------------------------------------------------------

/// (b_long_num, b_short_num) of `asset`.
fn b_index(env: &Env, asset: u16) -> (u128, u128) {
    let (_, g) = state::read_market(&env.mdata()).unwrap();
    let a = g.assets[asset as usize];
    (a.b_long_num, a.b_short_num)
}

/// `b_snap` of `p`'s active leg on `asset`.
fn leg_b_snap(env: &Env, p: Pubkey, asset: u16) -> u128 {
    state::read_portfolio(&env.svm.get_account(&p).unwrap().data)
        .unwrap()
        .legs
        .iter()
        .find(|l| l.active && l.asset_index == asset as u32 && l.basis_pos_q != 0)
        .unwrap_or_else(|| panic!("no active leg on asset {asset}"))
        .b_snap
}

/// The 4-held-asset market of `exit_cu_at_max_held_assets`, plus, for each asset a != RA, a small
/// under-capitalised short X_a that L is long against. The price of a is walked up until X_a is
/// bankrupt, X_a is liquidated (permissionless crank) and the loss is socialised to the longs
/// through the B index. S is cranked each slot, L never is, so L's three other legs carry pending B.
/// Returns (env, L owner, L, S owner, S).
fn pending_b_market() -> (Env, Keypair, Pubkey, Keypair, Pubkey) {
    let held = MAX_HELD;
    let mut env = Env::new(16, held, false, 1_000, 500);
    let (lo, so) = (Keypair::new(), Keypair::new());
    let l = env.portfolio(&lo, 1_000 * USDC);
    let s = env.portfolio(&so, 1_000 * USDC);
    // 0.15 USDC against a 1 USDC notional short: above IM (10%) at the start, bankrupt after ~3 steps.
    let xs: Vec<(u16, Keypair, Pubkey)> = (0..held)
        .filter(|a| *a != RA)
        .map(|a| {
            let xo = Keypair::new();
            let x = env.portfolio(&xo, 150_000);
            (a, xo, x)
        })
        .collect();
    env.warp(1);
    for a in 0..held {
        env.trade((&lo, l), (&so, s), Q, a, PRICE)
            .unwrap_or_else(|e| panic!("L long asset {a} vs S: {}", code(&Err(e))));
    }
    for (a, xo, x) in &xs {
        env.trade((&lo, l), (xo, *x), Q, *a, PRICE)
            .unwrap_or_else(|e| panic!("L long asset {a} vs X: {}", code(&Err(e))));
    }
    // INV-045 setup: every other asset accrued to the clock (prices unchanged) before the first
    // changed push, so each one-slot push below is at most one window behind.
    for (a, _, _) in &xs {
        env.crank_to_clock(s, *a);
    }
    let before: Vec<(u16, (u128, u128))> =
        xs.iter().map(|(a, _, _)| (*a, b_index(&env, *a))).collect();
    // Walk every other asset up (5% per slot); only S is cranked.
    let mut p = PRICE;
    for _ in 0..8 {
        env.warp(1);
        p += p / 20;
        for (a, _, _) in &xs {
            env.push(*a, p)
                .unwrap_or_else(|e| panic!("push asset {a}: {}", code(&Err(e))));
            let r = env.crank(s, *a);
            assert!(
                r.is_ok() || code(&r).contains("Custom(22)"),
                "crank S asset {a}: {}",
                code(&r)
            );
        }
    }
    // Liquidate each X_a (permissionless crank on X_a), a few calls at most.
    for (a, _, x) in &xs {
        env.warp(1);
        for i in 0..8 {
            if !env.has_leg_on(*x, *a) {
                break;
            }
            let r = env.crank(*x, *a);
            eprintln!("[r4-cu-debug] liquidate X_{a} call {i}: {}", code(&r));
        }
        if env.has_leg_on(*x, *a) {
            let pf = state::read_portfolio(&env.svm.get_account(x).unwrap().data).unwrap();
            eprintln!(
                "[r4-cu-debug] X_{a} mark={} slot={} portfolio={:?}",
                env.mark_of(*a),
                env.slot(),
                pf
            );
        }
        assert!(!env.has_leg_on(*x, *a), "X_{a} liquidated");
    }
    for (a, (bl0, bs0)) in &before {
        let (bl1, bs1) = b_index(&env, *a);
        eprintln!("[r4-cu-debug] asset {a} B index long {bl0}->{bl1} short {bs0}->{bs1}");
    }
    (env, lo, l, so, s)
}

/// Backing buckets that are Fresh and funded but whose expiry slot has passed (lapsed).
fn lapsed_buckets(env: &Env) -> usize {
    let (_, g) = state::read_market(&env.mdata()).unwrap();
    let now = env.slot();
    let mut n = 0;
    for (i, b) in g.source_backing_buckets.iter().enumerate() {
        if b.status == percolator::BackingBucketStatusV16::Empty {
            continue;
        }
        let lapsed = b.status == percolator::BackingBucketStatusV16::Fresh
            && b.fresh_unliened_backing_num > 0
            && b.expiry_slot <= now;
        eprintln!(
            "[r4-cu-debug] bucket {i}: {:?} fresh={} expiry={} now={now} lapsed={lapsed}",
            b.status, b.fresh_unliened_backing_num, b.expiry_slot
        );
        n += lapsed as usize;
    }
    n
}

fn exit_cu_worst_case_pending_b(owner_forfeit: bool, lapse: bool) -> u64 {
    let held = MAX_HELD;
    let (mut env, lo, l, _so, s) = pending_b_market();
    let others: Vec<u16> = (0..held).filter(|a| *a != RA).collect();
    // Pending B on every other leg of L.
    for a in &others {
        let (bl, _) = b_index(&env, *a);
        let snap = leg_b_snap(&env, l, *a);
        eprintln!("[r4-cu-debug] L leg {a}: b_long_num={bl} b_snap={snap}");
        assert!(
            bl > snap,
            "L's leg on asset {a} carries pending B ({bl} > {snap})"
        );
    }
    env.shutdown().expect("shutdown asset 1");
    assert_eq!(env.lifecycle(RA), AssetLifecycleV16::Recovery);
    for _ in 0..8 {
        env.warp(1);
        for a in &others {
            let r = env.crank(s, *a);
            assert!(
                r.is_ok() || code(&r).contains("Custom(22)"),
                "crank asset {a}: {}",
                code(&r)
            );
        }
    }
    if lapse {
        // Let every Fresh backing bucket pass its expiry slot; S keeps the other assets current,
        // L is never cranked.
        let (_, g) = state::read_market(&env.mdata()).unwrap();
        let horizon = g
            .source_backing_buckets
            .iter()
            .map(|b| b.expiry_slot)
            .max()
            .unwrap();
        while env.slot() <= horizon + 1 {
            env.warp(1);
            for a in &others {
                let r = env.crank(s, *a);
                assert!(
                    r.is_ok() || code(&r).contains("Custom(22)"),
                    "lapse crank asset {a}: {}",
                    code(&r)
                );
            }
        }
    }
    let lapsed = lapsed_buckets(&env);
    // tag 130 needs max(force_close_delay, 10) slots since the shutdown; no crank in between.
    env.warp(4);
    // L is still stale on all three: pending B untouched.
    let pending = others
        .iter()
        .filter(|a| b_index(&env, **a).0 > leg_b_snap(&env, l, **a))
        .count();
    let tag = if owner_forfeit { "tag43" } else { "tag130" };
    let (mut max_cu, mut calls) = (0u64, 0);
    while env.has_leg_on(l, RA) {
        assert!(calls < 16, "{tag}: exit not finished after 16 calls");
        env.warp(1);
        let r = if owner_forfeit {
            env.forfeit(&lo, l, &[])
        } else {
            env.tag130(l, &[])
        };
        let cu = r.unwrap_or_else(|e| panic!("{tag} exit call {calls} failed: {}", code(&Err(e))));
        eprintln!("[r4-cu-debug] {tag} call {calls} CU={cu}");
        max_cu = max_cu.max(cu);
        calls += 1;
    }
    let lapsed_after = lapsed_buckets(&env);
    let settled = others
        .iter()
        .filter(|a| b_index(&env, **a).0 <= leg_b_snap(&env, l, **a))
        .count();
    eprintln!("[r4-cu-debug] {tag}: pending-B legs before exit {pending}, settled after {settled}, calls {calls}");
    assert_eq!(pending, 3, "all three other legs carried pending B at exit");
    assert_eq!(
        settled, 3,
        "{tag}: the exit settled the pending B of all three other legs"
    );
    // The exit itself committed the lapsed expiries it read (counted in its CU).
    let expired_by_exit = lapsed - lapsed_after;
    if lapse {
        assert!(lapsed > 0, "{tag}: setup must leave lapsed buckets");
    }
    println!(
        "[r4-cu] {tag} worst_case pending_b_legs={pending} lapsed_buckets={lapsed} expired_by_exit={expired_by_exit} calls={calls} CU={max_cu}"
    );
    assert!(max_cu <= 1_400_000, "{tag} CU {max_cu} over the 1.4M limit");
    max_cu
}

#[test]
fn r4_wrapper_exit_cu_worst_case_pending_b() {
    exit_cu_worst_case_pending_b(true, false);
    exit_cu_worst_case_pending_b(false, false);
}

#[test]
fn r4_wrapper_exit_cu_worst_case_pending_b_lapsed() {
    exit_cu_worst_case_pending_b(true, true);
    exit_cu_worst_case_pending_b(false, true);
}
