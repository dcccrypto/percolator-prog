// Skip this integration-test binary when Kani builds the test suite.
#![cfg(not(kani))]
//! v2.2 executed-fill / reduce events (`docs/v22-fill-events.md`): every event kind decoded from
//! the transaction logs of the REAL wrapper BPF (`target/deploy/percolator_prog.so`, built
//! `--features devnet`, or `P1_WRAPPER_SO`) and compared with the account-state change, against
//! the REAL passive (kind-0) matcher BPF, in LiteSVM.
//!
//! Setup is the minimum copied from `tests/v16_cu.rs::V16CuEnv` (InitMarket, InitPortfolio,
//! Deposit, SetMatcherConfig + wrapper InitMatcherCtx, TradeCpi / BatchTradeCpi / TradeNoCpi)
//! plus the ProgramData mock from the tag-85 test there, reused for tag 93.
//!
//! Market fixture: price 100 (engine e6 units), initial_margin_bps = 10_000, fees 0, so the
//! default k = 1e8 / 10_000 = 10_000 bps and an LP with IM-lane equity E has
//!   cap_q = floor(E * k * POS_SCALE / (10_000 * price)) = E * POS_SCALE / 100.
//! With E = 1_000 atoms, cap_q = 10 * POS_SCALE.
//!
//! `P1_WRAPPER_SO=<path>` overrides the wrapper .so (used to replay the COLLECT/Murphy shape
//! against the deployed base build `deploy/v18.2-wrapper@6377376a`).
use litesvm::LiteSVM;
use percolator::{SideV16, ADL_ONE, POS_SCALE};
use percolator_prog::{
    ix::{BatchTradeCpiLeg, Instruction as ProgInstruction},
    state,
    state::{MarketGroupV16, PortfolioAccountV16},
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

#[path = "support/fill_events.rs"]
mod fill_events;
use fill_events::{wrapper_events, Event, FillRecord, FLAG_CLIPPED, FLAG_MATCHER, FLAG_PARTIAL, FLAG_ZERO};

thread_local! {
    /// Logs of the last transaction (success or failure) sent by this test thread.
    static LAST_LOGS: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

fn last_logs() -> Vec<String> {
    LAST_LOGS.with(|l| l.borrow().clone())
}

const MATCHER_CONTEXT_LEN: usize = 320;
const PRICE: u64 = 100;
const Q: i128 = POS_SCALE as i128;

const LP_EXPOSURE_CAP_EXCEEDED: &str = "Custom(68)";
const LP_FLOOR_HALT: &str = "Custom(69)";
const PROTOCOL_SIDE_OI_CAP_EXCEEDED: &str = "Custom(70)";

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

fn matcher_program_path() -> PathBuf {
    if let Some(p) = std::env::var_os("INDEP_MATCHER_SO") {
        return PathBuf::from(p);
    }
    let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.pop();
    path.push("percolator-match/target/deploy/percolator_match.so");
    assert!(path.exists(), "matcher BPF not found at {path:?}");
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

fn send_tx(
    svm: &mut LiteSVM,
    program_id: Pubkey,
    payer: &Keypair,
    ix: ProgInstruction,
    accounts: Vec<AccountMeta>,
    extra_signers: &[&Keypair],
) -> Result<u64, String> {
    let instruction = Instruction {
        program_id,
        accounts,
        data: ix.encode(),
    };
    let mut signers = vec![payer];
    signers.extend_from_slice(extra_signers);
    svm.expire_blockhash();
    let tx = Transaction::new_signed_with_payer(
        &[
            ComputeBudgetInstruction::request_heap_frame(128 * 1024),
            ComputeBudgetInstruction::set_compute_unit_limit(1_400_000),
            instruction,
        ],
        Some(&payer.pubkey()),
        &signers,
        svm.latest_blockhash(),
    );
    match svm.send_transaction(tx) {
        Ok(meta) => {
            LAST_LOGS.with(|l| *l.borrow_mut() = meta.logs.clone());
            Ok(meta.compute_units_consumed)
        }
        Err(e) => {
            LAST_LOGS.with(|l| *l.borrow_mut() = e.meta.logs.clone());
            Err(format!("{:?}", e.err))
        }
    }
}

fn assert_err_code(r: &Result<u64, String>, code: &str, what: &str) {
    match r {
        Err(e) => assert!(
            e.contains(&format!("InstructionError(2, {code})")),
            "{what}: expected InstructionError(2, {code}), got {e}"
        ),
        Ok(_) => panic!("{what}: expected InstructionError(2, {code}), got Ok"),
    }
}

fn matcher_delegate_key(
    program_id: &Pubkey,
    market: &Pubkey,
    maker: &Pubkey,
    maker_owner: &Pubkey,
    matcher_program: &Pubkey,
    matcher_context: &Pubkey,
) -> Pubkey {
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
    .0
}

struct Lp {
    owner: Keypair,
    account: Pubkey,
    ctx: Pubkey,
    delegate: Pubkey,
}

struct Env {
    svm: LiteSVM,
    program_id: Pubkey,
    payer: Keypair,
    market: Pubkey,
    mint: Pubkey,
    vault: Pubkey,
    matcher_program: Pubkey,
    upgrade_authority: Keypair,
    program_data: Pubkey,
    portfolio_account_len: usize,
    fee_bps: u64,
}

impl Env {
    fn new() -> Self {
        Self::with_fee(0)
    }

    fn with_fee(fee_bps: u64) -> Self {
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
            &std::fs::read(matcher_program_path()).expect("read matcher BPF"),
        );

        let payer = Keypair::new();
        let admin = Keypair::new();
        let market_kp = Keypair::new(); // D26: InitMarket requires the market account's signature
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

        send_tx(
            &mut svm,
            program_id,
            &payer,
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
                trade_fee_base_bps: fee_bps,
                liquidation_fee_bps: 0,
                liquidation_fee_cap: 0,
                min_liquidation_abs: 0,
                max_price_move_bps_per_slot: 10_000,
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

        // ProgramData mock for the tag-93 upgrade-authority gate (same 45-byte layout the
        // tag-85 test in tests/v16_cu.rs uses).
        let upgrade_authority = Keypair::new();
        svm.airdrop(&upgrade_authority.pubkey(), 1_000_000_000)
            .unwrap();
        let (program_data, _) = Pubkey::find_program_address(
            &[program_id.as_ref()],
            &solana_sdk::bpf_loader_upgradeable::id(),
        );
        let mut pd = vec![0u8; 45];
        pd[0..4].copy_from_slice(&3u32.to_le_bytes());
        pd[12] = 1;
        pd[13..45].copy_from_slice(upgrade_authority.pubkey().as_ref());
        svm.set_account(
            program_data,
            acct(pd, solana_sdk::bpf_loader_upgradeable::id()),
        )
        .unwrap();

        Self {
            svm,
            program_id,
            payer,
            market,
            mint,
            vault,
            matcher_program,
            upgrade_authority,
            program_data,
            portfolio_account_len: state::portfolio_account_len_for_market_slots(1).unwrap(),
            fee_bps,
        }
    }

    fn send(
        &mut self,
        ix: ProgInstruction,
        accounts: Vec<AccountMeta>,
        signers: &[&Keypair],
    ) -> Result<u64, String> {
        send_tx(
            &mut self.svm,
            self.program_id,
            &self.payer,
            ix,
            accounts,
            signers,
        )
    }

    fn portfolio(&mut self, owner: &Keypair, deposit: u128) -> Pubkey {
        let portfolio_kp = Keypair::new(); // D26: InitPortfolio requires the portfolio account's signature
        let portfolio = portfolio_kp.pubkey();
        // Fund the owner once (LiteSVM airdrops reuse one signature, so a second airdrop to the
        // same key is rejected as AlreadyProcessed).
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
            self.send(
                ProgInstruction::Deposit {
                    portfolio_id,
                    expected_sequence,
                    amount: deposit,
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
        portfolio
    }

    fn identity(&self, portfolio: Pubkey) -> (u64, u64, u64) {
        let data = self.svm.get_account(&portfolio).unwrap().data;
        (
            state::read_portfolio_id(&data).unwrap(),
            state::read_portfolio_matcher_sequence(&data).unwrap(),
            state::read_portfolio_position_epoch(&data).unwrap(),
        )
    }

    fn market_id(&self) -> u64 {
        state::read_market_trade_preflight(&self.svm.get_account(&self.market).unwrap().data, 0)
            .unwrap()
            .3
    }

    /// LP portfolio with `deposit` atoms, registered with a passive kind-0 matcher
    /// (spread 0, max_fill u128::MAX) via SetMatcherConfig + wrapper InitMatcherCtx.
    fn lp(&mut self, deposit: u128) -> Lp {
        self.lp_with(deposit, u128::MAX)
    }

    fn lp_with(&mut self, deposit: u128, max_fill_abs: u128) -> Lp {
        self.lp_cfg(deposit, max_fill_abs, 0, 0)
    }

    /// As `lp_with`, with the matcher's quote spread (`base_spread_bps`: the matcher then quotes
    /// away from the oracle price) and its inventory limit (`max_inventory_abs`, 0 = none: at the
    /// limit the matcher answers `exec_size == 0`).
    fn lp_cfg(
        &mut self,
        deposit: u128,
        max_fill_abs: u128,
        base_spread_bps: u32,
        max_inventory_abs: u128,
    ) -> Lp {
        let owner = Keypair::new();
        let account = self.portfolio(&owner, deposit);
        let ctx_kp = Keypair::new();
        let ctx = ctx_kp.pubkey();
        let delegate = matcher_delegate_key(
            &self.program_id,
            &self.market,
            &account,
            &owner.pubkey(),
            &self.matcher_program,
            &ctx,
        );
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
        let mp = self.matcher_program;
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
                AccountMeta::new_readonly(self.market, false),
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
                kind: 0,
                trading_fee_bps: 0,
                base_spread_bps,
                max_total_bps: 100,
                impact_k_bps: 0,
                liquidity_notional_e6: 0,
                max_fill_abs,
                max_inventory_abs,
                fee_to_insurance_bps: 0,
                skew_spread_mult_bps: 0,
            },
            vec![
                AccountMeta::new(owner.pubkey(), true),
                AccountMeta::new_readonly(self.market, false),
                AccountMeta::new(account, false),
                AccountMeta::new(ctx, true),
                AccountMeta::new_readonly(mp, false),
                AccountMeta::new_readonly(delegate, false),
            ],
            &[&owner, &ctx_kp],
        )
        .expect("init matcher ctx");
        Lp {
            owner,
            account,
            ctx,
            delegate,
        }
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
        let mp = self.matcher_program;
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
                fee_bps: self.fee_bps,
                limit_price: 0,
                backing_fee_cap_bps: 10_000,
            },
            vec![
                AccountMeta::new(taker.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new(taker_account, false),
                AccountMeta::new(lp.account, false),
                AccountMeta::new_readonly(mp, false),
                AccountMeta::new(lp.ctx, false),
                AccountMeta::new_readonly(lp.delegate, false),
            ],
            &[taker],
        )
    }

    fn batch_trade_cpi(
        &mut self,
        taker: &Keypair,
        taker_account: Pubkey,
        lp: &Lp,
        size_q: i128,
    ) -> Result<u64, String> {
        let (a_id, _, a_epoch) = self.identity(taker_account);
        let (b_id, b_seq, b_epoch) = self.identity(lp.account);
        let market_id = self.market_id();
        let mp = self.matcher_program;
        self.send(
            ProgInstruction::BatchTradeCpi {
                account_a_portfolio_id: a_id,
                account_a_position_epoch: a_epoch,
                account_b_portfolio_id: b_id,
                account_b_position_epoch: b_epoch,
                account_b_matcher_sequence: b_seq,
                max_slippage_atoms: u128::MAX,
                max_fee_atoms: u128::MAX,
                legs: vec![BatchTradeCpiLeg {
                    asset_index: 0,
                    market_id,
                    size_q,
                    fee_bps: self.fee_bps,
                    limit_price: 0,
                }],
            },
            vec![
                AccountMeta::new(taker.pubkey(), true),
                AccountMeta::new(self.market, false),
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
        owner_a: &Keypair,
        account_a: Pubkey,
        owner_b: &Keypair,
        account_b: Pubkey,
        size_q: i128,
    ) -> Result<u64, String> {
        let (a_id, _, a_epoch) = self.identity(account_a);
        let (b_id, _, b_epoch) = self.identity(account_b);
        let market_id = self.market_id();
        self.send(
            ProgInstruction::TradeNoCpi {
                account_a_portfolio_id: a_id,
                account_a_position_epoch: a_epoch,
                account_b_portfolio_id: b_id,
                account_b_position_epoch: b_epoch,
                market_id,
                asset_index: 0,
                size_q,
                exec_price: PRICE,
                fee_bps: self.fee_bps,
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

    /// Tag 93 SetAssetRiskLimits, signed by the mocked ProgramData upgrade authority.
    fn set_risk_limits(
        &mut self,
        lp_exposure_k_bps: u32,
        lp_floor_atoms: u128,
        side_oi_cap_q: u128,
    ) {
        let ua = self.upgrade_authority.insecure_clone();
        let (pd, market) = (self.program_data, self.market);
        self.send(
            ProgInstruction::SetAssetRiskLimits {
                asset_index: 0,
                exec_band_bps: 0,
                lp_exposure_k_bps,
                lp_floor_atoms,
                side_oi_cap_q,
                matcher_ext_mode: 0,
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
        let stored =
            state::read_asset_risk_limits(&self.svm.get_account(&self.market).unwrap().data, 0)
                .unwrap();
        assert_eq!(stored.lp_exposure_k_bps, lp_exposure_k_bps);
        assert_eq!(stored.lp_floor_atoms, lp_floor_atoms);
        assert_eq!(stored.side_oi_cap_q, side_oi_cap_q);
    }

    fn portfolio_state(&self, portfolio: Pubkey) -> PortfolioAccountV16 {
        state::read_portfolio(&self.svm.get_account(&portfolio).unwrap().data).unwrap()
    }

    fn group(&self) -> MarketGroupV16 {
        state::read_market(&self.svm.get_account(&self.market).unwrap().data)
            .unwrap()
            .1
    }

    /// Signed position on asset 0 (same derivation as the program's
    /// `signed_position_for_asset_view`).
    fn pos(&self, portfolio: Pubkey) -> i128 {
        let p = self.portfolio_state(portfolio);
        p.legs
            .iter()
            .find(|l| l.active && l.asset_index == 0)
            .map(|l| match l.side {
                SideV16::Long => l.basis_pos_q.unsigned_abs() as i128,
                SideV16::Short => -(l.basis_pos_q.unsigned_abs() as i128),
            })
            .unwrap_or(0)
    }

    fn oi(&self) -> (u128, u128) {
        let g = self.group();
        (g.assets[0].oi_eff_long_q, g.assets[0].oi_eff_short_q)
    }

    /// The market-wide matcher request nonce (last committed req id).
    fn req_nonce(&self) -> u64 {
        state::next_market_matcher_req_id(&self.svm.get_account(&self.market).unwrap().data)
            .unwrap()
            - 1
    }

    /// Test-harness state seed (copied from v16_cu.rs `force_portfolio_capital_for_benchmark`):
    /// sets a portfolio's capital, keeping vault/c_tot conservation.
    fn force_capital(&mut self, portfolio_key: Pubkey, new_capital: u128) {
        let mut market_account = self.svm.get_account(&self.market).unwrap();
        let mut portfolio_data = self.svm.get_account(&portfolio_key).unwrap();
        let (cfg, mut group) = state::read_market(&market_account.data).unwrap();
        let mut portfolio = state::read_portfolio(&portfolio_data.data).unwrap();
        let old = portfolio.capital;
        if new_capital < old {
            group.c_tot -= old - new_capital;
            group.vault -= old - new_capital;
        } else {
            group.c_tot += new_capital - old;
            group.vault += new_capital - old;
        }
        portfolio.capital = new_capital;
        portfolio.health_cert.valid = false;
        state::write_market(&mut market_account.data, &cfg, &group).unwrap();
        state::write_portfolio(&mut portfolio_data.data, &portfolio).unwrap();
        self.svm.set_account(self.market, market_account).unwrap();
        self.svm.set_account(portfolio_key, portfolio_data).unwrap();
    }

    fn snapshot(&self, keys: &[Pubkey]) -> Vec<Vec<u8>> {
        keys.iter()
            .map(|k| self.svm.get_account(k).unwrap().data)
            .collect()
    }
}

/// cap_q = floor(equity_init * k * POS_SCALE / (10_000 * price)), equity_init from the
/// portfolio (capital + min(pnl, 0); fee credits are 0 in these fixtures).
fn expected_cap_q(p: &PortfolioAccountV16, k_bps: u128) -> u128 {
    assert_eq!(p.fee_credits, 0, "fixture: no fee debt");
    let eq = p.capital as i128 + p.pnl.min(0);
    let eq = if eq <= 0 { 0 } else { eq as u128 };
    eq * k_bps * POS_SCALE / (10_000 * PRICE as u128)
}

// ─────────────────────────────────────────────────────────────────────────────
// Item 4: TradeCpi headroom clip -> partial fill, then ZERO fill at cap.

// ─────────────────────────────────────────────────────────────────────────────
// Event helpers.
// ─────────────────────────────────────────────────────────────────────────────
impl Env {
    fn events(&self) -> Vec<Event> {
        wrapper_events(&last_logs(), &self.program_id)
    }

    fn only_fill(&self) -> (u8, Pubkey, Pubkey, Pubkey, FillRecord) {
        let evs = self.events();
        assert_eq!(evs.len(), 1, "exactly one wrapper event expected, got {evs:?}");
        match evs.into_iter().next().unwrap() {
            Event::Fill { ix_tag, market, taker, lp, mut recs } => {
                assert_eq!(recs.len(), 1);
                (ix_tag, market, taker, lp, recs.remove(0))
            }
            other => panic!("expected a FILL, got {other:?}"),
        }
    }

    fn capital(&self, portfolio: Pubkey) -> u128 {
        self.portfolio_state(portfolio).capital
    }

    /// The TradeCpi instruction `trade_cpi` sends, as a bare instruction.
    fn trade_cpi_ix(&self, taker: &Keypair, taker_account: Pubkey, lp: &Lp, size_q: i128) -> Instruction {
        let (a_id, _, a_epoch) = self.identity(taker_account);
        let (b_id, b_seq, b_epoch) = self.identity(lp.account);
        Instruction {
            program_id: self.program_id,
            accounts: vec![
                AccountMeta::new(taker.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new(taker_account, false),
                AccountMeta::new(lp.account, false),
                AccountMeta::new_readonly(self.matcher_program, false),
                AccountMeta::new(lp.ctx, false),
                AccountMeta::new_readonly(lp.delegate, false),
            ],
            data: ProgInstruction::TradeCpi {
                account_a_portfolio_id: a_id,
                account_a_position_epoch: a_epoch,
                account_b_portfolio_id: b_id,
                account_b_position_epoch: b_epoch,
                market_id: self.market_id(),
                account_b_matcher_sequence: b_seq,
                asset_index: 0,
                size_q,
                fee_bps: self.fee_bps,
                limit_price: 0,
                backing_fee_cap_bps: 10_000,
            }
            .encode(),
        }
    }

    /// Several wrapper instructions in ONE transaction. Returns Ok(()) / the error; the logs
    /// (success or failure) are in `last_logs()`.
    fn send_ixs(&mut self, ixs: &[Instruction], signers: &[&Keypair]) -> Result<(), String> {
        let mut all = vec![
            ComputeBudgetInstruction::request_heap_frame(128 * 1024),
            ComputeBudgetInstruction::set_compute_unit_limit(1_400_000),
        ];
        all.extend_from_slice(ixs);
        let mut s = vec![&self.payer];
        s.extend_from_slice(signers);
        self.svm.expire_blockhash();
        let tx = Transaction::new_signed_with_payer(&all, Some(&self.payer.pubkey()), &s, self.svm.latest_blockhash());
        match self.svm.send_transaction(tx) {
            Ok(meta) => {
                LAST_LOGS.with(|l| *l.borrow_mut() = meta.logs.clone());
                Ok(())
            }
            Err(e) => {
                LAST_LOGS.with(|l| *l.borrow_mut() = e.meta.logs.clone());
                Err(format!("{:?}", e.err))
            }
        }
    }

    fn effective_price(&self) -> u64 {
        self.group().assets[0].effective_price
    }

    /// Tag 44 RebalanceReduce, owner-signed.
    fn reduce(&mut self, owner: &Keypair, portfolio: Pubkey, reduce_q: u128) -> Result<u64, String> {
        let (id, _, epoch) = self.identity(portfolio);
        self.send(
            ProgInstruction::RebalanceReduce {
                portfolio_id: id,
                position_epoch: epoch,
                asset_index: 0,
                reduce_q,
            },
            vec![
                AccountMeta::new(owner.pubkey(), true),
                AccountMeta::new(self.market, false),
                AccountMeta::new(portfolio, false),
            ],
            &[owner],
        )
    }
}

/// The ceiling fee the engine charges: ceil(ceil(|size| * price / POS_SCALE) * bps / 10_000).
fn expected_fee(size_q: i128, price: u64, bps: u64) -> u64 {
    let n = (size_q.unsigned_abs() * price as u128).div_ceil(POS_SCALE);
    (n * bps as u128).div_ceil(10_000) as u64
}

// ─────────────────────────────────────────────────────────────────────────────
// FILL: TradeCpi (tag 10).
// ─────────────────────────────────────────────────────────────────────────────

/// Full fill with a non-zero fee: executed == requested, booked price == effective price, fee ==
/// the engine charge (== the taker's capital drop), position change == executed.
#[test]
fn fill_event_trade_cpi_full_fill_matches_state() {
    let mut env = Env::with_fee(100);
    let taker = Keypair::new();
    let taker_account = env.portfolio(&taker, 1_000_000);
    let lp = env.lp(1_000_000);
    let cap_before = env.capital(taker_account);
    let cu = env.trade_cpi(&taker, taker_account, &lp, 10 * Q).expect("trade");
    eprintln!("CU trade_cpi full fill: {cu}");
    let (tag, market, t, l, rec) = env.only_fill();
    assert_eq!((tag, market, t, l), (10, env.market, taker_account, lp.account));
    let fee = expected_fee(10 * Q, PRICE, 100);
    assert!(fee > 0);
    assert_eq!(
        rec,
        FillRecord {
            asset_index: 0,
            asset_gen: env.market_id(),
            flags: FLAG_MATCHER,
            requested_q: 10 * Q,
            executed_q: 10 * Q,
            price_e6: env.effective_price(),
            quoted_price_e6: PRICE,
            fee_atoms: fee,
            backing_fee_atoms: 0,
        }
    );
    // State agrees: position moved by exactly `executed`, taker paid exactly `fee`.
    assert_eq!(env.pos(taker_account), rec.executed_q);
    assert_eq!(env.pos(lp.account), -rec.executed_q);
    assert_eq!(cap_before - env.capital(taker_account), fee as u128);
}

/// Headroom clip, then the at-cap zero fill (no matcher call): both are visible, the zero fill
/// carries size 0 and changes nothing.
#[test]
fn fill_event_trade_cpi_headroom_clip_and_zero_fill() {
    let mut env = Env::new();
    let taker = Keypair::new();
    let taker_account = env.portfolio(&taker, 1_000_000);
    let lp = env.lp(1_000); // cap_q = 10 units
    env.trade_cpi(&taker, taker_account, &lp, 15 * Q).expect("clipped trade");
    let (_, _, _, _, rec) = env.only_fill();
    assert_eq!(rec.flags, FLAG_MATCHER | FLAG_CLIPPED);
    assert_eq!((rec.requested_q, rec.executed_q), (15 * Q, 10 * Q));
    assert_eq!(env.pos(taker_account), rec.executed_q, "state agrees with the clipped size");

    let before = env.snapshot(&[taker_account, lp.account]);
    env.trade_cpi(&taker, taker_account, &lp, 3 * Q).expect("zero fill is Ok");
    let (tag, _, t, l, rec) = env.only_fill();
    assert_eq!((tag, t, l), (10, taker_account, lp.account));
    assert_eq!(rec.flags, FLAG_MATCHER | FLAG_CLIPPED | FLAG_ZERO);
    assert_eq!((rec.requested_q, rec.executed_q), (3 * Q, 0));
    assert_eq!((rec.fee_atoms, rec.backing_fee_atoms, rec.quoted_price_e6), (0, 0, 0));
    assert_eq!(rec.price_e6, env.effective_price(), "reference price on a zero fill");
    assert_eq!(env.snapshot(&[taker_account, lp.account]), before, "zero fill: no state change");
}

/// The matcher fills less than asked (its own max_fill): PARTIAL, not CLIPPED.
#[test]
fn fill_event_trade_cpi_matcher_partial() {
    let mut env = Env::new();
    let taker = Keypair::new();
    let taker_account = env.portfolio(&taker, 1_000_000);
    let lp = env.lp_with(1_000_000, 4 * Q as u128);
    env.trade_cpi(&taker, taker_account, &lp, 10 * Q).expect("partial trade");
    let (_, _, _, _, rec) = env.only_fill();
    assert_eq!(rec.flags, FLAG_MATCHER | FLAG_PARTIAL);
    assert_eq!(rec.requested_q, 10 * Q);
    assert!(rec.executed_q != 0 && rec.executed_q < 10 * Q, "partial: {rec:?}");
    assert_eq!(env.pos(taker_account), rec.executed_q, "state agrees with the partial size");
    assert_eq!(env.pos(lp.account), -rec.executed_q);
}

/// A short request: the signs carry through requested / executed / state.
#[test]
fn fill_event_trade_cpi_short_side_sign() {
    let mut env = Env::new();
    let taker = Keypair::new();
    let taker_account = env.portfolio(&taker, 1_000_000);
    let lp = env.lp(1_000_000);
    env.trade_cpi(&taker, taker_account, &lp, -7 * Q).expect("short");
    let (_, _, _, _, rec) = env.only_fill();
    assert_eq!((rec.requested_q, rec.executed_q), (-7 * Q, -7 * Q));
    assert_eq!(env.pos(taker_account), -7 * Q);
}

// ─────────────────────────────────────────────────────────────────────────────
// FILL: TradeNoCpi (tag 6) and BatchTradeCpi (tag 67, one leg here; 11 legs in v16_cu).
// ─────────────────────────────────────────────────────────────────────────────
#[test]
fn fill_event_trade_nocpi_matches_state() {
    let mut env = Env::with_fee(50);
    let (a, b) = (Keypair::new(), Keypair::new());
    let pa = env.portfolio(&a, 1_000_000);
    let pb = env.portfolio(&b, 1_000_000);
    let cap_a = env.capital(pa);
    let cu = env.trade_nocpi(&a, pa, &b, pb, 6 * Q).expect("nocpi trade");
    eprintln!("CU trade_nocpi: {cu}");
    let (tag, market, t, l, rec) = env.only_fill();
    assert_eq!((tag, market, t, l), (6, env.market, pa, pb));
    let fee = expected_fee(6 * Q, PRICE, 50);
    assert_eq!(rec.flags, 0, "no matcher on NoCpi");
    assert_eq!((rec.requested_q, rec.executed_q), (6 * Q, 6 * Q));
    assert_eq!(rec.quoted_price_e6, PRICE, "the wire exec_price");
    assert_eq!(rec.price_e6, env.effective_price());
    assert_eq!(rec.fee_atoms, fee);
    assert_eq!(env.pos(pa), 6 * Q);
    assert_eq!(cap_a - env.capital(pa), fee as u128, "the taker (account_a) paid the fee");
}

#[test]
fn fill_event_batch_trade_cpi_leg_matches_state() {
    let mut env = Env::with_fee(100);
    let taker = Keypair::new();
    let taker_account = env.portfolio(&taker, 1_000_000);
    let lp = env.lp(1_000_000);
    let cap_before = env.capital(taker_account);
    let cu = env.batch_trade_cpi(&taker, taker_account, &lp, 5 * Q).expect("batch");
    eprintln!("CU batch_trade_cpi 1 leg: {cu}");
    let (tag, market, t, l, rec) = env.only_fill();
    assert_eq!((tag, market, t, l), (67, env.market, taker_account, lp.account));
    assert_eq!(rec.flags, FLAG_MATCHER);
    assert_eq!((rec.requested_q, rec.executed_q), (5 * Q, 5 * Q));
    assert_eq!(rec.price_e6, env.effective_price());
    assert_eq!(rec.fee_atoms, expected_fee(5 * Q, PRICE, 100));
    assert_eq!(env.pos(taker_account), rec.executed_q);
    assert_eq!(cap_before - env.capital(taker_account), rec.fee_atoms as u128);
}

// ─────────────────────────────────────────────────────────────────────────────
// Security review 2026-10-07, M-3: the four mutants that survived the first test set.
//   (a) booked and quoted price swapped on TradeCpi      -> quoted != booked below
//   (b) batch booked price replaced by the quoted price  -> quoted != booked on a batch
//   (c) fee_atoms = fee_a only                           -> short taker fee, maker-fallback fee
//   (d) the matcher-returned-zero emit dropped           -> matcher at its inventory limit
// ─────────────────────────────────────────────────────────────────────────────

/// (a) The matcher quotes AWAY from the reference price (spread 100 bps: 101 for a buy, 99 for a
/// sell) while the wrapper books at the asset's `effective_price` (100). The two fields must not
/// be swapped: `price_e6` is the booked price, proven by the state (a position booked at 100
/// with the mark at 100 has zero PnL; booked at 101 it would be 5 atoms under water).
#[test]
fn fill_event_trade_cpi_quoted_price_differs_from_booked() {
    let mut env = Env::new();
    let taker = Keypair::new();
    let taker_account = env.portfolio(&taker, 1_000_000);
    let lp = env.lp_cfg(1_000_000, u128::MAX, 100, 0);
    let cap_before = env.capital(taker_account);
    env.trade_cpi(&taker, taker_account, &lp, 5 * Q).expect("buy through a 1% spread");
    let (_, _, _, _, rec) = env.only_fill();
    assert_eq!(env.effective_price(), PRICE);
    assert_eq!(rec.quoted_price_e6, PRICE + 1, "the matcher's quote: reference + 1% spread");
    assert_eq!(rec.price_e6, PRICE, "booked at the asset's effective price, not at the quote");
    assert_ne!(rec.price_e6, rec.quoted_price_e6, "vacuity: this case separates the two fields");
    let p = env.portfolio_state(taker_account);
    assert_eq!(p.pnl, 0, "state: booked at the mark (100); a booking at the quote would show a loss");
    assert_eq!(env.capital(taker_account), cap_before);

    // The sell side: the quote is below the reference.
    let taker2 = Keypair::new();
    let taker2_account = env.portfolio(&taker2, 1_000_000);
    env.trade_cpi(&taker2, taker2_account, &lp, -3 * Q).expect("sell through a 1% spread");
    let (_, _, _, _, rec) = env.only_fill();
    assert_eq!((rec.quoted_price_e6, rec.price_e6), (PRICE - 1, PRICE));
    assert_eq!(env.portfolio_state(taker2_account).pnl, 0);
}

/// (b) The same on BatchTradeCpi: the record's `price_e6` is the booked price, `quoted_price_e6`
/// the matcher's quote.
#[test]
fn fill_event_batch_trade_cpi_quoted_price_differs_from_booked() {
    let mut env = Env::with_fee(100);
    let taker = Keypair::new();
    let taker_account = env.portfolio(&taker, 1_000_000);
    let lp = env.lp_cfg(1_000_000, u128::MAX, 100, 0);
    let cap_before = env.capital(taker_account);
    env.batch_trade_cpi(&taker, taker_account, &lp, 5 * Q).expect("batch through a 1% spread");
    let (tag, _, _, _, rec) = env.only_fill();
    assert_eq!(tag, 67);
    assert_eq!(rec.quoted_price_e6, PRICE + 1, "the matcher's quote");
    assert_eq!(rec.price_e6, PRICE, "booked at the asset's effective price");
    assert_eq!(rec.price_e6, env.effective_price());
    // State: the fee is charged on the BOOKED notional (5 * 100 = 500 -> 5 atoms at 1%), and the
    // position shows no PnL at the mark.
    assert_eq!(rec.fee_atoms, expected_fee(5 * Q, PRICE, 100));
    assert_eq!(cap_before - env.capital(taker_account), rec.fee_atoms as u128);
    assert_eq!(env.portfolio_state(taker_account).pnl, 0);
}

/// (c) A SHORT taker pays the fee: the engine reports it on the other half of its (fee_a, fee_b)
/// pair than for a long taker, so an event built from one half only reads 0 here.
#[test]
fn fill_event_trade_cpi_short_taker_fee() {
    let mut env = Env::with_fee(100);
    let taker = Keypair::new();
    let taker_account = env.portfolio(&taker, 1_000_000);
    let lp = env.lp(1_000_000);
    let (cap_taker, cap_lp) = (env.capital(taker_account), env.capital(lp.account));
    env.trade_cpi(&taker, taker_account, &lp, -7 * Q).expect("short with a fee");
    let (_, _, _, _, rec) = env.only_fill();
    let fee = expected_fee(7 * Q, PRICE, 100);
    assert_eq!(fee, 7);
    assert_eq!(rec.executed_q, -7 * Q);
    assert_eq!(rec.fee_atoms, fee, "the short taker's fee is in the event");
    assert_eq!(cap_taker - env.capital(taker_account), fee as u128, "state: the taker paid it");
    assert_eq!(env.capital(lp.account), cap_lp, "state: the maker paid nothing");

    // And on a batch.
    let taker2 = Keypair::new();
    let taker2_account = env.portfolio(&taker2, 1_000_000);
    let cap2 = env.capital(taker2_account);
    env.batch_trade_cpi(&taker2, taker2_account, &lp, -4 * Q).expect("short batch with a fee");
    let (_, _, _, _, rec) = env.only_fill();
    assert_eq!(rec.fee_atoms, expected_fee(4 * Q, PRICE, 100));
    assert_eq!(cap2 - env.capital(taker2_account), rec.fee_atoms as u128);
}

/// (c) The maker-fallback route: a taker that cannot pay the whole fee pays what it has and the
/// maker (the LP) is charged the remainder. `fee_atoms` is the TOTAL charged across both, i.e.
/// `fee_a + fee_b`; it is not "the taker's fee" (doc L-2).
#[test]
fn fill_event_trade_cpi_maker_fallback_fee_is_the_sum() {
    for long in [true, false] {
        let mut env = Env::with_fee(100);
        let taker = Keypair::new();
        let taker_account = env.portfolio(&taker, 1_000_000);
        let lp = env.lp(1_000_000);
        let open = if long { 10 * Q } else { -10 * Q };
        env.trade_cpi(&taker, taker_account, &lp, open).expect("open");
        // Leave the taker 3 atoms: the closing fee is 10.
        env.force_capital(taker_account, 3);
        let (cap_taker, cap_lp) = (env.capital(taker_account), env.capital(lp.account));
        env.trade_cpi(&taker, taker_account, &lp, -open).expect("close with a fee the taker cannot cover");
        let (_, _, _, _, rec) = env.only_fill();
        let fee = expected_fee(10 * Q, PRICE, 100);
        assert_eq!(fee, 10);
        let taker_paid = cap_taker - env.capital(taker_account);
        let maker_paid = cap_lp - env.capital(lp.account);
        assert_eq!(taker_paid, 3, "long={long}: the taker paid all it had");
        assert_eq!(maker_paid, 7, "long={long}: the maker was charged the remainder");
        assert_eq!(
            rec.fee_atoms as u128,
            taker_paid + maker_paid,
            "long={long}: fee_atoms is the sum across taker and maker"
        );
        assert_eq!(rec.fee_atoms, fee, "long={long}");
        assert_eq!(rec.executed_q, -open);
        assert_eq!(env.pos(taker_account), 0);
    }
}

/// (d) The matcher answers `exec_size == 0` (it is at its own inventory limit): `Ok`, nothing
/// moves, and the wrapper still emits a FILL, `ZERO|MATCHER` without `CLIPPED`, carrying the
/// matcher's quote. This is the second zero-fill exit; the first (clipped to zero by headroom, no
/// matcher call) has `quoted_price_e6 == 0`.
#[test]
fn fill_event_trade_cpi_matcher_returned_zero() {
    let mut env = Env::new();
    let taker = Keypair::new();
    let taker_account = env.portfolio(&taker, 1_000_000);
    // The matcher will sell at most 4 units of inventory.
    let lp = env.lp_cfg(1_000_000, u128::MAX, 0, 4 * Q as u128);
    env.trade_cpi(&taker, taker_account, &lp, 4 * Q).expect("fills the matcher's inventory limit");
    let (_, _, _, _, rec) = env.only_fill();
    assert_eq!((rec.flags, rec.executed_q), (FLAG_MATCHER, 4 * Q));

    let before = env.snapshot(&[taker_account, lp.account]);
    let nonce_before = env.req_nonce();
    env.trade_cpi(&taker, taker_account, &lp, 3 * Q).expect("a matcher zero fill is Ok");
    let (tag, market, t, l, rec) = env.only_fill();
    assert_eq!((tag, market, t, l), (10, env.market, taker_account, lp.account));
    assert_eq!(rec.flags, FLAG_MATCHER | FLAG_ZERO, "the matcher returned 0; nothing was clipped");
    assert_eq!((rec.requested_q, rec.executed_q), (3 * Q, 0));
    assert_eq!(rec.quoted_price_e6, PRICE, "the matcher answered, so its quote is present");
    assert_eq!(rec.price_e6, env.effective_price(), "reference price only");
    assert_eq!((rec.fee_atoms, rec.backing_fee_atoms), (0, 0));
    assert_eq!(env.snapshot(&[taker_account, lp.account]), before, "zero fill: no state change");
    assert_eq!(env.pos(taker_account), 4 * Q);
    assert_eq!(env.req_nonce(), nonce_before + 1, "the matcher WAS called (request id consumed)");
}

/// Doc L-5: `CLIPPED|PARTIAL|MATCHER` occurs (the request is clipped to the LP's headroom AND
/// the matcher then fills less than the clipped size), and `CLIPPED|ZERO|MATCHER` covers two
/// cases told apart only by `quoted_price_e6` (0 = no matcher call; non-zero = the matcher was
/// asked for the clipped size and returned 0).
#[test]
fn fill_event_trade_cpi_clipped_then_partial_and_clipped_then_matcher_zero() {
    let mut env = Env::new();
    let taker = Keypair::new();
    let taker_account = env.portfolio(&taker, 1_000_000);
    // Headroom 10 units (1,000 atoms of LP equity); the matcher fills at most 4 per call and
    // holds at most 6 units of inventory.
    let lp = env.lp_cfg(1_000, 4 * Q as u128, 0, 6 * Q as u128);
    env.trade_cpi(&taker, taker_account, &lp, 15 * Q).expect("clipped to 10, matcher fills 4");
    let (_, _, _, _, rec) = env.only_fill();
    assert_eq!(rec.flags, FLAG_MATCHER | FLAG_CLIPPED | FLAG_PARTIAL);
    assert_eq!((rec.requested_q, rec.executed_q), (15 * Q, 4 * Q));
    assert_eq!(env.pos(taker_account), 4 * Q);

    env.trade_cpi(&taker, taker_account, &lp, 2 * Q).expect("fills to the inventory limit");
    assert_eq!(env.pos(taker_account), 6 * Q);
    // Headroom is now 4; the request for 9 is clipped to 4 and the matcher (at its limit) returns 0.
    let before = env.snapshot(&[taker_account, lp.account]);
    env.trade_cpi(&taker, taker_account, &lp, 9 * Q).expect("clipped, then a matcher zero fill");
    let (_, _, _, _, rec) = env.only_fill();
    assert_eq!(rec.flags, FLAG_MATCHER | FLAG_CLIPPED | FLAG_ZERO);
    assert_eq!((rec.requested_q, rec.executed_q), (9 * Q, 0));
    assert_eq!(rec.quoted_price_e6, PRICE, "non-zero quote: the matcher WAS called");
    assert_eq!(env.snapshot(&[taker_account, lp.account]), before);
}

// ─────────────────────────────────────────────────────────────────────────────
// REDUCE: RebalanceReduce (tag 44).
// ─────────────────────────────────────────────────────────────────────────────
#[test]
fn reduce_event_rebalance_reduce_full_and_clipped() {
    let mut env = Env::new();
    let taker = Keypair::new();
    let taker_account = env.portfolio(&taker, 1_000_000);
    let lp = env.lp(1_000_000);
    env.trade_cpi(&taker, taker_account, &lp, 10 * Q).expect("open");
    // engine #431 S1(a): a partial tag 44 at unit A is refused and emits nothing.
    let e = env.reduce(&taker, taker_account, 4 * Q as u128).expect_err("partial tag 44 at unit A");
    assert!(e.contains("Custom(22)"), "EngineNonProgress: {e}");
    assert_eq!(env.pos(taker_account), 10 * Q);
    // Inside an ADL episode tag 44 runs: a 2-unit long closed bankrupt scales the short side
    // (the LP, raw 12) by 10/12, after which the LP's effective short is 10 again.
    let part = Keypair::new();
    let part_account = env.portfolio(&part, 1_000_000);
    env.trade_cpi(&part, part_account, &lp, 2 * Q).expect("open part");
    env.bankrupt_close(part_account);

    // Request 4 of 10: executed exactly 4, the long is reduced (negative signed size).
    let cu = env.reduce(&taker, taker_account, 4 * Q as u128).expect("reduce 4");
    eprintln!("CU rebalance_reduce: {cu}");
    let evs = env.events();
    assert_eq!(evs.len(), 1, "{evs:?}");
    let Event::Reduce { ix_tag, market, portfolio, counterparty, asset_index, asset_gen, reason, signed_reduced_q, price_e6 } =
        evs[0].clone()
    else {
        panic!("expected REDUCE, got {evs:?}")
    };
    assert_eq!((ix_tag, market, portfolio), (44, env.market, taker_account));
    assert_eq!(counterparty, Pubkey::default(), "unilateral: no counterparty");
    assert_eq!((asset_index, asset_gen, reason), (0, env.market_id(), 1));
    assert_eq!(signed_reduced_q, -4 * Q);
    assert_eq!(price_e6, env.effective_price());
    assert_eq!(env.pos(taker_account), 6 * Q, "state agrees: 10 - 4");

    // The LP is short 10 but the open interest is now 6 per side (the unilateral reduce took the
    // matching OI with it), so the engine's close capacity is 6: a request for 8 executes 6.
    // The LP is short, so it is reduced the other way (positive signed size).
    env.reduce(&lp.owner, lp.account, 8 * Q as u128).expect("lp reduce past capacity");
    let evs = env.events();
    let Event::Reduce { portfolio, signed_reduced_q, .. } = evs[0].clone() else { panic!("{evs:?}") };
    assert_eq!(portfolio, lp.account);
    assert_eq!(signed_reduced_q, 6 * Q, "executed 6 of the requested 8 (capacity-bound)");
    assert_eq!(env.pos(lp.account), 0, "state agrees: the LP leg is flat");

    // Position-bound clip on a fresh market: request 50 against a 10-unit position.
    let mut env = Env::new();
    let taker = Keypair::new();
    let taker_account = env.portfolio(&taker, 1_000_000);
    let lp = env.lp(1_000_000);
    env.trade_cpi(&taker, taker_account, &lp, 10 * Q).expect("open");
    env.reduce(&taker, taker_account, 50 * Q as u128).expect("reduce past the position");
    let evs = env.events();
    let Event::Reduce { signed_reduced_q, .. } = evs[0].clone() else { panic!("{evs:?}") };
    assert_eq!(signed_reduced_q, -10 * Q, "executed 10 of the requested 50");
    assert_eq!(env.pos(taker_account), 0);
}

// ─────────────────────────────────────────────────────────────────────────────
// Liquidation REDUCE: the after-leg wiring (security review round 2, N-1 / N-2).
// ─────────────────────────────────────────────────────────────────────────────

/// `processor::liquidation_event_view` run NATIVELY over the real market and portfolio account
/// bytes of a taker that is long 10 units, with the after-leg edited to each state the function
/// must tell apart. An active-but-unreadable after-leg cannot be produced through the program
/// (the engine keeps every active leg's ADL epoch snapshot bound to its side, one active leg per
/// asset index, current generation only), so the LiteSVM liquidation tests never reach that
/// branch: this test is what kills "map an unreadable leg to Absent" (it would report a full
/// close) and "match the leg by asset index only" (a stale-generation leg would end the scan).
#[test]
fn liquidation_event_wiring_absent_unreadable_and_stale_generation() {
    let mut env = Env::new();
    let taker = Keypair::new();
    let taker_account = env.portfolio(&taker, 1_000_000);
    let lp = env.lp(1_000_000);
    env.trade_cpi(&taker, taker_account, &lp, 10 * Q).expect("open 10 long");
    let gen = env.market_id();
    let price = env.effective_price();
    let before = [(0u16, 10 * Q)];

    let run = |edit: &dyn Fn(&mut PortfolioAccountV16)| -> Option<(u16, u64, i128, u64)> {
        let mut market_data = env.svm.get_account(&env.market).unwrap().data;
        let mut portfolio_data = env.svm.get_account(&taker_account).unwrap().data;
        let mut p = state::read_portfolio(&portfolio_data).unwrap();
        edit(&mut p);
        state::write_portfolio(&mut portfolio_data, &p).unwrap();
        let (_cfg, group) = state::market_view_mut(&mut market_data).unwrap();
        let portfolio = state::portfolio_view_mut_for_market_slots(&mut portfolio_data, 1).unwrap();
        percolator_prog::processor::liquidation_event_view(&group, &portfolio, &before, 0)
    };
    let leg_slot = env
        .portfolio_state(taker_account)
        .legs
        .iter()
        .position(|l| l.active && l.asset_index == 0)
        .expect("the taker's leg");
    let spare = (leg_slot + 1) % env.portfolio_state(taker_account).legs.len();
    assert_ne!(spare, leg_slot, "fixture: the portfolio has a second leg slot");

    // Unchanged: nothing to report.
    assert_eq!(run(&|_| {}), None, "no change, no event");
    // Partial close 10 -> 4: readable, delta -6.
    assert_eq!(run(&|p| p.legs[leg_slot].basis_pos_q = 4 * Q), Some((0, gen, -6 * Q, price)));
    // ABSENT (leg gone): a full close.
    assert_eq!(run(&|p| p.legs[leg_slot].active = false), Some((0, gen, -10 * Q, price)), "absent = full close");
    // UNREADABLE (ADL epoch snapshot this reader cannot interpret): no event, NOT a full close.
    assert_eq!(
        run(&|p| p.legs[leg_slot].epoch_snap += 5),
        None,
        "an active but unreadable after-leg suppresses the event"
    );
    // N-2: an active leg of an OLDER generation on the same asset index is not the after-leg.
    // Alone, the current-generation leg is absent: a full close.
    assert_eq!(
        run(&|p| p.legs[leg_slot].market_id += 1),
        Some((0, gen, -10 * Q, price)),
        "a stale-generation leg is passed over"
    );
    // Stale-generation leg FIRST, the current leg (now 4) after it: the scan must not stop at the
    // stale one. In both slot orders.
    for (stale, current) in [(leg_slot, spare), (spare, leg_slot)] {
        let got = run(&|p| {
            let live = p.legs[leg_slot];
            p.legs[current] = live;
            p.legs[current].basis_pos_q = 4 * Q;
            p.legs[stale] = live;
            p.legs[stale].market_id += 1;
        });
        assert_eq!(got, Some((0, gen, -6 * Q, price)), "stale slot {stale}, current slot {current}");
    }
    // The before-leg is not in the snapshot (it was unreadable before the crank): no event.
    {
        let mut market_data = env.svm.get_account(&env.market).unwrap().data;
        let mut portfolio_data = env.svm.get_account(&taker_account).unwrap().data;
        let (_cfg, group) = state::market_view_mut(&mut market_data).unwrap();
        let portfolio = state::portfolio_view_mut_for_market_slots(&mut portfolio_data, 1).unwrap();
        assert_eq!(percolator_prog::processor::liquidation_event_view(&group, &portfolio, &[], 0), None);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Attribution and failure rules.
// ─────────────────────────────────────────────────────────────────────────────

/// A failed transaction's logs DO carry events (logs outlive the revert), so an indexer must
/// trust only successful transactions. One transaction, two wrapper instructions: a TradeCpi that
/// runs to its end and emits its FILL, then an instruction that fails. The transaction fails and
/// nothing it did persists, yet its log holds a well-formed FILL, inside the wrapper's own frame,
/// for a fill that never happened. `tx_events` refuses it because the transaction failed.
#[test]
fn fill_events_only_trusted_on_success() {
    let mut env = Env::with_fee(100);
    let taker = Keypair::new();
    let taker_account = env.portfolio(&taker, 1_000_000);
    let lp = env.lp(1_000_000);
    let trade = env.trade_cpi_ix(&taker, taker_account, &lp, 2 * Q);
    // RebalanceReduce with reduce_q == 0 is refused (InvalidInstruction).
    let (id, _, epoch) = env.identity(taker_account);
    let failing = Instruction {
        program_id: env.program_id,
        accounts: vec![
            AccountMeta::new(taker.pubkey(), true),
            AccountMeta::new(env.market, false),
            AccountMeta::new(taker_account, false),
        ],
        data: ProgInstruction::RebalanceReduce { portfolio_id: id, position_epoch: epoch, asset_index: 0, reduce_q: 0 }.encode(),
    };
    let keys = [env.market, taker_account, lp.account, lp.ctx];
    let before = env.snapshot(&keys);

    let r = env.send_ixs(&[trade.clone(), failing], &[&taker]);
    assert!(r.is_err(), "the second instruction must fail the transaction: {r:?}");
    let failed_logs = last_logs();
    // Nothing happened.
    assert_eq!(env.snapshot(&keys), before, "a failed transaction changes no account");
    assert_eq!(env.pos(taker_account), 0);
    // But the log says a fill did: one well-formed FILL in the wrapper's frame.
    let tokens = fill_events::wrapper_frame_tokens(&failed_logs, &env.program_id)
        .expect("the failed transaction's frames are complete (invoke ... failed)");
    assert_eq!(tokens.len(), 1, "the failed transaction's log carries the trade's event: {failed_logs:#?}");
    let Ok(Event::Fill { ix_tag, taker: ev_taker, recs, .. }) = fill_events::decode_token(&tokens[0]) else {
        panic!("expected a FILL in the failed transaction's log")
    };
    assert_eq!((ix_tag, ev_taker), (10, taker_account));
    assert_eq!(recs[0].executed_q, 2 * Q, "the log claims an executed fill");
    assert!(recs[0].fee_atoms > 0, "and a charged fee");
    // The rule: a failed transaction yields no events, whatever its log says.
    assert_eq!(
        fill_events::tx_events(false, Some(&failed_logs), &env.program_id),
        fill_events::TxEvents::Failed
    );

    // Control: the same trade alone succeeds, the same event is then trusted, and the state moved.
    let trade = env.trade_cpi_ix(&taker, taker_account, &lp, 2 * Q);
    env.send_ixs(&[trade], &[&taker]).expect("the trade alone succeeds");
    let fill_events::TxEvents::Known { events, skipped } =
        fill_events::tx_events(true, Some(&last_logs()), &env.program_id)
    else {
        panic!("a successful transaction's events are known")
    };
    assert!(skipped.is_empty());
    assert_eq!(events.len(), 1);
    let Event::Fill { recs, .. } = &events[0] else { panic!("{events:?}") };
    assert_eq!(recs[0].executed_q, 2 * Q);
    assert_eq!(env.pos(taker_account), 2 * Q, "this time it happened");
}

/// The attribution rule on synthetic logs: a "Program data:" line that another program emits
/// (even one that copies a wrapper event byte for byte) is never attributed to the wrapper, and a
/// wrapper line is attributed even when the wrapper was entered by CPI.
#[test]
fn attribution_rule_is_frame_based() {
    let mut env = Env::new();
    let taker = Keypair::new();
    let taker_account = env.portfolio(&taker, 1_000_000);
    let lp = env.lp(1_000_000);
    env.trade_cpi(&taker, taker_account, &lp, 2 * Q).unwrap();
    let logs = last_logs();
    let tokens = fill_events::wrapper_tokens(&logs, &env.program_id);
    assert_eq!(tokens.len(), 1);
    let w = env.program_id.to_string();
    let other = Pubkey::new_unique().to_string();
    // A forged copy emitted by `other` as the OUTER program, then the real wrapper frame nested
    // in it (CPI), then another forged copy after the wrapper returned.
    let forged = vec![
        format!("Program {other} invoke [1]"),
        format!("Program data: {}", tokens[0]),
        format!("Program {w} invoke [2]"),
        format!("Program data: {}", tokens[0]),
        format!("Program {w} success"),
        format!("Program data: {}", tokens[0]),
        format!("Program {other} success"),
    ];
    let evs = wrapper_events(&forged, &env.program_id);
    assert_eq!(evs.len(), 1, "only the line inside the wrapper's own frame counts: {evs:?}");
}

// ─────────────────────────────────────────────────────────────────────────────
// D24 / #554: tag 104 (AdlWindDown) only below a real threshold of A.
// ─────────────────────────────────────────────────────────────────────────────

impl Env {
    /// Tag 105 SetAdlWindDownMaxSlots (tighten-only), signed by the mocked upgrade authority.
    /// Tag 5 on `portfolio` (no vault LP appended).
    fn crank(&mut self, portfolio: Pubkey) -> Result<u64, String> {
        let now_slot = self.clock_slot();
        let (payer, m) = (self.payer.pubkey(), self.market);
        self.send(
            ProgInstruction::PermissionlessCrank {
                now_slot,
                observations: vec![percolator_prog::ix::CrankObservationHint {
                    asset_index: 0,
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

    /// engine #431 S1(a): a partial tag 44 at unit A is refused, so an ADL episode of a chosen depth
    /// comes from a BANKRUPT close (mode 0, still admitted): zero `portfolio`'s capital, pnl -1, and
    /// crank it; its whole leg leaves its side and the opposite side is ADL-scaled by that size.
    fn bankrupt_close(&mut self, portfolio: Pubkey) {
        let mut market_account = self.svm.get_account(&self.market).unwrap();
        let mut pdata = self.svm.get_account(&portfolio).unwrap();
        let (cfg, mut group) = state::read_market(&market_account.data).unwrap();
        let mut p = state::read_portfolio(&pdata.data).unwrap();
        group.c_tot -= p.capital;
        group.vault -= p.capital;
        p.capital = 0;
        assert_eq!(p.pnl, 0, "bankrupt_close expects neutral starting pnl");
        p.pnl = -1;
        group.negative_pnl_account_count += 1;
        p.health_cert.valid = false;
        state::write_market(&mut market_account.data, &cfg, &group).unwrap();
        state::write_portfolio(&mut pdata.data, &p).unwrap();
        self.svm.set_account(self.market, market_account).unwrap();
        self.svm.set_account(portfolio, pdata).unwrap();
        for _ in 0..4 {
            self.svm.expire_blockhash();
            let _ = self.crank(portfolio);
            if self.pos(portfolio) == 0 {
                return;
            }
        }
        panic!("fixture: the bankrupt close did not liquidate the leg");
    }

    fn set_adl_max_slots(&mut self, max_episode_slots: u32) {
        let ua = self.upgrade_authority.insecure_clone();
        let (pd, market) = (self.program_data, self.market);
        self.send(
            ProgInstruction::SetAdlWindDownMaxSlots { asset_index: 0, max_episode_slots },
            vec![
                AccountMeta::new_readonly(ua.pubkey(), true),
                AccountMeta::new_readonly(pd, false),
                AccountMeta::new(market, false),
            ],
            &[&ua],
        )
        .expect("tag 105 tighten the episode bound");
    }

    fn clock_slot(&self) -> u64 {
        self.svm.get_sysvar::<solana_sdk::clock::Clock>().slot
    }

    fn warp_by(&mut self, slots: u64) {
        let s = self.clock_slot() + slots;
        self.svm.warp_to_slot(s);
    }

    fn adl_limits(&self) -> state::AssetRiskLimitsV17 {
        state::read_asset_risk_limits(&self.svm.get_account(&self.market).unwrap().data, 0).unwrap()
    }

    /// One tag-104 call on `portfolio` (permissionless: the payer signs only the transaction).
    fn adl_wind_down_once(&mut self, portfolio: Pubkey) -> Result<u64, String> {
        let (id, _, epoch) = self.identity(portfolio);
        let now_slot = self.clock_slot();
        self.send(
            ProgInstruction::AdlWindDown { now_slot, asset_index: 0, portfolio_id: id, position_epoch: epoch },
            vec![
                AccountMeta::new_readonly(Pubkey::new_unique(), false),
                AccountMeta::new(self.market, false),
                AccountMeta::new(portfolio, false),
                AccountMeta::new_readonly(self.mint, false),
            ],
            &[],
        )
    }

    /// Repeat tag 104 until it stops making price-catch-up-only progress (an accrual segment is
    /// capped at `max_accrual_dt_slots`, exactly as the crank is).
    fn adl_wind_down(&mut self, portfolio: Pubkey) -> Result<u64, String> {
        let mut last = Ok(0);
        for _ in 0..64 {
            let before = self.pos(portfolio);
            let slot_last = self.group().assets[0].slot_last;
            last = self.adl_wind_down_once(portfolio);
            if last.is_err() || self.pos(portfolio) != before || self.group().assets[0].slot_last == slot_last {
                break;
            }
        }
        last
    }
}

/// A 1,000-unit book (taker long, LP short), `reduce_q` of the taker's leg removed through the
/// designated exit (tag 44), then the ADL episode bound (tightened to 5 slots so the test does
/// not crank 9,000 slots of accrual) elapses. Returns (env, lp account, taker account).
fn d24_episode_after_reduce(reduce_q: u128) -> (Env, Pubkey, Pubkey) {
    let mut env = Env::new();
    let taker = Keypair::new();
    let taker_account = env.portfolio(&taker, 1_000_000);
    // engine #431 S1(a): tag 44 at unit A is refused (pinned in d24_one_unit_tag44_...), so the
    // `reduce_q` that left the long side through tag 44 is now a second long of that size closed
    // BANKRUPT (mode 0): the same A_short = (1,000 - reduce_q) / 1,000 on the same 1,000-unit book.
    let part = Keypair::new();
    let part_account = env.portfolio(&part, 1_000_000);
    let lp = env.lp(1_000_000);
    let rest = 1_000 * Q - reduce_q as i128;
    env.trade_cpi(&taker, taker_account, &lp, rest).expect("open the rest");
    env.trade_cpi(&part, part_account, &lp, reduce_q as i128).expect("open the part");
    env.set_adl_max_slots(5);
    env.bankrupt_close(part_account);
    // The close's 1-atom residual is booked to the short side's B: refresh the LP (B-stale) first.
    env.svm.expire_blockhash();
    let _ = env.crank(lp.account);
    // Arm the episode (first observation), let the bound elapse, then call again.
    let _ = env.adl_wind_down(lp.account);
    env.warp_by(6);
    (env, lp.account, taker_account)
}

/// #554 attack: ONE unit (0.1% of the open interest) through tag 44 scaled the opposite side's A just
/// below ADL_ONE (reduce-only for everyone), and the episode bound then made the LP's healthy leg
/// force-closable by anyone through tag 104. Engine #431 S1(a): that trigger is gone (a one-unit tag 44
/// at unit A is refused and moves nothing). RC9 1: a one-unit BANKRUPT close (the only way left below
/// unit A) now ARMS the episode (D24's 99% threshold left it reduce-only with no clock), so after the
/// bound the LP's leg winds down instead of the asset staying reduce-only indefinitely.
#[test]
fn d24_one_unit_tag44_is_refused_and_a_one_unit_bankruptcy_arms_the_episode() {
    {
        let mut env = Env::new();
        let taker = Keypair::new();
        let taker_account = env.portfolio(&taker, 1_000_000);
        let lp = env.lp(1_000_000);
        env.trade_cpi(&taker, taker_account, &lp, 1_000 * Q).expect("open 1,000 units");
        let e = env.reduce(&taker, taker_account, Q as u128).expect_err("one-unit tag 44 at unit A");
        assert!(e.contains("Custom(22)"), "EngineNonProgress: {e}");
        let a = env.group().assets[0].clone();
        assert_eq!((a.a_long, a.a_short), (ADL_ONE, ADL_ONE), "A untouched");
        assert_eq!(env.pos(taker_account), 1_000 * Q, "nothing moved");
    }
    let (mut env, lp_account, _taker_account) = d24_episode_after_reduce(Q as u128);
    let a = env.group().assets[0].clone();
    assert!(a.a_short < ADL_ONE || a.a_long < ADL_ONE, "vacuity: the one-unit bankruptcy put the asset in ADL reduce-only (A {}/{})", a.a_long, a.a_short);
    let degradation_bps = (ADL_ONE - a.a_long.min(a.a_short)) * 10_000 / ADL_ONE;
    assert!(degradation_bps < 100, "vacuity: the degradation is shallow ({degradation_bps} bps)");
    assert_ne!(env.adl_limits().adl_episode_since_slot, 0, "RC9 1: a shallow bankrupt cut arms the episode clock");
    assert_ne!(env.pos(lp_account), 0, "vacuity: the LP leg is open");
    env.adl_wind_down(lp_account).expect("RC9 1: past the bound, tag 104 runs");
    assert_eq!(env.pos(lp_account), 0, "RC9 1: the episode bound applies to a shallow bankrupt cut too");
}

/// The positive control: a genuinely deep ADL episode (the exit removes 20% of the open interest,
/// A far below 99%) still lets tag 104 wind the leg down once the episode bound has elapsed.
#[test]
fn d24_deep_adl_episode_still_winds_down_after_the_bound() {
    let (mut env, lp_account, _taker_account) = d24_episode_after_reduce(200 * Q as u128);
    let a = env.group().assets[0].clone();
    assert!(a.a_long.min(a.a_short) < ADL_ONE / 100 * 99, "vacuity: A is below 99% ({}/{})", a.a_long, a.a_short);
    let leg_before = env.pos(lp_account);
    assert_ne!(leg_before, 0, "vacuity: the LP leg is open");
    env.adl_wind_down(lp_account).expect("deep episode: tag 104 runs");
    assert_eq!(env.pos(lp_account), 0, "a deep ADL episode past its bound still force-closes the leg");
    assert_ne!(env.adl_limits().adl_episode_since_slot, 0, "the episode was armed");
}

/// RC9 1 PoC (council rc-port74d-r2 finding 1, Attacker shape). The bound vault LP holds one net leg
/// per asset, so a MINIMUM-size leg on the LP's own side has no solvent liquidation (no opposite LP
/// leg to match). Left to go bankrupt, its close cuts the other side's A by 0.1%, under D24's 99%
/// threshold: before RC9 1 that never armed the episode and opens stayed `AdlReduceOnly` (120) until a
/// side happened to go flat. Now the bankruptcy arms the episode, and after the bound (tightened to 5
/// slots by tag 105 so the test does not accrue 9,000 slots one by one; the default is
/// `ADL_WIND_DOWN_DEFAULT_MAX_EPISODE_SLOTS`) tag 104 winds the legs down, the sides reset and a fresh
/// open fills.
#[test]
fn rc9_min_leg_on_the_lp_side_bankrupt_close_arms_the_episode_and_opens_resume() {
    assert_eq!(percolator_prog::state::ADL_WIND_DOWN_DEFAULT_MAX_EPISODE_SLOTS, 9_000);
    let mut env = Env::new();
    let taker = Keypair::new();
    let taker_account = env.portfolio(&taker, 1_000_000);
    let part = Keypair::new();
    let part_account = env.portfolio(&part, 1_000_000);
    let lp = env.lp(1_000_000);
    env.trade_cpi(&taker, taker_account, &lp, 1_000 * Q).expect("taker opens 1,000 long (LP short)");
    env.trade_cpi(&part, part_account, &lp, -Q).expect("a 1-unit short on the LP's side");
    assert!(env.pos(part_account) < 0 && env.pos(lp.account) < 0, "vacuity: the min leg is on the LP's side");
    env.set_adl_max_slots(5);
    env.bankrupt_close(part_account);
    let a = env.group().assets[0].clone();
    let worst = a.a_long.min(a.a_short);
    assert!(worst < ADL_ONE, "vacuity: the bankrupt close cut A");
    assert!((ADL_ONE - worst) * 10_000 / ADL_ONE < 100, "vacuity: a shallow (< 1%) cut ({} bps)", (ADL_ONE - worst) * 10_000 / ADL_ONE);
    // Opens are refused (ADL reduce-only).
    let fresh = Keypair::new();
    let fresh_account = env.portfolio(&fresh, 1_000_000);
    env.svm.expire_blockhash();
    let e = env.trade_cpi(&fresh, fresh_account, &lp, Q).expect_err("open while A < ADL_ONE");
    assert!(e.contains("Custom(120)"), "EngineAdlReduceOnly: {e}");
    // The keeper refreshes the LP (B-stale after the residual), then tag 104 arms the episode.
    env.svm.expire_blockhash();
    let _ = env.crank(lp.account);
    let _ = env.adl_wind_down(lp.account);
    assert_ne!(env.adl_limits().adl_episode_since_slot, 0, "RC9 1: the shallow bankrupt cut armed the episode");
    assert_ne!(env.pos(lp.account), 0, "not before the bound");
    env.warp_by(6);
    // Past the bound the keeper winds the LP's leg down at the mark: both sides' effective OI reach
    // zero, A is back at unit and the long side's reset is pending (the taker's leg is a reset
    // obligation the keeper's refresh clears).
    env.svm.expire_blockhash();
    env.adl_wind_down(lp.account).expect("past the bound: tag 104 winds the LP's leg down");
    assert_eq!(env.pos(lp.account), 0, "wound down");
    let a = env.group().assets[0].clone();
    assert_eq!((a.a_long, a.a_short), (ADL_ONE, ADL_ONE), "the episode ended");
    assert_eq!((a.oi_eff_long_q, a.oi_eff_short_q), (0, 0), "both sides flat");
    // The keeper refreshes the reset obligations and finalises the side resets (tag 45,
    // permissionless); a fresh open fills (against a freshly configured LP: the first LP's matcher
    // grant is a test-harness capability this test does not renew across the warps).
    let market = env.market;
    let lp2 = env.lp(1_000_000);
    let mut opened = Err(String::new());
    for _ in 0..4 {
        env.svm.expire_blockhash();
        for portfolio in [lp.account, taker_account, part_account] {
            let _ = env.crank(portfolio);
        }
        for side in 0..2u8 {
            let _ = env.send(
                ProgInstruction::FinalizeResetSide { asset_index: 0, side },
                vec![AccountMeta::new(market, false)],
                &[],
            );
        }
        env.svm.expire_blockhash();
        opened = env.trade_cpi(&fresh, fresh_account, &lp2, Q);
        if opened.is_ok() {
            break;
        }
        env.warp_by(1);
    }
    opened.expect("RC9 1: opens resume after the bounded episode");
    let a = env.group().assets[0].clone();
    assert_eq!((a.a_long, a.a_short), (ADL_ONE, ADL_ONE), "back at unit A");
}

/// RC9 1: the threshold is ADL_ONE (10,000 bps). An episode leaving A at exactly 99% (removing 10 of
/// 1,000 units, A = 0.99 * ADL_ONE) is armed and winds down after the bound (was refused under D24's
/// 99% rule), as does one raw unit more.
#[test]
fn d24_rc9_any_bankrupt_cut_below_unit_arms_the_episode() {
    assert_eq!(percolator_prog::state::ADL_WIND_DOWN_A_THRESHOLD_BPS, 10_000);
    for reduce in [10 * Q as u128, 10 * Q as u128 + 1] {
        let (mut env, lp_account, _) = d24_episode_after_reduce(reduce);
        let a = env.group().assets[0].clone();
        assert!(a.a_long.min(a.a_short) <= ADL_ONE / 100 * 99, "vacuity: A at or below 99%");
        assert_ne!(env.pos(lp_account), 0);
        env.adl_wind_down(lp_account).expect("below unit: tag 104 runs after the bound");
        assert_eq!(env.pos(lp_account), 0, "force-close admitted after the bound");
    }
}
