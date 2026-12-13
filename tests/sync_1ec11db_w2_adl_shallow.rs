// Skip this integration-test binary when Kani builds the test suite.
#![cfg(not(kani))]
//! sync(1ec11db) W2: Toly S8 "deficit mode stalls winners under a live oracle", analogue on our
//! stack. Real wrapper BPF + real matcher BPF in LiteSVM (env `P1_WRAPPER_SO`, `SYNC_MATCHER_SO`).
//!
//! State under test: SHALLOW ADL (A_short just under ADL_ONE, far above the 99% wind-down
//! threshold) on a LIVE oracle (AUTH_MARK, fresh every slot). Tag 104 cannot arm the episode
//! (d24), so the market is ADL reduce-only indefinitely. Claim: a WINNER can still fully close,
//! and withdraw capital + backed realised profit, with no admin signature and only permissionless
//! cranks.
//!
//! A1-04 (engine percolator#431, port of percolator-lean 74d0e1b "S1(a) bankruptcy-only ADL"):
//! the shallow state was reached by a SOLVENT tag-44 reduce at unit A. That close is now refused
//! (EngineNonProgress, Custom 22): A stays at ADL_ONE and opens stay open, which is the point of
//! the fix. The assertions that pinned the reduce-only state are changed accordingly (marked
//! `A1-04:`); the winner-exit and withdrawal claims run unchanged, now at unit A. A shallow episode
//! can only start from a bankruptcy now; its in-episode exits are pinned in the engine
//! (`a104_bankrupt_liquidation_still_adls_and_tag44_exits_inside_the_episode`).
use litesvm::LiteSVM;
use percolator::{SideV16, POS_SCALE};
use percolator_prog::{ix::Instruction as ProgInstruction, state};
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

const MATCHER_CONTEXT_LEN: usize = 320;
const Q: i128 = POS_SCALE as i128;
const PRICE: u64 = 1_000_000;
const BASE_BPS: u64 = 10;
/// The LP's configured matcher inventory cap.
const CAP: i128 = 40 * Q;
const DEPOSIT: u128 = 1_000_000_000_000;
const CANONICAL_MATCHER: Pubkey =
    percolator_prog::constants::CANONICAL_VAULT_LP_MATCHER_PROGRAM;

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

fn matcher_path() -> PathBuf {
    if let Some(p) = std::env::var_os("SYNC_MATCHER_SO") {
        return PathBuf::from(p);
    }
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.pop();
    p.push("percolator-match/target/deploy/percolator_match.so");
    assert!(p.exists(), "matcher BPF not found at {p:?}");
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

fn matcher_delegate_key(
    program_id: &Pubkey,
    market: &Pubkey,
    lp: &Pubkey,
    lp_owner: &Pubkey,
    matcher_program: &Pubkey,
    matcher_ctx: &Pubkey,
) -> Pubkey {
    Pubkey::find_program_address(
        &[
            b"matcher",
            market.as_ref(),
            lp.as_ref(),
            lp_owner.as_ref(),
            matcher_program.as_ref(),
            matcher_ctx.as_ref(),
        ],
        program_id,
    )
    .0
}

struct Lp {
    account: Pubkey,
    ctx: Pubkey,
    delegate: Pubkey,
}

struct Env {
    svm: LiteSVM,
    program_id: Pubkey,
    payer: Keypair,
    admin: Keypair,
    market: Pubkey,
    mint: Pubkey,
    vault: Pubkey,
    matcher_program: Pubkey,
    portfolio_account_len: usize,
}

impl Env {
    fn new(matcher_program: Pubkey, matcher_so: PathBuf) -> Self {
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
        svm.add_program(
            matcher_program,
            &std::fs::read(&matcher_so).expect("matcher BPF"),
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
        let mut env = Self {
            svm,
            program_id,
            payer,
            admin: admin.insecure_clone(),
            market,
            mint,
            vault,
            matcher_program,
            portfolio_account_len: state::portfolio_account_len_for_market_slots(1).unwrap(),
        };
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
                trade_fee_base_bps: BASE_BPS,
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

    fn portfolio(&mut self, owner: &Keypair, deposit: u128) -> Pubkey {
        let portfolio_kp = Keypair::new(); // D26: InitPortfolio requires the portfolio account's signature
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
        let (market, vault) = (self.market, self.vault);
        self.send(
            ProgInstruction::Deposit {
                portfolio_id,
                expected_sequence,
                amount: deposit,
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
        .expect("deposit");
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

    /// Passive (kind 0) LP with a FINITE matcher inventory cap `cap`.
    fn lp(&mut self, cap: i128) -> Lp {
        self.lp_owned(&Keypair::new(), cap)
    }

    /// `lp` with a caller-chosen owner (same-owner / taker-reducing tests).
    fn lp_owned(&mut self, owner: &Keypair, cap: i128) -> Lp {
        let account = self.portfolio(owner, DEPOSIT);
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
            &[owner],
        )
        .expect("set matcher config");
        self.send(
            ProgInstruction::InitMatcherCtx {
                kind: 0,
                trading_fee_bps: 0,
                base_spread_bps: 10,
                max_total_bps: 100,
                impact_k_bps: 0,
                liquidity_notional_e6: 0,
                max_fill_abs: u128::MAX >> 1,
                max_inventory_abs: cap as u128,
                fee_to_insurance_bps: 0,
                skew_spread_mult_bps: 0,
            },
            vec![
                AccountMeta::new(owner.pubkey(), true),
                AccountMeta::new_readonly(market, false),
                AccountMeta::new(account, false),
                AccountMeta::new(ctx, true),
                AccountMeta::new_readonly(mp, false),
                AccountMeta::new_readonly(delegate, false),
            ],
            &[owner, &ctx_kp],
        )
        .expect("init matcher ctx");
        Lp {
            account,
            ctx,
            delegate,
        }
    }

    fn trader(&mut self) -> (Keypair, Pubkey) {
        let k = Keypair::new();
        let p = self.portfolio(&k, DEPOSIT);
        (k, p)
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
                fee_bps: BASE_BPS,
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
        sizes: &[i128],
    ) -> Result<u64, String> {
        let (a_id, _, a_epoch) = self.identity(taker_account);
        let (b_id, b_seq, b_epoch) = self.identity(lp.account);
        let market_id = self.market_id();
        let (mp, market) = (self.matcher_program, self.market);
        let legs = sizes
            .iter()
            .map(|s| percolator_prog::ix::BatchTradeCpiLeg {
                asset_index: 0,
                market_id,
                size_q: *s,
                fee_bps: BASE_BPS,
                limit_price: 0,
            })
            .collect();
        self.send(
            ProgInstruction::BatchTradeCpi {
                account_a_portfolio_id: a_id,
                account_a_position_epoch: a_epoch,
                account_b_portfolio_id: b_id,
                account_b_position_epoch: b_epoch,
                account_b_matcher_sequence: b_seq,
                max_slippage_atoms: u128::MAX,
                max_fee_atoms: u128::MAX,
                legs,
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

    /// Tag 44: the owner's unilateral exit. Closes `reduce_q` of the leg WITHOUT the matcher;
    /// the engine ADL-scales the opposite side (the LP among it) to keep OI balanced.
    fn rebalance_reduce(
        &mut self,
        owner: &Keypair,
        portfolio: Pubkey,
        reduce_q: u128,
    ) -> Result<u64, String> {
        let (pid, _, pep) = self.identity(portfolio);
        let m = self.market;
        self.send(
            ProgInstruction::RebalanceReduce {
                portfolio_id: pid,
                position_epoch: pep,
                asset_index: 0,
                reduce_q,
            },
            vec![
                AccountMeta::new(owner.pubkey(), true),
                AccountMeta::new(m, false),
                AccountMeta::new(portfolio, false),
            ],
            &[owner],
        )
    }

    fn crank(&mut self, portfolio: Pubkey) -> Result<u64, String> {
        let slot = self.svm.get_sysvar::<solana_sdk::clock::Clock>().slot;
        let (payer, m) = (self.payer.pubkey(), self.market);
        self.send(
            ProgInstruction::PermissionlessCrank {
                now_slot: slot,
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

    fn finalize_resets(&mut self) {
        let m = self.market;
        for side in 0..2u8 {
            let _ = self.send(
                ProgInstruction::FinalizeResetSide {
                    asset_index: 0,
                    side,
                },
                vec![AccountMeta::new(m, false)],
                &[],
            );
        }
    }

    /// The portfolio's engine-EFFECTIVE signed position (what the engine trades against).
    fn eff(&self, portfolio: Pubkey) -> i128 {
        let mut md = self.svm.get_account(&self.market).unwrap().data;
        let (_, group) = state::market_view_mut(&mut md).unwrap();
        let a = group.markets[0].engine.asset.try_to_runtime().unwrap();
        let p = state::read_portfolio(&self.svm.get_account(&portfolio).unwrap().data).unwrap();
        let Some(l) = p.legs.iter().find(|l| l.active && l.asset_index == 0) else {
            return 0;
        };
        let (ca, ep, mode) = match l.side {
            SideV16::Long => (a.a_long, a.epoch_long, a.mode_long),
            SideV16::Short => (a.a_short, a.epoch_short, a.mode_short),
        };
        let abs = if l.epoch_snap == ep {
            (l.basis_pos_q.unsigned_abs() * ca).div_ceil(l.a_basis)
        } else {
            assert_eq!(mode, percolator::SideModeV16::ResetPending);
            0
        } as i128;
        match l.side {
            SideV16::Long => abs,
            SideV16::Short => -abs,
        }
    }

    fn adl_one(&self) -> bool {
        let mut md = self.svm.get_account(&self.market).unwrap().data;
        let (_, group) = state::market_view_mut(&mut md).unwrap();
        let a = group.markets[0].engine.asset.try_to_runtime().unwrap();
        a.a_long == percolator::ADL_ONE && a.a_short == percolator::ADL_ONE
    }

    fn counter(&self, lp: &Lp) -> i128 {
        let d = self.svm.get_account(&lp.ctx).unwrap().data;
        // 64-byte return slot + MatcherCtx.inventory_base at +96
        i128::from_le_bytes(d[64 + 96..64 + 112].try_into().unwrap())
    }

    fn last_exec(&self, lp: &Lp) -> i128 {
        let d = self.svm.get_account(&lp.ctx).unwrap().data;
        i128::from_le_bytes(d[16..32].try_into().unwrap())
    }
}

// ---------------------------------------------------------------------------------------------
// W2 additions
fn canonical_env() -> Env {
    Env::new(CANONICAL_MATCHER, matcher_path())
}

fn sec_oi(env: &Env) -> (u128, u128, u128, u128) {
    let mut md = env.svm.get_account(&env.market).unwrap().data;
    let (_, group) = state::market_view_mut(&mut md).unwrap();
    let a = group.markets[0].engine.asset.try_to_runtime().unwrap();
    (a.oi_eff_long_q, a.oi_eff_short_q, a.a_long, a.a_short)
}

// ---------------------------------------------------------------------------------------------

impl Env {
    fn slot(&self) -> u64 {
        self.svm.get_sysvar::<solana_sdk::clock::Clock>().slot
    }

    fn oracle_seq(&self) -> u64 {
        state::read_asset_control_sequences(&self.svm.get_account(&self.market).unwrap().data, 0)
            .unwrap()
            .oracle_observation
    }

    /// Admin-signed oracle config / push (the ORACLE authority; not part of the winner's path).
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

    /// One live-oracle tick: next slot, oracle authority pushes `mark`, permissionless crank(s).
    fn tick(&mut self, mark: u64, crank_on: Pubkey) {
        let s = self.slot() + 1;
        self.svm.warp_to_slot(s);
        self.push_auth_mark(mark).expect("push auth mark");
        // price catch-up is segment-capped: crank until the engine reports no further progress
        // (22 EngineNonProgress); the first crank of a new mark must make progress.
        let mut n = 0;
        while self.crank(crank_on).is_ok() && n < 8 {
            n += 1;
        }
        assert!(n >= 1, "first crank after a fresh mark must progress");
    }

    fn portfolio_state(&self, p: Pubkey) -> percolator_prog::state::PortfolioAccountV16 {
        state::read_portfolio(&self.svm.get_account(&p).unwrap().data).unwrap()
    }

    fn a_sides(&self) -> (u128, u128) {
        let (_, _, al, ash) = sec_oi(self);
        (al, ash)
    }

    fn episode_since(&self) -> u64 {
        let mut md = self.svm.get_account(&self.market).unwrap().data;
        let (_, group) = state::market_view_mut(&mut md).unwrap();
        state::asset_risk_limits_from_wrapper_bytes(&group.markets[0].wrapper[..])
            .unwrap()
            .adl_episode_since_slot
    }

    /// Tag 104, permissionless: caller is a throwaway pubkey, no signer.
    fn wind_down(&mut self, target: Pubkey) -> Result<u64, String> {
        let (pid, _, pep) = self.identity(target);
        let now_slot = self.slot();
        let (m, mint) = (self.market, self.mint);
        self.send(
            ProgInstruction::AdlWindDown {
                now_slot,
                asset_index: 0,
                portfolio_id: pid,
                position_epoch: pep,
            },
            vec![
                AccountMeta::new_readonly(Pubkey::new_unique(), false),
                AccountMeta::new(m, false),
                AccountMeta::new(target, false),
                AccountMeta::new_readonly(mint, false),
            ],
            &[],
        )
    }

    fn token_account(&mut self, owner: Pubkey) -> Pubkey {
        let k = Pubkey::new_unique();
        self.svm
            .set_account(
                k,
                Account {
                    lamports: 1_000_000_000,
                    data: make_token_data(self.mint, owner, 0),
                    owner: spl_token::ID,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        k
    }

    fn token_amount(&self, k: Pubkey) -> u64 {
        TokenAccount::unpack(&self.svm.get_account(&k).unwrap().data)
            .unwrap()
            .amount
    }

    fn withdraw(
        &mut self,
        owner: &Keypair,
        portfolio: Pubkey,
        dest: Pubkey,
        amount: u128,
    ) -> Result<u64, String> {
        let (pid, seq, _) = self.identity(portfolio);
        let (m, vault) = (self.market, self.vault);
        let vault_authority =
            Pubkey::find_program_address(&[b"vault", m.as_ref()], &self.program_id).0;
        self.send(
            ProgInstruction::Withdraw {
                portfolio_id: pid,
                expected_sequence: seq,
                amount,
            },
            vec![
                AccountMeta::new(owner.pubkey(), true),
                AccountMeta::new(m, false),
                AccountMeta::new(portfolio, false),
                AccountMeta::new(dest, false),
                AccountMeta::new(vault, false),
                AccountMeta::new_readonly(vault_authority, false),
                AccountMeta::new_readonly(spl_token::ID, false),
            ],
            &[owner],
        )
    }

    fn convert_pnl(&mut self, owner: &Keypair, portfolio: Pubkey, amount: u128) -> Result<u64, String> {
        let (pid, _, pep) = self.identity(portfolio);
        let m = self.market;
        self.send(
            ProgInstruction::ConvertReleasedPnl {
                portfolio_id: pid,
                position_epoch: pep,
                amount,
            },
            vec![
                AccountMeta::new(owner.pubkey(), true),
                AccountMeta::new(m, false),
                AccountMeta::new(portfolio, false),
            ],
            &[owner],
        )
    }
}

fn code(e: &str) -> String {
    e.split("err: ").nth(1).unwrap_or(e).chars().take(90).collect()
}

struct Outcome {
    withdrawn: u64,
    capital_before: u128,
    pnl_before: i128,
    pnl_after: i128,
}

/// Close `who` fully against `lp` with TradeCpi (the real taker path), cranks as needed, then
/// withdraw. Prints each step. Returns the outcome.
fn close_and_withdraw(
    env: &mut Env,
    who: &(Keypair, Pubkey),
    lp: &Lp,
    all: &[Pubkey],
    mark: u64,
    label: &str,
) -> Outcome {
    let before = env.portfolio_state(who.1);
    eprintln!(
        "[{label}] before close: eff {} capital {} pnl {} reserved {}",
        env.eff(who.1), before.capital, before.pnl, before.reserved_pnl
    );
    let close = -env.eff(who.1);
    let mut r = env.trade_cpi(&who.0, who.1, lp, close);
    eprintln!("[{label}] TradeCpi close {close} -> {:?}", r.as_ref().map_err(|e| code(e)));
    if r.is_err() {
        // "needs a permissionless crank first"?  crank everyone, retry once.
        env.tick(mark, who.1);
        for p in all {
            let _ = env.crank(*p);
        }
        r = env.trade_cpi(&who.0, who.1, lp, -env.eff(who.1));
        eprintln!("[{label}] TradeCpi close after crank -> {:?}", r.as_ref().map_err(|e| code(e)));
    }
    assert!(r.is_ok(), "[{label}] winner close must fill: {r:?}");
    assert_eq!(env.eff(who.1), 0, "[{label}] position 0");
    env.tick(mark, who.1);
    for p in all {
        let _ = env.crank(*p);
    }
    let flat = env.portfolio_state(who.1);
    eprintln!("[{label}] flat: capital {} pnl {} reserved {}", flat.capital, flat.pnl, flat.reserved_pnl);

    let dest = env.token_account(who.0.pubkey());
    let rw = env.withdraw(&who.0, who.1, dest, flat.capital);
    eprintln!("[{label}] withdraw capital {} -> {:?}", flat.capital, rw.as_ref().map_err(|e| code(e)));
    assert!(rw.is_ok(), "[{label}] capital withdraw must succeed: {rw:?}");
    let mid = env.portfolio_state(who.1);
    if mid.pnl > 0 {
        let rc = env.convert_pnl(&who.0, who.1, mid.pnl as u128);
        eprintln!("[{label}] convert pnl {} -> {:?}", mid.pnl, rc.as_ref().map_err(|e| code(e)));
        if rc.is_err() {
            // (a) same slot, cranks only
            for p in all {
                let _ = env.crank(*p);
            }
            let ra = env.convert_pnl(&who.0, who.1, env.portfolio_state(who.1).pnl as u128);
            eprintln!("[{label}] convert after same-slot cranks -> {:?}", ra.as_ref().map_err(|e| code(e)));
            // (b) advance live-oracle slots one at a time (tick = push + crank) until it converts
            let mut ok = ra.is_ok();
            let mut slots = 0;
            while !ok && slots < 20 {
                env.tick(mark, who.1);
                slots += 1;
                ok = env
                    .convert_pnl(&who.0, who.1, env.portfolio_state(who.1).pnl as u128)
                    .is_ok();
            }
            eprintln!("[{label}] convert succeeded={ok} after {slots} extra live-oracle slots");
            assert!(ok, "[{label}] released pnl must convert permissionlessly within bounded slots");
        }
        let cap1 = env.portfolio_state(who.1).capital;
        if cap1 > 0 {
            let rw2 = env.withdraw(&who.0, who.1, dest, cap1);
            eprintln!("[{label}] withdraw converted {cap1} -> {:?}", rw2.as_ref().map_err(|e| code(e)));
        }
    }
    let end = env.portfolio_state(who.1);
    eprintln!(
        "[{label}] final: token {} capital {} pnl {}",
        env.token_amount(dest), end.capital, end.pnl
    );
    Outcome {
        withdrawn: env.token_amount(dest),
        capital_before: flat.capital,
        pnl_before: flat.pnl,
        pnl_after: end.pnl,
    }
}

#[test]
fn adl_shallow_a_live_oracle_winner_can_close_and_withdraw() {
    let mut env = canonical_env();
    env.svm.warp_to_slot(1);
    env.configure_auth_mark(PRICE).expect("configure auth mark (oracle authority)");
    let lp_a = env.lp(CAP); // L's counterparty (short)
    let lp_b = env.lp(CAP); // W's counterparty (long)
    let long = env.trader(); // L: exits via tag 44 -> ADLs the short side shallowly
    let w = env.trader(); // W: the WINNER #1, short, ON the ADL'd side
    let all = [lp_a.account, lp_b.account, long.1, w.1];

    env.trade_cpi(&long.0, long.1, &lp_a, 10 * Q).expect("L buys 10Q from LP_a");
    env.trade_cpi(&w.0, w.1, &lp_b, -5 * Q).expect("W sells 5Q to LP_b");
    assert_eq!(env.eff(w.1), -5 * Q);
    assert_eq!(env.eff(lp_b.account), 5 * Q);

    // shallow ADL: L exits 0.1Q of 15Q OI via tag 44 -> A_short ~ 0.9933
    // A1-04: before the S1(a) port this reached the shallow state; now the solvent unilateral
    // reduce at unit A is refused and nothing moves.
    let r = env.rebalance_reduce(&long.0, long.1, (Q / 10) as u128);
    eprintln!("tag 44 at unit A -> {:?}", r.as_ref().map_err(|e| code(e)));
    let e = r.expect_err("A1-04: a solvent tag-44 reduce at unit A is refused");
    assert!(e.contains("Custom(22)"), "EngineNonProgress (Custom 22): {e}");
    let (a_long, a_short) = env.a_sides();
    eprintln!("A before/after: long {a_long} short {a_short} (ADL_ONE {})", percolator::ADL_ONE);
    assert!(env.adl_one(), "A1-04: no ADL reduce-only state from a solvent reduce");
    assert_eq!(env.eff(long.1), 10 * Q, "L's leg did not move");
    // A1-04: opens are not frozen (before the port: refused, ADL reduce-only)
    let fresh = env.trader();
    env.trade_cpi(&fresh.0, fresh.1, &lp_a, Q).expect("A1-04: a fresh open fills at unit A");
    env.trade_cpi(&fresh.0, fresh.1, &lp_a, -Q).expect("and closes again");

    // live oracle: price halves -> W (short) wins, L loses.
    let low = PRICE / 2;
    for _ in 0..3 {
        env.tick(low, lp_b.account);
    }
    for p in all {
        let _ = env.crank(p);
    }
    let ws = env.portfolio_state(w.1);
    eprintln!("W after price move: capital {} pnl {} reserved {}", ws.capital, ws.pnl, ws.reserved_pnl);
    assert!(ws.pnl > 0, "W is in profit: {}", ws.pnl);

    // tag 104 (permissionless, no signer) must refuse to arm on a shallow A.
    let w_eff_before = env.eff(w.1);
    for _ in 0..3 {
        let r = env.wind_down(w.1);
        eprintln!("tag 104 -> {:?}", r.as_ref().map_err(|e| code(e)));
        let _ = env.crank(w.1);
    }
    assert_eq!(env.episode_since(), 0, "shallow A never arms the episode");
    assert_eq!(env.eff(w.1), w_eff_before, "tag 104 did not wind W down");
    assert!(env.adl_one(), "A1-04: unit A (no reduce-only state to wind down)");
    let (a_long2, a_short2) = env.a_sides();
    assert_eq!((a_long, a_short), (a_long2, a_short2), "A unchanged by tag 104");

    let o = close_and_withdraw(&mut env, &w, &lp_b, &all, low, "W short/ADL'd side");
    let (_, _, a_l3, a_s3) = sec_oi(&env);
    eprintln!("A after W exit: long {a_l3} short {a_s3}; adl_one {}", env.adl_one());

    // Phase 2: a winner on the NON-ADL'd side. Price rises 0.5 -> 1.0 -> 2.0; L (long) is now
    // up vs its 1.0 entry and closes against LP_a (short, ADL'd, reducing) while A stays shallow.
    for m in [PRICE, 2 * PRICE] {
        env.tick(m, lp_a.account);
    }
    for p in all {
        let _ = env.crank(p);
    }
    let ls = env.portfolio_state(long.1);
    eprintln!("L after price rise: capital {} pnl {} eff {}", ls.capital, ls.pnl, env.eff(long.1));
    assert!(env.adl_one(), "A1-04: still unit A");
    let o2 = close_and_withdraw(&mut env, &long, &lp_a, &all, 2 * PRICE, "L long/non-ADL'd side");
    assert_eq!(env.eff(long.1), 0);
    assert_eq!(o2.pnl_after, 0, "L profit fully paid out");
    assert_eq!(
        o2.withdrawn as u128,
        o2.capital_before + o2.pnl_before.max(0) as u128,
        "L withdrawn == capital + backed pnl"
    );

    assert!(o.capital_before > DEPOSIT - 100_000_000, "capital intact (less trade fees)");
    assert_eq!(o.pnl_after, 0, "profit fully paid out");
    assert_eq!(
        o.withdrawn as u128,
        o.capital_before + o.pnl_before as u128,
        "withdrawn == capital + backed pnl (no unbacked haircut expected: loser is solvent)"
    );
}

impl Env {
    /// Injected bankruptcy (same fixture as `v22_fill_events::bankrupt_close`): the portfolio's
    /// capital is zeroed and its pnl set to -1, so its next crank is a bankrupt liquidation (own
    /// shortfall: S1(a) admits the unilateral cut). Cranks until the leg is gone.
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
            if self.eff(portfolio) == 0 {
                return;
            }
        }
        panic!("fixture: the bankrupt close did not liquidate the leg");
    }
}

/// RC14 3 (council rc-port74d-r3 note 3): the shallow-ADL winner payout, reached the only way it
/// can be after engine #431 S1(a): a dust bankruptcy. D (0.1Q long) goes bankrupt, its unilateral
/// close cuts `A_short` just below unit (shallow ADL, the episode arms since RC9 1). W (short, ON
/// the ADL'd side) then wins on a live-oracle price fall, closes through the matcher LP inside the
/// episode, and withdraws capital plus its whole pnl.
#[test]
fn rc14_dust_bankruptcy_shallow_a_oracle_winner_can_close_and_withdraw() {
    let mut env = canonical_env();
    env.svm.warp_to_slot(1);
    env.configure_auth_mark(PRICE).expect("configure auth mark (oracle authority)");
    let lp_a = env.lp(CAP); // short against L and D
    let lp_b = env.lp(CAP); // long against W
    let long = env.trader(); // L: 10Q long
    let w = env.trader(); // W: the winner, 5Q short, on the ADL'd side
    let dust = env.trader(); // D: 0.1Q long, goes bankrupt
    let all = [lp_a.account, lp_b.account, long.1, w.1, dust.1];

    env.trade_cpi(&long.0, long.1, &lp_a, 10 * Q).expect("L buys 10Q from LP_a");
    env.trade_cpi(&w.0, w.1, &lp_b, -5 * Q).expect("W sells 5Q to LP_b");
    env.trade_cpi(&dust.0, dust.1, &lp_a, Q / 10).expect("D buys 0.1Q from LP_a");
    assert!(env.adl_one());

    env.bankrupt_close(dust.1);
    let (a_long, a_short) = env.a_sides();
    eprintln!("A after the dust bankruptcy: long {a_long} short {a_short} (ADL_ONE {})", percolator::ADL_ONE);
    assert_eq!(env.eff(dust.1), 0, "D's leg is gone");
    assert_eq!(a_long, percolator::ADL_ONE);
    assert!(
        a_short < percolator::ADL_ONE && a_short * 100 > percolator::ADL_ONE * 99,
        "shallow ADL on the short side: {a_short}"
    );
    let w_eff = env.eff(w.1);
    assert!(w_eff > -5 * Q && w_eff < 0, "W's short is haircut by A: {w_eff}");

    // live oracle: price halves -> W (short) wins, L loses (solvent: large deposit).
    let low = PRICE / 2;
    for _ in 0..3 {
        env.tick(low, lp_b.account);
    }
    for p in all {
        let _ = env.crank(p);
    }
    // the keeper's tag 104 arms the episode (RC9 1: any A below unit); before the bound it closes nothing.
    let w_eff_before = env.eff(w.1);
    let r104 = env.wind_down(w.1);
    eprintln!("tag 104 -> {:?}; episode since slot {}", r104.as_ref().map_err(|e| code(e)), env.episode_since());
    assert_ne!(env.episode_since(), 0, "RC9 1: a shallow bankrupt cut arms the episode");
    assert_eq!(env.eff(w.1), w_eff_before, "not before the bound: W is not wound down");
    let ws = env.portfolio_state(w.1);
    eprintln!("W after price move: capital {} pnl {} reserved {}", ws.capital, ws.pnl, ws.reserved_pnl);
    assert!(ws.pnl > 0, "W is in profit: {}", ws.pnl);
    assert!(!env.adl_one(), "still shallow ADL when W exits");

    let o = close_and_withdraw(&mut env, &w, &lp_b, &all, low, "W short/ADL'd side after dust bankruptcy");
    assert!(o.capital_before > DEPOSIT - 100_000_000, "capital intact (less trade fees)");
    assert!(o.pnl_before > 0, "vacuity: W had a profit to pay out");
    assert_eq!(o.pnl_after, 0, "profit fully paid out");
    assert_eq!(
        o.withdrawn as u128,
        o.capital_before + o.pnl_before as u128,
        "withdrawn == capital + backed pnl (the loser L is solvent; D's 1-atom deficit is not W's)"
    );
}
