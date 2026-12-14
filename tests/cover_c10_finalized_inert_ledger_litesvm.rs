//! gaudit cover-C-10 regression (engine `validate_close_progress_ledger_with_market`): a portfolio
//! that once finished a bankrupt close keeps `close_progress` active + finalized with residual 0
//! for ever (finalized-inert; only `init_empty_in_place` at creation resets it). Before the engine
//! fix (percolator 91676d66) the validator still bound that ledger to the asset's CURRENT
//! `market_id` and to the side of the current leg on that asset, so:
//!   - c10a: after a closed Short bankruptcy the owner could not open a Long (Custom(18));
//!   - c10b: after a single-asset RestartAssetOracle (market_id 1 -> 2) Withdraw, Deposit,
//!     Crank, CloseResolved and ClosePortfolio all failed Custom(18); the stuck portfolio pinned
//!     `materialized_portfolio_count` at 1, so Tag 41 WithdrawInsurance failed Custom(21);
//!   - c10c: after multi-asset slot reuse (RETIRE -> ACTIVATE, market_id 2 -> 3) the owner's healthy
//!     Asset-0 leg could not be closed or cranked (Custom(18)), and in Resolved mode Tag 77 Earn
//!     redemption and Tag 41 failed Custom(21).
//! Under the fix every one of those is an explicit success, and the token amounts paid out are the
//! exact amounts the no-restart controls pay (ctl_a / ctl_b / ctl_c): the exemption creates no
//! value. ctl_d shows a restart without an inert ledger is harmless.
//!
//! c10b / c10c also run their control in the same test and assert the per-recipient payouts are
//! identical. C-15 rule (engine percolator #438, upstream #288), same in the controls and
//! independent of C-10: the $30 insurance spent on Alice's residual backs her loss domain like
//! her own capital, so Bob's Live convert of pnl 150 pays the full +150 (capital 650). Alice's
//! $150 loss (120 capital + 30 insurance) equals Bob's $150 gain and nothing is left in the
//! vault owed to nobody on the books. Before C-15 Bob converted to +120 (capital 620) and the
//! $30 stayed in the vault, which the Earn senior (c10c) then redeemed (~$1,029.999 for $1,000
//! in). Both are pinned exactly below (unattributed 0 / the Earn principal, Earn payout =
//! principal less the 1,000-atom dead-share floor).
//!
//! The C-10 steps use soft checks so a run on the unfixed engine lists every failing exit
//! (Custom(18) and Custom(21)) instead of stopping at the first one.
//!
//! CloseSlab is NOT asserted (gaudit cover-C-10 notes: with these fixtures it fails Custom(21) in
//! the controls for unrelated leftovers); its result is only printed.
//!
//! Real instructions only; the one non-instruction write is funding the owner's own SPL wallet
//! before a Deposit (as in the reviewer harness), never engine state. Runs on the
//! `--features devnet` build (target/deploy/percolator_prog.so, or INDEP_WRAPPER_SO).

mod indep_harness;

use indep_harness::*;
use percolator::{CloseProgressLedgerV16, SideV16, POS_SCALE};
use percolator_prog::{
    ix::{CrankObservationHint, Instruction as ProgInstruction},
    state,
};
use solana_sdk::{
    instruction::AccountMeta,
    program_pack::Pack,
    pubkey::Pubkey,
    signature::{Keypair, Signer},
    system_program,
};
use spl_token::state::Account as TokenAccount;

const DEVNET_WRAPPER_ID: &str = "6kpg2wi7vwkn7E9rvodXSktYRhna8TWjiZrC1dBek6NM";
const PRICE_10: u64 = 10_000_000; // $10.00 (e6)
const PRICE_11_50: u64 = 11_500_000; // $11.50 (e6)
const U: u64 = 1_000_000; // 1 USDC = 10^6 atoms
const UQ: i128 = POS_SCALE as i128; // 1e6 Q = 1 token

const ASSET_ACTION_ACTIVATE: u8 = 0;
const ASSET_ACTION_RETIRE: u8 = 2;
const ASSET_ACTION_SHUTDOWN: u8 = 3;

fn devnet_so() -> std::path::PathBuf {
    std::env::var_os("INDEP_WRAPPER_SO")
        .map(Into::into)
        .unwrap_or_else(|| {
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("target/deploy/percolator_prog.so")
        })
}

fn token_balance(env: &V16CuEnv, pk: &Pubkey) -> u64 {
    let acc = env.svm.get_account(pk).expect("token account exists");
    TokenAccount::unpack(&acc.data)
        .expect("unpack token")
        .amount
}

fn is_finalized_inert(l: &CloseProgressLedgerV16) -> bool {
    l.active && l.finalized && !l.canceled && l.residual_remaining == 0
}

/// Soft assertions: every failed step is recorded with its error, and `finish` panics with the
/// full list, so the unfixed engine shows all of its Custom(18) / Custom(21) exits at once.
struct Checks {
    test: &'static str,
    fails: Vec<String>,
}

impl Checks {
    fn new(test: &'static str) -> Self {
        Self {
            test,
            fails: Vec::new(),
        }
    }

    fn ok(&mut self, label: &str, r: Result<u64, String>) -> bool {
        eprintln!("[{}] {label} -> {r:?}", self.test);
        match r {
            Ok(_) => true,
            Err(e) => {
                self.fails
                    .push(format!("{label}: expected Ok, got Err({e})"));
                false
            }
        }
    }

    fn eq<T: PartialEq + std::fmt::Debug>(&mut self, label: &str, got: T, want: T) {
        if got != want {
            eprintln!("[{}] {label}: got {got:?}, want {want:?}", self.test);
            self.fails
                .push(format!("{label}: got {got:?}, want {want:?}"));
        }
    }

    fn truth(&mut self, label: &str, cond: bool) {
        if !cond {
            eprintln!("[{}] {label}: FALSE", self.test);
            self.fails.push(format!("{label}: false"));
        }
    }

    fn finish(self) {
        if !self.fails.is_empty() {
            panic!(
                "{}: {} check(s) failed:\n  {}",
                self.test,
                self.fails.len(),
                self.fails.join("\n  ")
            );
        }
    }
}

struct C10Env {
    env: V16CuEnv,
    max_assets: u16,
    slot: u64,
    prices: Vec<u64>,
    obs_seq: Vec<u64>,
    ins_topup_seq: Vec<u64>,
    policy_seq: u64,
}

impl C10Env {
    fn new(max_assets: u16) -> Self {
        std::env::set_var("INDEP_WRAPPER_SO", devnet_so());
        std::env::set_var("INDEP_PROGRAM_ID", DEVNET_WRAPPER_ID);
        let mut env = V16CuEnv::new_with_init_params(V16CuMarketParams {
            max_portfolio_assets: max_assets,
            h_min: 0,
            h_max: 10,
            initial_price: PRICE_10,
            min_nonzero_mm_req: 10,
            min_nonzero_im_req: 20,
            maintenance_margin_bps: 500,
            initial_margin_bps: 1_000,
            max_trading_fee_bps: 10_000,
            trade_fee_base_bps: 0,
            liquidation_fee_bps: 0,
            liquidation_fee_cap: 0,
            min_liquidation_abs: 0,
            max_price_move_bps_per_slot: 15,
            max_accrual_dt_slots: 20,
            max_abs_funding_e9_per_slot: 0,
            min_funding_lifetime_slots: 20,
            max_account_b_settlement_chunks: 1,
            max_bankrupt_close_chunks: 1,
            max_bankrupt_close_lifetime_slots: 100,
            maintenance_fee_per_slot: 0,
        });

        let slot = 100u64;
        env.svm.warp_to_slot(slot);
        for a in 0..max_assets {
            env.configure_auth_mark_for_asset_as_admin(a, slot, PRICE_10);
        }

        let mut this = Self {
            env,
            max_assets,
            slot,
            prices: vec![PRICE_10; max_assets as usize],
            obs_seq: vec![10; max_assets as usize],
            ins_topup_seq: vec![0; max_assets as usize],
            policy_seq: 0,
        };
        this.configure_permissionless_resolve(100_000, 1);
        this
    }

    fn send(
        &mut self,
        ix: ProgInstruction,
        metas: Vec<AccountMeta>,
        signers: &[&Keypair],
    ) -> Result<u64, String> {
        self.env.svm.expire_blockhash();
        self.env.send(ix, metas, signers)
    }

    fn asset_market_id(&self, asset_index: usize) -> u64 {
        let mut data = self.env.svm.get_account(&self.env.market).unwrap().data;
        let (_, group) = state::market_view_mut(&mut data).unwrap();
        group.markets[asset_index].engine.asset.market_id.get()
    }

    fn next_market_id(&self) -> u64 {
        let mut data = self.env.svm.get_account(&self.env.market).unwrap().data;
        let (_, group) = state::market_view_mut(&mut data).unwrap();
        group.header.next_market_id.get()
    }

    fn materialized_count(&self) -> u64 {
        let mut data = self.env.svm.get_account(&self.env.market).unwrap().data;
        let (_, group) = state::market_view_mut(&mut data).unwrap();
        group.header.materialized_portfolio_count.get()
    }

    fn total_insurance(&self) -> u128 {
        let mut data = self.env.svm.get_account(&self.env.market).unwrap().data;
        let (_, group) = state::market_view_mut(&mut data).unwrap();
        group.header.insurance.get()
    }

    /// Vault atoms owed to nobody on the books: hdr.vault - insurance - c_tot - pnl_pos_tot.
    /// Also asserts the token vault equals the engine's vault total.
    fn unattributed(&self) -> u128 {
        let mut data = self.env.svm.get_account(&self.env.market).unwrap().data;
        let (_, g) = state::market_view_mut(&mut data).unwrap();
        let h = &g.header;
        assert_eq!(
            self.vault_balance() as u128,
            h.vault.get(),
            "token vault == hdr.vault"
        );
        h.vault.get() - h.insurance.get() - h.c_tot.get() - h.pnl_pos_tot.get()
    }

    fn c_tot(&self) -> u128 {
        let mut data = self.env.svm.get_account(&self.env.market).unwrap().data;
        let (_, group) = state::market_view_mut(&mut data).unwrap();
        group.header.c_tot.get()
    }

    fn vault_balance(&self) -> u64 {
        token_balance(&self.env, &self.env.vault)
    }

    /// Prints the market's money totals next to the vault token balance.
    fn diag(&self, tag: &str) {
        let mut data = self.env.svm.get_account(&self.env.market).unwrap().data;
        let (_, g) = state::market_view_mut(&mut data).unwrap();
        let h = &g.header;
        eprintln!(
            "[diag {tag}] vault_tokens={} hdr.vault={} insurance={} c_tot={} pnl_pos_tot={} \
             backing_provider_earnings_total={} source_fresh_backing_total_num={} \
             insurance_domain_budget_remaining_total={} materialized={}",
            self.vault_balance(),
            h.vault.get(),
            h.insurance.get(),
            h.c_tot.get(),
            h.pnl_pos_tot.get(),
            h.backing_provider_earnings_total.get(),
            h.source_fresh_backing_total_num.get(),
            h.insurance_domain_budget_remaining_total.get(),
            h.materialized_portfolio_count.get(),
        );
    }

    fn ledger(&self, pf: Pubkey) -> CloseProgressLedgerV16 {
        self.env.portfolio_state(pf).close_progress
    }

    fn configure_permissionless_resolve(&mut self, stale_slots: u64, force_close_delay_slots: u64) {
        let admin = self.env.admin.insecure_clone();
        let frontier = state::read_asset_generation_frontier(
            &self.env.svm.get_account(&self.env.market).unwrap().data,
        )
        .unwrap();
        self.policy_seq += 1;
        let seq = self.policy_seq;
        self.send(
            ProgInstruction::ConfigurePermissionlessResolve {
                asset_generation_frontier: frontier,
                stale_slots,
                force_close_delay_slots,
                policy_sequence: seq,
            },
            vec![
                AccountMeta::new_readonly(admin.pubkey(), true),
                AccountMeta::new(self.env.market, false),
            ],
            &[&admin],
        )
        .expect("38 ConfigurePermissionlessResolve");
    }

    fn top_up_insurance_asset0(&mut self, amount: u128) {
        let admin = self.env.admin.insecure_clone();
        let mid = self.asset_market_id(0);
        self.ins_topup_seq[0] += 1;
        let intent_id = self.ins_topup_seq[0];
        let src = self
            .env
            .token_account_for_mint(self.env.mint, admin.pubkey(), amount as u64);
        self.send(
            ProgInstruction::TopUpInsurance {
                market_id: mid,
                intent_id,
                authority_epoch: 0,
                amount,
            },
            vec![
                AccountMeta::new_readonly(admin.pubkey(), true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(src, false),
                AccountMeta::new(self.env.vault, false),
                AccountMeta::new_readonly(spl_token::ID, false),
            ],
            &[&admin],
        )
        .expect("9 TopUpInsurance");
    }

    fn top_up_insurance_domain(&mut self, domain: u16, amount: u128) {
        let admin = self.env.admin.insecure_clone();
        let asset_idx = (domain / 2) as usize;
        let mid = self.asset_market_id(asset_idx);
        self.ins_topup_seq[asset_idx] += 1;
        let intent_id = self.ins_topup_seq[asset_idx];
        let src = self
            .env
            .token_account_for_mint(self.env.mint, admin.pubkey(), amount as u64);
        self.send(
            ProgInstruction::TopUpInsuranceDomain {
                domain,
                market_id: mid,
                intent_id,
                authority_epoch: 0,
                amount,
            },
            vec![
                AccountMeta::new_readonly(admin.pubkey(), true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(src, false),
                AccountMeta::new(self.env.vault, false),
                AccountMeta::new_readonly(spl_token::ID, false),
            ],
            &[&admin],
        )
        .expect("56 TopUpInsuranceDomain");
    }

    fn new_trader(&mut self, usd: u64) -> (Keypair, Pubkey, Pubkey) {
        let user = Keypair::new();
        self.env.ensure_signer_account(user.pubkey());
        let pf = self.env.create_portfolio(&user);
        let ata = self.env.deposit(&user, pf, (usd * U) as u128);
        (user, pf, ata)
    }

    /// Funds the owner's own wallet with `amount` (SPL account write, not engine state), then
    /// deposits exactly that amount; on success the wallet is back where it started.
    fn try_deposit(
        &mut self,
        user: &Keypair,
        pf: Pubkey,
        ata: Pubkey,
        amount: u128,
    ) -> Result<u64, String> {
        let mut acc = self.env.svm.get_account(&ata).unwrap();
        let mut ta = TokenAccount::unpack(&acc.data).unwrap();
        ta.amount = ta.amount.checked_add(amount as u64).unwrap();
        TokenAccount::pack(ta, &mut acc.data).unwrap();
        self.env.svm.set_account(ata, acc).unwrap();
        let (pid_u, seq, _) = self.env.portfolio_identity(pf);
        let r = self.send(
            ProgInstruction::Deposit {
                portfolio_id: pid_u,
                expected_sequence: seq,
                amount,
            },
            vec![
                AccountMeta::new_readonly(user.pubkey(), true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(pf, false),
                AccountMeta::new(ata, false),
                AccountMeta::new(self.env.vault, false),
                AccountMeta::new_readonly(spl_token::ID, false),
            ],
            &[user],
        );
        if r.is_err() {
            // Undo the wallet funding so later amount checks are not skewed by a failed deposit.
            let mut acc = self.env.svm.get_account(&ata).unwrap();
            let mut ta = TokenAccount::unpack(&acc.data).unwrap();
            ta.amount -= amount as u64;
            TokenAccount::pack(ta, &mut acc.data).unwrap();
            self.env.svm.set_account(ata, acc).unwrap();
        }
        r
    }

    fn try_withdraw(
        &mut self,
        user: &Keypair,
        pf: Pubkey,
        ata: Pubkey,
        amount: u128,
    ) -> Result<u64, String> {
        let (pid_u, seq, _) = self.env.portfolio_identity(pf);
        self.send(
            ProgInstruction::Withdraw {
                portfolio_id: pid_u,
                expected_sequence: seq,
                amount,
            },
            vec![
                AccountMeta::new_readonly(user.pubkey(), true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(pf, false),
                AccountMeta::new(ata, false),
                AccountMeta::new(self.env.vault, false),
                AccountMeta::new_readonly(self.env.vault_authority, false),
                AccountMeta::new_readonly(spl_token::ID, false),
            ],
            &[user],
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn try_trade_nocpi(
        &mut self,
        user_a: &Keypair,
        pf_a: Pubkey,
        user_b: &Keypair,
        pf_b: Pubkey,
        asset_index: u16,
        size_q: i128,
        exec_price: u64,
    ) -> Result<u64, String> {
        let (a_id, _, a_ep) = self.env.portfolio_identity(pf_a);
        let (b_id, _, b_ep) = self.env.portfolio_identity(pf_b);
        let mid = self.asset_market_id(asset_index as usize);
        self.send(
            ProgInstruction::TradeNoCpi {
                account_a_portfolio_id: a_id,
                account_a_position_epoch: a_ep,
                account_b_portfolio_id: b_id,
                account_b_position_epoch: b_ep,
                asset_index,
                market_id: mid,
                size_q,
                exec_price,
                fee_bps: 0,
                backing_fee_cap_bps: 0,
            },
            vec![
                AccountMeta::new_readonly(user_a.pubkey(), true),
                AccountMeta::new_readonly(user_b.pubkey(), true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(pf_a, false),
                AccountMeta::new(pf_b, false),
            ],
            &[user_a, user_b],
        )
    }

    fn push_and_crank(
        &mut self,
        asset_index: u16,
        next_price: u64,
        target_pf: Pubkey,
    ) -> Result<u64, String> {
        self.slot += 1;
        let idx = asset_index as usize;
        self.obs_seq[idx] += 1;
        let obs_seq = self.obs_seq[idx];
        let mid = self.asset_market_id(idx);
        self.env.svm.warp_to_slot(self.slot);
        let admin = self.env.admin.insecure_clone();
        self.send(
            ProgInstruction::PushAuthMark {
                asset_index,
                market_id: mid,
                now_slot: self.slot,
                mark_e6: next_price,
                observation_sequence: obs_seq,
            },
            vec![
                AccountMeta::new_readonly(admin.pubkey(), true),
                AccountMeta::new(self.env.market, false),
            ],
            &[&admin],
        )
        .expect("63 PushAuthMark");
        self.prices[idx] = next_price;
        self.crank_pf(asset_index, target_pf)
    }

    fn crank_pf(&mut self, asset_index: u16, target_pf: Pubkey) -> Result<u64, String> {
        let cranker = Keypair::new();
        self.env.ensure_signer_account(cranker.pubkey());
        self.send(
            ProgInstruction::PermissionlessCrank {
                now_slot: self.slot,
                observations: vec![CrankObservationHint {
                    asset_index,
                    oracle_accounts: 0,
                }],
            },
            vec![
                AccountMeta::new_readonly(cranker.pubkey(), true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(target_pf, false),
            ],
            &[&cranker],
        )
    }

    fn step_price_to(&mut self, asset_index: u16, target_price: u64, healthy_pf: Pubkey) {
        let idx = asset_index as usize;
        let mut steps = 0u64;
        while self.prices[idx] != target_price {
            let cur = self.prices[idx];
            let max_step = ((cur as u128) * 14 / 10_000).max(1) as u64;
            let next = if target_price > cur {
                cur.saturating_add(max_step).min(target_price)
            } else {
                cur.saturating_sub(max_step).max(target_price)
            };
            let _ = self.push_and_crank(asset_index, next, healthy_pf);
            steps += 1;
            if steps % 10 == 0 && self.max_assets > 1 {
                for a in 0..self.max_assets {
                    if a != asset_index {
                        let p = self.prices[a as usize];
                        let _ = self.push_and_crank(a, p, healthy_pf);
                    }
                }
            }
        }
    }

    fn push_all_and_crank(&mut self, target_pf: Pubkey) {
        let admin = self.env.admin.insecure_clone();
        let mut obs = Vec::with_capacity(self.max_assets as usize);
        for a in 0..self.max_assets {
            let idx = a as usize;
            let mid = self.asset_market_id(idx);
            let obs_seq = self.env.control_sequences(a).oracle_observation + 1;
            self.obs_seq[idx] = obs_seq;
            self.send(
                ProgInstruction::PushAuthMark {
                    asset_index: a,
                    market_id: mid,
                    now_slot: self.slot,
                    mark_e6: self.prices[idx],
                    observation_sequence: obs_seq,
                },
                vec![
                    AccountMeta::new_readonly(admin.pubkey(), true),
                    AccountMeta::new(self.env.market, false),
                ],
                &[&admin],
            )
            .expect("63 PushAuthMark all assets");
            obs.push(CrankObservationHint {
                asset_index: a,
                oracle_accounts: 0,
            });
        }
        let cranker = Keypair::new();
        self.env.ensure_signer_account(cranker.pubkey());
        let _ = self.send(
            ProgInstruction::PermissionlessCrank {
                now_slot: self.slot,
                observations: obs,
            },
            vec![
                AccountMeta::new_readonly(cranker.pubkey(), true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(target_pf, false),
            ],
            &[&cranker],
        );
    }

    fn warp_and_convert_pnl(&mut self, asset_index: u16, user: &Keypair, pf: Pubkey) {
        self.slot += 12; // > h_max = 10, < max_accrual_dt_slots = 20
        self.env.svm.warp_to_slot(self.slot);
        self.push_all_and_crank(pf);
        let _ = self.crank_pf(asset_index, pf);
        let _ = self.crank_pf(asset_index, pf);
        let pnl = self.env.portfolio_state(pf).pnl;
        if pnl > 0 {
            let (pid_u, _, ep) = self.env.portfolio_identity(pf);
            self.send(
                ProgInstruction::ConvertReleasedPnl {
                    portfolio_id: pid_u,
                    position_epoch: ep,
                    amount: pnl as u128,
                },
                vec![
                    AccountMeta::new_readonly(user.pubkey(), true),
                    AccountMeta::new(self.env.market, false),
                    AccountMeta::new(pf, false),
                ],
                &[user],
            )
            .expect("28 ConvertReleasedPnl");
        }
    }

    /// Bob converts his released PnL, then the backing-bucket authority refills and withdraws the
    /// consumed liened backing (Tag 24 -> Tag 50, net zero tokens) so the asset can be restarted
    /// or retired.
    fn expire_and_convert_bob(&mut self, asset_index: u16, bob: &Keypair, bob_pf: Pubkey) {
        self.warp_and_convert_pnl(asset_index, bob, bob_pf);
        let domain = asset_index * 2 + 1;
        let consumed_atoms = {
            let mut data = self.env.svm.get_account(&self.env.market).unwrap().data;
            let (_, g) = state::market_view_mut(&mut data).unwrap();
            g.markets[asset_index as usize]
                .engine
                .backing_short
                .consumed_liened_backing_num
                .get()
                / 1_000_000
        };
        eprintln!("[diag] consumed_liened_backing atoms={consumed_atoms}");
        self.diag("after convert, before backing refill");
        if consumed_atoms > 0 {
            let admin = self.env.admin.insecure_clone();
            let mid = self.asset_market_id(asset_index as usize);
            let (ledger_pda, _) =
                state::derive_lp_backing_ledger(&self.env.program_id, &self.env.market, domain);
            self.ins_topup_seq[asset_index as usize] += 1;
            let intent_id = self.ins_topup_seq[asset_index as usize];
            let src = self.env.token_account_for_mint(
                self.env.mint,
                admin.pubkey(),
                consumed_atoms as u64,
            );
            let dest = self
                .env
                .token_account_for_mint(self.env.mint, admin.pubkey(), 0);
            self.send(
                ProgInstruction::TopUpBackingBucket {
                    domain,
                    market_id: mid,
                    intent_id,
                    authority_epoch: 0,
                    amount: consumed_atoms,
                    expiry_slot: self.slot + 100,
                },
                vec![
                    AccountMeta::new(admin.pubkey(), true),
                    AccountMeta::new(self.env.market, false),
                    AccountMeta::new(src, false),
                    AccountMeta::new(self.env.vault, false),
                    AccountMeta::new_readonly(spl_token::ID, false),
                    AccountMeta::new(ledger_pda, false),
                    AccountMeta::new_readonly(system_program::ID, false),
                ],
                &[&admin],
            )
            .expect("24 TopUpBackingBucket refill");
            self.send(
                ProgInstruction::WithdrawBackingBucket {
                    domain,
                    market_id: mid,
                    amount: consumed_atoms,
                    authority_epoch: 0,
                },
                vec![
                    AccountMeta::new(admin.pubkey(), true),
                    AccountMeta::new(self.env.market, false),
                    AccountMeta::new(dest, false),
                    AccountMeta::new(self.env.vault, false),
                    AccountMeta::new_readonly(self.env.vault_authority, false),
                    AccountMeta::new_readonly(spl_token::ID, false),
                    AccountMeta::new(ledger_pda, false),
                ],
                &[&admin],
            )
            .expect("50 WithdrawBackingBucket clear");
        }
    }

    fn lifecycle(&mut self, action: u8, asset_index: u16, market_id: u64, initial_price: u64) {
        let admin = self.env.admin.insecure_clone();
        let auth = if action == ASSET_ACTION_ACTIVATE {
            admin.pubkey().to_bytes()
        } else {
            [0; 32]
        };
        self.send(
            ProgInstruction::UpdateAssetLifecycle {
                action,
                asset_index,
                market_id,
                authority_epoch: 0,
                now_slot: self.slot,
                initial_price,
                max_init_fee: 0,
                insurance_authority: auth,
                insurance_operator: auth,
                backing_bucket_authority: auth,
                oracle_authority: auth,
            },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(self.env.market, false),
            ],
            &[&admin],
        )
        .unwrap_or_else(|e| panic!("40 UpdateAssetLifecycle action {action}: {e}"));
    }

    fn shutdown_asset(&mut self, asset_index: u16) {
        self.slot += 2;
        self.env.svm.warp_to_slot(self.slot);
        let mid = self.asset_market_id(asset_index as usize);
        self.lifecycle(ASSET_ACTION_SHUTDOWN, asset_index, mid, 0);
    }

    fn restart_asset_oracle(&mut self, asset_index: u16, initial_price: u64) {
        self.slot += 5;
        self.env.svm.warp_to_slot(self.slot);
        let admin = self.env.admin.insecure_clone();
        let idx = asset_index as usize;
        let mid = self.asset_market_id(idx);
        let seq = self.env.control_sequences(asset_index).oracle_observation + 1;
        self.obs_seq[idx] = seq;
        self.send(
            ProgInstruction::RestartAssetOracle {
                asset_index,
                market_id: mid,
                now_slot: self.slot,
                initial_price,
                observation_sequence: seq,
            },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(self.env.market, false),
            ],
            &[&admin],
        )
        .expect("69 RestartAssetOracle");
        self.prices[idx] = initial_price;
    }

    fn retire_and_reactivate_asset(&mut self, asset_index: u16, initial_price: u64) {
        let idx = asset_index as usize;
        self.slot += 5;
        self.env.svm.warp_to_slot(self.slot);
        let mid = self.asset_market_id(idx);
        self.lifecycle(ASSET_ACTION_RETIRE, asset_index, mid, 0);
        self.slot += 5; // > asset_activation_cooldown_slots = 1
        self.env.svm.warp_to_slot(self.slot);
        let next_mid = self.next_market_id();
        self.lifecycle(ASSET_ACTION_ACTIVATE, asset_index, next_mid, initial_price);
        self.prices[idx] = initial_price;
    }

    fn resolve_market(&mut self) {
        self.slot += 1;
        self.env.svm.warp_to_slot(self.slot);
        self.env.resolve();
    }

    fn try_close_resolved(
        &mut self,
        owner: &Keypair,
        pf: Pubkey,
        dest_ata: Pubkey,
    ) -> Result<u64, String> {
        self.send(
            ProgInstruction::CloseResolved {
                fee_rate_per_slot: 0,
            },
            vec![
                AccountMeta::new_readonly(owner.pubkey(), true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(pf, false),
                AccountMeta::new(dest_ata, false),
                AccountMeta::new(self.env.vault, false),
                AccountMeta::new_readonly(self.env.vault_authority, false),
                AccountMeta::new_readonly(spl_token::ID, false),
            ],
            &[owner],
        )
    }

    fn try_close_portfolio(&mut self, closer: &Keypair, pf: Pubkey) -> Result<u64, String> {
        let (portfolio_id, expected_sequence, position_epoch) = self.env.portfolio_identity(pf);
        self.send(
            ProgInstruction::ClosePortfolio {
                portfolio_id,
                expected_sequence,
                position_epoch,
            },
            vec![
                AccountMeta::new(closer.pubkey(), true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(pf, false),
            ],
            &[closer],
        )
    }

    /// Tag 41 to a fresh admin token account; returns (result, tokens received).
    fn try_withdraw_insurance(&mut self, amount: u128) -> (Result<u64, String>, u64) {
        let admin = self.env.admin.insecure_clone();
        let dest = self
            .env
            .token_account_for_mint(self.env.mint, admin.pubkey(), 0);
        let (stake_pool, _) = Pubkey::find_program_address(
            &[
                percolator_prog::constants::STAKE_POOL_SEED,
                self.env.market.as_ref(),
            ],
            &percolator_prog::constants::STAKE_PROGRAM_ID,
        );
        let r = self.send(
            ProgInstruction::WithdrawInsurance { amount },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(dest, false),
                AccountMeta::new(self.env.vault, false),
                AccountMeta::new_readonly(self.env.vault_authority, false),
                AccountMeta::new_readonly(spl_token::ID, false),
                AccountMeta::new_readonly(stake_pool, false),
            ],
            &[&admin],
        );
        let got = token_balance(&self.env, &dest);
        (r, got)
    }

    /// Diagnostic only (never asserted, see module doc).
    fn try_close_slab(&mut self) -> Result<u64, String> {
        let admin = self.env.admin.insecure_clone();
        let dest = self
            .env
            .token_account_for_mint(self.env.mint, admin.pubkey(), 0);
        let authority_epoch = self.env.control_sequences(0).authority_epoch;
        let data = self.env.svm.get_account(&self.env.market).unwrap().data;
        let aux: Vec<AccountMeta> = percolator_prog::state::close_slab_aux_accounts(
            &self.env.program_id,
            &self.env.market,
            &data,
        )
        .unwrap()
        .into_iter()
        .map(|k| AccountMeta::new(k, false))
        .collect();
        let mut metas = vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(self.env.market, false),
            AccountMeta::new(self.env.vault, false),
            AccountMeta::new_readonly(self.env.vault_authority, false),
            AccountMeta::new(dest, false),
            AccountMeta::new_readonly(spl_token::ID, false),
            AccountMeta::new(self.env.mint, false),
        ];
        metas.extend(aux);
        self.send(
            ProgInstruction::CloseSlab { authority_epoch },
            metas,
            &[&admin],
        )
    }
}

/// Alice ($120) opens Short 100 vs Bob ($500) Long 100 on `asset_index`, the price rises
/// $10 -> $11.50, they close, and one crank settles Alice's $30 residual from domain insurance,
/// leaving Alice finalized-inert (active, finalized, !canceled, residual 0) with domain_side Long.
fn drive_alice_to_finalized_inert(
    c: &mut C10Env,
    asset_index: u16,
    alice: &Keypair,
    alice_pf: Pubkey,
    bob: &Keypair,
    bob_pf: Pubkey,
) {
    c.try_trade_nocpi(
        alice,
        alice_pf,
        bob,
        bob_pf,
        asset_index,
        -100 * UQ,
        PRICE_10,
    )
    .expect("open Alice Short 100");
    c.step_price_to(asset_index, PRICE_11_50, bob_pf);
    c.try_trade_nocpi(
        alice,
        alice_pf,
        bob,
        bob_pf,
        asset_index,
        100 * UQ,
        PRICE_11_50,
    )
    .expect("close Alice Short 100 underwater");

    let pre = c.ledger(alice_pf);
    assert!(
        pre.active && !pre.finalized && pre.residual_remaining == 30 * U as u128,
        "expected active $30 residual close ledger: {pre:?}"
    );
    eprintln!(
        "[diag] before finalize: Bob pnl={} capital={}",
        c.env.portfolio_state(bob_pf).pnl,
        c.env.portfolio_state(bob_pf).capital
    );
    c.diag("before finalize crank");
    c.crank_pf(asset_index, alice_pf)
        .expect("crank finalizes Alice close_progress from domain insurance");
    let _ = c.crank_pf(asset_index, bob_pf);
    eprintln!(
        "[diag] after finalize: Bob pnl={} capital={} Alice ledger={:?}",
        c.env.portfolio_state(bob_pf).pnl,
        c.env.portfolio_state(bob_pf).capital,
        c.ledger(alice_pf)
    );
    c.diag("after finalize crank");

    let post = c.env.portfolio_state(alice_pf);
    assert!(
        is_finalized_inert(&post.close_progress) && post.pnl == 0 && post.capital == 0,
        "expected organic finalized_inert close ledger: {:?}",
        post.close_progress
    );
    assert_eq!(post.close_progress.domain_side, SideV16::Long);
    assert_eq!(
        post.close_progress.asset_index as u16, asset_index,
        "ledger asset"
    );
    assert_eq!(
        post.close_progress.market_id,
        c.asset_market_id(asset_index as usize)
    );
}

// ======================= c10a (I1): Long after a closed Short bankruptcy =======================

#[test]
fn c10a_inert_owner_opens_long_after_closed_short_bankruptcy() {
    let mut k = Checks::new("c10a");
    let mut c = C10Env::new(1);
    c.top_up_insurance_asset0(60 * U as u128);
    let (alice, alice_pf, alice_ata) = c.new_trader(120);
    let (bob, bob_pf, _bob_ata) = c.new_trader(500);
    drive_alice_to_finalized_inert(&mut c, 0, &alice, alice_pf, &bob, bob_pf);
    c.warp_and_convert_pnl(0, &bob, bob_pf);
    c.try_deposit(&alice, alice_pf, alice_ata, 500 * U as u128)
        .expect("Alice fresh $500 deposit");
    assert_eq!(token_balance(&c.env, &alice_ata), 0);

    // Old engine: Custom(18), the ledger's domain_side Long != opposite_side(Long).
    let r = c.try_trade_nocpi(&alice, alice_pf, &bob, bob_pf, 0, 10 * UQ, PRICE_11_50);
    if k.ok("C-10 open LONG +10 after finalized Short close", r) {
        let st = c.env.portfolio_state(alice_pf);
        let leg = active_leg_for_asset(&st, 0);
        k.eq("Alice leg side", leg.side, SideV16::Long);
        k.eq("Alice leg basis_pos_q", leg.basis_pos_q, 10 * UQ);
        k.truth(
            "ledger stays finalized-inert with domain_side Long",
            is_finalized_inert(&st.close_progress)
                && st.close_progress.domain_side == SideV16::Long,
        );
        // Close it at the same price (zero PnL, zero fee).
        let r = c.try_trade_nocpi(&alice, alice_pf, &bob, bob_pf, 0, -10 * UQ, PRICE_11_50);
        k.ok("close the Long", r);
    }
    // Same-side control from the reviewer harness: Short still opens, and closes.
    let r = c.try_trade_nocpi(&alice, alice_pf, &bob, bob_pf, 0, -10 * UQ, PRICE_11_50);
    k.ok("open Short -10 (same side as ledger)", r);
    let r = c.try_trade_nocpi(&alice, alice_pf, &bob, bob_pf, 0, 10 * UQ, PRICE_11_50);
    k.ok("close the Short", r);

    // I4: Alice exits with exactly the $500 she put in, as in ctl_a.
    let st = c.env.portfolio_state(alice_pf);
    k.eq("Alice capital before exit", st.capital, 500 * U as u128);
    k.eq("Alice pnl before exit", st.pnl, 0);
    let r = c.try_withdraw(&alice, alice_pf, alice_ata, st.capital);
    k.ok("withdraw all", r);
    k.eq(
        "Alice wallet after withdraw",
        token_balance(&c.env, &alice_ata),
        500 * U,
    );
    let r = c.try_close_portfolio(&alice, alice_pf);
    k.ok("ClosePortfolio", r);
    k.finish();
}

// ============ c10b (I2) / ctl_b: single asset, RestartAssetOracle vs no restart ============

/// Token amounts that left the vault in the exit phase, per recipient (atoms).
#[derive(Debug, PartialEq, Eq)]
struct Payouts {
    alice: u64,
    charlie: u64,
    earn_senior: u64,
    insurance: u64,
    vault_drop: u64,
}

fn single_asset_exit_flow(test: &'static str, restart: bool) -> Payouts {
    let mut k = Checks::new(test);
    let mut c = C10Env::new(1);
    c.top_up_insurance_asset0(60 * U as u128);
    let (alice, alice_pf, alice_ata) = c.new_trader(120);
    let (bob, bob_pf, bob_ata) = c.new_trader(500);
    drive_alice_to_finalized_inert(&mut c, 0, &alice, alice_pf, &bob, bob_pf);
    c.expire_and_convert_bob(0, &bob, bob_pf);
    c.diag("after Bob converts");
    let bob_st = c.env.portfolio_state(bob_pf);
    let bob_cap = bob_st.capital;
    eprintln!(
        "[diag] Bob capital={} pnl={} wallet={}",
        bob_cap,
        bob_st.pnl,
        token_balance(&c.env, &bob_ata)
    );
    c.try_withdraw(&bob, bob_pf, bob_ata, bob_cap)
        .expect("Bob withdraw");
    c.try_close_portfolio(&bob, bob_pf)
        .expect("Bob ClosePortfolio");
    c.try_deposit(&alice, alice_pf, alice_ata, 200 * U as u128)
        .expect("Alice deposits $200");
    assert_eq!(c.asset_market_id(0), 1);

    if restart {
        c.shutdown_asset(0);
        c.restart_asset_oracle(0, PRICE_11_50);
        assert_eq!(c.asset_market_id(0), 2, "Asset 0 market_id advanced to 2");
    }
    let l = c.ledger(alice_pf);
    assert!(is_finalized_inert(&l) && l.market_id == 1, "{l:?}");

    // Before the exits: $30 insurance left ($60 top-up - $30 spent on Alice's residual) and
    // Alice's $200 as the only capital. C-15 (engine #438): the $30 insurance spend backs Alice's
    // loss domain, so Bob (the winner) converted the full $150 and was paid $650 (before C-15:
    // $620, leaving $30 in the vault owed to nobody). Nothing is owed to nobody now, the same in
    // ctl_b; the exits must leave it so.
    assert_eq!(c.total_insurance(), 30 * U as u128);
    assert_eq!(c.c_tot(), 200 * U as u128, "c_tot = Alice's $200");
    let unattributed0 = c.unattributed();
    k.eq("C-15: no vault atoms owed to nobody", unattributed0, 0);
    eprintln!(
        "[diag] Bob wallet after withdraw={}",
        token_balance(&c.env, &bob_ata)
    );
    c.diag("before exits");
    let vault0 = c.vault_balance();
    assert_eq!(token_balance(&c.env, &alice_ata), 0);

    // Live exits (old engine after restart: Custom(18) each).
    let r = c.try_withdraw(&alice, alice_pf, alice_ata, 10 * U as u128);
    k.ok("C-10 Live Withdraw 10", r);
    k.eq(
        "wallet after Withdraw",
        token_balance(&c.env, &alice_ata),
        10 * U,
    );
    let r = c.try_deposit(&alice, alice_pf, alice_ata, 10 * U as u128);
    k.ok("C-10 Live Deposit 10", r);
    k.eq(
        "wallet after Deposit",
        token_balance(&c.env, &alice_ata),
        10 * U,
    );
    let r = c.crank_pf(0, alice_pf);
    k.ok("C-10 Live Crank Alice", r);
    k.eq(
        "Alice capital after Live exits",
        c.env.portfolio_state(alice_pf).capital,
        200 * U as u128,
    );
    k.eq(
        "vault after Live exits",
        c.vault_balance(),
        vault0 - 10 * U + 10 * U,
    );

    // Resolved exits.
    c.resolve_market();
    let r = c.try_close_resolved(&alice, alice_pf, alice_ata);
    k.ok("C-10 CloseResolved", r);
    k.eq(
        "wallet after CloseResolved (10 + 200)",
        token_balance(&c.env, &alice_ata),
        210 * U,
    );
    let l = c.ledger(alice_pf);
    k.truth(
        "ledger still finalized-inert (market_id 1) before ClosePortfolio",
        is_finalized_inert(&l) && l.market_id == 1,
    );
    let r = c.try_close_portfolio(&alice, alice_pf);
    k.ok("C-10 ClosePortfolio (owner)", r);
    k.eq("materialized_portfolio_count", c.materialized_count(), 0);

    // Tag 41 (old engine after restart: Custom(21), count pinned at 1).
    let (r, got) = c.try_withdraw_insurance(30 * U as u128);
    k.ok("C-10 Tag 41 WithdrawInsurance 30", r);
    k.eq("Tag 41 paid", got, 30 * U);
    k.eq("insurance after Tag 41", c.total_insurance(), 0);
    // Conservation: exactly Alice's 200 + 10 - 10 and insurance's 30 left the vault; nothing
    // else moved.
    k.eq(
        "vault after all exits",
        c.vault_balance(),
        vault0 - 200 * U - 30 * U,
    );
    k.eq(
        "unattributed unchanged by exits",
        c.unattributed(),
        unattributed0,
    );
    let p = Payouts {
        alice: token_balance(&c.env, &alice_ata),
        charlie: 0,
        earn_senior: 0,
        insurance: got,
        vault_drop: vault0 - c.vault_balance(),
    };
    eprintln!("[{test}] payouts {p:?}");
    eprintln!(
        "[{test}] CloseSlab (not asserted) -> {:?}",
        c.try_close_slab()
    );
    k.finish();
    p
}

#[test]
fn c10b_restart_oracle_inert_owner_and_market_exits_succeed() {
    let fixed = single_asset_exit_flow("c10b", true);
    // I4: the exemption pays out exactly what the no-restart control pays.
    let control = single_asset_exit_flow("c10b/ctl_b", false);
    assert_eq!(fixed, control, "c10b payouts must equal ctl_b payouts");
}

#[test]
fn ctl_b_no_restart_all_exits_succeed() {
    single_asset_exit_flow("ctl_b", false);
}

// ============ c10c (I3) / ctl_c: multi-asset slot reuse vs no reuse ============

fn multi_asset_exit_flow(test: &'static str, reuse: bool) -> Payouts {
    let mut k = Checks::new(test);
    let mut c = C10Env::new(2);
    // Exact $30 on Asset 1 Long (domain 2): budget == spent after Alice's bankruptcy, so Asset 1
    // retires cleanly. $200 on Asset 0.
    c.top_up_insurance_domain(2, 30 * U as u128);
    c.top_up_insurance_asset0(200 * U as u128);

    // Non-bound Earn LP vault on Asset 0 (domain 0), $1,000 senior deposit.
    let pid = c.env.program_id;
    let market = c.env.market;
    let admin = c.env.admin.insecure_clone();
    let (registry, _) = state::derive_lp_vault_registry(&pid, &market);
    let (lp_mint, _) = state::derive_lp_vault_mint(&pid, &market);
    let (escrow, _) = state::derive_lp_escrow(&pid, &market);
    let ledger0 = state::derive_lp_backing_ledger(&pid, &market, 0).0;
    let ledger1 = state::derive_lp_backing_ledger(&pid, &market, 1).0;
    c.send(
        ProgInstruction::CreateLpVault {
            fee_share_bps: 0,
            redemption_cooldown_slots: 10,
            oi_reservation_threshold_bps: 0,
            domain: 0,
        },
        vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(market, false),
            AccountMeta::new(registry, false),
            AccountMeta::new(lp_mint, false),
            AccountMeta::new_readonly(system_program::ID, false),
            AccountMeta::new_readonly(spl_token::ID, false),
            AccountMeta::new_readonly(c.env.mint, false),
        ],
        &[&admin],
    )
    .expect("74 CreateLpVault on Asset 0");
    let senior = Keypair::new();
    c.env.ensure_signer_account(senior.pubkey());
    let senior_lp_ata = c.env.token_account_for_mint(lp_mint, senior.pubkey(), 0);
    let senior_usdc_ata = c
        .env
        .token_account_for_mint(c.env.mint, senior.pubkey(), 1_000 * U);
    c.send(
        ProgInstruction::DepositToLpVault {
            amount: (1_000 * U) as u128,
            domain: 0,
        },
        vec![
            AccountMeta::new(senior.pubkey(), true),
            AccountMeta::new(market, false),
            AccountMeta::new(registry, false),
            AccountMeta::new(lp_mint, false),
            AccountMeta::new(senior_lp_ata, false),
            AccountMeta::new(senior_usdc_ata, false),
            AccountMeta::new(c.env.vault, false),
            AccountMeta::new(ledger0, false),
            AccountMeta::new_readonly(spl_token::ID, false),
            AccountMeta::new_readonly(system_program::ID, false),
            AccountMeta::new(ledger1, false),
        ],
        &[&senior],
    )
    .expect("75 DepositToLpVault $1,000");
    assert_eq!(token_balance(&c.env, &senior_usdc_ata), 0);

    // Alice's finalized bankrupt close on Asset 1 (market_id 2).
    let (alice, alice_pf, alice_ata) = c.new_trader(120);
    let (bob, bob_pf, bob_ata) = c.new_trader(500);
    let (charlie, charlie_pf, charlie_ata) = c.new_trader(500);
    assert_eq!(c.asset_market_id(1), 2);
    drive_alice_to_finalized_inert(&mut c, 1, &alice, alice_pf, &bob, bob_pf);
    c.expire_and_convert_bob(1, &bob, bob_pf);
    c.diag("after Bob converts");
    let bob_st = c.env.portfolio_state(bob_pf);
    let bob_cap = bob_st.capital;
    eprintln!(
        "[diag] Bob capital={} pnl={} wallet={}",
        bob_cap,
        bob_st.pnl,
        token_balance(&c.env, &bob_ata)
    );
    c.try_withdraw(&bob, bob_pf, bob_ata, bob_cap)
        .expect("Bob withdraw");
    c.try_close_portfolio(&bob, bob_pf).expect("Bob close");

    // Alice deposits $500 and opens a healthy Long 20 on Asset 0 vs Charlie.
    let _ = c.push_and_crank(0, PRICE_10, charlie_pf);
    c.try_deposit(&alice, alice_pf, alice_ata, 500 * U as u128)
        .expect("Alice deposits $500");
    c.try_trade_nocpi(&alice, alice_pf, &charlie, charlie_pf, 0, 20 * UQ, PRICE_10)
        .expect("Alice opens Long 20 on Asset 0");

    if reuse {
        c.shutdown_asset(1);
        c.retire_and_reactivate_asset(1, PRICE_10);
        assert_eq!(c.asset_market_id(1), 3, "Asset 1 reused with market_id 3");
    }
    assert_eq!(c.asset_market_id(0), 1);
    let l = c.ledger(alice_pf);
    assert!(
        is_finalized_inert(&l) && l.asset_index == 1 && l.market_id == 2,
        "{l:?}"
    );

    // $230 insurance in, $30 spent on Alice's residual -> $200. Capital: Alice $500 + Charlie
    // $500. (Bob was paid $650 as in ctl_b: C-15 books the $30 insured spend into Alice's loss
    // domain, so his convert is full; before C-15 he got $620 and $30 stayed in the vault.)
    assert_eq!(c.total_insurance(), 200 * U as u128);
    assert_eq!(
        c.c_tot(),
        1_000 * U as u128,
        "c_tot = Alice $500 + Charlie $500"
    );
    let unattributed0 = c.unattributed();
    // Vault 2,200 = insurance 200 + c_tot 1,000 + the senior's $1,000 Earn principal (off-book);
    // C-15 leaves no extra $30 owed to nobody (before: 1,030).
    k.eq(
        "C-15: off-book part is exactly the Earn principal",
        unattributed0,
        1_000 * U as u128,
    );
    eprintln!(
        "[diag] Bob wallet after withdraw={}",
        token_balance(&c.env, &bob_ata)
    );
    c.diag("before exits");
    let vault0 = c.vault_balance();

    // Live (old engine after reuse: Custom(18) each).
    let r = c.try_trade_nocpi(
        &alice,
        alice_pf,
        &charlie,
        charlie_pf,
        0,
        -20 * UQ,
        PRICE_10,
    );
    k.ok("C-10 Live close Alice Asset-0 Long 20", r);
    let r = c.crank_pf(0, alice_pf);
    if reuse {
        // Old engine after reuse: Custom(18). (The reuse advanced the clock, so the crank has
        // work to do.)
        k.ok("C-10 Live Crank Alice", r);
    } else {
        // ctl_c cranks in the same slot as the close: Custom(22) EngineNonProgress there is
        // expected and unrelated to C-10; the reviewer's ctl_c did not assert it either.
        eprintln!("[{test}] Crank Alice (not asserted in the control) -> {r:?}");
    }
    let st = c.env.portfolio_state(alice_pf);
    k.truth(
        "Alice has no Asset-0 leg",
        !has_active_leg_for_asset(&st, 0),
    );
    k.eq("Alice capital after close", st.capital, 500 * U as u128);
    k.eq("Alice pnl after close", st.pnl, 0);

    // Resolved.
    c.resolve_market();
    let mut n = 0;
    loop {
        c.try_close_resolved(&charlie, charlie_pf, charlie_ata)
            .expect("Charlie CloseResolved");
        let ps = c.env.portfolio_state(charlie_pf);
        if ps.capital == 0 && ps.pnl == 0 {
            break;
        }
        n += 1;
        assert!(n < 10, "Charlie CloseResolved does not converge");
    }
    c.try_close_portfolio(&charlie, charlie_pf)
        .expect("Charlie ClosePortfolio");
    k.eq("Charlie paid", token_balance(&c.env, &charlie_ata), 500 * U);

    let r = c.try_close_resolved(&alice, alice_pf, alice_ata);
    k.ok("C-10 Alice CloseResolved", r);
    k.eq("Alice paid", token_balance(&c.env, &alice_ata), 500 * U);
    let r = c.try_close_portfolio(&alice, alice_pf);
    k.ok("C-10 Alice ClosePortfolio", r);
    k.eq("materialized_portfolio_count", c.materialized_count(), 0);

    // Tag 76 + Tag 77 Earn senior redemption (old engine after reuse: Custom(21)).
    let shares = token_balance(&c.env, &senior_lp_ata);
    let (redemption_pda, _) = state::derive_lp_redemption(&pid, &registry, &senior.pubkey());
    c.send(
        ProgInstruction::RequestRedeemLpSharesV22 {
            shares: shares as u128,
            min_payout_atoms: 1,
            keeper_ok: 0,
        },
        vec![
            AccountMeta::new(senior.pubkey(), true),
            AccountMeta::new_readonly(registry, false),
            AccountMeta::new_readonly(lp_mint, false),
            AccountMeta::new(senior_lp_ata, false),
            AccountMeta::new(escrow, false),
            AccountMeta::new(redemption_pda, false),
            AccountMeta::new_readonly(spl_token::ID, false),
            AccountMeta::new_readonly(system_program::ID, false),
        ],
        &[&senior],
    )
    .expect("76 RequestRedeemLpShares");
    c.slot += 20;
    c.env.svm.warp_to_slot(c.slot);
    let r77 = c.send(
        ProgInstruction::ExecuteRedemption { domain: 0 },
        vec![
            AccountMeta::new(senior.pubkey(), true),
            AccountMeta::new(market, false),
            AccountMeta::new(registry, false),
            AccountMeta::new(redemption_pda, false),
            AccountMeta::new(lp_mint, false),
            AccountMeta::new(escrow, false),
            AccountMeta::new(c.env.vault, false),
            AccountMeta::new_readonly(c.env.vault_authority, false),
            AccountMeta::new(ledger0, false),
            AccountMeta::new(senior_usdc_ata, false),
            AccountMeta::new_readonly(spl_token::ID, false),
            AccountMeta::new(ledger1, false),
            AccountMeta::new(senior.pubkey(), false),
        ],
        &[&senior],
    );
    k.ok("C-10 Tag 77 ExecuteRedemption", r77);
    let earn_paid = token_balance(&c.env, &senior_usdc_ata);
    // Principal back, less the 1,000-atom dead-share floor (SENIOR_DEAD_SHARES: never-minted
    // shares of the genesis deposit keep 1,000 atoms in the vault). C-15 (engine #438, upstream
    // #288): the $30 insurance spent on Alice's residual backs her loss domain, Bob's Live
    // convert pays the full $150 and nothing is left in the vault for the senior. Before C-15 the
    // $30 stayed in the vault (Bob +120 only) and the senior redeemed ~$1,029.999. Same in ctl_c;
    // c10c also asserts it equals the control.
    k.eq(
        "Earn senior paid (principal less dead-share floor)",
        earn_paid,
        1_000 * U - 1_000,
    );

    // Tag 41 (old engine after reuse: Custom(21)).
    let (r41, got) = c.try_withdraw_insurance(100 * U as u128);
    k.ok("C-10 Tag 41 WithdrawInsurance 100", r41);
    k.eq("Tag 41 paid", got, 100 * U);
    k.eq(
        "insurance after Tag 41",
        c.total_insurance(),
        100 * U as u128,
    );
    // Conservation: exactly Alice 500 + Charlie 500 + the Earn payout + Tag 41 100 left the
    // vault, and the Earn payout came out of the off-book part (Earn assets are not in
    // insurance / c_tot), nothing else.
    let vault_end = c.vault_balance();
    k.eq(
        "vault after all exits",
        vault_end as u128,
        vault0 as u128 - (1_100 * U) as u128 - earn_paid as u128,
    );
    k.eq(
        "off-book part drops by exactly the Earn payout",
        c.unattributed(),
        unattributed0.saturating_sub(earn_paid as u128),
    );
    let p = Payouts {
        alice: token_balance(&c.env, &alice_ata),
        charlie: token_balance(&c.env, &charlie_ata),
        earn_senior: earn_paid,
        insurance: got,
        vault_drop: vault0.saturating_sub(vault_end),
    };
    eprintln!("[{test}] payouts {p:?}");
    eprintln!(
        "[{test}] CloseSlab (not asserted) -> {:?}",
        c.try_close_slab()
    );
    k.finish();
    p
}

#[test]
fn c10c_slot_reuse_asset0_leg_and_resolved_exits_succeed() {
    let fixed = multi_asset_exit_flow("c10c", true);
    // I4: the exemption pays out exactly what the no-reuse control pays.
    let control = multi_asset_exit_flow("c10c/ctl_c", false);
    assert_eq!(fixed, control, "c10c payouts must equal ctl_c payouts");
}

#[test]
fn ctl_c_no_reuse_all_exits_succeed() {
    multi_asset_exit_flow("ctl_c", false);
}

// ================= reviewer controls a / d (no inert-ledger binding involved) =================

#[test]
fn ctl_a_inert_portfolio_can_withdraw_close_and_reopen_before_restart() {
    let mut c = C10Env::new(1);
    c.top_up_insurance_asset0(60 * U as u128);
    let (alice, alice_pf, alice_ata) = c.new_trader(120);
    let (bob, bob_pf, _bob_ata) = c.new_trader(500);
    drive_alice_to_finalized_inert(&mut c, 0, &alice, alice_pf, &bob, bob_pf);
    c.warp_and_convert_pnl(0, &bob, bob_pf);
    c.try_deposit(&alice, alice_pf, alice_ata, 500 * U as u128)
        .expect("deposit");
    let cap = c.env.portfolio_state(alice_pf).capital;
    assert_eq!(cap, 500 * U as u128);
    c.try_withdraw(&alice, alice_pf, alice_ata, cap)
        .expect("withdraw all");
    assert_eq!(token_balance(&c.env, &alice_ata), 500 * U);
    c.try_close_portfolio(&alice, alice_pf)
        .expect("ClosePortfolio of flat finalized-inert portfolio");
    let (alice2, alice2_pf, _a2) = c.new_trader(500);
    c.try_trade_nocpi(&alice2, alice2_pf, &bob, bob_pf, 0, 10 * UQ, PRICE_11_50)
        .expect("fresh portfolio long ok");
}

#[test]
fn ctl_d_no_inert_ledger_restart_is_harmless() {
    // Same restart as c10b but Alice never went bankrupt (no close_progress ledger).
    let mut c = C10Env::new(1);
    c.top_up_insurance_asset0(60 * U as u128);
    let (alice, alice_pf, alice_ata) = c.new_trader(200);
    assert!(!c.ledger(alice_pf).active);
    c.shutdown_asset(0);
    c.restart_asset_oracle(0, PRICE_11_50);
    assert_eq!(c.asset_market_id(0), 2);
    c.try_withdraw(&alice, alice_pf, alice_ata, 10 * U as u128)
        .expect("ctl_d withdraw");
    c.try_deposit(&alice, alice_pf, alice_ata, 10 * U as u128)
        .expect("ctl_d deposit");
    assert_eq!(token_balance(&c.env, &alice_ata), 10 * U);
    c.resolve_market();
    c.try_close_resolved(&alice, alice_pf, alice_ata)
        .expect("ctl_d CloseResolved");
    assert_eq!(token_balance(&c.env, &alice_ata), 210 * U);
    c.try_close_portfolio(&alice, alice_pf)
        .expect("ctl_d ClosePortfolio");
    assert_eq!(c.materialized_count(), 0);
    let (r, got) = c.try_withdraw_insurance(30 * U as u128);
    r.expect("ctl_d Tag 41 WithdrawInsurance 30");
    assert_eq!(got, 30 * U);
    eprintln!(
        "[ctl_d] CloseSlab (not asserted) -> {:?}",
        c.try_close_slab()
    );
}
