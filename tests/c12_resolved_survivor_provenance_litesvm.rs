//! gaudit cover-C-12 regression (engine `resolved_bankruptcy_attribution`): at the Resolved close
//! an account's sole surviving leg pays its deficit only when the loss is on record as that leg's
//! own loss domain. A deficit realized by a leg closed before resolution (another asset), or by
//! more than one domain (unattributable), is written off account-locally, exactly as when both
//! legs are still open (c12d). Before the engine fix c12a-c showed the survivor's domain paying:
//! SOL insurance 1000 -> 920, Bob 700 (c12a); Charlie 500 -> 420, Bob 700 (c12b); SOL insurance
//! 920, Bob1+Bob2 1200 (c12c). Spec req 5 and 27.
//!
//! Real instructions only (TradeNoCpi, PushAuthMark, PermissionlessCrank, ResolveMarket,
//! CloseResolved); no state patching. Runs on the `--features devnet` build
//! (target/deploy/percolator_prog.so, or INDEP_WRAPPER_SO).

mod indep_harness;

use indep_harness::*;
use percolator::POS_SCALE;
use percolator_prog::{
    ix::{CrankObservationHint, Instruction as ProgInstruction},
    state,
};
use solana_sdk::{
    account::Account,
    instruction::AccountMeta,
    program_option::COption,
    program_pack::Pack,
    pubkey::Pubkey,
    signature::{Keypair, Signer},
};
use spl_token::state::{Account as TokenAccount, AccountState, Mint};

const DEVNET_WRAPPER_ID: &str = "6kpg2wi7vwkn7E9rvodXSktYRhna8TWjiZrC1dBek6NM";
const PRICE_10: u64 = 10_000_000; // $10.00 (e6)
const PRICE_12: u64 = 12_000_000; // $12.00 (e6)
const U: u64 = 1_000_000; // 1 USDC = 10^6 atoms
const UQ: i128 = POS_SCALE as i128; // 1e6 Q = 1 token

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
    TokenAccount::unpack(&acc.data).expect("unpack token").amount
}

struct C12Env {
    env: V16CuEnv,
    slot: u64,
    prices: Vec<u64>,
    ins_topup_seq: Vec<u64>,
    policy_seq: u64,
}

impl C12Env {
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
            max_price_move_bps_per_slot: 60,
            max_accrual_dt_slots: 5,
            max_abs_funding_e9_per_slot: 0,
            min_funding_lifetime_slots: 5,
            max_account_b_settlement_chunks: 1,
            max_bankrupt_close_chunks: 1,
            max_bankrupt_close_lifetime_slots: 1_000,
            maintenance_fee_per_slot: 0,
        });

        let slot = 100u64;
        env.svm.warp_to_slot(slot);
        for a in 0..max_assets {
            env.configure_auth_mark_for_asset_as_admin(a, slot, PRICE_10);
        }

        let mut this = Self {
            env,
            slot,
            prices: vec![PRICE_10; max_assets as usize],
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

    fn total_insurance(&self) -> u128 {
        let mut data = self.env.svm.get_account(&self.env.market).unwrap().data;
        let (_, group) = state::market_view_mut(&mut data).unwrap();
        group.header.insurance.get()
    }

    fn domain_insurance_spent(&self, asset_index: usize, long_domain: bool) -> u128 {
        let mut data = self.env.svm.get_account(&self.env.market).unwrap().data;
        let (_, group) = state::market_view_mut(&mut data).unwrap();
        let slot = &group.markets[asset_index].engine;
        if long_domain {
            slot.insurance_domain_spent_long.get()
        } else {
            slot.insurance_domain_spent_short.get()
        }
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

    fn trade_nocpi(
        &mut self,
        user_a: &Keypair,
        pf_a: Pubkey,
        user_b: &Keypair,
        pf_b: Pubkey,
        asset_index: u16,
        size_q: i128,
        exec_price: u64,
    ) {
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
        .expect("6 TradeNoCpi");
    }

    fn push_and_crank(&mut self, asset_index: u16, next_price: u64, target_pf: Pubkey) {
        self.slot += 1;
        let idx = asset_index as usize;
        let obs_seq = self.env.control_sequences(asset_index).oracle_observation + 1;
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
        let cranker = Keypair::new();
        self.env.ensure_signer_account(cranker.pubkey());
        let _ = self.send(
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
        );
    }

    fn step_price_to(&mut self, asset_index: u16, target_price: u64, healthy_pf: Pubkey) {
        let idx = asset_index as usize;
        let n_assets = self.prices.len();
        while self.prices[idx] != target_price {
            let cur = self.prices[idx];
            let max_step = ((cur as u128) * 50 / 10_000).max(1) as u64;
            let next = if target_price > cur {
                cur.saturating_add(max_step).min(target_price)
            } else {
                cur.saturating_sub(max_step).max(target_price)
            };
            self.slot += 1;
            self.env.svm.warp_to_slot(self.slot);
            self.prices[idx] = next;
            let admin = self.env.admin.insecure_clone();
            let mut obs = Vec::with_capacity(n_assets);
            for a in 0..n_assets {
                let a_u16 = a as u16;
                let mid = self.asset_market_id(a);
                let obs_seq = self.env.control_sequences(a_u16).oracle_observation + 1;
                self.send(
                    ProgInstruction::PushAuthMark {
                        asset_index: a_u16,
                        market_id: mid,
                        now_slot: self.slot,
                        mark_e6: self.prices[a],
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
                    asset_index: a_u16,
                    oracle_accounts: 0,
                });
            }
            let cranker = Keypair::new();
            self.env.ensure_signer_account(cranker.pubkey());
            self.send(
                ProgInstruction::PermissionlessCrank {
                    now_slot: self.slot,
                    observations: obs,
                },
                vec![
                    AccountMeta::new_readonly(cranker.pubkey(), true),
                    AccountMeta::new(self.env.market, false),
                    AccountMeta::new(healthy_pf, false),
                ],
                &[&cranker],
            )
            .expect("5 PermissionlessCrank all assets");
        }
    }

    fn step_two_assets_to(&mut self, a1: u16, a2: u16, target_price: u64, healthy_pf: Pubkey) {
        let i1 = a1 as usize;
        let i2 = a2 as usize;
        let n_assets = self.prices.len();
        while self.prices[i1] != target_price || self.prices[i2] != target_price {
            for idx in [i1, i2] {
                let cur = self.prices[idx];
                let max_step = ((cur as u128) * 50 / 10_000).max(1) as u64;
                self.prices[idx] = if target_price > cur {
                    cur.saturating_add(max_step).min(target_price)
                } else {
                    cur.saturating_sub(max_step).max(target_price)
                };
            }
            self.slot += 1;
            self.env.svm.warp_to_slot(self.slot);
            let admin = self.env.admin.insecure_clone();
            let mut obs = Vec::with_capacity(n_assets);
            for a in 0..n_assets {
                let a_u16 = a as u16;
                let mid = self.asset_market_id(a);
                let obs_seq = self.env.control_sequences(a_u16).oracle_observation + 1;
                self.send(
                    ProgInstruction::PushAuthMark {
                        asset_index: a_u16,
                        market_id: mid,
                        now_slot: self.slot,
                        mark_e6: self.prices[a],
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
                    asset_index: a_u16,
                    oracle_accounts: 0,
                });
            }
            let cranker = Keypair::new();
            self.env.ensure_signer_account(cranker.pubkey());
            self.send(
                ProgInstruction::PermissionlessCrank {
                    now_slot: self.slot,
                    observations: obs,
                },
                vec![
                    AccountMeta::new_readonly(cranker.pubkey(), true),
                    AccountMeta::new(self.env.market, false),
                    AccountMeta::new(healthy_pf, false),
                ],
                &[&cranker],
            )
            .expect("5 PermissionlessCrank all assets");
        }
    }

    fn resolve_market(&mut self) {
        self.slot += 2;
        self.env.svm.warp_to_slot(self.slot);
        let admin = self.env.admin.insecure_clone();
        let frontier = state::read_asset_generation_frontier(
            &self.env.svm.get_account(&self.env.market).unwrap().data,
        )
        .unwrap();
        self.send(
            ProgInstruction::ResolveMarket {
                asset_generation_frontier: frontier,
                authority_epoch: 0,
            },
            vec![
                AccountMeta::new_readonly(admin.pubkey(), true),
                AccountMeta::new(self.env.market, false),
            ],
            &[&admin],
        )
        .expect("19 ResolveMarket");
    }

    fn close_resolved(&mut self, user: &Keypair, pf: Pubkey, ata: Pubkey) {
        for _ in 0..8 {
            let st = self.env.portfolio_state(pf);
            if st.capital == 0
                && st.pnl == 0
                && st.active_bitmap.iter().all(|&w| w == 0)
                && !(st.resolved_payout_receipt.present && !st.resolved_payout_receipt.finalized)
            {
                break;
            }
            self.send(
                ProgInstruction::CloseResolved {
                    fee_rate_per_slot: 0,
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
            .expect("30 CloseResolved");
        }
    }
}

#[test]
fn c12a_other_asset_deficit_does_not_spend_survivor_insurance() {
    let mut c = C12Env::new(2);
    // Asset 0 (SOL) has $1,000 Insurance ($500 Long domain 0 + $500 Short domain 1).
    // Asset 1 (MEME) has $0 Insurance.
    c.top_up_insurance_asset0(1_000 * U as u128);

    let (alice, alice_pf, alice_ata) = c.new_trader(120);
    let (bob, bob_pf, bob_ata) = c.new_trader(500);
    let (charlie, charlie_pf, charlie_ata) = c.new_trader(500);

    // Alice opens SOL Long 10 vs Charlie AND MEME Short 100 vs Bob.
    c.trade_nocpi(&alice, alice_pf, &charlie, charlie_pf, 0, 10 * UQ, PRICE_10);
    c.trade_nocpi(&alice, alice_pf, &bob, bob_pf, 1, -100 * UQ, PRICE_10);

    // MEME rises $10 -> $12 (SOL price NEVER moves: stays $10.00!).
    c.step_price_to(1, PRICE_12, bob_pf);

    // Alice & Bob close MEME -> Alice has capital=0, pnl=-$80, liquidation_lock=true,
    // loss_provenance=Domain(3) (MEME Short), sole surviving leg = SOL Long 10 ($0 loss on SOL!).
    c.trade_nocpi(&alice, alice_pf, &bob, bob_pf, 1, 100 * UQ, PRICE_12);
    let a_pre = c.env.portfolio_state(alice_pf);
    assert_eq!(a_pre.capital, 0);
    assert_eq!(a_pre.pnl, -(80 * U as i128));
    assert!(a_pre.liquidation_lock);
    assert!(!a_pre.close_progress.active);

    // ResolveMarket -> CloseResolved(Alice): the -$80 is on record as MEME short's (domain 3), not
    // the SOL long survivor's: written off account-locally, SOL insurance untouched.
    c.resolve_market();
    c.close_resolved(&alice, alice_pf, alice_ata);

    let ins_after = c.total_insurance();
    let sol_spent = c.domain_insurance_spent(0, false);
    eprintln!(
        "[C-12A] SOL (asset 0) insurance after Alice CloseResolved: 1000M -> {ins_after}, sol_spent_short={sol_spent}"
    );
    assert_eq!(ins_after, 1_000 * U as u128, "SOL insurance must not pay MEME's deficit");
    assert_eq!(sol_spent, 0);

    // Close Charlie (500 back) and Bob: Bob gets 620 (his 500 + Alice's 120), the MEME deficit is his side's.
    c.close_resolved(&charlie, charlie_pf, charlie_ata);
    c.close_resolved(&bob, bob_pf, bob_ata);
    let bob_wallet = token_balance(&c.env, &bob_ata);
    let charlie_wallet = token_balance(&c.env, &charlie_ata);
    eprintln!(
        "[C-12A] Bob={bob_wallet} (Alice+Bob deposited 620), Charlie={charlie_wallet}"
    );
    assert_eq!(bob_wallet, 620 * U, "MEME winner Bob bears MEME's deficit (620 = Alice+Bob in)");
    assert_eq!(charlie_wallet, 500 * U);
}

#[test]
fn c12b_other_asset_deficit_is_not_booked_on_survivor_counterparty() {
    let mut c = C12Env::new(2);
    // $0 Insurance on both SOL and MEME!
    assert_eq!(c.total_insurance(), 0);

    let (alice, alice_pf, alice_ata) = c.new_trader(120);
    let (bob, bob_pf, bob_ata) = c.new_trader(500);
    let (charlie, charlie_pf, charlie_ata) = c.new_trader(500);

    // Charlie only trades SOL short 10 @ $10.00 (never touches MEME).
    // SOL price NEVER MOVES ($10.00 -> $10.00)!
    c.trade_nocpi(&alice, alice_pf, &charlie, charlie_pf, 0, 10 * UQ, PRICE_10);
    c.trade_nocpi(&alice, alice_pf, &bob, bob_pf, 1, -100 * UQ, PRICE_10);

    c.step_price_to(1, PRICE_12, bob_pf);
    c.trade_nocpi(&alice, alice_pf, &bob, bob_pf, 1, 100 * UQ, PRICE_12);

    // ResolveMarket -> CloseResolved(Alice): no B is booked on SOL short Charlie for MEME's deficit.
    c.resolve_market();
    c.close_resolved(&alice, alice_pf, alice_ata);
    c.close_resolved(&charlie, charlie_pf, charlie_ata);
    c.close_resolved(&bob, bob_pf, bob_ata);

    let charlie_wallet = token_balance(&c.env, &charlie_ata);
    let bob_wallet = token_balance(&c.env, &bob_ata);
    eprintln!(
        "[C-12B] SOL short Charlie={charlie_wallet}, MEME winner Bob={bob_wallet}"
    );
    assert_eq!(charlie_wallet, 500 * U, "SOL short Charlie (flat SOL) is not haircut for MEME");
    assert_eq!(bob_wallet, 620 * U, "MEME winner Bob bears MEME's deficit");
}

#[test]
fn c12c_unattributable_deficit_does_not_spend_survivor_insurance() {
    let mut c = C12Env::new(3);
    // Asset 0 (SOL) has $1,000 Insurance ($500 + $500); MEME1 (Asset 1) & MEME2 (Asset 2) have $0.
    c.top_up_insurance_asset0(1_000 * U as u128);

    let (alice, alice_pf, alice_ata) = c.new_trader(120);
    let (bob1, bob1_pf, bob1_ata) = c.new_trader(500);
    let (bob2, bob2_pf, bob2_ata) = c.new_trader(500);
    let (charlie, charlie_pf, charlie_ata) = c.new_trader(500);

    // Alice opens SOL Long 10 ($10 IM) + MEME1 Short 75 ($75 IM) + MEME2 Short 25 ($25 IM).
    eprintln!("[C-12C] open asset 0");
    c.trade_nocpi(&alice, alice_pf, &charlie, charlie_pf, 0, 10 * UQ, PRICE_10);
    eprintln!("[C-12C] open asset 1");
    c.trade_nocpi(&alice, alice_pf, &bob1, bob1_pf, 1, -75 * UQ, PRICE_10);
    eprintln!("[C-12C] open asset 2");
    c.trade_nocpi(&alice, alice_pf, &bob2, bob2_pf, 2, -25 * UQ, PRICE_10);

    // Step BOTH MEME1 and MEME2 to $12.00 IN LOCKSTEP so BOTH assets have dt == 0.
    // Because Alice holds 3 active legs (== WRAPPER_PRE_CRANK_MIN_LEGS = 3), 1st PermissionlessCrank
    // refreshes Alice (settling both MEME1 -$150 and MEME2 -$50 -> capital=0, pnl=-$80,
    // loss_provenance=UNATTRIBUTABLE, liquidation_lock=true) AND liquidates 1 underwater leg
    // (dropping Alice to 2 legs < 3), after which any remaining MEME leg closes cleanly via TradeNoCpi,
    // leaving Alice with ONLY SOL Long 10, capital=0, pnl=-$80, loss_provenance=UNATTRIBUTABLE!
    eprintln!("[C-12C] step assets 1+2 in lockstep");
    c.step_two_assets_to(1, 2, PRICE_12, bob1_pf);
    {
        let cranker = Keypair::new();
        c.env.ensure_signer_account(cranker.pubkey());
        c.send(
            ProgInstruction::PermissionlessCrank {
                now_slot: c.slot,
                observations: vec![],
            },
            vec![
                AccountMeta::new_readonly(cranker.pubkey(), true),
                AccountMeta::new(c.env.market, false),
                AccountMeta::new(alice_pf, false),
            ],
            &[&cranker],
        )
        .expect("5 PermissionlessCrank refresh/liq Alice 3-leg portfolio");
    }
    let alice_legs_post_crank = {
        let data = c.env.svm.get_account(&alice_pf).unwrap().data;
        state::portfolio_position_vector(&data).unwrap()
    };
    eprintln!("[C-12C] Alice legs after crank: {alice_legs_post_crank:?}");
    for &(asset_idx, _mid, _side, q) in &alice_legs_post_crank {
        if asset_idx == 1 && q != 0 {
            eprintln!("[C-12C] close remaining asset 1 (q={q})");
            c.trade_nocpi(&alice, alice_pf, &bob1, bob1_pf, 1, -q, PRICE_12);
        } else if asset_idx == 2 && q != 0 {
            eprintln!("[C-12C] close remaining asset 2 (q={q})");
            c.trade_nocpi(&alice, alice_pf, &bob2, bob2_pf, 2, -q, PRICE_12);
        }
    }

    let a_pre = c.env.portfolio_state(alice_pf);
    assert_eq!(a_pre.capital, 0);
    assert_eq!(a_pre.pnl, -(80 * U as i128));
    assert!(a_pre.liquidation_lock);

    // ResolveMarket -> CloseResolved(Alice): an unattributable deficit is charged to no domain.
    c.resolve_market();
    c.close_resolved(&alice, alice_pf, alice_ata);
    assert_eq!(c.total_insurance(), 1_000 * U as u128, "SOL insurance must not pay an unattributable deficit");
    assert_eq!(c.domain_insurance_spent(0, false), 0);

    c.close_resolved(&charlie, charlie_pf, charlie_ata);
    c.close_resolved(&bob1, bob1_pf, bob1_ata);
    c.close_resolved(&bob2, bob2_pf, bob2_ata);
    let combined_bob = token_balance(&c.env, &bob1_ata) + token_balance(&c.env, &bob2_ata);
    eprintln!("[C-12C] Bob1+Bob2={combined_bob} vs 1120 in");
    assert_eq!(combined_bob, 1_120 * U, "MEME winners bear the deficit (1120 = Alice+Bob1+Bob2 in)");
    assert_eq!(token_balance(&c.env, &charlie_ata), 500 * U);
}

#[test]
fn c12d_control_both_legs_open_at_resolve_writes_off() {
    let mut c = C12Env::new(2);
    // Identical setup to C-12A (SOL has $1,000 Insurance = $500+$500, MEME has $0),
    // EXCEPT Alice does NOT close MEME before ResolveMarket (Spec Req 27 close-order control).
    c.top_up_insurance_asset0(1_000 * U as u128);

    let (alice, alice_pf, alice_ata) = c.new_trader(120);
    let (bob, bob_pf, bob_ata) = c.new_trader(500);
    let (charlie, charlie_pf, charlie_ata) = c.new_trader(500);

    c.trade_nocpi(&alice, alice_pf, &charlie, charlie_pf, 0, 10 * UQ, PRICE_10);
    c.trade_nocpi(&alice, alice_pf, &bob, bob_pf, 1, -100 * UQ, PRICE_10);
    c.step_price_to(1, PRICE_12, bob_pf);

    // ResolveMarket while BOTH legs are still open on Alice:
    c.resolve_market();
    c.close_resolved(&alice, alice_pf, alice_ata);

    // With 2 legs open, `resolved_bankruptcy_attribution` returns None -> SOL Insurance 100% untouched!
    assert_eq!(c.total_insurance(), 1_000 * U as u128, "SOL Insurance untouched when both legs open");
    assert_eq!(c.domain_insurance_spent(0, false), 0);

    c.close_resolved(&charlie, charlie_pf, charlie_ata);
    c.close_resolved(&bob, bob_pf, bob_ata);
    let bob_wallet = token_balance(&c.env, &bob_ata);
    eprintln!("[C-12D CONTROL] Bob={bob_wallet}");
    assert_eq!(bob_wallet, 620 * U);
    assert_eq!(token_balance(&c.env, &charlie_ata), 500 * U);
}
