//! C-15 (upstream aeyakovenko/percolator#288; engine fix percolator #438 c005f572) on the real
//! devnet SBF wrapper. Ported from the gaudit cover-C-15 reviewer repro (real instructions only, no
//! state patching), with the assertions turned to the fixed outcome.
//!
//! Alice $120 long 10 vs Carol $100 short 10 at $100; price to $200. Carol's $1,000 loss is paid
//! $100 by her capital and $900 by market insurance (domain 0, $2,000 -> spent $900).
//!
//! Before the fix the $900 stayed in claim-free residual: Alice's Live ConvertReleasedPnl (tag 28)
//! credited $100 and burned her $1,000 face (paid $220), and CloseSlab recredited the $900 to
//! insurance ($3,100 -> $4,000). Waiting for resolution paid her $1,120 (c15b).
//!
//! After the fix the insurance payment backs Carol's loss domain (d1) like her capital, so:
//!   - c15a: after the liquidation d1 holds $1,000; the Live convert pays $1,000; Alice gets $1,120;
//!     insurance ends at $3,100 (paid the $900 once, nothing recredited).
//!   - c15b: control, resolve first: Alice $1,120, insurance $3,100 (unchanged by the fix).
//!   - c15c: two winners, one converts in Live, one waits: both get $600; insurance $3,100.
//!
//! Needs the `--features devnet` build (target/deploy/percolator_prog.so, or INDEP_WRAPPER_SO).
#![cfg(not(kani))]
#![allow(dead_code, unused_imports, unused_variables, unused_mut, clippy::all)]

mod indep_harness;

use indep_harness::*;
use percolator::{BOUND_SCALE, POS_SCALE};
use percolator_prog::{
    ix::{CrankObservationHint, Instruction as ProgInstruction},
    state,
};
use solana_sdk::{
    instruction::AccountMeta,
    program_pack::Pack,
    pubkey::Pubkey,
    signature::{Keypair, Signer},
};
use spl_token::state::Account as TokenAccount;

const PRICE0: u64 = 100_000_000; // $100.00 (e6)
const PRICE1: u64 = 200_000_000; // $200.00 (e6)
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
    TokenAccount::unpack(&acc.data)
        .expect("unpack token")
        .amount
}

fn base_market(ins_per_domain_usd: u64) -> (V16CuEnv, u64, u64, u64) {
    std::env::set_var("INDEP_WRAPPER_SO", devnet_so());
    let mut env = V16CuEnv::new_with_init_params(V16CuMarketParams {
        max_portfolio_assets: 1,
        h_min: 0,
        h_max: 10,
        initial_price: PRICE0,
        min_nonzero_mm_req: 10,
        min_nonzero_im_req: 20,
        maintenance_margin_bps: 500, // 5%
        initial_margin_bps: 800,     // 8%
        max_trading_fee_bps: 10_000,
        trade_fee_base_bps: 0,
        liquidation_fee_bps: 0,
        liquidation_fee_cap: 0,
        min_liquidation_abs: 0,
        max_price_move_bps_per_slot: 400, // 4%/slot -> 400 * 1 = 400 <= 500 bps MM
        max_accrual_dt_slots: 1,
        max_abs_funding_e9_per_slot: 0,
        min_funding_lifetime_slots: 1,
        max_account_b_settlement_chunks: 1,
        max_bankrupt_close_chunks: 1,
        max_bankrupt_close_lifetime_slots: 1_000_000,
        maintenance_fee_per_slot: 0,
    });
    let slot = 100u64;
    env.svm.warp_to_slot(slot);
    env.configure_auth_mark_for_asset_as_admin(0, slot, PRICE0);

    let admin = env.admin.insecure_clone();
    let ins_total = ins_per_domain_usd * 2 * U;
    let ins_src = env.token_account_for_mint(env.mint, admin.pubkey(), ins_total);
    env.send(
        ProgInstruction::TopUpInsurance {
            market_id: 1,
            intent_id: 1,
            authority_epoch: 0,
            amount: ins_total as u128,
        },
        vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(env.market, false),
            AccountMeta::new(ins_src, false),
            AccountMeta::new(env.vault, false),
            AccountMeta::new_readonly(spl_token::ID, false),
        ],
        &[&admin],
    )
    .expect("9 TopUpInsurance");
    (env, slot, PRICE0, 10u64)
}

fn push_mark(env: &mut V16CuEnv, slot: u64, obs_seq: &mut u64, next_price: u64) {
    *obs_seq += 1;
    let admin = env.admin.insecure_clone();
    env.svm.expire_blockhash();
    env.send(
        ProgInstruction::PushAuthMark {
            asset_index: 0,
            market_id: 1,
            now_slot: slot,
            mark_e6: next_price,
            observation_sequence: *obs_seq,
        },
        vec![
            AccountMeta::new_readonly(admin.pubkey(), true),
            AccountMeta::new(env.market, false),
        ],
        &[&admin],
    )
    .expect("63 PushAuthMark");
}

fn crank_pf(env: &mut V16CuEnv, slot: u64, pf: Pubkey) {
    let cranker = Keypair::new();
    env.ensure_signer_account(cranker.pubkey());
    env.svm.expire_blockhash();
    env.send(
        ProgInstruction::PermissionlessCrank {
            now_slot: slot,
            observations: vec![CrankObservationHint {
                asset_index: 0,
                oracle_accounts: 0,
            }],
        },
        vec![
            AccountMeta::new(cranker.pubkey(), true),
            AccountMeta::new(env.market, false),
            AccountMeta::new(pf, false),
        ],
        &[&cranker],
    )
    .expect("5 PermissionlessCrank");
}

fn refresh_pf(env: &mut V16CuEnv, slot: u64, pf: Pubkey) {
    let cranker = Keypair::new();
    env.ensure_signer_account(cranker.pubkey());
    env.svm.expire_blockhash();
    env.send(
        ProgInstruction::PermissionlessCrank {
            now_slot: slot,
            observations: vec![],
        },
        vec![
            AccountMeta::new(cranker.pubkey(), true),
            AccountMeta::new(env.market, false),
            AccountMeta::new(pf, false),
        ],
        &[&cranker],
    )
    .expect("5 PermissionlessCrank (refresh)");
}

fn step_price_to(
    env: &mut V16CuEnv,
    slot: &mut u64,
    price: &mut u64,
    obs_seq: &mut u64,
    target_price: u64,
    healthy_pf: Pubkey,
) {
    while *price != target_price {
        let max_step = ((*price as u128) * 350 / 10_000).max(1) as u64;
        let next = if target_price > *price {
            price.saturating_add(max_step).min(target_price)
        } else {
            price.saturating_sub(max_step).max(target_price)
        };
        *slot += 1;
        env.svm.warp_to_slot(*slot);
        push_mark(env, *slot, obs_seq, next);
        crank_pf(env, *slot, healthy_pf);
        *price = next;
    }
}

fn advance_slots(
    env: &mut V16CuEnv,
    slot: &mut u64,
    obs_seq: &mut u64,
    price: u64,
    pf: Pubkey,
    n: u64,
) {
    for _ in 0..n {
        *slot += 1;
        env.svm.warp_to_slot(*slot);
        push_mark(env, *slot, obs_seq, price);
        crank_pf(env, *slot, pf);
    }
}

fn new_trader(env: &mut V16CuEnv, usd: u64) -> (Keypair, Pubkey, Pubkey) {
    let user = Keypair::new();
    env.ensure_signer_account(user.pubkey());
    let pf = env.create_portfolio(&user);
    let ata = env.deposit(&user, pf, (usd * U) as u128);
    (user, pf, ata)
}

fn resolve_market(env: &mut V16CuEnv) {
    let admin = env.admin.insecure_clone();
    let frontier =
        state::read_asset_generation_frontier(&env.svm.get_account(&env.market).unwrap().data)
            .unwrap();
    env.svm.expire_blockhash();
    env.send(
        ProgInstruction::ResolveMarket {
            asset_generation_frontier: frontier,
            authority_epoch: 0,
        },
        vec![
            AccountMeta::new_readonly(admin.pubkey(), true),
            AccountMeta::new(env.market, false),
        ],
        &[&admin],
    )
    .expect("19 ResolveMarket");
}

fn withdraw_ins_no_pool_escape(env: &mut V16CuEnv, dest: Pubkey, amount: u128) {
    let admin = env.admin.insecure_clone();
    let stake_pool_pda = Pubkey::find_program_address(
        &[
            percolator_prog::constants::STAKE_POOL_SEED,
            env.market.as_ref(),
        ],
        &percolator_prog::constants::STAKE_PROGRAM_ID,
    )
    .0;
    env.svm.expire_blockhash();
    env.send(
        ProgInstruction::WithdrawInsurance { amount },
        vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(env.market, false),
            AccountMeta::new(dest, false),
            AccountMeta::new(env.vault, false),
            AccountMeta::new_readonly(env.vault_authority, false),
            AccountMeta::new_readonly(spl_token::ID, false),
            AccountMeta::new_readonly(stake_pool_pda, false),
        ],
        &[&admin],
    )
    .expect("41 WithdrawInsurance");
}

fn close_slab_step(env: &mut V16CuEnv, dest: Pubkey) {
    let admin = env.admin.insecure_clone();
    env.svm.expire_blockhash();
    env.send(
        ProgInstruction::CloseSlab { authority_epoch: 0 },
        vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(env.market, false),
            AccountMeta::new(env.vault, false),
            AccountMeta::new_readonly(env.vault_authority, false),
            AccountMeta::new(dest, false),
            AccountMeta::new_readonly(spl_token::ID, false),
        ],
        &[&admin],
    )
    .expect("13 CloseSlab");
}

#[test]
fn c15a_live_convert_after_insured_bankruptcy_pays_full_and_insurance_pays_once() {
    // 1-asset market, $4,000 insurance ($2k d0 + $2k d1), no LP vault, no provider.
    let (mut env, mut slot, mut price, mut obs_seq) = base_market(2_000);
    let (alice, alice_pf, _) = new_trader(&mut env, 120);
    let (carol, carol_pf, _) = new_trader(&mut env, 100);
    let (dave, dave_pf, _) = new_trader(&mut env, 1_000);

    env.trade_with_cu(&alice, alice_pf, &carol, carol_pf, 10 * UQ, PRICE0, 0);
    // $100 -> $200: Alice +$1,000, Carol -$1,000 ($900 beyond her capital, insured)
    step_price_to(
        &mut env,
        &mut slot,
        &mut price,
        &mut obs_seq,
        PRICE1,
        dave_pf,
    );
    refresh_pf(&mut env, slot, carol_pf);
    refresh_pf(&mut env, slot, alice_pf);
    env.finalize_reset_side_with_cu(0, 0);

    let (_, g_after_liq) = env.market_state();
    assert_eq!(
        g_after_liq.assets[0].b_long_num, 0,
        "fully insured: no B haircut"
    );
    assert_eq!(g_after_liq.insurance_domain_spent[0], (900 * U) as u128);
    assert_eq!(g_after_liq.insurance, (3_100 * U) as u128);
    assert_eq!(
        g_after_liq.source_backing_buckets[1].fresh_unliened_backing_num / BOUND_SCALE,
        (1_000 * U) as u128,
        "d1 backs Alice's claim with Carol's $100 and insurance's $900"
    );

    advance_slots(&mut env, &mut slot, &mut obs_seq, PRICE1, alice_pf, 11);
    let alice_pre = env.portfolio_state(alice_pf);
    assert_eq!(alice_pre.pnl, (1_000 * U) as i128);
    assert_eq!(alice_pre.reserved_pnl, 0);
    assert_eq!(alice_pre.capital, (120 * U) as u128);

    env.convert_released_pnl_with_cu(&alice, alice_pf, (1_000 * U) as u128);
    let alice_post = env.portfolio_state(alice_pf);

    resolve_market(&mut env);
    let alice_dest = env.close_resolved(&alice, alice_pf);
    env.close_portfolio_with_cu(&alice, alice_pf);
    env.close_resolved(&carol, carol_pf);
    env.close_portfolio_with_cu(&carol, carol_pf);
    env.close_resolved(&dave, dave_pf);
    env.close_portfolio_with_cu(&dave, dave_pf);

    // Nothing is left to recredit, so the remaining insurance is withdrawn and CloseSlab
    // completes in one step (as in c15b). Before the fix step 1 recredited the $900.
    let (_, g_after_close1) = env.market_state();
    assert_eq!(
        g_after_close1.vault, g_after_close1.insurance,
        "only insurance left in the vault"
    );
    let ins_dest = env.token_account_for_mint(env.mint, env.admin.pubkey(), 0);
    withdraw_ins_no_pool_escape(&mut env, ins_dest, g_after_close1.insurance);
    let close_dest = env.token_account_for_mint(env.mint, env.admin.pubkey(), 0);
    close_slab_step(&mut env, close_dest);

    let alice_out = token_balance(&env, &alice_dest);
    let ins_recovered = token_balance(&env, &ins_dest);
    println!(
        "C-15A: alice capital {} -> {} (pnl {} -> {}), alice_out={} | insurance after liq={} at terminal={} withdrawn={}",
        120 * U,
        alice_post.capital,
        1_000 * U,
        alice_post.pnl,
        alice_out,
        g_after_liq.insurance,
        g_after_close1.insurance,
        ins_recovered
    );
    assert_eq!(alice_post.pnl, 0, "the whole released face converted");
    assert_eq!(
        alice_post.capital,
        (1_120 * U) as u128,
        "Live convert pays the insured face"
    );
    assert_eq!(
        alice_out,
        1_120 * U,
        "Alice paid what resolution pays (c15b)"
    );
    assert_eq!(
        g_after_close1.insurance,
        (3_100 * U) as u128,
        "insurance paid the $900 once (nothing to recredit)"
    );
    assert_eq!(ins_recovered, 3_100 * U);
}

#[test]
fn c15b_control_resolve_first_pays_full_and_insurance_pays_once() {
    // Same market, trades, move and insured bankruptcy; resolve before Alice converts.
    let (mut env, mut slot, mut price, mut obs_seq) = base_market(2_000);
    let (alice, alice_pf, _) = new_trader(&mut env, 120);
    let (carol, carol_pf, _) = new_trader(&mut env, 100);
    let (dave, dave_pf, _) = new_trader(&mut env, 1_000);

    env.trade_with_cu(&alice, alice_pf, &carol, carol_pf, 10 * UQ, PRICE0, 0);
    step_price_to(
        &mut env,
        &mut slot,
        &mut price,
        &mut obs_seq,
        PRICE1,
        dave_pf,
    );
    refresh_pf(&mut env, slot, carol_pf);
    refresh_pf(&mut env, slot, alice_pf);
    env.finalize_reset_side_with_cu(0, 0);

    advance_slots(&mut env, &mut slot, &mut obs_seq, PRICE1, alice_pf, 11);

    resolve_market(&mut env);
    let alice_dest = env.close_resolved(&alice, alice_pf);
    env.close_portfolio_with_cu(&alice, alice_pf);
    env.close_resolved(&carol, carol_pf);
    env.close_portfolio_with_cu(&carol, carol_pf);
    env.close_resolved(&dave, dave_pf);
    env.close_portfolio_with_cu(&dave, dave_pf);

    let (_, g_term) = env.market_state();
    let ins_dest = env.token_account_for_mint(env.mint, env.admin.pubkey(), 0);
    withdraw_ins_no_pool_escape(&mut env, ins_dest, (3_100 * U) as u128);
    let close_dest = env.token_account_for_mint(env.mint, env.admin.pubkey(), 0);
    close_slab_step(&mut env, close_dest);

    let alice_out = token_balance(&env, &alice_dest);
    let ins_recovered = token_balance(&env, &ins_dest);
    println!(
        "C-15B CONTROL: alice_out={} | insurance before close={} withdrawn={}",
        alice_out, g_term.insurance, ins_recovered
    );
    assert_eq!(alice_out, 1_120 * U);
    assert_eq!(ins_recovered, 3_100 * U);
}

#[test]
fn c15c_two_winners_live_and_resolved_paid_the_same() {
    // Alice1 and Alice2 each long 5 (+$500) vs Carol short 10 ($100). Alice1 converts in Live,
    // Alice2 waits for resolution.
    let (mut env, mut slot, mut price, mut obs_seq) = base_market(2_000);
    let (alice1, alice1_pf, _) = new_trader(&mut env, 100);
    let (alice2, alice2_pf, _) = new_trader(&mut env, 100);
    let (carol, carol_pf, _) = new_trader(&mut env, 100);
    let (dave, dave_pf, _) = new_trader(&mut env, 1_000);

    env.trade_with_cu(&alice1, alice1_pf, &carol, carol_pf, 5 * UQ, PRICE0, 0);
    env.trade_with_cu(&alice2, alice2_pf, &carol, carol_pf, 5 * UQ, PRICE0, 0);
    step_price_to(
        &mut env,
        &mut slot,
        &mut price,
        &mut obs_seq,
        PRICE1,
        dave_pf,
    );
    refresh_pf(&mut env, slot, carol_pf);
    refresh_pf(&mut env, slot, alice1_pf);
    refresh_pf(&mut env, slot, alice2_pf);
    env.finalize_reset_side_with_cu(0, 0);

    advance_slots(&mut env, &mut slot, &mut obs_seq, PRICE1, alice1_pf, 11);

    env.convert_released_pnl_with_cu(&alice1, alice1_pf, (500 * U) as u128);

    resolve_market(&mut env);
    let a1_dest = env.close_resolved(&alice1, alice1_pf);
    env.close_portfolio_with_cu(&alice1, alice1_pf);
    let a2_dest = env.close_resolved(&alice2, alice2_pf);
    env.close_portfolio_with_cu(&alice2, alice2_pf);
    env.close_resolved(&carol, carol_pf);
    env.close_portfolio_with_cu(&carol, carol_pf);
    env.close_resolved(&dave, dave_pf);
    env.close_portfolio_with_cu(&dave, dave_pf);

    let (_, g_post) = env.market_state();
    assert_eq!(
        g_post.vault, g_post.insurance,
        "only insurance left in the vault"
    );
    let ins_dest = env.token_account_for_mint(env.mint, env.admin.pubkey(), 0);
    withdraw_ins_no_pool_escape(&mut env, ins_dest, g_post.insurance);
    let close_dest = env.token_account_for_mint(env.mint, env.admin.pubkey(), 0);
    close_slab_step(&mut env, close_dest);

    let a1_out = token_balance(&env, &a1_dest);
    let a2_out = token_balance(&env, &a2_dest);
    println!(
        "C-15C: alice1_out={} (Live convert) alice2_out={} (resolved) | insurance at terminal={}",
        a1_out, a2_out, g_post.insurance
    );
    assert_eq!(a1_out, 600 * U, "Live converter paid in full");
    assert_eq!(a2_out, 600 * U, "resolved winner paid in full");
    assert_eq!(
        g_post.insurance,
        (3_100 * U) as u128,
        "insurance paid the $900 once"
    );
}
