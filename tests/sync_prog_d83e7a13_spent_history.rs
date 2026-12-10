// Closing check for upstream d83e7a13 (#170, tag 70 CanonicalizeSpentBackingHistory): NOT needed in
// ours. Matched, value-free spent-backing history (consumed == provider_receivable <= spent) blocks
// retirement, but the asset's backing authority clears it with ordinary instructions: a
// TopUpBackingBucket of R pays down the receivable and the consumed amount first (engine
// prepare_counterparty_backing_add_delta), and a WithdrawBackingBucket of R returns the atoms.
// Retire and reuse then succeed, in DrainOnly and in Recovery. Found by the Fable refuter of U7
// (probe ~/audit2/verify/upstream-U7-probe.rs), which REFUTED the bug; tag 70 is a convenience
// upstream added, not ported (new instruction surface before RC for no behavioural gain).
// The history is installed directly, as upstream's own issue170 test does.
#![cfg(not(kani))]
mod indep_harness;
use indep_harness::*;
use percolator::{
    BackingBucketStatusV16, BackingBucketV16, BackingBucketV16Account, SourceCreditStateV16,
    SourceCreditStateV16Account, BOUND_SCALE,
};
use percolator_prog::{ix::Instruction as ProgInstruction, processor, state};
use solana_sdk::{instruction::AccountMeta, signature::{Keypair, Signer}};

const ASSET: u16 = 1;
const PRICE: u64 = 100;

fn try_lifecycle(env: &mut V16CuEnv, action: u8, slot: u64) -> Result<u64, String> {
    let authority_epoch = env.control_sequences(0).authority_epoch;
    let act = action == processor::ASSET_ACTION_ACTIVATE;
    let (cur, next) = state::read_asset_lifecycle_generation_preflight(
        &env.svm.get_account(&env.market).unwrap().data, ASSET as usize, act).unwrap_or((0, 0));
    let market_id = if act { next } else { cur };
    let admin = env.admin.insecure_clone();
    env.svm.expire_blockhash();
    env.send(
        ProgInstruction::UpdateAssetLifecycle {
            market_id, action, asset_index: ASSET, authority_epoch, now_slot: slot,
            initial_price: if act { PRICE } else { 0 }, max_init_fee: u128::MAX,
            insurance_authority: admin.pubkey().to_bytes(),
            insurance_operator: admin.pubkey().to_bytes(),
            backing_bucket_authority: admin.pubkey().to_bytes(),
            oracle_authority: admin.pubkey().to_bytes(),
        },
        vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(env.market, false)],
        &[&admin],
    )
}

fn install(env: &mut V16CuEnv) {
    let mut acct = env.svm.get_account(&env.market).unwrap();
    let market_id = state::read_market_trade_preflight(&acct.data, ASSET as usize).unwrap().3;
    let history = 25 * BOUND_SCALE;
    {
        let (_, group) = state::market_view_mut(&mut acct.data).unwrap();
        let slot = &mut group.markets[ASSET as usize].engine;
        slot.source_credit_long = SourceCreditStateV16Account::from_runtime(&SourceCreditStateV16 {
            spent_backing_num: history, provider_receivable_num: history,
            credit_rate_num: percolator::CREDIT_RATE_SCALE, ..SourceCreditStateV16::EMPTY });
        slot.backing_long = BackingBucketV16Account::from_runtime(&BackingBucketV16 {
            market_id, consumed_liened_backing_num: history,
            status: BackingBucketStatusV16::Expired, ..BackingBucketV16::EMPTY });
    }
    env.svm.set_account(env.market, acct).unwrap();
}

fn show(env: &V16CuEnv, tag: &str) {
    let mut d = env.svm.get_account(&env.market).unwrap().data;
    let (_, group) = state::market_view_mut(&mut d).unwrap();
    let s = &group.markets[ASSET as usize].engine;
    eprintln!("{tag}: lifecycle={:?} spent={} recv={} fresh_res={} | consumed={} fresh={} status={:?}",
        s.asset.lifecycle, s.source_credit_long.spent_backing_num.get()/BOUND_SCALE,
        s.source_credit_long.provider_receivable_num.get()/BOUND_SCALE,
        s.source_credit_long.fresh_reserved_backing_num.get()/BOUND_SCALE,
        s.backing_long.consumed_liened_backing_num.get()/BOUND_SCALE,
        s.backing_long.fresh_unliened_backing_num.get()/BOUND_SCALE,
        s.backing_long.status);
}

fn run(shutdown_first: bool) {
    let mut env = V16CuEnv::new();
    let provider = Keypair::new();
    let admin = env.admin.pubkey();
    env.configure_permissionless_resolve_with_cu(9000, 5);
    env.activate_asset_with_authorities(ASSET, 1, PRICE, admin, admin, provider.pubkey(), admin);
    env.svm.warp_to_slot(10);
    let r = try_lifecycle(&mut env, processor::ASSET_ACTION_DRAIN_ONLY, 0);
    eprintln!("drain_only: {:?}", r.as_ref().map(|_| ()).map_err(|e| &e[..e.len().min(700)]));
    if shutdown_first {
        env.svm.warp_to_slot(11);
        let r = try_lifecycle(&mut env, processor::ASSET_ACTION_SHUTDOWN, 11);
        eprintln!("shutdown: {:?}", r.as_ref().map(|_| ()).map_err(|e| &e[..e.len().min(700)]));
    }
    install(&mut env);
    show(&env, "installed");
    let slot = 1_000;
    env.svm.warp_to_slot(slot);
    let r = try_lifecycle(&mut env, processor::ASSET_ACTION_RETIRE, slot);
    assert!(r.is_err(), "control: history blocks retire");
    eprintln!("retire blocked as expected");
    // Workaround with ordinary instructions on the PRE-PORT wrapper:
    env.top_up_backing_bucket_with_authority(&provider, ASSET * 2, 25, slot + 100);
    show(&env, "after top-up 25");
    let dest = env.token_account(provider.pubkey(), 0);
    env.withdraw_backing_bucket_with_authority_cu(&provider, dest, ASSET * 2, 25);
    show(&env, "after withdraw 25");
    let r = try_lifecycle(&mut env, processor::ASSET_ACTION_RETIRE, slot);
    eprintln!("retire after round trip: {:?}", r.as_ref().map(|_| ()).map_err(|e| &e[..e.len().min(400)]));
    r.expect("retire after round trip");
    show(&env, "retired");
    env.svm.warp_to_slot(slot + 5);
    let r = try_lifecycle(&mut env, processor::ASSET_ACTION_ACTIVATE, slot + 5);
    eprintln!("reuse: {:?}", r.as_ref().map(|_| ()).map_err(|e| &e[..e.len().min(200)]));
    r.expect("reuse of the retired slot succeeds");
    assert_eq!(env.token_amount(dest), 25, "the round trip returns the provider's atoms");
    show(&env, "reused");
}

#[test]
fn sync_prog_d83e7a13_drain_only_history_cleared_by_top_up_withdraw_round_trip() { run(false); }
#[test]
fn sync_prog_d83e7a13_recovery_history_cleared_by_top_up_withdraw_round_trip() { run(true); }
