// Port check of upstream d83e7a13 (#170): matched, value-free spent-backing history left by a
// completed round trip (consumed == provider_receivable <= spent, nothing live) must not block
// reuse of an emptied asset forever. Upstream adds CanonicalizeSpentBackingHistory (tag 70),
// signed by the asset's backing bucket authority and bound to the asset generation and authority
// epoch, which calls the engine's canonicalize_spent_backing_history_not_atomic. Our engine
// already carries that function (v16.rs:31068) and its public-transition test
// (tests/v16_canonicalize_history_with_lapsed_twin_bucket.rs); the wrapper had no route to it.
// As upstream's tests/open_issue_regressions.rs does, the history is installed directly on a
// retired asset.
#![cfg(not(kani))]
mod indep_harness;
use indep_harness::*;
use percolator::{
    BackingBucketStatusV16, BackingBucketV16, BackingBucketV16Account, SourceCreditStateV16,
    SourceCreditStateV16Account, BOUND_SCALE,
};
use percolator_prog::{ix::Instruction as ProgInstruction, processor, state};
use solana_sdk::{
    instruction::{AccountMeta, Instruction},
    signature::{Keypair, Signer},
};

const ASSET: u16 = 1;
const PRICE: u64 = 100;

fn try_reuse(env: &mut V16CuEnv, slot: u64) -> Result<u64, String> {
    let authority_epoch = env.control_sequences(0).authority_epoch;
    let (_, market_id) = state::read_asset_lifecycle_generation_preflight(
        &env.svm.get_account(&env.market).unwrap().data,
        ASSET as usize,
        true,
    )
    .unwrap();
    let admin = env.admin.insecure_clone();
    env.svm.expire_blockhash();
    env.send(
        ProgInstruction::UpdateAssetLifecycle {
            market_id,
            action: processor::ASSET_ACTION_ACTIVATE,
            asset_index: ASSET,
            authority_epoch,
            now_slot: slot,
            initial_price: PRICE,
            max_init_fee: u128::MAX,
            insurance_authority: admin.pubkey().to_bytes(),
            insurance_operator: admin.pubkey().to_bytes(),
            backing_bucket_authority: admin.pubkey().to_bytes(),
            oracle_authority: admin.pubkey().to_bytes(),
        },
        vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(env.market, false),
        ],
        &[&admin],
    )
}

/// Tag 70 wire: [70, asset_index u16, market_id u64, authority_epoch u64] (upstream layout).
fn try_canonicalize(env: &mut V16CuEnv, signer: &Keypair) -> Result<u64, String> {
    env.ensure_signer_account(signer.pubkey());
    let market_id = state::read_market_trade_preflight(
        &env.svm.get_account(&env.market).unwrap().data,
        ASSET as usize,
    )
    .unwrap()
    .3;
    let authority_epoch = env.control_sequences(ASSET).authority_epoch;
    let mut data = vec![70u8];
    data.extend_from_slice(&ASSET.to_le_bytes());
    data.extend_from_slice(&market_id.to_le_bytes());
    data.extend_from_slice(&authority_epoch.to_le_bytes());
    let ix = Instruction {
        program_id: env.program_id,
        accounts: vec![
            AccountMeta::new(signer.pubkey(), true),
            AccountMeta::new(env.market, false),
        ],
        data,
    };
    env.svm.expire_blockhash();
    let payer = env.payer.insecure_clone();
    send_raw_tx(&mut env.svm, &payer, ix, &[signer])
}

fn install_matched_history(env: &mut V16CuEnv) {
    let mut acct = env.svm.get_account(&env.market).unwrap();
    let market_id = state::read_market_trade_preflight(&acct.data, ASSET as usize)
        .unwrap()
        .3;
    let history = 25 * BOUND_SCALE;
    {
        let (_, group) = state::market_view_mut(&mut acct.data).unwrap();
        let slot = &mut group.markets[ASSET as usize].engine;
        slot.source_credit_long = SourceCreditStateV16Account::from_runtime(&SourceCreditStateV16 {
            spent_backing_num: history,
            provider_receivable_num: history,
            credit_rate_num: percolator::CREDIT_RATE_SCALE,
            ..SourceCreditStateV16::EMPTY
        });
        slot.backing_long = BackingBucketV16Account::from_runtime(&BackingBucketV16 {
            market_id,
            consumed_liened_backing_num: history,
            status: BackingBucketStatusV16::Expired,
            ..BackingBucketV16::EMPTY
        });
    }
    env.svm.set_account(env.market, acct).unwrap();
}

#[test]
fn sync_prog_d83e7a13_backing_authority_clears_matched_history_then_reuse_succeeds() {
    let mut env = V16CuEnv::new();
    let provider = Keypair::new();
    let other = Keypair::new();
    let admin = env.admin.pubkey();
    env.activate_asset_with_authorities(ASSET, 1, PRICE, admin, admin, provider.pubkey(), admin);
    env.update_asset_lifecycle_as_admin_with_cu(processor::ASSET_ACTION_RETIRE, ASSET, 2, 0);
    install_matched_history(&mut env);

    let slot = 1_000;
    env.svm.warp_to_slot(slot);
    // Control: the history alone blocks reuse of the retired slot.
    assert!(try_reuse(&mut env, slot).is_err(), "matched history must block reuse");

    let before = env.svm.get_account(&env.market).unwrap().data;
    let r = try_canonicalize(&mut env, &other);
    assert!(r.is_err(), "only the asset's backing authority may clear its history");
    assert_eq!(env.svm.get_account(&env.market).unwrap().data, before);

    // RED on a wrapper without tag 70: the history can never be cleared, so the slot stays dead.
    try_canonicalize(&mut env, &provider)
        .expect("the backing authority clears value-free spent-backing history (tag 70)");
    try_reuse(&mut env, slot).expect("reuse succeeds once only history remained");
}
