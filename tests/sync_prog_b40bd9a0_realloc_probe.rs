// Port check of upstream b40bd9a0 (#436): appending assets one slot at a time must be able to grow
// the market account past 10 KiB. Each append grows the account by one asset slot, far below the
// runtime's MAX_PERMITTED_DATA_INCREASE (10_240) per instruction; an InvalidRealloc can only come
// from the program's own realloc pre-check misreading the original data length (our entrypoint
// bridge without pinocchio `account-resize`; documented as pre-existing at src/v16_program.rs:289-333,
// ledger 5 Dec C-15). Uses the real UpdateAssetLifecycle ACTIVATE append, never
// grow_market_capacity_for_test.
#![cfg(not(kani))]
mod indep_harness;
use indep_harness::*;
use percolator_prog::{ix::Instruction as ProgInstruction, state};
use solana_sdk::{instruction::AccountMeta, signature::Signer};

const MAX_PERMITTED_DATA_INCREASE: usize = 10_240;

#[test]
fn sync_prog_b40bd9a0_appending_assets_grows_market_account_past_10_kib() {
    let mut env = V16CuEnv::new();
    let start = env.svm.get_account(&env.market).unwrap().data.len();
    println!("market account starts at {start} bytes");
    let mut slot = env.svm.get_sysvar::<solana_sdk::clock::Clock>().slot;
    let mut grew_past_limit = false;
    for _ in 0..8 {
        slot += 1_000_000; // clear any activation cooldown
        env.svm.warp_to_slot(slot);
        let configured = env.market_state().1.config.max_market_slots as usize;
        let asset_index = configured as u16;
        let before = env.svm.get_account(&env.market).unwrap().data.len();
        let new_len = state::market_account_len_for_capacity(configured + 1).unwrap();
        assert!(new_len - before <= MAX_PERMITTED_DATA_INCREASE, "single-step growth is runtime-legal");
        let authority_epoch = env.control_sequences(0).authority_epoch;
        let (_, market_id) = state::read_asset_lifecycle_generation_preflight(
            &env.svm.get_account(&env.market).unwrap().data,
            asset_index as usize,
            true,
        )
        .unwrap_or((0, 0));
        let admin = env.admin.insecure_clone();
        let k = admin.pubkey().to_bytes();
        let r = env.send(
            ProgInstruction::UpdateAssetLifecycle {
                market_id,
                action: percolator_prog::processor::ASSET_ACTION_ACTIVATE,
                asset_index,
                authority_epoch,
                now_slot: slot,
                initial_price: 1_000_000,
                max_init_fee: u128::MAX,
                insurance_authority: k,
                insurance_operator: k,
                backing_bucket_authority: k,
                oracle_authority: k,
            },
            vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(env.market, false)],
            &[&admin],
        );
        let after = env.svm.get_account(&env.market).unwrap().data.len();
        println!("append asset {asset_index}: before={before} new_len={new_len} after={after} -> {:?}", r.as_ref().map(|_| "ok"));
        if let Err(e) = r {
            panic!("runtime-legal append of asset {asset_index} (new_len {new_len}) was rejected: {}", e.chars().take(600).collect::<String>());
        }
        if after > MAX_PERMITTED_DATA_INCREASE {
            grew_past_limit = true;
        }
    }
    assert!(grew_past_limit, "the probe must actually cross 10 KiB of total size");
}
