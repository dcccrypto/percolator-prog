// Port check of upstream a13094c9 (#451, merged in daa0576b): after resolution, while a
// portfolio or capital remains, the backing provider (signed) may withdraw the engine's
// resolved surplus (`withdraw_resolved_counterparty_backing_surplus_not_atomic`, already in
// our engine at v16.rs:13643): Fresh backing above the domain's attributed source claims plus
// the junior payout need, capped at provider principal. Before the fix a Resolved
// WithdrawBackingBucket required zero materialized portfolios and zero c_tot; portfolios close
// only by owner signature, so one idle owner held the provider's principal until the bucket
// lapsed and was forfeited into the junior residual pool.
// Unsigned resolved reserve payments still require the full wind-down.
#![cfg(not(kani))]
mod indep_harness;
use indep_harness::*;
use percolator_prog::ix::Instruction as ProgInstruction;
use percolator_prog::state;
use solana_sdk::{
    instruction::AccountMeta,
    signature::{Keypair, Signer},
};

const DOMAIN: u16 = 1;
const BACKING: u128 = 100_000;

#[test]
fn sync_prog_a13094c9_resolved_provider_withdraws_unneeded_backing_while_a_portfolio_is_open() {
    let mut env = V16CuEnv::new();
    env.top_up_backing_bucket(DOMAIN, BACKING, 1_000_000);
    // An idle owner: capital in, no position, never closes.
    let owner = Keypair::new();
    let portfolio = env.create_portfolio(&owner);
    env.deposit(&owner, portfolio, 1_000_000);
    env.resolve();
    let (_, group) = env.market_state();
    assert!(group.materialized_portfolio_count != 0, "the idle portfolio stays open");

    // Unsigned: a resolved reserve payment still needs the full wind-down; nothing moves.
    let dest = env.token_account(env.admin.pubkey(), 0);
    let ledger = env.canonical_backing_domain_ledger_account(DOMAIN);
    let market_id = state::read_market_trade_preflight(
        &env.svm.get_account(&env.market).unwrap().data,
        (DOMAIN / 2) as usize,
    )
    .unwrap()
    .3;
    let authority_epoch = env.backing_withdraw_authority_epoch(DOMAIN, &env.admin.pubkey());
    let before = env.svm.get_account(&env.market).unwrap().data;
    env.svm.expire_blockhash();
    let unsigned = env.send(
        ProgInstruction::WithdrawBackingBucket {
            market_id,
            domain: DOMAIN,
            amount: BACKING,
            authority_epoch,
        },
        vec![
            AccountMeta::new_readonly(env.admin.pubkey(), false),
            AccountMeta::new(env.market, false),
            AccountMeta::new(dest, false),
            AccountMeta::new(env.vault, false),
            AccountMeta::new_readonly(env.vault_authority, false),
            AccountMeta::new_readonly(spl_token::ID, false),
            AccountMeta::new(ledger, false),
        ],
        &[],
    );
    assert!(unsigned.is_err(), "unsigned resolved payout with a portfolio open must be refused");
    assert_eq!(env.svm.get_account(&env.market).unwrap().data, before);

    // Signed by the provider: no claim can need this backing, so all of it is surplus.
    // RED on a wrapper that keeps the old zero-portfolio gate (EngineLockActive).
    env.svm.expire_blockhash();
    env.try_withdraw_backing_bucket_to_admin_token_with_cu(dest, DOMAIN, BACKING)
        .expect("signed provider withdraws resolved surplus while a portfolio is still open");
    assert_eq!(env.token_amount(dest), BACKING as u64);
    let (_, group) = env.market_state();
    assert_eq!(group.source_backing_buckets[DOMAIN as usize].fresh_unliened_backing_num, 0);
}
