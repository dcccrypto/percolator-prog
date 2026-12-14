// Port check of upstream 780e1138 (#447): permissionless listing's quiet-market check is scoped to
// the target asset. A fresh empty non-zero asset's oracle must be configurable while another asset
// has open PnL; asset 0 keeps the market-wide rule. Uses permissionless activation (fee 1) and
// ConfigureAuthMark signed by the new asset's own oracle authority.
#![cfg(not(kani))]
mod indep_harness;
use indep_harness::*;
use percolator::POS_SCALE;
use percolator_prog::{
    ix::{CrankObservationHint, Instruction as ProgInstruction},
    state,
};
use solana_sdk::{
    instruction::AccountMeta,
    pubkey::Pubkey,
    signature::{Keypair, Signer},
};

const MARK: u64 = 1_000_000;

fn try_configure_auth_mark(
    env: &mut V16CuEnv,
    asset_index: u16,
    authority: &Keypair,
    now_slot: u64,
) -> Result<u64, String> {
    env.ensure_signer_account(authority.pubkey());
    let observation_sequence = env.control_sequences(asset_index).oracle_observation + 1;
    let market_id = state::read_market_trade_preflight(
        &env.svm.get_account(&env.market).unwrap().data,
        asset_index as usize,
    )
    .unwrap()
    .3;
    env.svm.expire_blockhash();
    env.send(
        ProgInstruction::ConfigureAuthMark {
            market_id,
            asset_index,
            now_slot,
            initial_mark_e6: MARK,
            observation_sequence,
        },
        vec![
            AccountMeta::new(authority.pubkey(), true),
            AccountMeta::new(env.market, false),
        ],
        &[authority],
    )
}

fn crank0(env: &mut V16CuEnv, portfolio: Pubkey, slot: u64) {
    env.svm.expire_blockhash();
    env.crank(
        portfolio,
        ProgInstruction::PermissionlessCrank {
            now_slot: slot,
            observations: vec![CrankObservationHint {
                asset_index: 0,
                oracle_accounts: 0,
            }],
        },
    );
}

/// Asset 0 auth-mark with an open pair and nonzero PnL, plus a freshly listed (permissionless)
/// empty asset. Returns (env, portfolio on asset 0, new asset index, new asset oracle authority,
/// slot after listing).
fn setup() -> (V16CuEnv, Pubkey, u16, Keypair, u64) {
    let mut env = V16CuEnv::new_with_init_params(V16CuMarketParams {
        initial_price: MARK,
        ..V16CuMarketParams::default()
    });
    env.configure_auth_mark_with_cu(0, MARK);
    let long = Keypair::new();
    let short = Keypair::new();
    let long_pf = env.create_portfolio(&long);
    let short_pf = env.create_portfolio(&short);
    env.deposit(&long, long_pf, 1_000_000_000);
    env.deposit(&short, short_pf, 1_000_000_000);
    env.trade_with_cu(&long, long_pf, &short, short_pf, POS_SCALE as i128, MARK, 0);
    env.svm.warp_to_slot(1);
    env.push_auth_mark_with_cu(1, MARK + MARK / 100);
    crank0(&mut env, long_pf, 1);
    let g = env.market_state().1;
    println!(
        "precondition: pnl_pos_tot={} negative_pnl_account_count={}",
        g.pnl_pos_tot, g.negative_pnl_account_count
    );
    assert!(
        g.pnl_pos_tot != 0 || g.negative_pnl_account_count != 0,
        "precondition: a trader holds open PnL on asset 0"
    );

    env.update_market_init_fee_policy_with_cu(1);
    let asset = env.market_state().1.config.max_market_slots as u16;
    let creator = Keypair::new();
    let oracle_auth = Keypair::new();
    let k = creator.pubkey();
    env.svm.warp_to_slot(2);
    env.activate_permissionless_asset_with_fee(
        &creator,
        asset,
        2,
        MARK,
        k,
        k,
        k,
        oracle_auth.pubkey(),
        1,
    );
    (env, long_pf, asset, oracle_auth, 2)
}

#[test]
fn sync_prog_780e1138_new_asset_oracle_configurable_while_other_asset_has_open_pnl() {
    let (mut env, _pf, asset, auth, slot) = setup();
    let r = try_configure_auth_mark(&mut env, asset, &auth, slot);
    println!("configure new asset {asset} oracle -> {r:?}");
    r.expect("a new, empty asset's oracle is configurable while another asset has open PnL");

    let admin = env.admin.insecure_clone();
    let before = env.svm.get_account(&env.market).unwrap().data.clone();
    let r0 = try_configure_auth_mark(&mut env, 0, &admin, slot);
    println!("configure asset 0 oracle -> {r0:?}");
    assert!(r0.is_err(), "asset 0 still requires a quiet market");
    assert_eq!(
        env.svm.get_account(&env.market).unwrap().data,
        before,
        "rejection is byte-atomic"
    );
}

#[test]
fn sync_prog_780e1138_crank_on_positioned_asset_succeeds_after_listing() {
    let (mut env, pf, asset, auth, slot) = setup();
    let r = try_configure_auth_mark(&mut env, asset, &auth, slot);
    println!("configure new asset {asset} oracle -> {r:?}");
    r.expect("listing configures the new asset's oracle");

    env.svm.warp_to_slot(slot + 1);
    env.push_auth_mark_with_cu(slot + 1, MARK + MARK / 50);
    crank0(&mut env, pf, slot + 1);
}
