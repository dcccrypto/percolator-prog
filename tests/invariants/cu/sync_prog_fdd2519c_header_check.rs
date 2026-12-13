//! Port of upstream percolator-prog `fdd2519c` (INV-081): a market header that fails a shape check
//! cannot be committed by a crank or by RebalanceReduce. One header total that only
//! `validate_shape` reads (`source_claim_bound_total_num` one above `pnl_pos_bound_tot_num`) is
//! raised in the market account. Upstream expects EngineInvalidConfig and an exact rollback; the
//! assertion here is "fails and leaves the market, long and short account bytes unchanged", the
//! error code seen is printed (and its match with EngineInvalidConfig reported, not asserted).
//!
//! Re-spec for our engine's #431 S1(a) (`kernel_s1a_unilateral_close_admitted`): a solvent
//! unilateral close at unit A is admitted only when it drains the opposite side's whole
//! effective OI (or the asset is reduce-only / the close bankrupt). A partial `OPEN_Q / 4`
//! reduce is refused NonProgress (22) by S1(a) on BOTH the canonical and the broken header, so
//! neither half meant anything. The reduce is the full `OPEN_Q` (the short's whole effective OI,
//! an S1(a)-admitted close) in both halves, and the broken-header refusal of the reduce is
//! asserted to be EngineInvalidConfig (the shape check), not NonProgress (S1(a)).

use super::*;
use solana_sdk::clock::Clock as SysClock;

fn header_shape(env: &V16CuEnv) -> Result<(), percolator::V16Error> {
    let mut data = env.svm.get_account(&env.market).expect("market account").data;
    let (_, group) = state::market_view_mut(&mut data).expect("market view");
    group.validate_shape()
}

fn header_u128(data: &[u8], field_offset: usize) -> u128 {
    let start = percolator_prog::constants::MARKET_GROUP_OFF + field_offset;
    u128::from_le_bytes(data[start..start + 16].try_into().unwrap())
}

#[test]
fn v16_program_crank_and_rebalance_reduce_cannot_commit_a_header_that_fails_a_shape_check() {
    const CAPITAL: u128 = 10_000;
    const OPEN_Q: u128 = 2 * POS_SCALE;

    let mut env = V16CuEnv::new();
    env.configure_auth_mark_with_cu(0, 100);
    let long_owner = Keypair::new();
    let short_owner = Keypair::new();
    let long = env.create_portfolio(&long_owner);
    let short = env.create_portfolio(&short_owner);
    env.deposit(&long_owner, long, CAPITAL);
    env.deposit(&short_owner, short, CAPITAL);
    env.trade_asset_with_cu(0, &long_owner, long, &short_owner, short, OPEN_Q as i128, 100, 0);
    assert_eq!(header_shape(&env), Ok(()));

    let crank_slot = env.svm.get_sysvar::<SysClock>().slot + 1;
    env.svm.warp_to_slot(crank_slot);
    let crank = ProgInstruction::PermissionlessCrank {
        now_slot: crank_slot,
        observations: vec![CrankObservationHint {
            asset_index: 0,
            oracle_accounts: 0,
        }],
    };
    let crank_accounts = |env: &V16CuEnv| {
        vec![
            AccountMeta::new(env.payer.pubkey(), true),
            AccountMeta::new(env.market, false),
            AccountMeta::new(short, false),
        ]
    };
    let reduce = |env: &V16CuEnv| {
        let (portfolio_id, _, position_epoch) = env.portfolio_identity(long);
        ProgInstruction::RebalanceReduce {
            portfolio_id,
            position_epoch,
            asset_index: 0,
            // S1(a)-admitted: drains the opposite (short) side's whole effective OI.
            reduce_q: OPEN_Q,
        }
    };
    let reduce_accounts = |env: &V16CuEnv| {
        vec![
            AccountMeta::new(long_owner.pubkey(), true),
            AccountMeta::new(env.market, false),
            AccountMeta::new(long, false),
        ]
    };

    let canonical = env.svm.get_account(&env.market).expect("market account");
    let bound = header_u128(
        &canonical.data,
        core::mem::offset_of!(percolator::MarketGroupV16HeaderAccount, pnl_pos_bound_tot_num),
    );
    let mut broken = canonical.clone();
    let field = percolator_prog::constants::MARKET_GROUP_OFF
        + core::mem::offset_of!(
            percolator::MarketGroupV16HeaderAccount,
            source_claim_bound_total_num
        );
    broken.data[field..field + 16].copy_from_slice(&(bound + 1).to_le_bytes());
    let expected = format!("Custom({})", PercolatorError::EngineInvalidConfig as u32);

    for (label, is_crank) in [("crank", true), ("rebalance reduce", false)] {
        env.svm.set_account(env.market, broken.clone()).expect("install the header fixture");
        assert_eq!(header_shape(&env), Err(percolator::V16Error::InvalidConfig));
        let before = [env.market, long, short].map(|key| env.svm.get_account(&key));
        env.svm.expire_blockhash();
        let result = if is_crank {
            let accounts = crank_accounts(&env);
            env.send(crank.clone(), accounts, &[])
        } else {
            let (ix, accounts) = (reduce(&env), reduce_accounts(&env));
            env.send(ix, accounts, &[&long_owner])
        };
        match &result {
            Ok(cu) => println!("RESULT {label}: ACCEPTED the broken header (cu {cu})"),
            Err(e) => println!(
                "RESULT {label}: refused; matches EngineInvalidConfig ({expected}) = {}; error: {e}",
                e.contains(&expected)
            ),
        }
        let after = [env.market, long, short].map(|key| env.svm.get_account(&key));
        println!("RESULT {label}: accounts byte-identical after = {}", after == before);
        let err = result.expect_err(&format!("{label} must not commit the fixture"));
        assert_eq!(after, before, "{label} must roll back exactly");
        if !is_crank {
            assert!(
                err.contains(&expected),
                "{label}: the refusal must come from the header shape check ({expected}), not S1(a) \
                 (NonProgress Custom({})): {err}",
                PercolatorError::EngineNonProgress as u32
            );
        }
    }

    // Control: both succeed on the canonical market.
    env.svm.set_account(env.market, canonical).expect("restore the canonical market");
    env.svm.expire_blockhash();
    let accounts = crank_accounts(&env);
    env.send(crank.clone(), accounts, &[]).expect("crank on the canonical market");
    assert_eq!(header_shape(&env), Ok(()));
    env.svm.expire_blockhash();
    let (ix, accounts) = (reduce(&env), reduce_accounts(&env));
    env.send(ix, accounts, &[&long_owner]).expect("rebalance reduce on the canonical market");
    assert_eq!(header_shape(&env), Ok(()));
    let (_, group) = env.market_state();
    assert_eq!(group.assets[0].oi_eff_short_q, 0, "the control reduce drained the short side");
}
