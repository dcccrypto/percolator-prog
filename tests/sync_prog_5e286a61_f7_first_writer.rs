// Port check of upstream 5e286a61 ("finding 7"): on a hybrid asset past its soft-stale window and
// more than one accrual window behind, with open interest, the final mark must not depend on
// whether a permissionless crank or a trade reaches the asset first.
#![cfg(not(kani))]
mod indep_harness;
use indep_harness::*;
use percolator::POS_SCALE;
use percolator_prog::{
    ix::{CrankObservationHint, Instruction as ProgInstruction},
    oracle_v16,
};
use solana_sdk::{
    clock::Clock,
    instruction::AccountMeta,
    pubkey::Pubkey,
    signature::{Keypair, Signer},
};

fn set_clock(env: &mut V16CuEnv, slot: u64, unix_timestamp: i64) {
    env.svm.warp_to_slot(slot);
    let mut clock = env.svm.get_sysvar::<Clock>();
    clock.unix_timestamp = unix_timestamp;
    env.svm.set_sysvar(&clock);
}

fn production_risk_params() -> V16CuMarketParams {
    V16CuMarketParams {
        h_max: 6_480_000,
        initial_price: 1_000_000,
        min_nonzero_mm_req: 599,
        min_nonzero_im_req: 600,
        maintenance_margin_bps: 500,
        initial_margin_bps: 500,
        liquidation_fee_bps: 5,
        liquidation_fee_cap: percolator::MAX_PROTOCOL_FEE_ABS,
        max_price_move_bps_per_slot: 24,
        max_accrual_dt_slots: 20,
        max_abs_funding_e9_per_slot: 1_000,
        min_funding_lifetime_slots: 10_000_000,
        ..V16CuMarketParams::default()
    }
}

fn hybrid_crank(env: &mut V16CuEnv, portfolio: Pubkey, oracle: Pubkey, slot: u64) {
    env.svm.expire_blockhash();
    let accounts = vec![
        AccountMeta::new(env.payer.pubkey(), true),
        AccountMeta::new(env.market, false),
        AccountMeta::new(portfolio, false),
        AccountMeta::new_readonly(oracle, false),
    ];
    env.send(
        ProgInstruction::PermissionlessCrank {
            now_slot: slot,
            observations: vec![CrankObservationHint {
                asset_index: 0,
                oracle_accounts: 1,
            }],
        },
        accounts,
        &[],
    )
    .expect("hybrid crank");
}

#[test]
fn v16_f7_lagging_soft_stale_hybrid_mark_does_not_depend_on_the_first_writer() {
    const P0: u64 = 1_000_000;
    const P1: u64 = 1_100_000;
    const SOFT_STALE_SLOTS: u64 = 3;
    const IDLE_TO: u64 = 102;
    // (effective_price, mark_ewma_e6, average at onset)
    let run = |trade_first: bool| -> (u64, u64, u64) {
        let mut env = V16CuEnv::new_with_init_params(V16CuMarketParams {
            initial_price: P0,
            max_abs_funding_e9_per_slot: 0,
            ..production_risk_params()
        });
        set_clock(&mut env, 1, 100);
        let feed = [0x47; 32];
        let initial = env.set_pyth_price_with_conf(&feed, P0 as i64, -6, 0, 100);
        env.try_configure_hybrid_asset_with_conf_filter_cu(
            0,
            1,
            0,
            [feed, [0; 32], [0; 32]],
            &[initial],
            1,
            100,
            0,
            0,
            SOFT_STALE_SLOTS,
            0,
        )
        .expect("configure the hybrid asset");
        let owners: [Keypair; 2] = std::array::from_fn(|_| Keypair::new());
        let portfolios = owners.each_ref().map(|owner| env.create_portfolio(owner));
        for i in 0..2 {
            env.deposit(&owners[i], portfolios[i], 1_000_000_000);
        }
        env.try_trade_asset_with_cu(
            0,
            &owners[0],
            portfolios[0],
            &owners[1],
            portfolios[1],
            (10 * POS_SCALE) as i128,
            P0,
            0,
        )
        .expect("open an exposed pair");
        set_clock(&mut env, 2, 101);
        let oracle = env.set_pyth_price_with_conf(&feed, P1 as i64, -6, 0, 101);
        hybrid_crank(&mut env, portfolios[0], oracle, 2);
        let average = env.market_state().0.mark_ewma_e6;

        // Idle to slot 102; the feed does not publish again.
        set_clock(&mut env, IDLE_TO, 105);
        {
            // Non-vacuity of the starting state.
            let (cfg, group) = env.market_state();
            let asset = group.assets[0];
            assert!(
                oracle_v16::hybrid_soft_stale_matured(&cfg, IDLE_TO),
                "starting state must be soft-stale matured (last_good {}, window {})",
                cfg.last_good_oracle_slot,
                cfg.hybrid_soft_stale_slots
            );
            assert!(
                IDLE_TO - asset.slot_last > 20,
                "must be more than one accrual window behind (slot_last {})",
                asset.slot_last
            );
            assert!(
                asset.oi_eff_long_q > 0 && asset.oi_eff_short_q > 0,
                "asset must carry open interest"
            );
            // The feed price is far from the average: a walk toward it would change the mark.
            let gap_bps = (P1 as i128 - average as i128).abs() * 10_000 / average as i128;
            assert!(
                gap_bps >= 500,
                "feed {P1} vs trade average {average}: gap {gap_bps} bps too small"
            );
            assert_eq!(asset.effective_price, average, "mark starts at the average");
        }
        if trade_first {
            let mark = env.market_state().1.assets[0].effective_price;
            env.try_trade_asset_with_cu(
                0,
                &owners[1],
                portfolios[1],
                &owners[0],
                portfolios[0],
                POS_SCALE as i128,
                mark,
                0,
            )
            .expect("a one-unit reduction on the lagging asset");
        }
        let mut peak = env.market_state().1.assets[0].effective_price;
        for _ in 0..8 {
            if env.market_state().1.assets[0].slot_last >= IDLE_TO {
                break;
            }
            hybrid_crank(&mut env, portfolios[0], oracle, IDLE_TO);
            peak = peak.max(env.market_state().1.assets[0].effective_price);
        }
        let (cfg, group) = env.market_state();
        let asset = group.assets[0];
        assert_eq!(asset.slot_last, IDLE_TO);
        println!(
            "trade_first={trade_first} average={average} effective={} ewma={} peak={peak} target={}",
            asset.effective_price, cfg.mark_ewma_e6, asset.raw_oracle_target_price
        );
        assert!(peak <= average.max(P0), "mark walked toward the retired feed: peak {peak}");
        (asset.effective_price, cfg.mark_ewma_e6, average)
    };
    let crank_first = run(false);
    let trade_first = run(true);
    assert_eq!(crank_first, trade_first, "the first writer chose the mark");
    assert_eq!(crank_first.0, crank_first.2, "effective_price is the trade average");
    assert_eq!(crank_first.1, crank_first.2, "mark_ewma_e6 is the trade average");
}
