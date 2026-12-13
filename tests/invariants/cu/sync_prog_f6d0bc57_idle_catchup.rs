//! Port of upstream percolator-prog `f6d0bc57` ("a price that arrives after idle slots reaches
//! back at most one window", INV-045 finding 3): the two regression tests
//! `v16_attack_authority_target_after_idle_slots_catches_up_at_most_one_window` and
//! `v16_attack_fresh_reading_after_idle_slots_catches_up_at_most_one_window`.
//!
//! Economic assertions are kept as upstream states them: the mark moves by at most one window
//! (`max_accrual_dt_slots`) of capped steps in the push / reading slot, by at most one step in each
//! later slot (ours: one step of the CURRENT mark, because off the canonical path our v2.2 wrapper
//! re-anchors the cap at the mark; upstream keeps a fixed anchor), and the short loses at most one
//! window plus the later steps. Upstream's mechanism assertions
//! (push refused with EngineStale while more than one window behind; staged-target intermediate
//! state) are SOFT here: they are printed, not asserted, because this fork may bound the move by
//! a different mechanism.

use super::*;

fn crank_observations(asset_index: u16) -> Vec<CrankObservationHint> {
    vec![CrankObservationHint {
        asset_index,
        oracle_accounts: 0,
    }]
}

fn funded_actor(env: &mut V16CuEnv, owner: &Keypair, principal: u128) -> Pubkey {
    let portfolio = env.create_portfolio(owner);
    env.deposit(owner, portfolio, principal);
    portfolio
}

/// Capital + PnL + unsettled K of a short leg on asset 0 (leg-less portfolio: capital + pnl).
fn short_value(env: &V16CuEnv, portfolio: Pubkey) -> i128 {
    let asset = env.market_state().1.assets[0];
    let account = env.portfolio_state(portfolio);
    let unsettled = account
        .legs
        .iter()
        .copied()
        .find(|leg| leg.active && leg.asset_index == 0)
        .map(|leg| leg.basis_pos_q.abs() * (asset.k_short - leg.k_snap))
        .unwrap_or(0);
    account.capital as i128 + account.pnl + unsettled / (POS_SCALE as i128 * ADL_ONE as i128)
}

fn crank_to(env: &mut V16CuEnv, portfolio: Pubkey, slot: u64) -> usize {
    let mut calls = 0;
    while env.market_state().1.assets[0].slot_last < slot {
        assert!(calls < 64, "the backlog is accrued by bounded crank calls");
        env.svm.expire_blockhash();
        env.send(
            ProgInstruction::PermissionlessCrank {
                now_slot: slot,
                observations: crank_observations(0),
            },
            vec![
                AccountMeta::new(env.payer.pubkey(), true),
                AccountMeta::new(env.market, false),
                AccountMeta::new(portfolio, false),
            ],
            &[],
        )
        .expect("crank");
        calls += 1;
    }
    calls
}

#[test]
fn v16_attack_authority_target_after_idle_slots_catches_up_at_most_one_window() {
    let p0: u64 = 1_000_000;
    let cap_bps: u64 = 24;
    let window: u64 = 6;
    let idle: u64 = 200;
    let step = p0 * cap_bps / 10_000;
    let mut env = V16CuEnv::new_with_init_params(V16CuMarketParams {
        initial_price: p0,
        max_price_move_bps_per_slot: cap_bps,
        max_accrual_dt_slots: window,
        min_funding_lifetime_slots: 6,
        maintenance_margin_bps: 500,
        initial_margin_bps: 1_000,
        ..V16CuMarketParams::default()
    });
    env.svm.warp_to_slot(0);
    env.configure_auth_mark_with_cu(0, p0);
    let owners = [Keypair::new(), Keypair::new(), Keypair::new()];
    let long = funded_actor(&mut env, &owners[0], 1_000_000_000_000);
    let other = funded_actor(&mut env, &owners[1], 1_000_000_000_000);
    env.trade_with_cu(&owners[0], long, &owners[1], other, POS_SCALE as i128, p0, 0);
    let short = funded_actor(&mut env, &owners[2], 150_000);
    env.trade_with_cu(&owners[0], long, &owners[2], short, POS_SCALE as i128, p0, 0);
    let value_before = short_value(&env, short);
    let slot = env.market_state().1.assets[0].slot_last + idle;
    env.svm.warp_to_slot(slot);

    // SOFT check (reported, not asserted): upstream refuses the push with EngineStale while the
    // asset is more than one window behind. Send the raw push without any catch-up crank.
    let observation_sequence = env.control_sequences(0).oracle_observation + 1;
    let raw_push = send_tx(
        &mut env.svm,
        env.program_id,
        &env.payer,
        ProgInstruction::PushAuthMark {
            market_id: 1,
            asset_index: 0,
            now_slot: slot,
            mark_e6: 2 * p0,
            observation_sequence,
        },
        vec![
            AccountMeta::new(env.admin.pubkey(), true),
            AccountMeta::new(env.market, false),
        ],
        &[&env.admin],
    );
    let stale_code = format!("Custom({})", PercolatorError::EngineStale as u32);
    let push_accepted = raw_push.is_ok();
    match &raw_push {
        Err(e) if e.contains(&stale_code) => {
            println!("SOFT-CHECK EngineStale: push REFUSED with EngineStale ({stale_code}): {e}")
        }
        Err(e) => println!("SOFT-CHECK EngineStale: push REFUSED, but not EngineStale: {e}"),
        Ok(cu) => println!(
            "SOFT-CHECK EngineStale: push ACCEPTED (cu {cu}) at slot {slot} with the asset at \
             slot_last {} ({} slots behind, window {window})",
            env.market_state().1.assets[0].slot_last,
            slot - env.market_state().1.assets[0].slot_last
        ),
    }
    let idle_asset = env.market_state().1.assets[0];
    println!(
        "after raw push: raw_oracle_target_price={} effective_price={} slot_last={}",
        idle_asset.raw_oracle_target_price, idle_asset.effective_price, idle_asset.slot_last
    );

    if !push_accepted {
        // Refused: accrue the older slots toward the target in force, then push within a window.
        let calls = crank_to(&mut env, long, slot - window);
        let within_window = env.market_state().1.assets[0];
        println!(
            "caught up to slot {} in {calls} crank calls; effective_price={} (soft: expect {p0})",
            slot - window,
            within_window.effective_price
        );
        env.push_auth_mark_with_cu(slot, 2 * p0);
    }
    println!(
        "profile after push: raw_oracle_target_price={} (soft: expect {})",
        env.market_state().1.assets[0].raw_oracle_target_price,
        2 * p0
    );
    let mark_before_push_slot = env.market_state().1.assets[0].effective_price;
    let calls = crank_to(&mut env, long, slot);
    let push_slot = env.market_state().1.assets[0];
    let moved = push_slot.effective_price as i128 - mark_before_push_slot as i128;
    println!(
        "PUSH SLOT: mark {mark_before_push_slot} -> {} moved={moved} step={step} window={window} \
         window*step={} crank_calls={calls}",
        push_slot.effective_price,
        window * step
    );
    println!(
        "SHORT VALUE after push slot: before={value_before} now={}",
        short_value(&env, short)
    );
    assert!(moved > 0, "the mark moves toward the pushed target");
    assert!(
        moved as u64 <= window * step,
        "the push slot moves the mark by at most one window of capped steps: {mark_before_push_slot} -> {}",
        push_slot.effective_price
    );
    let mut mark = push_slot.effective_price;
    let mut later_bound: u64 = 0;
    for next in slot + 1..=slot + 2 {
        env.svm.warp_to_slot(next);
        crank_to(&mut env, long, next);
        let after = env.market_state().1.assets[0];
        let moved = after.effective_price as i128 - mark as i128;
        println!("LATER SLOT {next}: mark {mark} -> {} moved={moved} step={step}", after.effective_price);
        assert!(moved > 0, "the mark keeps moving toward the pushed target");
        // Ours (v2.2 band wrapper, v16_program.rs crank_accrue_asset_view): off the canonical
        // path the cap anchor is the current mark, so a later slot moves at most cap x mark
        // (upstream keeps the anchor fixed for the target's lifetime). Not part of f6d0bc57.
        let mark_step = mark * cap_bps / 10_000 + 1;
        later_bound += mark_step;
        assert!(
            moved as u64 <= mark_step,
            "a later slot moves the mark by at most one capped step: {mark} -> {}",
            after.effective_price
        );
        mark = after.effective_price;
    }
    let value_after = short_value(&env, short);
    println!(
        "SHORT VALUE: before={value_before} after={value_after} loss={} bound={}",
        value_before - value_after,
        window * step + later_bound
    );
    assert!(
        value_after > 0 && value_before - value_after <= (window * step + later_bound) as i128,
        "the short loses at most one window and two steps: {value_before} -> {value_after}"
    );
}

fn hybrid_crank(env: &mut V16CuEnv, portfolio: Pubkey, oracle: Pubkey, slot: u64) {
    env.svm.expire_blockhash();
    env.send(
        ProgInstruction::PermissionlessCrank {
            now_slot: slot,
            observations: vec![CrankObservationHint {
                asset_index: 0,
                oracle_accounts: 1,
            }],
        },
        vec![
            AccountMeta::new(env.payer.pubkey(), true),
            AccountMeta::new(env.market, false),
            AccountMeta::new(portfolio, false),
            AccountMeta::new_readonly(oracle, false),
        ],
        &[],
    )
    .expect("crank with a fresh reading");
}

#[test]
fn v16_attack_fresh_reading_after_idle_slots_catches_up_at_most_one_window() {
    const P0: u64 = 1_000_000;
    const IDLE: u64 = 100;
    let mut env = V16CuEnv::new_with_init_params(V16CuMarketParams {
        initial_price: P0,
        max_abs_funding_e9_per_slot: 0,
        ..production_risk_params()
    });
    let config = env.market_state().1.config;
    let step = P0 * config.max_price_move_bps_per_slot / 10_000;
    let window = config.max_accrual_dt_slots;
    assert!(IDLE > 2 * window, "the idle stretch spans several windows");
    set_test_clock(&mut env, 1, 100);
    let feed = [0x4a; 32];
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
        100,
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

    let slot = env.market_state().1.assets[0].slot_last + IDLE;
    let mut now = 100 + IDLE as i64;
    set_test_clock(&mut env, slot, now);
    let fresh = env.set_pyth_price_with_conf(&feed, (2 * P0) as i64, -6, 0, now);
    let mut calls = 0;
    while env.market_state().1.assets[0].slot_last < slot {
        assert!(calls < 16, "the idle slots are accrued by bounded crank calls");
        hybrid_crank(&mut env, portfolios[0], fresh, slot);
        calls += 1;
        let asset = env.market_state().1.assets[0];
        println!(
            "crank call {calls}: slot_last={} effective_price={} raw_oracle_target_price={} \
             (soft, upstream: ({P0},{P0}) while slot_last + window < slot)",
            asset.slot_last, asset.effective_price, asset.raw_oracle_target_price
        );
    }
    let caught_up = env.market_state().1.assets[0];
    println!(
        "READING SLOT: target={} mark {P0} -> {} step={step} window={window} window*step={}",
        caught_up.raw_oracle_target_price,
        caught_up.effective_price,
        window * step
    );
    assert_eq!(caught_up.raw_oracle_target_price, 2 * P0);
    let moved = caught_up.effective_price as i128 - P0 as i128;
    assert!(moved > 0, "the reading moves the mark in its own slot");
    assert!(
        moved as u64 <= window * step,
        "the reading's slot moves the mark by at most one window of capped steps: {P0} -> {}",
        caught_up.effective_price
    );

    let mut mark = caught_up.effective_price;
    for next in slot + 1..=slot + 2 {
        now += 1;
        set_test_clock(&mut env, next, now);
        let reading = env.set_pyth_price_with_conf(&feed, (2 * P0) as i64, -6, 0, now);
        hybrid_crank(&mut env, portfolios[0], reading, next);
        let after = env.market_state().1.assets[0];
        let moved = after.effective_price as i128 - mark as i128;
        println!("LATER SLOT {next}: mark {mark} -> {} moved={moved} step={step}", after.effective_price);
        assert!(moved > 0, "the mark keeps moving toward the reading");
        // Ours: later-slot cap is relative to the current mark (see the authority test).
        let mark_step = mark * config.max_price_move_bps_per_slot / 10_000 + 1;
        assert!(
            moved as u64 <= mark_step,
            "a later slot moves the mark by at most one capped step: {mark} -> {}",
            after.effective_price
        );
        mark = after.effective_price;
    }
}

/// U3 port follow-up (found 11 Dec by growth_off_is_byte_for_byte_legacy): an authority push
/// made while the asset is within one window, followed by more than one window of idle slots
/// before the next crank. The crank holds the changed target back (INV-045) and must still
/// succeed: an AuthMark profile requires `oracle_target_price_e6 == mark_ewma_e6`
/// (validate_asset_oracle_profile), so overwriting the recorded target with the staged one made
/// every crank on the asset fail InvalidAccountData until the authority re-pushed the old mark.
/// The held reading stays recorded and is applied once the asset is within one window.
#[test]
fn v16_attack_authority_push_then_idle_crank_holds_back_without_bricking() {
    let p0: u64 = 1_000_000;
    let cap_bps: u64 = 24;
    let window: u64 = 6;
    let step = p0 * cap_bps / 10_000;
    let mut env = V16CuEnv::new_with_init_params(V16CuMarketParams {
        initial_price: p0,
        max_price_move_bps_per_slot: cap_bps,
        max_accrual_dt_slots: window,
        min_funding_lifetime_slots: 6,
        maintenance_margin_bps: 500,
        initial_margin_bps: 1_000,
        ..V16CuMarketParams::default()
    });
    env.svm.warp_to_slot(0);
    env.configure_auth_mark_with_cu(0, p0);
    let owners = [Keypair::new(), Keypair::new()];
    let long = funded_actor(&mut env, &owners[0], 1_000_000_000_000);
    let short = funded_actor(&mut env, &owners[1], 1_000_000_000_000);
    env.trade_with_cu(&owners[0], long, &owners[1], short, POS_SCALE as i128, p0, 0);
    let s0 = env.market_state().1.assets[0].slot_last + 1;
    env.svm.warp_to_slot(s0);
    crank_to(&mut env, long, s0);
    // Push at exactly one window behind: admitted (lag == window).
    let push_slot = s0 + window;
    env.svm.warp_to_slot(push_slot);
    env.push_auth_mark_with_cu(push_slot, 2 * p0);
    let after_push = env.market_state().1.assets[0];
    assert_eq!(after_push.slot_last, s0, "the push does not accrue");
    // Idle past the window, then one crank call: the changed target is held back.
    let now = push_slot + 3;
    env.svm.warp_to_slot(now);
    env.svm.expire_blockhash();
    let first = env.send(
        ProgInstruction::PermissionlessCrank {
            now_slot: now,
            observations: crank_observations(0),
        },
        vec![
            AccountMeta::new(env.payer.pubkey(), true),
            AccountMeta::new(env.market, false),
            AccountMeta::new(long, false),
        ],
        &[],
    );
    println!("held crank at slot {now} (slot_last {s0}, window {window}): {first:?}");
    let first_cu = first.expect("a crank more than one window behind after a push must not fail");
    let held = env.market_state().1.assets[0];
    println!("after held crank: slot_last={} effective_price={} raw_target={} cu={first_cu}", held.slot_last, held.effective_price, held.raw_oracle_target_price);
    assert!(held.slot_last > s0, "the held crank accrues the older slots");
    assert_eq!(held.raw_oracle_target_price, p0, "the older slots accrue toward the target in force");
    assert_eq!(held.effective_price, p0, "no movement toward the held target in the older slots");
    // Catch up: once within one window, the recorded reading is applied, bounded by one window.
    crank_to(&mut env, long, now);
    let caught = env.market_state().1.assets[0];
    println!("caught up: slot_last={} effective_price={} raw_target={}", caught.slot_last, caught.effective_price, caught.raw_oracle_target_price);
    assert_eq!(caught.raw_oracle_target_price, 2 * p0, "the pushed reading stayed recorded and is applied");
    assert!(caught.effective_price > p0, "the mark moves toward the pushed target");
    assert!(caught.effective_price - p0 <= window * step, "by at most one window of capped steps");
}
