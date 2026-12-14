//! INV-045 keeper ordering (keeper PR dcccrypto/percolator-oracle-keeper#551): on an exposed asset
//! more than one window (`max_accrual_dt_slots`) behind, a CHANGED PushAuthMark is refused
//! EngineStale (19). The keeper sends ONE transaction `[observation cranks on its flat anchor,
//! push, commit crank]`. These tests run that transaction on the real wrapper:
//! - the bare changed push is refused 19 and writes nothing;
//! - the bundle with cranks to the clock lands; the commit crank stages the pushed mark at dt 0, so
//!   the effective price moves from the next slot;
//! - the bundle with cranks only until the lag is <= one window lands too, and the commit crank
//!   applies the pushed mark to that last window in the same slot;
//! - the D8 HELD form behaves the same and leaves `last_good_oracle_slot`;
//! - a push of the staged (unchanged) mark is never refused by INV-045.

use super::*;

const P0: u64 = 1_000_000;
const WINDOW: u64 = 6;
const CAP_BPS: u64 = 24;
const LAG: u64 = 35;

struct World {
    env: V16CuEnv,
    anchor: Pubkey,
    now: u64,
}

/// AuthMark asset 0 with open interest (long vs short), a flat funded anchor portfolio (the
/// keeper's accrue anchor), and the clock `LAG` slots past the asset's last accrual.
fn world() -> World {
    let mut env = V16CuEnv::new_with_init_params(V16CuMarketParams {
        initial_price: P0,
        max_price_move_bps_per_slot: CAP_BPS,
        max_accrual_dt_slots: WINDOW,
        min_funding_lifetime_slots: WINDOW,
        maintenance_margin_bps: 500,
        initial_margin_bps: 1_000,
        ..V16CuMarketParams::default()
    });
    env.svm.warp_to_slot(0);
    env.configure_auth_mark_with_cu(0, P0);
    let (lo, so, ao) = (Keypair::new(), Keypair::new(), Keypair::new());
    let long = env.create_portfolio(&lo);
    env.deposit(&lo, long, 1_000_000_000_000);
    let short = env.create_portfolio(&so);
    env.deposit(&so, short, 1_000_000_000_000);
    env.trade_with_cu(&lo, long, &so, short, POS_SCALE as i128, P0, 0);
    let anchor = env.create_portfolio(&ao);
    env.deposit(&ao, anchor, 1_000_000);
    let a = env.market_state().1.assets[0];
    assert!(a.oi_eff_long_q != 0 && a.oi_eff_short_q != 0, "exposed asset");
    let now = a.slot_last + LAG;
    env.svm.warp_to_slot(now);
    World { env, anchor, now }
}

fn crank_ix(w: &World) -> Instruction {
    Instruction {
        program_id: w.env.program_id,
        accounts: vec![
            AccountMeta::new(w.env.payer.pubkey(), true),
            AccountMeta::new(w.env.market, false),
            AccountMeta::new(w.anchor, false),
        ],
        data: ProgInstruction::PermissionlessCrank {
            now_slot: w.now,
            observations: vec![CrankObservationHint { asset_index: 0, oracle_accounts: 0 }],
        }
        .encode(),
    }
}

/// Tag 63 as the oracle authority; `held` appends the D8 flag byte (1).
fn push_ix(w: &World, mark: u64, held: bool) -> Instruction {
    let mut data = ProgInstruction::PushAuthMark {
        market_id: 1,
        asset_index: 0,
        now_slot: w.now,
        mark_e6: mark,
        observation_sequence: w.env.control_sequences(0).oracle_observation + 1,
    }
    .encode();
    if held {
        data.push(1);
    }
    Instruction {
        program_id: w.env.program_id,
        accounts: vec![
            AccountMeta::new(w.env.admin.pubkey(), true),
            AccountMeta::new(w.env.market, false),
        ],
        data,
    }
}

fn send_ixs(w: &mut World, ixs: Vec<Instruction>) -> Result<u64, String> {
    let mut all = vec![heap_ix(), cu_ix()];
    all.extend(ixs);
    w.env.svm.expire_blockhash();
    let tx = Transaction::new_signed_with_payer(
        &all,
        Some(&w.env.payer.pubkey()),
        &[&w.env.payer, &w.env.admin],
        w.env.svm.latest_blockhash(),
    );
    w.env
        .svm
        .send_transaction(tx)
        .map(|m| m.compute_units_consumed)
        .map_err(|e| format!("{:?} logs: {:?}", e.err, e.meta.logs.iter().rev().take(6).collect::<Vec<_>>()))
}

fn bundle(w: &World, cranks: u64, mark: u64, held: bool) -> Vec<Instruction> {
    let mut ixs: Vec<Instruction> = (0..cranks).map(|_| crank_ix(w)).collect();
    ixs.push(push_ix(w, mark, held));
    ixs.push(crank_ix(w));
    ixs
}

fn asset(w: &World) -> percolator::AssetStateV16 {
    w.env.market_state().1.assets[0]
}

#[test]
fn inv045_bare_changed_push_on_a_lagging_exposed_asset_is_refused_19_and_writes_nothing() {
    let mut w = world();
    let before = w.env.svm.get_account(&w.env.market).unwrap();
    let r = { let ixs = vec![push_ix(&w, 2 * P0, false)]; send_ixs(&mut w, ixs) };
    let stale = format!("Custom({})", PercolatorError::EngineStale as u32);
    assert!(r.as_ref().is_err_and(|e| e.contains(&stale)), "bare changed push: {r:?}");
    assert_eq!(w.env.svm.get_account(&w.env.market).unwrap(), before, "refusal writes nothing");
    // The same refusal for the D8 HELD form.
    let r = { let ixs = vec![push_ix(&w, 2 * P0, true)]; send_ixs(&mut w, ixs) };
    assert!(r.as_ref().is_err_and(|e| e.contains(&stale)), "bare changed HELD push: {r:?}");
}

#[test]
fn inv045_push_of_the_staged_mark_is_not_refused_while_lagging() {
    let mut w = world();
    let staged = asset(&w).raw_oracle_target_price;
    assert_eq!(staged, P0);
    { let ixs = vec![push_ix(&w, staged, false)]; send_ixs(&mut w, ixs) }.expect("same-mark push on a lagging asset");
}

#[test]
fn inv045_keeper_bundle_cranks_to_the_clock_then_push_then_commit_lands() {
    let mut w = world();
    let cranks = LAG.div_ceil(WINDOW);
    let cu = { let ixs = bundle(&w, cranks, 2 * P0, false); send_ixs(&mut w, ixs) }
        .expect("[cranks to the clock, changed push, commit crank] in one tx");
    let a = asset(&w);
    println!("KEEPER-BUNDLE to-clock cranks={cranks} cu={cu} slot_last={} raw={} eff={}", a.slot_last, a.raw_oracle_target_price, a.effective_price);
    assert_eq!(a.slot_last, w.now, "the cranks reached the clock");
    assert_eq!(a.raw_oracle_target_price, 2 * P0, "the commit crank staged the pushed mark");
    assert_eq!(a.effective_price, P0, "staged at dt 0: the price has not moved yet");
    // The next slot's crank moves the price toward the pushed mark.
    w.now += 1;
    w.env.svm.warp_to_slot(w.now);
    w.env.svm.expire_blockhash();
    let (now, anchor, payer, market) = (w.now, w.anchor, w.env.payer.pubkey(), w.env.market);
    w.env
        .send(
            ProgInstruction::PermissionlessCrank {
                now_slot: now,
                observations: vec![CrankObservationHint { asset_index: 0, oracle_accounts: 0 }],
            },
            vec![AccountMeta::new(payer, true), AccountMeta::new(market, false), AccountMeta::new(anchor, false)],
            &[],
        )
        .expect("next-slot crank");
    let a = asset(&w);
    assert!(a.effective_price > P0, "the next slot applies the pushed mark: {}", a.effective_price);
}

#[test]
fn inv045_keeper_bundle_cranks_to_within_one_window_applies_the_mark_to_that_window() {
    let mut w = world();
    let cranks = (LAG - WINDOW).div_ceil(WINDOW);
    { let ixs = bundle(&w, cranks, 2 * P0, false); send_ixs(&mut w, ixs) }
        .expect("[cranks to within one window, changed push, commit crank] in one tx");
    let a = asset(&w);
    println!("KEEPER-BUNDLE within-window cranks={cranks} slot_last={} raw={} eff={}", a.slot_last, a.raw_oracle_target_price, a.effective_price);
    assert_eq!(a.slot_last, w.now, "the commit crank accrued the last window");
    assert_eq!(a.raw_oracle_target_price, 2 * P0);
    assert!(a.effective_price > P0, "the last window moved the price toward the pushed mark in the same slot");
}

#[test]
fn inv045_keeper_bundle_held_push_lands_and_leaves_last_good() {
    let mut w = world();
    let last_good = state::read_asset_oracle_profile(&w.env.svm.get_account(&w.env.market).unwrap().data, 0)
        .unwrap()
        .last_good_oracle_slot;
    let cranks = LAG.div_ceil(WINDOW);
    { let ixs = bundle(&w, cranks, 2 * P0, true); send_ixs(&mut w, ixs) }.expect("HELD bundle");
    let profile =
        state::read_asset_oracle_profile(&w.env.svm.get_account(&w.env.market).unwrap().data, 0).unwrap();
    assert_eq!(profile.last_good_oracle_slot, last_good, "HELD leaves the open-freshness slot");
    assert_eq!(profile.mark_ewma_e6, 2 * P0);
    assert_eq!(asset(&w).raw_oracle_target_price, 2 * P0);
}

#[test]
fn inv045_keeper_bundle_with_too_few_cranks_is_refused_19_at_the_push() {
    let mut w = world();
    let cranks = (LAG - WINDOW).div_ceil(WINDOW) - 1; // leaves the asset more than one window behind
    let before = w.env.svm.get_account(&w.env.market).unwrap();
    let r = { let ixs = bundle(&w, cranks, 2 * P0, false); send_ixs(&mut w, ixs) };
    let stale = format!("Custom({})", PercolatorError::EngineStale as u32);
    // ix 0, 1 = heap + CU; the push is ix 2 + cranks.
    let at_push = format!("InstructionError({}, Custom({}))", 2 + cranks, PercolatorError::EngineStale as u32);
    assert!(r.as_ref().is_err_and(|e| e.contains(&stale) && e.contains(&at_push)), "too few cranks: {r:?}");
    assert_eq!(w.env.svm.get_account(&w.env.market).unwrap(), before, "the tx rolls back");
}
