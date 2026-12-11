//! RC9 2 (council rc-port74d-r2 finding 3): the wrapper's tag-5 guard on a REFUSED Liquidate plan.
//! A refused plan may leave the account's refresh (engine spec 11.2 S1a-6), whose only money
//! movement is rent (capital to insurance, booked as unrouted LP rent). Anything else reverts.

use percolator_prog::processor::{refused_plan_money_unchanged_but_rent, RefusedPlanMoneyV22};

fn base() -> RefusedPlanMoneyV22 {
    RefusedPlanMoneyV22 {
        vault: 10_000_000,
        insurance: 1_000,
        c_tot: 9_000_000,
        rent_unrouted: 50,
        capital: 2_000_000,
        fee_credits: 0,
        cp_capital: 5_000_000,
        cp_fee_credits: 0,
        assets: [7; 32],
    }
}

#[test]
fn rc9_guard_admits_an_unchanged_state_and_a_rent_only_refresh() {
    let b = base();
    assert!(refused_plan_money_unchanged_but_rent(&b, &b));
    let rent = RefusedPlanMoneyV22 {
        insurance: b.insurance + 30,
        c_tot: b.c_tot - 30,
        rent_unrouted: b.rent_unrouted + 30,
        capital: b.capital - 30,
        ..b
    };
    assert!(refused_plan_money_unchanged_but_rent(&b, &rent));
}

#[test]
fn rc9_guard_refuses_a_fee_principal_vault_or_asset_move() {
    let b = base();
    let fee = RefusedPlanMoneyV22 {
        insurance: b.insurance + 501,
        c_tot: b.c_tot - 501,
        capital: b.capital - 501,
        ..b
    };
    assert!(
        !refused_plan_money_unchanged_but_rent(&b, &fee),
        "a liquidation fee"
    );
    let principal = RefusedPlanMoneyV22 {
        c_tot: b.c_tot - 10,
        capital: b.capital - 10,
        ..b
    };
    assert!(
        !refused_plan_money_unchanged_but_rent(&b, &principal),
        "a principal move"
    );
    let insurance_used = RefusedPlanMoneyV22 {
        insurance: b.insurance - 1,
        ..b
    };
    assert!(
        !refused_plan_money_unchanged_but_rent(&b, &insurance_used),
        "insurance used"
    );
    let vault = RefusedPlanMoneyV22 {
        vault: b.vault - 1,
        ..b
    };
    assert!(!refused_plan_money_unchanged_but_rent(&b, &vault), "vault");
    let assets = RefusedPlanMoneyV22 {
        assets: [8; 32],
        ..b
    };
    assert!(
        !refused_plan_money_unchanged_but_rent(&b, &assets),
        "A/OI/B or booked loss"
    );
    let rent_more_than_capital = RefusedPlanMoneyV22 {
        insurance: b.insurance + 30,
        c_tot: b.c_tot - 30,
        rent_unrouted: b.rent_unrouted + 30,
        capital: b.capital - 31,
        ..b
    };
    assert!(
        !refused_plan_money_unchanged_but_rent(&b, &rent_more_than_capital),
        "the target lost more capital than the rent"
    );
}

/// RC14 7 (council rc-port74d-r3 note 7): fee credits of the target and the counterparty, and the
/// counterparty's capital, are covered; the rent split between the two capitals must be exact.
#[test]
fn rc14_guard_covers_fee_credits_and_counterparty_capital() {
    let b = base();
    let split_rent = RefusedPlanMoneyV22 {
        insurance: b.insurance + 30,
        c_tot: b.c_tot - 30,
        rent_unrouted: b.rent_unrouted + 30,
        capital: b.capital - 10,
        cp_capital: b.cp_capital - 20,
        ..b
    };
    assert!(
        refused_plan_money_unchanged_but_rent(&b, &split_rent),
        "rent settled on both refreshed accounts"
    );
    let cp_fee = RefusedPlanMoneyV22 {
        insurance: b.insurance + 501,
        c_tot: b.c_tot - 501,
        cp_capital: b.cp_capital - 501,
        ..b
    };
    assert!(
        !refused_plan_money_unchanged_but_rent(&b, &cp_fee),
        "a fee charged to the counterparty"
    );
    let cp_principal = RefusedPlanMoneyV22 {
        c_tot: b.c_tot - 7,
        cp_capital: b.cp_capital - 7,
        ..b
    };
    assert!(
        !refused_plan_money_unchanged_but_rent(&b, &cp_principal),
        "a counterparty principal move"
    );
    let target_debt = RefusedPlanMoneyV22 {
        fee_credits: -501,
        insurance: b.insurance + 501,
        ..b
    };
    assert!(
        !refused_plan_money_unchanged_but_rent(&b, &target_debt),
        "a fee taken as target fee debt"
    );
    let cp_debt = RefusedPlanMoneyV22 {
        cp_fee_credits: -1,
        ..b
    };
    assert!(
        !refused_plan_money_unchanged_but_rent(&b, &cp_debt),
        "counterparty fee credits moved"
    );
    let rent_short = RefusedPlanMoneyV22 {
        insurance: b.insurance + 30,
        c_tot: b.c_tot - 30,
        rent_unrouted: b.rent_unrouted + 30,
        capital: b.capital - 10,
        cp_capital: b.cp_capital - 10,
        ..b
    };
    assert!(
        !refused_plan_money_unchanged_but_rent(&b, &rent_short),
        "capital drops must add up to the rent exactly"
    );
}
