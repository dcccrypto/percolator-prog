//! INV-046 r3 clamp: host property tests for the two pure policy functions behind the clamp
//! (council progInv046r3b r2#11 follow-up). Deterministic xorshift64 loop, fixed seed.

use percolator_prog::policy_v16::{
    collected_fee_supported_move_bps, dynamic_fee_bps_with_externality_floor,
    dynamic_fee_bps_with_externality_floor_capped,
};

const CASES: u32 = 200_000;

struct Rng(u64);
impl Rng {
    fn below(&mut self, m: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % m
    }
}

/// Result in [base, cap]; equals max(base, uncapped) when that is <= cap, cap otherwise; None
/// only when base > cap.
#[test]
fn capped_fee_is_in_base_cap_and_matches_the_uncapped_fixpoint_below_the_cap() {
    let mut r = Rng(0x9E37_79B9_7F4A_7C15);
    let (mut equal, mut capped, mut zero_notional) = (0u32, 0u32, 0u32);
    for _ in 0..CASES {
        let base = r.below(200);
        let cap = base + r.below(10_001 - base);
        let old = 1 + r.below(200_000_000_000);
        let exec = (old as i128 + (r.below(2 * old / 5 + 1) as i128 - (old / 5) as i128)).max(1) as u64;
        let hl = r.below(1000);
        let last = r.below(1000);
        let now = last + r.below(500);
        let tn = r.below(1_000_000_000_000) as u128;
        let side = r.below(10_000_000_000_000) as u128;
        let men = core::cmp::max(side, tn) * 2;
        let mmf = if r.below(2) == 0 { 0 } else { r.below(1_000_000) };
        let floor = r.below(200) * core::cmp::max(1, now - last);
        let ctx = format!(
            "base={base} cap={cap} old={old} exec={exec} hl={hl} last={last} now={now} tn={tn} men={men} mmf={mmf} floor={floor}"
        );
        let c = dynamic_fee_bps_with_externality_floor_capped(
            base, old, exec, hl, last, now, tn, men, mmf, floor, cap,
        )
        .unwrap_or_else(|| panic!("None with base <= cap: {ctx}"));
        assert!(c >= base && c <= cap, "{c} outside [{base}, {cap}]: {ctx}");
        if tn == 0 {
            assert_eq!(c, base, "zero notional returns the base: {ctx}");
            zero_notional += 1;
            continue;
        }
        let u = dynamic_fee_bps_with_externality_floor(
            base, old, exec, hl, last, now, tn, men, mmf, floor,
        );
        match u {
            Some(uv) if core::cmp::max(base, uv) <= cap => {
                assert_eq!(c, core::cmp::max(base, uv), "equals the uncapped result: {ctx}");
                equal += 1;
            }
            _ => {
                assert_eq!(c, cap, "uncapped is above the cap (or refused): charged AT the cap: {ctx}");
                capped += 1;
            }
        }
    }
    eprintln!("equal={equal} capped={capped} zero_notional={zero_notional}");
    assert!(equal > 1000 && capped > 1000, "both branches must be exercised");
}

#[test]
fn capped_fee_is_none_only_when_base_exceeds_the_cap() {
    let mut r = Rng(0xD1B5_4A32_D192_ED03);
    for _ in 0..CASES {
        let base = r.below(10_500);
        let cap = r.below(10_001); // callers cap at the market max (<= 10_000)
        let tn = r.below(1_000_000_000) as u128;
        let out = dynamic_fee_bps_with_externality_floor_capped(
            base, 1_000_000, 1_010_000, 10, 0, 5, tn, tn * 2, 0, 0, cap,
        );
        if base > cap || base > 10_000 {
            assert_eq!(out, None, "base={base} cap={cap}");
        } else {
            let v = out.unwrap_or_else(|| panic!("None with base={base} <= cap={cap}"));
            assert!(v >= base && v <= cap, "{v} outside [{base}, {cap}]");
        }
    }
}

/// supported move <= the move the fee above the base paid for; a shortfall (collected <= base)
/// supports 0; a zero notional supports 0.
#[test]
fn collected_fee_supported_move_never_exceeds_what_the_fee_paid_for() {
    let mut r = Rng(0x2545_F491_4F6C_DD1D);
    let (mut positive, mut shortfall) = (0u32, 0u32);
    for _ in 0..CASES {
        let notional = r.below(1_000_000_000_000_000) as u128;
        let base_paid = r.below(1_000_000_000_000) as u128;
        let collected = if r.below(3) == 0 {
            r.below(1_000_000_000_000) as u128 // may fall short of the base
        } else {
            base_paid + r.below(1_000_000_000_000) as u128
        };
        let m = collected_fee_supported_move_bps(collected, base_paid, notional).unwrap();
        if notional == 0 || collected <= base_paid {
            assert_eq!(m, 0, "collected={collected} base={base_paid} notional={notional}");
            shortfall += 1;
        } else {
            // m bps of notional costs at most the fee above the base: m * notional <= above * 1e4
            assert!(
                (m as u128) * notional <= (collected - base_paid) * 10_000,
                "supported {m} bps exceeds the fee paid: collected={collected} base={base_paid} notional={notional}"
            );
            // and it is the largest such integer (floor), so nothing paid for is dropped by > 1 bp
            assert!(
                (m as u128 + 1) * notional > (collected - base_paid) * 10_000 || m == u64::MAX,
                "not the floor"
            );
            if m > 0 {
                positive += 1;
            }
        }
    }
    assert!(positive > 1000 && shortfall > 1000, "both branches must be exercised");
}
