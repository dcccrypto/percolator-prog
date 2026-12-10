#![cfg(not(kani))]
//! jobgate: full-width properties of the spot gate's pure math (`depth_src_v22::spot_range_e6`,
//! `spot_band_verdict`, `pool_spot_reserves`). The Kani harnesses in src/depth_src_v22.rs prove the
//! same claims on bounded inputs; neither alone is the claim.

use percolator::wide_math::U256;
use percolator_prog::depth_src_v22::{self as ds, SpotVerdict};
use proptest::prelude::*;

fn u(x: u128) -> U256 {
    U256::from_u128(x)
}

/// 10^e as U256 (e <= 60).
fn pow10(e: u32) -> U256 {
    let mut r = u(1);
    for _ in 0..e {
        r = r.checked_mul(u(10)).unwrap();
    }
    r
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(20_000))]

    /// SOUND: a `Within` range has no spot outside the band; TIGHT: a single spot inside the band
    /// (both edges included) passes; degenerate inputs are exactly `Unavailable`.
    #[test]
    fn band_sound_tight(p in any::<u64>(), a in any::<u64>(), b in any::<u64>(), g in 0u64..12_000, t in any::<u64>()) {
        let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
        let v = ds::spot_band_verdict(p, lo, hi, g);
        let degenerate = p == 0 || lo == 0 || g >= 10_000;
        prop_assert_eq!(v == SpotVerdict::Unavailable, degenerate);
        let within = |s: u64| (s as u128).abs_diff(p as u128) * 10_000 <= (g as u128) * (p as u128);
        if v == SpotVerdict::Within {
            let s = if hi > lo { lo + t % (hi - lo + 1) } else { lo };
            prop_assert!(within(lo) && within(hi) && within(s));
        }
        if !degenerate && lo == hi {
            prop_assert_eq!(v == SpotVerdict::Within, within(lo));
        }
        if !degenerate && within(lo) && within(hi) {
            prop_assert_eq!(v, SpotVerdict::Within);
        }
    }

    /// The exact +-g edges pass and one atom past them does not (P divisible by 10_000).
    #[test]
    fn band_edges(k in 1u64..1_000_000_000_000, g in 1u64..1_000) {
        let p = k * 10_000;
        let up = p + k * g;
        let dn = p - k * g;
        prop_assert_eq!(ds::spot_band_verdict(p, up, up, g), SpotVerdict::Within);
        prop_assert_eq!(ds::spot_band_verdict(p, dn, dn, g), SpotVerdict::Within);
        prop_assert_eq!(ds::spot_band_verdict(p, up + 1, up + 1, g), SpotVerdict::Diverged);
        prop_assert_eq!(ds::spot_band_verdict(p, dn - 1, dn - 1, g), SpotVerdict::Diverged);
        prop_assert_eq!(ds::spot_band_verdict(p, dn, up + 1, g), SpotVerdict::Diverged);
    }

    /// The range is rounded OUTWARD and is the tightest such integer range:
    /// lo = floor(q.lo*K / b.hi), hi = ceil(q.hi*K / b.lo), K = conv * 10^exp10.
    #[test]
    fn range_outward_and_tight(b0 in 1u64.., db in any::<u32>(), q0 in 1u64.., dq in any::<u32>(), c0 in 1u64.., dc in prop_oneof![Just(0u64), any::<u32>().prop_map(|x| x as u64)], e in -30i32..=30) {
        let b = (b0, b0.saturating_add(db as u64));
        let q = (q0, q0.saturating_add(dq as u64));
        let c = (c0, c0.saturating_add(dc));
        let k = |cv: u64| if e >= 0 { u(cv as u128).checked_mul(pow10(e as u32)) } else { Some(u(cv as u128)) };
        let den = if e >= 0 { u(1) } else { pow10((-e) as u32) };
        let got = ds::spot_range_e6(b, q, c, e);
        let (Some(num_lo), Some(num_hi)) = (k(c.0), k(c.1)) else { prop_assert!(got.is_none()); return Ok(()); };
        // exact rationals: lo* = q.0*c.0*10^e/b.1, hi* = q.1*c.1*10^e/b.0
        let lo_n = u(q.0 as u128).checked_mul(num_lo);
        let lo_d = u(b.1 as u128).checked_mul(den);
        let hi_n = u(q.1 as u128).checked_mul(num_hi);
        let hi_d = u(b.0 as u128).checked_mul(den);
        match (got, lo_n, lo_d, hi_n, hi_d) {
            (Some((lo, hi)), Some(lo_n), Some(lo_d), Some(hi_n), Some(hi_d)) => {
                prop_assert!(lo > 0 && lo <= hi);
                // lo <= lo* < lo + 1
                prop_assert!(u(lo as u128).checked_mul(lo_d).map_or(false, |x| x <= lo_n));
                prop_assert!(u(lo as u128 + 1).checked_mul(lo_d).map_or(true, |x| x > lo_n));
                // hi - 1 < hi* <= hi
                prop_assert!(u(hi as u128).checked_mul(hi_d).map_or(true, |x| x >= hi_n));
                prop_assert!(u(hi as u128 - 1).checked_mul(hi_d).map_or(false, |x| x < hi_n));
            }
            (None, _, _, _, _) => {} // overflow / lo 0 / hi > u64: refuses, which only refuses opens
            _ => prop_assert!(false, "range returned where the reference overflowed"),
        }
    }

    /// The Kani harnesses `kani_spot_range_rounds_outward_*` stub `U256::checked_div` with a
    /// floor-division model (CBMC cannot finish the shift-subtract loop). This pins floor division to the
    /// production (non-Kani, limb) `U256::checked_div` on every u128 operand pair.
    #[test]
    fn u256_div_matches_u128_div(a in any::<u128>(), b in any::<u128>(), sa in 0u32..128, sb in 0u32..128) {
        for (x, y) in [(a, b), (a >> sa, b >> sb), (a, (b >> sb).max(1)), (a >> sa, b)] {
            let got = u(x).checked_div(u(y));
            if y == 0 {
                prop_assert!(got.is_none());
            } else {
                prop_assert_eq!(got, Some(u(x / y)));
            }
        }
    }

    /// Same for the `U256::checked_mul` model: equals u128 multiplication whenever the product
    /// fits u128 (the model's domain is the smaller u64 one).
    #[test]
    fn u256_mul_matches_u128_mul(a in any::<u64>(), b in any::<u64>(), sa in 0u32..64, sb in 0u32..64) {
        for (x, y) in [(a as u128, b as u128), ((a >> sa) as u128, (b >> sb) as u128), (u64::MAX as u128, b as u128)] {
            prop_assert_eq!(u(x).checked_mul(u(y)), Some(u(x * y)));
        }
    }

    /// Widening the conversion range never narrows the spot range (Pyth conf widening only refuses).
    #[test]
    fn conv_widening_only_widens(b0 in 1u64..1u64 << 40, q0 in 1u64..1u64 << 40, c in 1u64..1u64 << 30, w in 0u64..1u64 << 20, e in -12i32..=6) {
        let lo_c = c.saturating_sub(w).max(1);
        let narrow = ds::spot_range_e6((b0, b0), (q0, q0), (c, c), e);
        let wide = ds::spot_range_e6((b0, b0), (q0, q0), (lo_c, c + w), e);
        if let (Some(n), Some(wd)) = (narrow, wide) {
            prop_assert!(wd.0 <= n.0 && n.1 <= wd.1);
        }
    }

    /// PumpSwap: the quote range is the hull of {vault+virtual, vault-fees, vault-fees+virtual};
    /// the base side is the raw base vault. Raydium: vault - fees exactly; swaps disabled -> None.
    #[test]
    fn pool_reserve_ranges(v0 in 1u64..u64::MAX / 4, v1 in 1u64..u64::MAX / 4, vq in -(1i64 << 40)..(1i64 << 40), pf in 0u64..(1u64 << 40), cf in 0u64..(1u64 << 40)) {
        let mut d = vec![0u8; ds::PUMPSWAP_OFF_CREATOR_FEES + 8];
        d[..8].copy_from_slice(&ds::PUMPSWAP_POOL_DISC);
        d[ds::PUMPSWAP_OFF_VIRTUAL_QUOTE..ds::PUMPSWAP_OFF_VIRTUAL_QUOTE + 16].copy_from_slice(&(vq as i128).to_le_bytes());
        d[ds::PUMPSWAP_OFF_PROTOCOL_FEES..ds::PUMPSWAP_OFF_PROTOCOL_FEES + 8].copy_from_slice(&pf.to_le_bytes());
        d[ds::PUMPSWAP_OFF_CREATOR_FEES..ds::PUMPSWAP_OFF_CREATOR_FEES + 8].copy_from_slice(&cf.to_le_bytes());
        let c = [v1 as i128 + vq as i128, v1 as i128 - (pf + cf) as i128, v1 as i128 - (pf + cf) as i128 + vq as i128];
        let lo = *c.iter().min().unwrap();
        let hi = *c.iter().max().unwrap();
        let got = ds::pool_spot_reserves(ds::AMM_PUMPSWAP, &d, [v0, v1]);
        if lo <= 0 {
            prop_assert!(got.is_none());
        } else {
            prop_assert_eq!(got, Some([(v0, v0), (lo as u64, hi as u64)]));
        }
    }
}

#[test]
fn raydium_swaps_disabled_or_zero_is_none() {
    let mut d = vec![0u8; ds::RAYDIUM_POOL_LEN];
    d[..8].copy_from_slice(&ds::RAYDIUM_POOL_DISC);
    assert_eq!(ds::pool_spot_reserves(ds::AMM_RAYDIUM_CPMM, &d, [5, 7]), Some([(5, 5), (7, 7)]));
    assert_eq!(ds::pool_spot_reserves(ds::AMM_RAYDIUM_CPMM, &d, [0, 7]), None, "zero base reserve");
    d[ds::RAYDIUM_OFF_STATUS] |= ds::RAYDIUM_STATUS_SWAP_DISABLED;
    assert_eq!(ds::pool_spot_reserves(ds::AMM_RAYDIUM_CPMM, &d, [5, 7]), None, "swaps disabled");
    assert_eq!(ds::pool_spot_reserves(99, &d, [5, 7]), None, "unknown kind");
}
