//! longtail LT-1 pure predicates (src/depth_src_v22.rs). Exhaustive edges + proptests.
use percolator_prog::depth_src_v22 as ds;
use proptest::prelude::*;

#[test]
fn lt1_exit_favourable_edges() {
    let p = 1_000_000u64;
    // long closes at P_last: favourable iff the whole range is more than g BELOW p
    assert!(!ds::spot_exit_favourable(p, 995_000, 995_000, 50, true), "exactly g below is not favourable");
    assert!(ds::spot_exit_favourable(p, 994_999, 994_999, 50, true), "1 atom past g is favourable");
    assert!(!ds::spot_exit_favourable(p, 990_000, 995_000, 50, true), "hi inside the band: not favourable");
    assert!(!ds::spot_exit_favourable(p, 1_020_000, 1_020_000, 50, true), "spot above p: adverse for a long closer");
    // short closes (buys) at P_last: favourable iff the whole range is more than g ABOVE p
    assert!(!ds::spot_exit_favourable(p, 1_005_000, 1_005_000, 50, false));
    assert!(ds::spot_exit_favourable(p, 1_005_001, 1_005_001, 50, false));
    assert!(!ds::spot_exit_favourable(p, 1_004_000, 1_010_000, 50, false), "lo inside the band");
    assert!(!ds::spot_exit_favourable(p, 980_000, 980_000, 50, false), "spot below p: adverse for a short closer");
    // unusable inputs never refuse
    assert!(!ds::spot_exit_favourable(0, 1, 1, 50, true));
    assert!(!ds::spot_exit_favourable(p, 0, 0, 50, true));
    assert!(!ds::spot_exit_favourable(p, 2, 1, 50, true));
    assert!(!ds::spot_exit_favourable(p, 1, 1, 10_000, true));
    assert!(!ds::spot_exit_favourable(u64::MAX, u64::MAX, u64::MAX, 50, false));
}

#[test]
fn lt1_keys_match_requires_exact_pinned_keys() {
    let mut pin = ds::DepthSourceV22::default();
    pin.flags = 1; // ACTIVE
    pin.pool = [1; 32];
    pin.base_vault = [2; 32];
    pin.quote_vault = [3; 32];
    pin.quote_mint = [9; 32];
    assert!(ds::spot_proof_keys_match(&pin, &[[1; 32], [2; 32], [3; 32]]));
    assert!(!ds::spot_proof_keys_match(&pin, &[[1; 32], [3; 32], [2; 32]]), "vault order matters");
    assert!(!ds::spot_proof_keys_match(&pin, &[[7; 32], [2; 32], [3; 32]]), "wrong pool");
    assert!(!ds::spot_proof_keys_match(&pin, &[[1; 32], [2; 32]]), "too few");
    assert!(!ds::spot_proof_keys_match(&pin, &[[1; 32], [2; 32], [3; 32], [4; 32]]), "too many for a non-WSOL pin");
    pin.quote_mint = ds::WSOL_MINT;
    let pyth = ds::PYTH_SOL_USD_PUSH_FEED.to_bytes();
    assert!(ds::spot_proof_keys_match(&pin, &[[1; 32], [2; 32], [3; 32], pyth]));
    assert!(!ds::spot_proof_keys_match(&pin, &[[1; 32], [2; 32], [3; 32], [5; 32]]), "WSOL pin needs the pinned Pyth feed");
    assert!(!ds::spot_proof_keys_match(&pin, &[[1; 32], [2; 32], [3; 32]]), "WSOL pin needs 4 keys");
    pin.flags = 0;
    assert!(!ds::spot_proof_keys_match(&pin, &[[1; 32], [2; 32], [3; 32], pyth]), "inactive pin");
}

proptest! {
    /// Never favourable for BOTH sides; monotone in g (a wider g never refuses more); a range
    /// containing p is never favourable for either side.
    #[test]
    fn lt1_exit_favourable_props(p in 1u64..u64::MAX, a in 1u64..u64::MAX, b in 1u64..u64::MAX, g in 0u64..10_000, g2 in 0u64..10_000) {
        let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
        let l = ds::spot_exit_favourable(p, lo, hi, g, true);
        let s = ds::spot_exit_favourable(p, lo, hi, g, false);
        prop_assert!(!(l && s));
        if lo <= p && p <= hi { prop_assert!(!l && !s); }
        let (gs, gw) = if g <= g2 { (g, g2) } else { (g2, g) };
        if ds::spot_exit_favourable(p, lo, hi, gw, true) { prop_assert!(ds::spot_exit_favourable(p, lo, hi, gs, true)); }
        if ds::spot_exit_favourable(p, lo, hi, gw, false) { prop_assert!(ds::spot_exit_favourable(p, lo, hi, gs, false)); }
    }
}
