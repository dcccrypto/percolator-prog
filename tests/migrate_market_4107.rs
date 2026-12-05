//! Host tests for the db019142 → 514e416d market-account rewrite.
//! Fixtures are live v2.2 devnet snapshots (4059 B, VERSION 19, kind 1).
#![cfg(not(kani))]

use percolator_prog::migrate_market_4107::{
    expected_raw_and_floors, is_new_layout, kernel_side_adl_index, migrate_market_account_bytes,
    new_slot0_raw_and_floors, old_slot0_engine, u128_at, MARKET_GROUP_OFF, NEW_ONE_SLOT_LEN,
    OLD_ENGINE_SLOT_LEN, OLD_HEADER_LEN, OLD_ONE_SLOT_LEN, WRAPPER_SLOT_LEN,
};
use percolator_prog::state;

const NAMES: &[&str] = &["sol", "percolator", "pump", "gato", "glitch", "pengu"];

fn load(name: &str) -> Vec<u8> {
    let p = format!(
        "{}/tests/fixtures/markets-4059/{}.bin",
        env!("CARGO_MANIFEST_DIR"),
        name
    );
    std::fs::read(&p).unwrap_or_else(|e| panic!("load {p}: {e}"))
}

fn u16_at(d: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(d[off..off + 2].try_into().unwrap())
}

#[test]
fn fixtures_are_live_4059_version_19() {
    for name in NAMES {
        let d = load(name);
        assert_eq!(d.len(), OLD_ONE_SLOT_LEN, "{name}");
        assert_eq!(u16_at(&d, 8), 19, "{name} version");
        assert_eq!(d[10], 1, "{name} kind");
    }
}

#[test]
fn migrate_all_six_parse_as_new_layout() {
    for name in NAMES {
        let old = load(name);
        let expected = expected_raw_and_floors(&old).expect(name);
        let new = migrate_market_account_bytes(&old).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(new.len(), NEW_ONE_SLOT_LEN, "{name}");
        assert!(is_new_layout(new.len()), "{name}");
        // wrapper header + config unchanged
        assert_eq!(&new[..MARKET_GROUP_OFF], &old[..MARKET_GROUP_OFF], "{name} prefix");
        // group id unchanged
        assert_eq!(
            &new[MARKET_GROUP_OFF..MARKET_GROUP_OFF + 32],
            &old[MARKET_GROUP_OFF..MARKET_GROUP_OFF + 32],
            "{name} group id"
        );
        // header after the dropped 16 B matches the old tail
        let old_h = &old[MARKET_GROUP_OFF..MARKET_GROUP_OFF + OLD_HEADER_LEN];
        let new_h = &new[MARKET_GROUP_OFF..MARKET_GROUP_OFF + 790];
        assert_eq!(&new_h[..32 + 182], &old_h[..32 + 182], "{name} header prefix");
        assert_eq!(&new_h[32 + 182..], &old_h[32 + 198..], "{name} header tail");

        let got = new_slot0_raw_and_floors(&new).expect(name);
        assert_eq!(got, expected, "{name} raw/floors");

        // preserved A: kernel reproduces stored a_*
        let eng_old = old_slot0_engine(&old).unwrap();
        let a_l = u128_at(eng_old, 49).unwrap();
        let a_s = u128_at(eng_old, 65).unwrap();
        let oi_l = u128_at(eng_old, 289).unwrap();
        let oi_s = u128_at(eng_old, 305).unwrap();
        assert_eq!(kernel_side_adl_index(oi_l, got.0 .0, a_l), Some(a_l), "{name} a_long");
        assert_eq!(kernel_side_adl_index(oi_s, got.0 .1, a_s), Some(a_s), "{name} a_short");

        // principals and oracle wrapper unchanged
        assert_eq!(
            &new[MARKET_GROUP_OFF + 790..MARKET_GROUP_OFF + 790 + WRAPPER_SLOT_LEN],
            &old[MARKET_GROUP_OFF + OLD_HEADER_LEN..MARKET_GROUP_OFF + OLD_HEADER_LEN + WRAPPER_SLOT_LEN],
            "{name} oracle wrapper"
        );
        // mid-slot (between grown asset and new floors): old [627, 1637) == new [659, 1669)
        let old_eng = MARKET_GROUP_OFF + OLD_HEADER_LEN + WRAPPER_SLOT_LEN;
        let new_eng = MARKET_GROUP_OFF + 790 + WRAPPER_SLOT_LEN;
        assert_eq!(
            &new[new_eng + 659..new_eng + 1669],
            &old[old_eng + 627..old_eng + OLD_ENGINE_SLOT_LEN],
            "{name} engine-slot mid"
        );

        // 514e416d market_view_mut must accept the rewritten bytes
        let mut parsed = new.clone();
        let (cfg, group) = state::market_view_mut(&mut parsed)
            .unwrap_or_else(|e| panic!("{name} market_view_mut: {e:?}"));
        assert_eq!(group.markets.len(), 1, "{name} slots");
        let _ = cfg;
        // stored A / oi still visible through the new view
        let slot = &group.markets[0].engine;
        assert_eq!(slot.asset.a_long.get(), a_l, "{name} view a_long");
        assert_eq!(slot.asset.a_short.get(), a_s, "{name} view a_short");
        assert_eq!(slot.asset.oi_eff_long_q.get(), oi_l, "{name} view oi_long");
        assert_eq!(slot.asset.oi_eff_short_q.get(), oi_s, "{name} view oi_short");
        assert_eq!(slot.asset.raw_basis_sum_long_q.get(), got.0 .0, "{name} view raw_l");
        assert_eq!(slot.asset.raw_basis_sum_short_q.get(), got.0 .1, "{name} view raw_s");
        assert_eq!(
            slot.provider_protection_floor_long_num.get(),
            got.1 .0,
            "{name} view floor_l"
        );
        assert_eq!(
            slot.provider_protection_floor_short_num.get(),
            got.1 .1,
            "{name} view floor_s"
        );
    }
}

#[test]
fn already_new_is_reported() {
    let old = load("sol");
    let new = migrate_market_account_bytes(&old).unwrap();
    let err = migrate_market_account_bytes(&new).unwrap_err();
    assert_eq!(err, percolator_prog::migrate_market_4107::MigrateError::AlreadyNew);
}

#[test]
fn write_expected_4107() {
    let dest = std::env::var("WRITE_EXPECTED_DIR").ok();
    let Some(dest) = dest else { return };
    let dest = std::path::PathBuf::from(dest);
    std::fs::create_dir_all(&dest).unwrap();
    for name in NAMES {
        let old = load(name);
        let new = percolator_prog::migrate_market_4107::migrate_market_account_bytes(&old).unwrap();
        std::fs::write(dest.join(format!("{name}.bin")), &new).unwrap();
    }
}


/// audit-1205 a/b: a zero-OI side at A < ADL_ONE that still holds a leg / pending
/// obligation must be refused (not migrated as raw_basis_sum = 0). The old-layout asset
/// offsets used here: a_long 49, oi_eff_long 289, stored_pos_count_long 321,
/// pending_obligation_count_long 353 (slot-0 engine at MARKET_GROUP_OFF + OLD_HEADER_LEN + 1024).
#[test]
fn zero_oi_haircut_side_with_legs_is_refused_on_real_bytes() {
    let eng = MARKET_GROUP_OFF + OLD_HEADER_LEN + WRAPPER_SLOT_LEN;
    let put128 = |d: &mut [u8], o: usize, v: u128| d[o..o + 16].copy_from_slice(&v.to_le_bytes());
    let put64 = |d: &mut [u8], o: usize, v: u64| d[o..o + 8].copy_from_slice(&v.to_le_bytes());
    for (stored, pending) in [(1u64, 0u64), (0, 1), (2, 1)] {
        let mut d = load("sol");
        put128(&mut d, eng + 49, 800_000_000_000_000); // a_long < ADL_ONE
        put128(&mut d, eng + 289, 0); // oi_eff_long_q
        put64(&mut d, eng + 321, stored);
        put64(&mut d, eng + 353, pending);
        assert!(
            migrate_market_account_bytes(&d).is_err(),
            "stored={stored} pending={pending} must fail closed"
        );
    }
    // no legs at all: migrates, raw = 0, A preserved.
    let mut d = load("sol");
    put128(&mut d, eng + 49, 800_000_000_000_000);
    put128(&mut d, eng + 289, 0);
    put64(&mut d, eng + 321, 0);
    put64(&mut d, eng + 353, 0);
    let new = migrate_market_account_bytes(&d).expect("empty haircut side migrates");
    assert_eq!(new.len(), NEW_ONE_SLOT_LEN);
    // the six live fixtures are unaffected
    for name in NAMES {
        assert!(migrate_market_account_bytes(&load(name)).is_ok(), "{name}");
    }
}
