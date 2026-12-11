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

// ---- testgaps-1207 (#808): zero-OI haircut-side guard, gaps left by the PR's own tests ----
//
// The PR pinned the LONG side of slot 0 only, and for the empty-haircut case only the output
// length. Below: the SHORT side, the exact error, `expected_raw_and_floors` agreeing with the
// rewrite, the four counter offsets the guard reads (pinned against the 514e416d view, so a wrong
// offset cannot silently disable the guard), the empty-haircut output (raw 0, A preserved), one
// bad side failing the whole account, A boundaries, and a guard on a slot other than slot 0.

use percolator_prog::migrate_market_4107::{MigrateError, ADL_ONE};

const OLD_ENG: usize = MARKET_GROUP_OFF + OLD_HEADER_LEN + WRAPPER_SLOT_LEN;
const NEW_ENG: usize = MARKET_GROUP_OFF + 790 + WRAPPER_SLOT_LEN;

fn tg_put128(d: &mut [u8], o: usize, v: u128) {
    d[o..o + 16].copy_from_slice(&v.to_le_bytes());
}
fn tg_put64(d: &mut [u8], o: usize, v: u64) {
    d[o..o + 8].copy_from_slice(&v.to_le_bytes());
}
fn tg_u64(d: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(d[o..o + 8].try_into().unwrap())
}

/// `(a, oi, stored, pending)` old-layout offsets of one side, relative to an engine slot.
fn tg_side(long: bool) -> (usize, usize, usize, usize) {
    if long {
        (49, 289, 321, 353)
    } else {
        (65, 305, 329, 361)
    }
}

fn tg_haircut_side(d: &mut [u8], eng: usize, long: bool, a: u128, stored: u64, pending: u64) {
    let (oa, oo, os, op) = tg_side(long);
    tg_put128(d, eng + oa, a);
    tg_put128(d, eng + oo, 0);
    tg_put64(d, eng + os, stored);
    tg_put64(d, eng + op, pending);
}

#[test]
fn tg_short_side_zero_oi_haircut_with_legs_is_refused() {
    for (stored, pending) in [(1u64, 0u64), (0, 1), (3, 2), (u64::MAX, 0), (0, u64::MAX)] {
        let mut d = load("sol");
        tg_haircut_side(&mut d, OLD_ENG, false, ADL_ONE / 2, stored, pending);
        assert_eq!(
            migrate_market_account_bytes(&d),
            Err(MigrateError::CannotPreserveAdlIndex),
            "short stored={stored} pending={pending}"
        );
        assert_eq!(
            expected_raw_and_floors(&d),
            Err(MigrateError::CannotPreserveAdlIndex),
            "expected_raw_and_floors agrees (short stored={stored} pending={pending})"
        );
    }
    // Long side through `expected_raw_and_floors` too (the PR checked the rewrite only).
    let mut d = load("sol");
    tg_haircut_side(&mut d, OLD_ENG, true, ADL_ONE / 2, 1, 0);
    assert_eq!(expected_raw_and_floors(&d), Err(MigrateError::CannotPreserveAdlIndex));
}

/// A boundaries: one below ADL_ONE, A = 1, A = 0 and A above ADL_ONE (corrupt) all refuse with
/// legs; exactly ADL_ONE migrates with legs (zero OI, raw 0).
#[test]
fn tg_zero_oi_side_a_boundaries() {
    for long in [true, false] {
        for a in [ADL_ONE - 1, 1, 0, ADL_ONE + 1, u128::MAX] {
            let mut d = load("sol");
            tg_haircut_side(&mut d, OLD_ENG, long, a, 1, 1);
            assert_eq!(
                migrate_market_account_bytes(&d),
                Err(MigrateError::CannotPreserveAdlIndex),
                "long={long} a={a}"
            );
        }
        let mut d = load("sol");
        tg_haircut_side(&mut d, OLD_ENG, long, ADL_ONE, 4, 2);
        let new = migrate_market_account_bytes(&d).expect("unit index with legs migrates");
        let ((rl, rs), _) = new_slot0_raw_and_floors(&new).unwrap();
        assert_eq!(if long { rl } else { rs }, 0, "long={long}: zero OI -> raw 0");
    }
}

/// The empty haircut side (no stored legs, no pending obligation) migrates with raw = 0 and its
/// A preserved byte-for-byte, on both sides, and the kernel then reproduces that A.
#[test]
fn tg_empty_haircut_side_migrates_raw_zero_a_preserved() {
    let a = 800_000_000_000_000u128;
    for long in [true, false] {
        let mut d = load("sol");
        tg_haircut_side(&mut d, OLD_ENG, long, a, 0, 0);
        let new = migrate_market_account_bytes(&d).expect("empty haircut side migrates");
        assert_eq!(new_slot0_raw_and_floors(&new).unwrap(), expected_raw_and_floors(&d).unwrap());
        let ((rl, rs), _) = new_slot0_raw_and_floors(&new).unwrap();
        let (oa, _, _, _) = tg_side(long);
        assert_eq!(if long { rl } else { rs }, 0, "long={long}: raw 0");
        assert_eq!(u128_at(&new[NEW_ENG..], oa), Some(a), "long={long}: A preserved");
        assert_eq!(kernel_side_adl_index(0, 0, a), Some(a), "kernel keeps the stored A at raw 0");
        let mut parsed = new.clone();
        let (_, g) = state::market_view_mut(&mut parsed).expect("514e416d view accepts it");
        let got = if long { g.markets[0].engine.asset.a_long.get() } else { g.markets[0].engine.asset.a_short.get() };
        assert_eq!(got, a, "long={long}: view A");
    }
}

/// The copy layout of the four leg counters: with A = ADL_ONE (guard passes), write distinct values
/// at old 321/329/353/361 and read them back from the migrated account through the 514e416d view
/// as stored_pos_count_{long,short} / pending_obligation_count_{long,short}. This pins where the
/// rewrite PUTS them; `tg_guard_reads_exactly_the_leg_counters` below pins what the guard READS.
#[test]
fn tg_guard_counter_offsets_match_the_engine_fields() {
    let mut d = load("sol");
    let (sl, ss, pl, ps) = (0x11u64, 0x22u64, 0x33u64, 0x44u64);
    tg_put64(&mut d, OLD_ENG + 321, sl);
    tg_put64(&mut d, OLD_ENG + 329, ss);
    tg_put64(&mut d, OLD_ENG + 353, pl);
    tg_put64(&mut d, OLD_ENG + 361, ps);
    let new = migrate_market_account_bytes(&d).expect("unit-index fixture migrates");
    // Raw: each counter moved by the 32 B raw-basis insert.
    assert_eq!(
        (tg_u64(&new, NEW_ENG + 353), tg_u64(&new, NEW_ENG + 361), tg_u64(&new, NEW_ENG + 385), tg_u64(&new, NEW_ENG + 393)),
        (sl, ss, pl, ps)
    );
    // Field positions in the 514e416d asset struct (new layout = old + 32 B raw-basis insert).
    use percolator::AssetStateV16Account as A;
    assert_eq!(core::mem::offset_of!(A, stored_pos_count_long), 321 + 32);
    assert_eq!(core::mem::offset_of!(A, stored_pos_count_short), 329 + 32);
    assert_eq!(core::mem::offset_of!(A, pending_obligation_count_long), 353 + 32);
    assert_eq!(core::mem::offset_of!(A, pending_obligation_count_short), 361 + 32);
    // And through the view the program itself uses.
    let mut parsed = new.clone();
    let (_, g) = state::market_view_mut(&mut parsed).expect("514e416d view accepts the rewrite");
    let a = &g.markets[0].engine.asset;
    assert_eq!(
        (
            a.stored_pos_count_long.get(),
            a.stored_pos_count_short.get(),
            a.pending_obligation_count_long.get(),
            a.pending_obligation_count_short.get()
        ),
        (sl, ss, pl, ps),
        "guard offsets are the engine's stored/pending counters"
    );
}

/// One bad side refuses the WHOLE account: a clean long side does not let a stranded short side
/// through (and vice versa); no partial output exists to write.
#[test]
fn tg_one_bad_side_refuses_the_whole_account() {
    let mut d = load("pump");
    tg_haircut_side(&mut d, OLD_ENG, true, ADL_ONE / 3, 0, 0); // clean empty haircut long
    tg_haircut_side(&mut d, OLD_ENG, false, ADL_ONE / 3, 0, 1); // short still has a pending obligation
    assert_eq!(migrate_market_account_bytes(&d), Err(MigrateError::CannotPreserveAdlIndex));
}

/// The guard runs on EVERY engine slot, not only slot 0: a two-slot old account whose slot 1 holds
/// a zero-OI haircut side with legs is refused; with slot 1 clean it migrates to two new slots.
#[test]
fn tg_guard_applies_to_every_slot_not_just_slot0() {
    use percolator_prog::migrate_market_4107::{new_len_for_slots, OLD_SLOT_LEN};
    let one = load("sol");
    let mut two = one.clone();
    two.extend_from_slice(&one[one.len() - OLD_SLOT_LEN..]);
    let clean = migrate_market_account_bytes(&two).expect("two clean slots migrate");
    assert_eq!(clean.len(), new_len_for_slots(2));

    let eng1 = OLD_ENG + OLD_SLOT_LEN;
    for long in [true, false] {
        let mut bad = two.clone();
        tg_haircut_side(&mut bad, eng1, long, ADL_ONE / 2, 1, 0);
        assert_eq!(
            migrate_market_account_bytes(&bad),
            Err(MigrateError::CannotPreserveAdlIndex),
            "slot 1 long={long}"
        );
        // slot 0 is untouched, so the slot-0-only helper still reads it as fine: the refusal
        // comes from the per-slot loop.
        assert!(expected_raw_and_floors(&bad).is_ok());
    }
}

/// What the guard READS: on a zero-OI haircut side (A = ADL_ONE / 2) each of that side's two leg
/// counters, set ALONE to 1, must refuse; and with both of them 0, non-zero values in the
/// neighbouring old fields (stale_account_count_{long,short} at 337/345, the other side's
/// counters) must NOT refuse. A guard reading a wrong offset fails one half or the other.
#[test]
fn tg_guard_reads_exactly_the_leg_counters() {
    const STALE_LONG: usize = 337;
    const STALE_SHORT: usize = 345;
    for long in [true, false] {
        let (_, _, own_stored, own_pending) = tg_side(long);
        let (_, _, other_stored, other_pending) = tg_side(!long);
        for (off, label) in [(own_stored, "stored"), (own_pending, "pending")] {
            let mut d = load("sol");
            tg_haircut_side(&mut d, OLD_ENG, long, ADL_ONE / 2, 0, 0);
            tg_put64(&mut d, OLD_ENG + off, 1);
            assert_eq!(
                migrate_market_account_bytes(&d),
                Err(MigrateError::CannotPreserveAdlIndex),
                "long={long}: {label} counter alone must trip the guard"
            );
        }
        let mut d = load("sol");
        tg_haircut_side(&mut d, OLD_ENG, long, ADL_ONE / 2, 0, 0);
        for decoy in [STALE_LONG, STALE_SHORT, other_stored, other_pending] {
            tg_put64(&mut d, OLD_ENG + decoy, 7);
        }
        assert!(
            migrate_market_account_bytes(&d).is_ok(),
            "long={long}: neighbouring / other-side counters must not trip this side's guard"
        );
    }
}
