//! In-place 4059 → 4107 (db019142 → 514e416d) market-account migration.
//!
//! Live v2.2 devnet markets (VERSION 19, 1-slot) were written by wrapper `2b62e53b` /
//! engine `db019142` and are 4,059 bytes. Engine `514e416d` (wrapper `30081c90`) expects
//! 4,107 bytes:
//!
//! - `V16ConfigAccount` dropped `public_b_chunk_atoms` (−16), now the `PUBLIC_B_CHUNK_ATOMS`
//!   constant (`MAX_VAULT_TVL`).
//! - `AssetStateV16Account` inserted `raw_basis_sum_{long,short}_q` after `oi_eff_short_q`
//!   (+32). Upstream c030aa40 / #449: sum of `abs(basis_pos_q)` over current-epoch legs;
//!   `kernel_side_adl_index` derives `A` from `oi_eff / raw_basis_sum`.
//! - `EngineAssetSlotV16Account` appended `provider_protection_floor_{long,short}_num`
//!   (+32). Fresh slots initialise both to 0 (`empty_for_market`). The floor is a running
//!   minimum of `kernel_provider_protection_num`; observe is a no-op while the floor is 0.
//!
//! Net +48 bytes for one slot (header −16 + slot +64). All involved types are `align = 1`.
//!
//! This module is a pure byte rewrite. It does not call `market_view_mut` on the old
//! layout (that parse is what failed AuthMark after the 30081c90 deploy).

#![allow(dead_code)]

extern crate alloc;
use alloc::vec::Vec;
use core::convert::TryFrom;

/// `HEADER_LEN + WRAPPER_CONFIG_LEN`.
pub const MARKET_GROUP_OFF: usize = 16 + 576;
pub const OLD_HEADER_LEN: usize = 806;
pub const NEW_HEADER_LEN: usize = 790;
pub const WRAPPER_SLOT_LEN: usize = 1024;
pub const OLD_ENGINE_SLOT_LEN: usize = 1637;
pub const NEW_ENGINE_SLOT_LEN: usize = 1701;
pub const OLD_SLOT_LEN: usize = WRAPPER_SLOT_LEN + OLD_ENGINE_SLOT_LEN; // 2661
pub const NEW_SLOT_LEN: usize = WRAPPER_SLOT_LEN + NEW_ENGINE_SLOT_LEN; // 2725
pub const OLD_MIN_MARKET_LEN: usize = MARKET_GROUP_OFF + OLD_HEADER_LEN; // 1398
pub const NEW_MIN_MARKET_LEN: usize = MARKET_GROUP_OFF + NEW_HEADER_LEN; // 1382
pub const OLD_ONE_SLOT_LEN: usize = OLD_MIN_MARKET_LEN + OLD_SLOT_LEN; // 4059
pub const NEW_ONE_SLOT_LEN: usize = NEW_MIN_MARKET_LEN + NEW_SLOT_LEN; // 4107

/// Offset of `public_b_chunk_atoms` within the group header (config at 32, field at 182).
const PUBLIC_B_CHUNK_OFF_IN_HEADER: usize = 32 + 182;
const PUBLIC_B_CHUNK_LEN: usize = 16;

/// Offsets within the old `AssetStateV16Account` (627 B).
const ASSET_A_LONG: usize = 49;
const ASSET_A_SHORT: usize = 65;
const ASSET_OI_EFF_LONG: usize = 289;
const ASSET_OI_EFF_SHORT: usize = 305;
const ASSET_STORED_POS_LONG: usize = 321;
const ASSET_STORED_POS_SHORT: usize = 329;
const ASSET_PENDING_OBL_LONG: usize = 353;
const ASSET_PENDING_OBL_SHORT: usize = 361;
const ASSET_INSERT: usize = 321; // after oi_eff_short_q; old stored_pos_count_long
const OLD_ASSET_LEN: usize = 627;

/// Offsets within the old engine slot (1,637 B).
const SRC_CREDIT_LONG: usize = 707;
const SRC_CREDIT_SHORT: usize = 891;
const SRC_EXACT_POS_CLAIM: usize = 16;
const SRC_FRESH_RESERVED: usize = 32;
const PRINCIPAL_LONG: usize = 1605;
const PRINCIPAL_SHORT: usize = 1621;

/// `percolator::ADL_ONE`.
pub const ADL_ONE: u128 = 1_000_000_000_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrateError {
    TooShort,
    UnknownLen,
    AlreadyNew,
    BadSlotCount,
    CannotPreserveAdlIndex,
}

impl MigrateError {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TooShort => "account shorter than a db019142 market header",
            Self::UnknownLen => "length is not a db019142 or 514e416d market size",
            Self::AlreadyNew => "already the 514e416d layout",
            Self::BadSlotCount => "slot count does not divide the account",
            Self::CannotPreserveAdlIndex => "haircut side (oi!=0 and A!=ADL_ONE): refuse to invent raw_basis_sum; needs a leg-sum rebuild",
        }
    }
}

pub fn old_slot_count(len: usize) -> Result<usize, MigrateError> {
    if len < OLD_MIN_MARKET_LEN {
        return Err(MigrateError::TooShort);
    }
    let rest = len - OLD_MIN_MARKET_LEN;
    if rest % OLD_SLOT_LEN != 0 {
        return Err(MigrateError::BadSlotCount);
    }
    let n = rest / OLD_SLOT_LEN;
    if n == 0 {
        return Err(MigrateError::BadSlotCount);
    }
    Ok(n)
}

pub fn new_slot_count(len: usize) -> Result<usize, MigrateError> {
    if len < NEW_MIN_MARKET_LEN {
        return Err(MigrateError::TooShort);
    }
    let rest = len - NEW_MIN_MARKET_LEN;
    if rest % NEW_SLOT_LEN != 0 {
        return Err(MigrateError::BadSlotCount);
    }
    let n = rest / NEW_SLOT_LEN;
    if n == 0 {
        return Err(MigrateError::BadSlotCount);
    }
    Ok(n)
}

pub fn new_len_for_slots(n: usize) -> usize {
    NEW_MIN_MARKET_LEN + n * NEW_SLOT_LEN
}

pub fn is_new_layout(len: usize) -> bool {
    new_slot_count(len).is_ok()
}

pub fn is_old_layout(len: usize) -> bool {
    old_slot_count(len).is_ok()
}

fn read_u128_le(bytes: &[u8], off: usize) -> u128 {
    let mut buf = [0u8; 16];
    buf.copy_from_slice(&bytes[off..off + 16]);
    u128::from_le_bytes(buf)
}

fn write_u128_le(bytes: &mut [u8], off: usize, value: u128) {
    bytes[off..off + 16].copy_from_slice(&value.to_le_bytes());
}

/// `kernel_provider_protection_num` (engine 514e416d).
pub fn kernel_provider_protection_num(
    provider_principal_num: u128,
    fresh_reserved_backing_num: u128,
    exact_positive_claim_num: u128,
) -> u128 {
    provider_principal_num.min(fresh_reserved_backing_num.saturating_sub(exact_positive_claim_num))
}

/// `kernel_side_adl_index` (engine 514e416d).
pub fn kernel_side_adl_index(
    oi_eff_q: u128,
    raw_basis_sum_q: u128,
    current_a: u128,
) -> Option<u128> {
    if raw_basis_sum_q == 0 {
        return Some(current_a);
    }
    if oi_eff_q > raw_basis_sum_q {
        return None;
    }
    if oi_eff_q == raw_basis_sum_q {
        return Some(ADL_ONE);
    }
    let derived = ADL_ONE.checked_mul(oi_eff_q)? / raw_basis_sum_q;
    Some(derived.max(1))
}

/// Choose `raw_basis_sum` for the migrated slot.
///
/// - Empty side (`oi == 0`): 0, matching `AssetStateV16::default` and leaving `A` as stored
///   (`raw == 0` returns `current_a`).
/// - Unit index (`a == ADL_ONE`): `raw == oi`, the no-division arm. This is the only
///   reconstructable value that is also the literal sum of `abs(basis_pos_q)` when no
///   haircut has run (every current-epoch leg still has `a_basis == ADL_ONE`).
/// - Haircut side (`oi != 0 && a != ADL_ONE`): **fail closed**. Inverting
///   `kernel_side_adl_index` cannot recover the true sum of current-epoch
///   `abs(basis_pos_q)`. A too-small sum underflows on the last close
///   (`checked_sub`); a too-large sum leaves residue that blocks empty/reset
///   checks. Engine 514e416d also refuses legs with `a_basis < ADL_ONE`. The
///   operator needs a separate portfolio-leg rebuild (as in the engine #449
///   upgrader) before migrating a haircut market.
pub fn raw_basis_sum_preserving_a(oi: u128, a: u128) -> Result<u128, MigrateError> {
    if oi == 0 {
        return Ok(0);
    }
    if a == ADL_ONE {
        return Ok(oi);
    }
    Err(MigrateError::CannotPreserveAdlIndex)
}

/// Per-side raw-basis choice with the zero-OI guard (audit-1205 a/b).
///
/// `raw_basis_sum_preserving_a` returns 0 for any `oi == 0` side, whatever `A` is. But a
/// side can reach `oi == 0` while still *holding legs* at `A < ADL_ONE` (haircut, then
/// drained, with a pending obligation or a prior-epoch leg still stored). Engine 514e416d
/// rejects any active leg with `a_basis != ADL_ONE` on decode and subtracts a leg raw basis
/// from `raw_basis_sum` with `checked_sub`, so migrating such a side as raw = 0 strands
/// those portfolios. Fail closed: a zero-OI side with `A != ADL_ONE` is migratable only
/// when it holds no legs (`stored_pos_count == 0 && pending_obligation_count == 0`).
/// Every live fixture has `A == ADL_ONE` on both sides, so the live rewrite is unchanged.
pub fn raw_basis_sum_for_side(
    oi: u128,
    a: u128,
    stored_pos_count: u64,
    pending_obligation_count: u64,
) -> Result<u128, MigrateError> {
    if oi == 0 && a != ADL_ONE && (stored_pos_count != 0 || pending_obligation_count != 0) {
        return Err(MigrateError::CannotPreserveAdlIndex);
    }
    raw_basis_sum_preserving_a(oi, a)
}

fn read_u64_le(bytes: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap())
}

/// Floor for one side from existing state.
///
/// Fresh slots are 0. Observe is a no-op while the floor is 0, so a side with no principal
/// stays 0. If principal is already present, the only reconstructable value is the current
/// protection (`kernel_provider_protection_num`): that is what observe would lower any
/// higher historical running-minimum down to.
pub fn floor_from_existing_state(
    principal: u128,
    fresh_reserved: u128,
    exact_positive_claim: u128,
) -> u128 {
    if principal == 0 {
        0
    } else {
        kernel_provider_protection_num(principal, fresh_reserved, exact_positive_claim)
    }
}

fn migrate_header(old: &[u8]) -> Result<Vec<u8>, MigrateError> {
    if old.len() != OLD_HEADER_LEN {
        return Err(MigrateError::UnknownLen);
    }
    let drop_at = PUBLIC_B_CHUNK_OFF_IN_HEADER;
    let mut out = Vec::with_capacity(NEW_HEADER_LEN);
    out.extend_from_slice(&old[..drop_at]);
    out.extend_from_slice(&old[drop_at + PUBLIC_B_CHUNK_LEN..]);
    if out.len() != NEW_HEADER_LEN {
        return Err(MigrateError::UnknownLen);
    }
    Ok(out)
}

fn migrate_engine_slot(old: &[u8]) -> Result<Vec<u8>, MigrateError> {
    if old.len() != OLD_ENGINE_SLOT_LEN {
        return Err(MigrateError::UnknownLen);
    }
    let asset = &old[..OLD_ASSET_LEN];
    let oi_l = read_u128_le(asset, ASSET_OI_EFF_LONG);
    let oi_s = read_u128_le(asset, ASSET_OI_EFF_SHORT);
    let a_l = read_u128_le(asset, ASSET_A_LONG);
    let a_s = read_u128_le(asset, ASSET_A_SHORT);
    let raw_l = raw_basis_sum_for_side(
        oi_l,
        a_l,
        read_u64_le(asset, ASSET_STORED_POS_LONG),
        read_u64_le(asset, ASSET_PENDING_OBL_LONG),
    )?;
    let raw_s = raw_basis_sum_for_side(
        oi_s,
        a_s,
        read_u64_le(asset, ASSET_STORED_POS_SHORT),
        read_u64_le(asset, ASSET_PENDING_OBL_SHORT),
    )?;

    let p_l = read_u128_le(old, PRINCIPAL_LONG);
    let p_s = read_u128_le(old, PRINCIPAL_SHORT);
    let fr_l = read_u128_le(old, SRC_CREDIT_LONG + SRC_FRESH_RESERVED);
    let fr_s = read_u128_le(old, SRC_CREDIT_SHORT + SRC_FRESH_RESERVED);
    let cl_l = read_u128_le(old, SRC_CREDIT_LONG + SRC_EXACT_POS_CLAIM);
    let cl_s = read_u128_le(old, SRC_CREDIT_SHORT + SRC_EXACT_POS_CLAIM);
    let fl = floor_from_existing_state(p_l, fr_l, cl_l);
    let fs = floor_from_existing_state(p_s, fr_s, cl_s);

    let mut out = Vec::with_capacity(NEW_ENGINE_SLOT_LEN);
    out.extend_from_slice(&asset[..ASSET_INSERT]);
    out.extend_from_slice(&raw_l.to_le_bytes());
    out.extend_from_slice(&raw_s.to_le_bytes());
    out.extend_from_slice(&asset[ASSET_INSERT..]);
    out.extend_from_slice(&old[OLD_ASSET_LEN..]);
    out.extend_from_slice(&fl.to_le_bytes());
    out.extend_from_slice(&fs.to_le_bytes());
    if out.len() != NEW_ENGINE_SLOT_LEN {
        return Err(MigrateError::UnknownLen);
    }
    Ok(out)
}

/// Rewrite a db019142 market account into the 514e416d layout.
/// Returns `MigrateError::AlreadyNew` if `data` is already the new size.
pub fn migrate_market_account_bytes(data: &[u8]) -> Result<Vec<u8>, MigrateError> {
    if is_new_layout(data.len()) {
        return Err(MigrateError::AlreadyNew);
    }
    let n = old_slot_count(data.len())?;
    let mut out = Vec::with_capacity(new_len_for_slots(n));
    out.extend_from_slice(&data[..MARKET_GROUP_OFF]);
    out.extend_from_slice(&migrate_header(&data[MARKET_GROUP_OFF..MARKET_GROUP_OFF + OLD_HEADER_LEN])?);
    for i in 0..n {
        let start = OLD_MIN_MARKET_LEN + i * OLD_SLOT_LEN;
        let slot = &data[start..start + OLD_SLOT_LEN];
        out.extend_from_slice(&slot[..WRAPPER_SLOT_LEN]);
        out.extend_from_slice(&migrate_engine_slot(&slot[WRAPPER_SLOT_LEN..])?);
    }
    if out.len() != new_len_for_slots(n) {
        return Err(MigrateError::UnknownLen);
    }
    Ok(out)
}

/// Read the newly written raw-basis / floor fields (asset 0) for tests.
pub fn new_slot0_raw_and_floors(data: &[u8]) -> Result<((u128, u128), (u128, u128)), MigrateError> {
    let _ = new_slot_count(data.len())?;
    let eng = NEW_MIN_MARKET_LEN + WRAPPER_SLOT_LEN;
    // new asset insert at 321, floors at 1669/1685
    let raw_l = read_u128_le(&data[eng..], ASSET_INSERT);
    let raw_s = read_u128_le(&data[eng..], ASSET_INSERT + 16);
    let fl = read_u128_le(&data[eng..], 1669);
    let fs = read_u128_le(&data[eng..], 1685);
    Ok(((raw_l, raw_s), (fl, fs)))
}

pub fn u128_at(data: &[u8], off: usize) -> Option<u128> {
    if off + 16 > data.len() {
        return None;
    }
    Some(read_u128_le(data, off))
}

pub fn old_slot0_engine(data: &[u8]) -> Result<&[u8], MigrateError> {
    let _ = old_slot_count(data.len())?;
    let start = OLD_MIN_MARKET_LEN + WRAPPER_SLOT_LEN;
    Ok(&data[start..start + OLD_ENGINE_SLOT_LEN])
}

/// Helper used by tests: reconstruct expected raw/floors from an old account.
pub fn expected_raw_and_floors(old: &[u8]) -> Result<((u128, u128), (u128, u128)), MigrateError> {
    let eng = old_slot0_engine(old)?;
    let asset = &eng[..OLD_ASSET_LEN];
    let raw_l = raw_basis_sum_for_side(
        read_u128_le(asset, ASSET_OI_EFF_LONG),
        read_u128_le(asset, ASSET_A_LONG),
        read_u64_le(asset, ASSET_STORED_POS_LONG),
        read_u64_le(asset, ASSET_PENDING_OBL_LONG),
    )?;
    let raw_s = raw_basis_sum_for_side(
        read_u128_le(asset, ASSET_OI_EFF_SHORT),
        read_u128_le(asset, ASSET_A_SHORT),
        read_u64_le(asset, ASSET_STORED_POS_SHORT),
        read_u64_le(asset, ASSET_PENDING_OBL_SHORT),
    )?;
    let fl = floor_from_existing_state(
        read_u128_le(eng, PRINCIPAL_LONG),
        read_u128_le(eng, SRC_CREDIT_LONG + SRC_FRESH_RESERVED),
        read_u128_le(eng, SRC_CREDIT_LONG + SRC_EXACT_POS_CLAIM),
    );
    let fs = floor_from_existing_state(
        read_u128_le(eng, PRINCIPAL_SHORT),
        read_u128_le(eng, SRC_CREDIT_SHORT + SRC_FRESH_RESERVED),
        read_u128_le(eng, SRC_CREDIT_SHORT + SRC_EXACT_POS_CLAIM),
    );
    Ok(((raw_l, raw_s), (fl, fs)))
}

pub fn try_from_old_len(len: usize) -> Result<usize, MigrateError> {
    usize::try_from(len).map_err(|_| MigrateError::UnknownLen)
}

#[cfg(test)]
mod unit {
    use super::*;

    #[test]
    fn sizes() {
        assert_eq!(OLD_ONE_SLOT_LEN, 4059);
        assert_eq!(NEW_ONE_SLOT_LEN, 4107);
        assert_eq!(new_len_for_slots(1), 4107);
        assert_eq!(new_len_for_slots(2), 4107 + 2725);
    }

    #[test]
    fn raw_basis_empty_and_unit() {
        assert_eq!(raw_basis_sum_preserving_a(0, ADL_ONE).unwrap(), 0);
        assert_eq!(raw_basis_sum_preserving_a(0, 1).unwrap(), 0);
        assert_eq!(raw_basis_sum_preserving_a(42, ADL_ONE).unwrap(), 42);
        assert_eq!(
            kernel_side_adl_index(42, 42, ADL_ONE),
            Some(ADL_ONE)
        );
    }

    #[test]
    fn raw_basis_refuses_haircut_side() {
        let oi = 1_000_000u128;
        let a = ADL_ONE / 2;
        assert_eq!(
            raw_basis_sum_preserving_a(oi, a),
            Err(MigrateError::CannotPreserveAdlIndex)
        );
        assert_eq!(
            raw_basis_sum_preserving_a(oi, 0),
            Err(MigrateError::CannotPreserveAdlIndex)
        );
        assert_eq!(
            raw_basis_sum_preserving_a(oi, ADL_ONE - 1),
            Err(MigrateError::CannotPreserveAdlIndex)
        );
        // Empty or unit-index sides still succeed.
        assert_eq!(raw_basis_sum_preserving_a(0, a), Ok(0));
        assert_eq!(raw_basis_sum_preserving_a(oi, ADL_ONE), Ok(oi));
    }

    #[test]
    fn raw_basis_zero_oi_haircut_side_with_legs_is_refused() {
        let a = ADL_ONE / 2;
        // zero OI, haircut A, a stored leg or a pending obligation: refuse.
        assert_eq!(
            raw_basis_sum_for_side(0, a, 1, 0),
            Err(MigrateError::CannotPreserveAdlIndex)
        );
        assert_eq!(
            raw_basis_sum_for_side(0, a, 0, 1),
            Err(MigrateError::CannotPreserveAdlIndex)
        );
        assert_eq!(
            raw_basis_sum_for_side(0, 1, 2, 1),
            Err(MigrateError::CannotPreserveAdlIndex)
        );
        // zero OI, haircut A, no legs: nothing to strand.
        assert_eq!(raw_basis_sum_for_side(0, a, 0, 0), Ok(0));
        // unit index is unaffected, with or without legs.
        assert_eq!(raw_basis_sum_for_side(0, ADL_ONE, 3, 1), Ok(0));
        assert_eq!(raw_basis_sum_for_side(7, ADL_ONE, 1, 0), Ok(7));
        // haircut with OI still refuses.
        assert_eq!(
            raw_basis_sum_for_side(7, a, 0, 0),
            Err(MigrateError::CannotPreserveAdlIndex)
        );
    }

    #[test]
    fn floor_zero_without_principal() {
        assert_eq!(floor_from_existing_state(0, 100, 0), 0);
        assert_eq!(floor_from_existing_state(50, 80, 10), 50.min(80 - 10));
    }
}
