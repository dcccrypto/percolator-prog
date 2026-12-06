//! authfreeze-d5d3ee7 (Khubair decision 3, 2026-12-06): asset 0's insurance authority is born,
//! bound once to the stake module, and then FROZEN.
//!
//! Spec. Toly percolator-lean d5d3ee75: `MktOff.insuranceAuth` @368 is a "birth-frozen authority
//! PDA/wallet" (Layout.lean:167), written only by CreateMarket (Program.lean:958-959) and read by
//! Op 9 WithdrawInsurance (Program.lean:1196-1197); no instruction rewrites it. Toly's CLI
//! (0bad0b62 `lean-v2-deploy.ts:115,233,293`) defaults it to the InsuranceModule pool PDA and creates
//! that pool in the CreateMarket transaction.
//!
//! Ours. Asset 0's `insurance_authority` (tag 9/51/55 gate) and `insurance_operator` (tag 57 gate)
//! play `insuranceAuth`; the stake program's `vault_auth` PDA of this market's pool plays the module
//! PDA. InitMarket still bootstraps both keys to the creator (the creator seeds insurance as the
//! authority before the pool takes custody: stake's FIRST_LOSS close-out records that seed at Bind).
//! From there tag 65 kinds 1/2 allow exactly ONE kind of move per key: to the market's derived
//! `vault_auth` (stake Bind, tag 19, CPIs both). When both keys are `vault_auth` the asset is FROZEN
//! (profile `p4_flags` bit 4). The creator may instead freeze the birth wallet in place (tag 65 kind
//! 5, Toly's `wallet` mode). Once FROZEN no tag 65 kind 1/2/5 succeeds again, and the bit is carried
//! by every profile rebuild (`carried_profile_padding0`), so it is never cleared.
//!
//! Pure, integer-only and free of `AccountInfo` / syscalls, so every rule here is a Kani target.

/// Profile `p4_flags` bit 4 (profile byte +20): asset 0's insurance authority + operator are FROZEN.
/// The wrapper's `constants::P4_FLAG_INSURANCE_AUTH_FROZEN` is this value; a const assert there pins
/// it disjoint from bits 0..3.
pub const P4_FLAG_INSURANCE_AUTH_FROZEN: u8 = 1 << 4;

/// tag 65 kinds touched by this rule (mirrors `processor::ASSET_AUTH_*`).
pub const KIND_INSURANCE: u8 = 1;
pub const KIND_INSURANCE_OPERATOR: u8 = 2;
/// New tag 65 kind: freeze asset 0's insurance authority + operator in place (explicit wallet choice).
pub const KIND_INSURANCE_FREEZE: u8 = 5;

#[inline]
pub fn is_frozen(p4_flags: u8) -> bool {
    p4_flags & P4_FLAG_INSURANCE_AUTH_FROZEN != 0
}

#[inline]
pub fn with_frozen_bit(p4_flags: u8) -> u8 {
    p4_flags | P4_FLAG_INSURANCE_AUTH_FROZEN
}

/// Why a tag 65 call on asset 0's insurance keys is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Already frozen, or the target is not the market's stake `vault_auth`
    /// (`PercolatorError::InsuranceAuthorityFrozen`).
    Frozen,
    /// Malformed freeze request (non-zero `new_pubkey`, or authority != operator):
    /// `PercolatorError::InvalidInstruction`.
    Malformed,
}

/// The outcome of an ALLOWED tag 65 call on asset 0's insurance keys: the new
/// `(insurance_authority, insurance_operator, p4_flags)`. Signature checks (the holder signs; a
/// non-zero incoming key co-signs) are the caller's and are NOT relaxed by this function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Next {
    pub authority: [u8; 32],
    pub operator: [u8; 32],
    pub p4_flags: u8,
}

/// The whole rule. `kind` must be 1, 2 or 5 (others are not this rule's business: `Ok(None)`).
/// `module` is the market's derived stake `vault_auth`, or `None` when this build pins no stake
/// program (then no bind is possible and the birth key can only be frozen in place).
pub fn transition(
    p4_flags: u8,
    authority: [u8; 32],
    operator: [u8; 32],
    kind: u8,
    new_pubkey: [u8; 32],
    module: Option<[u8; 32]>,
) -> Result<Option<Next>, Refusal> {
    if kind != KIND_INSURANCE && kind != KIND_INSURANCE_OPERATOR && kind != KIND_INSURANCE_FREEZE {
        return Ok(None);
    }
    if is_frozen(p4_flags) {
        return Err(Refusal::Frozen);
    }
    if kind == KIND_INSURANCE_FREEZE {
        if new_pubkey != [0u8; 32] || authority != operator {
            return Err(Refusal::Malformed);
        }
        return Ok(Some(Next { authority, operator, p4_flags: with_frozen_bit(p4_flags) }));
    }
    let m = match module {
        Some(m) if m != [0u8; 32] && new_pubkey == m => m,
        _ => return Err(Refusal::Frozen),
    };
    let (a, o) = if kind == KIND_INSURANCE { (m, operator) } else { (authority, m) };
    let flags = if a == m && o == m { with_frozen_bit(p4_flags) } else { p4_flags };
    Ok(Some(Next { authority: a, operator: o, p4_flags: flags }))
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn any_key() -> [u8; 32] {
        // Two symbolic bytes span "zero / equal / different" for every relation used here.
        let a: u8 = kani::any();
        let b: u8 = kani::any();
        let mut k = [0u8; 32];
        k[0] = a;
        k[31] = b;
        k
    }

    fn any_module() -> Option<[u8; 32]> {
        if kani::any() { Some(any_key()) } else { None }
    }

    /// IAF-1 / IAF-2: once FROZEN, every kind 1/2/5 is refused (keys and flag cannot change).
    #[kani::proof]
    fn kani_iaf_frozen_is_final() {
        let flags: u8 = kani::any::<u8>() | P4_FLAG_INSURANCE_AUTH_FROZEN;
        let kind: u8 = kani::any();
        kani::assume(kind == 1 || kind == 2 || kind == 5);
        let r = transition(flags, any_key(), any_key(), kind, any_key(), any_module());
        assert_eq!(r, Err(Refusal::Frozen));
    }

    /// IAF-3: before FROZEN a key changes only to the market's module key, and nothing else moves.
    /// IAF-2: an allowed call never clears the bit and leaves every other p4 bit alone.
    #[kani::proof]
    fn kani_iaf_only_move_is_to_the_module() {
        let flags: u8 = kani::any();
        let (auth, op, new) = (any_key(), any_key(), any_key());
        let kind: u8 = kani::any();
        let module = any_module();
        if let Ok(Some(n)) = transition(flags, auth, op, kind, new, module) {
            assert!(!is_frozen(flags));
            assert!(n.authority == auth || Some(n.authority) == module);
            assert!(n.operator == op || Some(n.operator) == module);
            assert!(n.authority != [0u8; 32] || auth == [0u8; 32]);
            assert_eq!(n.p4_flags & !P4_FLAG_INSURANCE_AUTH_FROZEN, flags & !P4_FLAG_INSURANCE_AUTH_FROZEN);
            if kind == KIND_INSURANCE_FREEZE {
                assert!(n.authority == auth && n.operator == op && is_frozen(n.p4_flags));
            }
        }
    }

    /// IAF-4: after any allowed kind 1/2 call, both keys at the module <=> FROZEN.
    #[kani::proof]
    fn kani_iaf_bound_iff_frozen() {
        let flags: u8 = kani::any();
        let (auth, op, new) = (any_key(), any_key(), any_key());
        let kind: u8 = kani::any();
        kani::assume(kind == 1 || kind == 2);
        let m = any_key();
        if let Ok(Some(n)) = transition(flags, auth, op, kind, new, Some(m)) {
            assert_eq!(is_frozen(n.p4_flags), n.authority == m && n.operator == m);
        }
    }

    /// With no pinned stake program there is no module: kinds 1/2 are always refused.
    #[kani::proof]
    fn kani_iaf_no_module_no_move() {
        let kind: u8 = kani::any();
        kani::assume(kind == 1 || kind == 2);
        let r = transition(kani::any(), any_key(), any_key(), kind, any_key(), None);
        assert!(r.is_err());
    }

    /// Reachability: the module bind (kind 1 then kind 2) ends FROZEN, and kind 5 freezes in place.
    #[kani::proof]
    fn kani_iaf_cover_bind_and_freeze() {
        let creator = any_key();
        let m = any_key();
        kani::assume(creator != m && creator != [0u8; 32] && m != [0u8; 32]);
        let a = transition(0, creator, creator, 1, m, Some(m)).unwrap().unwrap();
        assert!(!is_frozen(a.p4_flags));
        let b = transition(a.p4_flags, a.authority, a.operator, 2, m, Some(m)).unwrap().unwrap();
        assert!(is_frozen(b.p4_flags) && b.authority == m && b.operator == m);
        let w = transition(0, creator, creator, 5, [0u8; 32], Some(m)).unwrap().unwrap();
        assert!(is_frozen(w.p4_flags) && w.authority == creator);
        kani::cover!(true, "bind and freeze reachable");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const C: [u8; 32] = [7u8; 32];
    const M: [u8; 32] = [9u8; 32];
    const X: [u8; 32] = [3u8; 32];

    #[test]
    fn bind_sequence_freezes_after_the_second_key() {
        let a = transition(0b1101, C, C, 1, M, Some(M)).unwrap().unwrap();
        assert_eq!((a.authority, a.operator, a.p4_flags), (M, C, 0b1101));
        let b = transition(a.p4_flags, a.authority, a.operator, 2, M, Some(M)).unwrap().unwrap();
        assert_eq!((b.authority, b.operator, b.p4_flags), (M, M, 0b1_1101));
        assert_eq!(transition(b.p4_flags, M, M, 1, X, Some(M)), Err(Refusal::Frozen));
        assert_eq!(transition(b.p4_flags, M, M, 2, X, Some(M)), Err(Refusal::Frozen));
    }

    #[test]
    fn wallet_targets_and_no_module_are_refused() {
        assert_eq!(transition(0, C, C, 1, X, Some(M)), Err(Refusal::Frozen));
        assert_eq!(transition(0, C, C, 2, X, Some(M)), Err(Refusal::Frozen));
        assert_eq!(transition(0, C, C, 1, M, None), Err(Refusal::Frozen));
        assert_eq!(transition(0, C, C, 1, [0u8; 32], Some([0u8; 32])), Err(Refusal::Frozen));
    }

    #[test]
    fn freeze_in_place() {
        let w = transition(0b100, C, C, 5, [0u8; 32], Some(M)).unwrap().unwrap();
        assert_eq!((w.authority, w.operator, w.p4_flags), (C, C, 0b1_0100));
        assert_eq!(transition(w.p4_flags, C, C, 5, [0u8; 32], Some(M)), Err(Refusal::Frozen));
        assert_eq!(transition(0, C, C, 5, X, Some(M)), Err(Refusal::Malformed));
        assert_eq!(transition(0, M, C, 5, [0u8; 32], Some(M)), Err(Refusal::Malformed));
    }

    #[test]
    fn other_kinds_are_not_this_rules_business() {
        for k in [0u8, 3, 4, 6, 255] {
            assert_eq!(transition(P4_FLAG_INSURANCE_AUTH_FROZEN, C, C, k, X, Some(M)), Ok(None));
        }
    }
}
