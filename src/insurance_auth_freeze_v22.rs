//! authfreeze-d5d3ee7 (Khubair decision 3, 2026-12-06: "bind insurance authority to the stake vault at
//! market creation, then freeze it"): asset 0's insurance authority is BORN bound to the stake module and
//! FROZEN; nothing ever moves it.
//!
//! Spec. Toly percolator-lean d5d3ee75: `MktOff.insuranceAuth` @368 is a "birth-frozen authority
//! PDA/wallet" (Layout.lean:167), written only by CreateMarket (Program.lean:958-959) and read by
//! Op 9 WithdrawInsurance (Program.lean:1196-1197); no instruction rewrites it. Toly's CLI
//! (0bad0b62 `lean-v2-deploy.ts:115,233,293`) defaults it to the InsuranceModule pool PDA.
//!
//! Ours. Asset 0's `insurance_authority` (tag 9/51/55 gate) and `insurance_operator` (tag 57 gate)
//! together play `insuranceAuth`; the stake program's `vault_auth` PDA of this market's pool
//! (`PDA(["vault_auth", PDA(["stake_pool", market])])` under the pinned stake id) plays the module PDA.
//! * InitMarket writes BOTH keys = that `vault_auth` and sets FROZEN (profile `p4_flags` bit 4) in the
//!   same instruction ([`birth`]). A build with no pinned stake program (no `devnet` / `mainnet-ids`
//!   feature: it cannot name a module) births the creator instead, also FROZEN (Toly's `wallet` mode).
//! * Tag 65 kinds 1/2 on asset 0 are refused for ever ([`rotate`] -> [`Refusal::Frozen`],
//!   `InsuranceAuthorityFrozen` 138), whoever signs (holder or `asset_admin`). Asset 0 is never retired /
//!   re-activated, and every profile rebuild carries both keys and the `p4_flags` byte
//!   (`carried_profile_padding0`), so the bit and the keys never change after birth.
//! * Every tag 65 write goes through [`rotate`], which writes exactly the one key its kind names (the
//!   frame condition is a Kani harness).
//!
//! Pure, integer-only and free of `AccountInfo` / syscalls, so every rule here is a Kani target.

/// Profile `p4_flags` bit 4 (profile byte +20): asset 0's insurance authority + operator are FROZEN
/// (set at InitMarket, never cleared). `constants::P4_FLAG_INSURANCE_AUTH_FROZEN` is this value.
pub const P4_FLAG_INSURANCE_AUTH_FROZEN: u8 = 0x10;
const _: () = assert!(P4_FLAG_INSURANCE_AUTH_FROZEN == 1 << 4);

/// tag 65 kinds (mirror `processor::ASSET_AUTH_*`; pinned by a const assert there).
pub const KIND_ADMIN: u8 = 0;
pub const KIND_INSURANCE: u8 = 1;
pub const KIND_INSURANCE_OPERATOR: u8 = 2;
pub const KIND_BACKING_BUCKET: u8 = 3;
pub const KIND_ORACLE: u8 = 4;

#[inline]
pub fn is_frozen(p4_flags: u8) -> bool {
    p4_flags & P4_FLAG_INSURANCE_AUTH_FROZEN != 0
}

#[inline]
pub fn with_frozen_bit(p4_flags: u8) -> u8 {
    p4_flags | P4_FLAG_INSURANCE_AUTH_FROZEN
}

/// Asset 0's insurance keys at birth.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Birth {
    pub authority: [u8; 32],
    pub operator: [u8; 32],
    pub p4_flags: u8,
}

/// InitMarket: both keys = the market's stake `vault_auth` (`module`), FROZEN. With no module (a build
/// that pins no stake program, or a zero key) the creator is born frozen instead. Other `p4_flags` bits
/// are kept.
pub fn birth(creator: [u8; 32], module: Option<[u8; 32]>, p4_flags: u8) -> Birth {
    let key = match module {
        Some(m) if m != [0u8; 32] => m,
        _ => creator,
    };
    Birth { authority: key, operator: key, p4_flags: with_frozen_bit(p4_flags) }
}

/// One asset's five tag-65 authorities.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthorityKeys {
    pub admin: [u8; 32],
    pub insurance: [u8; 32],
    pub operator: [u8; 32],
    pub bucket: [u8; 32],
    pub oracle: [u8; 32],
}

/// Why a tag 65 write is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Asset 0's insurance authority / operator (kinds 1, 2): frozen since InitMarket
    /// (`PercolatorError::InsuranceAuthorityFrozen`, 138).
    Frozen,
    /// Not a tag 65 kind (`PercolatorError::InvalidInstruction`). Round 1's kind 5 is one.
    UnknownKind,
}

/// Is this (asset, kind) asset 0's frozen insurance pair?
#[inline]
pub fn refuses(asset_index: usize, kind: u8) -> bool {
    asset_index == 0 && (kind == KIND_INSURANCE || kind == KIND_INSURANCE_OPERATOR)
}

/// The tag 65 write: exactly the key `kind` names becomes `new_pubkey`; nothing else changes. Asset 0's
/// insurance pair is refused. Signature / CAS / zero-key rules are the caller's and are not relaxed here.
pub fn rotate(
    asset_index: usize,
    kind: u8,
    keys: AuthorityKeys,
    new_pubkey: [u8; 32],
) -> Result<AuthorityKeys, Refusal> {
    if kind > KIND_ORACLE {
        return Err(Refusal::UnknownKind);
    }
    if refuses(asset_index, kind) {
        return Err(Refusal::Frozen);
    }
    let mut next = keys;
    match kind {
        KIND_ADMIN => next.admin = new_pubkey,
        KIND_INSURANCE => next.insurance = new_pubkey,
        KIND_INSURANCE_OPERATOR => next.operator = new_pubkey,
        KIND_BACKING_BUCKET => next.bucket = new_pubkey,
        _ => next.oracle = new_pubkey,
    }
    Ok(next)
}

/// afr3 NEW-1 (council round 2): the no-pool exit for asset 0's insurance. Every market is born with asset 0's
/// insurance keys = the stake module key, but a market can be left without a stake pool for ever (stake InitPool
/// refuses multi-asset markets, 48; or the creator simply never runs it). Then nobody can sign as the module key,
/// so the terminal reserve (the creator's tag-9 seed, deposited as `marketauth`) was locked and CloseSlab refused
/// with 21. Tag 41 (terminal, Resolved-only) lets the caller settle asset 0's reserve into its OWN token account
/// iff ALL of:
/// * the caller SIGNS and is the market's `marketauth` (the creator until stake InitPool hands it to the pool;
///   never the zero key);
/// * asset 0's insurance authority is the module key (a born-bound market in a build that pins a stake program);
/// * the derived stake pool is provably absent (its address passed, not stake-owned, empty).
///
/// No key moves (the freeze is untouched); only the payee of asset 0's terminal reserve is the creator when no
/// pool exists, which is exactly the pre-freeze payee. A pool created later sits on a Resolved market (stake
/// deposits refused), so no staker value can be in it.
pub fn no_pool_escape(
    caller_signed: bool,
    caller: [u8; 32],
    marketauth: [u8; 32],
    asset0_insurance_authority: [u8; 32],
    module: Option<[u8; 32]>,
    pool_provably_absent: bool,
) -> bool {
    let bound = match module {
        Some(m) => m != [0u8; 32] && asset0_insurance_authority == m,
        None => false,
    };
    caller_signed && pool_provably_absent && caller != [0u8; 32] && caller == marketauth && bound
}

/// afr4 (authfreeze council round 3, vetoes V1 = V2): a payout to the MODULE KEY needs the module key's signature.
///
/// Tag 41's terminal settle is permissionless for wallet authorities (our W4-PAYOUT departure from Lean Op 9, whose
/// `requireSigner insAuth` is unconditional, Program.lean:1188 @d5d3ee75): any cranker may settle a cold wallet's
/// reserve into a token account that wallet owns. The module key is not a wallet. It is the stake `vault_auth` PDA,
/// which only the stake program can sign for, and only for ITS OWN pool vault (stake 29's `invoke_signed` CPI). An
/// unsigned settle naming the module key could pay a `vault_auth`-owned token account opened by anyone; on a market
/// whose pool never exists (every multi-asset market, stake InitPool 48) nobody could ever move it again, and the
/// creator's no-pool escape found an empty budget (21). So, exactly as Lean's InsuranceModule does
/// (InsuranceModule.lean:26/:278/:568: PDA-signed CPI into Op 9), the module key is paid only when it signs.
///
/// `true` = refuse (`ExpectedSigner`). Wallet payees (and builds with no pinned stake program) are unaffected.
pub fn module_payout_needs_signature(payee_signed: bool, payee: [u8; 32], module: Option<[u8; 32]>) -> bool {
    let is_module = match module {
        Some(m) => m != [0u8; 32] && payee == m,
        None => false,
    };
    is_module && !payee_signed
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn any_key() -> [u8; 32] {
        // Symbolic bytes span "zero / equal / different" for every relation used here.
        // afr3 (council round 2, finding 9): a middle byte too, so a mutant that branches on byte 15 is caught.
        // afr4 (council round 3, finding 9): EVERY byte symbolic, so a mutant that branches on any byte (the Prover's
        // byte-7 mutants P1/P2 survived bytes {0,15,31}) is caught.
        kani::any::<[u8; 32]>()
    }

    fn any_keys() -> AuthorityKeys {
        AuthorityKeys { admin: any_key(), insurance: any_key(), operator: any_key(), bucket: any_key(), oracle: any_key() }
    }

    fn field(k: &AuthorityKeys, kind: u8) -> [u8; 32] {
        match kind {
            0 => k.admin,
            1 => k.insurance,
            2 => k.operator,
            3 => k.bucket,
            _ => k.oracle,
        }
    }

    /// The bit is 0x10 and is disjoint from p4 bits 0..3 (INS_UNITS_REQUIRED, reserved, EXIT_REQUIRES_LOSS_CURRENT,
    /// CREATOR_FEE_PAYEE); setting it changes nothing else; `is_frozen` reads exactly that bit.
    #[kani::proof]
    fn kani_iaf_bit_value_and_isolation() {
        assert_eq!(P4_FLAG_INSURANCE_AUTH_FROZEN, 0x10);
        let f: u8 = kani::any();
        let g = with_frozen_bit(f);
        assert!(is_frozen(g));
        assert_eq!(g & !0x10, f & !0x10);
        assert_eq!(is_frozen(f), f & 0x10 != 0);
        assert_eq!(P4_FLAG_INSURANCE_AUTH_FROZEN & 0x0f, 0);
        kani::cover!(!is_frozen(f) && is_frozen(g), "an unfrozen byte gets frozen");
    }

    /// IAF-B: InitMarket births BOTH keys = the module (or the creator when there is none) and FROZEN,
    /// other p4 bits untouched.
    #[kani::proof]
    fn kani_iaf_birth_is_bound_and_frozen() {
        let creator = any_key();
        let flags: u8 = kani::any();
        let module = if kani::any() { Some(any_key()) } else { None };
        let b = birth(creator, module, flags);
        assert!(is_frozen(b.p4_flags));
        assert_eq!(b.p4_flags & !P4_FLAG_INSURANCE_AUTH_FROZEN, flags & !P4_FLAG_INSURANCE_AUTH_FROZEN);
        assert_eq!(b.authority, b.operator);
        match module {
            Some(m) if m != [0u8; 32] => assert_eq!(b.authority, m),
            _ => assert_eq!(b.authority, creator),
        }
        kani::cover!(module.is_some() && b.authority != creator, "module birth reachable");
    }

    /// IAF-1: asset 0's insurance authority and operator never change through tag 65, whatever the
    /// kind, keys or new key; kinds 1/2 on asset 0 are refused as Frozen.
    #[kani::proof]
    fn kani_iaf_asset0_insurance_pair_never_moves() {
        let keys = any_keys();
        let kind: u8 = kani::any();
        let new = any_key();
        match rotate(0, kind, keys, new) {
            Ok(n) => {
                assert_eq!(n.insurance, keys.insurance);
                assert_eq!(n.operator, keys.operator);
                assert!(kind != KIND_INSURANCE && kind != KIND_INSURANCE_OPERATOR);
                kani::cover!(true, "asset-0 Ok branch (kinds 0/3/4) reachable");
            }
            Err(r) => {
                if kind == KIND_INSURANCE || kind == KIND_INSURANCE_OPERATOR {
                    assert_eq!(r, Refusal::Frozen);
                }
            }
        }
        if kind == KIND_INSURANCE || kind == KIND_INSURANCE_OPERATOR {
            assert_eq!(rotate(0, kind, keys, new), Err(Refusal::Frozen));
        }
    }

    /// FRAME (round-1 council mutant A2): on ANY asset, an allowed kind writes exactly its own key to
    /// `new_pubkey` and leaves the other four keys unchanged. In particular kind 1 moves only key 1 and
    /// kind 2 only key 2.
    #[kani::proof]
    fn kani_iaf_rotate_frame() {
        let asset: usize = kani::any();
        kani::assume(asset < 4);
        let keys = any_keys();
        let kind: u8 = kani::any();
        let new = any_key();
        if let Ok(n) = rotate(asset, kind, keys, new) {
            assert!(kind <= KIND_ORACLE);
            assert_eq!(field(&n, kind), new);
            let mut other = 0u8;
            while other <= KIND_ORACLE {
                if other != kind {
                    assert_eq!(field(&n, other), field(&keys, other));
                }
                other += 1;
            }
            kani::cover!(kind == KIND_INSURANCE && asset != 0, "kind 1 on asset 1..N reachable");
            kani::cover!(kind == KIND_INSURANCE_OPERATOR && asset != 0, "kind 2 on asset 1..N reachable");
        }
    }

    /// afr3 NEW-1: the no-pool escape opens ONLY for the signing, non-zero `marketauth`, on a market whose asset-0
    /// insurance authority is the (non-zero) module key, with the pool provably absent; and it does open then.
    #[kani::proof]
    fn kani_iaf_no_pool_escape_exact() {
        let signed: bool = kani::any();
        let caller = any_key();
        let marketauth = any_key();
        let auth0 = any_key();
        let module = if kani::any() { Some(any_key()) } else { None };
        let absent: bool = kani::any();
        let open = no_pool_escape(signed, caller, marketauth, auth0, module, absent);
        let expected = signed
            && absent
            && caller != [0u8; 32]
            && caller == marketauth
            && matches!(module, Some(m) if m != [0u8; 32] && m == auth0);
        assert_eq!(open, expected);
        kani::cover!(open, "escape reachable");
        kani::cover!(!open && signed && absent && caller == marketauth && caller != [0u8; 32], "refused: not bound");
    }

    /// afr4: a payout to the (non-zero) module key is refused iff the module key did not sign; nothing else is.
    #[kani::proof]
    fn kani_iaf_module_payout_needs_signature_exact() {
        let signed: bool = kani::any();
        let payee = any_key();
        let module = if kani::any() { Some(any_key()) } else { None };
        let refused = module_payout_needs_signature(signed, payee, module);
        let expected = !signed && matches!(module, Some(m) if m != [0u8; 32] && m == payee);
        assert_eq!(refused, expected);
        if signed {
            assert!(!refused, "a signing module key (stake 29's invoke_signed) is never refused");
        }
        kani::cover!(refused, "unsigned module payout refused");
        kani::cover!(!refused && !signed && module.is_some(), "unsigned wallet payout still permissionless");
    }

    /// Unknown kinds (5 included: round 1's wallet freeze) are refused on every asset; known kinds off
    /// asset 0 are always allowed by this rule.
    #[kani::proof]
    fn kani_iaf_kind_domain() {
        let asset: usize = kani::any();
        kani::assume(asset < 4);
        let kind: u8 = kani::any();
        let r = rotate(asset, kind, any_keys(), any_key());
        if kind > KIND_ORACLE {
            assert_eq!(r, Err(Refusal::UnknownKind));
        } else if asset != 0 {
            assert!(r.is_ok());
        }
        assert_eq!(r == Err(Refusal::Frozen), refuses(asset, kind));
        kani::cover!(r.is_ok(), "Ok reachable");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const C: [u8; 32] = [7u8; 32];
    const M: [u8; 32] = [9u8; 32];
    const X: [u8; 32] = [3u8; 32];

    fn keys() -> AuthorityKeys {
        AuthorityKeys { admin: [1; 32], insurance: [2; 32], operator: [3; 32], bucket: [4; 32], oracle: [5; 32] }
    }

    #[test]
    fn birth_binds_the_module_and_freezes() {
        assert_eq!(birth(C, Some(M), 0b1101), Birth { authority: M, operator: M, p4_flags: 0b1_1101 });
        assert_eq!(birth(C, None, 0), Birth { authority: C, operator: C, p4_flags: 0x10 });
        assert_eq!(birth(C, Some([0u8; 32]), 0), Birth { authority: C, operator: C, p4_flags: 0x10 });
    }

    #[test]
    fn asset0_insurance_pair_is_refused_others_rotate() {
        for k in [KIND_INSURANCE, KIND_INSURANCE_OPERATOR] {
            assert_eq!(rotate(0, k, keys(), X), Err(Refusal::Frozen));
        }
        let n = rotate(0, KIND_ORACLE, keys(), X).unwrap();
        assert_eq!(n, AuthorityKeys { oracle: X, ..keys() });
        let n = rotate(1, KIND_INSURANCE, keys(), X).unwrap();
        assert_eq!(n, AuthorityKeys { insurance: X, ..keys() });
        let n = rotate(2, KIND_INSURANCE_OPERATOR, keys(), X).unwrap();
        assert_eq!(n, AuthorityKeys { operator: X, ..keys() });
    }

    #[test]
    fn no_pool_escape_rule() {
        assert!(no_pool_escape(true, C, C, M, Some(M), true));
        assert!(!no_pool_escape(false, C, C, M, Some(M), true), "unsigned");
        assert!(!no_pool_escape(true, X, C, M, Some(M), true), "not marketauth");
        assert!(!no_pool_escape(true, C, C, M, Some(M), false), "pool not provably absent");
        assert!(!no_pool_escape(true, C, C, X, Some(M), true), "asset 0 not bound to the module");
        assert!(!no_pool_escape(true, C, C, C, None, true), "no pinned stake program");
        assert!(!no_pool_escape(true, [0; 32], [0; 32], M, Some(M), true), "zero marketauth");
        assert!(!no_pool_escape(true, C, C, [0; 32], Some([0; 32]), true), "zero module");
    }

    #[test]
    fn module_payout_needs_signature_rule() {
        assert!(module_payout_needs_signature(false, M, Some(M)), "unsigned module payee");
        assert!(!module_payout_needs_signature(true, M, Some(M)), "module signs (stake CPI)");
        assert!(!module_payout_needs_signature(false, C, Some(M)), "wallet payee: permissionless settle kept");
        assert!(!module_payout_needs_signature(false, M, None), "no pinned stake program");
        assert!(!module_payout_needs_signature(false, [0; 32], Some([0; 32])), "zero module");
        let mut m7 = M;
        m7[7] ^= 1;
        assert!(!module_payout_needs_signature(false, m7, Some(M)), "differs only in byte 7");
    }

    #[test]
    fn unknown_kinds_including_round1_kind5() {
        for k in [5u8, 6, 255] {
            assert_eq!(rotate(0, k, keys(), X), Err(Refusal::UnknownKind));
            assert_eq!(rotate(1, k, keys(), X), Err(Refusal::UnknownKind));
        }
    }
}
