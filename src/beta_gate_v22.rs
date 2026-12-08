//! v22dev item 5 (dev-gate, 2026-12-08): the BETA GATE.
//!
//! A deployment built with the `beta-gate` cargo feature runs as a closed beta:
//!
//! * **InitMarket gate.** Every InitMarket variant must carry the gate PDA and be signed (its
//!   `[0]` admin signer) by the gate `admin`. No gate, no market (fail closed).
//! * **Allowlist.** One PDA per wallet (`["beta_allow", wallet]`), written only by the narrow
//!   `allowlist_authority` role (add / remove / per-wallet cap; it can move no funds). A trader
//!   Deposit, an Earn / LP / bond deposit and every fill that OPENS or GROWS a signing side's
//!   position need the signer's entry with `allowed = 1`.
//! * **Deposit caps.** Trader Deposit (tag 2) counts against a per-wallet cap (entry `cap_atoms`,
//!   0 = the gate's `default_wallet_cap_atoms`) and the gate's `global_deposit_cap_atoms`. Both
//!   counters are NET: a Withdraw that carries the gate accounts releases what it pays out (never
//!   below 0). Earn / LP / bond / insurance deposits are allowlist-checked but not counted.
//! * **Protocol reduce-only switch.** Gate flag `FLAG_REDUCE_ONLY`: every opening fill is
//!   refused. The `admin` sets and clears it; the `guardian` (incident key) can only SET it.
//! * **Per-side OI cap.** The existing per-asset `side_oi_cap_q` (tag 93, upgrade authority).
//!   On a gated deployment an opening fill is refused while that cap is unset (0 = engine max).
//! * **Open staleness.** `max_open_oracle_age_slots` (0 = `OPEN_MAX_ORACLE_AGE_SLOTS`) can only
//!   TIGHTEN the item-3 bound every build enforces on AUTH_MARK / EWMA_MARK assets; when nonzero
//!   it ALSO bounds Hybrid assets, which the build leaves unbound to keep after-hours trading
//!   (a 24/7 Pyth beta market should set it).
//!
//! NEVER gated: a fill that only reduces or closes, Withdraw, ClosePortfolio, resolve claims,
//! liquidations, force closes, crank, ADL / wind-down. None of them needs a gate account, and a
//! gate account that is passed to them is either ignored or (Withdraw) used best-effort only.
//!
//! Gate accounts ride at the END of an instruction's account list (after any matcher tail and
//! after a LevGuard) and are stripped before the instruction body sees its accounts. They are
//! recognised by ADDRESS (the gate PDA, or the entry PDA of a known signer), so a missing one
//! simply is not stripped.
//!
//! This file is pure (no `AccountInfo`, no syscalls): layouts, PDA seeds and the admission
//! arithmetic, unit-tested on the host. The handlers live in `processor` (`beta_gate_*`).

/// Gate PDA seed: `["beta_gate"]` (one per deployment).
pub const GATE_SEED: &[u8] = b"beta_gate";
/// Allowlist entry PDA seed: `["beta_allow", wallet]`.
pub const ENTRY_SEED: &[u8] = b"beta_allow";

pub const GATE_VERSION: u8 = 1;
pub const ENTRY_VERSION: u8 = 1;

/// Gate flag bit 0: the protocol reduce-only switch.
pub const FLAG_REDUCE_ONLY: u8 = 1 << 0;
pub const KNOWN_FLAGS: u8 = FLAG_REDUCE_ONLY;

/// Tag 127 ops.
/// Op 0 (upgrade authority): create the gate PDA with its roles and limits.
pub const OP_INIT: u8 = 0;
/// Op 1 (admin): set flags + caps + open-age bound.
pub const OP_SET_LIMITS: u8 = 1;
/// Op 2 (admin): rotate admin / allowlist authority / guardian.
pub const OP_SET_ROLES: u8 = 2;
/// Op 3 (guardian or admin): turn the reduce-only switch ON (one way for the guardian).
pub const OP_REDUCE_ONLY_ON: u8 = 3;

/// The 16-byte wrapper account header (`state::HEADER_LEN`) precedes both bodies.
pub const HEADER_LEN: usize = 16;

// ── gate body (after the header) ────────────────────────────────────────────────────────────
//   0      version u8           1  flags u8            2  bump u8   3..8 reserved (0)
//   8..40  admin                40..72  allowlist_authority   72..104 guardian
//   104..120 global_deposit_cap_atoms u128 LE
//   120..136 global_deposited_atoms   u128 LE (net)
//   136..152 default_wallet_cap_atoms u128 LE
//   152..160 max_open_oracle_age_slots u64 LE (0 = protocol default)
//   160..192 reserved (0)
pub const GATE_BODY_LEN: usize = 192;
pub const GATE_ACCOUNT_LEN: usize = HEADER_LEN + GATE_BODY_LEN;

// ── allowlist entry body ────────────────────────────────────────────────────────────────────
//   0  version u8   1  allowed u8 (0/1)   2  bump u8   3..8 reserved (0)
//   8..40   wallet
//   40..56  cap_atoms u128 LE (0 = gate default_wallet_cap_atoms)
//   56..72  deposited_atoms u128 LE (net)
//   72..104 reserved (0)
pub const ENTRY_BODY_LEN: usize = 104;
pub const ENTRY_ACCOUNT_LEN: usize = HEADER_LEN + ENTRY_BODY_LEN;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct BetaGate {
    pub flags: u8,
    /// The PDA bump of `["beta_gate"]` (hot paths verify the address with it).
    pub bump: u8,
    pub admin: [u8; 32],
    pub allowlist_authority: [u8; 32],
    pub guardian: [u8; 32],
    pub global_deposit_cap_atoms: u128,
    pub global_deposited_atoms: u128,
    pub default_wallet_cap_atoms: u128,
    pub max_open_oracle_age_slots: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct AllowEntry {
    pub allowed: bool,
    /// The PDA bump of `["beta_allow", wallet]`.
    pub bump: u8,
    pub wallet: [u8; 32],
    pub cap_atoms: u128,
    pub deposited_atoms: u128,
}

/// Why the gate refused (mapped to `PercolatorError` 141..146 by the processor).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// 141: no allowlist entry for the signer, or `allowed = 0`.
    NotAllowlisted,
    /// 142: the wallet's net deposits would exceed its cap.
    WalletDepositCap,
    /// 143: the deployment's net trader deposits would exceed the global cap.
    GlobalDepositCap,
    /// 144: the protocol reduce-only switch is on.
    ReduceOnly,
    /// 145: a gate account is missing / invalid, a bad op or signer, or an unset OI cap.
    GateInvalid,
    /// 146: InitMarket by anyone but the gate admin.
    AdminOnly,
}

fn rd_u64(b: &[u8], o: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(a)
}

fn rd_u128(b: &[u8], o: usize) -> u128 {
    let mut a = [0u8; 16];
    a.copy_from_slice(&b[o..o + 16]);
    u128::from_le_bytes(a)
}

fn rd_key(b: &[u8], o: usize) -> [u8; 32] {
    let mut a = [0u8; 32];
    a.copy_from_slice(&b[o..o + 32]);
    a
}

impl BetaGate {
    /// Field rules every stored gate satisfies: known flags only, an admin, an allowlist
    /// authority and a guardian are all set (non-zero).
    pub fn valid(&self) -> bool {
        self.flags & !KNOWN_FLAGS == 0
            && self.admin != [0u8; 32]
            && self.allowlist_authority != [0u8; 32]
            && self.guardian != [0u8; 32]
    }

    pub fn reduce_only(&self) -> bool {
        self.flags & FLAG_REDUCE_ONLY != 0
    }

    /// Decode a gate BODY (the bytes after the 16-byte header). Strict: version, reserved bytes
    /// zero, field rules.
    pub fn decode_body(b: &[u8]) -> Option<Self> {
        if b.len() < GATE_BODY_LEN || b[0] != GATE_VERSION {
            return None;
        }
        if b[3..8].iter().any(|x| *x != 0) || b[160..GATE_BODY_LEN].iter().any(|x| *x != 0) {
            return None;
        }
        let g = Self {
            flags: b[1],
            bump: b[2],
            admin: rd_key(b, 8),
            allowlist_authority: rd_key(b, 40),
            guardian: rd_key(b, 72),
            global_deposit_cap_atoms: rd_u128(b, 104),
            global_deposited_atoms: rd_u128(b, 120),
            default_wallet_cap_atoms: rd_u128(b, 136),
            max_open_oracle_age_slots: rd_u64(b, 152),
        };
        if g.valid() {
            Some(g)
        } else {
            None
        }
    }

    pub fn encode_body(&self, b: &mut [u8]) {
        b[..GATE_BODY_LEN].fill(0);
        b[0] = GATE_VERSION;
        b[1] = self.flags;
        b[2] = self.bump;
        b[8..40].copy_from_slice(&self.admin);
        b[40..72].copy_from_slice(&self.allowlist_authority);
        b[72..104].copy_from_slice(&self.guardian);
        b[104..120].copy_from_slice(&self.global_deposit_cap_atoms.to_le_bytes());
        b[120..136].copy_from_slice(&self.global_deposited_atoms.to_le_bytes());
        b[136..152].copy_from_slice(&self.default_wallet_cap_atoms.to_le_bytes());
        b[152..160].copy_from_slice(&self.max_open_oracle_age_slots.to_le_bytes());
    }

    /// The open-staleness bound the gate imposes, in slots, given the build's own `default`:
    /// a stored 0 means the default; a stored value can only TIGHTEN it.
    pub fn open_age_bound(&self, default: u64) -> u64 {
        if self.max_open_oracle_age_slots == 0 {
            default
        } else {
            core::cmp::min(self.max_open_oracle_age_slots, default)
        }
    }

    /// The cap that applies to `entry`.
    pub fn wallet_cap(&self, entry: &AllowEntry) -> u128 {
        if entry.cap_atoms == 0 {
            self.default_wallet_cap_atoms
        } else {
            entry.cap_atoms
        }
    }
}

impl AllowEntry {
    pub fn decode_body(b: &[u8]) -> Option<Self> {
        if b.len() < ENTRY_BODY_LEN || b[0] != ENTRY_VERSION || b[1] > 1 {
            return None;
        }
        if b[3..8].iter().any(|x| *x != 0) || b[72..ENTRY_BODY_LEN].iter().any(|x| *x != 0) {
            return None;
        }
        Some(Self {
            allowed: b[1] == 1,
            bump: b[2],
            wallet: rd_key(b, 8),
            cap_atoms: rd_u128(b, 40),
            deposited_atoms: rd_u128(b, 56),
        })
    }

    pub fn encode_body(&self, b: &mut [u8]) {
        b[..ENTRY_BODY_LEN].fill(0);
        b[0] = ENTRY_VERSION;
        b[1] = self.allowed as u8;
        b[2] = self.bump;
        b[8..40].copy_from_slice(&self.wallet);
        b[40..56].copy_from_slice(&self.cap_atoms.to_le_bytes());
        b[56..72].copy_from_slice(&self.deposited_atoms.to_le_bytes());
    }
}

/// Admission of a trader Deposit of `amount`: returns the new (global, wallet) net totals, or
/// the refusal. Order: allowlist, wallet cap, global cap.
pub fn admit_deposit(
    gate: &BetaGate,
    entry: Option<&AllowEntry>,
    amount: u128,
) -> Result<(u128, u128), Refusal> {
    let entry = match entry {
        Some(e) if e.allowed => e,
        _ => return Err(Refusal::NotAllowlisted),
    };
    let wallet_after = entry
        .deposited_atoms
        .checked_add(amount)
        .ok_or(Refusal::WalletDepositCap)?;
    if wallet_after > gate.wallet_cap(entry) {
        return Err(Refusal::WalletDepositCap);
    }
    let global_after = gate
        .global_deposited_atoms
        .checked_add(amount)
        .ok_or(Refusal::GlobalDepositCap)?;
    if global_after > gate.global_deposit_cap_atoms {
        return Err(Refusal::GlobalDepositCap);
    }
    Ok((global_after, wallet_after))
}

/// A Withdraw of `amount` that carried the gate accounts releases `min(amount, wallet net)` from
/// both the wallet and the global net counters (never below 0). Returns (global, wallet) after.
pub fn release_withdraw(gate: &BetaGate, entry: &AllowEntry, amount: u128) -> (u128, u128) {
    let released = core::cmp::min(amount, entry.deposited_atoms);
    (
        gate.global_deposited_atoms.saturating_sub(released),
        entry.deposited_atoms - released,
    )
}

/// Admission of an OPENING fill for one side. `entry` = the side's signer's entry (if passed).
/// `side_oi_cap_q` = the asset's protocol cap (0 = unset). Order: reduce-only, allowlist, OI cap.
pub fn admit_open(
    gate: &BetaGate,
    entry: Option<&AllowEntry>,
    side_oi_cap_q: u128,
) -> Result<(), Refusal> {
    if gate.reduce_only() {
        return Err(Refusal::ReduceOnly);
    }
    match entry {
        Some(e) if e.allowed => {}
        _ => return Err(Refusal::NotAllowlisted),
    }
    if side_oi_cap_q == 0 {
        return Err(Refusal::GateInvalid);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gate() -> BetaGate {
        BetaGate {
            flags: 0,
            bump: 254,
            admin: [1; 32],
            allowlist_authority: [2; 32],
            guardian: [3; 32],
            global_deposit_cap_atoms: 1_000,
            global_deposited_atoms: 0,
            default_wallet_cap_atoms: 100,
            max_open_oracle_age_slots: 0,
        }
    }

    fn entry(allowed: bool) -> AllowEntry {
        AllowEntry {
            allowed,
            bump: 253,
            wallet: [9; 32],
            cap_atoms: 0,
            deposited_atoms: 0,
        }
    }

    #[test]
    fn gate_roundtrip_and_strict_decode() {
        let mut g = gate();
        g.flags = FLAG_REDUCE_ONLY;
        g.global_deposited_atoms = 7;
        g.max_open_oracle_age_slots = 75;
        let mut b = [0u8; GATE_BODY_LEN];
        g.encode_body(&mut b);
        assert_eq!(BetaGate::decode_body(&b), Some(g));
        let mut bad = b;
        bad[0] = 2;
        assert_eq!(BetaGate::decode_body(&bad), None, "version");
        let mut bad = b;
        bad[1] = 0x80;
        assert_eq!(BetaGate::decode_body(&bad), None, "unknown flag");
        let mut bad = b;
        bad[5] = 1;
        assert_eq!(BetaGate::decode_body(&bad), None, "reserved");
        let mut bad = b;
        bad[170] = 1;
        assert_eq!(BetaGate::decode_body(&bad), None, "tail reserved");
        let mut bad = b;
        bad[8..40].fill(0);
        assert_eq!(BetaGate::decode_body(&bad), None, "no admin");
        assert_eq!(BetaGate::decode_body(&[0u8; GATE_BODY_LEN]), None, "zeroed");
        assert_eq!(BetaGate::decode_body(&b[..GATE_BODY_LEN - 1]), None, "short");
    }

    #[test]
    fn entry_roundtrip_and_strict_decode() {
        let e = AllowEntry {
            allowed: true,
            bump: 7,
            wallet: [4; 32],
            cap_atoms: 55,
            deposited_atoms: 44,
        };
        let mut b = [0u8; ENTRY_BODY_LEN];
        e.encode_body(&mut b);
        assert_eq!(AllowEntry::decode_body(&b), Some(e));
        let mut bad = b;
        bad[1] = 2;
        assert_eq!(AllowEntry::decode_body(&bad), None);
        let mut bad = b;
        bad[100] = 1;
        assert_eq!(AllowEntry::decode_body(&bad), None);
    }

    #[test]
    fn deposit_admission_order_and_exact_boundaries() {
        let g = gate();
        assert_eq!(admit_deposit(&g, None, 1), Err(Refusal::NotAllowlisted));
        assert_eq!(
            admit_deposit(&g, Some(&entry(false)), 1),
            Err(Refusal::NotAllowlisted)
        );
        let e = entry(true);
        assert_eq!(admit_deposit(&g, Some(&e), 100), Ok((100, 100)), "cap exactly");
        assert_eq!(
            admit_deposit(&g, Some(&e), 101),
            Err(Refusal::WalletDepositCap),
            "one atom over the wallet cap"
        );
        let mut big = e;
        big.cap_atoms = 10_000;
        let mut g2 = g;
        g2.global_deposited_atoms = 900;
        assert_eq!(admit_deposit(&g2, Some(&big), 100), Ok((1_000, 100)));
        assert_eq!(
            admit_deposit(&g2, Some(&big), 101),
            Err(Refusal::GlobalDepositCap),
            "one atom over the global cap"
        );
        let mut full = e;
        full.deposited_atoms = u128::MAX;
        assert_eq!(
            admit_deposit(&g, Some(&full), 1),
            Err(Refusal::WalletDepositCap)
        );
        let mut g3 = g;
        g3.global_deposited_atoms = u128::MAX;
        assert_eq!(
            admit_deposit(&g3, Some(&big), 1),
            Err(Refusal::GlobalDepositCap)
        );
    }

    #[test]
    fn withdraw_release_never_underflows_and_keeps_global_consistent() {
        let mut g = gate();
        g.global_deposited_atoms = 300;
        let mut e = entry(true);
        e.deposited_atoms = 100;
        assert_eq!(release_withdraw(&g, &e, 40), (260, 60));
        assert_eq!(release_withdraw(&g, &e, 500), (200, 0), "PnL withdrawn above net");
        g.global_deposited_atoms = 50;
        assert_eq!(release_withdraw(&g, &e, 100), (0, 0), "global saturates");
    }

    #[test]
    fn open_admission_order() {
        let mut g = gate();
        let e = entry(true);
        assert_eq!(admit_open(&g, Some(&e), 10), Ok(()));
        assert_eq!(admit_open(&g, None, 10), Err(Refusal::NotAllowlisted));
        assert_eq!(admit_open(&g, Some(&entry(false)), 10), Err(Refusal::NotAllowlisted));
        assert_eq!(admit_open(&g, Some(&e), 0), Err(Refusal::GateInvalid));
        g.flags = FLAG_REDUCE_ONLY;
        assert_eq!(admit_open(&g, Some(&e), 10), Err(Refusal::ReduceOnly));
        assert_eq!(admit_open(&g, None, 0), Err(Refusal::ReduceOnly), "reduce-only first");
    }

    #[test]
    fn open_age_bound_only_tightens() {
        let mut g = gate();
        assert_eq!(g.open_age_bound(150), 150);
        g.max_open_oracle_age_slots = 75;
        assert_eq!(g.open_age_bound(150), 75);
        g.max_open_oracle_age_slots = 10_000;
        assert_eq!(g.open_age_bound(150), 150, "cannot loosen the build bound");
    }

    #[test]
    fn wallet_cap_override() {
        let g = gate();
        let mut e = entry(true);
        assert_eq!(g.wallet_cap(&e), 100);
        e.cap_atoms = 7;
        assert_eq!(g.wallet_cap(&e), 7);
    }
}
