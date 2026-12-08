//! v22dev item 5 (dev-gate, 2026-12-08; reworked by seat fix832 after council prog832): the
//! BETA GATE.
//!
//! The beta runs PERMISSIONLESS, user-launched markets under TIGHT CAPS (owner call: Khubair
//! 2026-12-08 04:00 / 04:14; the bond, live counting, fee rule, eviction and the rest are the
//! orchestrator's product calls of 8 Dec under Khubair's 7 Dec 21:30 delegation, recorded in
//! `dev-gate-decisions.md`). The gate limits what a creator or a depositor can SET, never WHO
//! may create a market. A deployment built with the `beta-gate`
//! cargo feature (which requires `devnet`) enforces:
//!
//! * **Launch rules (every InitMarket form).** Any wallet may create a market. The instruction
//!   carries the gate suffix (`gate (w)`, the creator's `["beta_creator", creator]` record (w),
//!   the system program) — public, derivable accounts, no admin signature anywhere — and the
//!   PARAMETERS are refused (147 `BetaLaunchRule`) when they exceed the beta bounds:
//!   insurance fronting (`max_front_bps`) must be 0; `initial_margin_bps` (max leverage) and
//!   `maintenance_margin_bps` at or above the beta floors; the collateral mint on the gate's
//!   allowed list and of the gate's decimals. 148 `BetaMarketLimit` when the creator already
//!   holds `max_markets_per_creator` LIVE markets, or the deployment holds `max_markets_total`
//!   LIVE markets.
//! * **Creation bond + live counting (round 3, council prog832r2 finding 1; orchestrator call).**
//!   Every gated InitMarket also creates the market's `["beta_market", market]` record and pays
//!   the creation bond into it (native SOL lamports, `eff_creation_bond_lamports`: devnet
//!   default 1 SOL, admin-settable within `BUILD_[MIN|MAX]_CREATION_BOND_LAMPORTS`), so filling
//!   the 50-market deployment cap costs 50 bonds. Tag 127 op 6 RELEASE (permissionless) gives a
//!   market's live slot back once it can no longer be traded or deposited into (Resolved or
//!   closed) and settles the bond once every position is settled: refunded to the creator on a
//!   CLEAN close (resolved, not abandoned, winners paid at par), forfeited to the gate's bond
//!   treasury otherwise (`release_decision`). The record is emptied when the bond settles, so it
//!   can never pay twice. Round 4: CloseSlab carries the record and is refused (152) while it
//!   holds the bond, so closing can never forfeit a clean bond (`[RELEASE, CloseSlab]`).
//! * **Idle eviction (round 4, council prog832r3 finding 1; orchestrator call).** Tag 127 op 7
//!   EVICT (permissionless): a LIVE market with no position and no user money that is at least
//!   its birth idle horizon old (`idle_evict_slots`, devnet default ~7 days, admin may only
//!   shorten) is resolved, its slot freed and its bond FORFEITED (`evict_decision`). A slot can
//!   no longer be held for free, and no one's funds are ever touched.
//! * **Fee ceiling (round 4).** A gated InitMarket's `max_trading_fee_bps` is at most
//!   `BUILD_MAX_TRADING_FEE_BPS` (10%) (147).
//! * **Fees only go down once traded (round 3, finding 2).** `UpdateTradeFeePolicy`,
//!   `UpdateBackingFeePolicy` and `UpdateMaintenanceFeePerSlot` may not RAISE their fee on a
//!   market that has traded (open interest, a position, a pending leg, or any accrued trade fee)
//!   (150 `BetaFeeRaise`); lowering is always allowed, so an exit signed at the old rate clears.
//! * **Oracle rule (at the first OPEN, where it becomes effective).** InitMarket births every
//!   asset in the Manual placeholder mode, so the oracle a creator later configures is judged
//!   when someone opens a position on it: the mode must be on the allowed list (never Manual),
//!   and a PUSHED mark (AUTH_MARK, EWMA_MARK) must be pushed by the gate's `mark_pusher` (the
//!   protocol keeper), never a creator-chosen key. Else 147.
//! * **Allowlist.** One PDA per wallet (`["beta_allow", wallet]`), written only by the narrow
//!   `allowlist_authority` (add / remove / per-wallet cap; it can move no funds). A trader
//!   Deposit, an Earn / LP / junior / bond / rescue deposit and every fill that OPENS or GROWS a
//!   signing side's position need the signer's entry with `allowed = 1` (141).
//! * **Per-wallet cap (trader Deposit).** The entry counts what the wallet put into up to
//!   `ENTRY_SLOTS` portfolios. Each slot is `min(deposited, the portfolio's CURRENT capital)`: it
//!   is synced DOWN to the on-chain capital at every Deposit into that portfolio, at a Withdraw
//!   that carries the gate suffix, and by ANYONE through tag 127 op 5 `SYNC` (permissionless). A
//!   counter can therefore never be held up by money that has left (withdrawn, lost, liquidated,
//!   closed): nobody can fill it for free (142).
//! * **Per-market TVL cap (every money-in path that buys a claim).** After a trader Deposit, an
//!   Earn / LP deposit (75), junior (96) or bond (108) deposit, the market's vault token balance
//!   must be at most `market_tvl_cap_atoms` (143). It is measured on the REAL vault balance, so it
//!   cannot be filled without parking real money. Round 3: a backing top-up (tag 24) buys a
//!   withdrawable claim too, so it is allowlisted and market-capped the same way. A margin top-up
//!   into a portfolio that holds a position is exempt (margin defence is never refused: round 4,
//!   not by the wallet cap, full slots, a delisting, a missing entry or a missing suffix either);
//!   RescueDeposit (112), insurance top-ups and CureAndCancelClose are exempt by decision
//!   (they add safety). Round 3 (finding 3, claim corrected): because positioned top-ups are
//!   exempt, a market vault CAN exceed its cap — by positioned top-ups only, each still counted
//!   against its wallet's cap — so the deployment-wide bound on new-claim money is
//!   `max_markets_total × market_tvl_cap_atoms`, plus at most the allowlisted wallets' caps in
//!   margin top-ups.
//! * **Protocol reduce-only switch.** Gate flag `FLAG_REDUCE_ONLY`: every opening fill is
//!   refused (144). The `admin` sets and clears it; the `guardian` can only SET it.
//! * **Per-side OI cap (no admin step).** An opening fill may not grow an asset side's open
//!   interest above the gate's `side_oi_cap_q` (0 = the build ceiling `BUILD_MAX_SIDE_OI_CAP_Q`;
//!   tighten-only) (149). The per-asset tag-93 cap still applies on top (the engine's own check),
//!   but an UNSET tag-93 cap no longer blocks anything: a fresh user market trades with no admin
//!   transaction.
//! * **Open staleness.** `max_open_oracle_age_slots` (0 = `OPEN_MAX_ORACLE_AGE_SLOTS`, 150) can
//!   only TIGHTEN the item-3 bound every build enforces on AUTH_MARK / EWMA_MARK assets. On the
//!   beta the same bound also applies to Hybrid assets, which the plain build leaves unbound for
//!   after-hours trading (decision E11: after-hours opens are off on the beta) (140).
//!
//! Every limit the admin sets can only TIGHTEN the compile-time beta bounds below (`BUILD_*`).
//!
//! NEVER gated: a fill that only reduces or closes, Withdraw, ClosePortfolio, resolve claims,
//! liquidations, force closes, crank, ADL / wind-down, every LP / Earn / junior / bond exit. None
//! of them needs a gate account, and a gate account passed to them is ignored or (Withdraw) used
//! best-effort only.
//!
//! Gate accounts ride at the END of an instruction's account list and are stripped before the
//! body sees its accounts. Fork-only and beta-only: upstream (Toly) has no beta gate; its
//! equivalents are the per-asset DRAIN_ONLY lifecycle and the engine `MAX_OI_SIDE_Q`.
//!
//! This file is pure (no `AccountInfo`, no syscalls): layouts, PDA seeds and the admission
//! arithmetic, unit-tested on the host and proved with Kani (`kani_*` below). The handlers live
//! in `processor` (`beta_gate_*`).

/// Gate PDA seed: `["beta_gate"]` (one per deployment).
pub const GATE_SEED: &[u8] = b"beta_gate";
/// Allowlist entry PDA seed: `["beta_allow", wallet]`.
pub const ENTRY_SEED: &[u8] = b"beta_allow";
/// Creator record PDA seed: `["beta_creator", creator]` (LIVE markets launched by that wallet).
pub const CREATOR_SEED: &[u8] = b"beta_creator";
/// Market record PDA seed: `["beta_market", market]` (round 3): the market's LIVE slot and its
/// refundable creation bond (the PDA's lamports above rent).
pub const MARKET_SEED: &[u8] = b"beta_market";

pub const GATE_VERSION: u8 = 3;
pub const ENTRY_VERSION: u8 = 2;
pub const CREATOR_VERSION: u8 = 2;
pub const MARKET_VERSION: u8 = 2;

/// Gate flag bit 0: the protocol reduce-only switch.
pub const FLAG_REDUCE_ONLY: u8 = 1 << 0;
pub const KNOWN_FLAGS: u8 = FLAG_REDUCE_ONLY;

/// Tag 127 ops.
/// Op 0 (upgrade authority): create the gate PDA with its roles and limits.
pub const OP_INIT: u8 = 0;
/// Op 1 (admin): set flags + market TVL cap + default wallet cap + open-age bound.
pub const OP_SET_LIMITS: u8 = 1;
/// Op 2 (admin): rotate admin / allowlist authority / guardian.
pub const OP_SET_ROLES: u8 = 2;
/// Op 3 (guardian or admin): turn the reduce-only switch ON (one way for the guardian).
pub const OP_REDUCE_ONLY_ON: u8 = 3;
/// Op 4 (admin): set the launch rules (tighten-only against `BUILD_*`).
pub const OP_SET_LAUNCH: u8 = 4;
/// Op 5 (PERMISSIONLESS): sync an allowlist entry's counted slots down to the named
/// portfolios' current capital.
pub const OP_SYNC: u8 = 5;
/// Op 6 (PERMISSIONLESS, round 3): RELEASE a terminal market's live slot (gate + creator counts)
/// and settle its creation bond (refund on a clean close, forfeit to the bond treasury
/// otherwise). See `release_decision`.
pub const OP_RELEASE: u8 = 6;
/// Op 7 (PERMISSIONLESS, round 4): EVICT an idle user market — a LIVE market that holds no
/// position and no user money and is at least its idle horizon old. Anyone may send it: the
/// market is resolved, its live slot is given back and its creation bond is FORFEITED to the
/// bond treasury (only the record's rent goes back to the creator). See `evict_decision`.
pub const OP_EVICT: u8 = 7;

// ── compile-time beta bounds (the gate can only tighten them) ───────────────────────────────
/// Max leverage 10x: `initial_margin_bps >= 1_000`.
pub const BUILD_MIN_INITIAL_MARGIN_BPS: u64 = 1_000;
/// `maintenance_margin_bps >= 500` (5%).
pub const BUILD_MIN_MAINTENANCE_MARGIN_BPS: u64 = 500;
/// Per-side open-interest ceiling, in position units q (`POS_SCALE` = 1e6 per base unit, the
/// tag-93 unit): 10,000 base units per side.
pub const BUILD_MAX_SIDE_OI_CAP_Q: u128 = 10_000 * 1_000_000;
/// LIVE markets one wallet may hold on the gated deployment (round 3: a released market gives
/// its slot back).
pub const BUILD_MAX_MARKETS_PER_CREATOR: u32 = 3;
/// LIVE markets the gated deployment may hold (bounds total TVL with `market_tvl_cap_atoms`).
pub const BUILD_MAX_MARKETS_TOTAL: u32 = 50;
/// Round 3: the refundable creation bond every InitMarket pays (native SOL lamports, held in
/// the market's `["beta_market", market]` PDA). Stored 0 = this default (1 SOL).
pub const BUILD_DEFAULT_CREATION_BOND_LAMPORTS: u64 = 1_000_000_000;
/// The admin may set the bond within `[MIN, MAX]` (never off: a free creation reopens the
/// cap-griefing finding).
pub const BUILD_MIN_CREATION_BOND_LAMPORTS: u64 = 100_000_000;
pub const BUILD_MAX_CREATION_BOND_LAMPORTS: u64 = 100_000_000_000;
/// Round 4 (council prog832r3 finding 1): an EMPTY user market (no position, no user money) may
/// be evicted by anyone once it is this many slots old (devnet default: 7 days at 400 ms per
/// slot). The admin may only SHORTEN it (tighten the squatting window), never below
/// `BUILD_MIN_IDLE_EVICT_SLOTS` (1 day). Each market keeps the horizon it was born with.
pub const BUILD_IDLE_EVICT_SLOTS: u64 = 1_512_000;
pub const BUILD_MIN_IDLE_EVICT_SLOTS: u64 = 216_000;
/// Round 4 (council prog832r3 LOW, gate-level fee ceiling): a gated InitMarket may not set its
/// `max_trading_fee_bps` (the ceiling every later trade-fee update stays under) above 10%.
pub const BUILD_MAX_TRADING_FEE_BPS: u64 = 1_000;
/// Oracle modes (`constants::ORACLE_MODE_*` as bits) an asset may be OPENED on: Hybrid (1),
/// EWMA_MARK (2), AUTH_MARK (3). Manual (0) never.
pub const ORACLE_MODE_MANUAL: u8 = 0;
pub const ORACLE_MODE_HYBRID: u8 = 1;
pub const ORACLE_MODE_EWMA_MARK: u8 = 2;
pub const ORACLE_MODE_AUTH_MARK: u8 = 3;
pub const BUILD_ALLOWED_ORACLE_MODES: u8 =
    (1 << ORACLE_MODE_HYBRID) | (1 << ORACLE_MODE_EWMA_MARK) | (1 << ORACLE_MODE_AUTH_MARK);
/// Allowed collateral mints on the gate.
pub const MAX_COLLATERAL_MINTS: usize = 4;
/// Portfolios one allowlist entry can count deposits into at once.
pub const ENTRY_SLOTS: usize = 8;

/// The 16-byte wrapper account header (`state::HEADER_LEN`) precedes every body.
pub const HEADER_LEN: usize = 16;

// ── gate body (after the header), version 3 ─────────────────────────────────────────────────
//   0 version u8   1 flags u8   2 bump u8   3 allowed_oracle_modes u8 (0 = build)
//   4 collateral_mint_count u8   5 collateral_decimals u8   6..8 reserved (0)
//   8..40  admin                40..72  allowlist_authority   72..104 guardian
//   104..120 market_tvl_cap_atoms u128 (per market vault; 0 = no money-in that buys a claim)
//   120..128 creation_bond_lamports u64 (0 = BUILD_DEFAULT_CREATION_BOND_LAMPORTS)
//   128..136 idle_evict_slots u64 (round 4; 0 = BUILD_IDLE_EVICT_SLOTS; else within
//            [BUILD_MIN_IDLE_EVICT_SLOTS, BUILD_IDLE_EVICT_SLOTS])
//   136..152 default_wallet_cap_atoms u128
//   152..160 max_open_oracle_age_slots u64 (0 = protocol default)
//   160..176 side_oi_cap_q u128 (0 = BUILD_MAX_SIDE_OI_CAP_Q)
//   176..184 min_initial_margin_bps u64 (0 = build)   184..192 min_maintenance_margin_bps u64
//   192..196 max_markets_per_creator u32 (0 = build)  196..200 max_markets_total u32 (0 = build)
//   200..204 markets_live u32 (LIVE markets: +1 at InitMarket, -1 at op 6 RELEASE)
//   204..208 reserved (0)
//   208..240 mark_pusher (zero = no pushed-mark asset may be opened)
//   240..368 collateral_mints [4][32] (first `collateral_mint_count` set, the rest zero)
//   368..400 bond_treasury (forfeited bonds; zero = the gate admin)
//   400..416 reserved (0)
pub const GATE_BODY_LEN: usize = 416;
pub const GATE_ACCOUNT_LEN: usize = HEADER_LEN + GATE_BODY_LEN;

// ── allowlist entry body, version 2 ─────────────────────────────────────────────────────────
//   0 version u8   1 allowed u8 (0/1)   2 bump u8   3..8 reserved (0)
//   8..40   wallet
//   40..56  cap_atoms u128 (0 = gate default_wallet_cap_atoms)
//   56..72  deposited_atoms u128 (= the sum of the slots' counted)
//   72..456 slots [8] { portfolio [32], counted u128 } (free slot = zero portfolio, counted 0)
//   456..464 reserved (0)
pub const ENTRY_BODY_LEN: usize = 464;
pub const ENTRY_ACCOUNT_LEN: usize = HEADER_LEN + ENTRY_BODY_LEN;
const ENTRY_SLOTS_OFF: usize = 72;
const ENTRY_SLOT_LEN: usize = 48;

// ── creator record body, version 2 ──────────────────────────────────────────────────────────
//   0 version u8   1 bump u8   2..8 reserved (0)   8..40 creator   40..44 LIVE markets u32
//   44..48 reserved (0)
pub const CREATOR_BODY_LEN: usize = 48;
pub const CREATOR_ACCOUNT_LEN: usize = HEADER_LEN + CREATOR_BODY_LEN;

// ── market record body (round 3; version 2 in round 4) ───────────────────────────────────────
//   0 version u8   1 bump u8   2 released u8 (0/1: the live slot was given back)
//   3..8 reserved (0)   8..40 creator   40..72 market   72..80 bond_lamports u64 (what was
//   paid; the PDA holds rent + this)   80..88 created_slot u64 (round 4)
//   88..96 idle_evict_slots u64 (round 4: the gate's horizon when the market was born)
pub const MARKET_BODY_LEN: usize = 96;
pub const MARKET_ACCOUNT_LEN: usize = HEADER_LEN + MARKET_BODY_LEN;

/// The launch rules the gate admin sets (tag 127 op 4). Zero numeric fields mean the build
/// bound; nonzero ones can only tighten it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct LaunchRules {
    pub min_initial_margin_bps: u64,
    pub min_maintenance_margin_bps: u64,
    pub side_oi_cap_q: u128,
    pub max_markets_per_creator: u32,
    pub max_markets_total: u32,
    pub allowed_oracle_modes: u8,
    pub collateral_decimals: u8,
    pub mark_pusher: [u8; 32],
    pub collateral_mint_count: u8,
    pub collateral_mints: [[u8; 32]; MAX_COLLATERAL_MINTS],
    /// Round 3: the creation bond (0 = `BUILD_DEFAULT_CREATION_BOND_LAMPORTS`; else within the
    /// build `[MIN, MAX]`).
    pub creation_bond_lamports: u64,
    /// Round 3: where a forfeited bond goes (zero = the gate admin).
    pub bond_treasury: [u8; 32],
    /// Round 4: the idle-eviction horizon of markets created from now on (0 =
    /// `BUILD_IDLE_EVICT_SLOTS`; else within `[BUILD_MIN_IDLE_EVICT_SLOTS, BUILD_IDLE_EVICT_SLOTS]`).
    pub idle_evict_slots: u64,
}

impl LaunchRules {
    /// Field rules: known oracle-mode bits only (never Manual), at most `MAX_COLLATERAL_MINTS`
    /// distinct non-zero mints, the unused mint slots zero, a bond of 0 (default) or within the
    /// build range.
    pub fn valid(&self) -> bool {
        if self.allowed_oracle_modes & !BUILD_ALLOWED_ORACLE_MODES != 0 {
            return false;
        }
        if self.creation_bond_lamports != 0
            && (self.creation_bond_lamports < BUILD_MIN_CREATION_BOND_LAMPORTS
                || self.creation_bond_lamports > BUILD_MAX_CREATION_BOND_LAMPORTS)
        {
            return false;
        }
        if self.idle_evict_slots != 0
            && (self.idle_evict_slots < BUILD_MIN_IDLE_EVICT_SLOTS
                || self.idle_evict_slots > BUILD_IDLE_EVICT_SLOTS)
        {
            return false;
        }
        let n = self.collateral_mint_count as usize;
        if n > MAX_COLLATERAL_MINTS {
            return false;
        }
        let mut i = 0;
        while i < MAX_COLLATERAL_MINTS {
            let zero = self.collateral_mints[i] == [0u8; 32];
            if (i < n) == zero {
                return false;
            }
            let mut j = 0;
            while j < i {
                if i < n && self.collateral_mints[j] == self.collateral_mints[i] {
                    return false;
                }
                j += 1;
            }
            i += 1;
        }
        true
    }

    /// Wire payload of tag 127 op 4: `min_im u64 | min_mm u64 | side_oi_cap_q u128 |
    /// max_per_creator u32 | max_total u32 | oracle_modes u8 | collateral_decimals u8 |
    /// mark_pusher [32] | creation_bond_lamports u64 | bond_treasury [32] |
    /// idle_evict_slots u64 | count u8 | count x mint [32]` (`LAUNCH_FIXED_LEN` 123 + 32 x
    /// count bytes; round 3 inserted the two bond fields, round 4 `idle_evict_slots`, before
    /// `count`).
    pub fn encode(&self, out: &mut alloc::vec::Vec<u8>) {
        out.extend_from_slice(&self.min_initial_margin_bps.to_le_bytes());
        out.extend_from_slice(&self.min_maintenance_margin_bps.to_le_bytes());
        out.extend_from_slice(&self.side_oi_cap_q.to_le_bytes());
        out.extend_from_slice(&self.max_markets_per_creator.to_le_bytes());
        out.extend_from_slice(&self.max_markets_total.to_le_bytes());
        out.push(self.allowed_oracle_modes);
        out.push(self.collateral_decimals);
        out.extend_from_slice(&self.mark_pusher);
        out.extend_from_slice(&self.creation_bond_lamports.to_le_bytes());
        out.extend_from_slice(&self.bond_treasury);
        out.extend_from_slice(&self.idle_evict_slots.to_le_bytes());
        out.push(self.collateral_mint_count);
        let n = core::cmp::min(self.collateral_mint_count as usize, MAX_COLLATERAL_MINTS);
        for m in self.collateral_mints.iter().take(n) {
            out.extend_from_slice(m);
        }
    }

    /// Decode the op-4 payload; returns the rules and the bytes consumed. `None` on a short or
    /// malformed payload (count above `MAX_COLLATERAL_MINTS`).
    pub fn decode(b: &[u8]) -> Option<(Self, usize)> {
        const F: usize = LAUNCH_FIXED_LEN;
        if b.len() < F {
            return None;
        }
        let mut r = Self {
            min_initial_margin_bps: rd_u64(b, 0),
            min_maintenance_margin_bps: rd_u64(b, 8),
            side_oi_cap_q: rd_u128(b, 16),
            max_markets_per_creator: rd_u32(b, 32),
            max_markets_total: rd_u32(b, 36),
            allowed_oracle_modes: b[40],
            collateral_decimals: b[41],
            mark_pusher: rd_key(b, 42),
            creation_bond_lamports: rd_u64(b, 74),
            bond_treasury: rd_key(b, 82),
            idle_evict_slots: rd_u64(b, 114),
            collateral_mint_count: b[122],
            collateral_mints: [[0u8; 32]; MAX_COLLATERAL_MINTS],
        };
        let n = r.collateral_mint_count as usize;
        if n > MAX_COLLATERAL_MINTS || b.len() < F + 32 * n {
            return None;
        }
        let mut i = 0;
        while i < n {
            r.collateral_mints[i] = rd_key(b, F + 32 * i);
            i += 1;
        }
        Some((r, F + 32 * n))
    }

    /// The bond every InitMarket pays now.
    pub fn eff_creation_bond_lamports(&self) -> u64 {
        if self.creation_bond_lamports == 0 {
            BUILD_DEFAULT_CREATION_BOND_LAMPORTS
        } else {
            self.creation_bond_lamports
        }
    }

    /// The idle-eviction horizon a market created now is born with.
    pub fn eff_idle_evict_slots(&self) -> u64 {
        if self.idle_evict_slots == 0 {
            BUILD_IDLE_EVICT_SLOTS
        } else {
            self.idle_evict_slots
        }
    }

    pub fn eff_min_initial_margin_bps(&self) -> u64 {
        core::cmp::max(self.min_initial_margin_bps, BUILD_MIN_INITIAL_MARGIN_BPS)
    }

    pub fn eff_min_maintenance_margin_bps(&self) -> u64 {
        core::cmp::max(self.min_maintenance_margin_bps, BUILD_MIN_MAINTENANCE_MARGIN_BPS)
    }

    pub fn eff_side_oi_cap_q(&self) -> u128 {
        tighten_u128(self.side_oi_cap_q, BUILD_MAX_SIDE_OI_CAP_Q)
    }

    pub fn eff_max_markets_per_creator(&self) -> u32 {
        tighten_u32(self.max_markets_per_creator, BUILD_MAX_MARKETS_PER_CREATOR)
    }

    pub fn eff_max_markets_total(&self) -> u32 {
        tighten_u32(self.max_markets_total, BUILD_MAX_MARKETS_TOTAL)
    }

    pub fn eff_oracle_modes(&self) -> u8 {
        if self.allowed_oracle_modes == 0 {
            BUILD_ALLOWED_ORACLE_MODES
        } else {
            self.allowed_oracle_modes & BUILD_ALLOWED_ORACLE_MODES
        }
    }

    pub fn mint_allowed(&self, mint: &[u8; 32]) -> bool {
        let n = core::cmp::min(self.collateral_mint_count as usize, MAX_COLLATERAL_MINTS);
        *mint != [0u8; 32] && self.collateral_mints[..n].iter().any(|m| m == mint)
    }
}

/// Fixed part of the op-4 payload (before the mint list).
pub const LAUNCH_FIXED_LEN: usize = 123;

/// `stored` 0 = `build`; otherwise `min(stored, build)` (tighten-only).
pub fn tighten_u128(stored: u128, build: u128) -> u128 {
    if stored == 0 || stored > build {
        build
    } else {
        stored
    }
}

pub fn tighten_u32(stored: u32, build: u32) -> u32 {
    if stored == 0 || stored > build {
        build
    } else {
        stored
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct BetaGate {
    pub flags: u8,
    /// The PDA bump of `["beta_gate"]` (hot paths verify the address with it).
    pub bump: u8,
    pub admin: [u8; 32],
    pub allowlist_authority: [u8; 32],
    pub guardian: [u8; 32],
    /// Per-market cap on the market vault's token balance after a money-in that buys a claim.
    pub market_tvl_cap_atoms: u128,
    pub default_wallet_cap_atoms: u128,
    pub max_open_oracle_age_slots: u64,
    pub launch: LaunchRules,
    /// LIVE markets on this deployment: +1 at every gated InitMarket, -1 when op 6 RELEASE
    /// gives a terminal market's slot back (round 3; was the all-time `markets_created`).
    pub markets_live: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct EntrySlot {
    pub portfolio: [u8; 32],
    pub counted: u128,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct AllowEntry {
    pub allowed: bool,
    /// The PDA bump of `["beta_allow", wallet]`.
    pub bump: u8,
    pub wallet: [u8; 32],
    pub cap_atoms: u128,
    /// `sum(slots[i].counted)` (a decoded entry always satisfies it).
    pub deposited_atoms: u128,
    pub slots: [EntrySlot; ENTRY_SLOTS],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct CreatorRecord {
    pub bump: u8,
    pub creator: [u8; 32],
    /// LIVE markets of this creator (round 3: a released market gives its slot back).
    pub markets: u32,
}

/// Round 3: one per gated market, created (and bonded) by its InitMarket.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct MarketRecord {
    pub bump: u8,
    /// The live slot was given back (op 6 phase A); the bond may still be held.
    pub released: bool,
    pub creator: [u8; 32],
    pub market: [u8; 32],
    /// The bond paid at InitMarket (the PDA holds rent + this many lamports).
    pub bond_lamports: u64,
    /// Round 4: the slot the market was created at.
    pub created_slot: u64,
    /// Round 4: the idle-eviction horizon the market was born with (op 7 EVICT).
    pub idle_evict_slots: u64,
}

/// Why the gate refused (mapped to `PercolatorError` 141..=153 by the processor; 146 is
/// retired and never emitted).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// 141: no allowlist entry for the signer, or `allowed = 0`.
    NotAllowlisted,
    /// 142: the wallet's counted deposits would exceed its cap (or all its slots are in use).
    WalletDepositCap,
    /// 143: the market vault would hold more than `market_tvl_cap_atoms`.
    MarketTvlCap,
    /// 144: the protocol reduce-only switch is on.
    ReduceOnly,
    /// 145: a gate account is missing / invalid, a bad op, payload or signer.
    GateInvalid,
    /// 147: a launch parameter (fronting, margin / leverage, collateral mint, oracle) is outside
    /// the beta launch rules.
    LaunchRule,
    /// 148: the creator's market limit or the deployment's market total is reached.
    MarketLimit,
    /// 149: an opening fill would grow an asset side's open interest above the gate's cap.
    OiCap,
    /// 150 (round 3): a fee change would RAISE a trade-path fee on a market that has traded.
    FeeRaise,
    /// 151 (round 3): op 6 RELEASE on a market that is still live (or nothing left to do).
    MarketNotTerminal,
    /// 152 (round 4): CloseSlab on a gated market whose creation bond is not settled yet (send
    /// op 6 RELEASE first; it settles at once on a terminal-empty market).
    BondUnsettled,
    /// 153 (round 4): op 7 EVICT on a market that is not evictable: not live, holds a position
    /// or user money, or is younger than its idle horizon.
    NotEvictable,
}

fn rd_u32(b: &[u8], o: usize) -> u32 {
    let mut a = [0u8; 4];
    a.copy_from_slice(&b[o..o + 4]);
    u32::from_le_bytes(a)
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

fn all_zero(b: &[u8]) -> bool {
    b.iter().all(|x| *x == 0)
}

impl BetaGate {
    /// Field rules every stored gate satisfies: known flags only, an admin, an allowlist
    /// authority and a guardian are all set (non-zero), valid launch rules.
    pub fn valid(&self) -> bool {
        self.flags & !KNOWN_FLAGS == 0
            && self.admin != [0u8; 32]
            && self.allowlist_authority != [0u8; 32]
            && self.guardian != [0u8; 32]
            && self.launch.valid()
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
        if !all_zero(&b[6..8])
            || !all_zero(&b[204..208])
            || !all_zero(&b[400..GATE_BODY_LEN])
        {
            return None;
        }
        let mut mints = [[0u8; 32]; MAX_COLLATERAL_MINTS];
        let mut i = 0;
        while i < MAX_COLLATERAL_MINTS {
            mints[i] = rd_key(b, 240 + 32 * i);
            i += 1;
        }
        let g = Self {
            flags: b[1],
            bump: b[2],
            admin: rd_key(b, 8),
            allowlist_authority: rd_key(b, 40),
            guardian: rd_key(b, 72),
            market_tvl_cap_atoms: rd_u128(b, 104),
            default_wallet_cap_atoms: rd_u128(b, 136),
            max_open_oracle_age_slots: rd_u64(b, 152),
            launch: LaunchRules {
                min_initial_margin_bps: rd_u64(b, 176),
                min_maintenance_margin_bps: rd_u64(b, 184),
                side_oi_cap_q: rd_u128(b, 160),
                max_markets_per_creator: rd_u32(b, 192),
                max_markets_total: rd_u32(b, 196),
                allowed_oracle_modes: b[3],
                collateral_decimals: b[5],
                mark_pusher: rd_key(b, 208),
                collateral_mint_count: b[4],
                collateral_mints: mints,
                creation_bond_lamports: rd_u64(b, 120),
                bond_treasury: rd_key(b, 368),
                idle_evict_slots: rd_u64(b, 128),
            },
            markets_live: rd_u32(b, 200),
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
        b[3] = self.launch.allowed_oracle_modes;
        b[4] = self.launch.collateral_mint_count;
        b[5] = self.launch.collateral_decimals;
        b[8..40].copy_from_slice(&self.admin);
        b[40..72].copy_from_slice(&self.allowlist_authority);
        b[72..104].copy_from_slice(&self.guardian);
        b[104..120].copy_from_slice(&self.market_tvl_cap_atoms.to_le_bytes());
        b[120..128].copy_from_slice(&self.launch.creation_bond_lamports.to_le_bytes());
        b[128..136].copy_from_slice(&self.launch.idle_evict_slots.to_le_bytes());
        b[136..152].copy_from_slice(&self.default_wallet_cap_atoms.to_le_bytes());
        b[152..160].copy_from_slice(&self.max_open_oracle_age_slots.to_le_bytes());
        b[160..176].copy_from_slice(&self.launch.side_oi_cap_q.to_le_bytes());
        b[176..184].copy_from_slice(&self.launch.min_initial_margin_bps.to_le_bytes());
        b[184..192].copy_from_slice(&self.launch.min_maintenance_margin_bps.to_le_bytes());
        b[192..196].copy_from_slice(&self.launch.max_markets_per_creator.to_le_bytes());
        b[196..200].copy_from_slice(&self.launch.max_markets_total.to_le_bytes());
        b[200..204].copy_from_slice(&self.markets_live.to_le_bytes());
        b[208..240].copy_from_slice(&self.launch.mark_pusher);
        let mut i = 0;
        while i < MAX_COLLATERAL_MINTS {
            b[240 + 32 * i..272 + 32 * i].copy_from_slice(&self.launch.collateral_mints[i]);
            i += 1;
        }
        b[368..400].copy_from_slice(&self.launch.bond_treasury);
    }

    /// Where a forfeited bond goes: the configured treasury, else the gate admin.
    pub fn bond_treasury(&self) -> [u8; 32] {
        if self.launch.bond_treasury == [0u8; 32] {
            self.admin
        } else {
            self.launch.bond_treasury
        }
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
    pub fn new(wallet: [u8; 32], bump: u8, allowed: bool, cap_atoms: u128) -> Self {
        Self {
            allowed,
            bump,
            wallet,
            cap_atoms,
            ..Self::default()
        }
    }

    /// `sum(slots.counted)`, or `None` on overflow.
    pub fn slot_sum(&self) -> Option<u128> {
        let mut s: u128 = 0;
        for slot in self.slots.iter() {
            s = s.checked_add(slot.counted)?;
        }
        Some(s)
    }

    /// The slot that counts `portfolio`, if any.
    pub fn slot_of(&self, portfolio: &[u8; 32]) -> Option<usize> {
        if *portfolio == [0u8; 32] {
            return None;
        }
        self.slots.iter().position(|s| s.portfolio == *portfolio)
    }

    pub fn decode_body(b: &[u8]) -> Option<Self> {
        if b.len() < ENTRY_BODY_LEN || b[0] != ENTRY_VERSION || b[1] > 1 {
            return None;
        }
        if !all_zero(&b[3..8]) || !all_zero(&b[456..ENTRY_BODY_LEN]) {
            return None;
        }
        let mut e = Self {
            allowed: b[1] == 1,
            bump: b[2],
            wallet: rd_key(b, 8),
            cap_atoms: rd_u128(b, 40),
            deposited_atoms: rd_u128(b, 56),
            slots: [EntrySlot::default(); ENTRY_SLOTS],
        };
        let mut i = 0;
        while i < ENTRY_SLOTS {
            let o = ENTRY_SLOTS_OFF + ENTRY_SLOT_LEN * i;
            e.slots[i] = EntrySlot {
                portfolio: rd_key(b, o),
                counted: rd_u128(b, o + 32),
            };
            i += 1;
        }
        if e.valid() {
            Some(e)
        } else {
            None
        }
    }

    /// A free slot is all-zero; a used slot counts > 0 for a non-zero, unique portfolio; the
    /// total equals `deposited_atoms`.
    pub fn valid(&self) -> bool {
        for (i, s) in self.slots.iter().enumerate() {
            let free = s.portfolio == [0u8; 32];
            if free != (s.counted == 0) {
                return false;
            }
            if !free && self.slots[..i].iter().any(|t| t.portfolio == s.portfolio) {
                return false;
            }
        }
        self.slot_sum() == Some(self.deposited_atoms)
    }

    pub fn encode_body(&self, b: &mut [u8]) {
        b[..ENTRY_BODY_LEN].fill(0);
        b[0] = ENTRY_VERSION;
        b[1] = self.allowed as u8;
        b[2] = self.bump;
        b[8..40].copy_from_slice(&self.wallet);
        b[40..56].copy_from_slice(&self.cap_atoms.to_le_bytes());
        b[56..72].copy_from_slice(&self.deposited_atoms.to_le_bytes());
        let mut i = 0;
        while i < ENTRY_SLOTS {
            let o = ENTRY_SLOTS_OFF + ENTRY_SLOT_LEN * i;
            b[o..o + 32].copy_from_slice(&self.slots[i].portfolio);
            b[o + 32..o + 48].copy_from_slice(&self.slots[i].counted.to_le_bytes());
            i += 1;
        }
    }
}

impl CreatorRecord {
    pub fn decode_body(b: &[u8]) -> Option<Self> {
        if b.len() < CREATOR_BODY_LEN || b[0] != CREATOR_VERSION {
            return None;
        }
        if !all_zero(&b[2..8]) || !all_zero(&b[44..CREATOR_BODY_LEN]) {
            return None;
        }
        Some(Self {
            bump: b[1],
            creator: rd_key(b, 8),
            markets: rd_u32(b, 40),
        })
    }

    pub fn encode_body(&self, b: &mut [u8]) {
        b[..CREATOR_BODY_LEN].fill(0);
        b[0] = CREATOR_VERSION;
        b[1] = self.bump;
        b[8..40].copy_from_slice(&self.creator);
        b[40..44].copy_from_slice(&self.markets.to_le_bytes());
    }
}

impl MarketRecord {
    pub fn decode_body(b: &[u8]) -> Option<Self> {
        if b.len() < MARKET_BODY_LEN || b[0] != MARKET_VERSION || b[2] > 1 {
            return None;
        }
        if !all_zero(&b[3..8]) {
            return None;
        }
        Some(Self {
            bump: b[1],
            released: b[2] == 1,
            creator: rd_key(b, 8),
            market: rd_key(b, 40),
            bond_lamports: rd_u64(b, 72),
            created_slot: rd_u64(b, 80),
            idle_evict_slots: rd_u64(b, 88),
        })
    }

    pub fn encode_body(&self, b: &mut [u8]) {
        b[..MARKET_BODY_LEN].fill(0);
        b[0] = MARKET_VERSION;
        b[1] = self.bump;
        b[2] = self.released as u8;
        b[8..40].copy_from_slice(&self.creator);
        b[40..72].copy_from_slice(&self.market);
        b[72..80].copy_from_slice(&self.bond_lamports.to_le_bytes());
        b[80..88].copy_from_slice(&self.created_slot.to_le_bytes());
        b[88..96].copy_from_slice(&self.idle_evict_slots.to_le_bytes());
    }
}

/// Round 3: what op 6 RELEASE sees of a market (read by the processor; pure here).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct ReleaseEvidence {
    /// The market account is a CloseSlab tombstone (or gone): it can never trade again.
    pub closed: bool,
    /// The market is Resolved (header mode != Live): no open, no deposit, exits only.
    pub resolved: bool,
    /// Some asset side still holds a position / OI / a pending or stale leg.
    pub positions_left: bool,
    /// ABANDONED: at resolution the market's oracle had been dead for at least its
    /// permissionless-resolve horizon (`resolved_slot - last_good_oracle_slot >=
    /// permissionless_resolve_stale_slots != 0`) — what `ResolveStalePermissionless` needs.
    pub abandoned: bool,
    /// SHORTFALL: the resolved payout is not at par (the payout ledger is halted, or its rate
    /// is below 1, or — before any claim captured the snapshot — the junior pool (the vault less
    /// every senior claim) is below the winners' positive-PnL bound).
    pub shortfall: bool,
}

/// What op 6 does with a bond.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BondTo {
    /// CLEAN close: everything the record holds (bond + rent) goes back to the creator.
    Creator,
    /// UNCLEAN close: the bond goes to the bond treasury; the record's rent to the creator.
    Treasury,
}

/// Op 6 RELEASE. `already_released` = phase A ran before.
///
/// * Phase A (free the live slot): the market is Resolved or closed — it can no longer be
///   traded or deposited into. Runs at most once per market (the record's `released` flag).
/// * Phase B (settle the bond, close the record): the market is closed, or Resolved with no
///   position left on any side (every claim settled, so the evidence is final). CLEAN =
///   Resolved, not abandoned, no shortfall, and the market account still readable. Round 4
///   (council prog832r3 finding 2): on the gated build CloseSlab is REFUSED (152) while the
///   market's bond is unsettled, so a creator can no longer forfeit a clean bond by closing
///   first; the `closed` -> Treasury branch is reachable only for a market closed by a PLAIN
///   (rolled-back) build, whose evidence is gone (see docs/beta-gate-runbook.md).
///
/// Returns `(free_slot_now, bond)`; `Err(MarketNotTerminal)` when nothing can happen yet.
pub fn release_decision(
    e: &ReleaseEvidence,
    already_released: bool,
) -> Result<(bool, Option<BondTo>), Refusal> {
    let terminal = e.closed || e.resolved;
    if !terminal {
        return Err(Refusal::MarketNotTerminal);
    }
    let free_slot = !already_released;
    let bond = if e.closed {
        Some(BondTo::Treasury)
    } else if e.positions_left {
        None
    } else if e.abandoned || e.shortfall {
        Some(BondTo::Treasury)
    } else {
        Some(BondTo::Creator)
    };
    if !free_slot && bond.is_none() {
        return Err(Refusal::MarketNotTerminal);
    }
    Ok((free_slot, bond))
}

/// Round 4: one asset's legs as the engine counts them. A market "holds a position" when ANY
/// side of ANY asset has effective open interest, a stored position, a stale account or a
/// pending obligation (the same predicate the fee rule's "traded" and RELEASE's
/// "positions left" use; pinned by unit tests and `kani_asset_legs_open_iff_any_leg`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct AssetLegs {
    pub oi_long: u128,
    pub oi_short: u128,
    pub stored_long: u64,
    pub stored_short: u64,
    pub stale_long: u64,
    pub stale_short: u64,
    pub pending_long: u64,
    pub pending_short: u64,
}

impl AssetLegs {
    pub fn open(&self) -> bool {
        self.oi_long != 0
            || self.oi_short != 0
            || self.stored_long != 0
            || self.stored_short != 0
            || self.stale_long != 0
            || self.stale_short != 0
            || self.pending_long != 0
            || self.pending_short != 0
    }
}

/// Round 4: the market header's money, for op 7 EVICT's "no user money" test.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct MarketMoney {
    /// Trader / LP capital (`c_tot`).
    pub c_tot: u128,
    /// Positive PnL owed to winners (`pnl_pos_tot`).
    pub pnl_pos_tot: u128,
    /// Live backing buckets, incl. an LP vault's never-expiring dead-share floor
    /// (`source_fresh_backing_total_num`).
    pub fresh_backing_num: u128,
    /// Backing providers' earned fees (`backing_provider_earnings_total`).
    pub provider_earnings: u128,
    /// Insurance budgeted to domains / unit holders (`insurance_domain_budget_remaining_total`).
    pub insurance_budget: u128,
    /// Insurance credit reserved for backing sources (`source_insurance_credit_reserved_total_atoms`).
    pub insurance_reserved: u128,
    /// The engine's accounted vault (`vault`).
    pub vault: u128,
    /// The market's plain insurance (`insurance`).
    pub insurance: u128,
}

impl MarketMoney {
    /// Does anyone other than the market itself hold a claim on its vault? Everything in the
    /// accounted vault beyond the market's own (unbudgeted) insurance is some user's money. Plain
    /// insurance is not: anyone may donate to it (tags 9 / 56), so it must not be able to block an
    /// eviction, and it stays in the market (resolution moves no money).
    pub fn holds_user_money(&self) -> bool {
        self.c_tot != 0
            || self.pnl_pos_tot != 0
            || self.fresh_backing_num != 0
            || self.provider_earnings != 0
            || self.insurance_budget != 0
            || self.insurance_reserved != 0
            || self.vault > self.insurance
    }
}

/// Round 4 (council prog832r3 finding 3): the SHORTFALL leg of RELEASE's clean test. Once a
/// claim captured the payout snapshot, the ledger decides (halted, or a payout rate below 1);
/// before that, the junior pool (`junior_pool`) must cover the winners' positive-PnL bound.
pub fn payout_shortfall(
    snapshot_captured: bool,
    ledger_halted: bool,
    rate_num: u128,
    rate_den: u128,
    junior: u128,
    pnl_pos_bound: u128,
) -> bool {
    if snapshot_captured {
        ledger_halted || rate_num < rate_den
    } else {
        junior < pnl_pos_bound
    }
}

/// Round 4: what op 7 EVICT sees of a market.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct EvictEvidence {
    /// The market reads as a market and is LIVE (mode 0): tradable, depositable.
    pub live: bool,
    /// Some asset side holds a position / OI / a stale or pending leg (`AssetLegs::open`).
    pub positions_left: bool,
    /// Some user holds money in it (`MarketMoney::holds_user_money`).
    pub user_money: bool,
}

/// Round 4 (council prog832r3 finding 1, orchestrator call): op 7 EVICT. An idle user market —
/// LIVE, no position, no user money, at least `idle_evict_slots` (its birth horizon) old — may
/// be evicted by ANYONE: it is resolved, its live slot is given back and its bond is forfeited
/// (the caller then settles `bond_split(.., BondTo::Treasury)`). A market with any position or
/// any user money is never evictable, so eviction never touches anyone's funds; a market that
/// is no longer live goes through op 6 RELEASE instead.
pub fn evict_decision(
    e: &EvictEvidence,
    released: bool,
    created_slot: u64,
    idle_evict_slots: u64,
    now_slot: u64,
) -> Result<(), Refusal> {
    // `checked_add`: a horizon that would end past the last slot never elapses (Kani found that a
    // saturating add let `now = u64::MAX` evict a market born at `u64::MAX - 1`).
    let due = match created_slot.checked_add(idle_evict_slots) {
        Some(due) => due,
        None => return Err(Refusal::NotEvictable),
    };
    if !e.live || released || e.positions_left || e.user_money || idle_evict_slots == 0 || now_slot < due {
        return Err(Refusal::NotEvictable);
    }
    Ok(())
}

/// The gate / creator LIVE counts after a release (saturating: a count never underflows).
pub fn release_counts(gate_live: u32, creator_live: u32) -> (u32, u32) {
    (gate_live.saturating_sub(1), creator_live.saturating_sub(1))
}

/// Lamport split of a settled record holding `total` lamports for a bond of `bond`:
/// `(to_creator, to_treasury)`, always summing to `total` (nothing is created or burned).
pub fn bond_split(total: u64, bond: u64, to: BondTo) -> (u64, u64) {
    match to {
        BondTo::Creator => (total, 0),
        BondTo::Treasury => {
            let b = core::cmp::min(bond, total);
            (total - b, b)
        }
    }
}

/// The junior pool of a resolved market, as the engine's `kernel_residual` computes it: the
/// vault less every senior claim (capital, insurance, backing-provider earnings, fresh
/// backing principal), saturating.
pub fn junior_pool(
    vault: u128,
    c_tot: u128,
    insurance: u128,
    provider_earnings: u128,
    fresh_backing_atoms: u128,
) -> u128 {
    vault.saturating_sub(
        c_tot
            .saturating_add(insurance)
            .saturating_add(provider_earnings)
            .saturating_add(fresh_backing_atoms),
    )
}

/// Round 3 fee rule (150): once a market has TRADED, a trade-path fee may only be lowered (or
/// kept); before the first trade any value the handler itself accepts is allowed.
pub fn fee_change_ok(current: u128, new: u128, traded: bool) -> bool {
    new <= current || !traded
}

/// Sync slot `i` DOWN to `capital` (the portfolio's current on-chain capital; 0 for a closed or
/// unreadable portfolio): `counted = min(counted, capital)`; a slot that reaches 0 is freed.
/// Never raises a counter. Returns what was released.
pub fn sync_slot(entry: &mut AllowEntry, i: usize, capital: u128) -> u128 {
    let s = entry.slots[i];
    let keep = core::cmp::min(s.counted, capital);
    let released = s.counted - keep;
    entry.slots[i].counted = keep;
    if keep == 0 {
        entry.slots[i].portfolio = [0u8; 32];
    }
    // deposited == sum(slots) >= s.counted >= released: no underflow on a valid entry.
    entry.deposited_atoms = entry.deposited_atoms.saturating_sub(released);
    released
}

/// Admission of a trader Deposit of `amount` into `portfolio`, whose capital BEFORE the deposit
/// is `capital_before`. Syncs that portfolio's slot first (so money that already left cannot
/// hold the cap), then counts the deposit. Order: allowlist (141), wallet cap / free slot (142).
/// `positioned` = the portfolio holds a position: a MARGIN TOP-UP. Round 4 (council prog832r3
/// LOW, orchestrator call "never refuse a margin top-up of a positioned account"): a margin
/// top-up is NEVER refused by the gate — not for a delisted wallet (`allowed = 0`), not by the
/// wallet cap (142), not when every slot is in use. It is still COUNTED when it can be (a slot
/// exists or is free), so the wallet's later deposits into flat portfolios see it. Returns the
/// entry.
pub fn admit_deposit(
    gate: &BetaGate,
    entry: Option<&AllowEntry>,
    portfolio: &[u8; 32],
    capital_before: u128,
    amount: u128,
    positioned: bool,
) -> Result<AllowEntry, Refusal> {
    let mut e = match entry {
        Some(e) if e.allowed || positioned => *e,
        _ => return Err(Refusal::NotAllowlisted),
    };
    if *portfolio == [0u8; 32] {
        return Err(Refusal::GateInvalid);
    }
    let i = match e.slot_of(portfolio) {
        Some(i) => {
            sync_slot(&mut e, i, capital_before);
            i
        }
        None => match e.slots.iter().position(|s| s.portfolio == [0u8; 32]) {
            Some(i) => i,
            None if positioned => return Ok(e),
            None => return Err(Refusal::WalletDepositCap),
        },
    };
    let wallet_after = match e.deposited_atoms.checked_add(amount) {
        Some(w) => w,
        None if positioned => return Ok(e),
        None => return Err(Refusal::WalletDepositCap),
    };
    if wallet_after > gate.wallet_cap(&e) && !positioned {
        return Err(Refusal::WalletDepositCap);
    }
    if amount != 0 {
        e.slots[i].portfolio = *portfolio;
        e.slots[i].counted += amount; // <= wallet_after: no overflow
        e.deposited_atoms = wallet_after;
    }
    Ok(e)
}

/// The per-market TVL cap, checked AFTER a money-in: the vault may hold at most
/// `market_tvl_cap_atoms`. `exempt` = a margin top-up into a positioned portfolio.
pub fn admit_market_tvl(gate: &BetaGate, vault_after: u128, exempt: bool) -> Result<(), Refusal> {
    if exempt || vault_after <= gate.market_tvl_cap_atoms {
        Ok(())
    } else {
        Err(Refusal::MarketTvlCap)
    }
}

/// The InitMarket parameters the launch rules judge. `max_front_bps` is the insurance-fronting
/// cap (prog#820's InitMarket trailer); a tree whose InitMarket wire cannot carry it passes 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct LaunchParams {
    pub initial_margin_bps: u64,
    pub maintenance_margin_bps: u64,
    pub max_front_bps: u16,
    pub collateral_mint: [u8; 32],
    pub collateral_decimals: u8,
    /// Round 4: the market's `max_trading_fee_bps` (at most `BUILD_MAX_TRADING_FEE_BPS`).
    pub max_trading_fee_bps: u64,
}

/// The launch rules of every InitMarket form (147).
pub fn check_launch(gate: &BetaGate, p: &LaunchParams) -> Result<(), Refusal> {
    let r = &gate.launch;
    if p.max_front_bps != 0
        || p.initial_margin_bps < r.eff_min_initial_margin_bps()
        || p.maintenance_margin_bps < r.eff_min_maintenance_margin_bps()
        || !r.mint_allowed(&p.collateral_mint)
        || p.collateral_decimals != r.collateral_decimals
        || p.max_trading_fee_bps > BUILD_MAX_TRADING_FEE_BPS
    {
        return Err(Refusal::LaunchRule);
    }
    Ok(())
}

/// The creator / deployment market counts after one more launch, or 148.
pub fn admit_creation(gate: &BetaGate, creator_markets: u32) -> Result<(u32, u32), Refusal> {
    let r = &gate.launch;
    if creator_markets >= r.eff_max_markets_per_creator()
        || gate.markets_live >= r.eff_max_markets_total()
    {
        return Err(Refusal::MarketLimit);
    }
    Ok((gate.markets_live + 1, creator_markets + 1))
}

/// Admission of an OPENING fill for one side (before the oracle / OI / staleness checks).
/// Order: reduce-only (144), allowlist (141).
pub fn admit_open(gate: &BetaGate, entry: Option<&AllowEntry>) -> Result<(), Refusal> {
    if gate.reduce_only() {
        return Err(Refusal::ReduceOnly);
    }
    match entry {
        Some(e) if e.allowed => Ok(()),
        _ => Err(Refusal::NotAllowlisted),
    }
}

/// The oracle rule of an opened asset (147): the mode is allowed, and a pushed mark is pushed
/// by the gate's `mark_pusher`.
pub fn oracle_ok(gate: &BetaGate, mode: u8, oracle_authority: &[u8; 32]) -> Result<(), Refusal> {
    if mode > 7 || gate.launch.eff_oracle_modes() & (1u8 << mode) == 0 {
        return Err(Refusal::LaunchRule);
    }
    if (mode == ORACLE_MODE_AUTH_MARK || mode == ORACLE_MODE_EWMA_MARK)
        && (gate.launch.mark_pusher == [0u8; 32] || *oracle_authority != gate.launch.mark_pusher)
    {
        return Err(Refusal::LaunchRule);
    }
    Ok(())
}

/// One side's open interest after an opening fill (149): growth only — a side already above
/// the cap may shrink, never grow.
pub fn oi_growth_ok(before: u128, after: u128, cap: u128) -> bool {
    after <= before || after <= cap
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules() -> LaunchRules {
        let mut mints = [[0u8; 32]; MAX_COLLATERAL_MINTS];
        mints[0] = [7; 32];
        LaunchRules {
            collateral_decimals: 6,
            mark_pusher: [5; 32],
            collateral_mint_count: 1,
            collateral_mints: mints,
            ..LaunchRules::default()
        }
    }

    fn gate() -> BetaGate {
        BetaGate {
            flags: 0,
            bump: 254,
            admin: [1; 32],
            allowlist_authority: [2; 32],
            guardian: [3; 32],
            market_tvl_cap_atoms: 1_000,
            default_wallet_cap_atoms: 100,
            max_open_oracle_age_slots: 0,
            launch: rules(),
            markets_live: 0,
        }
    }

    fn entry(allowed: bool) -> AllowEntry {
        AllowEntry::new([9; 32], 253, allowed, 0)
    }

    const P1: [u8; 32] = [11; 32];
    const P2: [u8; 32] = [12; 32];

    #[test]
    fn gate_roundtrip_and_strict_decode() {
        let mut g = gate();
        g.flags = FLAG_REDUCE_ONLY;
        g.max_open_oracle_age_slots = 75;
        g.markets_live = 4;
        g.launch.side_oi_cap_q = 77;
        g.launch.min_initial_margin_bps = 2_000;
        g.launch.min_maintenance_margin_bps = 900;
        g.launch.max_markets_per_creator = 2;
        g.launch.max_markets_total = 9;
        g.launch.allowed_oracle_modes = 1 << ORACLE_MODE_HYBRID;
        g.launch.creation_bond_lamports = 2 * BUILD_MIN_CREATION_BOND_LAMPORTS;
        g.launch.bond_treasury = [4; 32];
        g.launch.idle_evict_slots = BUILD_MIN_IDLE_EVICT_SLOTS;
        let mut b = [0u8; GATE_BODY_LEN];
        g.encode_body(&mut b);
        assert_eq!(BetaGate::decode_body(&b), Some(g));
        let mut bad = b;
        bad[128..136].copy_from_slice(&(BUILD_IDLE_EVICT_SLOTS + 1).to_le_bytes());
        assert_eq!(BetaGate::decode_body(&bad), None, "an idle horizon above the build horizon");
        for (idx, what) in [
            (6usize, "reserved 6"),
            (7, "reserved 7"),
            (205, "reserved 205"),
            (405, "tail reserved"),
            (300, "unused mint slot"),
        ] {
            let mut bad = b;
            bad[idx] = 1;
            assert_eq!(BetaGate::decode_body(&bad), None, "{what}");
        }
        let mut bad = b;
        bad[120..128].copy_from_slice(&1u64.to_le_bytes());
        assert_eq!(BetaGate::decode_body(&bad), None, "a bond below the build minimum");
        let mut bad = b;
        bad[0] = 2;
        assert_eq!(BetaGate::decode_body(&bad), None, "version 2 layout");
        let mut bad = b;
        bad[1] = 0x80;
        assert_eq!(BetaGate::decode_body(&bad), None, "unknown flag");
        let mut bad = b;
        bad[3] = 1 << ORACLE_MODE_MANUAL;
        assert_eq!(BetaGate::decode_body(&bad), None, "Manual can never be allowed");
        let mut bad = b;
        bad[4] = 5;
        assert_eq!(BetaGate::decode_body(&bad), None, "mint count above 4");
        let mut bad = b;
        bad[4] = 2;
        assert_eq!(BetaGate::decode_body(&bad), None, "count 2 with a zero second mint");
        let mut bad = b;
        bad[8..40].fill(0);
        assert_eq!(BetaGate::decode_body(&bad), None, "no admin");
        assert_eq!(BetaGate::decode_body(&[0u8; GATE_BODY_LEN]), None, "zeroed");
        assert_eq!(BetaGate::decode_body(&b[..GATE_BODY_LEN - 1]), None, "short");
    }

    #[test]
    fn launch_rules_codec_and_validity() {
        let mut r = rules();
        r.collateral_mint_count = 2;
        r.collateral_mints[1] = [8; 32];
        let mut out = alloc::vec::Vec::new();
        r.encode(&mut out);
        r.creation_bond_lamports = BUILD_MAX_CREATION_BOND_LAMPORTS;
        r.bond_treasury = [3; 32];
        r.idle_evict_slots = BUILD_MIN_IDLE_EVICT_SLOTS;
        let mut out = alloc::vec::Vec::new();
        r.encode(&mut out);
        assert_eq!(out.len(), LAUNCH_FIXED_LEN + 64);
        assert_eq!(LaunchRules::decode(&out), Some((r, out.len())));
        assert_eq!(LaunchRules::decode(&out[..out.len() - 1]), None, "short");
        let mut dup = r;
        dup.collateral_mints[1] = [7; 32];
        assert!(!dup.valid(), "duplicate mint");
        // Round 3: the bond is 0 (default 1 SOL) or within the build range; never off.
        let mut b = rules();
        assert_eq!(b.eff_creation_bond_lamports(), BUILD_DEFAULT_CREATION_BOND_LAMPORTS);
        assert_eq!(BUILD_DEFAULT_CREATION_BOND_LAMPORTS, 1_000_000_000, "devnet default 1 SOL");
        b.creation_bond_lamports = BUILD_MIN_CREATION_BOND_LAMPORTS - 1;
        assert!(!b.valid(), "below the minimum");
        b.creation_bond_lamports = BUILD_MAX_CREATION_BOND_LAMPORTS + 1;
        assert!(!b.valid(), "above the ceiling");
        b.creation_bond_lamports = BUILD_MIN_CREATION_BOND_LAMPORTS;
        assert!(b.valid());
        assert_eq!(b.eff_creation_bond_lamports(), BUILD_MIN_CREATION_BOND_LAMPORTS);
        let mut five = out.clone();
        five[LAUNCH_FIXED_LEN - 1] = 5;
        assert_eq!(LaunchRules::decode(&five), None, "count above 4");
    }

    #[test]
    fn entry_roundtrip_and_strict_decode() {
        let mut e = AllowEntry::new([4; 32], 7, true, 55);
        e.slots[3] = EntrySlot { portfolio: P1, counted: 30 };
        e.slots[5] = EntrySlot { portfolio: P2, counted: 14 };
        e.deposited_atoms = 44;
        let mut b = [0u8; ENTRY_BODY_LEN];
        e.encode_body(&mut b);
        assert_eq!(AllowEntry::decode_body(&b), Some(e));
        let mut bad = b;
        bad[1] = 2;
        assert_eq!(AllowEntry::decode_body(&bad), None, "allowed > 1");
        // M4 (council prog832 mutant): EVERY reserved byte is checked, 3..8 included.
        for idx in [3usize, 4, 5, 6, 7, 460] {
            let mut bad = b;
            bad[idx] = 1;
            assert_eq!(AllowEntry::decode_body(&bad), None, "reserved byte {idx}");
        }
        let mut bad = b;
        bad[56] ^= 1;
        assert_eq!(AllowEntry::decode_body(&bad), None, "deposited != sum(slots)");
        let mut bad = e;
        bad.slots[5].portfolio = P1;
        let mut bb = [0u8; ENTRY_BODY_LEN];
        bad.encode_body(&mut bb);
        assert_eq!(AllowEntry::decode_body(&bb), None, "duplicate portfolio");
        let mut bad = e;
        bad.slots[0].counted = 1;
        bad.deposited_atoms = 45;
        bad.encode_body(&mut bb);
        assert_eq!(AllowEntry::decode_body(&bb), None, "counted on a free slot");
    }

    #[test]
    fn creator_record_roundtrip_and_strict_decode() {
        let c = CreatorRecord { bump: 9, creator: [6; 32], markets: 2 };
        let mut b = [0u8; CREATOR_BODY_LEN];
        c.encode_body(&mut b);
        assert_eq!(CreatorRecord::decode_body(&b), Some(c));
        for idx in [2usize, 7, 44, 47] {
            let mut bad = b;
            bad[idx] = 1;
            assert_eq!(CreatorRecord::decode_body(&bad), None, "reserved {idx}");
        }
        let mut bad = b;
        bad[0] = 1;
        assert_eq!(CreatorRecord::decode_body(&bad), None, "version 1 (all-time count)");
    }

    #[test]
    fn deposit_admission_order_slots_and_exact_boundaries() {
        let g = gate();
        assert_eq!(admit_deposit(&g, None, &P1, 0, 1, false), Err(Refusal::NotAllowlisted));
        assert_eq!(
            admit_deposit(&g, Some(&entry(false)), &P1, 0, 1, false),
            Err(Refusal::NotAllowlisted)
        );
        let e = admit_deposit(&g, Some(&entry(true)), &P1, 0, 100, false).expect("cap exactly");
        assert_eq!((e.deposited_atoms, e.slots[0]), (100, EntrySlot { portfolio: P1, counted: 100 }));
        assert_eq!(
            admit_deposit(&g, Some(&entry(true)), &P1, 0, 101, false),
            Err(Refusal::WalletDepositCap),
            "one atom over the wallet cap"
        );
        // The same portfolio, still holding its 100: a further atom is over the cap.
        assert_eq!(admit_deposit(&g, Some(&e), &P1, 100, 1, false), Err(Refusal::WalletDepositCap));
        // The money LEFT the portfolio (withdrawn without the gate suffix, or lost): the deposit
        // syncs the slot down to the capital first, so the cap is free again.
        let e2 = admit_deposit(&g, Some(&e), &P1, 0, 100, false).expect("synced, then counted");
        assert_eq!(e2.deposited_atoms, 100);
        // A second portfolio takes a second slot.
        let e3 = admit_deposit(&g, Some(&admit_deposit(&g, Some(&entry(true)), &P1, 0, 60, false).unwrap()), &P2, 0, 40, false)
            .expect("second slot");
        assert_eq!((e3.deposited_atoms, e3.slots[1].portfolio), (100, P2));
        // All slots busy: a new portfolio is refused (142).
        let mut full = entry(true);
        full.cap_atoms = 10_000;
        for i in 0..ENTRY_SLOTS {
            full.slots[i] = EntrySlot { portfolio: [100 + i as u8; 32], counted: 1 };
        }
        full.deposited_atoms = ENTRY_SLOTS as u128;
        assert_eq!(admit_deposit(&g, Some(&full), &P1, 0, 1, false), Err(Refusal::WalletDepositCap));
        let mut huge = entry(true);
        huge.cap_atoms = u128::MAX;
        huge.slots[0] = EntrySlot { portfolio: P2, counted: u128::MAX };
        huge.deposited_atoms = u128::MAX;
        assert_eq!(admit_deposit(&g, Some(&huge), &P1, 0, 1, false), Err(Refusal::WalletDepositCap));
        // A delisted wallet (allowed = 0) may still top up a POSITIONED portfolio (margin
        // defence), counted; a flat one is refused; no entry at all is refused here (the
        // processor admits a positioned top-up with no entry before calling this).
        let delisted = entry(false);
        assert_eq!(
            admit_deposit(&g, Some(&delisted), &P1, 0, 10, true).map(|e| e.deposited_atoms),
            Ok(10)
        );
        assert_eq!(admit_deposit(&g, None, &P1, 0, 1, true), Err(Refusal::NotAllowlisted));
        // Round 4 (council prog832r3 LOW): a margin top-up is NEVER refused by the wallet cap,
        // by full slots or by counter overflow — it is counted when it can be.
        assert_eq!(
            admit_deposit(&g, Some(&delisted), &P1, 0, 101, true).map(|e| e.deposited_atoms),
            Ok(101),
            "positioned top-up past the wallet cap: admitted and counted"
        );
        let over = admit_deposit(&g, Some(&e), &P1, 100, 1, true).expect("cap full, positioned");
        assert_eq!(over.deposited_atoms, 101);
        assert_eq!(
            admit_deposit(&g, Some(&over), &P2, 0, 1, false),
            Err(Refusal::WalletDepositCap),
            "the counted top-up still holds the cap for a FLAT portfolio"
        );
        assert_eq!(admit_deposit(&g, Some(&full), &P1, 0, 1, true), Ok(full), "no slot: admitted, uncounted");
        assert_eq!(admit_deposit(&g, Some(&huge), &P1, 0, 1, true), Ok(huge), "overflow: admitted, uncounted");
        assert_eq!(admit_deposit(&g, Some(&huge), &P2, u128::MAX, 1, true), Ok(huge));
    }

    #[test]
    fn sync_only_lowers_and_frees() {
        let mut e = entry(true);
        e.slots[2] = EntrySlot { portfolio: P1, counted: 80 };
        e.slots[4] = EntrySlot { portfolio: P2, counted: 20 };
        e.deposited_atoms = 100;
        assert_eq!(sync_slot(&mut e, 2, 500), 0, "capital above counted: unchanged");
        assert_eq!(e.deposited_atoms, 100);
        assert_eq!(sync_slot(&mut e, 2, 30), 50);
        assert_eq!((e.deposited_atoms, e.slots[2].counted), (50, 30));
        assert_eq!(sync_slot(&mut e, 2, 0), 30);
        assert_eq!(e.slots[2], EntrySlot::default(), "freed");
        assert_eq!(e.deposited_atoms, 20);
        assert!(e.valid());
    }

    #[test]
    fn market_tvl_cap_and_exemption() {
        let g = gate();
        assert_eq!(admit_market_tvl(&g, 1_000, false), Ok(()));
        assert_eq!(admit_market_tvl(&g, 1_001, false), Err(Refusal::MarketTvlCap));
        assert_eq!(admit_market_tvl(&g, 1_001, true), Ok(()), "positioned top-up");
    }

    #[test]
    fn launch_rules_refuse_each_out_of_bound_parameter() {
        let g = gate();
        let ok = LaunchParams {
            initial_margin_bps: 1_000,
            maintenance_margin_bps: 500,
            max_front_bps: 0,
            collateral_mint: [7; 32],
            collateral_decimals: 6,
            max_trading_fee_bps: 100,
        };
        assert_eq!(check_launch(&g, &ok), Ok(()));
        let cases = [
            (LaunchParams { max_front_bps: 1, ..ok }, "fronting on"),
            (LaunchParams { initial_margin_bps: 999, ..ok }, "leverage above 10x"),
            (LaunchParams { maintenance_margin_bps: 499, ..ok }, "MM below 5%"),
            (LaunchParams { collateral_mint: [8; 32], ..ok }, "mint not allowed"),
            (LaunchParams { collateral_decimals: 9, ..ok }, "decimals differ"),
            (LaunchParams { max_trading_fee_bps: BUILD_MAX_TRADING_FEE_BPS + 1, ..ok }, "fee ceiling"),
        ];
        for (p, what) in cases {
            assert_eq!(check_launch(&g, &p), Err(Refusal::LaunchRule), "{what}");
        }
        // The admin can tighten, never loosen.
        let mut t = g;
        t.launch.min_initial_margin_bps = 2_000;
        assert_eq!(check_launch(&t, &ok), Err(Refusal::LaunchRule), "tightened IM");
        t.launch.min_initial_margin_bps = 10;
        assert_eq!(check_launch(&t, &ok), Ok(()), "a looser stored value reads as the build bound");
        assert_eq!(
            check_launch(&t, &LaunchParams { initial_margin_bps: 999, ..ok }),
            Err(Refusal::LaunchRule)
        );
        let mut none = g;
        none.launch.collateral_mint_count = 0;
        none.launch.collateral_mints = [[0u8; 32]; MAX_COLLATERAL_MINTS];
        assert_eq!(check_launch(&none, &ok), Err(Refusal::LaunchRule), "no mint configured");
    }

    #[test]
    fn creation_limits() {
        let mut g = gate();
        assert_eq!(admit_creation(&g, 0), Ok((1, 1)));
        assert_eq!(admit_creation(&g, BUILD_MAX_MARKETS_PER_CREATOR - 1), Ok((1, 3)));
        assert_eq!(admit_creation(&g, BUILD_MAX_MARKETS_PER_CREATOR), Err(Refusal::MarketLimit));
        g.launch.max_markets_per_creator = 1;
        assert_eq!(admit_creation(&g, 1), Err(Refusal::MarketLimit), "tightened");
        g.launch.max_markets_per_creator = 99;
        assert_eq!(admit_creation(&g, 3), Err(Refusal::MarketLimit), "cannot loosen");
        g.markets_live = BUILD_MAX_MARKETS_TOTAL;
        assert_eq!(admit_creation(&g, 0), Err(Refusal::MarketLimit), "deployment total");
    }

    #[test]
    fn open_admission_oracle_and_oi() {
        let mut g = gate();
        let e = entry(true);
        assert_eq!(admit_open(&g, Some(&e)), Ok(()));
        assert_eq!(admit_open(&g, None), Err(Refusal::NotAllowlisted));
        assert_eq!(admit_open(&g, Some(&entry(false))), Err(Refusal::NotAllowlisted));
        g.flags = FLAG_REDUCE_ONLY;
        assert_eq!(admit_open(&g, Some(&e)), Err(Refusal::ReduceOnly));
        assert_eq!(admit_open(&g, None), Err(Refusal::ReduceOnly), "reduce-only first");
        let g = gate();
        assert_eq!(oracle_ok(&g, ORACLE_MODE_MANUAL, &[0; 32]), Err(Refusal::LaunchRule));
        assert_eq!(oracle_ok(&g, ORACLE_MODE_HYBRID, &[0; 32]), Ok(()));
        assert_eq!(oracle_ok(&g, ORACLE_MODE_AUTH_MARK, &[5; 32]), Ok(()), "keeper pushes");
        assert_eq!(oracle_ok(&g, ORACLE_MODE_AUTH_MARK, &[6; 32]), Err(Refusal::LaunchRule), "creator pushes");
        assert_eq!(oracle_ok(&g, ORACLE_MODE_EWMA_MARK, &[6; 32]), Err(Refusal::LaunchRule));
        assert_eq!(oracle_ok(&g, 9, &[5; 32]), Err(Refusal::LaunchRule));
        let mut h = g;
        h.launch.allowed_oracle_modes = 1 << ORACLE_MODE_HYBRID;
        assert_eq!(oracle_ok(&h, ORACLE_MODE_AUTH_MARK, &[5; 32]), Err(Refusal::LaunchRule), "tightened");
        h.launch.mark_pusher = [0; 32];
        h.launch.allowed_oracle_modes = 0;
        assert_eq!(oracle_ok(&h, ORACLE_MODE_AUTH_MARK, &[0; 32]), Err(Refusal::LaunchRule), "no pusher set");
        assert_eq!(gate().launch.eff_side_oi_cap_q(), BUILD_MAX_SIDE_OI_CAP_Q);
        assert!(oi_growth_ok(10, 10, 5), "unchanged above the cap");
        assert!(oi_growth_ok(10, 7, 5), "shrinks above the cap");
        assert!(oi_growth_ok(0, 5, 5), "cap exactly");
        assert!(!oi_growth_ok(0, 6, 5), "one over");
        // Council prog832r2 mutant MP1 (`|| before > cap`): a side ALREADY above the cap may
        // not grow further.
        assert!(!oi_growth_ok(10, 11, 5), "above the cap and growing");
        assert!(!oi_growth_ok(6, 7, 5), "just above the cap, one more");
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

    #[test]
    fn market_record_roundtrip_and_strict_decode() {
        let m = MarketRecord {
            bump: 7,
            released: true,
            creator: [1; 32],
            market: [2; 32],
            bond_lamports: BUILD_DEFAULT_CREATION_BOND_LAMPORTS,
            created_slot: 123_456,
            idle_evict_slots: BUILD_IDLE_EVICT_SLOTS,
        };
        let mut b = [0u8; MARKET_BODY_LEN];
        m.encode_body(&mut b);
        assert_eq!(MarketRecord::decode_body(&b), Some(m));
        let mut v1 = b;
        v1[0] = 1;
        assert_eq!(MarketRecord::decode_body(&v1), None, "round-3 version 1 record");
        for idx in [3usize, 7] {
            let mut bad = b;
            bad[idx] = 1;
            assert_eq!(MarketRecord::decode_body(&bad), None, "reserved {idx}");
        }
        let mut bad = b;
        bad[2] = 2;
        assert_eq!(MarketRecord::decode_body(&bad), None, "released > 1");
        assert_eq!(MarketRecord::decode_body(&[0u8; MARKET_BODY_LEN]), None, "zeroed (settled)");
    }

    #[test]
    fn release_frees_the_slot_once_and_settles_the_bond_once() {
        let live = ReleaseEvidence::default();
        assert_eq!(release_decision(&live, false), Err(Refusal::MarketNotTerminal), "live market");
        let resolved_busy = ReleaseEvidence { resolved: true, positions_left: true, ..live };
        assert_eq!(release_decision(&resolved_busy, false), Ok((true, None)), "slot now, bond later");
        assert_eq!(
            release_decision(&resolved_busy, true),
            Err(Refusal::MarketNotTerminal),
            "nothing left to do until the positions are settled"
        );
        let clean = ReleaseEvidence { resolved: true, ..live };
        assert_eq!(release_decision(&clean, false), Ok((true, Some(BondTo::Creator))));
        assert_eq!(release_decision(&clean, true), Ok((false, Some(BondTo::Creator))), "phase B only");
        for (e, what) in [
            (ReleaseEvidence { abandoned: true, ..clean }, "abandoned"),
            (ReleaseEvidence { shortfall: true, ..clean }, "shortfall"),
            (ReleaseEvidence { closed: true, ..live }, "closed before settling"),
            (ReleaseEvidence { closed: true, positions_left: true, ..live }, "closed (evidence gone)"),
        ] {
            assert_eq!(release_decision(&e, false), Ok((true, Some(BondTo::Treasury))), "{what}");
        }
        assert_eq!(release_counts(5, 2), (4, 1));
        assert_eq!(release_counts(0, 0), (0, 0), "never underflows");
        assert_eq!(bond_split(1_002_000, 1_000_000, BondTo::Creator), (1_002_000, 0));
        assert_eq!(bond_split(1_002_000, 1_000_000, BondTo::Treasury), (2_000, 1_000_000));
        assert_eq!(bond_split(500, 1_000_000, BondTo::Treasury), (0, 500), "never more than held");
    }

    #[test]
    fn asset_legs_every_leg_counts() {
        assert!(!AssetLegs::default().open());
        let legs: [fn(&mut AssetLegs); 8] = [
            |l| l.oi_long = 1,
            |l| l.oi_short = 1,
            |l| l.stored_long = 1,
            |l| l.stored_short = 1,
            |l| l.stale_long = 1,
            |l| l.stale_short = 1,
            |l| l.pending_long = 1,
            |l| l.pending_short = 1,
        ];
        for (i, set) in legs.iter().enumerate() {
            let mut l = AssetLegs::default();
            set(&mut l);
            assert!(l.open(), "leg {i} alone holds a position");
        }
    }

    #[test]
    fn user_money_is_every_claim_but_plain_insurance() {
        assert!(!MarketMoney::default().holds_user_money(), "empty");
        let ins_only = MarketMoney { vault: 7, insurance: 7, ..MarketMoney::default() };
        assert!(!ins_only.holds_user_money(), "a donated insurance top-up is nobody's claim");
        let fields: [fn(&mut MarketMoney); 7] = [
            |m| m.c_tot = 1,
            |m| m.pnl_pos_tot = 1,
            |m| m.fresh_backing_num = 1,
            |m| m.provider_earnings = 1,
            |m| m.insurance_budget = 1,
            |m| m.insurance_reserved = 1,
            |m| m.vault = 8,
        ];
        for (i, set) in fields.iter().enumerate() {
            let mut m = ins_only;
            set(&mut m);
            assert!(m.holds_user_money(), "field {i} is user money");
        }
    }

    #[test]
    fn payout_shortfall_both_regimes() {
        // Snapshot captured: the ledger decides.
        assert!(!payout_shortfall(true, false, 1, 1, 0, 100), "rate 1, junior ignored");
        assert!(payout_shortfall(true, true, 1, 1, 0, 0), "halted");
        assert!(payout_shortfall(true, false, 9, 10, 1_000, 0), "rate < 1");
        // Before the snapshot: the junior pool must cover the positive-PnL bound.
        assert!(!payout_shortfall(false, true, 0, 1, 100, 100), "junior covers exactly");
        assert!(payout_shortfall(false, false, 1, 1, 99, 100), "one atom short");
    }

    #[test]
    fn evict_only_idle_empty_live_markets() {
        let idle = EvictEvidence { live: true, ..EvictEvidence::default() };
        let h = BUILD_IDLE_EVICT_SLOTS;
        assert_eq!(evict_decision(&idle, false, 1_000, h, 1_000 + h), Ok(()), "horizon exactly");
        assert_eq!(evict_decision(&idle, false, 1_000, h, 999 + h), Err(Refusal::NotEvictable), "one slot early");
        for (e, rel, what) in [
            (EvictEvidence { live: false, ..idle }, false, "resolved / not a market"),
            (EvictEvidence { positions_left: true, ..idle }, false, "a position"),
            (EvictEvidence { user_money: true, ..idle }, false, "user money"),
            (idle, true, "already released"),
        ] {
            assert_eq!(evict_decision(&e, rel, 0, h, u64::MAX), Err(Refusal::NotEvictable), "{what}");
        }
        assert_eq!(evict_decision(&idle, false, 0, 0, u64::MAX), Err(Refusal::NotEvictable), "no horizon");
        assert_eq!(evict_decision(&idle, false, u64::MAX - 1, h, u64::MAX - 1), Err(Refusal::NotEvictable), "overflow");
        // Kani counterexample (round 4): born at MAX - 1, horizon h, now = MAX — never due.
        assert_eq!(evict_decision(&idle, false, u64::MAX - 1, h, u64::MAX), Err(Refusal::NotEvictable), "no saturation");
    }

    #[test]
    fn idle_horizon_and_fee_ceiling_bounds() {
        let mut r = rules();
        assert_eq!(r.eff_idle_evict_slots(), BUILD_IDLE_EVICT_SLOTS);
        r.idle_evict_slots = BUILD_MIN_IDLE_EVICT_SLOTS;
        assert!(r.valid());
        assert_eq!(r.eff_idle_evict_slots(), BUILD_MIN_IDLE_EVICT_SLOTS, "admin shortens");
        r.idle_evict_slots = BUILD_MIN_IDLE_EVICT_SLOTS - 1;
        assert!(!r.valid(), "below the build floor");
        r.idle_evict_slots = BUILD_IDLE_EVICT_SLOTS + 1;
        assert!(!r.valid(), "cannot lengthen past the build horizon");
        let g = gate();
        let ok = LaunchParams {
            initial_margin_bps: 1_000,
            maintenance_margin_bps: 500,
            max_front_bps: 0,
            collateral_mint: [7; 32],
            collateral_decimals: 6,
            max_trading_fee_bps: BUILD_MAX_TRADING_FEE_BPS,
        };
        assert_eq!(check_launch(&g, &ok), Ok(()), "fee ceiling exactly");
        let over = LaunchParams { max_trading_fee_bps: BUILD_MAX_TRADING_FEE_BPS + 1, ..ok };
        assert_eq!(check_launch(&g, &over), Err(Refusal::LaunchRule), "fee ceiling + 1");
    }

    #[test]
    fn junior_pool_matches_the_engine_kernel_shape() {
        assert_eq!(junior_pool(100, 30, 20, 5, 5), 40);
        assert_eq!(junior_pool(100, 90, 20, 0, 0), 0, "saturates");
        assert_eq!(junior_pool(100, u128::MAX, 1, 0, 0), 0, "overflowing seniors cover the vault");
    }

    #[test]
    fn fees_only_go_down_once_traded() {
        assert!(fee_change_ok(10, 20, false), "raise before the first trade");
        assert!(fee_change_ok(10, 5, true), "lower after trading");
        assert!(fee_change_ok(10, 10, true), "unchanged");
        assert!(!fee_change_ok(10, 11, true), "raise after trading");
    }

    #[test]
    fn creation_counts_are_live_counts() {
        let mut g = gate();
        g.markets_live = BUILD_MAX_MARKETS_TOTAL;
        assert_eq!(admit_creation(&g, 0), Err(Refusal::MarketLimit), "full");
        let (live, _) = release_counts(g.markets_live, 1);
        g.markets_live = live;
        assert_eq!(admit_creation(&g, 0), Ok((BUILD_MAX_MARKETS_TOTAL, 1)), "a release frees a slot");
        assert_eq!(admit_creation(&g, BUILD_MAX_MARKETS_PER_CREATOR), Err(Refusal::MarketLimit));
        let (_, mine) = release_counts(0, BUILD_MAX_MARKETS_PER_CREATOR);
        assert_eq!(admit_creation(&g, mine).map(|r| r.1), Ok(BUILD_MAX_MARKETS_PER_CREATOR));
    }

    /// Council prog832 attacker PoC, as pure arithmetic: Deposit / Withdraw-without-the-suffix
    /// cycles cannot ratchet the counter, because the next Deposit (or anyone's SYNC) sees the
    /// capital is gone.
    #[test]
    fn deposit_withdraw_cycles_cannot_fill_the_counter() {
        let g = gate();
        let mut e = entry(true);
        for _ in 0..10 {
            // deposit 100 into P1 (capital before = 0: the previous 100 was withdrawn)
            e = admit_deposit(&g, Some(&e), &P1, 0, 100, false).expect("never stuck");
            assert_eq!(e.deposited_atoms, 100);
        }
        let i = e.slot_of(&P1).unwrap();
        sync_slot(&mut e, i, 0);
        assert_eq!(e.deposited_atoms, 0, "anyone's SYNC frees it");
    }
}

/// Kani: the pure gate kernels (council prog832 finding 4). Cheap, fully decidable harnesses
/// over symbolic u128 / u64 values; each has a `kani::cover!` so a vacuous pass is visible.
#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn any_entry_2() -> AllowEntry {
        // Two live slots + the rest free: enough to exercise find / free-slot / sum logic.
        let a: u128 = kani::any();
        let b: u128 = kani::any();
        kani::assume(a > 0 && b > 0 && a <= u128::MAX / 2 && b <= u128::MAX / 2);
        let mut e = AllowEntry::new([9; 32], 1, kani::any(), kani::any());
        e.slots[0] = EntrySlot { portfolio: [1; 32], counted: a };
        e.slots[1] = EntrySlot { portfolio: [2; 32], counted: b };
        e.deposited_atoms = a + b;
        e
    }

    /// Sync never raises a counter, keeps `deposited == sum(slots)` and the entry valid.
    #[kani::proof]
    fn kani_sync_slot_only_lowers_and_keeps_the_sum() {
        let mut e = any_entry_2();
        let before = e;
        let i: usize = kani::any();
        kani::assume(i < 2);
        let capital: u128 = kani::any();
        let released = sync_slot(&mut e, i, capital);
        assert!(e.slots[i].counted <= before.slots[i].counted);
        assert!(e.deposited_atoms + released == before.deposited_atoms);
        assert!(e.slot_sum() == Some(e.deposited_atoms));
        assert!(e.slots[i].counted <= capital);
        kani::cover!(released > 0 && e.slots[i].counted > 0);
    }

    /// An admitted deposit keeps the wallet within its cap, counts exactly `amount` more than
    /// the synced counter, and keeps `deposited == sum(slots)`.
    #[kani::proof]
    fn kani_admit_deposit_bounded_and_exact() {
        let e = any_entry_2();
        let g = BetaGate {
            default_wallet_cap_atoms: kani::any(),
            ..BetaGate::default()
        };
        let which: u8 = kani::any();
        kani::assume(which < 3);
        let portfolio = [which + 1; 32];
        let capital: u128 = kani::any();
        let amount: u128 = kani::any();
        let positioned: bool = kani::any();
        if let Ok(after) = admit_deposit(&g, Some(&e), &portfolio, capital, amount, positioned) {
            // Round 4: only a FLAT deposit is bounded by the cap (a margin top-up never refused).
            assert!(positioned || after.deposited_atoms <= g.wallet_cap(&after));
            assert!(after.slot_sum() == Some(after.deposited_atoms));
            assert!(e
                .deposited_atoms
                .checked_add(amount)
                .map_or(true, |m| after.deposited_atoms <= m));
            kani::cover!(amount > 0 && after.deposited_atoms > e.deposited_atoms);
        }
    }

    /// The staleness bound and every launch bound only tighten the build bound.
    #[kani::proof]
    fn kani_bounds_only_tighten() {
        let g = BetaGate {
            max_open_oracle_age_slots: kani::any(),
            launch: LaunchRules {
                min_initial_margin_bps: kani::any(),
                min_maintenance_margin_bps: kani::any(),
                side_oi_cap_q: kani::any(),
                max_markets_per_creator: kani::any(),
                max_markets_total: kani::any(),
                allowed_oracle_modes: kani::any(),
                ..LaunchRules::default()
            },
            ..BetaGate::default()
        };
        let d: u64 = kani::any();
        assert!(g.open_age_bound(d) <= d);
        let r = &g.launch;
        assert!(r.eff_min_initial_margin_bps() >= BUILD_MIN_INITIAL_MARGIN_BPS);
        assert!(r.eff_min_maintenance_margin_bps() >= BUILD_MIN_MAINTENANCE_MARGIN_BPS);
        assert!(r.eff_side_oi_cap_q() <= BUILD_MAX_SIDE_OI_CAP_Q && r.eff_side_oi_cap_q() > 0);
        assert!(r.eff_max_markets_per_creator() <= BUILD_MAX_MARKETS_PER_CREATOR);
        assert!(r.eff_max_markets_total() <= BUILD_MAX_MARKETS_TOTAL);
        assert!(r.eff_oracle_modes() & (1 << ORACLE_MODE_MANUAL) == 0);
        kani::cover!(g.open_age_bound(d) < d);
    }

    /// No launch with fronting, with leverage above the build bound, or a mint off the list.
    #[kani::proof]
    fn kani_launch_rules_hold() {
        let mut g = BetaGate::default();
        g.launch.collateral_mint_count = 1;
        g.launch.collateral_mints[0] = [7; 32];
        g.launch.min_initial_margin_bps = kani::any();
        let p = LaunchParams {
            initial_margin_bps: kani::any(),
            maintenance_margin_bps: kani::any(),
            max_front_bps: kani::any(),
            collateral_mint: if kani::any() { [7; 32] } else { [8; 32] },
            collateral_decimals: 0,
            max_trading_fee_bps: kani::any(),
        };
        if check_launch(&g, &p).is_ok() {
            assert!(p.max_front_bps == 0);
            assert!(p.max_trading_fee_bps <= BUILD_MAX_TRADING_FEE_BPS);
            assert!(p.initial_margin_bps >= BUILD_MIN_INITIAL_MARGIN_BPS);
            assert!(p.maintenance_margin_bps >= BUILD_MIN_MAINTENANCE_MARGIN_BPS);
            assert!(p.collateral_mint == [7; 32]);
            kani::cover!(true);
        }
    }

    /// Council prog832r2 MP1: a side never grows past the cap (whatever it held before).
    #[kani::proof]
    fn kani_oi_growth_never_grows_past_the_cap() {
        let (b, a, cap): (u128, u128, u128) = (kani::any(), kani::any(), kani::any());
        if oi_growth_ok(b, a, cap) {
            assert!(a <= b || a <= cap);
            assert!(!(a > b && a > cap));
        }
        kani::cover!(b > cap && a < b && oi_growth_ok(b, a, cap));
    }

    /// Round 3: the fee rule never lets a traded market's fee rise.
    #[kani::proof]
    fn kani_fee_never_rises_once_traded() {
        let (c, n): (u128, u128) = (kani::any(), kani::any());
        if fee_change_ok(c, n, true) {
            assert!(n <= c);
        }
        kani::cover!(fee_change_ok(c, n, false) && n > c);
    }

    /// Round 3: a release never moves more lamports than the record holds, and the bond goes
    /// to the creator only on a clean close (resolved, nothing left, not abandoned, no
    /// shortfall, not closed before settlement).
    #[kani::proof]
    fn kani_release_refunds_only_clean_and_conserves() {
        let e = ReleaseEvidence {
            closed: kani::any(),
            resolved: kani::any(),
            positions_left: kani::any(),
            abandoned: kani::any(),
            shortfall: kani::any(),
        };
        let (total, bond): (u64, u64) = (kani::any(), kani::any());
        let already: bool = kani::any();
        let r = release_decision(&e, already);
        // A tradable market never releases anything.
        if !e.closed && !e.resolved {
            assert!(r.is_err());
        }
        if let Ok((free, b)) = r {
            // Round 4 (council prog832r3 mutant MK1): the live slot is freed exactly once.
            assert!(free == !already);
            assert!(free || b.is_some());
            if let Some(to) = b {
                let (c, t) = bond_split(total, bond, to);
                assert!(c as u128 + t as u128 == total as u128);
                if to == BondTo::Creator {
                    assert!(e.resolved && !e.closed && !e.positions_left && !e.abandoned && !e.shortfall);
                }
                if to == BondTo::Treasury {
                    assert!(t as u128 <= bond as u128);
                }
            }
            kani::cover!(b == Some(BondTo::Creator));
            kani::cover!(b == Some(BondTo::Treasury));
            kani::cover!(free && b.is_none());
            kani::cover!(!free && b.is_some());
        }
    }

    /// Round 4 (council prog832r3 mutant MX3): a market "holds a position" iff ANY leg — OI,
    /// stored, stale or pending, either side — is nonzero.
    #[kani::proof]
    fn kani_asset_legs_open_iff_any_leg() {
        let l = AssetLegs {
            oi_long: kani::any(),
            oi_short: kani::any(),
            stored_long: kani::any(),
            stored_short: kani::any(),
            stale_long: kani::any(),
            stale_short: kani::any(),
            pending_long: kani::any(),
            pending_short: kani::any(),
        };
        let any = l.oi_long | l.oi_short != 0
            || (l.stored_long | l.stored_short | l.stale_long | l.stale_short | l.pending_long | l.pending_short) != 0;
        assert!(l.open() == any);
        kani::cover!(l.open() && l.oi_long == 0 && l.oi_short == 0 && l.stored_long == 0 && l.stored_short == 0);
    }

    /// Round 4: op 7 EVICT only ever takes an idle, empty, live, unreleased market at or past
    /// its birth horizon.
    #[kani::proof]
    fn kani_evict_only_idle_empty_live() {
        let e = EvictEvidence {
            live: kani::any(),
            positions_left: kani::any(),
            user_money: kani::any(),
        };
        let (released, created, horizon, now): (bool, u64, u64, u64) =
            (kani::any(), kani::any(), kani::any(), kani::any());
        if evict_decision(&e, released, created, horizon, now).is_ok() {
            assert!(e.live && !released && !e.positions_left && !e.user_money);
            assert!(horizon != 0 && now >= created && now - created >= horizon);
            kani::cover!(true);
        }
    }

    /// Round 4 (council prog832r3 mutant MX1): no shortfall means winners are paid at par —
    /// the ledger is not halted and pays rate >= 1, or the junior pool covers the bound.
    #[kani::proof]
    fn kani_payout_shortfall_exact() {
        let (cap, halted): (bool, bool) = (kani::any(), kani::any());
        let (num, den, junior, bound): (u128, u128, u128, u128) =
            (kani::any(), kani::any(), kani::any(), kani::any());
        let s = payout_shortfall(cap, halted, num, den, junior, bound);
        if !s {
            if cap {
                assert!(!halted && num >= den);
            } else {
                assert!(junior >= bound);
            }
        }
        kani::cover!(s && !cap);
        kani::cover!(s && cap && !halted);
    }

    /// The creator / deployment counts stay within their effective limits.
    #[kani::proof]
    fn kani_creation_counts_bounded() {
        let g = BetaGate {
            markets_live: kani::any(),
            launch: LaunchRules {
                max_markets_per_creator: kani::any(),
                max_markets_total: kani::any(),
                ..LaunchRules::default()
            },
            ..BetaGate::default()
        };
        let c: u32 = kani::any();
        if let Ok((total, mine)) = admit_creation(&g, c) {
            assert!(total <= g.launch.eff_max_markets_total());
            assert!(mine <= g.launch.eff_max_markets_per_creator());
            kani::cover!(total == g.launch.eff_max_markets_total());
        }
    }
}
