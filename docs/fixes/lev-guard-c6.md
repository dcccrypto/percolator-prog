# Leverage guard: size per side, F3 on the signed net, gross short cap (gaudit math-C-6)

2026-12-13. `lev_trade_post` (`src/v16_program.rs`), `src/lev_guard_v22.rs`.
Regressions: `tests/levfix_c6_regressions.rs` (the reproductions with the assertions flipped).

## Root cause

The guard checks only a risk-increasing TAKER fill; a close is exempt and never refused. Two
rules measured something a close can move after the check:

- **A, size.** The cap compared the LP's net `|LP|` with `n_eff`. Two takers can keep `|LP|`
  small on every open (Alice +$200, Bob -$400, Alice +$400, ...) and then Bob's exempt close
  leaves `|LP|` at $2,200 = 11x `n_eff`. Plan v2 §3 says "SIZE (per side; N-1)", and the growth
  gate already rejected the LP-net rule for `N_cap` (`growth_v19.rs`, `GrowthLpIn::users_oi_side_after_q`).
- **B, F3 (live W1 round).** "No fill may grow the LP's net" was `|after| > |before|`. A flip of
  the LP to the other side at the same size passed, and the exempt close of the flipped leg then
  grew the LP: -20 → +20 → +40 → -40 → -80 inside one live round.
- **C, young-token short cap.** `users_short ≤ users_long·min(1, MMR/m) + β·C_m/m`. The long
  credit held only at open time: Alice +$9,500 lets Bob open -$1,800, Alice closes, and the short
  book sits at $1,800 against a $1,050 cap with no long behind it.

## Rules now

```text
SIZE     every risk-increasing taker fill: users' OI on the taker's side after the fill <= n_eff
         (users = everyone but the bound vault LP; refused "size")
F3       while a W1 round is live, refuse a fill that moves the LP's SIGNED net away from flat:
         opens it from flat, flips it (any size), or grows it (lg::lp_stop_round_refuses; "lp_stop_round")
SHORTS   every risk-increasing taker fill that leaves the taker short:
         users' short notional <= N_dump = β·C_m / m       (gross; "short_dump_cap")
         β 0.1 under 7 d, 0.5 after (D-l); m = max(m_ind, 1%, m_tail), 100% under 7 d (G4)
```

None of them reads a close or a reduce, so none refuses one.

## Why the bounds hold after any sequence

Every user position on a guarded asset faces the bound vault LP. This precondition is enforced by
the growth gate (`growth_post_fill_view` in `src/v16_program.rs`, `growth_v19::growth_gate`), not
by the guard and not by the P3 matcher-fill hook (`vault_lp_post_fill`, the "P3 matcher-fill hook" block): an open with
no bound-vault-LP counterparty is refused `GrowthNeedsLpCounterparty` (95), on an unbound asset
`GrowthRequiresBoundVaultLp` (97), in the shared executor before the guard runs. The P3 hook
(`VaultLpExclusiveCounterparty`, 77) is a second layer: it refuses a fill against another account
only when the fill grows that account's inventory. Test
`levfix_c6_outside_lp_open_and_flip_refused_by_growth_gate`: an open vs an outside matcher LP gives
95; a flip and a full close vs it give 77; the bound LP and the users' OI do not move.
A user side grows only by a checked open (or flip) on that side; closes, liquidations and ADL
only shrink sides.

- SIZE: each side's users OI ≤ `n_eff` (as of its last open), and `|LP| = |users long − users
  short| ≤ max(both)`, so `|LP| ≤ n_eff` too.
- F3: inside a live round no open moves the LP away from flat. A close can still grow the LP (a
  user position that existed at round open closes); that growth is bounded by the larger user
  side at round open. Exact bound: `|LP| <= max(users long, users short)` at round open. It is
  NOT `|LP at round open|`. Proof: an open that moves the LP toward flat lifts the taker's side
  only up to the other side (the LP stops at flat), so neither side ever passes the larger of the
  two at round open, and `|LP| = |users long − users short| <=` that larger side. Hedged-book
  example (`levfix_c6b_hedged_book_f3_bound_is_larger_user_side`): users long 60 / short 40, so
  LP −20 at round open; a taker opens −20 (LP → flat, allowed), then the long closes (exempt) and
  the LP ends at +60 = the larger side, 3x `|LP at round open|`. The size rule and `n_eff`
  still bound that side. This growth is what the round's cuts work against.
- SHORTS: the users' short book ≤ `N_dump`, so the LP's loss on a dump of `m` is at most
  `β·C_m`, at the price and `C_m` of the last short open (the usual open-time semantics: a later
  fall in `C_m` does not force anyone out).

## Behaviour change: size is per side, so it can refuse a toward-flat open (tighten-only)

The old size rule only looked at fills that grew the LP's net, so a fill that moved the LP toward
flat always passed it. The per-side rule measures the taker's own side after the fill. When that
side is above `n_eff` (for example after the report multiplier or the freeze lowered `n_eff`
below a book that was opened earlier), a further open on that side is refused `size` even if it
moves the LP toward flat. Example: n_eff 150, users long 300 / short 140 (LP −160): a taker
short +20 (LP → −140) now ends with users short 160 > 150 and is refused; the old lev-guard rule passed it. Nothing
is forced out and no close or reduce is ever refused. The rule never admits anything the old rule
refused (tighten-only). SDK/UI: a `size` refusal now means "that side of the book is full", not
"the LP net is full"; the message should say so.

## Product decision on C (levfix, under the standing "decide product details yourself" rule)

The sims rule (decision 15) credited `longs·min(1, MMR/m)`. No cheap rule keeps that credit sound:
longs may close at any time, the close path carries no guard, and refusing a close is not
acceptable. The credit was small: at most `MMR/m` of the long book (5–10% of it under 7 d,
≤ 2·MMR after 30 d), so dropping it costs little short capacity and makes the cap a real bound.
Before the fix the reachable excess was `min(1, MMR/m)` x the largest long book (the size rule
then measured the LP's net, so the long book itself was not bounded by `n_eff`).

Changed expectation: `tests/v22_band_rent.rs::lev_guard_short_side_dump_cap_young_and_sybil` asserted
that a $2k long opened $90 of short room; it now asserts the short is refused (`short_dump_cap`).

## Not changed

- The leverage term, the age rules, the freeze and the W1 cut itself.
- order-C-7 (F3 wedge / whale immunity) is a separate candidate and is not addressed here.
- Upstream (aeyakovenko/percolator-prog @ 121d73ae, all branches): no lev guard code; fork only.
