# Vault-LP gates: flips count as opens (gaudit cover-C-4, PR #857)

Where: `src/v16_program.rs` `vault_lp_post_fill`, `vault_lp_refuse_outside_growth`, `lev_trade_post`;
predicates `vault_lp_v18::lp_moves_away_from_flat`, `growth_v19::taker_risk_increasing`, `growth_v19::lp_mid_q`.

## Rule

A fill has a reducing part (the taker's close, up to flat) and an opening part (the rest). The gates
judge the opening part, on the SIGNED position, measured from `lp_mid` (the vault LP after the
taker's reducing part):

- The LP "grows" when its signed net moves away from flat: an open from flat, a flip of any size,
  or growth on the same side. `|after| > |before|` alone missed an equal or smaller flip
  (LP -P -> +P), and the taker's exempt close then doubled |LP| per round.
- The taker "opens" when `taker_risk_increasing(before, after)`: an open from flat, a flip of any
  size, or growth. This is what the step-down (78) checks.

| Code | Gate | Opening part (incl. any flip) | Taker close / reduce |
|---|---|---|---|
| 103 | Q2 senior-capital halt | refused | never refused |
| 89 | senior draw halt | refused | never refused (every bound asset) |
| 80 | H2 / tag-99 exposure cap | refused past the cap | growth asset: never refused. Non-growth asset: refused only if it takes \|LP\| past the cap (see below) |
| 78 | step-down | every taker open (also one toward flat): stepped IMR on the taker's whole position, priced on max(\|LP after\| if the LP grows, users' OI on the taker's side) | never refused |
| 77 | exclusive counterparty | an outside LP or a NoCpi party may not grow or flip on a bound asset | allowed unless it grows an outside LP's \|position\| (unchanged) |
| lev guard | W1 stop-round, size cap | refused | not checked (the guard only runs on taker opens) |

## Step-down 78 prices the users' side the taker opens on (round 3, tighten-only)

Closes are exempt from 78, so a step priced on |LP after| alone ratchets with no flip
(council flipfix-pr857-r2, lev_cap 20 tokens, max IMR 100%):

- Thin side: Alice +10 (LP -10), Bob -10 (LP 0), Carol $70 +10 at LP 0 pays 50% of $100, Bob
  closes (LP -20). Bob -20, Dave $70 +10, Bob closes: LP -30 = 1.5x lev_cap, and Dave holds the
  +10 that 78 refuses as a direct open at LP -20.
- Past flat (the same class, never priced before): Alice +10, a rich Bob -30 takes the LP to +20
  and posts 100%, Carol and Dave $70 each open +10 TOWARD flat at base IMR, Bob closes: LP -30.

The bound vault LP is every user's counterparty, so once the other side's exempt closes land
the LP holds the whole users' side the taker opened on. That side is what the step now prices:
every taker open (`taker_risk_increasing`, flips included, also a fill toward flat) is priced
on max(|LP after| when the fill grows the LP, the users' ADL-effective OI on the taker's side
after the fill) (`vault_lp_step_exposure_view`, `vault_lp_v18::step_exposure_q`). Both runs
above are refused 78 at Carol's and Dave's opens on growth and non-growth assets
(`r3_stepdown_thin_side_ratchet_refused*`, `r3_stepdown_past_flat_ratchet_refused*`).

What changes for users on an asset with a step-down (`lev_cap_q != 0`, set by tag 99; off by
default): an open pays the step for the size of its own side of the book, not of the LP's net.
A thin-side open is cheap while its side is small (Erin -5 into a long book: 25%), and costs the
full step once its side reaches lev_cap (a $150 trader can no longer open -20 = lev_cap at base
IMR against a +20 crowd). In a balanced book with both sides past lev_cap every open pays the
maximum IMR. It only tightens: the exposure is never below the old |LP after|, the step is
monotone in it, and closes and reduces are never priced.

Product ruling (round 3 council, accepted by the project owner's delegate): a taker open TOWARD
flat is priced for its own side's size, so the control "fills toward flat are unchanged" holds for
closes and reduces and for gates 103/89/80, not for 78 opens. This is necessary: pricing only the
fills that grow the LP (the narrow variant) still ratchets, because a rich taker takes the LP past
flat and the joiners' opens toward flat are never priced. Evidence: Risk exhaustive model, states
unreachable by direct opens: base 16,140, e6f9b32a 14,352, this head 0, narrow variant 6,012
(`~/percolator-ops/ledger/council/2026-12-13-flipfix-pr857-r3/seats/risk/{sweep78,narrow78}.out`;
the Attacker model agrees). Nothing refused before now passes, and no close or reduce is refused
outside the documented non-growth H2 80 residual below.

Operator note (griefing, step-down only): the exposure is the users' side, not the LP's net, so
two hedged accounts holding +lev_cap and -lev_cap (LP flat) put both sides at lev_cap and force the
maximum IMR on every open on that market ($70 trader's +10 is refused 78). They must post margin on both
positions (recoverable when they close), and it only exists on a market with a step-down (`lev_cap_q != 0`,
tag 99, off by default). Size `lev_cap_q` to the gross users' OI per side you expect, not to the
LP's net exposure, so one hedged pair cannot saturate it.

Known, not changed here (pre-existing): 78 checks each asset against the whole portfolio's equity
(`v16_program.rs` `vault_lp_post_fill`, the `conservative_equity` read), so a multi-asset batch can
meet the maximum IMR on several assets with one equity. Follow-up.

## D: explicit tag-99 cap on a growth asset also caps the users' side (tighten-only)

On a growth asset closes are exempt from 80, so a cap on |LP| alone ratchets: open to the cap, the
old crowd closes (LP grows past the cap), open to the cap again. So when tag 99 sets an explicit
`vault_lp_max_lev_bps` on a growth asset, every fill whose opening part moves the LP away from
flat must also keep the users' ADL-effective OI on the side the LP faces within the same cap
(`vault_lp_users_side_cap_check`). Since the bound vault LP is every user's counterparty,
`|LP| <= max(users long, users short)`, so |LP| stays within the cap after any sequence.

What changes for users: on such an asset, an open that keeps |LP| within the cap is refused with 80
when the users' OI on the side the LP faces would exceed the cap. It only tightens: nothing that
was refused before now passes, and closes and fills toward flat are never refused by it.

With the default (`vault_lp_max_lev_bps = 0`) the cap is the growth capacity λ_eff, which the
growth gate already holds per side (N-1), so D is not needed there (pinned by an SBF test).

## Non-growth assets keep the old H2 close check

On a non-growth bound asset there is no users-side cap, so the H2 cap (80) still refuses a taker
close that takes |LP| past the cap. Exempting those closes lets |LP| ratchet past the cap (Alice +C,
Bob -C, Carol +C, Bob closes: |LP| = 2C, and so on). An SBF test pins this; it fails on a build
that exempts the close. Exempting closes there too would need the D users-side cap on every bound
asset, which caps a legacy market's total users OI per side at the vault LP's cap.

Stated residual (orchestrator decision, kept): this refusal can be used to grief. One trader can
open the side the LP faces until |LP| is at the cap; from then on users on the LP's own side
cannot close any part of their position that would take |LP| past the cap (80), for as long as
that trader holds. Example: cap C, Alice +C, Bob -C, Carol +C (LP -C at the cap): Bob's close
(LP -C -> -2C) is refused 80 until Alice or Carol reduces or the cap rises (tag 99, or LP equity
grows). It delays a close; it does not put LP solvency at risk (|LP| stays <= the cap). Pinned
by `r2_nongrowth_h2_cap_close_ratchet_evidence`. On growth assets closes are never refused.

Forced and keeper closes into the vault LP (tag 118 dust sweep, 119 eviction, 124 op 5 W1 cut)
cannot reach this residual: they need a price band, and only `InitMarketV22` sets one, which
always writes the growth record, so a non-growth market has `band_bps == 0`. On a non-growth bound
asset 118 refuses 22 (`band_leg_is_dust` is false with no band), 119 refuses 105
(`PriceBandConfigInvalid`) and 124 refuses 134 (no growth record, so no lev guard), all before
the forced close, with the cap binding or relaxed (`tests/flipfix_r3_forced_close.rs`). On a
growth asset a forced close is the victim's reduce, so `lp_mid == lp_after` and it never grows
the LP for 80; W1 only cuts legs opposing the LP.

The draw halt (89) does not need that: under the halt no fill moves the LP away from flat, so
max(users long, users short) cannot grow, and the H2 cap still applies.

## Tests that pin #853, not this PR

The two lev-guard flip tests in `tests/v22_band_rent.rs` (size cap and W1 stop-round) pass on
the base as well: #853 already fixed that code. They pin #853's behaviour against a regression.
