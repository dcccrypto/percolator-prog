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
| 78 | step-down | stepped IMR on the taker's whole position | never refused |
| 77 | exclusive counterparty | an outside LP or a NoCpi party may not grow or flip on a bound asset | allowed unless it grows an outside LP's \|position\| (unchanged) |
| lev guard | W1 stop-round, size cap | refused | not checked (the guard only runs on taker opens) |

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

The draw halt (89) does not need that: under the halt no fill moves the LP away from flat, so
max(users long, users short) cannot grow, and the H2 cap still applies.
