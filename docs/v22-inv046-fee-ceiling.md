# v2.2 INV-046 finding 6: the signed fee rate caps the base + mark fee

Status: percolator-prog#836 (port of upstream aeyakovenko/percolator-prog **5e286a61**, finding 6).
This file records the rule, every departure from upstream, the known costs and the open owner
decision. No spec section in this repo or the engine repo covers the wrapper's mark-fee quote
(the engine `spec.md` only defines the flat engine fee), so this doc is the reference for it.
Items marked **orchestrator call** were decided under Khubair's 7 Dec 21:30 delegation. Items
marked **owner scope** come from the owner's 8 Dec 08:15 decision ("port Toly's finding 6, as
close to his code as possible, departures flagged").

## The rule

Every trade route charges the market's base fee plus any mark-movement fee, valued at the engine's
effective price. The base + mark fee is at most the payer's **ceiling**:

| route | ceiling for base + mark |
|---|---|
| TradeNoCpi, BatchTradeNoCpi | the signed `fee_bps` |
| TradeCpi | `min(fee_bps - requested_fee_bps - util_fee_bps, LP matcher cap)` |
| BatchTradeCpi | `min(leg.fee_bps, LP matcher cap)` (no P2 channel, no util fee on this route) |

A fill whose quote is above the ceiling is **refused** with `EngineInvalidConfig` (Custom 14) and
nothing is persisted. A signed rate above the market's `max_trading_fee_bps` is refused with
`InvalidInstruction` (Custom 9) on every route. On the no-CPI routes the quote refuses it; on
TradeCpi an up-front check refuses it (`fee_floor_pre`, unchanged from the base); on BatchTradeCpi
each leg is checked **before the matcher CPI** (upstream d7e131c0, ported in round 3). On TradeCpi the P2 requested fee and the N-2 growth utilisation fee
are charged on top of base + mark, so the taker's total never exceeds what it signed.

Code: `hybrid_trade_fee_bps_view` (src/v16_program.rs), the TradeCpi `cpi_fee_ceiling_bps`, the
BatchTradeCpi `fee_bounds_ok` preflight and leg `fee_bps`.

## Upstream history used here (read from ~/toly-percolator-prog; all are ancestors of 5e286a61)

| upstream | date | what it does | in this tree |
|---|---|---|---|
| 832dbdf8 | 06-01 | F-TRADENOCPI-FEE: no-CPI fee notional at the effective price | yes (comment verbatim) |
| d7e131c0 | 06-12 | BatchTradeCpi refuses a leg above the max before the matcher | **yes, ported in round 3** |
| 097bb451 | 06-12 | accepted (dt-clamped) print drives the mark-fee move | no (departure 3) |
| 248931b0 | 06-12 | cap the mark fee instead of refusing | no (departure 1) |
| da010842 | 06-12 | `HybridTradeFeeQuote`; clamp the EWMA move to the fee paid | no (departure 1) |
| 9aa74ea0 | 06-12 | quote from the post-trade mark move; removes the externality floor | no (departure 2) |
| ff709511 | 06-26 | quote's fee notional rounds up (`trade_fee_notional_ceil`) | no (departure 4) |
| c8cf4de8 | 07-16 | #198: clamp the EWMA move to fees collected (`collected_fee_supported_mark`) | no (departure 1) |
| d3e7ae1f | 08-20 | values existing OI at `max(effective, EWMA)` in the quote | no (departure 5) |
| aac89b9e | 11-23 | no mark fee when the print cannot move the mark | yes |
| f6d0bc57 | 11-23 | INV-045 one-window reach-back (finding 7 builds on it) | no |
| 5e286a61 | 11-24 | finding 6 (this port) and finding 7 | finding 6 only |

The chain is in that order: 9aa74ea0 comes before #198 (c8cf4de8) and does not depend on it; the
quote struct comes from da010842. (Round 2 said 9aa74ea0 "builds on the #198 quote shape"; that was
wrong.)

## Departures from upstream 5e286a61 (one list)

Departures 1-6 live inside the ported quote or its callers. Each was already true on the base, and
this PR leaves each one as it was. **Keeping them in this PR is an orchestrator call.** The reason:
each changes what a fill costs or how the mark moves, so they go together into one follow-up PR
with its own proofs and council (below).

1. **Refuse, not clamp** (248931b0, da010842, c8cf4de8 #198). Upstream charges the ceiling and
   moves the EWMA only as far as the collected fee pays for. Here a quote above the ceiling is
   refused (Custom 14). A literal port of #198 also does not fit our taker-only fees: it supports a
   move of `2 x min(fee each side paid)`, and our maker pays 0. Effect: nobody pays above what it
   signed, but some fills that upstream accepts are refused here (see "Known costs").
2. **The per-slot externality floor is kept** (9aa74ea0). Our quote charges at least
   `max_price_move_bps_per_slot x dt` of mark move (`min_externality_bps`), scaled by
   `max(side OI notional, trade notional) / trade notional`. So every fill on an asset whose print
   can move the mark (EWMA, matured Hybrid) owes about
   `base + floor x max(side OI, T) / T`. In the fixture that is 91 bps for a 10-unit trade with
   no larger side OI, and 820 bps for a 1-unit close next to 10 units of side OI (test
   `v16_bpf_inv046_authority_average_push_does_not_set_the_trade_fee_notional`). Upstream prices
   only the mark move the fill causes.
3. **The mark move is priced toward the effective price, not the print** (097bb451; 5e286a61's
   `accepted_exec_price` / `fee_basis_price` split). Every caller passes the effective price as the
   quote's `exec_price`, so the quote prices the EWMA moving toward the effective price. Upstream
   prices the move toward the accepted print and uses the effective price only for the notional.
   On the no-CPI routes our post-trade mark update still uses the caller's print
   (`update_hybrid_mark_after_trade_view`). So this quote does not price that print's own move;
   the kept floor (departure 2) is what charges for it. The upstream council seat read the floor
   as bounding the print's move. That is not proven here.
4. **The fee notional rounds down** (ff709511). The quote uses `trade_notional_floor`, and upstream
   uses `trade_fee_notional_ceil`. (The engine already charges on the ceil notional here, via
   E4 / engine 8f25aa5d, and `batch_leg_fee` mirrors that. Only the quote differs.) Effect: the
   ratio `max(side OI, T) / T` is at most one atom of T higher than upstream's. A fill whose
   notional is under one atom has T = 0 and is refused (Custom 14) on a mark-moving asset.
5. **Existing OI is valued at the effective price** (d3e7ae1f). Upstream uses
   `max(effective price, EWMA)` so that circuit-breaker lag cannot underprice displacing a pending
   rebound. Effect: when the EWMA is above the effective price, our mark fee is lower than
   upstream's. Matching only this item, under refuse-not-clamp, would raise quotes and cause more
   refusals. In the push test the side notional would go about 5.5x, for example.
6. **TradeCpi subtracts the P2 requested fee and the growth utilisation fee** from the taker's rate
   before taking the min with the LP cap. This equals upstream's `min(fee_bps, LP cap)` **only when
   both are 0**: P2 channel off (`max_requested_fee_bps = 0`, the devnet setting) **and**
   `util_fee_bps = 0` (no bound-vault-LP growth open above the kink). It keeps
   base + mark + requested + util <= signed.
7. **Shape:** our quote returns bps (`hybrid_trade_fee_bps_view`), and upstream's returns a
   `HybridTradeFeeQuote` (da010842). The shape follows from 1-3.

Not ported (**owner scope**: the 08:15 decision names finding 6). Finding 7 (a quiet hybrid's
switch) is not ported. It also does not apply as written: upstream's crank hunk uses f6d0bc57's
`asset_accrual_within_one_window_view`, which has 0 hits in this tree, and our soft-stale hybrid
crank already stages the average (3b256d49, port of upstream 257db166). Upstream's rewritten
INVARIANTS/README doc hunks for findings 6/7 are not ported either (**orchestrator call**): this
doc replaces them for our tree.

Same as upstream 5e286a61 (checked line by line): the quote prologue (base = market base; ceiling
above the max -> Custom 9; base above the ceiling -> Custom 9; :16180-16191 upstream); the
BatchTradeCpi leg ceiling `min(leg.fee_bps, LP cap)`; the BatchTradeCpi `fee_bounds_ok` preflight
(:10409-10434 upstream; ported in round 3).

## Known costs (documented, not changed here)

- **Signing the market max does NOT always exit** (council progInv046r2 risk and trader PoCs).
  This is a base-branch limitation that predates this PR (the base refused `fee > max` the same
  way, and the base's no-CPI charge was higher). Departures 1 and 2 cause it, and upstream does not
  have it. On an EWMA or matured-Hybrid asset the quote grows with side OI / trade size. If it
  goes above the market max, or above 10000 bps, a fill (including a close) is refused at **any**
  signature until OI shrinks, the config changes, or the position is liquidated. Council numbers
  (81 bps/slot, max 10000): a small close at 100x side OI was charged about 8191 bps, and at 200x
  it was refused at a market-max signature. Growth launches set max = base + 600, so at
  81 bps/slot a close is refused once side OI / trade is above about 7. This is the **top reason
  to schedule the clamp port** (owner decision below). This PR does not fix it.
- **LP liveness (council note 6).** A third party growing OI can raise a small fill's quote above
  a non-vault LP's matcher cap (334 bps in the council LP PoC), which refuses that LP's takers
  until the LP raises its cap. The taker can then close against another counterparty, within the
  limit above.
- **Vault LP cap.** Vault LPs get cap 10000 at init (`PIN_TRADE_FEE_CAP_BPS`), but
  `VaultLpSetMatcher` (upgrade authority only) accepts any cap <= 10000. After this PR that cap
  also bounds base + mark on every fill against the bound vault LP, so a lower protocol-set cap
  would refuse mark-moving fills on that asset (forced close still works). The cap is not
  enforced at 10000 (follow-up if wanted).
- **Custom(14) is reused (council note 7; no new error code = orchestrator call, no ABI change)**
  for "fee above your ceiling" and for real configuration errors. Clients should treat Custom(14)
  on a trade against an EWMA / Hybrid asset as "re-quote, then sign the fresh quote plus a small
  margin". Signing the market max means accepting a charge up to the max (about 82% of notional
  in the council LP PoC), and per the first bullet it is not always enough.
- **BatchTradeCpi refuses a leg signed above the market max before the matcher CPI** on every
  market kind, whatever the LP cap (upstream d7e131c0; our TradeCpi already refused this up
  front). Before this PR the leg was pinned to the base, so such a leg went through. In round 2 a
  leg above the max with an LP cap at or below the max filled at the cap; now it is refused.

## Required client companion before any EWMA / Hybrid deploy (council note 4)

This is out of this PR's lane. It is tracked in the exec ledger (v22dev/dev-inv046r3 line, 8 Dec)
as a **deploy gate**: no v2.2 wrapper with INV-046 on a cluster that has EWMA / Hybrid markets
until the app signs the quote (and handles Custom 14).

Facts (percolator-launch origin/feat/v22-app 53222d1e):
- `computeTradeFeeBpsToSignV22` signs `min(base + matcher fee + util + 5, max)`
  (app/lib/v22/sdk/v22-trade-fee.ts).
- There is no mark-fee quote in the app or SDK.
- Growth launches set `max = base + 600` (app/lib/v21/growth-launch.ts:29,86).
- The app's only fee retry is for Custom 98, and it shows Custom 14 as "Invalid engine
  configuration".

Today no v2.2 devnet market is EWMA or Hybrid (all AuthMark / Manual), so nothing is affected yet.

## Owner decision for later

Until the owner decides, this tree **refuses** over-ceiling fills (interim, **orchestrator call**).
The options, each in its own PR and council:

- **(A) Port Toly's quote (recommended; one follow-up PR):** an adapted clamp (248931b0 +
  da010842 + c8cf4de8 #198, rewritten for taker-only fees: clamp the move to what the taker's fee
  above the base pays for), together with 9aa74ea0 (drop the floor, quote the post-trade move),
  097bb451 (price the print's move), ff709511 (ceil notional) and d3e7ae1f (OI at
  `max(effective, EWMA)`). This closes departures 1-5 and the "max does not always exit" lock.
  It is a money-path change, and upstream has its own proofs for it.
- **(B) Refuse for good:** keep refusing and ship the client companion. The exit lock above stays.

## Landing order with percolator-prog#831 (council progInv046r2 note 4)

#831 (stale-open guard, OracleStaleOpen 140) is open on the same base, head 8704fbd1 as of 8 Dec,
with its own council rounds running. The two merge cleanly as text. On the merged tree, 5 of #831's
23 `dev_gate_stale_open` tests fail with Custom(14), because their EWMA/Hybrid fixtures sign
`fee_bps: 0` (base 0, 1 bps/slot floor), and under this PR the floor quote is above a signed 0:

- `item3_ewma_mark_trade_prints_do_not_refresh_the_open_bound`
- `item3_ewma_mark_stale_open_refused_exit_fills_push_reopens`
- `item3_hybrid_bound_is_exactly_150_slots`
- `item3_hybrid_stale_reduce_close_and_withdraw_never_refused`
- `item3_hybrid_after_hours_prints_and_a_frozen_feed_do_not_refresh_the_open_bound`

Plan (**orchestrator call**):
1. #836 lands first (after a council PASS on its head).
2. #831 then merges the base, and those fixtures sign the market max (`max_trading_fee_bps`) on
   EWMA/Hybrid trades, the same rewrite this PR applied to its own suites. No assertion is weakened.
3. #831 re-runs CI on the combined tree before it lands.

If #831 lands first instead, #836 merges the base and makes the same fixture change before it
lands. #832 is stacked on #831, so it inherits whichever applies. This PR does not touch #831 or
its branch.
