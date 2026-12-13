# v2.2 INV-046 finding 6: the signed fee rate caps the base + mark fee

Status: percolator-prog#836 (port of upstream aeyakovenko/percolator-prog **5e286a61**, finding 6,
with upstream's clamp adapted in round 3). This file records the rule, every departure from
upstream, the known costs and what is left for a follow-up. No spec section in this repo or the
engine repo covers the wrapper's mark-fee quote (the engine `spec.md` only defines the flat engine
fee), so this doc is the reference for it. Items marked **orchestrator call** were decided under
Khubair's 7 Dec 21:30 delegation. Items marked **owner scope** come from the owner's 8 Dec 08:15
decision ("port Toly's finding 6, as close to his code as possible, departures flagged").

## The rule

Every trade route charges the market's base fee plus any mark-movement fee, valued at the engine's
effective price. The base + mark fee is at most the payer's **ceiling**:

| route | ceiling for base + mark |
|---|---|
| TradeNoCpi, BatchTradeNoCpi | the signed `fee_bps` |
| TradeCpi | `min(fee_bps - requested_fee_bps - util_fee_bps, LP matcher cap)` |
| BatchTradeCpi | `min(leg.fee_bps, LP matcher cap)` (no P2 channel, no util fee on this route; a leg whose asset offers the P2 channel, ext mode V1 and `max_requested_fee_bps != 0`, is refused with code 99, so tag 67 cannot dodge the LP's requested fee; math-C-7) |

**Clamp (round 3, orchestrator call: STEER of 8 Dec ~15:43 London).** A fill whose quote is above
its ceiling is **charged the ceiling** and still fills. After the trade, the EWMA mark moves at most
the move that the collected fee above the base pays for:

    supported move (bps) = (fee collected at the quoted rate - fee at the base rate) x 10000
                           / max(side OI notional before the fill, trade notional)

This is upstream 248931b0 (cap instead of refuse), da010842 (`HybridTradeFeeQuote`, clamp the move
to the paid fee) and c8cf4de8 #198 (`collected_fee_supported_mark`), adapted to our taker-only
fees (departure 1). The clamp also applies to fills under their ceiling: no trade print moves the
mark further than its fee paid for. **So signing the market max always exits on fee grounds**: any
ceiling at or above the market base fills (tests below).

Refusals that remain: a signed rate above the market's `max_trading_fee_bps` is refused with
`InvalidInstruction` (Custom 9) on every route. On the no-CPI routes the quote refuses it; on
TradeCpi an up-front check refuses it (`fee_floor_pre`, unchanged from the base); on BatchTradeCpi
each leg is checked **before the matcher CPI** (upstream d7e131c0). A ceiling below the market base
is refused with Custom 9 (upstream's prologue). The quote returns `EngineInvalidConfig` (Custom 14)
only for arithmetic overflow or a base above 10000 bps. It no longer returns it for "fee above your
ceiling". On TradeCpi the P2 requested fee and the N-2 growth utilisation fee are charged on top of
base + mark, so the taker's total never exceeds what it signed.

Code (src/v16_program.rs): `hybrid_trade_fee_quote_view` -> `HybridTradeFeeQuote {fee_bps,
supported_move_bps}`; `policy_v16::dynamic_fee_bps_with_externality_floor_capped`;
`policy_v16::collected_fee_supported_move_bps`; `collected_supported_move_bps` (single route);
`update_hybrid_mark_after_trade_view` (the clamp); the TradeCpi `cpi_fee_ceiling_bps`; the
BatchTradeCpi `fee_bounds_ok` preflight and leg `fee_bps`.

## Upstream history used here (read from ~/toly-percolator-prog; all are ancestors of 5e286a61)

| upstream | date | what it does | in this tree |
|---|---|---|---|
| 832dbdf8 | 06-01 | F-TRADENOCPI-FEE: no-CPI fee notional at the effective price | yes (comment verbatim) |
| d7e131c0 | 06-12 | BatchTradeCpi refuses a leg above the max before the matcher | **yes, ported in round 3** |
| 097bb451 | 06-12 | accepted (dt-clamped) print drives the mark-fee move | no (departure 3) |
| 248931b0 | 06-12 | cap the mark fee instead of refusing | **yes, round 3 (adapted)** |
| da010842 | 06-12 | `HybridTradeFeeQuote`; clamp the EWMA move to the fee paid | **yes, round 3 (adapted)** |
| 9aa74ea0 | 06-12 | quote from the post-trade mark move; removes the externality floor | no (departure 2) |
| ff709511 | 06-26 | quote's fee notional rounds up (`trade_fee_notional_ceil`) | no (departure 4) |
| c8cf4de8 | 07-16 | #198: clamp the EWMA move to fees collected (`collected_fee_supported_mark`) | **yes, round 3 (adapted, departure 1)** |
| d3e7ae1f | 08-20 | values existing OI at `max(effective, EWMA)` in the quote | no (departure 5) |
| aac89b9e | 11-23 | no mark fee when the print cannot move the mark | yes |
| f6d0bc57 | 11-23 | INV-045 one-window reach-back (finding 7 builds on it) | no |
| 5e286a61 | 11-24 | finding 6 (this port) and finding 7 | finding 6 only |

9aa74ea0 comes before #198 (c8cf4de8) and does not depend on it; the quote struct comes from
da010842.

## Departures from upstream 5e286a61 (one list)

1. **The clamp is adapted to taker-only fees** (c8cf4de8 #198, da010842). Upstream supports a move
   of `2 x min(each side's fee above half the base)` over the two-sided notional, because both
   sides pay a fee there. Our maker pays 0 (taker-only, N1 fallback aside), so a literal port would
   freeze every trade-driven mark. Here the taker's fee above the base pays for the move, over
   the same one-side notional `max(side OI, trade)` that the quote charged it on. So the
   taker-only adaptation prices a bps of supported move at `max(side, T)/1e4` of collected fee,
   half of upstream's two-sided price (c8cf4de8). Accepted follow-up: the forced-close
   `base_only(0)` path (fee 0, `NO_MARK_CLAMP`) is an exception to the clamp and is left as is for
   now. Three smaller differences come with it:
   - **Order.** Upstream computes the clamped post-trade mark inside the quote and charges the fee
     for that clamped move. Here the charge is `min(fixpoint quote, ceiling)` and the move is
     clamped after the trade. Under the ceiling, the charge is exactly what it was before the
     clamp. Above it, the charge is the ceiling (upstream: the fee for the clamped move, which is
     the ceiling up to rounding).
   - **Shortfall.** On the single-trade routes, if the engine collected less than the whole fee
     owed (fee loss), the fill supports **no** mark move. Upstream uses whatever each side paid.
     This is the stricter choice. (Batches already refuse unless collected == owed.)
   - **Edge cases that used to refuse now fill.** A sub-atom-notional fill (T = 0 in the quote)
     pays the base and moves the mark 0. A fixpoint that does not settle in 64 steps charges its
     last iterate (<= ceiling). Both were refused before; the clamp bounds the move to the fee.
   **Orchestrator call** (STEER, 8 Dec): adapt rather than port literally.
2. **The per-slot externality floor is kept** (9aa74ea0 removed it). Our quote charges at least
   `max_price_move_bps_per_slot x dt` of mark move, scaled by `max(side OI notional, T) / T`. With
   the clamp this can no longer refuse a fill, but it sets the **price of exiting a busy market**:
   a small close pays `min(base + floor x max(side OI, T) / T, ceiling)`. On the council fixture
   (base 10, 81 bps/slot, max 10000), a 1-unit close signing the max pays 91 bps with no other OI,
   4141 bps at 50x side OI, 8191 bps at 100x, and the full 10000 bps from 200x up. Upstream
   charges only the move the close causes (0 for a close at the mark). The test
   `v16_bpf_inv046_authority_average_push_does_not_set_the_trade_fee_notional` pins 820 bps for a
   1-unit close next to 10 units. Growth launches set `max = base + 600`, which caps this at
   base + 600 bps.
3. **The mark move is priced toward the effective price, not the print** (097bb451; 5e286a61's
   `accepted_exec_price` / `fee_basis_price` split). Every caller passes the effective price as the
   quote's `exec_price`, so the quote prices the EWMA moving toward the effective price. The
   post-trade update still moves toward the caller's print (clamped to one slot of the envelope).
   Since round 3 the collected-fee clamp bounds that print's actual move by what the fee paid (the
   round-2 "not proven" note is closed by the clamp, not by the floor). The **price** still differs
   from upstream: upstream charges for the print's move; ours charges for the move toward the
   effective price (or the floor).
4. **The fee notional rounds down in the quote** (ff709511). The quote uses
   `trade_notional_floor`; upstream uses `trade_fee_notional_ceil`. The engine already charges on
   the ceil notional (E4 / engine 8f25aa5d), `batch_leg_fee` mirrors it, and the clamp's support
   uses the ceil notional. Only the quoted bps differ, by at most one atom of T in
   `max(side OI, T) / T`.
5. **Existing OI is valued at the effective price** (d3e7ae1f). Upstream uses
   `max(effective price, EWMA)`, so that circuit-breaker lag cannot underprice displacing a
   pending rebound. When the EWMA is above the effective price, our mark fee and our clamp's
   support notional are both lower than upstream's. For the clamp, a lower notional means a larger
   supported move per atom of fee.
6. **TradeCpi subtracts the P2 requested fee and the growth utilisation fee** from the taker's rate
   before taking the min with the LP cap. This equals upstream's `min(fee_bps, LP cap)` **only when
   both are 0**: P2 channel off (`max_requested_fee_bps = 0`, the devnet setting) **and**
   `util_fee_bps = 0` (no bound-vault-LP growth open above the kink). It keeps
   base + mark + requested + util <= signed. The requested/util part never pays for mark
   movement.
7. **Shape:** our `HybridTradeFeeQuote` carries `{fee_bps, supported_move_bps}`. Upstream's carries
   `{fee_bps, post_trade_mark_e6, base_fee_paid, mark_externality_notional}`. Two u64s keep the
   pinned trade executors inside their SBF frame baseline.

Departures 2-6 were already true on the base, and this PR leaves each one as it was. **Keeping them
is an orchestrator call**: each one changes what an accepted fill costs, so they go together into
one follow-up PR with its own proofs and council (below). None of them can charge a payer above its
ceiling, and none can move the mark beyond what was paid (the clamp applies on top of all of them).

Not ported (**owner scope**: the 08:15 decision names finding 6). Finding 7 (a quiet hybrid's
switch) is not ported. It also does not apply as written: upstream's crank hunk uses f6d0bc57's
`asset_accrual_within_one_window_view`, which has 0 hits in this tree, and our soft-stale hybrid
crank already stages the average (3b256d49, port of upstream 257db166). Upstream's rewritten
INVARIANTS/README doc hunks for findings 6/7 are not ported either (**orchestrator call**): this
doc replaces them for our tree.

Same as upstream 5e286a61 (checked line by line): the quote prologue (base = market base; ceiling
above the max -> Custom 9; base above the ceiling -> Custom 9; :16180-16191 upstream); the
BatchTradeCpi leg ceiling `min(leg.fee_bps, LP cap)`; the BatchTradeCpi `fee_bounds_ok` preflight
(:10409-10434 upstream); the move clamp itself (`clamp_toward_engine_dt(old, new, supported, 1)`,
upstream's `clamp_mark_to_supported_move_bps`).

## Known costs and notes

- **Exiting a busy market can cost up to the signed rate** (departure 2). Before round 3 such a
  close was refused at any signature (council progInv046r2 trader/risk PoCs: refused at 200x side
  OI). It now always fills, at up to the ceiling the trader signed. Signing the market max means
  "pay the quote, up to the max". The fix for the cost is the floor removal in the follow-up below.
- **LP liveness (council note 6) is resolved by the clamp.** A third party growing OI no longer
  refuses a non-vault LP's takers. A fill quoted above the LP's matcher cap fills at the cap, and the
  mark moves less.
- **Vault LP cap.** Vault LPs get cap 10000 at init (`PIN_TRADE_FEE_CAP_BPS`), but
  `VaultLpSetMatcher` (upgrade authority only) accepts any cap <= 10000. That cap bounds base + mark
  on every fill against the bound vault LP. A lower cap now charges less and moves the mark less
  (it no longer refuses).
- **Custom(14)** is no longer the fee-above-ceiling refusal (the quote clamps). Clients sign the
  most they will pay. Signing below the quote fills at the signed rate, and that trade moves the
  mark less.
- **BatchTradeCpi refuses a leg signed above the market max before the matcher CPI** on every
  market kind, whatever the LP cap (upstream d7e131c0; our TradeCpi already refused this up front).
  Before this PR the leg was pinned to the base, so such a leg went through. In round 2 a leg above
  the max with an LP cap at or below the max filled at the cap; now it is refused.
- **Forced close (vault LP, ours only)** charges 0 and does not call the quote, so it gets no
  collected-fee clamp. Its mark update is unchanged from the base: with `mark_min_fee > 0` a
  zero-fee print does not move the EWMA; with `mark_min_fee = 0` it does. Upstream has no forced
  close. Not changed here (flagged for the follow-up).

## Client companion (council note 4), tracked in the exec ledger

This is out of this PR's lane. Since the clamp, the app no longer hits a refusal: it signs
`min(base + matcher fee + util + 5, max)` (percolator-launch origin/feat/v22-app 53222d1e,
app/lib/v22/sdk/v22-trade-fee.ts), so app trades fill at that rate. The cost is that an app trade
whose mark fee is above that rate moves the EWMA only as far as it paid. Until the app quotes the
mark fee, EWMA / Hybrid marks would be discovered mostly by trades whose signers pay for the move.
The exec ledger keeps the gate (v22dev/dev-inv046r3 lines, 8 Dec): no EWMA / Hybrid markets on a
cluster with this wrapper until the app signs the mark-fee quote. Today no v2.2 devnet market is
EWMA or Hybrid (all AuthMark / Manual). Other app facts: there is no mark-fee quote in the app or
SDK; growth launches set `max = base + 600` (app/lib/v21/growth-launch.ts:29,86); and the app
shows Custom 14 as "Invalid engine configuration".

## Follow-up (one PR, own proofs and council)

Port the rest of Toly's quote: 9aa74ea0 (drop the floor, quote the post-trade move), 097bb451
(price the print's move), ff709511 (ceil notional) and d3e7ae1f (OI at `max(effective, EWMA)`).
That closes departures 2-5. The floor removal (9aa74ea0) is the top item, because it removes the
exit cost above. The forced-close note can go in the same PR. (Round 2's option (B), "refuse for
good", is withdrawn: the clamp is in.)

## Landing order with percolator-prog#831 (DONE: #831 merged as e44d73ee; merged into #836, `trade_nocpi_at` signs the market max, dev_gate_stale_open 31/31 on the combined tree)

#831 (stale-open guard, OracleStaleOpen 140) is open on the same base; its head is 2144f7d9 as of
8 Dec ~17:15 London (it was 8704fbd1 in round 2), with its own council rounds running. Measured on a
local scratch merge of this PR's clamp head into #831 2144f7d9 (never pushed):
- The text merge has **one trivial conflict**: both PRs append tests at the end of
  `tests/v16_cu.rs`. Keep both.
- On the combined tree, **2 of #831's 31** `dev_gate_stale_open` tests fail. Round 2 counted 5 of
  23 failing with Custom(14); with the clamp, none fail with Custom(14).
  - `item3_ewma_mark_trade_prints_do_not_refresh_the_open_bound`
  - `item3_hybrid_after_hours_prints_and_a_frozen_feed_do_not_refresh_the_open_bound`

  Both assert that a TradeNoCpi print moves the EWMA mark, but #831's `trade_nocpi_at` helper signs
  `fee_bps: 0` on a base-0 market. Under the clamp, a zero fee pays for a zero move, so the mark
  stays put.
- Changing that one helper line to sign the market max (`fee_bps: 10_000`, the fixture's
  `max_trading_fee_bps`) makes all **31/31** pass on the combined tree. That is the same rewrite
  this PR applied to its own suites, and no assertion is changed.

Plan (**orchestrator call**):
1. #836 lands first (after a council PASS on its head).
2. #831 then merges the base: it keeps both sides of the `tests/v16_cu.rs` append, and its
   `trade_nocpi_at` signs the market max.
3. #831 re-runs CI on the combined tree before it lands.

If #831 lands first instead, #836 merges the base and makes the same two changes before it lands.
#832 is stacked on #831, so it inherits whichever applies. This PR does not touch #831 or its
branch.
