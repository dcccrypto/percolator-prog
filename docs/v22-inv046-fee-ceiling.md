# v2.2 INV-046 finding 6: the signed fee rate caps the base + mark fee

Status: percolator-prog#836 (port of upstream aeyakovenko/percolator-prog **5e286a61**, finding 6).
This file records the rule, the departures from upstream, the known costs and the open owner
decision. No spec section in this repo or the engine repo covers the wrapper's mark-fee quote
(the engine `spec.md` only defines the flat engine fee), so this doc is the reference for it.
Decisions marked **orchestrator call** were made under Khubair's 7 Dec 21:30 delegation.

## The rule

Every trade route charges the market's base fee plus any mark-movement fee, valued at the engine's
effective price. The base + mark fee is at most the payer's **ceiling**:

| route | ceiling for base + mark |
|---|---|
| TradeNoCpi, BatchTradeNoCpi | the signed `fee_bps` |
| TradeCpi | `min(fee_bps - requested_fee_bps - util_fee_bps, LP matcher cap)` |
| BatchTradeCpi | `min(leg.fee_bps, LP matcher cap)` (no P2 channel, no util fee on this route) |

A fill whose quote is above the ceiling is **refused** with `EngineInvalidConfig` (Custom 14) and
nothing is persisted. A ceiling above the market's `max_trading_fee_bps` is refused with
`InvalidInstruction` (Custom 9). On TradeCpi the P2 requested fee and the N-2 growth utilisation
fee are charged on top of base + mark, so the taker's total never exceeds what it signed.

Code: `hybrid_trade_fee_bps_view` (src/v16_program.rs), the TradeCpi `cpi_fee_ceiling_bps`, the
BatchTradeCpi leg `fee_bps`.

## Departures from upstream 5e286a61 (all orchestrator calls)

1. **Refuse, not clamp.** Upstream charges the ceiling and moves the EWMA only as far as the
   collected fee pays for (`collected_fee_supported_mark`, upstream **da010842 + c8cf4de8**, #198).
   Neither commit is in this tree. A literal port also does not fit our taker-only fee model (it
   supports a move by `2 x min(fee paid by each side)` and our maker pays 0). Money safety is the
   same (nobody pays above what it signed); the cost is availability.
2. **TradeCpi subtracts the P2 requested fee and the growth utilisation fee** from the taker's rate
   before the min with the LP cap. This equals upstream's `min(fee_bps, lp cap)` **only when both
   are 0**: P2 channel off (`max_requested_fee_bps = 0`, the devnet setting) **and**
   `util_fee_bps = 0` (no bound-vault-LP growth open above the kink).
3. **Shape:** our quote returns bps (`hybrid_trade_fee_bps_view`); upstream's returns a
   `HybridTradeFeeQuote` that belongs to the #198 machinery. Every caller already passes the
   effective price, so there is no `accepted_print` / `fee_basis_price` split.
4. **The per-slot externality floor is kept.** Our quote still charges at least
   `max_price_move_bps_per_slot x dt` of mark move (`min_externality_bps`), which upstream removed
   in **9aa74ea0** ("Quote no-CPI EWMA fees from mark move"; also not in this tree). With the floor
   and departure 1 together, every fill on an asset whose print can move the mark (EWMA, matured
   Hybrid) owes at least about `base + floor x max(side OI notional, trade notional) / trade
   notional` (91 bps in the test fixture: base 10 + 81 x 1 slot). A payer whose ceiling is the
   base, or an LP whose cap is near the base, is refused on **every** such fill, not only on prints
   that move the mark. Upstream's regression
   `v16_attack_authority_average_push_does_not_set_the_trade_fee_notional` would be refused here
   rather than filled, so it is not ported.
   *Why not ported now:* 9aa74ea0 rewrites the quote into a post-trade-mark model and changes the
   mark update on both trade routes; it builds on the #198 quote shape. That is a separate
   money-path change, not a cheap add-on to this PR.

Not ported: finding 7 (quiet hybrid's switch), upstream's rewritten owner tests and doc hunks.

## Known costs (documented, not changed here)

- **LP liveness (council note 6).** The floor scales with `max(side OI notional, trade notional)`.
  A third party growing OI can raise a small close's quote above a non-vault LP's matcher cap
  (334 bps in the council LP PoC), which refuses that LP's takers' closes until the LP raises its
  cap. Not stranded (council LP PoC): the LP raising its cap, or the taker closing against another
  counterparty while signing up to the market max, exits. Vault LPs are unaffected (cap pinned at
  10000).
- **Custom(14) is reused (council note 7)** for "fee above your ceiling" and for real
  configuration errors, so the error does not tell anyone to raise the signed rate or the cap. No
  new error code is added (no ABI change). Clients should treat Custom(14) on a trade against an
  EWMA / Hybrid asset as "re-quote and sign higher, up to the market max".
- **BatchTradeCpi now checks the leg's ceiling against the market max on every market kind.**
  Before, the leg ceiling was pinned to the base, so a leg signed above the max went through. Now
  `min(leg.fee_bps, LP cap) > max_trading_fee_bps` is refused (Custom 9) on Plain, AuthMark, EWMA
  and Hybrid assets alike (the check runs before the oracle-kind dispatch). Same as upstream.

## Required client companion before any EWMA / Hybrid deploy (council note 4)

Out of this PR's lane; tracked as a follow-up for the v22 app / SDK:

> v22 app must sign base + matcher + util + 5 bps AND the mark-fee quote before any deploy that has
> EWMA/Hybrid markets; growth launches set max = base + 600 so claim C11 is false.

Facts (percolator-launch origin/feat/v22-app 53222d1e): `computeTradeFeeBpsToSignV22` signs
`min(base + matcher fee + util + 5, max)` (app/lib/v22/sdk/v22-trade-fee.ts); there is no
mark-fee quote in the app or SDK; growth launches set `max = base + 600`
(app/lib/v21/growth-launch.ts:29,86); the app's only fee retry is for Custom 98 (util fee), and it
shows Custom 14 as "Invalid engine configuration". Today no v2.2 devnet market is EWMA or Hybrid
(all AuthMark / Manual), so nothing is affected yet. Options: port the quote to the SDK, or sign the
market max on price-managed non-AuthMark assets (the charge is still only base + mark), plus
Custom(14) copy and retry.

## Owner decision for later (council note 9)

Choose one, each in its own PR and council:

- **(A) Clamp:** port an adapted one-sided clamp, upstream da010842 + c8cf4de8 (#198) together with
  9aa74ea0, rewritten for taker-only fees (clamp the move to what the taker's fee above the base
  pays for). Matches Toly's availability; it is a money-path change with its own proofs upstream.
- **(B) Refuse for good:** keep refusing over-ceiling fills and ship the client companion above.

Until decided, this tree is (B).
