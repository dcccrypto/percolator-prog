# dev-gate ABI — beta gate + open-staleness (v22dev items 3 and 5)

## Creation bond: current behaviour (devnet beta setting; mainnet bond economics not decided)

Everything about the creation bond in this file is a devnet beta setting. The bond size, who gets a
forfeited bond and when a bond is forfeited have not been decided for mainnet. Owner decision,
13 Dec 2026: devnet-only bond behaviour approved; mainnet bond economics undecided. Where an older
round below says otherwise, this summary wins.

- Posting: InitMarket takes a bond in SOL into the market record. Default 1 SOL, set by the gate
  admin within 0.1 to 100 SOL.
- Refund: RELEASE returns bond and rent to the creator when the market resolved cleanly (not abandoned,
  winners paid at par). `CloseSlab` is refused while the bond is held.
- Keeper outage never forfeits (RC5-6). A market whose oracle the protocol keeper pushes is never
  "abandoned" because the keeper stopped.
- Abandonment forfeits only when a resolve horizon is set. If the creator pushes the oracle, the bond is
  forfeited on abandonment only if the market's permissionless-resolve horizon is non-zero and the oracle
  had been dead at least that long. Every market starts with the horizon at 0, so by default a dead
  creator-pushed oracle does not forfeit. The market authority can set it (tag 38).
- EVICT (op 7, anyone) forfeits the bond to the bond treasury on a live market with no position, no user
  money and older than its idle horizon (default 1,512,000 slots, about 7 days).
- Not every market can be evicted. One atom of user capital blocks EVICT. An LP vault's first deposit locks a
  permanent dead-share floor, so such a market can never be evicted. Its bond stays held and RELEASE still
  applies once the market resolves.
- Beta-gate build only (`--features devnet,beta-gate`); the plain build has none of this.

## CHANGELOG round 10 (832r10, 2026-12-11, after recheck rc-prog832-f2c PASS WITH NOTES 8.00) — doc / comment only

Lead call RC22. No logic, ABI, error code or image change (`.text` / `.rodata` identical to round 9).
1. **Admission is all-or-nothing (RC22-1).** A rescue or cure top-up of at most the exempt amount (the IM shortfall at the program's last-seen price) is never refused. A larger top-up is NOT split: it is judged whole as a deposit with new money and is refused whole (141 / 142 / 143; 145 without the suffix) when that fails (143: the market's vault would pass its TVL cap). Clients send at most the requirement. Where an older entry below says "the part above", read it with this rule (round 9 scope).
2. **Older dated entries (RC22-2).** Round 4 and round 3 items that say "never refused" now carry a one-line pointer to this scope.
3. **Two-signer NoCpi (RC22-3).** In TradeNoCpi / BatchTradeNoCpi, a trade in which the counterparty's side opens is gated on that side, so the trade can be refused (140 / 141 / 144 / 145 / 147 / 149, the open-check codes; never 142 / 143, which are money-in caps) even though the user's own side only reduces. The user's own exit paths (TradeCpi against the LP, close, withdraw) are never gated.

## CHANGELOG round 9 (832r9, 2026-12-11, after recheck rc-prog832-f2b FAIL 7.20) — doc / comment only

Lead call RC18. No logic, ABI, error code or image change (`.text` / `.rodata` identical to round 8).
1. **No SDK crank prepend (RC18-1).** sdk#831 is dropped: a crank prepended to a rescue can liquidate the account it is meant to rescue. Every "the SDK prepends the crank" mention is removed. Neither the SDK nor the app wires a crank into deposits.
2. **Product rule (RC18-2).** A rescue or cure deposit is never refused up to the requirement at the program's last-seen price (stored mark / target / push). After a fresh, not-yet-cranked Hybrid move, a top-up larger than that requirement can be refused whole (141 / 142 / 143; round 10: admission is all-or-nothing, send at most the requirement) until the next crank (keepers crank continuously); then top up again. This is a beta-only, capped-wallet residual. Post-RC option: read the Hybrid feed inside the gate when the instruction carries the oracle account.
3. **Wording (RC18-3).** "never refused" / "whichever way" in the code comments and this ABI now carry that scope; the cure row now states the IM-shortfall-only formula.

## CHANGELOG round 8 (832r5 round 8, 2026-12-11, after fresh council rc-prog832-f2 PASS WITH NOTES 8.00) — doc / comment only

Lead call RC16-1 and RC16-3. No logic, ABI, error code or image change.
1. **Hybrid rescue scope (RC16-1).** The rescue price span covers any move the stored mark / engine target / keeper push can reach. A fresh, not-yet-cranked Hybrid (Pyth) feed read is outside it: a rescue sized to the bound can fall short by that move. Residual. See round 9 below for the product rule; no client prepends a crank.
2. **Unsettled K/F (RC16-3).** The bound and the cure exemption read the account's stored pnl and fee credits; K/F not yet settled into the account is not counted (same residual class: crank first).
3. The stale `BetaClass::Cure` comment ("close residual plus the IM shortfall") now says IM shortfall only.

## CHANGELOG round 7 (read first — 832r5 round 7, 2026-12-11, after council rc-prog832-r3 PASS WITH NOTES 8.00) — CURRENT ABI

Beta-gate build only. Lead call RC13 (rc1210). No new error code, no new account, no wire change.

1. **Cure exempt = the IM shortfall only (r3 LOW 1).** A CureAndCancelClose deposit is never refused up to `im_shortfall(req, capital, pnl, fee_credits)` at the program's last-seen price (see round 9), computed ALSO when the portfolio is flat. The round-6 `cure_exempt = residual + shortfall` is gone: the shortfall already counts `|min(pnl, 0)|`, which the engine keeps at or above the close residual (and the engine's cure check is `equity + deposit >= IM requirement`), so the residual was counted twice on a positioned account (about R atoms past every cap), while a flat account with fee debt F got only R and its R + F cure could be refused. Tests: `beta_r7_cure_on_an_open_leg_is_exempt_only_to_the_im_shortfall` (capital 0, pnl = −3.0, long 50 at 1.0: exempt 8.0 = IM 5.0 + loss 3.0; one atom more 141), `beta_r7_flat_cure_with_fee_debt_is_never_refused` (R + F admitted with every gate shut). The round-6 cure test now seeds the real bankrupt-close state (capital 0, pnl = −R).
2. **EWMA mark in the rescue span (r3 LOW 2).** Each leg's span also takes the profile's `mark_ewma_e6` when the crank stages it as the next target (EWMA_MARK, AUTH_MARK, Hybrid). A trade moves the EWMA mark without touching the pushed target, so the next crank's price could sit outside the round-6 span. Test `beta_r7_rescue_after_an_ewma_mark_move_is_never_refused` (mark 0.5 under a 1.0 target: the 21.5 rescue is admitted with every gate shut); Kani `kani_price_span_covers_any_move` now picks the next target among target / push / mark.
3. **Pending charges in the rescue bound (r3 note 3).** The bound adds `pending_charges_hi`: the maintenance fee since the account's `last_fee_slot` at the higher of the current and checkpointed previous rate, plus per leg one accrual segment (`min(now − slot_last, max_accrual_dt_slots)`) of `max_abs_funding_e9_per_slot + rent_max_e9_per_slot` on the notional at the leg's highest span price (ceil). Test `beta_r7_rescue_bound_counts_the_pending_maintenance_fee` (10/slot over 1,000 slots: R + 10,000 admitted, one atom more 141); Kani `kani_pending_charges_cover_the_fee` (division-free: exactly the fee when no segment is priced, never below it) and unit `pending_charges_cover_the_segment_randomised` (400k legs: at least the exact fee + funding + rent at any span price). Residual (documented): accrual beyond one segment on an asset nobody cranked is not in the bound (crank first, or reduce / close: never refused); favourable funding is counted as adverse, so an uncounted no-suffix rescue can exceed the real need by up to one segment of funding + rent on top of the round-6 span residual.

## CHANGELOG round 6 (832r6, 2026-12-11, after council rc-prog832-r2 FAIL 7.00)

Beta-gate build only. Lead call RC11 1-3 (rc1210). No new error code, no new account, no wire change.

1. **Rescue bound over the whole price span (RC11-1).** Per leg the IM upper bound now takes the HIGHEST of the effective price, the engine target and the keeper-pushed target, plus the lag notional over `highest − lowest` of those three (+1 rounding atom per leg whose prices differ). A keeper push BELOW the engine target (adverse for a long) used to be dropped (`max(target, push)`), so the rescue the next crank needs could be refused 141/142. Kani `kani_price_span_covers_any_move` (every pre- and post-crank price lies in the span; adverse lag + realised move fit in it); unit `im_bound_covers_the_post_crank_need_randomised` (400k legs: IM at the new price + adverse lag + realised move ≤ bound).
2. **CureAndCancelClose (tag 42) is gated money-in (RC11-2).** Its `optional_deposit` is a rescue up to the close ledger's `residual_remaining` plus the portfolio's IM shortfall (`beta_gate_v22::cure_exempt`; superseded in round 7 / 10: IM shortfall only, all-or-nothing); anything beyond is judged exactly like a Deposit: suffix `gate, entry(owner) (w)` (else **145**), allowlisted (**141**), wallet cap (**142**), market cap after the body (**143**). With the suffix the whole amount is counted. A cure with `optional_deposit = 0` is never gated. Clients: append the Deposit suffix to a cure that carries money.
3. **Documented residuals (RC11-3).** (a) A rescue without the suffix is uncounted. It is bounded by the gate's bound, which can exceed the engine's real need by up to `|q| × (highest − lowest)` per leg plus the IM difference between the highest and the actual price (both directions of the span are counted). (b) One atom of user capital keeps a market out of EVICT (153): an allowlisted wallet can hold up to 8 markets non-evictable this way; the creation bond stays held and RELEASE still applies once the market resolves. Accepted for the beta (lead call RC11-3).

## CHANGELOG round 5 (fix832 r5, 2026-12-10, after council rc-prog832-fresh FAIL 7.36)

Beta-gate build only. Lead calls RC5 1-7 (rc1210). No new error code, no new account, no wire change; behaviour changes only.

1. **EVICT ignores insurance (RC5-1).** Op 7's "no user money" test no longer counts the domain insurance budget or reserved insurance credit: insurance in any form (tag 9 TopUpInsurance, tag 56 TopUpInsuranceDomain, the tag-40 activation fee) is a donation to the market. A 1-atom top-up no longer holds a slot. After EVICT the insurance stays in the resolved market (tag 41 / 57 for its insurance authority). User money is now: capital, positive PnL, live backing, provider earnings, or accounted vault above insurance.
2. **Positioned deposits (RC5-2).** Only a Deposit that is at most the amount that brings a positioned portfolio up to its initial margin is a rescue (round 10: all-or-nothing, a larger deposit is judged whole as new money) (`beta_gate_v22::im_shortfall` over `im_requirement_hi`: per leg the IM at max(effective, target) price plus the |effective − target| notional; equity = capital + min(pnl, 0) − |fee_credits|). A rescue (up to the requirement at the program's last-seen price, see round 9) is not refused by the wallet cap, market cap, delisting, full slots or a missing suffix. Anything beyond the shortfall is new money: suffix required (else **145**), allowlisted (**141**), wallet counted total minus the rescue part ≤ cap (**142**), vault minus the rescue part ≤ market cap (**143**). With the suffix the whole deposit is counted in the entry. Round 4's "every positioned top-up exempt" is gone. Clients: send the gate suffix on every Deposit; "top up to margin" = the shortfall.
3. **Every tag classified (RC5-3).** `processor::beta_class` is an exhaustive match on `Instruction` (no wildcard): a new or upstream-synced tag fails to compile until classified. Tags 9 / 56 (donations), 40 (asset lifecycle) and 59 (activation fee level) are classified Exempt; behaviour for all existing tags is unchanged except items 1, 2, 4, 7.
4. **LP economics only in the LPs' favour once money is in (RC5-4), 150.** On a market with any user money (item 1's test) or any position: tag 86 UpdateFeeSplit may not raise `creator_share_bps` nor lower `lp_share_bps`; UpdateFeeRedirectPolicy (`redirect_bps`) is lower-only; tag 99 SetVaultLpRisk (both forms) may only lower `vault_lp_max_lev_bps` (to a nonzero value), lower `alloc_alpha_bps`, raise `alloc_buffer_bps`; every other field (skew, `lev_cap_q`, `lev_max_imr_bps`, approved matcher, cushion) unchanged; a dial change on a market whose dials were never set is refused. Before any money: unchanged.
5. **Keeper outage never forfeits (RC5-6, devnet RC default).** RELEASE's "abandoned" (bond forfeited) no longer applies when any asset's oracle is AUTH_MARK / EWMA_MARK with the gate's `mark_pusher` as oracle authority. A creator-pushed oracle that dies forfeits only when the market's permissionless-resolve (stale) horizon is set; every market starts with it 0, and then a dead creator oracle does not forfeit (`beta_gate_v22::abandoned_forfeits`: `stale_horizon != 0 && oracle_dead_slots >= stale_horizon && !keeper_pushed`). Exits still work with horizon 0. Devnet beta setting; mainnet bond economics not decided.
6. **Maintenance fee ceiling (RC5-7), 147.** InitMarket (all forms) `maintenance_fee_per_slot` ≤ **10** atoms/slot (`BUILD_MAX_MAINTENANCE_FEE_PER_SLOT`), and tag 55 UpdateMaintenanceFeePerSlot above 10 is refused on the beta, traded or not. `max_trading_fee_bps` ceiling 1,000 is now pinned by tests.
7. **Runbook (RC5-5).** Before any rollback to a plain build, drain every bond (RELEASE resolved markets, EVICT idle ones). EVICT needs the market account WRITABLE (145 otherwise). `docs/beta-gate-runbook.md` §3.

Allocation claims added: none (reuses 141-153).

## CHANGELOG round 4 (fix832, 2026-12-08 ~15:30, after council prog832r3 FAIL)

Beta-gate build only. Orchestrator calls (under Khubair's 7 Dec 21:30 delegation): an idle EMPTY user market can be evicted by anyone with its bond forfeited; a clean CloseSlab never forfeits the creator's bond; margin top-ups of a positioned portfolio are never refused (superseded by the round 9 / 10 scope: only up to the requirement at the last-seen price, all-or-nothing); a conservative gate fee ceiling. Runbook (bootstrap / rollback / migration): percolator-prog `docs/beta-gate-runbook.md`.

1. **New tag 127 op 7 `EVICT`** — `[127][7]`, no payload, **no signer (permissionless)**. Accounts exactly like RELEASE: `[0]` gate (w) · `[1]` market (**w**) · `[2]` market_record (w) · `[3]` creator_record (w) · `[4]` creator wallet (w) · `[5]` bond treasury (w). Succeeds only when the market is LIVE, holds **no position** (OI, stored, stale or pending, any side, any asset), holds **no user money** (trader capital, positive PnL, backing / LP / Earn / junior money, budgeted insurance; plain donated insurance does not count) and `now >= record.created_slot + record.idle_evict_slots`. Effect: the market is **resolved**, its live slot is freed (gate + creator counts −1), the **bond goes to the bond treasury (forfeited)**, the record's rent to the creator, the record is emptied. Otherwise **153**.
2. **CloseSlab (tag 13) on the gated build carries the market record LAST:** `… existing accounts …, ["beta_market", market] (w)`. Missing / wrong → **145**; record still holds the bond → **152**. Send **`[op 6 RELEASE, CloseSlab]` in one transaction** (RELEASE settles at once on a terminal-empty market; clean → bond + rent to the creator). A settled record (lamports 0) or no record passes.
3. **New errors:** **152 `BetaBondUnsettled`** ("Settle the creation bond first (RELEASE), then close."), **153 `BetaNotEvictable`** ("This market is not idle/empty, or not old enough to evict.").
4. **InitMarket (all four forms): `max_trading_fee_bps` must be ≤ 1,000 (10%)** or **147**. Growth launches with `max = base + 600` fit while `base ≤ 400`.
5. **SET_LAUNCH (op 4) wire +8 B:** `… bond_treasury[32] · idle_evict_slots u64 · count u8 · count × mint[32]` = **123 + 32×count B** (was 115). `idle_evict_slots`: 0 = 1,512,000 slots (~7 days); else within **216,000 … 1,512,000** (admin may only shorten). Each market keeps the horizon it was born with.
6. **Layouts:** gate v3 unchanged size; **`128..136 idle_evict_slots u64`** (was reserved). **Market record version 2** (same 112 B): **`80..88 created_slot u64`, `88..96 idle_evict_slots u64`** (were reserved). Round-3 v1 records do not decode (fresh program ID only — no migration; devnet decision).
7. **Deposit (margin top-up) into a POSITIONED portfolio is not refused by the gate, up to the requirement at the program's last-seen price (round 9):** not by the wallet cap (142), full slots, a delisted wallet, a missing entry, or a missing gate suffix. Still counted when possible, so later deposits into FLAT portfolios see it. A flat-portfolio Deposit is unchanged (suffix required, 141/142/143).
8. **Fee rule:** a fee RAISE on a market whose full view does not read now returns 145 (was waved through). Unchanged otherwise.
9. **Client work list (dev-app / SDK / keeper):** (a) InitMarket 4-account suffix + bond + rent + fee ceiling; (b) op-4 encoder 123 B; (c) op 6 RELEASE and op 7 EVICT builders; (d) CloseSlab builder appends the record and sends `[RELEASE, CloseSlab]`; (e) error copy 147–153; (f) **exits never append the gate suffix** (TradeCpi reduce/close, Withdraw) — required for a safe rollback; (g) optional keeper / bot sweep: RELEASE every resolved market, EVICT every idle empty one; (h) decode market record v2 (`created_slot`, `idle_evict_slots`) to show "evictable after".

Allocation claims added: errors 152, 153; tag 127 op 7 (percolator-ops#158).

## CHANGELOG round 3 (fix832, 2026-12-08 ~13:00, after council prog832r2 FAIL)

Beta-gate build only. Orchestrator product calls (under Khubair's 7 Dec 21:30 delegation): live-market counting + a refundable creation bond + a per-creator LIVE limit of 3; trade-path fees only go DOWN once a market has traded.

1. **Creation bond (InitMarket, all four forms).** The InitMarket suffix gains one account: `gate (w), creator_record (w), market_record (w), system program`. `market_record` = `findProgramAddress(["beta_market", market])`. The creator pays the record's rent (96 + 16 B, about 0.0017 SOL) **plus the bond** (native SOL lamports) into it. Bond = gate `creation_bond_lamports`, 0 = default **1 SOL (1,000,000,000 lamports)**; the admin may set it within **0.1–100 SOL** (never off). A wallet that cannot pay it cannot create a market. A record that already exists for that market key is refused (145).
2. **Market limits count LIVE markets.** `gate.markets_live` (was `markets_created`, same offset) and `creator_record.markets` go +1 at InitMarket and −1 when the market is released (item 3). Per creator: 3 live; deployment: 50 live (both tighten-only, unchanged values). Error 148 text: "already holds N LIVE markets".
3. **New tag 127 op 6 `RELEASE`** — `[127][6]`, no payload, **no signer (permissionless)**. Accounts: `[0]` gate (w) · `[1]` market (ro) · `[2]` market_record (w) · `[3]` creator_record of the record's creator (w) · `[4]` creator wallet (w) · `[5]` bond treasury (w). Two phases:
   - **A — slot back:** once the market is **Resolved** (or CloseSlab-closed) — it can no longer be traded or deposited into — the gate and creator live counts drop by 1, once (record flag `released`).
   - **B — bond:** once no position, OI, pending or stale leg is left on any side (claims settled), or the market is closed. **CLEAN** (Resolved, NOT abandoned, winners paid at par) → the whole record (bond + rent) goes to the creator. **UNCLEAN** → the bond goes to the bond treasury (`bond_treasury`, else the gate admin) and only the rent to the creator. Abandoned = the oracle had been dead for at least the market's permissionless-resolve horizon when it resolved. (Superseded by round 5 item 5: never for a keeper-pushed oracle, and only when the horizon is non-zero.) Not at par = payout ledger halted or rate < 1, or (before any claim) junior pool < winners' positive-PnL bound. A market CloseSlab-closed before its bond settled forfeits (release it right after resolution; anyone can).
   - The record is emptied (lamports 0, body zeroed) when the bond settles: a second RELEASE gets 145 and pays nothing. Live market, or phase A done and positions left: **151**.
4. **New errors:** **150 `BetaFeeRaise`** (see 5), **151 `BetaMarketNotTerminal`** (RELEASE too early).
5. **Fees only go down once a market has traded.** On a market with any open interest, stored position, pending or stale leg, or ANY accrued trade fee (protocol / LP / insurance fee legs > 0), these may not RAISE their value (150); lowering or keeping is always allowed; before the first trade any value the handler accepts is allowed:
   - `UpdateTradeFeePolicy` (tag 55, base trade fee),
   - `UpdateBackingFeePolicy` (backing-domain trade fee, per domain),
   - `UpdateMaintenanceFeePerSlot` (tag 88).
   No suffix needed (it reads the market). Exits signed at the old fee always clear after a lowering.
6. **TopUpBackingBucket (tag 24) is now gated** like an LP deposit: suffix `gate, entry([0] signer)`; allowlisted (141), and after the body the market vault ≤ cap (143). Missing gate → 145. (`WithdrawBackingBucket` stays ungated — an exit.)
7. **SET_LAUNCH (op 4) wire changed:** two fields inserted before `count`: `… mark_pusher[32] · creation_bond_lamports u64 · bond_treasury[32] · count u8 · count × mint[32]` = **115 + 32×count B** (was 75 + 32×count).
8. **Layouts:** gate **version 3, 432 B** (body 416): `120..128 creation_bond_lamports u64`, `200..204 markets_live u32`, `368..400 bond_treasury`, `400..416` reserved. Creator record **version 2** (same 64 B; `markets` = LIVE). **New market record kind 23**, `["beta_market", market]`, **112 B** (§2.4).
9. **Suffix search:** the program now finds the gate among the **last 4** accounts (InitMarket's suffix is 4 long). Other suffixes unchanged.
10. **Per-market TVL cap claim corrected (council finding 3):** a positioned margin top-up stays exempt (margin defence is never refused; superseded by the round 9 / 10 scope: up to the requirement at the last-seen price, all-or-nothing), so a vault CAN exceed its cap by margin top-ups, each counted against its wallet cap. Behaviour unchanged.

Allocation claims added: errors 150, 151; account kind 23. (146 stays retired.)

## CHANGELOG round 2 (fix832, 2026-12-08, after council prog832 FAIL)

Every change below is to the **beta-gate build only** (`--features devnet,beta-gate`) unless it says otherwise. Item 3 (§4, error 140) is unchanged except for Hybrid on the beta image.

**Owner call behind it:** markets are PERMISSIONLESS and user-launched with TIGHT CAPS. The gate limits what a creator or depositor can SET, never WHO can create a market. Fronting is forced off.

1. **Error 146 `BetaAdminOnly` is RETIRED.** It is never emitted. There is no admin check on any InitMarket form (InitMarket / V19 / LotV22 / V22). Do not reuse 146.
2. **New errors:**
   - **147 `BetaLaunchRule`:** a launch parameter or an oracle is outside the beta rules.
   - **148 `BetaMarketLimit`:** a market-count limit is reached.
   - **149 `BetaOiCap`:** an open would push a side's OI over the gate cap.
3. **143 renamed and changed:** `BetaGlobalDepositCap` is now **`BetaMarketTvlCap`**. It is a per-market cap on the real vault token balance, not a global counter.
4. **145 narrowed:** it no longer means "unset side OI cap". It now means only: gate accounts missing or bad, a bad op / payload / signer, or tag 127/128 on a plain build.
5. **InitMarket (all four forms) needs a public suffix:** `gate (w), ["beta_creator", creator] (w), system program`. Only the creator signs. The creator pays about 0.0013 SOL rent for its creator record on its first market.
6. **InitMarket parameter bounds (147).** These are the build bounds; the admin can only tighten them:
   - `max_front_bps` must be 0. The current wire can't carry it, and a fronting trailer is refused.
   - `initial_margin_bps` ≥ 1,000, i.e. max 10x.
   - `maintenance_margin_bps` ≥ 500.
   - The collateral mint must be on the gate's list, with the gate's decimals.
7. **Market limits (148):** at most 3 markets per creator, and at most 50 per deployment. The admin can only tighten both.
8. **Oracle rule (147, enforced at the first OPEN):**
   - The asset's mode must be Hybrid, EWMA_MARK or AUTH_MARK. Manual is never allowed.
   - A pushed mark (AUTH_MARK or EWMA_MARK) must be pushed by the gate's `mark_pusher` (the protocol keeper).
   - The creator hands the oracle authority over with tag 65, kind 4. The keeper co-signs. No admin is involved.
9. **Side OI cap needs no admin transaction.** An unset tag-93 cap no longer blocks opens. Opens may not grow a side above the gate's `side_oi_cap_q`; 0 means the build ceiling of 1e10 q (10,000 base units). Over it: 149.
10. **Per-wallet cap is now state-derived:**
    - The entry counts up to 8 portfolios.
    - Each count is the lower of what was deposited and that portfolio's current capital.
    - It is synced down at every Deposit, at a Withdraw that carries the suffix, and by ANYONE through the new **tag 127 op 5 `SYNC`** (no signer).
    - The global counter is gone.
11. **New tag 127 op 4 `SET_LAUNCH`** (admin) and **op 5 `SYNC`** (permissionless). See §3.
12. **Per-market TVL cap (143)** applies after:
    - a trader Deposit into a FLAT portfolio;
    - DepositToLpVault (75);
    - DepositJuniorTranche (96);
    - BondDeposit (108).

    It does not apply to a positioned margin top-up, RescueDeposit (112), insurance / backing top-ups, or CureAndCancelClose.
13. **RescueDeposit (112) now needs the allowlist** and the `gate, entry` suffix.
14. **Margin top-ups are allowed even when delisted.** A Deposit into a portfolio that holds a position:
    - is accepted from a wallet with an entry even if `allowed = 0`;
    - is exempt from the market cap;
    - still counts against the wallet's own cap.
15. **Hybrid on the beta image:** opens are bounded by default to 150 slots, and the gate can only tighten that. After-hours opens are off on the beta. The plain build is unchanged.
16. **UpdateBaseUnitMints (tag 60)** on the beta image needs the gate suffix (`gate`), and every non-zero mint must be on the gate's list (147).
17. **Account layouts changed:**
    - gate is version 2, 400 B;
    - entry is version 2, 480 B;
    - new creator record, kind 22, 64 B.
18. **Build marker:** the gated image carries `PERCOLATOR_BUILD_FLAVOR=devbeta.`; the plain devnet image carries `devnet..`. `scripts/check-beta-sbf.sh gated|plain <so>` checks which is which. `beta-gate` without `devnet` does not compile.
19. **Gate creation is now two steps:**
    - INIT, op 0, by the upgrade authority;
    - SET_LAUNCH, op 4, by the admin.

    No market can be created between the two (147: no collateral mint allowed yet).

Allocation claims, updated:
- errors 140–145 and 147–149;
- 146 retired;
- tags 127 (ops 0–5) and 128;
- account kinds 20–22.

Recorded in the percolator-ops ledger `v22-allocations.md`, fix832 section.

---

**Status:** FROZEN again for app work as of 2026-12-08 (round 4), fix832. Current ABI = CHANGELOG round 4 + rounds 3 and 2 below. Implemented and tested in PRs dcccrypto/percolator-prog **#831** (item 3) and **#832** (item 5, stacked). Both need a council PASS before merge; any council-driven change will be listed in the CHANGELOG above. Owner: seat `fix-fix832` (was `dev-gate`).
**For:** `dev-app` (items 14, 15), `dev-keeper`, SDK.
**Wrapper:** `dcccrypto/percolator-prog`, base `feat/v22-rc23-2026-10-22`.
**Build:** the devnet beta RC is built `cargo build-sbf --features devnet,beta-gate`. A build without `beta-gate` enforces item 3 only; it refuses tag 127 (every op) and tag 128 with `145`.

---

## 1. Errors (`ProgramError::Custom(n)`)

| n | name | when | app copy (suggested) |
|---|---|---|---|
| 140 | `OracleStaleOpen` | A fill would **open or grow** a signing side's position, and the asset's last good oracle/mark is older than the bound (§4). | "Prices are delayed. New positions are paused; you can still reduce, close and withdraw." |
| 141 | `BetaNotAllowlisted` | The signer has no allowlist entry, or `allowed = 0`. Applies to a trader Deposit into a flat portfolio, an Earn / LP / junior / bond / rescue deposit, or an opening fill. | "This wallet is not on the beta list yet." |
| 142 | `BetaWalletDepositCap` | The wallet's counted deposits would exceed its cap, or all 8 of its portfolio slots are in use. | "Deposit limit for this wallet reached ({cap})." If slots are full: "Withdraw from or close one of your other portfolios first." |
| 143 | `BetaMarketTvlCap` | After the deposit, this market's vault would hold more than `market_tvl_cap_atoms`. | "This market is full right now." |
| 144 | `BetaReduceOnly` | The protocol reduce-only switch is on and the fill opens. | "Trading is in reduce-only mode. You can still close and withdraw." |
| 145 | `BetaGateInvalid` | A required gate account is missing or wrong; a bad tag-127/128 op, payload or signer; or tag 127/128 on a non-gated build. | "Transaction was built incorrectly (gate accounts)." This is a client bug. |
| 146 | — **retired** | Never emitted. | — |
| 147 | `BetaLaunchRule` | **InitMarket:** fronting not 0; `initial_margin_bps` < 1,000 (over 10x); `maintenance_margin_bps` < 500; collateral mint not on the list or wrong decimals; `max_trading_fee_bps` > 1,000 (round 4). **UpdateBaseUnitMints:** a mint not on the list. **Open:** the asset's oracle is not allowed (Manual, a mode the gate turned off, or a mark not pushed by the gate's keeper). | Create form: "Leverage up to 10x, maintenance ≥ 5%, collateral {list}." Trade: "This market's price feed is not approved for the beta yet." |
| 148 | `BetaMarketLimit` | This creator already holds `max_markets_per_creator` LIVE markets (3), or the deployment holds `max_markets_total` LIVE markets (50). A released market (op 6) frees its slot. | "You have {n} live beta markets — resolve one to launch another." / "The beta is full for new markets right now." |
| 149 | `BetaOiCap` | The open would grow this asset's long or short open interest above the gate's `side_oi_cap_q`. | "This market's open-interest limit is reached. Try a smaller size." |
| 150 | `BetaFeeRaise` | A fee update (tag 55 base fee, backing fee, tag 88 maintenance fee) would RAISE a fee on a market that has traded. | Creator console: "Fees can only be lowered once the market has traded." |
| 151 | `BetaMarketNotTerminal` | Tag 127 op 6 RELEASE on a live market, or after its slot was freed while positions are still open. | "This market is still live / still has open positions." |
| 152 | `BetaBondUnsettled` | Round 4. CloseSlab on a gated market whose market record still holds the bond. | "Settle the creation bond first (RELEASE), then close." |
| 153 | `BetaNotEvictable` | Round 4. Tag 127 op 7 EVICT on a market that is not live, has a position or user money, or is younger than its idle horizon. | "This market can't be evicted (in use, or not idle long enough)." |

The "opens" definition is the same everywhere, and matches the engine's own route classification. A fill **opens** a side if:
- it attaches a new position from flat;
- it flips the position;
- or it grows |position| on the same side.

A partial reduce and a close to exactly 0 are **not** opens.

Which side is checked:
- **TradeCpi / BatchTradeCpi / EvictAndTradeCpi:** only the taker (account_a). The matcher LP is never checked.
- **TradeNoCpi / BatchTradeNoCpi:** both signers.
- **Forced closes:** never checked.

Order of the open checks: gate present (145), reduce-only (144), allowlisted (141), oracle rule (147), side OI cap (149), staleness (140).

---

## 2. Accounts (PDAs, owner = wrapper program)

Every PDA starts with the 16-byte wrapper header: `MAGIC u64 | VERSION u16 | kind u8 | 5×0`. All integers are little-endian. Decoding is strict: wrong version, non-zero reserved bytes, or broken invariants mean the account is invalid.

### 2.1 Gate — `["beta_gate"]`, kind 20, **432 bytes** (header 16 + body 416), version 3 (round 3)

| body off | field | type | notes |
|---|---|---|---|
| 0 | version | u8 | 3 |
| 1 | flags | u8 | bit0 = REDUCE_ONLY. Other bits must be 0. |
| 2 | bump | u8 | PDA bump |
| 3 | allowed_oracle_modes | u8 | Bit per mode: 1 = Hybrid, 2 = EWMA_MARK, 3 = AUTH_MARK. 0 means all three. Bit 0 (Manual) can never be set. |
| 4 | collateral_mint_count | u8 | 0..=4 |
| 5 | collateral_decimals | u8 | Decimals every allowed mint must have. |
| 6..8 | reserved | 0 | |
| 8..40 | admin | Pubkey | Sets limits, flags and launch rules; rotates roles. **No market-creation power.** |
| 40..72 | allowlist_authority | Pubkey | Can only write allowlist entries. Cannot move funds. |
| 72..104 | guardian | Pubkey | Can only turn REDUCE_ONLY **on**. |
| 104..120 | market_tvl_cap_atoms | u128 | Per-market cap on the vault token balance. 0 means no capped money-in is possible. |
| 120..128 | creation_bond_lamports | u64 | Round 3. 0 = 1 SOL; else 0.1–100 SOL. |
| 128..136 | idle_evict_slots | u64 | Round 4. 0 = 1,512,000; else 216,000..=1,512,000 (admin may only shorten). |
| 136..152 | default_wallet_cap_atoms | u128 | Applies when an entry's cap is 0. |
| 152..160 | max_open_oracle_age_slots | u64 | 0 = build default (150). Can only **tighten**. |
| 160..176 | side_oi_cap_q | u128 | Per-side OI cap in q. 0 = build ceiling 1e10. Tighten-only. |
| 176..184 | min_initial_margin_bps | u64 | 0 = 1,000. Tighten-only (a value below 1,000 reads as 1,000). |
| 184..192 | min_maintenance_margin_bps | u64 | 0 = 500. Tighten-only. |
| 192..196 | max_markets_per_creator | u32 | 0 = 3. Tighten-only. |
| 196..200 | max_markets_total | u32 | 0 = 50. Tighten-only. |
| 200..204 | markets_live | u32 | LIVE markets (round 3: −1 at op 6 RELEASE). |
| 204..208 | reserved | 0 | |
| 208..240 | mark_pusher | Pubkey | The protocol keeper. A pushed-mark asset is openable only if its oracle authority is this key. Zero means no pushed-mark asset is openable. |
| 240..368 | collateral_mints | 4 × Pubkey | The first `collateral_mint_count` are set; the rest are zero. |
| 368..400 | bond_treasury | Pubkey | Round 3. Receives forfeited bonds; zero = the admin. |
| 400..416 | reserved | 0 | |

### 2.2 Allowlist entry — `["beta_allow", wallet]`, kind 21, **480 bytes** (header 16 + body 464), version 2

| body off | field | type | notes |
|---|---|---|---|
| 0 | version | u8 | 2 |
| 1 | allowed | u8 | 0 / 1 |
| 2 | bump | u8 | |
| 3..8 | reserved | 0 | |
| 8..40 | wallet | Pubkey | |
| 40..56 | cap_atoms | u128 | 0 = gate `default_wallet_cap_atoms` |
| 56..72 | deposited_atoms | u128 | The sum of the slots' `counted`. |
| 72..456 | slots | 8 × { portfolio Pubkey, counted u128 } | A free slot is all zero. A used slot has counted > 0 and a unique portfolio. |
| 456..464 | reserved | 0 | |

### 2.3 Creator record — `["beta_creator", creator]`, kind 22, **64 bytes** (header 16 + body 48), version 2

| body off | field | type |
|---|---|---|
| 0 | version | u8 (2) |
| 1 | bump | u8 |
| 2..8 | reserved | 0 |
| 8..40 | creator | Pubkey |
| 40..44 | markets | u32 — LIVE markets (round 3) |
| 44..48 | reserved | 0 |

The creator record is created by the creator's own first gated InitMarket, and the creator pays its rent.

### 2.4 Market record — `["beta_market", market]`, kind 23, **112 bytes** (header 16 + body 96), version 2 (round 4)

| body off | field | type |
|---|---|---|
| 0 | version | u8 (2) |
| 1 | bump | u8 |
| 2 | released | u8 (0/1: the live slot was given back) |
| 3..8 | reserved | 0 |
| 8..40 | creator | Pubkey |
| 40..72 | market | Pubkey |
| 72..80 | bond_lamports | u64 (what was paid) |
| 80..88 | created_slot | u64 (round 4) |
| 88..96 | idle_evict_slots | u64 (round 4: the horizon the market was born with) |

Created and funded (rent + bond lamports) by the market's own gated InitMarket. Emptied (lamports 0, body zero) by op 6 RELEASE when the bond settles, or by op 7 EVICT. "Bond held" = the account exists with a valid body.

What the app should show:
- **"You're on the list":** the entry exists and `allowed == 1`.
- **Wallet room:** `cap − deposited_atoms`, where `cap = cap_atoms || default_wallet_cap_atoms`. This can be stale-high after a withdraw without the suffix or after a loss. To refresh it, send tag 127 op 5 SYNC with the wallet's slot portfolios, or just deposit (a Deposit syncs its own portfolio first).
- **Market room:** `market_tvl_cap_atoms − vault token balance`.
- **Reduce-only banner:** `gate.flags & 1`.
- **Create page:** creator markets left = `min(max_markets_per_creator || 3, 3) − record.markets` (LIVE); deployment markets left = `min(max_markets_total || 50, 50) − markets_live`; bond = `creation_bond_lamports || 1 SOL`.

---

## 3. Instructions

### Tag 127 `BetaGate` — `[127][op u8][payload]`

| op | name | payload | accounts | signer |
|---|---|---|---|---|
| 0 | INIT | `admin[32] allowlist_authority[32] guardian[32] flags u8 market_tvl_cap u128 wallet_cap u128 max_age u64` (137 B) | `[0]` signer (w, pays rent) · `[1]` program data · `[2]` gate PDA (w) · `[3]` system program | the program **upgrade authority** |
| 1 | SET_LIMITS | `flags u8 market_tvl_cap u128 wallet_cap u128 max_age u64` (41 B) | `[0]` signer · `[1]` gate PDA (w) | admin |
| 2 | SET_ROLES | `admin[32] allowlist_authority[32] guardian[32]` (96 B) | same | admin |
| 3 | REDUCE_ONLY_ON | — | same | guardian **or** admin |
| 4 | SET_LAUNCH | `min_im_bps u64 · min_mm_bps u64 · side_oi_cap_q u128 · max_per_creator u32 · max_total u32 · oracle_modes u8 · collateral_decimals u8 · mark_pusher[32] · creation_bond_lamports u64 · bond_treasury[32] · idle_evict_slots u64 · count u8 · count × mint[32]` (123 + 32×count B, count ≤ 4; round 4) | `[0]` signer · `[1]` gate PDA (w) | admin |
| 5 | SYNC | — | `[0]` entry PDA (w) · `[1..]` portfolios (ro), each one of the entry's slots | **none** (permissionless) |
| 6 | RELEASE | — | `[0]` gate (w) · `[1]` market (ro) · `[2]` market record (w) · `[3]` creator record (w) · `[4]` creator wallet (w) · `[5]` bond treasury (w) | **none** (permissionless); see CHANGELOG round 3 item 3 |
| 7 | EVICT | — | `[0]` gate (w) · `[1]` market (**w**) · `[2]` market record (w) · `[3]` creator record (w) · `[4]` creator wallet (w) · `[5]` bond treasury (w) | **none** (permissionless); see CHANGELOG round 4 item 1 |

Rules:
- A wrong signer gets `Unauthorized` (**Custom 8**).
- A zero role, an unknown flag bit, Manual in `oracle_modes`, more than 4 mints, or a duplicate or zero mint gets `145`.
- INIT runs once only, and a second INIT fails. INIT leaves the launch rules empty, so op 4 must follow before any market can be created.
- Only the admin can clear reduce-only, using op 1 with `flags = 0`.
- SYNC only ever **lowers** a slot, to `min(counted, portfolio capital)`. A closed portfolio counts as capital 0. A slot that reaches 0 is freed. A portfolio that is not one of the entry's slots gets 145.

### Tag 128 `BetaAllowlist` — `[128][wallet 32][allowed u8][cap_atoms u128]` (49 B payload)

Accounts: `[0]` allowlist_authority (signer, w, pays rent on create) · `[1]` gate PDA · `[2]` entry PDA `["beta_allow", wallet]` (w) · `[3]` system program.

- It creates the entry (480 B), or updates `allowed` and `cap_atoms`.
- It never touches the counters or slots.
- `allowed` > 1 or a zero wallet gets `145`.

---

## 4. Item 3 — open staleness (every build)

A fill is refused with **140** when it **opens** a checked side (§1) **and** `now − last_good_oracle_slot > bound`.

| Oracle mode | plain build | beta-gate build |
|---|---|---|
| Manual | not gated (no external price) | not openable at all (147, oracle rule) |
| AUTH_MARK, EWMA_MARK | `OPEN_MAX_ORACLE_AGE_SLOTS` = **150 slots** (~60 s) | `min(150, gate.max_open_oracle_age_slots)` if that is nonzero, else 150 |
| Hybrid (Pyth) | **not gated**: keeps its after-hours mode (trade EWMA plus after-hours fee floor past soft-stale) | **same as AUTH_MARK (fix832):** 150, or tighter by the gate. After-hours opens are off on the beta. |

- `now` = max(Clock slot, market `current_slot`).
- `last_good_oracle_slot` advances on PushAuthMark (tag 63), the EWMA authority push, and a Hybrid crank that reads a newer publish.
- **Keeper requirement:** on AUTH_MARK, a push at least every 150 slots, or opens stop. On a gated Hybrid market, a crank at least every 150 slots (or the gate's tighter bound).
- Reductions, closes, withdrawals, resolves and liquidations are never refused for staleness.

---

## 5. Gate enforcement (beta-gate build only) — where to put the gate accounts

Gate accounts go **at the very end** of the account list: after any matcher tail, after a LevGuard, and before nothing.

How the program reads the suffix:
- It finds the gate PDA among the last 4 accounts (round 3), verified by owner, kind and address.
- The 0–3 accounts after it are stripped before the instruction body runs.
- An entry PDA that does not exist yet counts as "no entry", so the app can always append `entry_pda(wallet)` without checking that it exists.
- If there is no gate in the last 4 accounts, nothing is stripped.

Exits never need any of these accounts.

| Instruction | suffix | what is checked |
|---|---|---|
| InitMarket / V19 / LotV22 / V22 | `gate (w), creator_record (w), market_record (w), system program` | **Any signer may create.** Launch rules (147), creator / deployment LIVE limits (148), pays the creation bond into `market_record` (round 3). A missing or wrong suffix gets 145. |
| UpdateTradeFeePolicy (55), UpdateBackingFeePolicy, UpdateMaintenanceFeePerSlot (88) | — | Round 3: a RAISE on a traded market gets 150; lowering always allowed. |
| UpdateBaseUnitMints (60) | `gate` | Every non-zero mint must be on the gate's list (147). |
| Deposit (tag 2) | `gate, entry(owner) (w)` | Allowlisted (141), wallet cap (142), then after the body the market vault ≤ cap (143). Round 5/6/10: a deposit of at most a positioned portfolio's IM shortfall (bound over the effective / target / pushed price span) is a rescue and is never refused up to the requirement at the program's last-seen price, suffix optional. Admission is all-or-nothing: a larger deposit is judged whole as new money and refused whole (141 / 142 / 145) if that fails, so send at most the requirement (after a fresh, uncranked Hybrid move the requirement can have grown; top up again after the next crank). A missing gate on anything else gets 145. |
| CureAndCancelClose (tag 42) with `optional_deposit > 0` | `gate, entry(owner) (w)` | Rounds 6-9: up to the IM shortfall (`im_shortfall` over `im_requirement_hi` + `pending_charges_hi`, computed also when flat; the close residual is inside it, not added) at the program's last-seen price, not refused (no suffix needed); beyond it exactly like a Deposit (145 / 141 / 142 / 143). `optional_deposit = 0`: not gated. |
| Withdraw (tag 3) | *optional* `gate, entry(owner) (w)` | **Never refused.** (v2.2 Withdraw is flat-only: Custom 19 while any leg is open, as before.) If the suffix is present, the counted slot for this portfolio is synced down to its new capital. Without it, the count stays until the next Deposit there or anyone's SYNC. |
| DepositToLpVault (75), DepositJuniorTranche (96), BondDeposit (108) | `gate, entry([0] signer)` | Allowlisted (141). After the body, the market vault ≤ cap (143). |
| RescueDeposit (112) | `gate, entry([0] signer)` | Allowlisted (141). Exempt from the cap. |
| TopUpBackingBucket (24) | `gate, entry([0] signer)` | Round 3: allowlisted (141); after the body the market vault ≤ cap (143). |
| TradeCpi, BatchTradeCpi | `gate, entry(taker)` | Only if the taker **opens**. Checks in §1 order. |
| EvictAndTradeCpi | `gate, entry([1] taker)` | same, for the taker |
| TradeNoCpi, BatchTradeNoCpi | `gate, entry(a), entry(b)` | the same checks, for each signer that opens. Two-signer case (round 10): if the COUNTERPARTY's side opens, the trade is gated on that side and can be refused, even when the user's own side only reduces. The user's exits (TradeCpi against the LP, close, withdraw) are never gated. |
| everything else (incl. every exit, LP/Earn/junior/bond exits, WithdrawBackingBucket, TopUpInsurance*, a CureAndCancelClose without money, crank, liquidation, resolve, claims, op 6 RELEASE) | — | not gated |

- An open with no gate account at all gets **145**.
- A close, a reduce, or a withdraw with no gate accounts **succeeds**.
- A tag-93 `side_oi_cap_q` still tightens a single asset (engine refusal), but it is **not needed**: an unset tag-93 cap no longer blocks anything.

---

## 6. Exit guarantee (tested)

**`tests/dev_gate_beta_gate.rs::beta_exits_succeed_in_every_gate_state`** covers 8 states:
- normal
- reduce-only
- delisted (`allowed = 0`)
- wallet cap full
- market cap full
- oracle stale (1,000 slots)
- side OI cap full (gate cap)
- all of these at once

Each state is first shown to refuse opens with its own error code (144 / 141 / 149 / staleness). Then, with no gate account passed, each of these succeeds:
- TradeCpi reduce
- TradeCpi close
- Withdraw (flat, with and without the suffix)
- owner CloseResolved after ResolveMarket
- a stranger's CloseResolved after the force-close delay
- ResolveStalePermissionless, then claims
- a **margin top-up** into a positioned portfolio, in every state except the wallet's own full cap (142). The test sends at most the exempt amount (the requirement at the last-seen price); a top-up above it is new money and is refused whole (141 / 142 / 143) when the wallet is delisted or full, or the market is at its TVL cap. 142 here is that all-or-nothing refusal, not a refusal of the rescue itself.

**`tests/beta_gate_lp_exits.rs::beta_lp_exits_succeed_in_every_gate_state`** covers 5 states:
- normal
- reduce-only
- depositors delisted
- market cap full
- all of these at once

In each state, with no gate account passed, each of these pays out:
- junior withdraw (97)
- bond request (109) and execute (110) after the cooldown
- Earn request (76 V22) and execute (77) after the cooldown

---

## 7. App checklist (dev-app items 14/15)

1. **Create page is ON** on the gated deployment. Any connected wallet can create a market:
   - Append `gate (w), creator_record(wallet) (w), market_record(market) (w), system program` to InitMarket (round 3). Show the bond ("1 SOL, refunded when you close the market cleanly") and check the wallet holds bond + rent + fees first.
   - Constrain the form to: leverage ≤ 10x (IM ≥ 1,000 bps), maintenance ≥ 500 bps, collateral = one of the gate's mints, no fronting.
   - Show the creator's remaining markets (§2.3).
   - After creation, the creator's flow must:
     - configure the oracle: Hybrid (Pyth), or AUTH_MARK / EWMA_MARK;
     - for a pushed mark, hand the oracle authority to the gate's `mark_pusher` with tag 65 (kind 4, `new_pubkey = mark_pusher`, keeper co-signs).
     - Until then, opens fail with 147.
2. Read the gate PDA. Show:
   - the reduce-only banner (`flags & 1`);
   - market room (`market_tvl_cap_atoms − vault balance`);
   - creation limits.
3. Read the wallet's entry. Show:
   - on the list / not yet;
   - wallet room.
4. Deposit: append `gate, entry(owner) (w)`. A rescue / "top up to margin" sends at most the requirement (the IM shortfall); more is refused whole (round 10).
5. Withdraw: append `gate, entry(owner) (w)`. This syncs the wallet's room straight away.
6. Every TradeCpi: append `gate, entry(wallet)` after any LevGuard. Closes work without them; opens need them.
7. Map errors 140–151 (§1) in `lib/errorMessages.ts`. Remove 146.
7b. Round 3, creator console: after a market is Resolved, offer "Release market" = tag 127 op 6 (anyone may send it; the bond goes to the creator wallet on a clean close). Fee editor: only lower once the market has traded (150).
8. Optional "refresh my room" button: tag 127 op 5 SYNC with the wallet's slot portfolios. Anyone can send it.
9. Maintenance mode must never block exits. The chain does not block them.
10. Compute budget: allow ≥ 200k CU for a gated open. Measured:
    - open: 120k gated vs 91k plain;
    - reduce: 93k vs 86k;
    - Deposit: 47k vs 30k;
    - InitMarket: 42k vs 28k (round 3, incl. the market record + bond transfer);
    - tag 127 op 6 RELEASE: about 10k (clean, slot + bond in one call).
    (Round 3 measurements at prog 1ebb8c56, `beta_cu_report` + `beta_r3_bond_refunded_on_clean_close_only_and_never_twice`.)

---

## 8. SDK / parity notes

- Tag 127 decodes to `BetaGate` (ops 0–3), `BetaGateSetLaunch` (op 4), `BetaGateSync` (op 5) or `BetaGateRelease` (op 6, round 3). The parity spec names all four `BetaGate` (one tag). Tag 128 is `BetaAllowlist`.
- The SDK error enum: `OracleStaleOpen = 140`, 141–145 as above, 147–151 new (150 `BetaFeeRaise`, 151 `BetaMarketNotTerminal` in round 3), 146 removed. 143 is renamed to `BetaMarketTvlCap`.
- PDA derivations, program id = wrapper:
  - gate: `findProgramAddress(["beta_gate"])`
  - entry: `findProgramAddress(["beta_allow", wallet])`
  - creator record: `findProgramAddress(["beta_creator", creator])`
  - market record (round 3): `findProgramAddress(["beta_market", market])`
- The keeper does not need the gate. The crank, pushes, liquidations and resolves are not gated. It must:
  - be the gate's `mark_pusher` for every AUTH_MARK / EWMA_MARK asset (opens are refused otherwise);
  - push the auth mark, or crank a Hybrid, at least every 150 slots, or opens stop with 140.
- Detect a gated program by the flavor marker or the gate PDA's existence. Append gate accounts only on a gated program: a plain image treats a trailing gate PDA on TradeCpi as matcher tail and refuses it.
- **Rollback (ops):**
  - reduce-only ON (guardian) stops all opens immediately;
  - admin ops 1 and 4 adjust caps and rules;
  - a full rollback to the plain image: follow `docs/beta-gate-runbook.md` §3 (reduce-only → clients stop appending the suffix to exits → drain bonds with RELEASE / EVICT → plain upgrade; held bonds are recovered by redeploying the gated image).

---

**FROZEN** — 2026-12-08 (round 4, fix832). Any further change goes in the CHANGELOG at the top first.
