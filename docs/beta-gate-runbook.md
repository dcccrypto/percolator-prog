# Beta gate runbook (devnet `beta-gate` build)

Scope: the `--features devnet,beta-gate` image of this program (`PERCOLATOR_BUILD_FLAVOR=devbeta.`).
Mainnet is out of scope. Module: `src/beta_gate_v22.rs` (pure rules) and the `beta_*` handlers in
`src/v16_program.rs`. ABI for clients: `docs/beta-gate-abi.md` in this repo (CHANGELOG at the
top; round 5 moved it in from the out-of-repo `dev-gate-abi.md`). Written by seat fix832 round 4
(council prog832r3 finding 4); round 5 (council rc-prog832-fresh, lead calls RC5 1-7).

## 0. What the gated build does

- Anyone may create a market. Each InitMarket (all four forms) carries the gate suffix
  `gate (w), ["beta_creator", creator] (w), ["beta_market", market] (w), system program`, and the
  creator pays a refundable creation bond (default 1 SOL) into the market record.
- Launch rules (147): no fronting, max 10x (IM >= 1,000 bps), MM >= 500 bps, allowed collateral
  mint and decimals, `max_trading_fee_bps <= 1,000`, `maintenance_fee_per_slot <= 10` (round 5;
  also every later tag-55 change). Limits (148): 3 LIVE markets per creator, 50 per deployment.
- Traders need an allowlist entry (tag 128). Caps: per-wallet (142), per-market vault (143),
  side OI (149), protocol reduce-only switch (144).
- Fees only go down once a market has traded (150). Once a market holds user money or a
  position, the fee split (tag 86), the fee redirect and the vault-LP risk dials (tag 99) only
  move in the LPs' / traders' favour (150).
- **Creation bond: devnet beta setting; mainnet bond economics not decided.** See the summary at the
  top of `docs/beta-gate-abi.md`. In short: a keeper outage never forfeits. For a creator-pushed
  oracle, abandonment forfeits only when the market's resolve horizon is set (tag 38), and every
  market starts at 0, so by default it does not. EVICT forfeits, but a market with an LP vault
  (permanent dead-share floor) or one atom of user capital cannot be evicted.
- A market gives its slot back when it is Resolved (tag 127 op 6 RELEASE, anyone) or evicted
  (op 7 EVICT, anyone: a LIVE market with no position and no user money that is at least its
  idle horizon old, default 1,512,000 slots, about 7 days). RELEASE refunds the bond on a clean
  close and forfeits it when it is unclean (winners not paid at par, or abandoned as defined above); EVICT always forfeits it. Insurance (tag 9 / 56 donations, the
  activation fee) never blocks EVICT; it stays in the resolved market for its insurance authority
  (tag 41 / 57). A market whose oracle the protocol keeper pushes never forfeits because the
  keeper stopped (round 5 devnet default).
- Exits (reduce, close, withdraw, resolved claims, force closes, LP / Earn / junior / bond exits)
  never need a gate account and are never refused by the gate. A margin RESCUE (a top-up that only
  brings a positioned account up to its initial margin at the program's last-seen price: stored
  mark / target / push) is not refused either. Admission is all-or-nothing (round 10): a top-up
  larger than that requirement is not split, it is judged whole as new money (suffix, allowlist,
  room under both caps) and refused whole if that fails, so send at most the requirement.
  Round 6: the margin bound prices each leg over the whole span of effective / engine-target /
  keeper-pushed prices, so a keeper push in EITHER direction is covered. Round 7: the span also
  takes the staged EWMA mark (a trade moves it), and the bound adds the pending maintenance fee
  and one accrual segment of funding + rent. A CureAndCancelClose deposit is a rescue up to the
  account's IM shortfall (computed also when flat; the close residual is inside it, not added
  again), and new money beyond it.
- Known residuals (accepted for the beta, RC11-3): a rescue sent without the suffix is not
  counted in the wallet's entry and can exceed the engine's real need by up to the price span
  times the position plus one accrual segment of funding + rent counted as adverse; a loss or
  accrual beyond one segment on an asset nobody cranked is not in the bound (crank first); a fresh,
  not-yet-cranked Hybrid feed move is outside the price span (a top-up larger than the
  last-seen requirement can be refused whole, 141 / 142 / 143, until the next crank; keepers crank
  continuously; top up again; no client prepends a crank, it could liquidate the account it
  rescues); K/F not yet settled into the account is not counted (stored pnl only); one
  atom of user capital keeps a market out of EVICT (its bond stays held
  and RELEASE still applies once it resolves). An LP vault's first deposit also locks a
  permanent dead-share floor (a never-expiring backing bucket, `beta_gate_v22.rs:974,992-999`):
  that market can never be EVICTed, and nobody can withdraw that floor. Its bond stays held and
  RELEASE still applies after the market resolves. The wallet cap limits NET counted deposits, not holdings:
  colluding allowlisted wallets can wash capital into one wallet, so holdings stay bounded only by
  the per-market TVL cap.

## 1. Bootstrap (fresh program ID)

1. Deploy the gated image to a program ID that **never held a gate** (see section 4). Check the
   flavor first: `scripts/check-beta-sbf.sh gated target/deploy/<file>.so`.
2. **op 0 INIT** (tag 127), signed by the program's upgrade authority: sets `admin`,
   `allowlist_authority`, `guardian`, the market TVL cap, the default wallet cap and the open-age
   bound. The launch rules start EMPTY, so every InitMarket returns 147 until step 3.
3. **op 4 SET_LAUNCH**, signed by the gate admin. Set all of these in one call:
   - the collateral mint list and its decimals (at least one mint, or creation stays closed);
   - `mark_pusher` = the protocol keeper key (needed for AUTH_MARK / EWMA_MARK opens);
   - `bond_treasury` = a dedicated treasury key. **Set it explicitly.** If it is zero, forfeited
     bonds go to whoever is gate admin at the time (an op 2 rotation would redirect them), and an
     account that cannot receive lamports makes every forfeiting RELEASE / EVICT fail until op 4
     fixes it;
   - `creation_bond_lamports` (0 = 1 SOL; allowed 0.1 to 100 SOL);
   - `idle_evict_slots` (0 = 1,512,000; the admin may only shorten it, never below 216,000).
     A market keeps the horizon it was born with.
   - Any tighter limits (margins, side OI cap, markets per creator / total).
4. **tag 128** by the allowlist authority: one entry per trader / LP wallet.

After step 3 no admin transaction is needed to create or trade a market.

## 2. Day-to-day operations

| What | Who | Instruction |
|---|---|---|
| Free a resolved market's slot; settle its bond | anyone | tag 127 op 6 RELEASE (accounts: gate, market, record, creator record, creator, bond treasury) |
| Close a market's slab (rent back) | creator (marketauth) | `[op 6 RELEASE, CloseSlab]` in ONE transaction. CloseSlab carries the market record LAST and is refused 152 while the record holds the bond |
| Evict an idle empty market | anyone | tag 127 op 7 EVICT (same accounts as RELEASE, but the MARKET account must be WRITABLE: EVICT resolves it); 153 if not evictable, 145 if the market is passed read-only |
| Lower a wallet's counted deposits to its real capital | anyone | tag 127 op 5 SYNC |
| Stop all new opens | guardian or admin | tag 127 op 3 REDUCE_ONLY_ON (only the admin can clear it, op 1) |
| Recover a market TVL cap filled by a token donation | admin | op 1 SET_LIMITS (raise `market_tvl_cap_atoms`) |

A market with positions at resolution: RELEASE frees the slot at once (phase A); the bond settles
on a later RELEASE once every position is closed (CloseResolved is permissionless after the
force-close delay). Clean = Resolved, not abandoned, winners paid at par. Nothing in the keeper or
indexer calls RELEASE or EVICT today; any wallet can.

## 3. Rollback to the plain devnet image (same program ID) — safe order

What breaks on a plain image (council prog832r3 operator PoCs):
- a TradeCpi reduce / close that still carries the gate suffix fails `Custom(9)` (the plain build
  passes the suffix to the matcher tail, which refuses program-owned accounts);
- op 6 / op 7 return 145, so every bond still held in a market record is stranded until the
  gated image is back;
- CloseSlab on the plain image does not check the record: a market closed there with its bond
  unsettled forfeits that bond on the next gated RELEASE (`closed` = no evidence).

**Rule (round 5, lead call RC5-5): before ANY rollback to a plain build, drain every bond.**
RELEASE every resolved market (and again after its claims, until its record is empty) and
EVICT every idle empty one, so no market record holds a bond when the plain image goes live.
EVICT needs the market account WRITABLE (it resolves the market), unlike RELEASE.
Check: `getProgramAccounts` (owner = program, data size 112, kind byte 23) returns no record
with lamports above rent. Only then upgrade.

Order:
1. **Reduce-only first.** Guardian or admin sends op 3. No new opens from here on.
2. **Clients stop appending the gate suffix to exits** (TradeCpi / batch reduce and close,
   Withdraw). Exits never need it on the gated image either, so this client release is safe to
   ship before the program change. Deposits into flat portfolios still need it until step 4.
3. **Drain.** Creators resolve their markets; anyone sends op 6 RELEASE for every resolved market
   (repeat after the claims to settle the bonds) and op 7 EVICT (market account WRITABLE) for
   every idle empty one. List them with `getProgramAccounts` (owner = program, data size 112,
   kind byte 23). Do NOT CloseSlab a gated market whose record is still funded. Live markets
   with positions or money cannot be evicted: wait for their creators to resolve them, or do not
   roll back.
4. **Upgrade to the plain image only when the drain check above is clean.** A bond still held
   stays in its record and is stranded until the gated image is back (section 3a); a market
   closed on the plain image with its bond unsettled forfeits that bond on roll-forward.

3a. Roll-forward: redeploy the gated image built from the SAME layout version (gate v3, creator
record v2, market record v2). The gate PDA, the allowlist entries and the market records are
untouched by the plain image, so RELEASE / EVICT resume. A roll-forward to a newer gated layout
needs a migration op (none exists, section 4).

## 4. Migration status

There is **no migration path** for gate / record layouts: gate v2 -> v3 (round 3), creator record
v1 -> v2 (round 3), market record v1 -> v2 (round 4). A gated image whose layout version differs
from the stored PDAs refuses them (145) and op 0 cannot re-create the gate (fixed seed). So:
deploy each gated layout to a **fresh program ID**. Devnet decision (Khubair, 6 Dec): no migration
needed, old devnet markets do not matter. Mainnet would need a migration op first (not planned).

## 5. Client (app / SDK / keeper) changes for this ABI

See the CHANGELOG at the top of `dev-gate-abi.md`. In short:
- InitMarket: 4-account suffix; the creator must hold bond + rent; `max_trading_fee_bps <= 1,000`.
- op 4 SET_LAUNCH wire is 123 + 32 x mints bytes (`idle_evict_slots` after `bond_treasury`).
- New op 6 RELEASE and op 7 EVICT builders; CloseSlab appends the market record and should be
  sent as `[RELEASE, CloseSlab]`.
- Errors 147-153 (146 retired); 152 = settle the bond first; 153 = not evictable; 150 also for
  a fee-split / redirect / vault-LP-risk change against the LPs once money is in (round 5).
- Round 5: a Deposit into a positioned portfolio sends the gate suffix like any deposit; only
  the IM-shortfall part is exempt (the app can show "top up to margin" = the shortfall).
- Round 6: a CureAndCancelClose that carries money appends the Deposit suffix
  `gate, entry(owner)`; a cure up to the IM shortfall (the residual is inside it) needs nothing; more is judged
  whole as a deposit with new money (round 10).
- Exits must not append the gate suffix (rollback safety).
- Two-signer NoCpi (round 10): a TradeNoCpi / BatchTradeNoCpi in which the counterparty's side
  opens is gated on that side and can be refused. The user's exit paths (TradeCpi against the
  LP, close, withdraw) are never gated.
- A keeper / bot sweep that sends RELEASE for resolved markets and EVICT for idle ones is
  recommended (anyone may send them).

## 6. Open owner questions (NEEDS KHUBAIR)

- Keeper-outage forfeiture: DEVNET RC DEFAULT (lead call RC5-6, safe side): a market whose oracle
  is pushed by the protocol keeper (AUTH_MARK / EWMA_MARK with the gate's `mark_pusher` as
  oracle authority) is never "abandoned" for a keeper outage, so its bond is not forfeited. A
  creator-pushed oracle that dies forfeits only if the market's permissionless-resolve horizon is set (every market starts at 0, so by default it does not). Final bond economics are Khubair's call.
- Forfeit destination: the bond treasury (protocol), not the traders / LPs of the market.
- Bond range 0.1-100 SOL: the admin could price creation out of faucet reach on devnet.
- "Clean" includes a creator-initiated resolve while positions are open, if winners are paid at par.
