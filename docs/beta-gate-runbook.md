# Beta gate runbook (devnet `beta-gate` build)

Scope: the `--features devnet,beta-gate` image of this program (`PERCOLATOR_BUILD_FLAVOR=devbeta.`).
Mainnet is out of scope. Module: `src/beta_gate_v22.rs` (pure rules) and the `beta_*` handlers in
`src/v16_program.rs`. ABI for clients: `v22launch-1208/devnet/out/dev-gate-abi.md` (CHANGELOG at
the top). Written by seat fix832 round 4 (council prog832r3 finding 4).

## 0. What the gated build does

- Anyone may create a market. Each InitMarket (all four forms) carries the gate suffix
  `gate (w), ["beta_creator", creator] (w), ["beta_market", market] (w), system program`, and the
  creator pays a refundable creation bond (default 1 SOL) into the market record.
- Launch rules (147): no fronting, max 10x (IM >= 1,000 bps), MM >= 500 bps, allowed collateral
  mint and decimals, `max_trading_fee_bps <= 1,000`. Limits (148): 3 LIVE markets per creator,
  50 per deployment.
- Traders need an allowlist entry (tag 128). Caps: per-wallet (142), per-market vault (143),
  side OI (149), protocol reduce-only switch (144).
- Fees only go down once a market has traded (150).
- A market gives its slot back when it is Resolved (tag 127 op 6 RELEASE, anyone) or evicted
  (op 7 EVICT, anyone: a LIVE market with no position and no user money that is at least its
  idle horizon old, default 1,512,000 slots, about 7 days). RELEASE refunds the bond on a clean
  close and forfeits it otherwise; EVICT always forfeits it.
- Exits (reduce, close, withdraw, resolved claims, force closes, LP / Earn / junior / bond exits)
  never need a gate account and are never refused by the gate. A margin top-up of a positioned
  portfolio is never refused either.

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
| Evict an idle empty market | anyone | tag 127 op 7 EVICT (same accounts as RELEASE); 153 if not evictable |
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

Order:
1. **Reduce-only first.** Guardian or admin sends op 3. No new opens from here on.
2. **Clients stop appending the gate suffix to exits** (TradeCpi / batch reduce and close,
   Withdraw). Exits never need it on the gated image either, so this client release is safe to
   ship before the program change. Deposits into flat portfolios still need it until step 4.
3. **Drain.** Creators resolve their markets; anyone sends op 6 RELEASE for every resolved market
   (repeat after the claims to settle the bonds) and op 7 EVICT for every idle empty one. List
   them with `getProgramAccounts` (owner = program, data size 112, kind byte 23). Do NOT
   CloseSlab a gated market whose record is still funded.
4. **Upgrade to the plain image.** Any bond still held (live markets that were not drained) stays
   in its record. It is not lost: redeploying the gated image (section 3a) makes op 6 / op 7 work
   again on the same records.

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
- Errors 147-153 (146 retired); 152 = settle the bond first; 153 = not evictable.
- Exits must not append the gate suffix (rollback safety).
- A keeper / bot sweep that sends RELEASE for resolved markets and EVICT for idle ones is
  recommended (anyone may send them).

## 6. Open owner questions (NEEDS KHUBAIR)

- Keeper-outage forfeiture: an AUTH_MARK / EWMA_MARK market whose oracle (pushed by the protocol
  keeper, the gate's `mark_pusher`) goes dark for the market's permissionless-resolve horizon is
  "abandoned" and its creator's bond is forfeited, even though the protocol's keeper failed, not
  the creator.
- Forfeit destination: the bond treasury (protocol), not the traders / LPs of the market.
- Bond range 0.1-100 SOL: the admin could price creation out of faucet reach on devnet.
- "Clean" includes a creator-initiated resolve while positions are open, if winners are paid at par.
