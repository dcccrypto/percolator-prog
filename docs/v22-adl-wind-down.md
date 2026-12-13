# Bounded wind-down after a bankruptcy (engine S1a-7)

Status: in the v2.2 RC (engine #431, wrapper #837). Accepted for this RC by the owner on 13 Dec 2026
with the open risk below. For traders, LP depositors and integrators.

## What happens

1. An account on an asset goes bankrupt and is liquidated. The cut leaves that asset's `A` factor
   below one unit. This also happens when insurance covers the loss in full.
2. The first tag-104 (`AdlWindDown`) crank on that asset after the cut starts the episode clock.
   The cut alone does not. The keeper cranks tag 104 every sweep. Anyone else may too.
3. While the episode runs, opens and size increases on that asset are refused with Custom(120)
   `AdlReduceOnly`. Closing and reducing still work. Other assets are not affected.
4. The episode lasts at most 9,000 slots (about one hour). The program upgrade authority can only shorten it (tag 105).
5. Before that bound, anyone may force-close only when the asset is dust: the larger side's total open interest
   is worth at most one whole unit of the market's collateral.
6. After the bound, anyone may force-close the asset's remaining legs, one leg per tag-104 call,
   at the mark. No fee is charged. The LP's leg is included.
7. When one side is flat, the sides reset, `A` returns to one unit and opens resume.

## What it does not allow

- No one can take money. A forced close settles the leg at the current mark and charges nothing.
- A forced close is refused while the mark lags its target, while a pushed mark is older than 150
  slots, and for an account that has its own deficit (that account is handled by liquidation).

## What it costs a user

Alice is long 100 and Bob is short 100 on asset X. Carol, a small long, goes bankrupt. After the
episode bound, Dave, a stranger, can force-close Alice and Bob at the mark. Neither chose to close.
Alice may have topped up and held through the move; instead she is closed at the mark and takes
that loss. The same happens to an LP depositor's book: one small bankruptcy can end the vault
LP's position on that asset once per episode. The LP re-quotes after the reset.

## Open risk (not measured)

The cost to start an episode on a busy market has not been measured. The design claim is that it
costs about one small bankruptcy (about one minimum leg's margin). No test or measurement
confirms how cheap or expensive that is on a real market. Until it is measured, treat any asset
with A below one unit as one whose positions can be force-closed at the mark after the bound.

## Compared with Lean

The Lean model (74d0e1b) latches a deficit mode on any bankrupt shortfall. It clears only when
both sides' raw bases are zero and no positive PnL is owed, i.e. the market is flat and winners
are paid. This port reaches the same trigger but a milder end: after the bound the asset's legs
are force-closed, the sides reset and the market reopens. The market is not terminal.

## For integrators

- Show Custom(120) as "This market is winding down; opens resume after the episode" (see `errors.md`).
- Crank tag 104 on every asset whose `A` is below one unit; the first call starts the clock.
- Release checklist: `docs/v22-mainnet-release-checklist.md` sections 4 and 5. Engine text:
  `spec.md` 11.2 S1a-7. LP depositor view: `docs/v22-vault-lp-depositor-costs.md` item 4.
