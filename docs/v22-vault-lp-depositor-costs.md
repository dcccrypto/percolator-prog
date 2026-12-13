# What a v2.2 vault LP depositor pays for being the liquidation counterparty

Engine #431 / wrapper #837 (A1-04, port of percolator-lean 74d0e1b S1(a)); engine `spec.md` 11.2
S1a-4 and S1a-7; council rc-port74d-r3 note 4, lead RC14 4.

Under S1(a) a solvent account below maintenance may not be closed unilaterally at unit `A` (that would
haircut every holder on the other side). The only solvent liquidation left is the matched close
against the market's bound vault LP: the tag-5 crank closes the account's leg and the LP's opposite
leg by the same size at the mark. Lean's equivalent is a takeover by any liquidator; we have none yet,
so the vault LP is the only counterparty. What that costs the depositors (all of it lands in NAV):

1. No liquidation discount, no fee share. The LP takes the leg at the mark. The liquidation fee goes to
   insurance, not to the LP. The LP is not paid for taking a position exactly when it is failing
   (adverse selection: the mark tends to keep moving the way that made the account liquidatable).
2. It is never loaded up. A matched close needs an opposite LP leg at least the size of the close, and
   it shrinks both legs, so the LP's net exposure only falls. The cost is that its inventory (and the
   spread it earns on it) is given up at the mark at a bad moment, not that it takes on new risk.
3. Bankrupt cuts haircut it like everyone else. When an account on the other side goes bankrupt
   (own-market shortfall), the opposite side's `A` is cut pro rata, LP leg included.
4. Episodes can force-close it. Every bankrupt cut below unit `A` arms a wind-down episode (S1a-7,
   default 9,000 slots). After the bound anyone may force-close the asset's remaining non-deficit legs at
   the mark with no fee, LP leg included. One small bankruptcy can therefore end the LP's book on that
   asset once per episode; it re-quotes after the side resets. No value is taken beyond the mark.
   The cost to start an episode on a busy market has not been measured (see `v22-adl-wind-down.md`).
5. An underwater LP is skipped. If the LP's own equity is negative at the mark it is not used as the
   counterparty (audit3 C2) and the crank prefers another leg (engine RC14 6), so a losing LP is never
   made to absorb more.

Accounts on the LP's own side of the book, and on assets the LP is not bound to, have no solvent
liquidation at all: they wait until bankrupt (S1a-4 cost). That is a cost to traders, not to depositors.
