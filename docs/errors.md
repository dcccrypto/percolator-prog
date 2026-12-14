# Wrapper error codes the app must name (v2.2)

`ProgramError::Custom(n)` is `PercolatorError` in enum order (`src/v16_program.rs`, `pub mod error`).
Only the codes whose meaning depends on the instruction are listed; the rest are bugs or bad input.

| Custom | Variant | Instruction / state | App copy |
|---|---|---|---|
| 22 | `EngineNonProgress` | Tag 44 (owner reduce) at unit `A` that does not drain the opposite side (engine spec 11.2 S1a-5) | "Close via the market maker" (route the close through the matcher / vault LP trade) |
| 22 | `EngineNonProgress` | Tag 5 crank on a solvent liquidatable account with no usable bound vault LP (S1a-4) | keeper only: the account waits; alert gate (3) |
| 22 | `EngineNonProgress` | Any crank or close with nothing to do this call | retry later |
| 18 | `EngineInvalidLeg` | Tag 5 refused-plan guard: a refused Liquidate plan moved value (S1a-6). Never expected; a bug | report |
| 78 | `VaultLpLeverageStepDown` | Open on a bound asset with a tag-99 step-down: the taker's equity is below the stepped IMR, priced on the users' OI on the taker's side (or the LP's net if larger, only on a fill that grows the LP). Closes and reduces are never refused. Hedged accounts at +lev_cap and -lev_cap put both sides at lev_cap, so every open on that market pays the maximum IMR: size `lev_cap_q` to the gross users' OI per side | "This side of the market is crowded, so it needs more margin: add margin or try a smaller size" |
| 80 | `VaultLpExposureCapExceeded` | Open on a bound asset past the vault LP's H2 cap. On a growth asset with an explicit tag-99 cap, also when the users' OI on the side the LP faces would pass the cap (`docs/fixes/vault-lp-flip-gates.md`). Growth asset: closes and fills toward flat are never refused. Non-growth asset (stated residual): a taker close is refused when it would take the LP past its cap, e.g. after one trader filled the other side to the cap | Open: "The market maker is at its limit on this side; try a smaller size or the other side". Close: "The market maker is at its limit, so this close can't fill now. It will be accepted when the other side reduces or the cap rises" |
| 120 | `AdlReduceOnly` | Open on an asset inside an ADL episode (S1a-7: at most the episode bound, default 9,000 slots; then anyone can force-close the remaining legs at the mark with tag 104, see `v22-adl-wind-down.md`) | "This market is winding down; opens resume after <slots>" |

RC14 5 (council rc-port74d-r3 note 5). The SDK error map and the app copy for Custom 22 at unit `A`, and
the matcher routing of that close, are follow-ups in percolator-sdk / percolator-launch; until they ship
the app shows the generic error.
