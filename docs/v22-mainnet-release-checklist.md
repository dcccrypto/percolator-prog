# v2.2 mainnet release checklist (wrapper SBF)

Wrapper-side items that must be TRUE of the exact artifact that is deployed. Source: security
review of Wave B (W-M2, rounds 2 and 3). This is a checklist for the release owner; nothing
here deploys anything.

## 1. The artifact is a mainnet build (no `devnet` feature)

The band caps are compile-time constants selected by `cfg(feature = "devnet")`: a devnet build
allows lambda 10x and alpha 70% on band markets, a mainnet build 3x and 60%. Also behind
`devnet`: the devnet stake program id and the devnet vault-LP matcher id.

```
cargo build-sbf --features mainnet-ids --sbf-out-dir out/mainnet   # NO --features devnet; mainnet-ids is REQUIRED
scripts/check-mainnet-sbf.sh out/mainnet/percolator_prog.so   # calls check-mainnet-pin.sh (below)
scripts/check-mainnet-pin.sh out/mainnet/percolator_prog.so   # must print OK: pinned mainnet build
scripts/mainnet-flavour-tests.sh out/mainnet/percolator_prog.so   # must print MAINNET FLAVOUR TESTS: OK (all ignored mainnet tests ran)
scripts/pin-flavour-tests.sh   # builds the placeholder-pin .so itself; tag 94 only under the pinned matcher (never a release artifact)
```

`check-mainnet-sbf.sh` must print `PASS`. It checks the build-flavor string in the image
(`PERCOLATOR_BUILD_FLAVOR=mainnet.`, logged by InitMarket) and re-runs
`sec_band_caps_by_build` without the feature. It FAILS on a `--features devnet` artifact (that
is its negative control; run it once on the devnet `.so` to see it fail).

The marker is an accident guard, not tamper evidence: a hostile builder could embed both
strings. Item 2 is the tamper check.

The pinned set (stake, wrapper, vault-LP matcher, fee authority, NFT program — GH#576) lives in `src/mainnet_ids.rs` as
`RELEASE-STEP` placeholders: `--features mainnet-ids` does NOT COMPILE until all five are set. The build
carries a marker: `check-mainnet-pin.sh` REJECTS a `mainnet-ids-test-placeholders` build
(`PCLR-PIN:TEST...`) and an unpinned build (`PCLR-PIN:NONE`: no feature, or devnet) and accepts only
`PCLR-PIN:MAINNET-OK`. Also change the stake / NFT allowlists to the mainnet wrapper id in the same release.

## 2. Reproducible-build hash comparison

The deployed bytes must equal an independent rebuild of the tagged commit.

1. Two people (or two clean machines) check out the SAME wrapper commit and the SAME engine
   commit (`../percolator`, the path dependency) at the SAME absolute path. The bytecode is
   path-dependent: a different checkout path gives different `.text`, so use the canonical
   path recorded in `ledger/deployments.md` for the release.
2. Same toolchain: `cargo-build-sbf` and platform-tools exactly as pinned in
   `scripts/sbf-frame-gate.sh` (the script refuses any other version).
3. Each runs `cargo build-sbf --features mainnet-ids --sbf-out-dir out/mainnet` and `shasum -a 256
   out/mainnet/percolator_prog.so`.
4. The two hashes must be identical, and identical to the hash of the file handed to the
   deploy step. Record the hash, both commits and the toolchain in `ledger/deployments.md`.
5. After deploy: `solana program dump <program id> onchain.so`, trim to the artifact length,
   and compare its hash with the recorded one.

A mismatch at any step stops the release.

## 3. Gates that must be green on that commit

- `scripts/sbf-frame-gate.sh` prints `SBF FRAME GATE: OK`.
- Engine suites (default, audit-scan, fuzz, fork-facade) and the wrapper suite against the
  pinned sibling binaries: failing set equals the recorded baseline, nothing new.
- `tests/v16_cu.rs` (the 11-leg batch budget).
- Sibling programs rebuilt against the v2.2 layout in the same flag day (stake offsets and a
  VERSION == 19 guard; NFT re-vendor with the exact portfolio length). Off-chain decoders
  (SDK, keeper, indexer) guard on VERSION == 19 and, for a portfolio, on the engine
  `layout_discriminator` == 20 (account byte 114) and the 10,607 B length. The portfolio
  layout moved 19 -> 20 without a VERSION bump, so VERSION alone also admits a layout-19
  (10,603 B) portfolio.
- Kani: the B-series design run once on the final code, every harness SUCCESSFUL with its
  covers satisfied.
- D-1 founder sign-off recorded in the ledger.

## 4. Keeper switches

- Engine #431 / wrapper #837 (A1-04 S1(a)) deploy gates, engine `spec.md` 11.2 S1a-4:
  `KEEPER_V22_LIQUIDATE_MATCH_VAULT_LP=ON` (default OFF: every solvent liquidation at unit A is
  then refused); a bound vault LP on every market (one net leg per asset: accounts on its side or
  on unbound assets wait for bankruptcy, which arms the tag-104 episode, default bound 9,000
  slots); the keeper cranks tag 104 every sweep. OPEN, not implemented: an alert on accounts that
  stay liquidatable while their crank returns `EngineNonProgress` (22) and on Unattributable
  h-lock holders. Also in percolator-ops `ledger/v22-release-checklist-2026-10-13.md` section 6.
  RC14 2: the oracle keeper refuses to start against a v2.2 market group unless
  `KEEPER_V22_LIQUIDATE_MATCH_VAULT_LP=ON` (percolator-oracle-keeper startup check).
- Live upgrade over existing markets (#837 RC9 1, threshold 9,900 -> 10,000 bps): an asset whose
  worse side already sits at `0.99 <= A < 1` arms its tag-104 episode on the first crank after the
  upgrade, so its remaining legs may be force-closed at the mark once the bound passes. Before the
  upgrade, list every asset with `min(A_long, A_short) < ADL_ONE` (asset slot `a_long` / `a_short`)
  and either drain it first (tag 104 under the old threshold, or let a side go flat) or announce the
  wind-down window to its holders.

- RC release note (S1a-7 bounded wind-down, accepted for this RC by the owner, 13 Dec 2026): any
  bankrupt cut that leaves `A` below unit arms an episode at the first tag-104 crank. Opens on
  that asset are refused (Custom 120) for at most the episode bound (default 9,000 slots). After
  the bound anyone may force-close its remaining legs at the mark with no fee, so a trader can be
  closed at a loss they would have topped up. Closes are at the mark; nobody can extract value.
  OPEN RISK, not measured: the cost to trigger an episode on a busy market. Full text:
  `docs/v22-adl-wind-down.md`.

- Tag 118 (dust sweep) only against a deployment that carries the bilateral sweep
  (4 accounts). Leave it OFF otherwise.

## 5. Rollback (engine #431 / wrapper #837, A1-04 S1(a))

The engine is compiled into the wrapper, so a rollback is one wrapper program upgrade.
- What reverts: the previous wrapper build (sha256 in percolator-ops `ledger/deployments.md`) is
  deployed through the upgrade authority (devnet: the deploy key; mainnet: the Squads multisig, with
  the owner's yes). Verify the on-chain hash against the recorded one (section 2).
- Accounts: #431 and #837 change no stored layout, discriminator, instruction format or error code,
  so every market, portfolio and vault account stays valid in both directions. No migration.
- Episodes: a tag-104 episode armed under the 10,000 bps threshold stays recorded in the asset slot
  (`adl_episode_*`, keyed by the side epochs). The old build runs the episode clock only while
  `min(A) < 0.99` (`handle_adl_wind_down`), so on an asset at `0.99 <= A < 1` tag 104 is back to the
  dust bound only, and that asset's opens stay refused until a side is flat (A1-04 by bankruptcy).
- Keeper: `KEEPER_V22_LIQUIDATE_MATCH_VAULT_LP=ON` is valid on the old build too (the matched close
  predates #431); leave it ON. The startup check only refuses to start with it OFF.
- Behaviour after rollback: A1-04 returns. A solvent unilateral close (tag 44, or a liquidation the
  vault LP does not take) cuts the opposite side's `A` again and freezes opens on that asset until a
  side is flat. Record the rollback in the ledger and tell the app team (tag-44 copy).


## 6. Long-tail pins and the RC27-3 vault rule (prog#841, councils rc-longtail-f3 / g1)

The rule (Khubair 13 Dec 2026): the shared Earn vault is excluded on long-tail markets. On a
DEX-pinned asset (tag 123, `DEPTH_DEX_PINNED`), and on mainnet builds on EVERY growth asset from
creation, pinned or not yet (`growth_v19::longtail_vault_closed`, council g1 finding 1), the LP
vault takes money only from its sole holder (the bound vault LP's junior owner): tags 75 / 112 by
anyone else and every tag 108 are refused `LpVaultPaused` (32); tag 94 refuses a vault with Earn
shares; tag 123 op 1 refuses (129) a vault with outside Earn or bond shares. RC27-3 never refuses an exit
(tags 76 / 77 / 81).

- **Pin order.** Pin a long-tail asset (tag 123 op 1, upgrade authority) BEFORE its vault takes
  any money: before the launch bundle (74 / 94 / 107) where the operator controls the launch, and
  at the latest before any tag 75 / 96 deposit. Op 1 accepts an uninitialised registry (no vault).
  Mainnet builds enforce this themselves (no outsider can hold shares before the pin, so nobody
  can block it). On devnet (pin optional) an outsider's Earn or bond deposit on an unpinned asset
  BLOCKS the pin (129) for as long as that outsider holds the shares: the outsider decides when
  the block ends (by redeeming), the operator cannot lift it. Opens are not affected there (gate
  `Off`), so nothing freezes and no funds are at risk, but a devnet market whose pin matters must
  be pinned before 74 / 94 / 75 (above), not after.
- **Only growth assets can be pinned.** Op 1 refuses (129) an asset with no growth record (growth
  off, or an index past the growth slots; council g1 finding 2): such a pin would be inert.
- **Tooling.** Tag 123 op 1 carries, after `[10]` (and `[11]` when the pin moves pool), the
  registry `["lp_vault", market]`, vault-LP state `["vault_lp", market]` and bond tranche
  `["bond_tranche", market]` PDAs (each may be uninitialised), plus the junior owner's LP token
  account when the vault has Earn shares. SDK: `buildSetDepthSourceIxV22` (sdk#769) appends them.
- **Pre-upgrade audit (council g1 note 3).** Pins made before this upgrade are not re-checked, and
  a legacy pin without the bit gains it at its first PushAuthMark mode-2 reading
  (`set_dex_pinned(true)`, v16_program.rs:32554 at 37045813 + #841; :32419 at 41916315)
  without an RC27-3 check. Before the
  upgrade, list every `["depth_src", market]` PDA of the program; for each ACTIVE pin, check its
  asset's vault: Earn shares above the 1,000 floor only in one token account of the bound junior
  owner, and no bond shares. If not, clear it (op 0) and re-pin after the outsiders have redeemed,
  or record the exception. Devnet today: 0 of 6 live markets pinned (operator RPC read, REPORT 6.6).
- **Stated residuals (not closed by the program).** (a) The junior owner can move its own LP
  shares to anyone with a plain SPL transfer (C15). (b) The junior owner can be a PDA of any
  program (written at tag 94, v16_program.rs:41523 at 37045813 + #841; :41388 at 41916315),
  which can pool outside users' money behind the sole holder through CPI 75: the same class as
  (a), a choice of the junior (council g1 note 4).
  (c) Tag 111 G9 backstop. Insurance can hold outside money (not only the operator's), and G9
  can move that money into a pinned single-LP vault's capital (`g9_vault_eligible`,
  v16_program.rs:44329-44480 at 37045813 + #841), up to the epoch cap (`G9_EPOCH_CAP_BPS` =
  2,000 bps of insurance gross + outstanding per ~1-day epoch). RC27-3 only gates Earn and bond
  deposits (75 / 112 / 108); it does not look at where insurance money goes, so a pinned vault
  can end up with outside money behind it by this route. Not closed in this change (no program
  change in this lane): a stated residual (council g1 note 5, g2 note 5).
  (d) The sole-holder read is one token account (f3-4).
- **What the tests cover (council g2 note 6, g3 finding 2).** The pre-pin rule (RC27-3 from
  creation on every growth asset) is exercised only by the `g1_*` tests in
  `tests/longtail_exit_wait.rs`, on the TEST-ONLY `devnet,test-mainnet-gates` build (CI builds it at
  `scripts/ci-test.sh:193` and passes it as `LT_MAINNET_GATES_SO`; no other test reads it). That
  feature flips exactly one constant to the mainnet value,
  `SPOT_GATE_REQUIRED_ON_EVERY_DEPTH_ASSET` (v16_program.rs:741-742), and the RC27-3 decision
  (`asset_vault_closed_to_outside_money` -> `growth_v19::longtail_vault_closed`) reads only that
  constant and the pin bit. Everything else on that build is still the devnet build: the devnet
  `cfg` branches such as the band caps (growth_v19.rs:937-962), `LEV_GUARD_REQUIRED_ON_EVERY_GROWTH_ASSET`
  and `LEV_GUARD_PERM_PROOF_REQUIRED` (v16_program.rs:734, :748, both false), the G9 creator-oracle
  override (v16_program.rs:43605), the devnet program ids and the `devnet..` build flavour string. So
  the test build equals a mainnet build for the RC27-3 decision only, not as a whole. No test runs
  RC27-3 on a `mainnet-ids` `.so`; the rule on the real release `.so` rests on that one constant.
  The section 3 gates do not run on the test build: CI runs the wrapper suite on the plain
  `devnet` build (the test build is used by the `g1_*` tests only), and the release `.so`
  (section 1) is covered only by the scripts named there.
- **Mainnet product consequence (council g2 note 7).** On a mainnet build every growth-asset vault
  is junior-only from creation: only its sole holder (the bound vault LP's junior owner) can
  deposit (75 / 112); everyone else gets `LpVaultPaused` (32). "Sole holder" is checked on the one
  token account passed: the signer must be the junior owner AND that account must hold every
  outstanding share above the dead-share floor (`vault_sole_holder_ok`). So the junior owner also
  gets 32 while any of its shares sit elsewhere, for example escrowed by a pending redemption
  request (tag 76 moves them to the `lp_escrow` account) or in a second token account; the
  deposit works again once the request is executed or cancelled (77 / 81) and all shares are back
  in that one account. Bonds (108) are refused (32) on every growth asset there, so bonds are
  dead on mainnet for growth assets, and the shared Earn vault is not offered to outside
  depositors. RC27-3 never refuses an exit (76 / 77 / 81). App and
  launch copy must not offer "Earn" or "bond" on a mainnet growth asset and must show 32 as
  "this vault only takes deposits from its creator". Devnet keeps Earn and bonds on unpinned
  assets.
