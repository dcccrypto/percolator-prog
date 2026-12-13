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

