#!/usr/bin/env bash
# Run the wrapper test suite the way it actually has to be run.
#
# Three things this script exists to enforce:
#
#  1. --no-fail-fast. `cargo test` ABORTS at the first failing suite. Without this
#     flag the run stopped at v16_cu and never executed 17 of 25 suites, reporting
#     "137 passed / 11 failed" when the truth was 546 / 55. Any aggregate number
#     produced without --no-fail-fast is not a measurement.
#
#  2. Sibling program BPFs. The wrapper compiles the engine by path and mounts the
#     matcher / nft / stake .so files for its cross-program suites. Without them
#     v16_five_program_crosscut and v16_nft_e2e report 0 passing -- the whole
#     cross-program safety net silently does nothing. Building all four takes the
#     failure count from 86 to 55.
#
#  3. WHICH nft is mounted. See NFT_PIN below. This is not a detail: pinning the nft
#     sibling to a build that is not deployed is how the P5 nft regression became
#     invisible to a suite specifically written to catch cross-program breakage.
#
# Verdict rule: compare the failing set against tests/KNOWN_FAILING.txt.
#   - a NEW failure          -> RED (a regression)
#   - an allowlisted test that now PASSES -> RED (remove it from the list)
# Silence is never success here.
#
# ---------------------------------------------------------------------------------------
# NFT_PIN  (fix | deployed)   -- default: fix
#
#   fix       The nft sibling is f18da24, the unmerged branch carrying ce6b051 ("accept
#             wrapper VERSION 17") and 58911ab (allowlist the DhSkE7u wrapper). This is the
#             mix tests/KNOWN_FAILING.txt was MEASURED against (567 passed / 34 failed,
#             2026-08-23/26), so the rule is EXACT MATCH, unchanged from before.
#
#   deployed  The nft sibling is cf56ba5 = nft main = the bytes actually running on devnet.
#             That nft requires wrapper header VERSION 16 while the deployed wrapper stamps
#             17, and its fail-closed wrapper allowlist names FxfD37s..., not the live
#             DhSkE7u.... So it MUST produce failures the `fix` pin does not. The rule is:
#
#               - the failing set must be a SUPERSET of tests/KNOWN_FAILING.txt
#                 (nothing that passes under `fix` may be lost for an unrelated reason);
#               - there must be AT LEAST ONE extra failure -- otherwise either the nft was
#                 redeployed with the fixes (collapse the matrix back to one pin) or the
#                 crosscut suite has gone blind to the regression, and both need a human;
#               - every extra failure must come from a suite that actually mounts the nft
#                 .so, derived from the test sources below rather than hardcoded.
#
#             The extras are NOT added to tests/KNOWN_FAILING.txt. Allowlisting them is what
#             would re-hide the defect; the point is that CI asserts the defect is PRESENT
#             and VISIBLE, and goes red the moment that stops being true.
#
# No assertion in any test is relaxed, skipped or re-scoped by any of this.
# ---------------------------------------------------------------------------------------
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

#   ci_sibling  The nft sibling is NFT_CI_SIBLING: the nft commit this wrapper source is
#             written to run against, which during a flag day is NOT the one on chain. Added
#             2026-09-15 for the layout-18 flag day (nft main 74293a2e vs deployed 215842e).
#             The rule is the same EXACT MATCH as `deployed`; nothing is relaxed. What this
#             value does NOT do is move NFT_DEPLOYED, which still states what is on chain and
#             still drives scripts/parity-check.sh's DEPLOYED rows.
NFT_PIN="${NFT_PIN:-deployed}"
case "$NFT_PIN" in
  fix|deployed|ci_sibling) ;;
  *) echo "FATAL: NFT_PIN must be 'fix', 'deployed' or 'ci_sibling', got '${NFT_PIN}'"; exit 1;;
esac

# --- PROOF OF LIFE: the nft sibling really is the ref this run claims -------------------
# Without this the matrix is decorative: if both legs silently checked out the same commit,
# the `deployed` leg's superset rule would be satisfied by the `fix` leg's own failures and
# the whole mechanism would pass while measuring nothing.
REFS_FILE="$ROOT/ci/deployed-refs.env"
[ -r "$REFS_FILE" ] || { echo "FATAL: $REFS_FILE missing"; exit 1; }
# shellcheck disable=SC1090
set -a; . "$REFS_FILE"; set +a
case "$NFT_PIN" in
  fix)        want_nft="$NFT_FIX";;
  deployed)   want_nft="$NFT_DEPLOYED";;
  ci_sibling) want_nft="$NFT_CI_SIBLING";;
esac
have_nft="$(git -C ../percolator-nft rev-parse HEAD 2>/dev/null || true)"
if [ -z "$have_nft" ]; then
  echo "FATAL: ../percolator-nft is not a git checkout — cannot verify which nft is mounted"; exit 1
fi
if [ "$have_nft" != "$want_nft" ]; then
  echo "FATAL: NFT_PIN=${NFT_PIN} expects nft ${want_nft} but ../percolator-nft is at ${have_nft}."
  echo "       Refusing to run: the verdict rules below are meaningless against the wrong sibling."
  exit 1
fi
echo "nft sibling verified: NFT_PIN=${NFT_PIN} -> ${have_nft}"

# --- PROOF OF LIFE: the ENGINE sibling too ---------------------------------------------
# Same argument as the nft check above, and it is not hypothetical. The engine is a path
# dependency (`percolator = { path = "../percolator" }`) and ci.yml checked it out UNPINNED
# until 2026-09-15, so every prog PR silently rebuilt against whatever dcccrypto/percolator
# main was that hour. When engine main took bf2fda46 (layout 18) on 2026-09-09, `build +
# test` went red on every PR at `error[E0063]: missing field kf_epoch_snap` and stayed red;
# nothing in this script could say which engine had produced the verdict, because nothing
# recorded it. Now ci.yml pins ENGINE_CI_SIBLING and this asserts the pin actually took.
#
# ENGINE_CI_SIBLING cannot be emptied from the environment: the refs file sourced above
# overrides it (GH#503 PoC-B). Since GH#503 the same pin is also enforced by build.rs on
# every cargo build, not only here; a local run against another engine needs
# PERCOLATOR_ENGINE_UNPINNED=1 for build.rs AND an edited pin for this check, and is then a
# local experiment, not the CI verdict.
have_engine="$(git -C ../percolator rev-parse HEAD 2>/dev/null || true)"
if [ -z "$have_engine" ]; then
  echo "FATAL: ../percolator is not a git checkout — the wrapper's path dependency has no identifiable source"; exit 1
fi
if [ -z "${ENGINE_CI_SIBLING:-}" ]; then
  echo "WARNING: ENGINE_CI_SIBLING is empty — running against engine ${have_engine} unpinned; this is a local experiment, not the CI verdict"
elif [ "$have_engine" != "$ENGINE_CI_SIBLING" ]; then
  echo "FATAL: ENGINE_CI_SIBLING is ${ENGINE_CI_SIBLING} but ../percolator is at ${have_engine}."
  echo "       Refusing to run: the allowlist below was measured against the pinned engine, so the"
  echo "       verdict would be attributing another repo's commits to this pull request."
  exit 1
else
  echo "engine sibling verified: ENGINE_CI_SIBLING -> ${have_engine}"
fi

echo "::group::build sibling program BPFs"
# nft and stake are deployed `--features devnet` (deployments.md build commands); the
# matcher is deployed plain. Building them otherwise tests bytes that exist on no chain.
for sib in percolator-match percolator-nft percolator-stake; do
  if [ -d "../$sib" ]; then
    case "$sib" in
      percolator-match) feat="" ;;
      *) feat="--features devnet" ;;
    esac
    ( cd "../$sib" && cargo build-sbf -- $feat ) || { echo "FATAL: $sib BPF build failed"; exit 1; }
    echo "  built $sib $feat"
  else
    echo "FATAL: ../$sib missing — the cross-program suites cannot run without it"; exit 1
  fi
done
# P1: the P2 matcher sibling (tests/p1_fee_channel.rs); required when present in CI.
if [ -d "../percolator-match-p2" ]; then
  ( cd ../percolator-match-p2 && cargo build-sbf ) || { echo "FATAL: percolator-match-p2 BPF build failed"; exit 1; }
  echo "  built percolator-match-p2"
fi
echo "::endgroup::"

# day1 2026-10-28: the test-only reference programs (scripts/ci-build-test-artifacts.sh). In CI they are
# REQUIRED: a missing one would turn ~25 tests red for an environment reason again, so refuse up front.
if [ "${CI_TEST_ARTIFACTS_REQUIRED:-0}" = "1" ]; then
  for v in GROWTH_BASE_SO V1_MATCHER_SO INDEP_V1_MATCHER_SO INDEP_P2_MATCHER_SO P2_MATCHER_SO; do
    f="${!v:-}"
    [ -n "$f" ] && [ -s "$f" ] || { echo "FATAL: $v is unset or not a file (${f:-<unset>})"; exit 1; }
    echo "  $v=$f ($(wc -c < "$f" | tr -d ' ') B)"
  done
fi

echo "::group::build wrapper BPF"
# --features devnet is NOT optional, and leaving it off is what made main red from
# 15eb8b0c (2026-08-31) onward.
#
# `devnet` is not a default feature (default = ["anchor-v2"]). Without it, tag 87
# (WithdrawInsuranceReserveToStake) compiles to an unconditional
# `return Err(StakeProgramNotPinned)` -- Custom(60) -- because a non-devnet build has
# no pinned percolator-stake id to send tokens to. See the `#[cfg(not(feature =
# "devnet"))]` arm in src/v16_program.rs and the `devnet` entry in Cargo.toml.
#
# So every tag87_* test fails closed at Custom(60) no matter what the stake sibling
# pin says. #441 removed the nine tag87_* entries from tests/KNOWN_FAILING.txt on the
# strength of a local run -- correctly, since a local `cargo build-sbf` takes the
# default features and a developer testing tag 87 naturally builds devnet. In CI they
# could not pass, and had never once passed here.
#
# Building devnet is also the ONLY build under which these tests mean anything. The
# suite's sibling pins are all deployed-DEVNET refs, and the deployed devnet wrapper
# is itself built `--features devnet` (that is what reproduces DhSkE7u byte-for-byte).
# A non-devnet build tests a configuration that is not deployed anywhere, and it
# silently skipped the whole tag-87 security surface -- including
# `tag87_blocks_the_creator_forged_stake_pool_exploit` and
# `tag87_owner_pin_fires_before_any_pool_byte_is_read`, which exist specifically to
# prove the owner pin fires before any pool byte is read.
#
# Measured on be8c8dd2 with the pinned siblings (stake d0c6ecb, nft 215842e,
# matcher d4d4f1c):
#   --no-default-features : passed=596 failed=30  -> 9 NEW failures vs the allowlist
#   --features devnet     : passed=603 failed=21  -> exact allowlist match, 0 new, 0 stale
# v22dev item 5 (dev-gate): the BETA-GATE build (`--features devnet,beta-gate`, the devnet beta
# RC) for tests/dev_gate_beta_gate.rs, copied aside BEFORE the plain devnet build below
# overwrites target/deploy/percolator_prog.so. Every other suite runs the plain devnet build.
cargo build-sbf --features devnet,beta-gate || exit 1
cp target/deploy/percolator_prog.so target/deploy/percolator_prog_beta_gate.so || exit 1
echo "  built beta-gate wrapper: target/deploy/percolator_prog_beta_gate.so ($(wc -c < target/deploy/percolator_prog_beta_gate.so | tr -d ' ') B)"
# rc-longtail-g1 finding 1: the TEST-ONLY devnet build with mainnet's pin-required spot gate
# (`--features devnet,test-mainnet-gates`) for the g1_* LiteSVM tests of the mainnet-only long-tail
# vault rule (tests/longtail_exit_wait.rs; they FAIL in CI when this binary is missing). Copied aside
# before the plain devnet build below overwrites target/deploy/percolator_prog.so.
cargo build-sbf --features devnet,test-mainnet-gates || exit 1
cp target/deploy/percolator_prog.so target/deploy/percolator_prog_mainnet_gates.so || exit 1
export LT_MAINNET_GATES_SO="$PWD/target/deploy/percolator_prog_mainnet_gates.so"
echo "  built mainnet-gates TEST wrapper: $LT_MAINNET_GATES_SO ($(wc -c < "$LT_MAINNET_GATES_SO" | tr -d ' ') B)"
cargo build-sbf --features devnet || exit 1
# prog#840 round 4: the gate golden test (tests/jobgate_open_gate.rs gate_golden_*) runs the same
# script on the base wrapper (GATE_BASE_WRAPPER, checked out by ci.yml) and on this head, with the
# same toolchain. In CI the test FAILS when either binary is missing (it skips only locally).
if [ -n "${GATE_BASE_DIR:-}" ]; then
  # The base is built against THIS head's engine (ci.yml links gate-base/percolator to it), whose pin
  # the head build above already enforced; the base's own older ENGINE_CI_SIBLING cannot match once the
  # head moves the pin (prog#837 r5), so its build.rs pin check is skipped for this build only.
  ( cd "$GATE_BASE_DIR" && PERCOLATOR_ENGINE_UNPINNED=1 cargo build-sbf --features devnet ) || { echo "FATAL: gate base BPF build failed"; exit 1; }
  export GATE_BASE_SO="$GATE_BASE_DIR/target/deploy/percolator_prog.so"
  export GATE_HEAD_SO="$PWD/target/deploy/percolator_prog.so"
  echo "gate golden: base $(git -C "$GATE_BASE_DIR" rev-parse HEAD) $(shasum -a 256 "$GATE_BASE_SO" | cut -d' ' -f1)"
  echo "gate golden: head $(git rev-parse HEAD) $(shasum -a 256 "$GATE_HEAD_SO" | cut -d' ' -f1)"
fi
# fix832: the two images must be told apart by their flavor marker (council prog832 finding 5).
./scripts/check-beta-sbf.sh gated target/deploy/percolator_prog_beta_gate.so || exit 1
./scripts/check-beta-sbf.sh plain target/deploy/percolator_prog.so || exit 1
echo "::endgroup::"

echo "::group::cargo test --no-fail-fast"
# night 2026-10-28: the flag the comment above calls NOT optional was missing here, so every test
# binary that names a devnet-only constant (CANONICAL_VAULT_LP_MATCHER_PROGRAM: p3_senior_draw,
# p3_resolved_lock, indep_p3_*, ...) failed to COMPILE and the job parsed 0 passing tests.
cargo test --features devnet --no-fail-fast 2>&1 | tee /tmp/ci_test.log | tail -40
# #581: cargo's own exit status, which the pipe above would otherwise discard. 0 = all passed,
# 101 = some test failed (expected: the allowlist). Anything else is not a verdict.
cargo_rc=${PIPESTATUS[0]}
# CI colours cargo's status lines (ESC[1mESC[92m   Running ...): strip the escapes before counting.
sed $'s/\x1b\\[[0-9;]*m//g' /tmp/ci_test.log > /tmp/ci_test.plain.log
# fix832 (council prog832): the beta-gate suite's per-test lines, visible in the CI log (the tail
# above hides them).
echo "--- beta-gate tests (dev_gate_beta_gate + beta_gate_v22 units) ---"
grep -E '^test (beta_|beta_gate_v22::|fix832_)' /tmp/ci_test.plain.log || true
# fix832 round 4 (council prog832r3 operator note): the gated vs plain CU numbers in the CI log.
echo "--- beta-gate CU (beta_cu_report + R3-R7 CU lines) ---"
cargo test --features devnet --test dev_gate_beta_gate -- --nocapture beta_cu_report beta_r3_bond_refunded beta_r4_idle_empty beta_r5_margin_rescue beta_r6_ beta_r7_ 2>&1 | grep -E '^(CU |R[34567] CU)' || true
echo "::endgroup::"
# J1 (#838 r3 LOW): per-test result lines of the J1 / D8 suites, so the CI log of the exact head carries them.
# RC27-6 (rc-longtail-fb): per-test result lines of the longtail LT-1 suites (and the RC27-4 band test).
echo "::group::longtail per-test results (longtail_exit_wait, longtail_predicates, longtail_s10_mainnet)"
awk '/Running (unittests|tests\/)/{on=($0 ~ /tests\/longtail_/)} on && (/Running tests\/longtail_/ || /^test /)' /tmp/ci_test.plain.log || true
grep -E '^test lt1_band_floor_stuck_pinned_exit_open' /tmp/ci_test.plain.log || true
# rc-longtail-f3 LOW 3: the RC27-3 tests outside the longtail_ files (v22_bonds) by name.
grep -E '^test rc27_3_' /tmp/ci_test.plain.log || true
echo "::endgroup::"
echo "::group::J1 per-test results (job1_held_mark_open, p2b_adl_wind_down)"
grep -E "Running tests/(job1_held_mark_open|p2b_adl_wind_down)\.rs|^test (j1_d8_|job1_)" /tmp/ci_test.plain.log || true
echo "::endgroup::"
# RC15-3 (#828): per-test results of the Recovery-exit accrual suites and the exit CU they measure
# (tag 43 / tag 130, worst case at max held assets), printed on the exact head. Re-runs the two
# already-built binaries with output shown; their pass/fail is still judged by the main run above.
echo "::group::RC15-3 Recovery-exit accrual results and CU (r2_tag130_cross_margin_litesvm, r4_exit_accrual_hybrid_cu_litesvm)"
grep -E "Running tests/(r2_tag130_cross_margin_litesvm|r4_exit_accrual_hybrid_cu_litesvm)\.rs|^test r(2|4|7)_wrapper_" /tmp/ci_test.plain.log || true
cargo test --features devnet --test r2_tag130_cross_margin_litesvm --test r4_exit_accrual_hybrid_cu_litesvm -- --nocapture --test-threads=1 2>&1 | grep -F "[r4-cu]" || true
echo "::endgroup::"
# A1-04 (#837 RC14, council rc-port74d-r3 Skeptic LOW): per-test lines of the S1(a) suites on the exact head.
echo "::group::A1-04 S1(a) per-test results (rc9_, rc14_, f2_tag5_, d24_)"
grep -E "^test (rc9_|rc14_|f2_tag5_|d24_|adl_shallow_)" /tmp/ci_test.plain.log || true
echo "::endgroup::"
# prog#840 r4 (r3 item 3): the gate golden test's own result lines (it panics in CI when the base/head
# binaries are missing, so "ok" here means it ran on GATE_BASE_SO vs GATE_HEAD_SO).
echo "::group::prog#840 gate per-test results (jobgate_open_gate golden + r4_d10 + r5_d13)"
grep -E "Running tests/jobgate_open_gate\.rs|^test (gate_golden_|r4_d10_|r5_d13_)" /tmp/ci_test.plain.log || true
echo "::endgroup::"
# prog#859 (council nosenior-pr859-r1 #5): the bound-vault harvest suite by name, from its Running line
# to its own result line.
echo "::group::prog#859 per-test results (tests/nosenior_c7_no_real_seniors.rs)"
awk '/Running tests\/nosenior_c7_no_real_seniors\.rs/{on=1} on && /^test result:/{print; on=0; next} on && /^test /{print}' /tmp/ci_test.plain.log || true
echo "::endgroup::"

# Bare test names, as before, for the allowlist diff.
# #581: any `test <name> ... FAILED` line, including doc-tests (`test src/x.rs - item (line N) ... FAILED`).
grep -E "^test .+ \.\.\. FAILED$" /tmp/ci_test.plain.log | sed "s/^test //;s/ \.\.\. FAILED$//" | sort -u > /tmp/ci_failing.txt
# The same failures QUALIFIED by the suite they came from. `cargo test` prints the test name
# alone, so the owning binary has to be tracked from the preceding "Running tests/<x>.rs" line.
awk '
  /^[[:space:]]*Doc-tests /  { suite="doctest"; next }
  /^[[:space:]]*Running /   { s=$0; sub(/^.*Running (unittests )?/,"",s); sub(/[[:space:]]*\(.*$/,"",s);
                              sub(/^tests\//,"",s); sub(/\.rs$/,"",s); suite=s; next }
  /^test .* \.\.\. FAILED$/ { n=$0; sub(/^test /,"",n); sub(/ \.\.\. FAILED$/,"",n); print suite "\t" n }
' /tmp/ci_test.plain.log | sort -u > /tmp/ci_failing_qualified.txt
grep -vE "^\s*(#|$)" tests/KNOWN_FAILING.txt | sort -u > /tmp/ci_known.txt

passed=$(grep -E "^test result:" /tmp/ci_test.plain.log | awk '{p+=$4} END{print p}')
failed=$(grep -E "^test result:" /tmp/ci_test.plain.log | awk '{f+=$6} END{print f}')
echo "TOTALS: passed=$passed failed=$failed  (allowlisted: $(wc -l < /tmp/ci_known.txt))  NFT_PIN=$NFT_PIN"

# PROOF OF LIFE for the parsers: a `cargo test` output shape change would otherwise turn
# every comparison below into an empty-set comparison, i.e. a vacuous pass.
[ -n "${passed:-}" ] && [ "${passed:-0}" -gt 0 ] || { echo "::error::parsed 0 passing tests — the cargo output parser missed; every verdict below would be vacuous"; exit 1; }
if [ -s /tmp/ci_failing.txt ] && [ ! -s /tmp/ci_failing_qualified.txt ]; then
  echo "::error::failures were found but NONE could be attributed to a suite — the 'Running tests/<x>.rs' parser missed"; exit 1
fi

# #581: every test binary that starts must finish with a `test result:` line. A binary that
# aborts (SIGSEGV, stack overflow, OOM kill) prints no FAILED lines and no result line, so its
# failures would vanish from every set comparison below.
started=$(grep -cE "^[[:space:]]*(Running|Doc-tests) " /tmp/ci_test.plain.log || true)
finished=$(grep -cE "^test result:" /tmp/ci_test.plain.log || true)
if [ "$started" != "$finished" ]; then
  echo "::error::$started test binaries started but $finished printed a 'test result:' line — a binary aborted and its failures are lost"; exit 1
fi
case "$cargo_rc" in
  0|101) ;;
  *) echo "::error::cargo test exited $cargo_rc (expected 0 or 101) — the run is not a verdict"; exit 1 ;;
esac
if [ "$cargo_rc" = 0 ] && [ "${failed:-0}" != 0 ]; then
  echo "::error::cargo exited 0 but $failed failures were counted"; exit 1
fi

new_failures=$(comm -23 /tmp/ci_failing.txt /tmp/ci_known.txt)
now_passing=$(comm -13 /tmp/ci_failing.txt /tmp/ci_known.txt)

rc=0

if [ -n "$now_passing" ]; then
  echo "::error::allowlisted tests now PASS — remove them from tests/KNOWN_FAILING.txt:"
  echo "$now_passing" | sed 's/^/    /'
  rc=1
fi

# The failing set must EQUAL the allowlist. Nothing more, nothing less.
#
# HISTORY, because the shape here changed for a reason. Between 2026-08-27 and 2026-08-29 this
# branched on NFT_PIN: the `deployed` leg required a strict SUPERSET with at least one extra
# failure, because the nft on chain had reverted two fixes and that leg existed to assert the
# defect was VISIBLE rather than allowlist it away. Its failure message said what to do if the
# nft were ever redeployed with the fixes — update ci/deployed-refs.env and collapse the matrix.
# That happened on 2026-08-29 (nft cf56ba5 -> 215842e, byte-verified), so the special case is
# retired and the ordinary rule applies again. The cross-program guard did not go away with it:
# scripts/parity-check.sh compares the SHIPPED pair on every run.
if [ -n "$new_failures" ]; then
  echo "::error::NEW failures not in tests/KNOWN_FAILING.txt — this is a regression:"
  echo "$new_failures" | sed 's/^/    /'
  rc=1
fi
# #581: the failures are matched by bare name above, so a same-named test in another suite would
# hide behind an allowlist entry. The suite-qualified count and the summed `failed` total must
# both equal the allowlist size too; a lost or masked failure breaks one of the three.
nq=$(wc -l < /tmp/ci_failing_qualified.txt | tr -d ' ')
nk=$(wc -l < /tmp/ci_known.txt | tr -d ' ')
if [ "$nq" != "$nk" ] || [ "${failed:-0}" != "$nk" ]; then
  echo "::error::failure counts disagree: qualified=$nq summed-failed=${failed:-0} allowlist=$nk"
  rc=1
fi
[ $rc -eq 0 ] && echo "OK: failing set matches the allowlist exactly (NFT_PIN=${NFT_PIN} -> nft ${want_nft}, engine ${have_engine})"

exit $rc
