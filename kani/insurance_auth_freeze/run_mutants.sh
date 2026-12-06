#!/usr/bin/env bash
# authfreeze-d5d3ee7 negative controls: each mutant is one deliberate defect in a copy of the production
# file; the named harness must report VERIFICATION FAILED. A mutant whose edit does not apply, or whose
# harness still passes, makes this script exit non-zero.
set -uo pipefail
cd "$(dirname "$0")"
SRC=../../src/insurance_auth_freeze_v22.rs
OUT=mutants/insurance_auth_freeze_v22_mutant.rs
rc=0
mkdir -p mutants
mutate() { # name harness old new
  local name=$1 harness=$2 old=$3 new=$4
  python3 - "$SRC" "$OUT" "$old" "$new" <<'PY' || { echo "MUTANT $name: edit did not apply"; return 2; }
import sys
src, out, old, new = sys.argv[1:5]
s = open(src).read()
if s.count(old) != 1:
    sys.exit(1)
open(out, "w").write(s.replace(old, new))
PY
  if cargo kani -j 2 --output-format terse --features mutant --harness "$harness" >"mutants/$name.log" 2>&1; then
    echo "MUTANT $name ($harness): SURVIVED (harness passed) -- FAIL"; return 1
  fi
  if grep -q "VERIFICATION:- FAILED" "mutants/$name.log"; then
    echo "MUTANT $name ($harness): killed"
  else
    echo "MUTANT $name ($harness): no FAILED verdict (build error?) -- see mutants/$name.log"; return 3
  fi
}
# frozen check dropped: a frozen market can be re-bound / rotated
mutate frozen_ignored kani_iaf_frozen_is_final \
  '    if is_frozen(p4_flags) {
        return Err(Refusal::Frozen);
    }' \
  '' || rc=1
# any wallet accepted as the target (the pre-freeze rule)
mutate wallet_target kani_iaf_only_move_is_to_the_module \
  '        Some(m) if m != [0u8; 32] && new_pubkey == m => m,
        _ => return Err(Refusal::Frozen),' \
  '        Some(m) if m != [0u8; 32] && new_pubkey == m => m,
        _ => new_pubkey,' || rc=1
# freeze set after the FIRST key instead of both
mutate freeze_early kani_iaf_bound_iff_frozen \
  'let flags = if a == m && o == m {' \
  'let flags = if a == m || o == m {' || rc=1
# freeze bit never set by the bind
mutate never_freezes kani_iaf_cover_bind_and_freeze \
  'let flags = if a == m && o == m { with_frozen_bit(p4_flags) } else { p4_flags };' \
  'let flags = p4_flags;' || rc=1
rm -f "$OUT"
exit $rc
