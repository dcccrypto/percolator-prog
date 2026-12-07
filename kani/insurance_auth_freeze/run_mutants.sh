#!/usr/bin/env bash
# authfreeze-d5d3ee7 (round 2) negative controls: each mutant is one deliberate defect in a copy of the production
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
# A2 (council round 1, prover): the kind-2 branch also moves key 1. Must die on the frame harness.
mutate A2_kind2_moves_both kani_iaf_rotate_frame \
  '        KIND_INSURANCE_OPERATOR => next.operator = new_pubkey,' \
  '        KIND_INSURANCE_OPERATOR => {
            next.operator = new_pubkey;
            next.insurance = new_pubkey;
        }' || rc=1
# A: the kind-1 branch also moves key 2.
mutate A_kind1_moves_both kani_iaf_rotate_frame \
  '        KIND_INSURANCE => next.insurance = new_pubkey,' \
  '        KIND_INSURANCE => {
            next.insurance = new_pubkey;
            next.operator = new_pubkey;
        }' || rc=1
# a kind writes the wrong key.
mutate wrong_field kani_iaf_rotate_frame \
  '        KIND_BACKING_BUCKET => next.bucket = new_pubkey,' \
  '        KIND_BACKING_BUCKET => next.oracle = new_pubkey,' || rc=1
# asset 0's operator (kind 2) becomes rotatable again.
mutate asset0_operator_unfrozen kani_iaf_asset0_insurance_pair_never_moves \
  '    asset_index == 0 && (kind == KIND_INSURANCE || kind == KIND_INSURANCE_OPERATOR)' \
  '    asset_index == 0 && kind == KIND_INSURANCE' || rc=1
# the freeze leaks onto assets 1..N (AF-4 says they keep rotating).
mutate refuses_every_asset kani_iaf_kind_domain \
  '    asset_index == 0 && (kind == KIND_INSURANCE || kind == KIND_INSURANCE_OPERATOR)' \
  '    asset_index < 4 && (kind == KIND_INSURANCE || kind == KIND_INSURANCE_OPERATOR)' || rc=1
# round 1's kind 5 (or any kind > 4) accepted again.
mutate kind5_accepted kani_iaf_kind_domain \
  '    if kind > KIND_ORACLE {
        return Err(Refusal::UnknownKind);' \
  '    if kind > 5 {
        return Err(Refusal::UnknownKind);' || rc=1
# birth ignores the module (creator born, the pre-round-2 behaviour).
mutate birth_creator kani_iaf_birth_is_bound_and_frozen \
  '        Some(m) if m != [0u8; 32] => m,' \
  '        Some(_) => creator,' || rc=1
# birth does not freeze.
mutate birth_unfrozen kani_iaf_birth_is_bound_and_frozen \
  '    Birth { authority: key, operator: key, p4_flags: with_frozen_bit(p4_flags) }' \
  '    Birth { authority: key, operator: key, p4_flags }' || rc=1
# birth binds only the authority.
mutate birth_operator_creator kani_iaf_birth_is_bound_and_frozen \
  '    Birth { authority: key, operator: key, p4_flags: with_frozen_bit(p4_flags) }' \
  '    Birth { authority: key, operator: creator, p4_flags: with_frozen_bit(p4_flags) }' || rc=1
# D (council round 1): the FROZEN value is not 0x10 (collides with nothing yet, but moves the ABI bit).
mutate D_bit_value kani_iaf_bit_value_and_isolation \
  'pub const P4_FLAG_INSURANCE_AUTH_FROZEN: u8 = 0x10;
const _: () = assert!(P4_FLAG_INSURANCE_AUTH_FROZEN == 1 << 4);' \
  'pub const P4_FLAG_INSURANCE_AUTH_FROZEN: u8 = 0x20;' || rc=1
# E: is_frozen reads another bit.
mutate E_isfrozen_wrong_mask kani_iaf_bit_value_and_isolation \
  '    p4_flags & P4_FLAG_INSURANCE_AUTH_FROZEN != 0' \
  '    p4_flags & 0x08 != 0' || rc=1
# F: with_frozen_bit sets another bit.
mutate F_setbit_wrong_mask kani_iaf_bit_value_and_isolation \
  '    p4_flags | P4_FLAG_INSURANCE_AUTH_FROZEN' \
  '    p4_flags | 0x08' || rc=1
# (Round 1's mutants B and C targeted the kind-5 guard, which no longer exists.)
# afr3 (council round 2 skeptic): kind 0 also overwrites the insurance key when byte 15 of the new key is 7.
mutate S_midbyte_kind0_moves_insurance kani_iaf_asset0_insurance_pair_never_moves \
  '        KIND_ADMIN => next.admin = new_pubkey,' \
  '        KIND_ADMIN => {
            next.admin = new_pubkey;
            if new_pubkey[15] == 7 {
                next.insurance = new_pubkey;
            }
        }' || rc=1
# afr3 NEW-1 escape: the signature is not required.
mutate N1_escape_unsigned kani_iaf_no_pool_escape_exact \
  '    caller_signed && pool_provably_absent && caller != [0u8; 32] && caller == marketauth && bound' \
  '    pool_provably_absent && caller != [0u8; 32] && caller == marketauth && bound' || rc=1
# the pool does not need to be provably absent.
mutate N2_escape_pool_ignored kani_iaf_no_pool_escape_exact \
  '    caller_signed && pool_provably_absent && caller != [0u8; 32] && caller == marketauth && bound' \
  '    caller_signed && caller != [0u8; 32] && caller == marketauth && bound' || rc=1
# any signer, not only marketauth.
mutate N3_escape_any_caller kani_iaf_no_pool_escape_exact \
  '    caller_signed && pool_provably_absent && caller != [0u8; 32] && caller == marketauth && bound' \
  '    caller_signed && pool_provably_absent && caller != [0u8; 32] && bound' || rc=1
# a market not bound to the module (e.g. frozen to another key) also escapes.
mutate N4_escape_unbound kani_iaf_no_pool_escape_exact \
  '        Some(m) => m != [0u8; 32] && asset0_insurance_authority == m,' \
  '        Some(m) => m != [0u8; 32],' || rc=1
# afr4 (council round 3, finding 9): the Prover's byte-7 mutants, which survived bytes {0,15,31}.
# P1: the escape opens for a non-marketauth caller whose key has byte 7 == 7.
mutate P1_byte7_escape_any_caller kani_iaf_no_pool_escape_exact \
  '    caller_signed && pool_provably_absent && caller != [0u8; 32] && caller == marketauth && bound' \
  '    caller_signed && pool_provably_absent && caller != [0u8; 32] && (caller == marketauth || caller[7] == 7) && bound' || rc=1
# P2: kind 0 also overwrites the insurance key when byte 7 of the new key is 7.
mutate P2_byte7_kind0_moves_insurance kani_iaf_asset0_insurance_pair_never_moves \
  '        KIND_ADMIN => next.admin = new_pubkey,' \
  '        KIND_ADMIN => {
            next.admin = new_pubkey;
            if new_pubkey[7] == 7 {
                next.insurance = new_pubkey;
            }
        }' || rc=1
# afr4 module-key payout rule. M1: the signature is ignored (would also refuse stake 29's signed CPI).
mutate M1_module_refused_even_signed kani_iaf_module_payout_needs_signature_exact \
  '    is_module && !payee_signed' \
  '    is_module' || rc=1
# M2: the refusal is bypassable by a payee whose byte 7 is 0 (the veto reopened for most keys).
mutate M2_byte7_bypass kani_iaf_module_payout_needs_signature_exact \
  '    is_module && !payee_signed' \
  '    is_module && !payee_signed && payee[7] != 0' || rc=1
# M3: wallets refused too (W4-PAYOUT permissionless settle removed).
mutate M3_wallets_refused kani_iaf_module_payout_needs_signature_exact \
  '    is_module && !payee_signed' \
  '    !payee_signed' || rc=1
# M4: the zero module counts as a module (no pinned stake program would refuse every unsigned zero-key payee).
mutate M4_zero_module kani_iaf_module_payout_needs_signature_exact \
  '        Some(m) => m != [0u8; 32] && payee == m,' \
  '        Some(m) => payee == m,' || rc=1
rm -f "$OUT"
exit $rc
