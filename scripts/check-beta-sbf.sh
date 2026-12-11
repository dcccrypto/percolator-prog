#!/usr/bin/env bash
# fix832 (council prog832 finding 5): tell the gated devnet beta RC from the plain devnet image.
#
#   scripts/check-beta-sbf.sh gated <path/to/percolator_prog.so>   # must be the beta-gate build
#   scripts/check-beta-sbf.sh plain <path/to/percolator_prog.so>   # must NOT be the beta-gate build
#
# Reads the exported `PERCOLATOR_BUILD_FLAVOR` marker (src/v16_program.rs): `devbeta.` = built
# `--features devnet,beta-gate`; `devnet..` = plain devnet; `mainnet.` = mainnet (beta-gate
# cannot compile without devnet). The beta deploy runbook runs `gated` on the artifact it ships.
set -euo pipefail
MODE="${1:?usage: check-beta-sbf.sh gated|plain <percolator_prog.so>}"
SO="${2:?usage: check-beta-sbf.sh gated|plain <percolator_prog.so>}"
[ -f "$SO" ] || { echo "check-beta-sbf: no such file: $SO" >&2; exit 2; }
python3 - "$MODE" "$SO" <<'PY'
import sys
mode, path = sys.argv[1], sys.argv[2]
data = open(path, "rb").read()
beta = b"PERCOLATOR_BUILD_FLAVOR=devbeta." in data
plain = b"PERCOLATOR_BUILD_FLAVOR=devnet.." in data
main = b"PERCOLATOR_BUILD_FLAVOR=mainnet." in data
ok = (beta and not plain and not main) if mode == "gated" else (not beta)
print(f"check-beta-sbf {mode}: {'OK' if ok else 'FAIL'} ({len(data)} B): devbeta={beta} devnet={plain} mainnet={main}")
sys.exit(0 if ok else 1)
PY
