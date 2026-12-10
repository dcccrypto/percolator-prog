#!/usr/bin/env bash
# v2.2 per-market preflight (readiness item 8). READ-ONLY: fetches account bytes over RPC and
# decodes them with the program's own validated readers (examples/preflight_v22.rs). It never
# signs or sends a transaction.
#
# Usage:
#   scripts/preflight-v22.sh <market_pubkey> [<asset_index>=<matcher_ctx_pubkey> ...] [-- <extra preflight flags>]
# Env:
#   RPC_URL   default https://api.devnet.solana.com (DEVNET). A mainnet URL is refused unless
#             PREFLIGHT_ALLOW_MAINNET=1 (this tool is built for the devnet RC; it is still read-only).
# Examples:
#   scripts/preflight-v22.sh 7xKX...market 0=9aBc...ctx
#   scripts/preflight-v22.sh 7xKX...market 0=9aBc...ctx -- --oi-cap-q-max 1000000000000 --json
# Exit code: the example's (0 PASS, 1 FAIL, 2 usage/decode error); 3 if a fetch fails.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RPC_URL="${RPC_URL:-https://api.devnet.solana.com}"
case "$RPC_URL" in
  *mainnet*) [ "${PREFLIGHT_ALLOW_MAINNET:-0}" = "1" ] || { echo "refusing mainnet RPC ($RPC_URL); set PREFLIGHT_ALLOW_MAINNET=1 to read mainnet"; exit 2; } ;;
esac
[ $# -ge 1 ] || { sed -n 2,14p "$0"; exit 2; }
market="$1"; shift
ctx_args=(); extra=()
while [ $# -gt 0 ]; do
  case "$1" in
    --) shift; extra=("$@"); break ;;
    *=*) ctx_args+=("$1"); shift ;;
    *) echo "bad argument: $1 (want <asset_index>=<matcher_ctx_pubkey>, or -- then flags)"; exit 2 ;;
  esac
done
command -v solana >/dev/null || { echo "solana CLI not found"; exit 2; }
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT

fetch() { # pubkey -> file
  solana account "$1" --url "$RPC_URL" --output-file "$2" >/dev/null 2>"$tmp/err" \
    || { echo "fetch $1 failed: $(cat "$tmp/err")"; exit 3; }
}
fetch "$market" "$tmp/market.bin"
flags=(--market "$tmp/market.bin")
for a in ${ctx_args[@]+"${ctx_args[@]}"}; do
  i="${a%%=*}"; pk="${a#*=}"
  fetch "$pk" "$tmp/ctx_$i.bin"
  flags+=(--matcher-ctx "$i=$tmp/ctx_$i.bin")
done
# J4/J5 checks need C_m (the LP portfolio equity) and the matcher ctx: derive both read-only from the
# market account (vault-LP portfolio pubkey) and that portfolio's matcher config.
EX=(cargo run -q --example preflight_v22 --features devnet --)
lp_args=()
if command -v solana >/dev/null; then
  cd "$ROOT"
  while IFS='=' read -r i pk; do
    [ -n "${pk:-}" ] || continue
    if solana account "$pk" --url "$RPC_URL" --output-file "$tmp/lp_$i.bin" >/dev/null 2>&1; then
      flags+=(--lp-portfolio "$i=$tmp/lp_$i.bin"); lp_args+=("$i")
    fi
  done < <("${EX[@]}" --market "$tmp/market.bin" --print-lp-portfolios 2>/dev/null || true)
  if [ ${#lp_args[@]} -gt 0 ] && [ ${#ctx_args[@]} -eq 0 ]; then
    while IFS='=' read -r i pk; do
      [ -n "${pk:-}" ] || continue
      if solana account "$pk" --url "$RPC_URL" --output-file "$tmp/ctx_$i.bin" >/dev/null 2>&1; then
        flags+=(--matcher-ctx "$i=$tmp/ctx_$i.bin")
      fi
    done < <("${EX[@]}" --market "$tmp/market.bin" --print-matcher-ctx $(for i in "${lp_args[@]}"; do printf -- '--lp-portfolio %s=%s ' "$i" "$tmp/lp_$i.bin"; done) 2>/dev/null || true)
  fi
  slot="$(solana slot --url "$RPC_URL" 2>/dev/null || true)"
  [ -z "$slot" ] || flags+=(--now-slot "$slot")
fi
echo "preflight: market $market via $RPC_URL ($(wc -c < "$tmp/market.bin" | tr -d ' ') B)" >&2
cd "$ROOT"
cargo run -q --example preflight_v22 --features devnet -- "${flags[@]}" ${extra[@]+"${extra[@]}"}
