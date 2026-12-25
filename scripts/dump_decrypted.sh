#!/usr/bin/env bash
# Dump a FairPlay-decrypted IPA from a jailbroken iOS device.
# usage: scripts/dump_decrypted.sh <bagbak|frida-dump> <bundle-id> [out-dir]
# The device must run frida-server (jailbreak); the app must be installed on it.
set -euo pipefail

TOOL=${1:-}
BID=${2:-}
OUT=${3:-dumps}
[ -n "$TOOL" ] && [ -n "$BID" ] || { echo "usage: $0 <bagbak|frida-dump> <bundle-id> [out-dir]" >&2; exit 2; }
mkdir -p "$OUT"

case "$TOOL" in
  bagbak)
    command -v bagbak >/dev/null || { echo "bagbak not in PATH (npm install -g bagbak)" >&2; exit 1; }
    bagbak -o "$OUT" "$BID"
    ;;
  frida-dump)
    DUMP_PY=${FRIDA_IOS_DUMP:-frida-ios-dump}/dump.py
    [ -f "$DUMP_PY" ] || { echo "dump.py not found; set FRIDA_IOS_DUMP to the frida-ios-dump checkout" >&2; exit 1; }
    ( cd "$OUT" && python3 "$DUMP_PY" "$BID" )
    ;;
  *)
    echo "unknown tool: $TOOL (expected bagbak or frida-dump)" >&2
    exit 2
    ;;
esac

echo "dumped into: $(cd "$OUT" && pwd)"
