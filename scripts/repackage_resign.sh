#!/usr/bin/env bash
# Re-sign an extracted .app and pack it into an .ipa. App extensions are re-signed before the app.
# usage: scripts/repackage_resign.sh <app-dir> <signing-identity> [entitlements.plist] [out.ipa]
# <signing-identity> is a codesign identity ("Apple Development: ...", "-" for ad-hoc).
set -euo pipefail

APP=${1:?usage: repackage_resign.sh <app-dir> <signing-identity> [entitlements.plist] [out.ipa]}
IDENTITY=${2:?usage: repackage_resign.sh <app-dir> <signing-identity> [entitlements.plist] [out.ipa]}
ENT=${3:-}
OUT=${4:-}
[ -d "$APP" ] || { echo "no app dir: $APP" >&2; exit 1; }
APP=$(cd "$(dirname "$APP")" && pwd)/$(basename "$APP")
[ -n "$OUT" ] || OUT="$(pwd)/$(basename "${APP%.app}")-resigned.ipa"
if [ -n "$ENT" ]; then
  [ -f "$ENT" ] || { echo "no entitlements file: $ENT" >&2; exit 1; }
  ENT=$(cd "$(dirname "$ENT")" && pwd)/$(basename "$ENT")
fi

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/Payload"
ditto "$APP" "$WORK/Payload/$(basename "$APP")"
APP2="$WORK/Payload/$(basename "$APP")"

find "$APP2" -type d -name _CodeSignature -prune -exec rm -rf {} +
find "$APP2" -type f -name CodeResources -delete
rm -f "$APP2/embedded.mobileprovision"

sign() {
  local target=$1
  shift
  codesign --force --sign "$IDENTITY" --timestamp=none "$@" "$target"
}

# Nested bundles, deepest first (frameworks/extensions may contain further bundles).
find "$APP2" \( -name '*.framework' -o -name '*.appex' -o -name '*.dylib' \) -print |
  awk '{ print length($0) "\t" $0 }' | sort -rn | cut -f2- |
  while IFS= read -r item; do
    [ -e "$item" ] || continue
    case "$item" in
      *.appex)
        if [ -n "$ENT" ]; then sign "$item" --entitlements "$ENT"; else sign "$item"; fi
        ;;
      *) sign "$item" ;;
    esac
  done

if [ -n "$ENT" ]; then
  sign "$APP2" --entitlements "$ENT"
else
  sign "$APP2" --generate-entitlement-der
fi

codesign --verify --deep --strict --verbose=2 "$APP2" 2>&1 || {
  echo "codesign verification failed" >&2
  exit 1
}

rm -f "$OUT"
( cd "$WORK" && zip -qry "$OUT" Payload )
echo "ipa: $(cd "$(dirname "$OUT")" && pwd)/$(basename "$OUT")"
shasum -a 256 "$OUT"
