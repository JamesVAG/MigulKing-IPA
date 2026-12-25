#!/usr/bin/env bash
# Static analysis of an .ipa. Read-only: the input .ipa is never modified.
# usage: scripts/analyze_ipa.sh <app.ipa> [report-dir]
set -euo pipefail

IPA=${1:-}
[ -n "$IPA" ] && [ -f "$IPA" ] || { echo "usage: $0 <app.ipa> [report-dir]" >&2; exit 2; }
REPORT=${2:-"reports/$(basename "${IPA%.*}")-$(date +%Y%m%d-%H%M%S)"}
mkdir -p "$REPORT"
exec > >(tee "$REPORT/summary.txt") 2>&1

IPA_ABS="$(cd "$(dirname "$IPA")" && pwd)/$(basename "$IPA")"
echo "== input =="
echo "path:   $IPA_ABS"
echo "size:   $(stat -f%z "$IPA_ABS") bytes"
echo "sha256: $(shasum -a 256 "$IPA_ABS" | awk '{print $1}')"

WORK="$REPORT/extracted"
if [ ! -d "$WORK/Payload" ]; then
  echo
  echo "extracting to $WORK ..."
  mkdir -p "$WORK"
  unzip -q "$IPA_ABS" -d "$WORK"
fi

APP=$(find "$WORK/Payload" -maxdepth 1 -type d -name '*.app' 2>/dev/null | head -n 1)
if [ -z "$APP" ]; then
  echo "ERROR: $IPA_ABS has no Payload/*.app"
  exit 1
fi

echo
echo "== app bundle =="
echo "app: $APP"
echo
echo "== Info.plist (key fields) =="
for k in CFBundleIdentifier CFBundleExecutable CFBundleShortVersionString CFBundleVersion MinimumOSVersion DTPlatformName DTSDKName; do
  v=$(plutil -extract "$k" raw -o - "$APP/Info.plist" 2>/dev/null || echo "<absent>")
  echo "$k = $v"
done
plutil -p "$APP/Info.plist" > "$REPORT/Info.plist.txt"

BIN_NAME=$(plutil -extract CFBundleExecutable raw -o - "$APP/Info.plist" 2>/dev/null || true)
BIN="$APP/$BIN_NAME"
if [ -n "$BIN_NAME" ] && [ -f "$BIN" ]; then
  otool -L "$BIN" > "$REPORT/linkage_main.txt" 2>&1 || true
  echo
  echo "== main binary linkage (saved to $REPORT/linkage_main.txt) =="
  cat "$REPORT/linkage_main.txt"
else
  echo "WARNING: main executable not found (CFBundleExecutable='$BIN_NAME')"
fi

echo
echo "== Mach-O binaries: arch + FairPlay encryption (cryptid) =="
printf '%-80s %-8s %-7s %-10s %s\n' "file" "arch" "cryptid" "cryptoff" "cryptsize"
find "$APP" -type f \( -perm -111 -o -name '*.dylib' \) -print0 | while IFS= read -r -d '' f; do
  if ! file -b "$f" | grep -q 'Mach-O'; then
    continue
  fi
  rel="${f#"$APP"/}"
  archs=$(lipo -archs "$f" 2>/dev/null || echo '?')
  for a in $archs; do
    info=$(otool -arch "$a" -l "$f" 2>/dev/null | awk '
      /cmd LC_ENCRYPTION_INFO/ { enc=1 }
      enc && $1=="cryptoff"  { off=$2 }
      enc && $1=="cryptsize" { sz=$2 }
      enc && $1=="cryptid"   { id=$2; enc=0 }
      END {
        if (id == "") print "none - -"
        else print id, off, sz
      }')
    printf '%-80s %-8s %s\n' "$rel" "$a" "$info"
  done
done

echo
echo "== code signature (as shipped) =="
codesign -dv --verbose=4 "$APP" > "$REPORT/codesign_app.txt" 2>&1 || true
cat "$REPORT/codesign_app.txt"
codesign -d --entitlements :- "$APP" > "$REPORT/entitlements.plist" 2>/dev/null || true
if [ -s "$REPORT/entitlements.plist" ]; then
  echo "entitlements saved to $REPORT/entitlements.plist"
fi
if [ -f "$APP/embedded.mobileprovision" ]; then
  security cms -D -i "$APP/embedded.mobileprovision" > "$REPORT/provisioning.plist" 2>/dev/null || true
  echo "provisioning profile decoded to $REPORT/provisioning.plist"
fi

echo
echo "== Unity / IL2CPP =="
found=0
while IFS= read -r -d '' f; do
  found=1
  rel="${f#"$APP"/}"
  size=$(stat -f%z "$f")
  magic=$(od -An -tx1 -N4 "$f" | tr -d ' \n')
  ver=$(od -An -tu4 -j4 -N4 "$f" | tr -d ' \n')
  echo "global-metadata: $rel"
  echo "  size:   $size bytes"
  echo "  magic:  $magic (expected af1bb1fa for a plaintext header)"
  if [ "$magic" = "af1bb1fa" ]; then
    echo "  state:  plaintext, header version field = $ver"
  else
    echo "  state:  not plaintext (encrypted or obfuscated); ignore version=$ver"
  fi
done < <(find "$APP" -type f -name global-metadata.dat -print0)
[ "$found" = 1 ] || echo "global-metadata.dat not found under the app bundle"

UF="$APP/Frameworks/UnityFramework.framework/UnityFramework"
if [ -f "$UF" ]; then
  echo "UnityFramework binary present: Frameworks/UnityFramework.framework/UnityFramework"
  echo "  exported il2cpp_* symbols: $(nm -gU "$UF" 2>/dev/null | awk '$3 ~ /^_il2cpp_/' | wc -l | tr -d ' ')"
fi

echo
echo "== Frameworks =="
ls -1 "$APP/Frameworks" 2>/dev/null || echo "(none)"
echo
echo "== PlugIns (app extensions) =="
ls -1 "$APP/PlugIns" 2>/dev/null || echo "(none)"
echo
echo "== Top-level bundle entries =="
ls -1 "$APP"

echo
echo "report written to: $REPORT"
