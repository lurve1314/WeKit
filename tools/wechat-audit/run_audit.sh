#!/bin/sh
# Static host-compatibility audit for a WeChat APK, without Gradle / Android SDK.
#
# usage: run_audit.sh <wechat.apk> [out-dir]
#   WEKIT_SRC   source root to audit (default: app/src/main/java)
#
# Produces, in <out-dir>:
#   strings.txt            every DEX string in the APK
#   classes.txt            every class descriptor + superclass
#   anchors.json           every string anchor used by WeKit matchers + presence
#   anchors_missing.json   anchors absent from this APK
#   bound_check.json       className / declaredClass / searchPackages literals + presence
set -eu
APK="$1"
OUT="${2:-./audit-out}"
SRC="${WEKIT_SRC:-app/src/main/java}"
HERE="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$OUT"

echo "== 1/5 dex string pools"
python3 "$HERE/dexstrings.py" "$APK" "$OUT"
echo "== 2/5 class table"
python3 "$HERE/dexindex.py" classes "$APK" "$OUT/classes.txt"
echo "== 3/5 matcher string anchors"
python3 "$HERE/anchor_check.py" "$SRC" "$OUT/strings.txt" "$OUT"
echo "== 4/5 bound class / package literals"
python3 "$HERE/check_bound_classes.py" "$SRC" "$OUT/classes.txt" "$OUT/bound_check.json"
echo "== 5/5 guard analysis for missing anchors"
python3 "$HERE/guard_check.py" "$OUT/anchors_missing.json" "$SRC"
