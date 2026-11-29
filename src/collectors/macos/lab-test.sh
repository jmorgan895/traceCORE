#!/bin/sh
# traceCORE 7.5 Phase D lab test on an authorised, disposable Mac (owner-run). Builds, signs and notarises tccollect,
# then collects twice (without and with Full Disk Access) to an external drive and verifies both packages.
# Usage: sh lab-test.sh "<Developer ID Application: ...>" <notarytool keychain profile> /Volumes/<drive> "<examiner>"
# Record the results in docs/7.5/LAB-RESULTS.md (Mac model, chip, macOS version and build, what was denied).
set -eu
ID="$1"; PROFILE="$2"; DRIVE="$3"; WHO="$4"
cd "$(dirname "$0")"
swift build -c release --arch arm64 --arch x86_64
BIN=.build/apple/Products/Release/tccollect
codesign --force --options runtime --timestamp --sign "$ID" "$BIN"
ditto -c -k --keepParent "$BIN" /tmp/tccollect.zip
xcrun notarytool submit /tmp/tccollect.zip --keychain-profile "$PROFILE" --wait
codesign --verify --strict --verbose=2 "$BIN"
spctl --assess --type execute --verbose "$BIN" || echo "spctl assessment failed (see above)"
DEFS="$(cd ../../.. && pwd)/app/artifacts/artifacts-pack.json"
STAMP=$(date +%Y%m%d-%H%M%S); HOST=$(scutil --get LocalHostName)
"$BIN" preflight --defs "$DEFS" --out "$DRIVE/x" > "$DRIVE/lab-$HOST-$STAMP-preflight.json"
echo "1/2: collecting WITHOUT Full Disk Access for this terminal (expect Safari, TCC and Messages denied)"
"$BIN" collect --defs "$DEFS" --profile triage --live --examiner "$WHO" --case LAB --authority "lab test on own disposable Mac" --out "$DRIVE/lab-$HOST-$STAMP-noFDA"
echo "Now grant Full Disk Access to this terminal app (System Settings > Privacy & Security), reopen it, and press Enter."
read _
"$BIN" collect --defs "$DEFS" --profile triage --live --examiner "$WHO" --case LAB --authority "lab test on own disposable Mac" --out "$DRIVE/lab-$HOST-$STAMP-FDA"
for p in "$DRIVE/lab-$HOST-$STAMP-noFDA" "$DRIVE/lab-$HOST-$STAMP-FDA"; do python3 ../../../app/exchange/tcx.py verify "$p" --text | head -8; done
echo "Done. Send the two packages' manifest.json files (not the evidence) and the preflight JSON for the record."
