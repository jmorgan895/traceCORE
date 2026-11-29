#!/bin/sh
# traceCORE 7.5 Phase E lab test on an authorised, disposable Linux PC or VM (owner-run): Ubuntu LTS, Debian stable,
# Fedora/RHEL family. Uses the static file built for this chip; collects as a normal user, then with sudo, to an
# external drive, and verifies both. Optional third run: an offline disk mounted read-only at $5.
# Usage: sh lab-test-linux.sh <path to tccollect> /media/<user>/<drive> "<examiner>" <definitions pack> [<offline mount>]
# Record the results in docs/7.5/LAB-RESULTS.md (distribution and version, kernel, chip, what was denied).
set -eu
TC="$1"; DRIVE="$2"; WHO="$3"; DEFS="$4"; OFF="${5:-}"
STAMP=$(date +%Y%m%d-%H%M%S); HOST=$(hostname)
sha256sum "$TC"
"$TC" preflight --defs "$DEFS" --out "$DRIVE/x" > "$DRIVE/lab-$HOST-$STAMP-preflight.json"
echo "1/2: as $(id -un) (expect system logs denied)"
"$TC" collect --defs "$DEFS" --profile triage --live --examiner "$WHO" --case LAB --authority "lab test on own disposable computer" --out "$DRIVE/lab-$HOST-$STAMP-user"
echo "2/2: with sudo"
sudo "$TC" collect --defs "$DEFS" --profile triage --live --examiner "$WHO" --case LAB --authority "lab test on own disposable computer" --out "$DRIVE/lab-$HOST-$STAMP-root"
if [ -n "$OFF" ]; then
  echo "3: offline disk at $OFF"
  sudo "$TC" collect --defs "$DEFS" --offline "$OFF" --examiner "$WHO" --case LAB --authority "lab test" --out "$DRIVE/lab-$HOST-$STAMP-offline"
fi
for p in "$DRIVE"/lab-$HOST-$STAMP-*; do [ -d "$p" ] && python3 "$(dirname "$DEFS")/../exchange/tcx.py" verify "$p" --text | head -4; done
echo "Done. Send the manifest.json files and the preflight JSON (not the evidence) for the record."
