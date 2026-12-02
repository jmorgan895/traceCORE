#!/bin/bash
# traceCORE 7.5: makes traceCORE.app from build.sh's macOS output, then (optionally) signs, notarizes and staples it.
# Runs on the examiner's Mac. Signing credentials stay on that Mac: the Developer ID certificate in the login keychain
# and a notarytool keychain profile (xcrun notarytool store-credentials). Nothing here reads or writes a password.
#
#   ./macos-app.sh <build-out> <arm64|x64> <dest-folder>                      -> unsigned traceCORE.app (for testing)
#   TC_SIGN_ID="Developer ID Application: …" TC_NOTARY_PROFILE=tracecore \
#   ./macos-app.sh <build-out> <arm64|x64> <dest-folder>                      -> signed, notarized, stapled
set -euo pipefail
src="$1/osx-$2"; dest="$3"; app="$dest/traceCORE.app"
[ -x "$src/traceCORE" ] || { echo "no macOS build in $src (run build.sh first)"; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
ver=${TC_VERSION:-0.0.0}
version_fields=$(python3 - "$here/../../build" "$ver" <<'PY'
import pathlib,sys
sys.path.insert(0,sys.argv[1])
from versioning import mac_versions
print('\n'.join(mac_versions(sys.argv[2],pathlib.Path(sys.argv[1])/'release-version.json')))
PY
)
short_ver=$(echo "$version_fields" | head -1)
build_ver=$(echo "$version_fields" | tail -1)
rm -rf "$app"; mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp -R "$src/." "$app/Contents/MacOS/"
[ -f "$here/traceCORE.icns" ] && cp "$here/traceCORE.icns" "$app/Contents/Resources/"
cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>traceCORE</string>
  <key>CFBundleDisplayName</key><string>traceCORE</string>
  <key>CFBundleIdentifier</key><string>com.elementalenterprise.tracecore</string>
  <key>CFBundleExecutable</key><string>traceCORE</string>
  <key>CFBundleIconFile</key><string>traceCORE</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$short_ver</string>
  <key>CFBundleVersion</key><string>$build_ver</string>
  <key>LSMinimumSystemVersion</key><string>12.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST
if [ -z "${TC_SIGN_ID:-}" ]; then echo "made $app (not signed: set TC_SIGN_ID and TC_NOTARY_PROFILE to sign)"; exit 0; fi
ent="$here/entitlements.plist"
# Libraries first, then the app; hardened runtime (needed for notarization). .NET needs JIT.
find "$app/Contents/MacOS" -type f \( -name '*.dylib' -o -name '*.so' \) -exec codesign --force --timestamp --options runtime --sign "$TC_SIGN_ID" {} \;
codesign --force --timestamp --options runtime --entitlements "$ent" --sign "$TC_SIGN_ID" "$app/Contents/MacOS/traceCORE"
codesign --force --timestamp --options runtime --entitlements "$ent" --sign "$TC_SIGN_ID" "$app"
codesign --verify --deep --strict --verbose=2 "$app"
zip="$dest/traceCORE-notarize.zip"; rm -f "$zip"; ditto -c -k --keepParent "$app" "$zip"
xcrun notarytool submit "$zip" --keychain-profile "${TC_NOTARY_PROFILE:?set TC_NOTARY_PROFILE}" --wait
xcrun stapler staple "$app"; rm -f "$zip"
spctl --assess --type execute --verbose=2 "$app"
echo "signed, notarized and stapled: $app"
