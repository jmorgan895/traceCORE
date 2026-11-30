#!/bin/bash
# traceCORE 7.5: builds the native window for Linux and macOS (needs the .NET 10 SDK; runs on Linux or a Mac).
#   ./build.sh [out]            -> out/linux-x64/traceCORE, out/linux-arm64/traceCORE (one self-contained file each)
#                                  out/osx-arm64/, out/osx-x64/ (folders for macos-app.sh; not signed)
#   TC_RIDS="linux-x64 osx-arm64" ./build.sh [out]   -> only those (build/universal.py passes the drive's platforms)
# Third-party parts (the .NET runtime, Photino.NET and Photino.Native, Apache-2.0/MIT) go only into release ZIPs.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); out=${1:-$here/out}
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
rids=${TC_RIDS:-linux-x64 linux-arm64 osx-arm64 osx-x64}
for rid in $rids; do
  case $rid in linux-*) ;; *) continue ;; esac
  dotnet publish "$here/traceCORE.csproj" -c Release -r "$rid" -o "$out/$rid" --nologo -v quiet
done
# macOS: not a single file. Every library sits in the app bundle so each one is signed and notarized.
for rid in $rids; do
  case $rid in osx-*) ;; *) continue ;; esac
  dotnet publish "$here/traceCORE.csproj" -c Release -r "$rid" -o "$out/$rid" --nologo -v quiet -p:PublishSingleFile=false
done
rm -rf "$here/bin" "$here/obj"
( cd "$out" && find . -type f -name 'traceCORE' -exec sha256sum {} + ) > "$out/SHA256SUMS"
echo "built into $out"
