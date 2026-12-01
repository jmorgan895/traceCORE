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
native_inventory() {
  PYTHONPATH="$here/../../build" python3 -c 'import sys;from native_components import write_native_inventory;write_native_inventory(*sys.argv[1:])' "$here" "$here/obj" "$out/$1" "$1"
}

for rid in $rids; do
  case $rid in linux-*) ;; *) continue ;; esac
  dotnet publish "$here/traceCORE.csproj" -c Release -r "$rid" -o "$out/$rid" --nologo -v quiet
  native_inventory "$rid"
done
# macOS: not a single file. Every library sits in the app bundle so each one is signed and notarized.
for rid in $rids; do
  case $rid in osx-*) ;; *) continue ;; esac
  dotnet publish "$here/traceCORE.csproj" -c Release -r "$rid" -o "$out/$rid" --nologo -v quiet -p:PublishSingleFile=false
  native_inventory "$rid"
done
rm -rf "$here/bin" "$here/obj"
python3 - "$out" <<'PY'
import hashlib, pathlib, sys
out = pathlib.Path(sys.argv[1])
lines = []
for path in sorted(out.rglob('traceCORE')):
    if path.is_file():
        lines.append(hashlib.sha256(path.read_bytes()).hexdigest() + '  ./' + path.relative_to(out).as_posix())
(out / 'SHA256SUMS').write_text('\n'.join(lines) + '\n')
PY
echo "built into $out"
