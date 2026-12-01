#!/usr/bin/env bash
# traceCORE 7.5: starts traceCORE from the universal drive on Linux or macOS (traceCORE/platform/launch.sh).
# Start-traceCORE-linux.sh at the drive root runs this; on a Mac, "Start traceCORE.app" opens the window and this
# script is for Terminal use (bash /Volumes/<drive>/traceCORE/platform/launch.sh --help).
#
# Rules: the drive is found from where this script is, never from the current folder. Nothing is installed. Nothing is
# copied off the drive unless the examiner asks (--stage, or yes to the question when the drive cannot run programs).
# Gatekeeper, noexec mounts and endpoint policy are reported, never worked around. The window never runs as root.
# TC_TEST_UID, TC_TEST_NOEXEC and TC_TEST_WEBKIT exist for dev/tests/universal.ps1 only (they can only refuse more,
# or skip the root and WebKit checks that protect the examiner, never a manifest check).
set -u
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
app=$(cd "$here/.." && pwd -P)
drive=$(cd "$app/.." && pwd -P)
me=${TC_LAUNCHER:-$0}
say() { printf '%s\n' "$*" >&2; }
die() { local c=$1; shift; say "traceCORE: $*"; exit "$c"; }

[ -f "$app/UI-Bridge.ps1" ] || die 2 "the traceCORE folder is incomplete (UI-Bridge.ps1 missing). Copy the whole package again."
case "$(uname -s)" in Darwin) os=macos ;; Linux) os=linux ;; *) die 2 "this computer's system ($(uname -s)) is not supported." ;; esac
case "$(uname -m)" in x86_64|amd64) arch=x64 ;; arm64|aarch64) arch=arm64 ;; *) die 2 "this processor ($(uname -m)) is not supported." ;; esac
if [ "$os" = macos ] && [ "$arch" = x64 ] && [ "$(sysctl -n hw.optional.arm64 2>/dev/null)" = 1 ]; then arch=arm64; fi   # under Rosetta
plat="$here/$os-$arch"
[ -d "$plat" ] || die 2 "this drive has no programs for $os-$arch. The 7.5 drive carries macos-arm64, macos-x64 and linux-x64 (linux-arm64 is not validated)."
ver=$(sed -n 's/.*"Version"[^"]*"\([^"]*\)".*/\1/p' "$plat/MANIFEST.json" 2>/dev/null | head -1)
uid=${TC_TEST_UID:-$(id -u)}

sha_check() {   # sha_check <dir> [file]: the dir's SHA256SUMS (all files, or one)
  local d=$1 f=${2:-}
  [ -f "$d/SHA256SUMS" ] || { say "traceCORE: $d/SHA256SUMS is missing."; return 1; }
  if [ -n "$f" ]; then
    (cd "$d" && {
      entry=$(awk -v path="./$f" 'substr($0,67)==path {print}' SHA256SUMS)
      [ -n "$entry" ] || { say "traceCORE: $f is not in SHA256SUMS."; exit 1; }
      # Explicit stdin works with both GNU and BSD sha256sum.
      printf '%s\n' "$entry" | { if command -v sha256sum >/dev/null; then sha256sum -c --quiet -; else shasum -a 256 -c -s -; fi; }
    })
  else
    (cd "$d" && if command -v sha256sum >/dev/null; then sha256sum -c --quiet SHA256SUMS; else shasum -a 256 -c -q SHA256SUMS; fi)
  fi
}

can_run() {   # can programs run from this folder? (exFAT keeps no permission bits; noexec mounts refuse every program)
  local d=$1
  [ "${TC_TEST_NOEXEC:-}" = 1 ] && [ "$d" = "$plat" ] && return 1
  if [ "$os" = linux ] && command -v findmnt >/dev/null; then
    findmnt -n -o OPTIONS -T "$d" 2>/dev/null | tr ',' '\n' | grep -qx noexec && return 1
  fi
  [ -x "$d/tccollect" ] || [ -x "$d/traceCORE" ] || [ -x "$d/pwsh/pwsh" ] || return 1
  "$d/pwsh/pwsh" -Version >/dev/null 2>&1 || return 1
  return 0
}

stage_root() { printf '%s' "${XDG_DATA_HOME:-$HOME/.local/share}/traceCORE-staging"; }

stage() {   # stage <dest-parent>: copy this computer's program files there, check every file, record what was made
  local parent=$1 dest
  dest="$parent/$ver-$os-$arch"
  mkdir -p "$dest" || die 6 "could not create $dest."
  say "Copying $(du -sh "$plat" 2>/dev/null | cut -f1) of program files to $dest ..."
  cp -R "$plat/." "$dest/" || die 6 "the copy to $dest failed."
  printf 'traceCORE staging copy\nversion=%s\nplatform=%s-%s\nfrom=%s\nmade=%s\n' "$ver" "$os" "$arch" "$plat" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$dest/.tracecore-staging"
  [ -f "$dest/EXECUTABLES" ] && while IFS= read -r f; do [ -n "$f" ] && chmod +x "$dest/$f"; done < "$dest/EXECUTABLES"
  sha_check "$dest" || { rm -rf "$dest"; die 6 "the staged copy does not match the drive's manifest; it was removed."; }
  say "Staged and checked: $dest (remove it later with: bash \"$me\" --clean-staging)"
  plat=$dest; staged=1
}

clean_staging() {
  local r n=0; r=$(stage_root)
  for d in "$r"/* "${1:-}"; do
    [ -n "$d" ] && [ -f "$d/.tracecore-staging" ] || continue
    grep -q '^traceCORE staging copy$' "$d/.tracecore-staging" || continue
    rm -rf "$d" && n=$((n+1)) && say "removed $d"
  done
  say "traceCORE: $n staged cop$( [ $n = 1 ] && echo y || echo ies) removed. Nothing else was touched."
}

usage() {
  cat >&2 <<EOF
traceCORE $ver for $os-$arch

  (nothing)              open the traceCORE window
  --verify               check every program file for this computer against the drive's manifest
  --verify-package FILE  check an evidence exchange package (.tcx) without opening the window
  collect ARGS           run the collector without a window (tccollect; see its --help)
  --stage [DIR]          copy this computer's program files to DIR first (default $(stage_root))
                         and run from there; for drives that cannot run programs (noexec, policy)
  --clean-staging [DIR]  remove staged copies this script made (only folders with its marker)
EOF
}

staged=0
case "${1:-}" in
  -h|--help) usage; exit 0 ;;
  --verify)
    sha_check "$plat" || die 1 "program files differ from the manifest: copy the package to the drive again."
    extra=$(cd "$plat" && find . -type f ! -name MANIFEST.json ! -name SHA256SUMS ! -name EXECUTABLES ! -name .tracecore-staging ! -path './.net-extract/*' | LC_ALL=C sort | LC_ALL=C comm -23 - <(sed 's/^[0-9a-f]*  //' SHA256SUMS | LC_ALL=C sort))
    [ -z "$extra" ] || { say "$extra"; die 1 "files that are not in the manifest were added to the program folder (listed above): copy the package to the drive again."; }
    say "traceCORE: every program file for $os-$arch matches the manifest ($ver), and nothing was added."; exit 0 ;;
  --clean-staging) clean_staging "${2:-}"; exit 0 ;;
esac

if ! can_run "$plat"; then
  for d in "$(stage_root)/$ver-$os-$arch"; do   # a staged copy made earlier for this version, still matching
    if [ -f "$d/.tracecore-staging" ] && can_run "$d" && sha_check "$d" 2>/dev/null; then plat=$d; staged=1; fi
  done
fi
if [ "${1:-}" = --stage ]; then stage "${2:-$(stage_root)}"; set --; fi
if [ $staged = 0 ] && ! can_run "$plat"; then
  say "traceCORE: programs cannot run from this drive on this computer (mounted noexec, or blocked by policy)."
  say "It can copy this computer's program files ($(du -sh "$plat" 2>/dev/null | cut -f1)) to $(stage_root), check them against"
  say "the manifest and run from there. Cases and reports stay on the drive. Remove the copy later with --clean-staging."
  if [ -t 0 ] && [ -t 2 ]; then
    printf 'Copy and run from there? [y/N] ' >&2; read -r yn
    case "$yn" in y|Y|yes|YES) stage "$(stage_root)" ;; *) die 6 "nothing was copied." ;; esac
  else
    die 6 "nothing was copied. To allow it, run: bash \"$me\" --stage"
  fi
fi

export TC_APP="$app" TC_PLATFORM_DIR="$plat" POWERSHELL_TELEMETRY_OPTOUT=1 POWERSHELL_UPDATECHECK=Off
case "${1:-}" in
  --verify-package)
    [ -n "${2:-}" ] || die 2 "--verify-package needs the package file."
    exec "$plat/python/bin/python3" -I -B "$app/exchange/tcx.py" verify "$2" --text ;;
  collect)
    shift; [ -x "$plat/tccollect" ] || die 2 "the collector is not on this drive for $os-$arch."
    case "${1:-}" in preflight|plan|collect) c=$1; shift; exec "$plat/tccollect" "$c" --defs "$app/artifacts/artifacts-pack.json" "$@" ;; esac
    exec "$plat/tccollect" ;;
esac

[ "$uid" = 0 ] && die 5 "do not open the traceCORE window as root (or with sudo). Start it as yourself: collection asks for administrator rights itself."
sha_check "$plat" "$( [ "$os" = macos ] && echo traceCORE.app/Contents/MacOS/traceCORE || echo traceCORE)" || die 1 "the traceCORE program differs from the drive's manifest: copy the package to the drive again."
if [ "$os" = macos ]; then
  if [ $staged = 1 ]; then exec open -n -a "$plat/traceCORE.app" --env TC_APP="$app" --env TC_PLATFORM_DIR="$plat"; fi
  exec open -n -a "$plat/traceCORE.app"
fi
if [ -z "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then
  die 8 "no desktop session here, so the window cannot open. Without a desktop: \"$me\" collect, \"$me\" --verify, \"$me\" --verify-package FILE."
fi
has_webkit() {
  case "${TC_TEST_WEBKIT:-}" in yes) return 0 ;; no) return 1 ;; esac   # tests only
  ldconfig -p 2>/dev/null | grep -q 'libwebkit2gtk-4\.1\.so\.0' || ls /usr/lib*/libwebkit2gtk-4.1.so.0 /usr/lib/*/libwebkit2gtk-4.1.so.0 >/dev/null 2>&1
}
if ! has_webkit; then
  say "traceCORE: the window needs WebKitGTK 4.1, which this computer does not have. Install it once (an administrator):"
  say "  Debian/Ubuntu: sudo apt install libwebkit2gtk-4.1-0     Fedora: sudo dnf install webkit2gtk4.1"
  say "  openSUSE: sudo zypper install libwebkit2gtk-4_1-0      Arch: sudo pacman -S webkit2gtk-4.1"
  die 7 "collection and checks work without it: \"$me\" collect"
fi
if [ $staged = 1 ]; then export DOTNET_BUNDLE_EXTRACT_BASE_DIR="$plat/.net-extract"; else export DOTNET_BUNDLE_EXTRACT_BASE_DIR="$drive/Reports/_temp/dotnet"; fi
mkdir -p "$DOTNET_BUNDLE_EXTRACT_BASE_DIR" 2>/dev/null
exec "$plat/traceCORE" "$@"
