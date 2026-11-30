#!/bin/bash
# traceCORE 7.5: opens the Linux native window under a virtual display (WebKitGTK), checks that the interface and the
# engine talk, and saves screenshots. Needs Xvfb, xdotool, ImageMagick (import), libwebkit2gtk-4.1-0 and PowerShell 7.
#   ./xvfb-check.sh <drive-folder> <shots-folder>
# <drive-folder> is a 7.5 universal drive (build.py --universal: opened through Start-traceCORE-linux.sh, with the
# drive's own PowerShell), or traceCORE/ plus linux-x64/traceCORE from build.sh (the F1 layout).
set -u
drive="$1"; shots="$2"; mkdir -p "$shots"
export DISPLAY=:79 WEBKIT_DISABLE_COMPOSITING_MODE=1 LIBGL_ALWAYS_SOFTWARE=1
Xvfb :79 -screen 0 1440x900x24 >/dev/null 2>&1 & XV=$!; sleep 2
if [ -f "$drive/Start-traceCORE-linux.sh" ]; then bash "$drive/Start-traceCORE-linux.sh" > "$shots/stdout.log" 2>&1 & H=$!
else "$drive/linux-$(uname -m | sed 's/x86_64/x64/;s/aarch64/arm64/')/traceCORE" > "$shots/stdout.log" 2>&1 & H=$!; fi
ok=0; for i in $(seq 1 40); do sleep 1; if grep -q 'first reply sent to the window' "$drive"/Reports/_temp/s*/host.log 2>/dev/null; then ok=1; break; fi; done
sleep 3; WID=$(xdotool search --name traceCORE | head -1)
[ -n "$WID" ] && { xdotool windowmove "$WID" 0 0; xdotool windowsize "$WID" 1440 900; sleep 2; import -window root "$shots/home.png"; xdotool mousemove 110 265 click 1; sleep 2; import -window root "$shots/unavailable.png"; }
kill $H 2>/dev/null; sleep 3; alive=$(pgrep -f 'Host-Loop.ps1' | wc -l); kill $XV 2>/dev/null
ps7=$(grep -ho 'PowerShell /[^ ]*' "$drive"/Reports/_temp/s*/host.log 2>/dev/null | tail -1)
echo "window: $([ -n "$WID" ] && echo yes || echo no); engine replied: $([ $ok = 1 ] && echo yes || echo no); engines left running: $alive; $ps7"
[ -n "$WID" ] && [ $ok = 1 ] && [ "$alive" = 0 ]
