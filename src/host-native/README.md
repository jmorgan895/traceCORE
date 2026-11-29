# traceCORE native window (macOS and Linux)

traceCORE 7.5 runs on macOS and Linux in a native window that shows the same interface as `traceCORE.exe` on
Windows (`app/ui`) and talks to the same engine (`app/UI-Bridge.ps1`, here under PowerShell 7).

- `Program.cs`, `traceCORE.csproj`: .NET 10 + Photino.NET 4.0.16 (Apache-2.0); WebKitGTK on Linux, WKWebView on macOS.
- `../../app/Host-Loop.ps1`: the engine loop. One JSON request per line in, one reply per line out.
- `build.sh`: builds linux-x64 and linux-arm64 (one self-contained file each) and osx-arm64 and osx-x64 (folders).
- `macos-app.sh`, `entitlements.plist`: makes `traceCORE.app` on the examiner's Mac; signs, notarizes and staples it
  when `TC_SIGN_ID` and `TC_NOTARY_PROFILE` are set. Signing credentials never leave that Mac.
- `xvfb-check.sh`: opens the Linux window under a virtual display and checks that the interface and the engine talk.

## The same rules as the Windows window

- The traceCORE folder is found from where the program is (walking up to `traceCORE/UI-Bridge.ps1`), never from the
  current folder. Reports and Cases live at the drive root next to it.
- Only the local interface loads (`app/ui`, whose own policy allows no network). Web links go through the engine's
  `openUrl` command (https only), which opens the system browser.
- Developer tools and the context menu are off unless `TC_DEV=1`.
- Only `{id, cmd, args}` messages with a plain command name pass; the engine runs only the commands it lists.
- The engine starts with fixed arguments and no shell. Up to three engine processes, like the three engine runspaces
  of `traceCORE.exe`. If one stops, its open request fails with a clear message and a new one is started.
- PowerShell 7: the drive's own copy (`traceCORE/runtime/pwsh-<osx|linux>-<arm64|x64>/pwsh`) first, then an installed
  one. Python for the email check and packages: the drive's own (`tools/Forensic-Bundle/runtimes/python-<os>-<arch>`)
  first, then an installed Python 3.

## What is switched off

The IT health check, the usage timeline, the incident trace and the offline examination read the Windows PC
traceCORE runs on. On macOS and Linux they are greyed out with a WINDOWS tag and open a page that says why and what
to do instead; their commands answer "Not available on macOS: ..." rather than empty results (`V75-Platform.ps1`).

## Build

```
./build.sh out                         # needs the .NET 10 SDK
./xvfb-check.sh <drive> <shots>        # Linux: Xvfb, xdotool, ImageMagick, libwebkit2gtk-4.1-0, PowerShell 7
./macos-app.sh out arm64 dist          # on a Mac
```

Linux needs `libwebkit2gtk-4.1-0`, `libgtk-3-0` and `libnotify4`. The .NET runtime and Photino are third-party and
go only into release ZIPs.
