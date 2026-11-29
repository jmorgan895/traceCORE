# Building traceCORE

## Quick build (app only)

```sh
python3 build/build.py
```

Needs Python 3.8+ and a C# compiler: Mono's `mcs` on Linux or macOS (`apt install mono-mcs`, `brew install mono`), or
`csc.exe` from the .NET Framework on Windows. The script:

1. builds the screens from `src/ui` into `app/ui`;
2. downloads three NuGet packages (pinned by SHA-256): the .NET Framework 4.6.2 reference assemblies, the
   Windows PowerShell 5.1 reference assemblies and the WebView2 SDK;
3. compiles `app/build/Host.cs` into `traceCORE.exe` against the .NET Framework reference assemblies only, so the exe
   can only call what Windows really has;
4. assembles `dist/traceCORE-<version>/` and fingerprints every app file into `traceCORE/PACKAGE-SHA256.json`.

The result runs, but without the forensic toolkit the Incident trace's forensic steps report "toolkit missing".

## Full portable build

```sh
python3 build/build.py --toolkit <Forensic-Bundle folder> --tools <add-on tools folder> --yara <yara folder>
```

- **Forensic-Bundle**: `toolkit/Forensic-Bundle` in this repository holds its scripts, catalog (`tools.json`) and
  `provenance/downloads.json`, which lists every third-party download with its official address and SHA-256
  (Eric Zimmerman tools, Hindsight, SQLite Dissect, CCL, Python embeddable, .NET runtime). Download each, check the
  SHA-256, and unpack them as `tools.json` describes. The release ZIP on GitHub contains the assembled bundle.
- **Add-on tools**: ManagedEsent (MIT), SQLite (public domain), Tesseract OCR with Leptonica and the English model
  (Apache-2.0 / BSD-2-Clause). `app/addons/tools.manifest.json` lists the files and their SHA-256.
- **YARA**: `yara64.exe` 4.6.0 from VirusTotal (BSD-3-Clause).

## Fully self-contained (fixed WebView2 runtime)

By default the window uses the WebView2 Runtime that ships with Windows 10 and 11. To carry Microsoft's own copy on the
drive (about 180 MB), download the **Fixed Version** x64 `.cab` from
<https://developer.microsoft.com/microsoft-edge/webview2/> and, on Windows, run:

```powershell
powershell -ExecutionPolicy Bypass -File dist\traceCORE-<version>\traceCORE\build\Add-WebView2Runtime.ps1 -Cab <path to .cab>
```

traceCORE.exe uses `traceCORE\runtime\webview2` automatically when it is there.

## Code signing

Windows and some security policies trust signed programs. Sign `traceCORE.exe` with your code-signing certificate
after building (SignTool or Azure Trusted Signing). An unsigned build still runs; if a policy blocks it, use
`Start traceCORE.cmd`.

## macOS and Linux window (7.5)

`src/host-native` is the native window for macOS and Linux (.NET 10 + Photino.NET). It shows the same screens and
runs the same engine under PowerShell 7. With the .NET 10 SDK:

```
bash src/host-native/build.sh out          # linux-x64, linux-arm64 (one file each), osx-arm64, osx-x64
bash src/host-native/xvfb-check.sh <drive> <shots>   # Linux: open it under a virtual display
bash src/host-native/macos-app.sh out arm64 dist     # on a Mac; signs and notarizes with TC_SIGN_ID, TC_NOTARY_PROFILE
```

The program looks for the `traceCORE` folder above where it is, as `traceCORE.exe` does. See
`src/host-native/README.md` for its rules.

## Changing the screens

Edit `src/ui/Prototype.tpl.html` (all screens and their sample data) and `src/ui/app/app.js` (connects the screens to
the engine through `UI-Bridge.ps1`), then run `python3 src/ui/build_ui.py`. `app/ui/proto.js` and `app/ui/index.html`
are generated.
