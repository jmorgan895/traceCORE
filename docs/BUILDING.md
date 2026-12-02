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
powershell -File dist\traceCORE-<version>\traceCORE\build\Add-WebView2Runtime.ps1 -Cab <path to .cab>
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

## Universal drive (7.5)

`python3 build/build.py --universal` builds the Windows drive as before and adds macOS and Linux to the same folder:

```
Start traceCORE.app/              macOS: one universal launcher (arm64 + x86_64) that opens this Mac's traceCORE.app
Start-traceCORE-linux.sh          Linux: runs traceCORE/platform/launch.sh
traceCORE/platform/launch.sh      macOS and Linux: open, --verify, --verify-package FILE, collect, --stage, --clean-staging
traceCORE/platform/macos-arm64/   traceCORE.app, pwsh/ (PowerShell 7), python/ (Python 3), tccollect, MANIFEST.json,
traceCORE/platform/macos-x64/       SHA256SUMS, EXECUTABLES
traceCORE/platform/linux-x64/     traceCORE (the window), pwsh/, python/, tccollect, the same three lists
traceCORE/platform/windows-x64/   MANIFEST.json of the Windows parts, which keep their 7.4 places
traceCORE/versions/components.json  every pinned component and each platform manifest's SHA-256
```

```
python3 build/build.py --universal \
    --tccollect-linux-x64 <static musl tccollect> --tccollect-macos <universal tccollect built on a Mac>
# -> dist/traceCORE-<v>-universal.zip, -windows.zip, -macos.zip, -linux-x64.zip (each with .sha256)
```

- **Downloads are pinned.** PowerShell 7.6.9 (LTS) and CPython 3.13.18 (python-build-standalone 20261026) come from
  the URLs in `build/components.json` and are refused unless their SHA-256 matches; each pin was compared with the
  hash its maker publishes. Change a pin only together with that check. They go into the build output and the
  release ZIPs only, never into git.
- **Needs:** Python 3.8+, the .NET 10 SDK for the window (or `--host-out` with `src/host-native/build.sh` output),
  and `ziglang` 0.13.0 from PyPI (hash in `build/components.json`) to build `Start traceCORE.app` on Linux or Windows.
  On a Mac, `clang -arch arm64 -arch x86_64 src/host-native/launcher/macos-launch.c` and `--mac-launcher` do the same.
  The Windows parts need the C# compiler as before (`--no-exe` skips them; not for releases).
- **tccollect** is not built here: pass the static Linux build (src/collectors/tccollect/README.md) and the Mac build
  made and signed on the release Mac. A platform without it says so in its manifest, and Collect from this computer
  shows it as missing.
- **exFAT** keeps no links or permission bits. Links are replaced by copies, programs are listed in `EXECUTABLES` and
  keep their mode in the ZIPs, and the build stops if two names would clash on exFAT or a name is not allowed there.
  Python is trimmed to `bin/python3` and the standard library (no pip, Tk, headers or compiled caches: Python would
  write caches on first use and the drive would stop matching its manifest; traceCORE runs it with `-B`).
- **linux-arm64** is not on the 7.5 drive: there is no hardware to validate it (`--platforms` can still add it).
- **Signing:** on the release Mac, sign and notarize `Start traceCORE.app` and both `traceCORE.app` bundles with
  `src/host-native/macos-app.sh` before zipping. Until then they are ad-hoc signed only and Gatekeeper refuses them
  when they come from a downloaded ZIP; traceCORE never turns Gatekeeper off.

### On the examiner's computer (footprint)

Nothing is installed. The window keeps its caches on the drive (`Reports/_temp/home`, `Reports/_temp/webview`), .NET
unpacks its native parts to `Reports/_temp/dotnet`, PowerShell telemetry and update checks are off and Python writes
no caches. macOS still writes WebKit data under `~/Library/WebKit/com.elementalenterprise.tracecore` and
`~/Library/Caches/com.elementalenterprise.tracecore`, and records the app in Launch Services, as for any app opened.
A staged copy (below) is the one thing written elsewhere, only when the examiner asks for it.

### Drives that cannot run programs

If the drive is mounted `noexec` or policy blocks programs on it, `launch.sh` says so and, only when the examiner
agrees (or runs `--stage [DIR]`), copies this computer's program files to `~/.local/share/traceCORE-staging/<v>-<os>-<arch>`
(or DIR), checks every file against the manifest, restores the program modes and runs from there; cases and reports
stay on the drive. `--clean-staging` removes only folders with its `.tracecore-staging` marker. Not tested on a real
removable drive or a Mac yet: see the [public validation matrix](https://jmorgan895.github.io/traceCORE/roadmap.html).

## Copying to a drive, going back, preparing a drive (7.5)

The Updates screen (This drive) does this; the same engine runs without a window:

    pwsh traceCORE/Drive-Copy.ps1 -To F:\ [-Platforms windows-x64,macos-arm64,macos-x64,linux-x64] [-Zip release.zip]
    powershell -File traceCORE\Drive-Copy.ps1 -To E:\            (Windows PowerShell 5.1)

`-Zip` needs `update.json` and `update.json.sig` from the same release beside the ZIP. The release tool lists every
program ZIP (universal and per platform) in the signed manifest: pass one `--asset edition=path` per ZIP, universal
first. A copy writes only to `traceCORE/.staging` on the destination until every file has been read back, then
switches with a journal; the replaced version goes to `traceCORE/versions/<version>/`. Cases, Reports, `case/`,
`traceCORE/config`, `settings.json` and linked tools are never written. Logs: `Reports/_drive/copy-log.json`,
`prepare-log.json` and `rollback-log.jsonl` on the drive concerned.

Prepare a new drive (experimental) erases one removable disk: Windows Clear-Disk/Initialize-Disk/New-Partition/
Format-Volume (administrator approval), macOS `diskutil eraseDisk ExFAT TRACECORE MBR`, Linux wipefs + sfdisk (or
parted) + mkfs.exfat through pkexec, each after checking the disk's size and serial again. Disks of 2 TB and more get
GPT. Never offered: system and internal disks, the running drive, read-only disks and disks holding an operating
system.

## age (case encryption, 7.5)

`build.py` builds age and age-keygen from the pinned tag (`build/agebuild.py`, pins in `build/components.json` "age"):
the commit is checked, Go fetches the toolchain age's go.mod names, and each binary must match its pinned SHA-256
(the build is reproducible with -trimpath and CGO off). Needs git and Go; `--no-age` skips it (encryption then reports
age as missing; not for releases). The Windows copy goes to `traceCORE/bin/age/`, Mac and Linux copies to
`traceCORE/platform/<p>/age/`. On the release Mac, sign the two Mac age binaries with the app bundles; the arm64 build
already carries the ad-hoc signature Apple silicon needs.

    python3 build/agebuild.py --out /tmp/age --platforms linux-x64     # just the binaries (tests: TC_AGE=/tmp/age/age-v1.3.2/linux-x64)

For local encryption tests, build the binaries for the examiner's platform (for
example `macos-arm64` on Apple silicon), then set `TC_AGE` to the output directory
holding both `age` and `age-keygen`. The builder accepts relative `--out` paths
and checks the tag's commit and both binary fingerprints; do not change pins to
make a failed build pass. Binaries and downloaded toolchains stay outside git.
Run `dev/tests/casecrypt.ps1` and `dev/tests/caseseal.ps1` with the app and Northwind
fixture directories, as with the other suites. A run that says age is missing is
skipped, not an encryption pass.

The recovery-export checks in `caseseal.ps1` also need `TC_OTHER_DRIVE` to name a
folder on a different filesystem. A disposable mounted disk image can exercise
this software path; use only synthetic data and detach it after testing. That is
not evidence of a physical USB round trip. Never use an actual case or evidence
drive for development tests. Without another filesystem, the suite states which
recovery-export checks it skipped.

The universal-drive suite uses a child-process-only `uname` stand-in to exercise
the Linux x64 launcher on either Unix test host. Production platform detection is
unchanged. Package reader tests cover canonical host path aliases as well as
refusal of traversal and escaping links. Archive collision tests run before any
member is extracted, including case, directory-spelling and Unicode collisions.

## Changing the screens

Edit `src/ui/Prototype.tpl.html` (all screens and their sample data) and `src/ui/app/app.js` (connects the screens to
the engine through `UI-Bridge.ps1`), then run `python3 src/ui/build_ui.py`. `app/ui/proto.js` and `app/ui/index.html`
are generated.


## Documentation required for every update

Every approved main update runs the existing docs workflow, including code-only updates. The overview uses the latest technician-facing changelog entry and the footer records GITHUB_SHA; a local build is labelled local and not deployed. Update review must include documentation impact, current limitations, and relevant real screenshots/video. Review the built site before approval to push; docs publication remains part of the explicit owner decision.

Keep the existing site layout and approved app screens. New app or documentation interfaces, exposed commands and exchange formats need approval before implementation. Whole-matter export/import is not implemented. The separately approved unsigned SBOM command is described below.

7.5 remains unreleased. Stable-versus-candidate version handling and Windows archive names in packaging tools need reconciliation before a candidate is proposed. Per-ZIP SBOM/notices validation and owner hardware/physical USB checks remain open. Linux arm64 stays outside the supported drive set. Public validation status is described in the documentation roadmap rather than private lab paths.

Case encryption protects sealed case content, not the entire drive: open cases have plain working files, and matter inputs/matter custody remain plain. Do not run private release tooling as an unsigned dry run: its existing entry point can load a signing key if present.

## Unsigned per-archive inventory

```sh
python3 build/sbom.py --archive dist/traceCORE-7.5.0-windows.zip --root . --edition public --out review-windows.cdx.json
```

Use the actual archive and matching source edition. Output must be new. The command uses the Python standard library, reads ZIP bytes without extraction/execution, and has no network, signing or release operation. It checks portable paths, member bounds, collisions, hashes, platform manifests, source pins, component policies, blank-case templates and packaged license evidence. Runtime state, keys, case/report data and unresolved binaries are refused. It does not read signing credentials or create a signature. Keep the sidecar outside its archive to avoid circular hashing.

The native builder now retains resolved NuGet versions/package fingerprints and actual license texts. Reviewed runtime metadata covers the pinned PowerShell libraries/modules and CPython linked libraries/vendor code. age inventory reads each binary's embedded Go build information without executing it, verifies source/toolchain/platform/module pins and includes its dependency notices. Optional tools absent from a ZIP are absent from its inventory. Source hashes are explicit; a catalog component without an upstream version uses a content-derived identifier rather than an invented version.

PowerShell includes ReadyToRun and publisher-signed Mach-O payloads that differ from the original NuGet package bytes. Provenance identifies that distinction and records actual payload hashes; it does not assert independent signature validation. See `build/runtime-metadata/README.md`. An SBOM is an inventory, not a redistribution grant or a statement that the programs are secure.

Binary toolkit bundles without reviewed resolved dependency/notices data are refused. The source download list alone cannot account for dependencies inside frozen tools. Fixed WebView2 runtimes and unreviewed extra programs also remain unresolved until inventoried; do not change the guard or silently claim complete release coverage. This checkpoint's unsigned validation builds omit those optional bundles and the Linux collector. They are not release artifacts. Mac archive build/execution and full toolkit release coverage remain separate validation work.

Schema tests use the vendored official CycloneDX 1.5 schemas and one pinned development dependency (Python 3.10+):

```sh
python3 -m pip install --require-hashes -r dev/sbom-requirements.txt
pwsh -NoProfile -File dev/tests/sbom.ps1 ./app ./fixtures/northwind
```

No schema validator is bundled in the application. Process-interruption suites use only disposable owned data; `drivecrash.ps1` exercises the actual Unix switch script and explicitly skips that path on Windows. Separate-filesystem encryption recovery still requires `TC_OTHER_DRIVE`; a skip is not a recovery pass.

## Release preparation and final-byte provenance

Release tooling is being prepared privately. The current version remains 7.5.0 development; no candidate gate, binary release, signature or support announcement follows from these changes. Windows/Linux validation ZIPs can exercise assembly and inventory without being public downloads. Mac archives, compiled-collector dependency/notices coverage, full optional tools, redistribution review and owner device/USB validation remain open.

Candidate release identity and Apple bundle fields are separate: a proposed `7.5.0-rc.1` archive/app identity maps to numeric Mac short/build fields using a reviewed `build/release-version.json` record. Candidates require that record; build numbers must advance. This does not apply a version bump. Stable Windows package-manager manifests accept the actual `-windows.zip` name or the older `-windows-portable.zip` name, and continue to refuse prerelease versions.

The approved SBOM extension is optional `--finalization <record.json>`. Without it, exact original binary pins remain required. The record is an owner-authenticated envelope over final archive/source identities, original archive hashes, permitted signature transformations and hash-bound platform verification reports. It requires the configured non-development update public key and separately reviewed nonsecret signer identities in `build/finalization-trust.json`; current placeholders cannot authorize it. The reader verifies the owner attestation and compares original/final PE or supported Mach-O code bytes, permitting only recognized signature storage and related size/checksum fields. Unknown layouts or changed code are refused. It does not itself perform Windows trust assessment, Mac notarization or online revocation checking: those are separate owner-platform verification steps whose actual reports must be retained and authenticated. Mocked unit evidence is not a real signing/notary result.

The SBOM remains unsigned. No signing key is read, archived program extracted/executed or network request made. Post-signature platform manifests stay outside signed app bundles; bundle contents must be frozen before signing. Every final archive needs fresh internal manifests, per-archive inventory and outer hashes. Source provenance and original pinned bytes are retained rather than replacing pins with arbitrary final hashes. Current real signed-payload validation remains unperformed.

A compiled collector embeds SDK/runtime libraries. Giving its own traceCORE component a license does not establish those libraries' coverage. Inventory now refuses compiled collector payloads until their resolved dependency/notices policy is reviewed. The current static Linux build is an engineering artifact, not a release package or Linux device validation.

## Reviewed Linux collector inventory (private preparation checkpoint)

The universal builder accepts the exact Linux x64 collector described by `build/collector-metadata/linux-x64.cdx.json` and copies that record plus `build/collector-licenses/` beside it. The record binds collector bytes, four Swift source files, official toolchain/SDK hashes, 22 linked static archives, six SDK startup objects and three Foundation Base64 derivations. Nineteen original license/notice files accompany it, including ICU's incorporated-software terms. Changed collector bytes, sources, dependency records or notices are refused. Mac collectors remain refused until their own reviewed policies exist.

Input-library hashes identify actual link inputs; they do not claim that a static library is shipped as a separate file or that the SDK was independently reproduced from source. Source versions follow the official release declarations and pinned upstream texts. This is technical inventory and notices coverage, not owner legal clearance to redistribute. The Linux collector was cross-built; native Linux execution and owner hardware validation remain separate gates.

The approved private reassembly tool regenerates only existing outer manifests and writes a new ZIP plus unsigned evidence. It preserves input archives, staged files and every supplied `.app` member. An unsigned evidence payload is not accepted by the authenticated finalization reader. Actual Windows trust/Mac notarization reports, owner authentication, complete packages and separate release approval remain necessary. No signing, publishing or deployment is performed during this preparation checkpoint.

## Ordinary CI under the strict no-sign policy

The publication amendment uses existing build controls: age `--platforms linux-x64,windows-x64`, native-host `TC_RIDS="linux-x64 linux-arm64"`, and universal assembly `--platforms linux-x64`. It does not build a Mac launcher or Mac age/host payload. Windows app build/encryption, Linux software suites/native-window/assembled-drive verification and Pages remain active. The public `age-macos` job is explicitly skipped; that is withheld coverage, not a fresh Mac pass. Existing hash pins and product interfaces are unchanged. These are engineering validation outputs, not complete release downloads.

Local Mac encryption/recovery using previously hash-verified binaries remains separate evidence. Re-enabling Mac compilation would create compiler signatures; an exact-artifact reuse design or changed signing authorization needs owner approval first. No new workflow input or artifact-reuse interface is added by this amendment. Do not run the unrestricted examples above under a strict no-sign instruction: default universal/Mac age builds generate linker signatures. Genuine signing/notarization and all tags/releases remain separately gated.
