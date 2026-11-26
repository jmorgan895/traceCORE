# Windows forensic tools — offline preparation bundle

This is an **add-on tool bundle for your existing scanner**, prepared for Intel/AMD 64-bit Windows. It contains actual tool payloads and private runtimes. It does not replace your scanner, collect evidence automatically, or merge new findings into its PDF yet. Claude can use the included scripts and integration notes for that next step.

**Status: prepared, with Windows testing pending.** Executable architecture, archive contents, dependency placement, hashes and portable wrapper behavior were checked on macOS. The Windows executables have not been run here. Start on a test Windows computer, using copied test evidence.

## Portable operation: no installation

Extract and run from this folder. Python and .NET here are **private files shipped inside the utility**, not installers and not system-wide installations. The prepared launchers use their bundled paths. They do not require separately installed Python or .NET 10.

Only the supported Windows operating system and its built-in Windows PowerShell are assumed. If a tool cannot start on that platform, report it unavailable; do not install dependencies, register a service/driver, change PATH, enable Windows features, or download a replacement. The final scanner integration must follow this same rule.

## New: offline Outlook and Teams module

Use **Scan-Communications.cmd** to preserve and analyze a selected Windows user's local classic/new Outlook and classic/new Teams artifacts. It produces a separate PDF, inert HTML and structured records. PST/OST allocated-message parsing uses the added XstReader backend; supported IndexedDB/JSON/EML caches use the bundled private Python/CCL reader. Encrypted/native binary or unrecognized data remains a visible coverage gap. This is partial local analysis, not complete server history. See [OUTLOOK-AND-TEAMS.md](OUTLOOK-AND-TEAMS.md) for scope, commands, limits and Windows validation status.

## Start on Windows

1. Extract the entire ZIP to a new local folder. Do not run inside the ZIP. Keep all subfolders together.
2. Use 64-bit Windows PowerShell 5.1 on a compatible Windows x64 test computer. ARM64/32-bit are not validated. The selected .NET runtime must support the Windows version in use.
3. Double-click **Check-Windows.cmd**. It verifies package hashes, then runs help/version/import checks. It does not collect files, examine browser profiles, scan disks, install services, or contact a server.
4. Read the result and retain `readiness.json` and each tool's output. The launcher displays their location under `%TEMP%\Forensic-Bundle-Readiness`. A failed startup check must be resolved before using that tool. A passing startup check still does not validate forensic accuracy.

No system-wide Python/.NET installation, pip, internet connection, API key or paid tool license is needed for the prepared entry points. The binaries/runtimes are already present. Normal Windows system components and permissions still apply. No security policy or protection setting is changed by the scripts; the batch launcher's execution-policy option applies only to its PowerShell process and does not override enterprise controls.

## Included

| Tool | Packaged version | What is prepared |
|---|---|---|
| Hindsight | 2026.06 | Official Windows CLI plus copied-profile analysis helper. |
| DC3 SQLite Dissect | 1.0.0 | Official Windows x64 executable plus explicit file/carving helper. |
| CCL Chromium Reader | 0.3.19, upstream tag 0.3.19b | Python source, SimpleSnappy source, Windows Brotli/zstd extensions and a cache-analysis adapter. Other CCL libraries are present for further integration. |
| SQLECmd | 2026.10.3 | Maintainer Windows build, offline Maps and native SQLite libraries. |
| MFTECmd | 2026.10.6 | Maintainer Windows build. |
| SrumECmd | 2026.10.1 | Maintainer Windows build; supports a supplied SOFTWARE hive. |
| XstReader/XstExport | 1.14 | Read-only allocated PST/OST backend for the new offline communications workflow; built-in Windows .NET Framework 4. |

Private runtimes: **CPython 3.13.17 embeddable x64** for CCL and **.NET 10.0.14 x64** for the three Zimmerman tools. Hindsight and SQLite Dissect are frozen executables with their own packaged runtime components. Hindsight's bundled release differs from newer development documentation: use its actual help output, not newer unsupported switches.

## Analyze previously acquired copies

`Invoke-ForensicAddon.ps1` is a standalone helper for six entry points. Supply evidence already acquired by your collector/examiner. It is not an atomic live-evidence acquisition tool and does not recover unacquired disk sectors. Do not point it at a running browser profile and assume the result is a consistent forensic snapshot.

From PowerShell in the extracted bundle folder, examples are:

```powershell
# Acquired Edge profile directory; output must be outside the evidence and bundle.
.\Invoke-ForensicAddon.ps1 -Tool Hindsight -EvidencePath 'E:\Case\Acquired\Default' -OutputDirectory 'E:\Case\Analysis'

# Acquired History database. Matching -wal/-shm/-journal sidecars are copied if present.
.\Invoke-ForensicAddon.ps1 -Tool SQLiteDissect -EvidencePath 'E:\Case\Acquired\Default\History' -OutputDirectory 'E:\Case\Analysis'

.\Invoke-ForensicAddon.ps1 -Tool SQLECmd -EvidencePath 'E:\Case\Acquired\Default\History' -OutputDirectory 'E:\Case\Analysis'

# Choose the directory containing the actual Chromium cache index/data files.
.\Invoke-ForensicAddon.ps1 -Tool CCL -EvidencePath 'E:\Case\Acquired\Default\Cache\Cache_Data' -OutputDirectory 'E:\Case\Analysis'

.\Invoke-ForensicAddon.ps1 -Tool MFTECmd -EvidencePath 'E:\Case\Acquired\$MFT' -OutputDirectory 'E:\Case\Analysis'

.\Invoke-ForensicAddon.ps1 -Tool SrumECmd -EvidencePath 'E:\Case\Acquired\SRUDB.dat' -SoftwareHive 'E:\Case\Acquired\SOFTWARE' -OutputDirectory 'E:\Case\Analysis'
```

Each invocation makes a uniquely named analysis folder, a disposable working copy, pre-analysis working hashes, raw stdout/stderr, original tool outputs and `run.json`. Input/output roots must be separate and local; network paths and redirected links are rejected. Nothing runs merely by extracting the package.

Default process timeout is 20 minutes; use `-TimeoutMinutes 1` through `120` to change it. Timeout/failed/empty results require review, not a clean verdict. Killing a launcher may not terminate every descendant; output explicitly records incomplete runs. Partial output is retained.

Working-copy limits: 20,000 files / 10 GiB for profile/cache copies, 10 GiB per primary file and 1 GiB per database sidecar. Permission failures, links or limits stop the adapter rather than silently omit files. CCL cache extraction can expand/compress data differently; provide adequate free space and review output sizes. Run on bounded test evidence before larger cases.

The Hindsight helper excludes Login Data, Cookies, Web Data and Local State file families from its disposable copy to avoid automatically decrypting credential stores with a release that lacks per-artifact selection. Original acquired evidence is retained separately. This intentionally narrows its analysis scope. The launcher also creates an empty API configuration in its own fresh working directory so the optional upstream Knowledge Graph lookup cannot load API keys. All new outputs may still contain sensitive browser data; retain them within the case's evidence controls.

The supplied SrumECmd helper copies the primary SRUM database and optional SOFTWARE hive. Preserve the complete acquisition, including available ESE logs/checkpoints and registry transaction logs, separately. The helper does not claim to replay every supporting artifact or recover every dirty database.

## Integrity and provenance

- `Payload-SHA256.json` covers the prepared files except itself. The checker refuses changed/missing files and unexpected files under tool/runtime/adapter directories.
- `provenance/downloads.json` records original URLs, sizes and SHA-256 values, plus publisher digests when available. Hindsight, the .NET runtime and Python extension wheels were checked against available upstream digests; other downloads are locally pinned to their obtained bytes.
- Publisher code-signature/certificate validation was not performed on this Mac. Hash matches establish consistency, not that the whole package/manifest is authenticated or free of vulnerabilities.
- `tools.json` describes exact entry points, versions, runtime paths, smoke tests and integration scope. `provenance/pe-versions.json` preserves versions read from executable resources without running them.
- `licenses/` retains project notices and documentation; `sources/` contains upstream source archives for the principal frozen/GPL/AGPL tools and CCL components. Python extension distributions retain their installed license metadata. Follow the exact upstream terms when redistributing or modifying this package. Our adapter scripts are separately MIT licensed.

Do not update individual DLLs, executables or maps inside this pinned bundle. Prepare a new release and regenerate its manifest after reviewing/testing changes. Do not delete a failing file or bypass the checker to make a startup test pass.

## Current boundaries

This preparation includes six copied-evidence adapters plus two optional engines, and a separate Outlook/Teams acquisition/analysis/report workflow backed by XstReader and CCL. It does not yet include an integrated v5 GUI, a unified cross-tool timeline, a Velociraptor case configuration or a forensic section merged into the existing scanner PDF. The separate communications workflow does have date-filtered local findings and its own PDF. Those belong in the existing scanner's additive integration.

The eight tool payloads being present is not proof all artifacts/formats work. On Windows, validate known-positive and negative fixtures, matching/missing/corrupt sidecars, source preservation, unsupported schemas and reporting behavior. Carved URLs, cached resources, filesystem changes and SRUM usage are not automatically human visits or compromise evidence. Recovery depends on surviving bytes, retention, permissions and format support.

See `INTEGRATE-WITH-EXISTING-SCANNER.md` and `Claude-Forensic-Additions.md` for the next integration step.

## Not included (copyleft licences)

Velociraptor (AGPL-3.0), bulk_extractor (GPL-3.0-or-later) and libpff/pypff (LGPL-3.0+) are not shipped in this bundle because their licences require the source code to travel with every copy. traceCORE links them on request in Settings > Components (addons\Tools\<name>), checking each file against the maker's published fingerprint.
