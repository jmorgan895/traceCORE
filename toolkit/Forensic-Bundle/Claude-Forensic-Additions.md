# Claude: add free forensic tools to the existing evidence scanner

Research checked November 5, 2026.

## Requested change

Add the forensic capabilities below as modules in the existing Windows PowerShell evidence scanner. Use the current application as the starting point. Preserve its existing date selection, collection, malware-history checks, approved ScreenConnect handling and report generator. Feed the new findings into the existing report.

This request is for forensic additions. It does not require a replacement application, a new network-monitoring system, or a case-specific investigation workflow. Use the date range already selected in the application.

All listed projects are available without a tool license purchase and have public GitHub source. Free use does not remove license/distribution obligations. Prepare dependencies before deployment so the scan tool continues to run offline. These candidates were researched; their Windows operation and recovery accuracy still need implementation testing.

## Mandatory: self-contained portable utility

The finished utility must run from its extracted folder on a supported Windows x64 computer using built-in Windows PowerShell. **No installation is permitted on the computer being examined.** Include every required executable, private Python/.NET runtime, native library, parser map and configuration inside the delivered folder.

Use only the bundled runtime paths. Do not require preinstalled Python or .NET 10; do not run installers, MSI/MSIX packages, pip, Windows feature setup, package managers, service/driver registration, PATH changes or system-wide runtime configuration. Preparation/build work happens before distribution, on the preparation workstation.

If a component cannot run portably on the supported Windows platform, exclude that component from the operational utility or report it unavailable. Never offer an automatic installer, dependency download or system repair as a fallback. Preserve all other working modules. Startup checks must remain checks only.

A self-contained folder with a launcher and internal subfolders satisfies this requirement; a single executable is not required. Retain evidence/output separately as already specified. Test the extracted utility on a clean supported Windows machine with no separately installed Python/.NET runtime and networking disabled.

## Recommended additions

### 1. Hindsight — browser artifact analysis

- **GitHub:** [RyanDFIR/hindsight](https://github.com/RyanDFIR/hindsight)
- **License:** [Apache-2.0](https://github.com/RyanDFIR/hindsight/blob/main/LICENSE.md).
- **Adds:** parsing of supported Chromium/Edge history, downloads, cache and other browser artifacts.
- **Integrate:** run the CLI separately against acquired copies of each relevant Edge profile. Normalize supported structured output into the existing findings/report. Include the source profile, artifact type, timestamp meaning and raw-output reference.
- **Dependencies:** current project metadata requires Python 3.11+. Use a validated Windows executable or package a private runtime and locked dependencies during preparation. [Runtime metadata](https://github.com/RyanDFIR/hindsight/blob/main/pyproject.toml).
- **Limit:** a surviving cache/storage entry is not necessarily a human page visit. Hindsight parsing alone is not proof that cleared history was recovered. Exclude secret/password decryption from default processing.

**Priority:** first browser-analysis integration.

### 2. DC3 SQLite Dissect — deleted SQLite record recovery attempts

- **GitHub:** [dod-cyber-crime-center/sqlite-dissect](https://github.com/dod-cyber-crime-center/sqlite-dissect)
- **License:** [DC3 SQLite Dissect Open Source License](https://github.com/dod-cyber-crime-center/sqlite-dissect/blob/master/LICENSE.txt), a permissive notice; retain its exact terms.
- **Adds:** examination/carving of SQLite databases and associated journal evidence, including possible remnants of deleted browser records.
- **Integrate:** supply the acquired `History` file explicitly, together with matching sidecars when present. Enable carving deliberately; upstream does not enable it by default. Preserve original parser output and available page/offset/WAL-frame references. Keep candidates distinct from allocated browser visits.
- **Dependencies:** Python-based; validate a private-runtime or frozen Windows package before bundling.
- **Limit:** rollback-journal support is documented as under development. Overwritten/zeroed content may be unrecoverable. Do not infer a missing visit timestamp or URL relationship from nearby fragments.

**Priority:** first recovery integration, after raw browser evidence is preserved.

### 3. CCL Chromium Reader — cache and browser-storage analysis

- **GitHub:** [cclgroupltd/ccl_chromium_reader](https://github.com/cclgroupltd/ccl_chromium_reader)
- **License:** [MIT](https://github.com/cclgroupltd/ccl_chromium_reader/blob/master/LICENSE).
- **Adds:** access to supported Chromium cache, LevelDB, IndexedDB, local/session storage and partially supported SNSS session data.
- **Integrate:** write a narrow Python adapter for the needed stores on acquired profile copies. Return relevant URLs/domains, supported timestamps and source identifiers/offsets. Reuse records already produced by another parser instead of inflating counts.
- **Dependencies:** Python 3.10+ project; parser-specific dependencies must be packaged and tested offline.
- **Limit:** format support is sometimes partial. A URL in a cache, restored session or storage record does not independently prove a foreground visit or its time. Avoid automatically invoking broad decryption/audit functionality.

**Priority:** expand beyond the main History database.

### 4. SQLECmd — independent SQLite/browser parsing

- **GitHub:** [EricZimmerman/SQLECmd](https://github.com/EricZimmerman/SQLECmd)
- **License:** [MIT](https://github.com/EricZimmerman/SQLECmd/blob/master/LICENSE).
- **Adds:** map-driven SQLite extraction and a second parser for supported browser records.
- **Integrate:** run on working copies with pinned offline maps; retain CSV/JSON and parser diagnostics. Cross-check allocated browser records and report disagreements rather than treating duplicate parser results as separate visits.
- **Dependencies:** current documented 2026.10.3 build requires .NET 10. Package/test the required runtime; Windows PowerShell's .NET Framework alone is insufficient. Never run `--sync` during endpoint collection.
- **Limit:** ordinary query-based extraction is not deleted-record carving. Validate actual outputs and warnings; process exit success does not prove every database/map was processed successfully.

**Priority:** independent validation of surviving records.

### 5. MFTECmd — filesystem timeline evidence

- **GitHub:** [EricZimmerman/MFTECmd](https://github.com/EricZimmerman/MFTECmd)
- **License:** [MIT](https://github.com/EricZimmerman/MFTECmd/blob/master/LICENSE).
- **Adds:** analysis of acquired NTFS artifacts such as `$MFT` and `$UsnJrnl:$J`, supporting review of browser-file changes, deletes and renames.
- **Integrate:** pass acquired filesystem artifacts to the selected build, retain original outputs, and add relevant file-operation records to the existing timeline. Preserve file/parent identifiers and evidence references.
- **Dependencies:** choose and validate the exact Windows build/runtime from the [maintainer's tools site](https://ericzimmerman.github.io/). Do not assume all Zimmerman tools share the same runtime requirements.
- **Limit:** file operations do not identify visited URLs, the operator, or the intent behind a history gap. Browser-file modification alone is not proof of deliberate clearing.

**Priority:** corroboration alongside browser recovery.

### 6. SrumECmd — application network-usage context

- **GitHub:** [EricZimmerman/Srum](https://github.com/EricZimmerman/Srum) — the repository name is `Srum`, not `SrumECmd`.
- **License:** [MIT](https://github.com/EricZimmerman/Srum/blob/master/LICENSE).
- **Adds:** supported application/user network-usage and resource-usage evidence from Windows SRUM.
- **Integrate:** process acquired `SRUDB.dat`, supporting ESE files where available, and SOFTWARE hive. Add applicable usage intervals to the existing report with the application/user and source evidence.
- **Dependencies:** upstream documents .NET 10 and Framework 4.7.2 builds. Uses Windows ESE; validate on Windows.
- **Limit:** SRUM is supporting activity context, not a complete destination-domain or per-URL browsing history. Do not turn usage intervals into exact page visits.

**Priority:** additional Windows corroboration.

## Optional supporting tools

### 7. Velociraptor — acquisition helper where the current collector needs it

- **GitHub:** [Velocidex/velociraptor](https://github.com/Velocidex/velociraptor)
- **License:** [AGPLv3 text](https://github.com/Velocidex/velociraptor/blob/master/LICENSE); satisfy applicable redistribution/source obligations.
- **Adds:** a configurable local offline collector for a reviewed set of forensic artifacts.
- **Integrate:** use only if necessary to obtain evidence the existing collector cannot acquire reliably. Prepare a pinned collector/config that writes locally, disables uploads, retains its container and installs no persistent service. Reuse existing acquisition where it already works.
- **Dependencies:** a validated Windows collector and embedded artifact configuration; audit external-tool dependencies beforehand.
- **Limit:** a collector is not a deleted-history recovery engine. Its name “offline” does not guarantee uploads are disabled; inspect the configuration.

[Offline collector documentation](https://docs.velociraptor.app/docs/deployment/offline_collections/).

### 8. bulk_extractor — optional deeper search of acquired data/images

- **GitHub:** [simsong/bulk_extractor](https://github.com/simsong/bulk_extractor)
- **License:** current [license notice](https://github.com/simsong/bulk_extractor/blob/main/LICENSE.md) identifies post-NPS material as GPL-3.0-or-later, with separate third-party terms. Do not describe the entire current project as MIT or public domain.
- **Adds:** extraction of URL/other strings with source offsets from supplied forensic images or acquired blobs.
- **Integrate:** expose as a separate optional deep-analysis module for evidence already acquired. Retain raw output, offsets, scope and processing limits.
- **Dependencies:** validate the chosen build, supporting libraries, storage and processing requirements.
- **Limit:** a URL string can come from a document, program or stale resource. It does not prove a browser visit, execution or a date. Do not automatically sweep the live disk as part of normal collection.

## Common integration requirements

Implement the additions through small adapters in the existing scanner. Each adapter should receive acquired evidence paths, the selected reporting window and its output location; return normalized findings plus explicit coverage/status information.

1. **Preserve before parsing:** copy/hash relevant browser files and sidecars, then analyze separate working copies. Discover all relevant user/browser profiles. Do not filter acquired files solely by modification date.
2. **Handle locked evidence honestly:** use a validated acquisition method or existing snapshot/image. Do not kill Edge, repair/vacuum/checkpoint source databases, or create/delete snapshots automatically to make a parser work.
3. **Remain offline:** prepare binaries, Python/.NET runtimes, dependencies and maps beforehand. No downloads, updates or automatic cloud connections during evidence collection.
4. **Pin and verify:** retain exact tool version/source, binary hash, configuration/maps hash and license notices. Run only the prepared tools; preserve command arguments, stdout/stderr, exit codes, timeouts and original outputs.
5. **Record failures:** distinguish unavailable tools, inaccessible files, unsupported schemas, partial results and timeouts from successful parsing with no findings. A failed module must not silently produce a “no evidence” result.
6. **Preserve provenance:** every finding needs tool/version, source file/profile, record or offset reference where available, original timestamp/time meaning, normalized UTC/local time when known, and a pointer to original output. Unknown times remain unknown.
7. **Protect interpretation:** label surviving visits, cache/storage references, file operations, usage intervals and recovery candidates separately. Avoid duplicate counts across tools. Never execute scripts or visit URLs found in evidence.
8. **Use existing reports:** append a concise Enhanced Forensic Findings section and technical details to the current report generator. Show findings, source, confidence/limitations and module coverage. Keep existing malware and remote-access findings; these additions must not manufacture a compromise verdict from a history gap or string match.

## Minimum validation before calling an addition complete

- Run the actual packaged executables/adapters on a supported Windows test machine with networking disabled, including the current PowerShell GUI/worker flow.
- Test multiple profiles, spaces/Unicode paths, missing dependencies, permission errors, locked/corrupt databases, cancellation and timeout.
- Use a known positive recovery fixture with deleted-but-recoverable records and a negative fixture with overwritten/unrelated data. Compare output to known ground truth.
- Test matching/missing/mismatched database sidecars, source hash preservation and parser disagreement. Do not count two parsers' renderings of the same visit twice.
- Verify that unknown-time recovery candidates are not assigned to the selected window, and cached/background content is not labeled a confirmed human visit.
- Reconcile new report counts to actual outputs and show unavailable/partial modules clearly. Preserve existing scanner behavior and approved ScreenConnect handling.

Deliver the added modules, their offline dependencies/notices, source changes, and a short record of what was tested. State explicitly which tools were integrated successfully and which remain optional or unavailable. Do not replace the existing tool or describe unimplemented adapters as working features.

## Additional module: offline Outlook and Teams

Add classic Outlook PST/OST allocated-message analysis using [XstReader/XstExport](https://github.com/Dijji/XstReader) (MS-PL), and local classic/new Teams plus new Outlook cache analysis using the already packaged [CCL Chromium Reader](https://github.com/cclgroupltd/ccl_chromium_reader). No Outlook installation, COM automation, client launch, Graph/API sign-in or dependency installation is permitted. Use read-only acquired copies and the existing selected dates.

The prepared bundle now includes `Scan-Communications.ps1`, its launcher, an allocated PST/OST reader, supported local-store normalizer and separate PDF/HTML/JSONL output. Follow `OUTLOOK-AND-TEAMS.md` and merge `communications/assessment.json` into the current report. Show sender, subject, time meaning, message/conversation ID and source locator where available; review URLs, attachment metadata, authentication-header claims and credential/MFA/support wording as hints, not compromise/click/reading proof.

Preserve all local application artifacts within explicit caps before parsing. New Outlook native `.RT.bin`, encrypted/opaque data, standalone MSG and unrecognized schemas may remain undecoded and must be reported as gaps. Cache absence does not prove message absence. Unknown-time and superseded/deleted-version candidates stay distinct. No complete mailbox/chat history, server audit, attachment malware scan or deleted-message recovery is promised. Validate native Windows execution and real current schemas before shipping integration; fixture/mock tests alone are insufficient.
