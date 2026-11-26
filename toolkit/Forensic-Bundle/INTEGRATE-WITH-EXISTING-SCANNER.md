# Claude: integrate the prepared offline add-ons

Use the current scanner as the base. This bundle is a dependency/adapter preparation, not an instruction to rebuild the application.

**Hard requirement: self-contained, installation-free operation.** Ship all runtimes and libraries inside the utility folder and call their bundled paths. Never invoke an installer, package manager, feature setup, service/driver registration, PATH modification or dependency download. If a component cannot run portably, show it unavailable and continue with the remaining modules. Validate on a clean supported Windows machine without separately installed Python/.NET and with networking disabled.

1. Keep this bundle intact in a sibling tools directory. Read `tools.json` for exact prepared versions and paths; run integrity verification before dispatching any tool. Use private .NET/Python entry points shown there instead of assuming globally installed runtimes.
2. Preserve acquired artifacts and their hashes with the current collector before analysis/scans. Call `Invoke-ForensicAddon.ps1` on acquired copies, using a separate local analysis output. Six supported `-Tool` values: Hindsight, SQLiteDissect, CCL, SQLECmd, MFTECmd, SrumECmd. CCL's supplied adapter analyzes cache; its other library APIs are available but require further adapters/tests.
3. In the existing GUI, add optional forensic tool selections with availability/coverage status. Pass the current date window to the normalization/report stage; these prepared wrappers retain full tool output and do not date-filter it themselves.
4. Read `run.json`, stdout/stderr and original output files. A zero exit or nonempty file is not a validated finding: check schemas, partial-processing diagnostics and required fields. Preserve failed/partial output and show module coverage gaps. Do not parse diagnostic keywords as proof of compromise.
5. Normalize source profile/file, source hash/record/offset, artifact kind, timestamp meaning, UTC/local time when established, recovery state and original output pointer. Cross-check duplicate renderings without counting them as separate visits. Unknown dates remain outside confirmed in-window records.
6. Add an Enhanced Forensic Findings section to the current report generator. Keep surviving visits, cache/storage references, carved candidates, filesystem operations and SRUM intervals distinct. Retain malware-history reporting, current-vs-historical scan separation and approved ScreenConnect informational handling.
7. Velociraptor is an engine only. If needed, build a narrowly scoped, reviewed offline collector using the included version/source; no uploads, service installation or broad presets by default. bulk_extractor is an analyst engine only; any acquired-image adapter needs explicit scope, resource bounds and format validation. Neither is automatically dispatched by the six-tool helper.
8. Test on an actual supported Windows x64 machine with networking disabled. `Check-Windows.cmd` tests startup/help/imports only. Add controlled forensic positive/negative fixtures, preservation checks, corruption/permissions/timeouts, current GUI/worker integration and report reconciliation before claiming v5 operational readiness.

Specific prepared-tool caveats:

- Hindsight 2026.06 uses credential-store exclusions in its disposable copy; do not add newer development-only options to its command line or silently restore secret decryption.
- SQLite Dissect receives an explicit filename because `History` lacks a `.db` extension. Keep candidate/page/frame provenance. Handle journal limitations and recovery false positives honestly.
- SQLECmd uses the bundled offline Maps and private temporary folder; no `--sync` on an evidence endpoint.
- SrumECmd uses Windows ESE and is not a per-site/URL ledger. Supporting log/recovery coverage needs explicit testing.
- Never silently upgrade the prepared payloads. Publish a new pinned, verified bundle when changing versions/dependencies.

The package source is stock upstream binaries/libraries plus the MIT adapter scripts. Preserve notices, upstream source archives and exact redistribution obligations in the final scanner distribution. Native startup/accuracy was not tested on the macOS preparation host; report that limit until actual Windows tests pass.

## Offline communications addition

`Scan-Communications.ps1` now handles discovery/acquisition for a selected Windows profile, allocated PST/OST extraction, supported new-Outlook/Teams local-store parsing, date filtering, local PDF/HTML and structured findings. Read `OUTLOOK-AND-TEAMS.md` for commands and limitations. Invoke it from the existing worker or analyze its acquired-case output, then merge `communications/assessment.json`. Keep its partial/unsupported/candidate labels. Do not claim opaque `.RT.bin` or encrypted caches were decoded or that complete server history was obtained. The new workflow remains separate from the six `Invoke-ForensicAddon.ps1` Tool values.
