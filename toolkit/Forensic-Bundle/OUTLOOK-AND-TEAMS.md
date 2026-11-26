# Offline Outlook and Teams evidence module

Added November 6, 2026. Installation-free, Windows x64. No Microsoft 365 sign-in, Graph access, cloud upload, client automation, app launch/reset, service/driver installation, or automatic attachment execution.

## Run

Extract the full bundle to a new local folder. Run **Check-Windows.cmd** on a Windows test computer first. Then use **Scan-Communications.cmd**, or invoke:

```powershell
.\Scan-Communications.ps1 -UserProfilePath 'C:\Users\TargetUser' -OutputDirectory 'E:\Evidence' -Start '2026-11-02 10:52' -End '2026-11-02 12:01' -TimeZoneId 'Eastern Standard Time'
```

The end is excluded. Include the full 12:01 minute by specifying `12:02` instead. Dates/time zone are user selections, not hard-coded case assumptions. Output/profile/bundle folders must be separate, without nesting or redirected/network paths. An acquired/offline copy of a Windows user profile can also be supplied as UserProfilePath. The module discovers that profile; it does not silently scan only the administrator running it.

Additional PST/OST locations can be provided:

```powershell
.\Scan-Communications.ps1 -UserProfilePath 'C:\Users\TargetUser' -AdditionalMailbox 'D:\Archives\Mailbox.pst' -OutputDirectory 'E:\Evidence' -Start '2026-11-02 00:00' -End '2026-11-03 00:00'
```

Existing acquired cases can be analyzed with `-AnalyzeCase 'E:\Evidence\Communications_...' -Start ... -End ...`. Keep prior analysis before re-analysis: the script refuses to overwrite an existing communications/ report folder. AnalyzeCase uses the preserved acquisition and existing mailbox exports; it is not a new server mailbox export.

## What is covered

| Application/storage | Implemented local handling | Important boundary |
|---|---|---|
| Classic Outlook | Discover default PST/OST locations and operator-supplied files; preserve copies; load the read-only XstReader parser from its reviewed executable as a .NET assembly; export allocated message metadata/body/header and attachment metadata. | Not complete server history or deleted-message recovery. Unsupported/corrupt/encrypted items are gaps. RTF-only bodies may be unavailable. No Outlook installation is used. |
| New Outlook | Preserve Microsoft `olk` and packaged-app profile roots; decode supported message-related IndexedDB via CCL and inspect structured JSON/EML records. | Native `.RT.bin`, encrypted/opaque/proprietary caches and unrecognized schemas are preserved but not decoded. Full new-Outlook mailbox recovery is not claimed. |
| Classic Teams | Preserve the Electron app's local data; decode supported message-related IndexedDB and structured cache records. | Missing, expired or cleared cache is not recoverable server history. Different schemas may yield candidates or no decoded messages. |
| New Teams | Preserve local WebView2 data; decode message/replychain/conversation-related IndexedDB stores, including supported `messageMap` values. Preserve database/store/key/file/sequence/live-state provenance. | Non-live versions are candidates, not proof of deletion. Current tenant/client schemas need real-case testing; the server history may be much larger. |

Standalone `.msg` files, arbitrary SQLite stores and binary logs are currently inventoried as unhandled artifacts, not silently treated as messages. The module does not decrypt credentials, load a browser session, bypass encryption or fetch missing attachments. A message mentioning a link/file is not evidence that the user clicked/opened/executed it.

### Discovery roots

Relative to the selected Windows user profile:

- Classic Outlook: `AppData\Local\Microsoft\Outlook` and `Documents\Outlook Files` (PST/OST only); custom/redirected archive paths may need AdditionalMailbox.
- New Outlook: `AppData\Local\Microsoft\olk` and `AppData\Local\Packages\Microsoft.OutlookForWindows_8wekyb3d8bbwe`.
- Classic Teams: `AppData\Roaming\Microsoft\Teams`.
- New Teams: `AppData\Local\Packages\MSTeams_8wekyb3d8bbwe\LocalCache\Microsoft\MSTeams`, plus an unpackaged-location candidate `AppData\Local\Microsoft\MSTeams` when present.

These are version-dependent discovery candidates, not guarantees that each directory exists or contains a usable full conversation/mailbox.

## Preservation and processing

Copies are taken before parsing. Each copied file has a SHA-256 record with its original path/write time and source ID. Local byte snapshots are **not atomic**. Locked, changing, missing, linked or inaccessible files are reported. Changed/unfinished copies retain `.partial` suffixes and are excluded from normal parsing. No Outlook/Teams processes are stopped to bypass locks.

Acquisition limits: 100,000 visited entries, 100 GiB of attempted byte copies and 50 GiB per file. Existing app caches are retained intact within those limits, including potentially sensitive local data; protect the case folder. Supporting mail archives outside the default paths are not automatically searched across the whole disk.

Each mailbox reader runs in a separate built-in Windows PowerShell process with a default 30-minute timeout (`-MailboxTimeoutMinutes 1`–`120`). It reads at most 100,000 messages and 10,000 folders; message-body export is capped at 262,144 characters. The upstream reader can still load a large folder internally before the wrapper count limit applies. Resource/format failures must remain visible. The new Outlook/Teams analysis has a 30-minute process timeout, a 100,000 normalized-record cap, a 500,000 decoded IndexedDB-record cap, bounded nesting, and a 32-MiB limit for individual structured JSON/EML inputs.

Decoded records retain application, source/profile, message/conversation identifiers where available, source location/sequence, raw timestamp and its meaning, normalized UTC and selected-window relation. Unknown times remain separate; they are not assigned to the selected dates. Superseded cache versions and incomplete generic shapes are labeled candidates. Multiple versions may appear and are not counted as unique people, chats or incidents.

Review rules identify credential/MFA/remote-support wording, selected attachment extensions, IP-address URLs, and authentication-failure claims in available headers. These are contextual review hints, not phishing/malware diagnoses or live SPF/DKIM verification. Attachment handling is metadata-only; this workflow does not claim to run an antivirus scan of message attachments. Existing optional file scanners remain a separate, post-preservation action.

## Output

A new case contains:

- `acquisition/`, `collection.json`, `Acquisition-SHA256.json/.csv` — source snapshots, scope and copied-file hashes.
- `mail-exports/` — allocated PST/OST records plus per-mailbox worker status/errors and output.
- `communications/Report.pdf` — executive summary, content indicators and technical coverage.
- `communications/Report.html` — inert HTML equivalent with escaped text and no active evidence hyperlinks/scripts/resources.
- `communications/messages.jsonl`, `in-window.jsonl`, `undated-candidates.jsonl`, `assessment.json` — structured evidence for the existing report generator.
- `Final-SHA256.csv` — final/partial-case file hashes, excluding itself; hashing failures are reported.

The PDF is generated locally by the bundled PowerShell writer. No browser, Office, PDF printer or new runtime installation is required. Display-only unsupported PDF characters may be replaced; original Unicode remains in JSONL. Raw HTML is treated as text, not rendered into the report.

This is an additive workflow in the tool bundle. The existing scanner's GUI does not automatically call it yet. Claude can invoke the script from the existing worker and merge `communications/assessment.json` into its current report, preserving the no-install/offline policy and keeping candidate/coverage labels.

## Tool provenance and limitations

**XstReader/XstExport v1.14**, [GitHub](https://github.com/Dijji/XstReader), [MS-PL license](https://github.com/Dijji/XstReader/blob/master/license.md). The Windows executable targets .NET Framework 4, which is part of the supported Windows/PowerShell environment; the obsolete .NET Core 2.1 alternative was deliberately not included. The utility loads only the reviewed reader types for raw parsing; it does not open the viewer, invoke the CLI exporter, render RTF, or attempt S/MIME certificate-store decryption. Exact downloaded bytes/source archive and notices are retained. No publisher checksum was available for this older release; the obtained bytes are locally pinned.

**CCL Chromium Reader** is already bundled with its private runtime and dependencies. [Project](https://github.com/cclgroupltd/ccl_chromium_reader). New Teams schema research was cross-checked against the maintainer implementation in [msteams-local-mcp](https://github.com/KamorionLabs/msteams-local-mcp); no MCP server, framework, sign-in or network functionality was added. Our normalization adapter is separate code, not a claim of universal schema support.

Microsoft references: [new Outlook local profile/cache locations](https://learn.microsoft.com/en-us/microsoft-365-apps/outlook/get-started/virtualized-desktop-infrastructure), [Teams app/cache storage](https://learn.microsoft.com/en-us/microsoftteams/teams-client-vdi-requirements-deploy), [Teams cache locations](https://learn.microsoft.com/en-us/microsoftteams/troubleshoot/teams-administration/clear-teams-cache), [Outlook cached synchronization limits](https://support.microsoft.com/en-us/outlook/getstarted/how-to-work-offline-in-outlook-for-windows). The cited cache-clearing article is a location reference only; the tool never clears those caches.

**Validation status:** portable acquisition/parser/report fixtures and package checks were performed on macOS. Synthetic fixtures exercise the supported shapes and the CCL API wiring through a mock decoder; they do not validate all current application schemas. Native Windows PST/OST reader execution and genuine current Outlook/Teams caches have not been validated here. Test on an authorized Windows test machine before operational use. Nothing in the report proves a complete mailbox, complete chat history, reading/clicking, or an uncompromised endpoint.
