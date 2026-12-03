# Incident trace

Traces what happened on one computer in a set period, starting with what is only there while it is running.

![Incident trace in progress](../../screenshot-run.png)

## What it collects

- **Live response, always first:** running programs, network connections, signed-in users, DNS and ARP caches, services and drivers. Recorded with an acquisition record (who, when, how, the tool's hash, every file's SHA-256, and whether it changed the computer).
- **Memory capture (optional, off by default):** copies all of memory to the drive with WinPmem, after live response. It loads a signed driver and Windows records that, so traceCORE asks first and says so in every record.
- **Sign-ins, unlocks and remote sessions** from the event logs, including Remote Desktop.
- **Remote-access tools:** ScreenConnect, AnyDesk, TeamViewer and others, with their sessions and instances, compared with the IT tools the client actually uses.
- **Browser history** for all users, including deleted records where they can be recovered.
- **Email and Teams** read in place, offline, exporting only messages that match the incident.
- **Deleted files** in the period, from the NTFS change journal and file table, with recovery where the data is still there.
- **Startup items, services and scheduled tasks**, and **security software** switched off, paused or with exclusions added.
- **Bank or provider records** you add (a sign-in log, statements) are compared with what the computer did in the same minutes.

## Presets

| Preset | For |
| --- | --- |
| Quick triage | A first look in minutes: the core checks and the original event logs. |
| Bank fraud (recommended) | Account takeover and remote-access fraud: adds deep collection, raw NTFS copies and the toolkit checks. |
| Full forensic | Everything traceCORE can collect. Needs time and drive space. |

Each check shows whether it is ready (toolkit, administrator rights, free space) before you start, and a preflight confirms the drive and toolkit are intact.

## While it runs

Every step shows Waiting, Running, Done, Partial, Failed or Skipped, with its time and a live log. You can close the window; the run keeps going and the Reports screen picks it up again. **Stop run** ends it; what was collected stays in the case folder.

## What you get

In the case folder: the incident trace report (PDF), the case timeline CSV, appendices, evidence ZIPs each with a `.sha256` file, `evidence-SHA256.csv` (every file's SHA-256), the packing log and `Chain-of-Custody.txt`. Unpacking the ZIPs rebuilds the original evidence folder exactly. See [Chain of custody and hashes](custody-and-hashes.md).

## Limits

A tool finishing is not a finding, and an empty result is not a clean bill of health. Partial and failed steps are listed in the report with their reason. Logs that were never kept, or that do not reach back far enough, are named as gaps.

The selected incident interval includes its start and excludes its end. Broader
banking or security module context is labeled separately. A client-like filename
is a candidate to review, not proof of an installed or used remote-access client.
Missing logs, different networks, nearby RSA app input and an earliest browser
entry do not alone prove attribution, a supplied code or deleted history.

Packing failure, insufficient capacity and a failed custody write do not return
a successful run. Retain the readable report, loose evidence and diagnostics;
read the actual per-tool state before relying on completeness. A UTF-8 launch
setting and bounded diagnostics do not repair every frozen third-party parser.
Native Windows parser and physical-media interruption checks remain open.

## Diagram 04: Windows artifact collection

Capture scoped volatile and persistent Windows records, recording what succeeded, changed, failed or was not collected.

![Capture scoped volatile and persistent Windows records, recording what succeeded, changed, failed or was not collected.](../../diagram-04-windows-collection.svg)

[Open the scalable diagram](../../diagram-04-windows-collection.svg). The illustration is a workflow explanation, not an application screenshot or hardware validation.

**How it works.** The incident trace starts with information that can disappear while the computer is running, then reads the selected persistent artifacts. Optional memory acquisition is a distinct, consented action with additional effects on the target. The output keeps acquisition and integrity information alongside partial, failed and skipped states. Review the original artifact behind a detection or timeline row rather than treating a completed tool run as a finding.

**Availability and limits.** Implemented in unreleased 7.5; the stated software evidence does not establish owner hardware validation. These are Windows-specific sources. Live response changes volatile state and may leave system logs or caches. Administrator access, optional tools and owner hardware coverage are separate requirements.

**Follow the implementation:** [Run-Collection.ps1](https://github.com/jmorgan895/traceCORE/blob/main/app/Run-Collection.ps1), [V75-Collect.ps1](https://github.com/jmorgan895/traceCORE/blob/main/app/V75-Collect.ps1), [incident-trace.md](https://github.com/jmorgan895/traceCORE/blob/main/docs/site/pages/incident-trace.md).

## Diagram 05: macOS artifact collection

The native collector packages authorized Mac artifacts with explicit permission and coverage limits for later verification and import.

![The native collector packages authorized Mac artifacts with explicit permission and coverage limits for later verification and import.](../../diagram-05-macos-collection.svg)

[Open the scalable diagram](../../diagram-05-macos-collection.svg). The illustration is a workflow explanation, not an application screenshot or hardware validation.

**How it works.** The Swift collector records selected source files and their coverage rather than claiming that every artifact is accessible. Mac package readers work from protected copies, retaining locators into the originals. Install, launch, download, browser, shell and system records describe different observations; for example, a download or quarantine entry is not proof that a file was executed. The package remains independently verifiable before it is used in the chronology.

**Availability and limits.** Implemented in unreleased 7.5; the stated software evidence does not establish owner hardware validation. TCC, Full Disk Access, source availability and actual Mac architecture must be validated in the authorized environment. Denied access is reported, not bypassed. A cross-built host does not validate a Mac field acquisition.

**Follow the implementation:** [README.md](https://github.com/jmorgan895/traceCORE/blob/main/src/collectors/tccollect/README.md), [Collector.swift](https://github.com/jmorgan895/traceCORE/blob/main/src/collectors/tccollect/Sources/tccollect/Collector.swift), [tcmac.py](https://github.com/jmorgan895/traceCORE/blob/main/app/exchange/tcmac.py), [V75-MacArtifacts.ps1](https://github.com/jmorgan895/traceCORE/blob/main/app/V75-MacArtifacts.ps1).

## Diagram 06: Linux artifact collection

Linux collection distinguishes live commands from offline reads and carries distribution, journal, permission and time-zone context.

![Linux collection distinguishes live commands from offline reads and carries distribution, journal, permission and time-zone context.](../../diagram-06-linux-collection.svg)

[Open the scalable diagram](../../diagram-06-linux-collection.svg). The illustration is a workflow explanation, not an application screenshot or hardware validation.

**How it works.** Live collection can read selected running state and a filtered journal export. Offline collection reads the specified source and does not execute programs from that disk. The manifest records source context and reasons for partial coverage. Imported package identity separates records even when different collections share raw line references or device/minute names. A missing computer zone is handled with the documented case-zone assumption and a visible note.

**Availability and limits.** Implemented in unreleased 7.5; the stated software evidence does not establish owner hardware validation. A writable offline mount requires explicit confirmation; that is not hardware write blocking. Distribution/device coverage and static collector builds remain separately evidenced. Sensitive secrets are not silently collected.

**Follow the implementation:** [Collector.swift](https://github.com/jmorgan895/traceCORE/blob/main/src/collectors/tccollect/Sources/tccollect/Collector.swift), [tclinux.py](https://github.com/jmorgan895/traceCORE/blob/main/app/exchange/tclinux.py), [V75-MacArtifacts.ps1](https://github.com/jmorgan895/traceCORE/blob/main/app/V75-MacArtifacts.ps1), [linuxcollect.ps1](https://github.com/jmorgan895/traceCORE/blob/main/dev/tests/linuxcollect.ps1).
