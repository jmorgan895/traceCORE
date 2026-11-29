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
