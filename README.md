<p align="center">
  <img src="docs/traceCORE-icon.png" width="128" alt="traceCORE icon: Tc tile with Elemental Enterprise">
</p>

<h1 align="center">traceCORE</h1>

<p align="center">
  <b>Portable Windows investigation and IT health toolkit that runs entirely from a USB drive.</b><br>
  Free and open source (Apache-2.0) · by <a href="https://elementalenterprise.com">Elemental Enterprise</a>
</p>

<p align="center">
  <a href="https://jmorgan895.github.io/traceCORE/"><b>Documentation</b></a> ·
  <a href="https://jmorgan895.github.io/traceCORE/demo.html"><b>Demo video</b></a> ·
  <a href="https://github.com/jmorgan895/traceCORE/releases"><b>Download</b></a> ·
  <a href="https://jmorgan895.github.io/traceCORE/reading-a-report.html"><b>For police and insurers</b></a>
</p>

---

traceCORE collects and explains what happened on a Windows computer, without installing anything on it. Plug in the
drive, run `traceCORE.exe`, pick a task, and every result, log and evidence copy is saved back to the drive, so the
computer you examine stays as it was for whoever needs it next.

**The first tool to reach for after an incident.** traceCORE is built to be used first, before anything else
touches the computer: it fixes the timeline of what happened while the evidence is still there, and hands law
enforcement and insurance adjusters a clear, checkable record they can rely on: every event with its source, its
original time and its UTC time, the examiner's notes kept apart from the evidence, and SHA-256 hashes and a
chain-of-custody log for every file.

It was built by **Elemental Enterprise** for real incident work: account takeovers, remote-access fraud, "who used
this PC and when", and everyday IT health checks. We use it ourselves and give it away free.

<p align="center"><a href="https://jmorgan895.github.io/traceCORE/demo.html"><img src="docs/traceCORE-demo.gif" width="860" alt="traceCORE demo: an incident trace, the compromise check and the unified timeline on a made-up case"></a></p>

## What's new in 7.4

- **Every task in one window.** The IT health check, usage timeline, evidence timeline, case timeline and offline
  examination now run in the main window, with progress, Stop and results in place.
- **Cases with a custody log.** Every action is recorded in a hash-chained custody log; each live response or memory
  capture gets an acquisition record.
- **Compromise check.** Was this computer or account used by someone else, how did they get in, are they still
  there? Each answer with its confidence, MITRE ATT&CK techniques and the records behind it.
- **Unified timeline and evidence pack** for police and insurers, with SHA256SUMS over the pack.
- **Microsoft 365 collection**, read only, and **import** of Hayabusa, Chainsaw, Plaso and KAPE output.

See the [changelog](CHANGELOG.md) for everything.

## What it does

| Task | What you get |
| --- | --- |
| [**IT health check**](https://jmorgan895.github.io/traceCORE/health-check.html) | Performance, security, updates and software, hardware and network. Every finding says what we found, why it matters and what to do, with a PDF and an optional reversible Fix-it script. |
| [**Computer usage timeline**](https://jmorgan895.github.io/traceCORE/usage-timeline.html) | For one user and a period: when the computer was in use, which programs and websites were in front, and a check against a claimed schedule. |
| [**Evidence timeline**](https://jmorgan895.github.io/traceCORE/evidence-timeline.html) | Bring in sign-in logs, phone records and statements (files or screenshots, read with OCR) and build one timeline that compares them. |
| [**Case timeline**](https://jmorgan895.github.io/traceCORE/case-timeline.html) | One case folder: add evidence and collection runs, let traceCORE draft the timeline, review every row, and publish versioned PDFs with an evidence index. |
| [**Compromise check**](https://jmorgan895.github.io/traceCORE/compromise-check.html) | One click per case answers: was this computer accessed by someone else, how did they get in, are they still here? Each answer with its confidence, MITRE ATT&CK techniques and the records behind it, plus an ordered "what to do now" list. It never says "clear" when the logs did not cover the incident. |
| [**Incident trace**](https://jmorgan895.github.io/traceCORE/incident-trace.html) | Starts with live response (running programs, connections, signed-in users, DNS and ARP caches, services and drivers) before anything else touches the computer; optional memory capture. Then remote-access tools, sign-ins, browser, email and Teams traces, deleted files, security software and malware history, compared with bank or provider records, sealed with a chain of custody. |
| [**Unified timeline**](https://jmorgan895.github.io/traceCORE/timeline.html) | Every source in one sorted timeline per case: sign-ins, remote sessions, programs, files created, renamed and deleted, startup items, email, bank and phone records. Filter, search, zoom by the hour, pin and note what matters. Clock changes and back-dated files are flagged, never silently corrected. |
| [**Evidence pack**](https://jmorgan895.github.io/traceCORE/evidence-pack.html) | One click writes a pack for police or an insurer: the full timeline (CSV), a PDF of the key records with your notes, every source file with its SHA-256, the custody log, and a SHA256SUMS file to check it all. |
| [**Import tool output**](https://jmorgan895.github.io/traceCORE/import-tools.html) | Bring Hayabusa, Chainsaw, Plaso and KAPE (Eric Zimmerman tools) results into the case: recognised by their columns, copied in read-only and fingerprinted, with who ran the tool kept in the custody log. Rule hits join the timeline as leads. |
| **Microsoft 365 collection** | Sign in with a code the client's admin approves, then collect sign-ins, directory changes, mailbox rules and forwarding, sign-in methods and app consents, read only, into the case and its timeline. See [docs/M365.md](docs/M365.md). |
| [**Offline examination**](https://jmorgan895.github.io/traceCORE/offline-examination.html) | Unlock BitLocker, copy evidence, find deleted files and run the health check on a Windows disk that is not running: connect it to this computer (in the main window) or boot the drive with Windows PE. |

<table>
<tr><td><img src="docs/screenshot-compromise.png" alt="Compromise check: three answers with the records behind them"></td><td><img src="docs/screenshot-timeline.png" alt="Unified timeline with filters, a chart of records per hour and the selected record"></td></tr>
<tr><td><img src="docs/screenshot-case-timeline.png" alt="Reviewing a case timeline row by row"></td><td><img src="docs/screenshot-health.png" alt="IT health check results with findings and the Fix-it script"></td></tr>
</table>

<sub>Screens show the made-up Northwind case used by traceCORE's tests. No real case or client data.</sub>

## For police and insurers

traceCORE's output is built to be checked, not taken on trust:

- Every row states what a record shows and names its source; the examiner's wording is kept apart from the evidence.
- Every record keeps its time exactly as the source showed it, that source's time zone, and UTC.
- Every file is fingerprinted with SHA-256, and every action is in a hash-chained custody log.
- What could not be seen (missing or short logs, unreadable files) is stated in the report.

Read [Reading a traceCORE report](https://jmorgan895.github.io/traceCORE/reading-a-report.html) and
[Chain of custody and hashes](https://jmorgan895.github.io/traceCORE/custody-and-hashes.html).

## Built for evidence

- **Nothing installed, nothing left behind.** Results, temporary files and logs stay on the traceCORE drive.
- **Read-only where it counts.** Locked system files are read straight from NTFS with traceCORE's own reader;
  tools run on copies.
- **Hashed as it goes.** Every collected file is fingerprinted (SHA-256) and packed into verified ZIPs with a
  manifest, so a 128 GB drive holds the evidence and the original disk stays untouched.
- **Every collection is recorded.** Each live response or memory capture gets an acquisition record (who, when,
  how, tool hash, every file's SHA-256, and whether it changed the PC), added to the case custody log.
- **It says what it could not see.** Gaps, partial steps and limits are printed in the report rather than hidden.
- **No secrets decrypted.** Password stores and authenticator tokens are hashed and listed, never opened.
- **Logs you can send.** Diagnostics > Save diagnostics makes a ZIP of the logs only, for support.

## Download

Get the latest **`traceCORE-<version>-windows-portable.zip`** from
[Releases](https://github.com/jmorgan895/tracecore/releases). Check the ZIP against its `.sha256` file, then
extract the whole ZIP to the root of a USB drive.

**Requirements:** Windows 10 or 11 (64-bit), administrator rights, a USB drive formatted **exFAT** (128 GB
recommended for full incident traces). The window uses Microsoft Edge WebView2, which Windows 10 and 11 already
have; on Windows PE traceCORE opens its classic windows instead.

### Quick start

1. Extract the release ZIP to the drive's root folder. You get `traceCORE.exe`, `READ-ME.txt`, `case\` and `traceCORE\`.
2. On the computer to examine, double-click **traceCORE.exe** and accept the administrator prompt.
   If nothing happens, double-click **Start traceCORE.cmd** instead (some security policies block unsigned
   programs started from USB drives; this opens the same app through Windows PowerShell).
3. Pick a task. Results go to `Reports\` on the drive.

`READ-ME.txt` explains every task, what each check reads, and what is never read or changed. The
[documentation](https://jmorgan895.github.io/traceCORE/) walks through [your first incident](https://jmorgan895.github.io/traceCORE/first-incident.html).

Package managers: winget and Scoop manifests are in [`packaging/`](packaging/) and will be submitted with the
first signed release.

## Optional tools from their makers

Some programs cannot be shipped in a free download, or are kept out of it on purpose. traceCORE gets them for you, from their makers, when you ask:
open **Settings > Components**, accept the maker's licence and click **Download**. Every file is checked (signature
or published SHA-256) when it arrives and again before every run, and is stored on the drive so it stays portable.

| Tool | Why it is not bundled | Used for |
| --- | --- | --- |
| Microsoft Sysinternals | Microsoft does not allow redistribution | start-up items, signatures, connections |
| Velociraptor | AGPL-3.0 | fallback raw NTFS copies |
| libpff | LGPL-3.0 | reading classic Outlook PST/OST files |
| bulk_extractor | GPL-3.0 | page-file memory remnants |
| WinPmem | Apache-2.0; kept optional because memory capture changes the PC | memory capture (RAM), off by default |
| LOLDrivers rule pack | downloaded on demand from loldrivers.io (Apache-2.0) | known vulnerable and malicious drivers |
| LOLBAS rule pack | GPL-3.0; downloaded on demand from lolbas-project.github.io | Windows programs attackers misuse |

Everything else (Eric Zimmerman's tools, Hindsight, SQLite Dissect, CCL Chromium Reader, YARA, Tesseract, private
Python and .NET runtimes) is in the release ZIP under its own licence; see `app/THIRD-PARTY-NOTICES.txt`.

## Build from source

```sh
python3 build/build.py            # needs Python 3 and Mono (mcs) on Linux/macOS, or csc.exe on Windows
```

See [docs/BUILDING.md](docs/BUILDING.md) for the full build, including the forensic toolkit and a fully
self-contained build with Microsoft's fixed-version WebView2 runtime.

## Need more than a free tool?

traceCORE is the free part of what **Elemental Enterprise** does. We are a technology and integrated security firm:
IT infrastructure, cybersecurity, investigations and software for businesses.

- **Incident response and investigations** - when you need someone to run the case, not just the tool.
- **Managed IT and security** for small and mid-sized businesses.
- **Our business apps** - see [elementalenterprise.com](https://elementalenterprise.com).

**[Contact Elemental Enterprise →](https://elementalenterprise.com)**

## Licence

Copyright 2026 Elemental Enterprise. Licensed under the [Apache License 2.0](LICENSE).
"traceCORE", "Elemental Enterprise" and the Tc logo are trademarks of Elemental Enterprise; see
[TRADEMARKS.md](TRADEMARKS.md). Third-party programs keep their own licences ([NOTICE](NOTICE)).

traceCORE is provided as is, without warranty. It helps you collect and organise facts; it does not replace a
qualified examiner, and its findings should be checked before anyone relies on them.
