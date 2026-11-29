# The first tool after an incident

<p class="lead">Plug in the drive, run traceCORE.exe, and it fixes the timeline of what happened while the evidence is still there. Then it hands police and insurers a clear, checkable record: every event with its source, its original and UTC time, SHA-256 hashes and a chain of custody. Nothing is installed on the computer.</p>

<div class="btns"><a class="btn p" href="https://github.com/jmorgan895/traceCORE/releases">Download for Windows</a><a class="btn" href="demo.html">Watch the demo</a><a class="btn" href="first-incident.html">Your first incident &rarr;</a></div>

![traceCORE home screen](../../screenshot-home.png)

<div class="cards">
<div class="card"><b>Read only, nothing left behind</b><span>Locked files are read straight from NTFS. Results, temporary files and logs stay on the drive.</span></div>
<div class="card"><b>Answers, with the records behind them</b><span>Was this computer or account used by someone else, how did they get in, are they still there?</span></div>
<div class="card"><b>Built to be relied on</b><span>Versioned PDFs, an evidence index and a custody log for every file. Gaps are stated, never hidden.</span></div>
</div>

> **For law enforcement and insurers:** how to read a traceCORE timeline, check its hashes and follow each row back to the original record. Start with [Reading a traceCORE report](reading-a-report.md).

## What it does

| Task | What you get |
| --- | --- |
| [Incident trace](incident-trace.md) | Live response first, then sign-ins, remote-access tools, browser, email and Teams traces, deleted files and security software, sealed with a chain of custody. |
| [Compromise check](compromise-check.md) | Three answers per case, each with its confidence, MITRE ATT&CK techniques, the records behind it and what to do now. |
| [Unified timeline](timeline.md) | Every source in one sorted timeline per case, with pins, notes and an evidence pack for police or an insurer. |
| [Case timeline](case-timeline.md) | Bank and phone records, statements and the computer's own records, drafted into rows you review and publish as versioned PDFs. |
| [Evidence timeline](evidence-timeline.md) | Sign-in logs, call records and statements (files or screenshots, read with OCR) checked row by row and combined. |
| [Offline examination](offline-examination.md) | Unlock BitLocker, copy evidence and run the health check on a Windows disk that is not running. |
| [Microsoft 365 collection](../../M365.md) | Sign-ins, directory changes, mailbox rules and forwarding, read only, into the case. |
| [Import tool output](import-tools.md) | Hayabusa, Chainsaw, Plaso and KAPE results brought into the case, fingerprinted. |
| [IT health check](health-check.md) | Performance, security, updates, hardware and network, with a PDF and an optional reversible Fix-it script. |
| [Usage timeline](usage-timeline.md) | When a computer was in use, by whom, with which programs and websites, against a claimed schedule. |
| [Email check](email-check.md) | Is this email really from who it says? Sender checks, origin and links, offline. |

traceCORE is free and open source (Apache-2.0), made by [Elemental Enterprise](https://elementalenterprise.com) for real incident work: account takeovers, remote-access fraud, "who used this PC and when", and everyday IT health checks.
