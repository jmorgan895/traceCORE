# Changelog

## Unreleased (7.4 work)

- **Spreadsheet-safe CSV files**: cells that start with = + - @ open as plain text in Excel, so evidence text can
  never run as a formula. Plain numbers are untouched, and traceCORE reads its own files back unchanged.
- **Clock changes handled honestly**: a time that did not happen (clocks went forward) is held with a reason instead
  of silently losing its UTC time; a time that happened twice (clocks went back) is flagged with both readings.
- **Northwind test evidence** (made up) and tests for both fixes; threat model in docs/THREAT-MODEL.md.

## 7.3.0

- **Email check** (new): checks one email offline – .eml, Outlook .msg or pasted headers. Sender checks (SPF, DKIM,
  DMARC) and whether they line up, where it started and its path, every link unwrapped (Safe Links, trackers,
  encoded addresses), Microsoft and Google sign-in traps, real services carrying someone else's message, look-alike
  names, attachments. Green, yellow and red at a glance; saved as one HTML report plus JSON.
- **Online checks** when there is internet: today's mail records, server owner, public blocklists, domain age;
  optional VirusTotal, urlscan (search only) and MXToolbox keys, stored encrypted with a drive passphrase.
  Links are never opened.
- **Mail Intel definitions**: phishing links and domains, criminal server ranges, server owners and remote-access
  tools, downloaded from public sources and updated automatically.
- **Clients › matters › cases**: every run and email check belongs to one case; matter inputs keep their
  fingerprints; a run from the wrong computer is stopped; nothing is shared between clients.
- **Updates** screen; full-window layout with side-by-side panes for Email check, Cases, Updates and Online lookups.

## 7.2.2 - first public release

- New app window (`traceCORE.exe`) with a loading screen, the redesigned screens and an icon-rail layout for small
  windows; the classic windows remain for the screens not moved yet and for Windows PE.
- Incident trace progress on one screen: phases, compact steps, what it is working on, what needs attention, a live
  activity log and a **Stop run** button that ends the run cleanly and keeps what was collected.
- Settings > Components: download Sysinternals, Velociraptor, libpff and bulk_extractor from their makers with one
  click; every file is checked on arrival and before every run.
- Evidence is compressed as it is collected into verified ZIPs with a SHA-256 manifest.
- Time limits and live progress for the Sysinternals checks; the computer is kept awake during a run and any sleep
  is recorded.
- Fixes: long paths in browser-tool output, the tamper review from a drive root, fragmented registry hives copying
  as 0 bytes, progress reading under Windows PowerShell 5.1, one preflight at a time.
