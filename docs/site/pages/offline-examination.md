# Offline examination

Examine a Windows disk whose own Windows is not running: connect it to another computer (USB dock or second drive), or boot the computer from the traceCORE drive with Windows PE. The disk is only read.

## Steps

1. **Drives on this computer** lists every drive with its size, file system, BitLocker state, whether Windows is on it, and which one is the tool drive.
2. **Unlock BitLocker drive...** takes the 48-digit recovery key (from the Microsoft account, Entra ID or Intune, Active Directory or a printout) or the BitLocker password. The key goes straight to Windows' own unlock call and is dropped: it is never saved, logged or shown again.
3. **What to do:** an evidence copy (event logs, registry, app usage, Prefetch, tasks, user registry, PowerShell history; optionally browser history and the Windows Update database), files deleted in the look-back period, and the offline IT health check.
4. **Start.** Progress, the current step, time left and Stop. What was copied stays if you stop.

## Standard collection scope

The Windows offline evidence copy excludes the SAM and SECURITY registry hives, their supporting logs and backup files. Restricted acquisition has no opt-in in this workflow. The ordinary SYSTEM, SOFTWARE and DEFAULT hives remain in scope, as do the selected user registry files. The Security event log (`Security.evtx`) is a separate artifact and remains in scope.

The optional Chromium browser-history collection includes History and Preferences. It excludes the Web Data autofill database and its journal/WAL/supporting files; selecting browser history does not select saved form values.

New runs record these limits in the existing run log, chain-of-custody text and results rows. Older runs are not relabeled or altered. The copy worker also refuses direct attempts to copy the excluded paths before reading or hashing their contents.

These are targeted evidence-copy exclusions, not content redaction for every remaining artifact. Deleted-file recovery and supplied evidence imports are separate workflows; the scope regression does not establish their sensitive-content coverage.

## Results

Saved on the tool drive in `Reports\Offline_<drive>_<time>\`: the evidence copy with `evidence-manifest.csv` (every file's SHA-256, checked before and after copying), the health check report, deleted files with what could be recovered, `Chain-of-Custody.txt` and the run log.

The scope regression uses harmless fixture files: actual selection and copies, manifest hashes, excluded-path refusal, unchanged sources and historical-result preservation. It does not validate a real Windows disk, BitLocker unlock, WinPE boot or hardware write blocking. See [platform validation](features-platforms.md) for the remaining owner checks.

## Booted from the tool drive

When the computer starts from the traceCORE drive (Windows PE), the classic Offline examination window opens by itself; the main window needs WebView2, which Windows PE does not have. Open the reports on any computer after restarting.

## Diagram 16: Offline examination

Identify the source and its protection state before reading; preserve the difference between software intent and verified write blocking.

![Identify the source and its protection state before reading; preserve the difference between software intent and verified write blocking.](../../diagram-16-offline-examination.svg)

[Open the scalable diagram](../../diagram-16-offline-examination.svg). The illustration is a workflow explanation, not an application screenshot or hardware validation.

**How it works.** Offline examination has platform-specific paths. The existing Windows workflow can examine an attached Windows disk or operate in a locally prepared Windows PE environment. The Unix collector can read an explicit offline root without running live commands from that source. Record how the source was mounted and protected, what access was granted and what could not be read; a writable-source confirmation is a boundary that must be understood, not a hardware-blocking claim.

**Availability and limits.** Implemented in unreleased 7.5; the stated software evidence does not establish owner hardware validation. Operating-system mounts and filesystem journal/replay behavior can have effects before or during access. Software read-only intent is not a substitute for validated hardware write blocking. H6 Linux boot media remains proposal-only.

**Follow the implementation:** [V7-Offline.ps1](https://github.com/jmorgan895/traceCORE/blob/main/app/V7-Offline.ps1), [V74-OfflineUi.ps1](https://github.com/jmorgan895/traceCORE/blob/main/app/V74-OfflineUi.ps1), [README.md](https://github.com/jmorgan895/traceCORE/blob/main/src/collectors/tccollect/README.md).
