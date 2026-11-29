# Offline examination

Examine a Windows disk whose own Windows is not running: connect it to another computer (USB dock or second drive), or boot the computer from the traceCORE drive with Windows PE. The disk is only read.

## Steps

1. **Drives on this computer** lists every drive with its size, file system, BitLocker state, whether Windows is on it, and which one is the tool drive.
2. **Unlock BitLocker drive...** takes the 48-digit recovery key (from the Microsoft account, Entra ID or Intune, Active Directory or a printout) or the BitLocker password. The key goes straight to Windows' own unlock call and is dropped: it is never saved, logged or shown again.
3. **What to do:** an evidence copy (event logs, registry, app usage, Prefetch, tasks, user registry, PowerShell history; optionally browser history and the Windows Update database), files deleted in the look-back period, and the offline IT health check.
4. **Start.** Progress, the current step, time left and Stop. What was copied stays if you stop.

## Results

Saved on the tool drive in `Reports\Offline_<drive>_<time>\`: the evidence copy with `evidence-manifest.csv` (every file's SHA-256, checked before and after copying), the health check report, deleted files with what could be recovered, `Chain-of-Custody.txt` and the run log.

## Booted from the tool drive

When the computer starts from the traceCORE drive (Windows PE), the classic Offline examination window opens by itself; the main window needs WebView2, which Windows PE does not have. Open the reports on any computer after restarting.
