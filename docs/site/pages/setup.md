# Set up the USB drive

You prepare a traceCORE drive once, then take it to every computer you examine.

## What you need

- A USB drive of **128 GB** (a smaller one works for health checks and timelines; a full incident trace with raw copies needs room). Format it **exFAT** or NTFS, not FAT32: FAT32 cannot hold files over 4 GB.
- The latest `traceCORE-<version>-windows-portable.zip` from [Releases](https://github.com/jmorgan895/traceCORE/releases) and its `.sha256` file.
- Windows 10 or 11 (64-bit) on the computers you examine, and administrator rights there.

## Steps

1. Check the download. In PowerShell: `Get-FileHash -Algorithm SHA256 traceCORE-<version>-windows-portable.zip` and compare it with the `.sha256` file.
2. If you downloaded the ZIP in a browser, right-click it, choose **Properties** and tick **Unblock**, so Windows does not mark every file as coming from the internet.
3. Extract the whole ZIP to the **root** of the drive. You get `traceCORE.exe`, `Start traceCORE.cmd`, `READ-ME.txt`, `case\` and `traceCORE\`.
4. Open `traceCORE.exe` once on your own computer. On first start it checks every one of its files against `traceCORE\PACKAGE-SHA256.json`; it refuses to start if one was changed.
5. Optional: open **Settings > Components** and get the [optional tools](optional-tools.md) you want from their makers (for example Microsoft Sysinternals). They are stored on the drive, so it stays portable.

## The folders on the drive

| Folder | What is in it |
| --- | --- |
| `traceCORE\` | The app's own files: scripts, forensic toolkit, rules and the screens. Checked every time the app starts. |
| `case\` | Your case inputs: bank login log, statements, known numbers. Templates to start from. |
| `Reports\` | Every result, run and log, created on first use. |
| `Cases\` | Case folders: matters, case timelines, their evidence, custody logs and published versions. |

traceCORE never changes `Reports\`, `Cases\` or `case\` when you update it.

## Bootable drive (optional)

`traceCORE\Build-WinPE-USB.ps1` makes the drive bootable with Windows PE, for an [offline examination](offline-examination.md) of a computer whose own Windows should not run.

## If double-clicking traceCORE.exe does nothing

Windows is blocking it, usually the Defender rule that blocks unsigned programs started from a USB drive. Double-click **Start traceCORE.cmd** instead: it opens the same app through Windows PowerShell. Signed releases are planned (see the [Roadmap](roadmap.md)).
