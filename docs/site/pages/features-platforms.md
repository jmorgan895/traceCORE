# Separate implementation from validation.

7.5 is unreleased development work. Windows x64, Apple silicon Mac, Intel Mac and Linux x64 are the drive validation targets. Linux arm64 is outside that set. Use the correct launcher and the entire extracted archive.

## Dated software evidence

The preceding [2 December published code run](https://github.com/jmorgan895/traceCORE/actions/runs/46973788921) passed all five jobs, including 44 suites and 54 archive-inventory tests. The matching [Pages run](https://github.com/jmorgan895/traceCORE/actions/runs/46973788742) passed. These are results for the preceding published checkpoint, not fresh CI for local work.

The private offline-scope correction has 41 passing local suites per edition, including the new 23-check source-selection/copy regression. Four suites that compile Mac programs were withheld to avoid generating compiler signatures. Both editions passed 22 encryption and 43 sealing/recovery checks using existing pinned executables and a disposable separate APFS filesystem. Browser report checks use the real PowerShell engine; they do not establish native window or device acceptance. All 28 owner hardware/USB acceptance cells remain open.

| Target | Positive software evidence | Pending owner work |
| --- | --- | --- |
| Windows x64 | Application build and encryption/recovery CI | Native collection/workflows and physical USB |
| Apple silicon Mac | Encryption CI and cross-built host | Native app, collection permissions and USB |
| Intel Mac | Host/launcher cross-build | Native execution and USB |
| Linux x64 | Synthetic collection/import and virtual-display native window | Distro, device, permissions and USB |

Linux/macOS CI skip separate-drive recovery where a second filesystem is absent. Earlier disposable APFS software evidence remains separate. A virtual-display window check is not native Mac execution, and process interruption is not physical surprise removal.

## Availability and next work

Read the [roadmap](roadmap.md), [build guide](../../BUILDING.md) and [setup guide](setup.md). Full optional-tool/fixed-WebView2 release coverage, independent static Linux SDK reproduction/native collector execution, complete Mac packages, owner hardware and licensing obligations remain open. No candidate, signed release, tag or boot image is implied. H6 stays proposal-only; existing WinPE prerequisites remain separate.

![Illustration: A shared transport root contains platform entry points, their runtimes and the investigation data; it is not automatically a boot disk.](../../diagram-03-usb-structure.svg)

[Open the full-size diagram](../../diagram-03-usb-structure.svg). This is a workflow illustration, not a screenshot or hardware test. The linked task guides contain the implementation references.

## Current strict no-sign CI coverage

Ordinary CI now limits compilation to Windows/Linux encryption tools and Linux native hosts. The Linux assembled-drive check retains its real engine/window verification and refuses Mac output folders. The public Mac encryption job is explicitly skipped because building its tools would create compiler signatures; no fresh Mac CI pass is claimed. Workflow job identifiers and hash pins are unchanged, and no artifact-reuse interface is added. Consult this revision's Actions results for current outcomes; the linked preceding runs above remain historical evidence. This policy does not certify owner devices or create a release.
