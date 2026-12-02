# Separate implementation from validation.

7.5 is unreleased development work. Windows x64, Apple silicon Mac, Intel Mac and Linux x64 are the drive validation targets. Linux arm64 is outside that set. Use the correct launcher and the entire extracted archive.

## Dated software evidence

The [2 December public code run](https://github.com/jmorgan895/traceCORE/actions/runs/46916137882) passed all five jobs: 44 suites, 33 archive-inventory tests, application builds, native assembly/window verification and Windows/macOS encryption. The matching [Pages run](https://github.com/jmorgan895/traceCORE/actions/runs/46916137795) passed. These results cover software tests, not owner field approval.

| Target | Positive software evidence | Pending owner work |
| --- | --- | --- |
| Windows x64 | Application build and encryption/recovery CI | Native collection/workflows and physical USB |
| Apple silicon Mac | Encryption CI and cross-built host | Native app, collection permissions and USB |
| Intel Mac | Host/launcher cross-build | Native execution and USB |
| Linux x64 | Synthetic collection/import and virtual-display native window | Distro, device, permissions and USB |

Linux/macOS CI skip separate-drive recovery where a second filesystem is absent. Earlier disposable APFS software evidence remains separate. A virtual-display window check is not native Mac execution, and process interruption is not physical surprise removal.

## Availability and next work

Read the [roadmap](roadmap.md), [build guide](../../BUILDING.md) and [setup guide](setup.md). Full optional-tool/fixed-WebView2 release coverage, static Linux collector builds, owner hardware and licensing obligations remain open. No candidate, signed release, tag or boot image is implied. H6 stays proposal-only; existing WinPE prerequisites remain separate.

![Illustration: A shared transport root contains platform entry points, their runtimes and the investigation data; it is not automatically a boot disk.](../../diagram-03-usb-structure.svg)

[Open the full-size diagram](../../diagram-03-usb-structure.svg). This is a workflow illustration, not a screenshot or hardware test. The linked task guides contain the implementation references.
