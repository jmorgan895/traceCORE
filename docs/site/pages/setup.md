# Set up the portable drive

**7.5 is unreleased.** A version in a source file is not a published download. Check [Releases](https://github.com/jmorgan895/traceCORE/releases) for artifacts that actually exist, or follow [Build from source](../../../docs/BUILDING.md) for a local review build. Do not invent a download URL or treat an unsigned review build as a signed release.

## Storage and prerequisites

Use exFAT for a drive shared across operating systems. A 128 GB drive is a minimum recommendation for targeted collection; 256 GB USB 3.x or a portable SSD is preferable. Full disk images, memory captures and large cases may need separate larger evidence storage. Check free space before acquisition; capacity is not guaranteed by the drive label. FAT32 cannot hold a file larger than 4 GB.

| Platform target | Launcher and boundary |
| --- | --- |
| Windows x64 | `traceCORE.exe` or the existing `Start traceCORE.cmd`, subject to local policy. The Windows host uses Windows PowerShell 5.1 and WebView2. |
| Apple silicon Mac | `Start traceCORE.app` chooses the arm64 host. Native hardware, signing and Gatekeeper validation remain owner release/lab tasks. |
| Intel Mac | The same launcher chooses the x64 host. A cross-build is not proof of native execution on an Intel Mac. |
| Linux x64 | `Start-traceCORE-linux.sh`; a desktop, compatible WebKitGTK/GTK libraries and an executable destination are required for the window. Headless collection and verification have separate commands. |

Linux arm64 is not in the supported drive set. Exact tested operating-system versions, permissions and hardware must be recorded before support is advertised. The Ubuntu, Debian and Fedora/RHEL lab matrix is still open.

## Prepare and launch

1. Obtain an artifact for the edition and platform set you intend to use. Universal builds contain the native launchers together; smaller builds contain only their stated platform set.
2. Compare the archive SHA-256 with a separately trusted published checksum. Verify any supplied signature using the stated trust procedure. A matching hash beside an untrusted replacement archive does not establish its origin.
3. Extract the complete archive to the drive root. Preserve the Windows entry points, native launcher bundles, `traceCORE/`, and existing `Cases/`, `Reports/` and `case/` data roots.
4. Open the correct launcher on the examiner's computer first. Program manifests check integrity; hashes do not replace endpoint policy, signing or hardware validation.
5. If policy blocks execution, record the refusal and consult the authorized administrator. Do not disable Gatekeeper, quarantine, noexec, Defender or enterprise policy. Use the existing verified staging option only with explicit examiner approval where it is supported.

## Copy, update and rollback

Use the existing **Updates > This drive** workflow to review the source, destination identity, free space and protected folders. Copying replaces application files while preserving case data and keeps a prior application version for rollback. Verify after copying. Do not unplug a drive during a real update as an experiment; surprise-removal tests belong on authorized disposable media.

Local interruption tests terminate the actual case-write and Unix application-switch processes on disposable data. Repeated recovery and completed-switch replay are checked, including update/rollback and protected case/report/configuration/key bytes. These are filesystem/process tests; physical USB surprise removal and the native Windows switch process remain unvalidated.

![The existing copy-plan screen lists a synthetic destination, protected folders and the version kept for rollback](../../screenshot-h5-portable-copy.png)

Simulated drives and program fixtures, existing public UI and real planning engine; 1440 by 1000. No copy, format or physical drive operation was performed for this image. Displayed capacity/platform sizes come from fixtures and are not measurements or hardware validation.

**Prepare a new drive** is an experimental destructive operation with its own confirmation. Back up first. System disks, evidence sources, changed identities and ambiguous devices must be refused. Selecting a drive is not permission to format it automatically.

## Encryption and recovery

New cases are encrypted after drive encryption has been configured. Existing plain cases stay plain until explicitly encrypted. A sealed case retains readable labels; an open case has plain working files on the drive. **Matter inputs and the matter custody log remain plain.** Report redaction is a separate operation and does not encrypt the case or a copied report.

Save and verify the recovery key somewhere other than the case drive. Do not put a key or passphrase in a report, screenshot, diagnostics attachment or repository. Flash wear levelling can retain old plain cells even after software overwriting. See the [security model](../../../docs/THREAT-MODEL.md).

![An actual synthetic encrypted case remains sealed, with its readable label and recovery guidance](../../screenshot-h5-encrypted-case.png)

The real public engine and pinned age sealed this two-file synthetic case; browser view at 1440 by 900. No passphrase or recovery key is shown. Case labels remain readable, and matter inputs/matter custody are outside case encryption. This image is not native-device or physical USB validation.

## Incidental footprint

The app aims to keep its results, working files and controlled caches on the drive or approved staging location. The operating system may still write logs and WebKit caches; live collection changes volatile state, and optional memory acquisition may load a driver. macOS permissions such as Full Disk Access are requested only for authorized sources that need them; access denials are recorded rather than bypassed. The application does not install missing dependencies on the examined target.

## Bootability is separate

Native portable use does not require booting the computer from this drive. Keep the existing Windows PE/local ADK path separate. The H6 x86-64 UEFI Linux boot option is planned, experimental and off by default; its interface, image, licenses, source protection and real boot tests are not yet approved or implemented. Generic PC boot is not promised for Apple silicon or T2 Macs.

## Diagram 03: Universal USB structure

A shared transport root contains platform entry points, their runtimes and the investigation data; it is not automatically a boot disk.

![A shared transport root contains platform entry points, their runtimes and the investigation data; it is not automatically a boot disk.](../../diagram-03-usb-structure.svg)

[Open the scalable diagram](../../diagram-03-usb-structure.svg). The illustration is a workflow explanation, not an application screenshot or hardware validation.

**How it works.** Extract the complete selected archive rather than copying only an executable. Universal assembly supplies the intended platform entry points and runtime folders; smaller archives contain only their stated set. Investigation data and program files have different preservation requirements during an update. Source permission, execution policy and available space must be checked on the actual destination.

**Availability and limits.** Implemented in unreleased 7.5; the stated software evidence does not establish owner hardware validation. exFAT transport does not establish that every operating system, filesystem or firmware is validated. The experimental H6 UEFI Linux option is not implemented; do not infer it from a portable launcher.

**Follow the implementation:** [universal.py](https://github.com/jmorgan895/traceCORE/blob/main/build/universal.py), [V75-Drive.ps1](https://github.com/jmorgan895/traceCORE/blob/main/app/V75-Drive.ps1), [BUILDING.md](https://github.com/jmorgan895/traceCORE/blob/main/docs/BUILDING.md).

## Diagram 09: Case encryption lifecycle

Case content alternates between an open plaintext working state and sealed age files; recovery material is kept off the case drive.

![Case content alternates between an open plaintext working state and sealed age files; recovery material is kept off the case drive.](../../diagram-09-case-encryption.svg)

[Open the scalable diagram](../../diagram-09-case-encryption.svg). The illustration is a workflow explanation, not an application screenshot or hardware validation.

**How it works.** The existing case encryption workflow creates standard age-encrypted content and supports recovery material that is confirmed during setup. A sealed case is different from an open case: tools that examine it need a plain working copy, and large sealed files may be opened when needed. Changes are sealed again when the case closes. Keep recovery material out of reports, screenshots, repositories and the same transport drive.

**Availability and limits.** Implemented in unreleased 7.5; the stated software evidence does not establish owner hardware validation. This is not whole-drive encryption. Case labels, matter-level inputs and matter custody remain readable; copied reports are not automatically encrypted. Recovery, permissions and removable-drive behavior require their stated validation.

**Follow the implementation:** [V75-CaseCrypt.ps1](https://github.com/jmorgan895/traceCORE/blob/main/app/V75-CaseCrypt.ps1), [casecrypt.ps1](https://github.com/jmorgan895/traceCORE/blob/main/dev/tests/casecrypt.ps1), [caseseal.ps1](https://github.com/jmorgan895/traceCORE/blob/main/dev/tests/caseseal.ps1).

## Diagram 20: USB updates and rollback

Plan and verify program changes while preserving investigation data, then use the switch journal to recover or roll back.

![Plan and verify program changes while preserving investigation data, then use the switch journal to recover or roll back.](../../diagram-20-updates-rollback.svg)

[Open the scalable diagram](../../diagram-20-updates-rollback.svg). The illustration is a workflow explanation, not an application screenshot or hardware validation.

**How it works.** The existing drive workflow first presents the target and program-change plan. Program staging is separate from the protected case/report/configuration areas. The switch journal allows update and rollback recovery; completed switches and cancellation are checked again after waiting for the application to exit. The interruption controls execute disposable Unix switch processes and compare retained bytes rather than treating a successful copy command as the whole validation.

**Availability and limits.** Implemented in unreleased 7.5; the stated software evidence does not establish owner hardware validation. Software/fixture and process-interruption checks are not physical USB surprise-removal or cross-platform drive-round-trip evidence. Fresh preparation/formatting is a separate explicit action; the H6 boot option remains unimplemented.

**Follow the implementation:** [V75-Drive.ps1](https://github.com/jmorgan895/traceCORE/blob/main/app/V75-Drive.ps1), [drivecopy.ps1](https://github.com/jmorgan895/traceCORE/blob/main/dev/tests/drivecopy.ps1), [drivecrash.py](https://github.com/jmorgan895/traceCORE/blob/main/dev/tests/drivecrash.py).
