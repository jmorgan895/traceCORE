# Portable investigation with checkable reports

traceCORE collects authorized evidence, keeps its source and timing, and helps an examiner review it in a case. The public edition is open source under Apache License 2.0.

**7.5 is unreleased development work.** The Windows application is retained; native macOS and Linux hosts, portable exchange packages, encrypted cases and audience-specific report packs have been implemented. Hardware and physical USB validation remain open. See the [roadmap](roadmap.md) before treating a platform as validated.

![A synthetic Northwind report appears as a versioned, verified item in its case](../../screenshot-h5-report-list.png)

Synthetic Northwind data, public edition, real engine in a browser at 1440 by 900. This image demonstrates the report workflow, not native-device or physical USB validation.

## Visual guides

Twenty illustrated routes explain the platform, acquisition, review and handover. Each has a plain-language explanation, its availability/validation boundary and implementation links. The diagrams describe unreleased 7.5; they do not announce a release or establish owner hardware support.

| Diagram | What it explains |
| --- | --- |
| [01 · Universal platform architecture](index.md#diagram-01-universal-platform-architecture) | Different source systems feed one reviewable evidence model; collection rights and host support remain platform-specific. |
| [02 · Investigation lifecycle](first-incident.md#diagram-02-investigation-lifecycle) | An investigation moves from a scoped question to reviewed findings and a checked handover, with unknowns retained throughout. |
| [03 · Universal USB structure](setup.md#diagram-03-universal-usb-structure) | A shared transport root contains platform entry points, their runtimes and the investigation data; it is not automatically a boot disk. |
| [04 · Windows artifact collection](incident-trace.md#diagram-04-windows-artifact-collection) | Capture scoped volatile and persistent Windows records, recording what succeeded, changed, failed or was not collected. |
| [05 · macOS artifact collection](incident-trace.md#diagram-05-macos-artifact-collection) | The native collector packages authorized Mac artifacts with explicit permission and coverage limits for later verification and import. |
| [06 · Linux artifact collection](incident-trace.md#diagram-06-linux-artifact-collection) | Linux collection distinguishes live commands from offline reads and carries distribution, journal, permission and time-zone context. |
| [07 · Cloud evidence architecture](../../M365.md#diagram-07-cloud-evidence-architecture) | Read-only Microsoft 365 collection and imported cloud exports retain source, scope, timing and permission/retention gaps. |
| [08 · Chain of custody](custody-and-hashes.md#diagram-08-chain-of-custody) | Original fingerprints, case custody and a report manifest answer related but different integrity and provenance questions. |
| [09 · Case encryption lifecycle](setup.md#diagram-09-case-encryption-lifecycle) | Case content alternates between an open plaintext working state and sealed age files; recovery material is kept off the case drive. |
| [10 · Case recovery and locking](custody-and-hashes.md#diagram-10-case-recovery-and-locking) | Writer ownership and staged replacement protect the last complete state; recovery and takeover must not erase an active writer. |
| [11 · Unified timeline](timeline.md#diagram-11-unified-timeline) | Normalize a representation for comparison while preserving original time, source, precision, assumptions and uncertainty. |
| [12 · Fraud correlation](case-timeline.md#diagram-12-fraud-correlation) | Shared indicators suggest reviewable links; the examiner must weigh context, opposition and alternative explanations. |
| [13 · Synthetic wire fraud example](first-incident.md#diagram-13-synthetic-wire-fraud-example) | A made-up Northwind matter illustrates cross-source review without turning a plausible connection into a verdict. |
| [14 · Investigation profiles](first-incident.md#diagram-14-investigation-profiles) | A profile connects the question and target to sources and coverage states; it does not certify what the records prove. |
| [15 · Exposure assessment](compromise-check.md#diagram-15-exposure-assessment) | Offline catalogs and explicitly allowed provider lookups produce dated intelligence to review in context, not proof of an incident. |
| [16 · Offline examination](offline-examination.md#diagram-16-offline-examination) | Identify the source and its protection state before reading; preserve the difference between software intent and verified write blocking. |
| [17 · Evidence exchange](import-tools.md#diagram-17-evidence-exchange) | Current exchange packages preserve a source collection or supported run, not a newly implemented whole-matter export contract. |
| [18 · Professional report generation](reading-a-report.md#diagram-18-professional-report-generation) | Five audience defaults shape a reviewed copy, while originals and earlier report versions remain separate. |
| [19 · Independent verification](custody-and-hashes.md#diagram-19-independent-verification) | Read file integrity, exhibit relationships and the source-case anchor separately; an intact pack outside its case can correctly remain unanchored. |
| [20 · USB updates and rollback](setup.md#diagram-20-usb-updates-and-rollback) | Plan and verify program changes while preserving investigation data, then use the switch journal to recover or roll back. |

## Start here

- [Set up a drive](setup.md): choose an actual published artifact or build from source, check its hash and use the correct launcher.
- [Your first incident](first-incident.md): authority, scope, records, hypotheses, contradictions and gaps.
- [Make and read a report](reading-a-report.md): audiences, redaction, preview, versions and verification.
- [Watch the captioned walkthrough](demo.md): actual report controls and verification results using synthetic evidence.
- [Understand custody and hashes](custody-and-hashes.md): intact files and a source-case anchor answer different questions.

## What 7.5 adds

| Capability | Current boundary |
| --- | --- |
| Portable case and evidence exchange | Windows, macOS and Linux source packages can be verified and imported. A complete mixed-matter export/import round trip is an H5 validation task, not an available new export interface. |
| Native hosts and launchers | Windows x64, Apple silicon Mac, Intel Mac and Linux x64 are validation targets. Native Linux startup is tested under a CI virtual display; owner hardware coverage is pending. Linux arm64 is outside the supported drive set. |
| Encrypted cases | Case files can be sealed with age. Open cases have a plain working copy; matter-level inputs and matter custody remain readable. Keep the recovery key off the case drive. |
| Reports for different audiences | Criminal referral, civil/attorney, insurance, client summary and examiner reports share source-backed data and explicit limits. Packs are unsigned. |
| Independent checks | The checker shipped in a report uses standard-library Python. Original import fingerprints and the external custody anchor need the source case. |
| Platform capabilities | Windows-specific health, usage and offline functions are identified instead of being presented as Unix equivalents. |

## Live collection has a footprint

Portable operation avoids installing the application on the examined computer. Running programs can still change operating-system logs, caches and volatile state. Optional memory capture has additional effects. See [setup and footprint](setup.md) and the [security model](../../../docs/THREAT-MODEL.md). Use appropriate read-only acquisition or write blocking for offline work.

## Most recent update

<!-- latest-change -->

The [changelog](../../../CHANGELOG.md) records each approved update. The source revision in the footer identifies the version used to build these pages.

## Diagram 01: Universal platform architecture

Different source systems feed one reviewable evidence model; collection rights and host support remain platform-specific.

![Different source systems feed one reviewable evidence model; collection rights and host support remain platform-specific.](../../diagram-01-platform-architecture.svg)

[Open the scalable diagram](../../diagram-01-platform-architecture.svg). The illustration is a workflow explanation, not an application screenshot or hardware validation.

**How it works.** The Windows host and native macOS/Linux hosts present the same application workflows, but collectors and operating-system prerequisites differ. Source packages, Windows run outputs, authorized cloud collections and supplied records retain their provenance when read into the case. Normalized records support a shared chronology and examiner review; report audiences select presentation and redactions rather than changing the original evidence.

**Availability and limits.** Implemented in unreleased 7.5; the stated software evidence does not establish owner hardware validation. Native portable operation is separate from bootability. Linux arm64 is outside the 7.5 drive target set. Cross-building a host is not evidence of native execution or a physical USB round trip.

**Follow the implementation:** [BUILDING.md](https://github.com/jmorgan895/traceCORE/blob/main/docs/BUILDING.md), [traceCORE.csproj](https://github.com/jmorgan895/traceCORE/blob/main/src/host-native/traceCORE.csproj), [V72-Cases.ps1](https://github.com/jmorgan895/traceCORE/blob/main/app/V72-Cases.ps1), [V75-Reports.ps1](https://github.com/jmorgan895/traceCORE/blob/main/app/V75-Reports.ps1).
