# Portable investigation with checkable reports

traceCORE collects authorized evidence, keeps its source and timing, and helps an examiner review it in a case. The public edition is open source under Apache License 2.0.

**7.5 is unreleased development work.** The Windows application is retained; native macOS and Linux hosts, portable exchange packages, encrypted cases and audience-specific report packs have been implemented. Hardware and physical USB validation remain open. See the [roadmap](roadmap.md) before treating a platform as validated.

![A synthetic Northwind report appears as a versioned, verified item in its case](../../screenshot-h5-report-list.png)

Synthetic Northwind data, public edition, real engine in a browser at 1440 by 900. This image demonstrates the report workflow, not native-device or physical USB validation.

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
