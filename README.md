<p align="center"><img src="docs/traceCORE-icon.png" width="112" alt="traceCORE icon"></p>

<h1 align="center">traceCORE</h1>

<p align="center"><b>From preserved records to reviewed findings.</b><br>Portable investigation, source-backed reporting and independent checks.<br>Free and open source under Apache License 2.0, by Elemental Enterprise.</p>

<p align="center"><a href="https://jmorgan895.github.io/traceCORE/">Documentation</a> · <a href="https://jmorgan895.github.io/traceCORE/first-incident.html">Synthetic investigation</a> · <a href="https://jmorgan895.github.io/traceCORE/demo.html">Captioned report tour</a> · <a href="https://github.com/jmorgan895/traceCORE/releases">Release status</a></p>

**7.5 is unreleased development work.** A source version or green CI run is not a published release, legal clearance or a hardware-support guarantee. Check [Releases](https://github.com/jmorgan895/traceCORE/releases) for actual artifacts, or [build from source](docs/BUILDING.md) for local review. Signing, tags and releases remain separate owner decisions.

traceCORE brings authorized computer, cloud and supplied records into a source-traceable chronology. Review possible relationships, retain contradictory evidence and missing coverage, then create the report the recipient needs. Observations, statements and examiner hypotheses remain distinct.

## Understand the platform

<a href="docs/diagram-01-platform-architecture.svg"><img src="docs/preview-01-platform.svg" width="760" alt="Compact platform overview: scoped sources, verification and preservation, case review, and a checked report. Click to expand the complete diagram."></a>

[Expand the full architecture diagram](docs/diagram-01-platform-architecture.svg).

This is an explanatory diagram of the implemented development architecture. Native portability and experimental boot media are separate; field collection and physical USB validation remain open.

## Follow an investigation

<a href="docs/diagram-02-investigation-lifecycle.svg"><img src="docs/preview-02-workflow.svg" width="760" alt="Compact investigation overview: scope, preserve, review, report and verify. Click to expand the complete diagram."></a>

[Expand the full investigation diagram](docs/diagram-02-investigation-lifecycle.svg).

[Read the synthetic Northwind walkthrough](https://jmorgan895.github.io/traceCORE/first-incident.html). A shared IP, account, timestamp or payment reference is a lead to review, not automatic attribution. A missing log is not proof that nothing happened.

## Twenty visual guides

The complete technical illustration library is below. Every guide explains the flow, what is available, what is untested or held, and where the implementation lives. Static SVGs render directly on GitHub and Pages without an external diagram service.

<details>
<summary>Explore all twenty visual guides</summary>

| Diagram | What it explains |
| --- | --- |
| [01 · Universal platform architecture](https://jmorgan895.github.io/traceCORE/architecture.html#diagram-01-universal-platform-architecture) | Different source systems feed one reviewable evidence model; collection rights and host support remain platform-specific. |
| [02 · Investigation lifecycle](https://jmorgan895.github.io/traceCORE/first-incident.html#diagram-02-investigation-lifecycle) | An investigation moves from a scoped question to reviewed findings and a checked handover, with unknowns retained throughout. |
| [03 · Universal USB structure](https://jmorgan895.github.io/traceCORE/setup.html#diagram-03-universal-usb-structure) | A shared transport root contains platform entry points, their runtimes and the investigation data; it is not automatically a boot disk. |
| [04 · Windows artifact collection](https://jmorgan895.github.io/traceCORE/incident-trace.html#diagram-04-windows-artifact-collection) | Capture scoped volatile and persistent Windows records, recording what succeeded, changed, failed or was not collected. |
| [05 · macOS artifact collection](https://jmorgan895.github.io/traceCORE/incident-trace.html#diagram-05-macos-artifact-collection) | The native collector packages authorized Mac artifacts with explicit permission and coverage limits for later verification and import. |
| [06 · Linux artifact collection](https://jmorgan895.github.io/traceCORE/incident-trace.html#diagram-06-linux-artifact-collection) | Linux collection distinguishes live commands from offline reads and carries distribution, journal, permission and time-zone context. |
| [07 · Cloud evidence architecture](https://jmorgan895.github.io/traceCORE/m365.html#diagram-07-cloud-evidence-architecture) | Read-only Microsoft 365 collection and imported cloud exports retain source, scope, timing and permission/retention gaps. |
| [08 · Chain of custody](https://jmorgan895.github.io/traceCORE/custody-and-hashes.html#diagram-08-chain-of-custody) | Original fingerprints, case custody and a report manifest answer related but different integrity and provenance questions. |
| [09 · Case encryption lifecycle](https://jmorgan895.github.io/traceCORE/setup.html#diagram-09-case-encryption-lifecycle) | Case content alternates between an open plaintext working state and sealed age files; recovery material is kept off the case drive. |
| [10 · Case recovery and locking](https://jmorgan895.github.io/traceCORE/custody-and-hashes.html#diagram-10-case-recovery-and-locking) | Writer ownership and staged replacement protect the last complete state; recovery and takeover must not erase an active writer. |
| [11 · Unified timeline](https://jmorgan895.github.io/traceCORE/timeline.html#diagram-11-unified-timeline) | Normalize a representation for comparison while preserving original time, source, precision, assumptions and uncertainty. |
| [12 · Fraud correlation](https://jmorgan895.github.io/traceCORE/case-timeline.html#diagram-12-fraud-correlation) | Shared indicators suggest reviewable links; the examiner must weigh context, opposition and alternative explanations. |
| [13 · Synthetic wire fraud example](https://jmorgan895.github.io/traceCORE/first-incident.html#diagram-13-synthetic-wire-fraud-example) | A made-up Northwind matter illustrates cross-source review without turning a plausible connection into a verdict. |
| [14 · Investigation profiles](https://jmorgan895.github.io/traceCORE/first-incident.html#diagram-14-investigation-profiles) | A profile connects the question and target to sources and coverage states; it does not certify what the records prove. |
| [15 · Exposure assessment](https://jmorgan895.github.io/traceCORE/compromise-check.html#diagram-15-exposure-assessment) | Offline catalogs and explicitly allowed provider lookups produce dated intelligence to review in context, not proof of an incident. |
| [16 · Offline examination](https://jmorgan895.github.io/traceCORE/offline-examination.html#diagram-16-offline-examination) | Identify the source and its protection state before reading; preserve the difference between software intent and verified write blocking. |
| [17 · Evidence exchange](https://jmorgan895.github.io/traceCORE/import-tools.html#diagram-17-evidence-exchange) | Current exchange packages preserve a source collection or supported run, not a newly implemented whole-matter export contract. |
| [18 · Professional report generation](https://jmorgan895.github.io/traceCORE/reading-a-report.html#diagram-18-professional-report-generation) | Five audience defaults shape a reviewed copy, while originals and earlier report versions remain separate. |
| [19 · Independent verification](https://jmorgan895.github.io/traceCORE/custody-and-hashes.html#diagram-19-independent-verification) | Read file integrity, exhibit relationships and the source-case anchor separately; an intact pack outside its case can correctly remain unanchored. |
| [20 · USB updates and rollback](https://jmorgan895.github.io/traceCORE/setup.html#diagram-20-usb-updates-and-rollback) | Plan and verify program changes while preserving investigation data, then use the switch journal to recover or roll back. |

</details>

<details>
<summary>Implementation and platform validation details</summary>

## What is implemented, and what is validated

| Capability | Implemented in unreleased 7.5 | Validation / availability boundary |
| --- | --- | --- |
| Portable hosts and source packages | Windows entry points, native macOS/Linux hosts, verified package readers | Windows x64, Apple silicon Mac, Intel Mac and Linux x64 are validation targets; Linux arm64 is outside the drive set. |
| Encrypted cases | age sealing/unlocking, recovery material, protected case working state | Open working files, labels and matter-level data have the documented readable boundaries. This is not whole-drive encryption. |
| Timeline and investigation | Source locators, original time/UTC/precision, profiles, links, findings, contradictions and gaps | Source availability and permissions vary. Correlation/exposure are leads requiring review. |
| Five report audiences | Criminal referral, civil/attorney, insurance, client summary and examiner; preview, redaction and retained versions | Reports are unsigned. File integrity, exhibit/source checks and the external custody anchor answer different questions. |
| Unsigned archive inventories | Offline CycloneDX inventories of actual ZIP members, components, hashes, notices and provenance | Unresolved components are refused; inventories do not clear redistribution obligations or sign a release. |
| Existing platform-specific tasks | Windows health/usage/offline/WinPE paths and scoped native Unix collection | These are not interchangeable platform implementations. Optional tools and source permissions must be documented. |
| Whole-matter exchange | Existing source packages and supported run exports remain available | The new whole-matter format/export/verify/import proposal is held; that round trip is not implemented. |
| Boot media | Existing Windows PE path has separate local prerequisites | Experimental H6 UEFI Linux boot media remains proposal-only and unimplemented. |

## Software evidence and owner hardware

| Target | Positive software evidence | Owner hardware / field status |
| --- | --- | --- |
| Windows x64 | App build and Windows PowerShell 5.1 encryption/recovery checks in CI | Native collection/workflows and physical USB round trips remain pending. |
| Apple silicon Mac | macOS encryption CI, cross-built host and local synthetic engine controls | Owner native host, collection/permissions and USB validation remain pending. |
| Intel Mac | Host and launcher cross-build | Native execution and owner hardware validation remain pending. |
| Linux x64 | Synthetic collection/import tests, actual native window under a CI virtual display | Real distro/device/permissions, source protection and physical USB validation remain pending. |

The 2 December native inventory correction passed [all five public code jobs](https://github.com/jmorgan895/traceCORE/actions/runs/46916137882), including 44 suites, 33 inventory tests, native assembly/window verification and Windows/macOS encryption. The [Pages workflow](https://github.com/jmorgan895/traceCORE/actions/runs/46916137795) also passed. These are dated software results. Linux/macOS CI skip separate-drive recovery where no second filesystem exists; earlier local APFS evidence is separate. Static musl collector builds and owner lab cells remain unvalidated as stated in the [roadmap](https://jmorgan895.github.io/traceCORE/roadmap.html).

</details>

## Reports that show their working

<table><tr><td><img src="docs/screenshot-h5-report-list.png" alt="Synthetic Northwind examiner report retained as a versioned item"></td><td><img src="docs/screenshot-h5-report-verify.png" alt="Separate file, custody and exhibit comparisons for the synthetic report"></td></tr></table>

These are audited synthetic Northwind inputs, public edition, real engine in a browser at 1440 by 900. They demonstrate the report workflow, not native-device collection or physical USB validation. [Read the intact, unanchored and tampered examples](https://jmorgan895.github.io/traceCORE/reading-a-report.html), or [watch the captioned tour and read its transcript](https://jmorgan895.github.io/traceCORE/demo.html).

## Prepare, preserve and hand over

1. Obtain an actual published artifact or build current source for review; compare its fingerprint with a separately trusted value.
2. Extract the complete archive and use the correct platform launcher. Read the [setup and footprint guide](https://jmorgan895.github.io/traceCORE/setup.html); do not bypass endpoint policy, Gatekeeper, quarantine or noexec.
3. Establish authority and scope. Preserve original bytes, timing, acquisition limits and independent trust records while reviewing the case.
4. Select the recipient's report, review redactions and included exhibits, preview, create a version, and verify the saved copy before an authorized handover.

**Portable does not mean zero footprint.** Operating systems can write logs/caches and live collection changes volatile state. Software source protection and hardware write blocking are different claims. Read the [threat model](docs/THREAT-MODEL.md).

**Case encryption does not encrypt the whole drive.** Open cases have plain working content; labels, matter inputs and matter custody remain readable. Copied reports are not automatically encrypted. Keep recovery keys off the case drive and out of reports, logs, screenshots and repositories.

**An intact pack is not necessarily anchored or authentic.** Establish trust in a checker before executing it from an untrusted pack. Original import fingerprints and the external custody anchor need the source case. [Custody and hashes](https://jmorgan895.github.io/traceCORE/custody-and-hashes.html) explains the separate checks.

## Build and update policy

```
python3 build/build.py
```

See [BUILDING.md](docs/BUILDING.md) for prerequisites, pins and limitations. Optional components keep their own licenses and must appear in the actual inventory before they are described as bundled.

Every approved main update rebuilds Pages from that revision, records the source revision and carries the latest technician-facing changelog summary. Documentation and relevant visual checks are part of each review. New interfaces, candidate metadata, pushes/deployment, signing, tags and releases retain their applicable owner approvals.

See [CHANGELOG.md](CHANGELOG.md), [the roadmap](https://jmorgan895.github.io/traceCORE/roadmap.html), [security reporting](SECURITY.md), and [the diagram provenance](docs/visual-diagrams.json). Do not put real case/client data or credentials in issues. Package-manager submission is a separate release decision.

## Need more than a free tool?

traceCORE is the free part of what **Elemental Enterprise** does. We are a technology and integrated security firm:
IT infrastructure, cybersecurity, investigations and software for businesses.

- **Incident response and investigations** - when you need someone to run the case, not just the tool.
- **Managed IT and security** for small and mid-sized businesses.
- **Our business apps** - see [elementalenterprise.com](https://elementalenterprise.com).

**[Contact Elemental Enterprise →](https://elementalenterprise.com)**

## License

Copyright 2026 Elemental Enterprise. Licensed under the [Apache License 2.0](LICENSE).
"traceCORE", "Elemental Enterprise" and the Tc logo are trademarks of Elemental Enterprise; see
[TRADEMARKS.md](TRADEMARKS.md). Third-party programs keep their own licenses ([NOTICE](NOTICE)).

traceCORE is provided as is, without warranty. It helps you collect and organize facts; it does not replace a
qualified examiner, and its findings should be checked before anyone relies on them.
