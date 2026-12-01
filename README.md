<p align="center"><img src="docs/traceCORE-icon.png" width="128" alt="traceCORE icon"></p>

<h1 align="center">traceCORE</h1>

<p align="center"><b>Portable investigation, source-backed reports and independent evidence checks.</b><br>Open source under Apache License 2.0, by <a href="https://elementalenterprise.com">Elemental Enterprise</a>.</p>

<p align="center"><a href="https://jmorgan895.github.io/traceCORE/">Documentation</a> · <a href="https://jmorgan895.github.io/traceCORE/demo.html">Captioned walkthrough</a> · <a href="https://github.com/jmorgan895/traceCORE/releases">Release status</a> · <a href="https://jmorgan895.github.io/traceCORE/reading-a-report.html">Report guide</a></p>

**7.5 is unreleased development work.** The source version is not a publication or support guarantee. No published releases were listed at the 1 December 2026 documentation audit. Check [Releases](https://github.com/jmorgan895/traceCORE/releases) for what is actually available, or [build from source](docs/BUILDING.md) for local review. The earlier 7.4 work was not a separate release.

traceCORE preserves the source of records, original timing, hashes, scope and limitations so an examiner can review what the evidence supports. Observations, statements, hypotheses and contradictory records remain distinct. A missing log is not proof of absence; reports do not guarantee admissibility.

## What is implemented in 7.5

| Capability | Current boundary |
| --- | --- |
| Audience-specific report packs | Criminal referral, civil/attorney, insurance, client summary and examiner reports; selected sections, redactions, non-writing preview and retained versions. Packs are unsigned. |
| File and exhibit verification | Missing/extra files and manifest hashes, exhibits versus source index, and original import/custody comparisons when the source case is available. |
| Native portable hosts and exchange | Windows host retained; macOS/Linux hosts and collection-package readers implemented. A full mixed-matter round trip remains H5 validation work. |
| Encrypted cases | Sealed case content uses age. Open cases have plain working files; matter inputs and matter custody stay plain. Recovery keys belong off the case drive. |
| Timelines and findings | Review records with original time/zone and UTC, references, hypotheses, contradictions and coverage gaps. |
| Unsigned archive inventories | Offline CycloneDX sidecars describe actual ZIP files, bundled components, fingerprints, notices and provenance. Unresolved packages are refused; this is not release signing or legal clearance. |
| Existing Windows tasks | IT health, computer usage, Windows incident trace and Windows offline/WinPE workflows keep their platform-specific limits. |
| Cloud and exposure evidence | Authorized collection/import and scoped lookups with provenance and permission/retention limits; offline examples do not establish real-tenant validation. |

<table><tr><td><img src="docs/screenshot-h5-report-list.png" alt="Synthetic Northwind examiner report retained as a verified version"></td><td><img src="docs/screenshot-h5-report-verify.png" alt="Separate file, exhibit and source-case custody checks"></td></tr></table>

Screens use audited synthetic Northwind inputs and the real engine in a browser at 1440 by 900. They are report-workflow examples, not native-device collection or physical USB validation. [See intact, unanchored and tampered examples](https://jmorgan895.github.io/traceCORE/reading-a-report.html).

## Validation targets and actual evidence

| Target | Positive software evidence | Owner hardware status |
| --- | --- | --- |
| Windows x64 | App build and encryption suites in Windows PowerShell 5.1 | Native workflows, collection and USB round trip pending |
| Apple silicon Mac | macOS encryption CI and local synthetic engine tests | Native host, collection and USB validation pending |
| Intel Mac | Host and launcher cross-build | Native execution and hardware validation pending |
| Linux x64 | Synthetic collection/import tests and native host under a virtual display | Real distro/device, permissions and USB validation pending |

Linux arm64 is outside the supported drive set. The published baseline passed all eight CI jobs on first attempts. The next local checkpoint adds package-identity and interrupted-write controls plus unsigned archive inventories; see the [changelog](CHANGELOG.md) for its exact tests and limits. Separate-drive encryption recovery is exercised on a disposable APFS filesystem. These results are software evidence, not blanket operating-system or hardware support.

## Prepare, examine and report

1. Obtain an actual published artifact or build the current source for review. Check archive hashes against a separately trusted value and verify any supplied signature.
2. Extract the complete archive to the drive root. Universal builds provide the Windows entry points, `Start traceCORE.app` and `Start-traceCORE-linux.sh`; smaller archives include only their stated platform set.
3. Use the correct launcher with documented permissions/prerequisites. Record access or execution refusals; do not disable endpoint policy, Gatekeeper, quarantine or noexec.
4. Establish authority and scope, collect/import authorized evidence, review records and limits, then make the recipient's report. Verify the saved copy before sharing it through an approved channel.

Use exFAT for cross-platform transport. A 128 GB drive is a minimum recommendation for targeted collection; 256 GB or a portable SSD is preferable. Large images may require separate storage. Ordinary portable operation is separate from the planned experimental H6 boot add-on.

## Footprint, confidentiality and trust

Portable does not mean zero footprint: operating systems can write logs and caches, live collection changes volatile state, and optional memory capture has additional effects. Controlled results and working files stay on the drive or approved staging where practical. Read the [setup/footprint guide](https://jmorgan895.github.io/traceCORE/setup.html) and [threat model](docs/THREAT-MODEL.md).

**Case encryption is not whole-drive encryption.** Labels, matter inputs and matter custody remain readable; an open case has a plain working copy. Copied reports are not automatically encrypted. Keep recovery material off the drive and out of screenshots, logs and repositories.

An intact report is not necessarily anchored or authentic. The independent checker can check files and exhibit/index relationships; original fingerprints and the external custody anchor need the source case. Establish trust in a checker before executing it from an untrusted pack. [Custody and hashes](https://jmorgan895.github.io/traceCORE/custody-and-hashes.html) explains the distinction.

## Build and documentation updates

```
python3 build/build.py
```

See [BUILDING.md](docs/BUILDING.md) for prerequisites, universal assembly, pinned tools and current limitations. Optional third-party tools retain their own licences; component inventories and redistribution review are H5 work. Do not assume a tool is bundled unless it appears in the actual package inventory.

Every approved main update rebuilds Pages from that revision, includes the latest technician-facing changelog entry and records the source revision. Documentation and relevant visual checks are part of every update review. A push, deployment, new interface, candidate metadata, signing, tag or release still requires its applicable owner approval.

See [the roadmap](https://jmorgan895.github.io/traceCORE/roadmap.html), [the changelog](CHANGELOG.md), and [security reporting](SECURITY.md). Do not attach case/client data or secrets to an issue. Package-manager submission remains a separate signed-release decision.

## Need more than a free tool?

traceCORE is the free part of what **Elemental Enterprise** does. We are a technology and integrated security firm:
IT infrastructure, cybersecurity, investigations and software for businesses.

- **Incident response and investigations** - when you need someone to run the case, not just the tool.
- **Managed IT and security** for small and mid-sized businesses.
- **Our business apps** - see [elementalenterprise.com](https://elementalenterprise.com).

**[Contact Elemental Enterprise →](https://elementalenterprise.com)**

## Licence

Copyright 2026 Elemental Enterprise. Licensed under the [Apache License 2.0](LICENSE).
"traceCORE", "Elemental Enterprise" and the Tc logo are trademarks of Elemental Enterprise; see
[TRADEMARKS.md](TRADEMARKS.md). Third-party programs keep their own licences ([NOTICE](NOTICE)).

traceCORE is provided as is, without warranty. It helps you collect and organise facts; it does not replace a
qualified examiner, and its findings should be checked before anyone relies on them.
