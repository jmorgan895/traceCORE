# Import tool output

Bring results from other tools into the case: **Hayabusa**, **Chainsaw**, **Plaso** and **KAPE** (Eric Zimmerman's tools).

- Files are recognised by their columns, not their names.
- They are copied into the case read-only and fingerprinted (SHA-256); who ran the tool, and when, is kept in the custody log.
- Rule hits join the [unified timeline](timeline.md) as leads, marked as coming from that tool, for you to confirm against the records.

traceCORE does not run these tools for you; run them as you normally would and import what they write.

## Diagram 17: Evidence exchange

Current exchange packages preserve a source collection or supported run, not a newly implemented whole-matter export contract.

![Current exchange packages preserve a source collection or supported run, not a newly implemented whole-matter export contract.](../../diagram-17-evidence-exchange.svg)

[Open the scalable diagram](../../diagram-17-evidence-exchange.svg). The illustration is a workflow explanation, not an application screenshot or hardware validation.

**How it works.** A verified source package can be staged into a case and checked again before its copy is retained. Readers normalize supported records while preserving their package identity, original references and acquisition limits. Existing run export is a specific contract and must not be described as a complete matter export. Source-package verification and independent report verification are also different operations.

**Availability and limits.** Implemented in unreleased 7.5; the stated software evidence does not establish owner hardware validation. The new whole-matter format and empty-destination import/verify/export commands are not implemented because Proposal 1 is held. Do not imply that cases, findings, contradictions, gaps and custody have completed that round trip.

**Follow the implementation:** [V75-Exchange.ps1](https://github.com/jmorgan895/traceCORE/blob/main/app/V75-Exchange.ps1), [tcx.py](https://github.com/jmorgan895/traceCORE/blob/main/app/exchange/tcx.py), [V75-MacArtifacts.ps1](https://github.com/jmorgan895/traceCORE/blob/main/app/V75-MacArtifacts.ps1).
