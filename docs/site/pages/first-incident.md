# Your first incident

This walkthrough uses made-up Northwind evidence. Obtain authority and define the devices, accounts, period and sensitive sources before collecting anything.

## 1. Open the matter and define the question

Create the client, matter and case. Record authority, custodian consent, scope, date range and time zone. Choose the existing investigation profile and review which questions have records, are partial or remain unanswered. A missing log is not proof that nothing happened.

## 2. Collect or import authorized evidence

Use the collector appropriate to the source operating system, or import an existing verified exchange package. Windows-specific tasks retain their platform limits. Prefer scoped acquisition; preserve originals, hashes, source paths, original clock representation and collection limitations. Do not install missing tools or bypass access controls on the target.

Microsoft 365 and exposure examples use offline exports or mock services in tests. Real tenant access, permission and retention limits must be reviewed separately. Provider lookups require the stated case consent and outbound-data review; no report should turn breach exposure or an IP address into an automatic accusation.

## 3. Review the chronology and competing explanations

Build the timeline, check time-zone assumptions and link records to findings. Keep a person's statement separate from machine observations. Mark the records that contradict a finding and retain unknowns. Pin the records relevant to the report rather than exporting an unexplained all-clear.

## 4. Make the audience's report

Choose **Make a report** in the case. Select the audience, review sections and redactions, and use Preview before making files. An examiner report is full and unredacted; redacted copies can omit exhibits and full timeline data. Review before sharing.

![The existing report screen shows audiences, selected sections and redaction controls for synthetic Northwind data](../../screenshot-h5-report-make.png)

See [Make and read a report](reading-a-report.md) for the complete illustrated sequence.

## 5. Verify and hand over a reviewed copy

Open the report's file checks, custody anchor and exhibit/source comparisons in the source case. Save a folder/ZIP copy to the chosen destination and verify that copy. Outside the source case, the independent checker can establish file integrity but cannot establish the external custody anchor or original import fingerprints.

Give the recipient the necessary report, verification instructions and limitations through an authorized channel. Do not send a whole case, encryption keys or unredacted evidence by default. [Custody and hashes](custody-and-hashes.md) explains what each check establishes.

## Current validation limits

The current software tests and native Linux virtual-display check are positive evidence. Real-device collection, a physical USB round trip and the full mixed-matter export/import contract remain H5 work. The report tour is a real-engine synthetic example, not a completed field investigation or a release approval.

## Diagram 02: Investigation lifecycle

An investigation moves from a scoped question to reviewed findings and a checked handover, with unknowns retained throughout.

![An investigation moves from a scoped question to reviewed findings and a checked handover, with unknowns retained throughout.](../../diagram-02-investigation-lifecycle.svg)

[Open the scalable diagram](../../diagram-02-investigation-lifecycle.svg). The illustration is a workflow explanation, not an application screenshot or hardware validation.

**How it works.** Choose the question before choosing tools. Collection and import provide records; they do not settle the question by themselves. Review the source of each proposed relationship, preserve statements as statements and retain records that oppose a finding. A recipient should receive an intentionally selected, verified report copy and the limits needed to interpret it. New evidence can require another review and another retained version.

**Availability and limits.** Implemented in unreleased 7.5; the stated software evidence does not establish owner hardware validation. A missing source is a gap, not proof that an event did not happen. Neither a report nor a passing file check guarantees attribution or admissibility.

**Follow the implementation:** [V75-Investigate.ps1](https://github.com/jmorgan895/traceCORE/blob/main/app/V75-Investigate.ps1), [V74-Timeline.ps1](https://github.com/jmorgan895/traceCORE/blob/main/app/V74-Timeline.ps1), [V75-Reports.ps1](https://github.com/jmorgan895/traceCORE/blob/main/app/V75-Reports.ps1).

## Diagram 13: Synthetic wire fraud example

A made-up Northwind matter illustrates cross-source review without turning a plausible connection into a verdict.

![A made-up Northwind matter illustrates cross-source review without turning a plausible connection into a verdict.](../../diagram-13-wire-fraud-example.svg)

[Open the scalable diagram](../../diagram-13-wire-fraud-example.svg). The illustration is a workflow explanation, not an application screenshot or hardware validation.

**How it works.** The Northwind example combines supplied financial records, original messages/documents and computer/cloud evidence. A common reference or nearby timestamp can motivate further review. The examiner compares the person's account with machine observations, records contradictions and names missing sources instead of inventing them. A report preserves that distinction and the references needed for another examiner to follow the reasoning.

**Availability and limits.** Implemented in unreleased 7.5; the stated software evidence does not establish owner hardware validation. This is synthetic demonstration data, not a real investigation, loss determination or completed cross-platform whole-matter round trip. Source-package import is available; the new whole-matter exchange remains held.

**Follow the implementation:** [wirefraudcase.ps1](https://github.com/jmorgan895/traceCORE/blob/main/dev/tests/wirefraudcase.ps1), [V75-Inputs.ps1](https://github.com/jmorgan895/traceCORE/blob/main/app/V75-Inputs.ps1), [V75-Reports.ps1](https://github.com/jmorgan895/traceCORE/blob/main/app/V75-Reports.ps1).

## Diagram 14: Investigation profiles

A profile connects the question and target to sources and coverage states; it does not certify what the records prove.

![A profile connects the question and target to sources and coverage states; it does not certify what the records prove.](../../diagram-14-investigation-profiles.svg)

[Open the scalable diagram](../../diagram-14-investigation-profiles.svg). The illustration is a workflow explanation, not an application screenshot or hardware validation.

**How it works.** Profiles are data in the definitions pack, mapped to platforms, questions and fixed source checks. The plan distinguishes records already present from sources that could be collected, need permission, belong on another computer or have not been added. Selecting a source is not evidence that it covers the whole incident period. Changing the investigation profile or questions is recorded so the scope of the work remains understandable.

**Availability and limits.** Implemented in unreleased 7.5; the stated software evidence does not establish owner hardware validation. A plan is guidance, not an automatic finding or a guarantee that a device will permit collection. Browser and message sources retain their explicit sensitive-source choices.

**Follow the implementation:** [V75-Investigate.ps1](https://github.com/jmorgan895/traceCORE/blob/main/app/V75-Investigate.ps1), [V75-Definitions.ps1](https://github.com/jmorgan895/traceCORE/blob/main/app/V75-Definitions.ps1).
