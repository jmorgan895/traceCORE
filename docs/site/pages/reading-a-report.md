# Make and read a report

A traceCORE report carries what records show, the examiner's wording, contradictions and unknowns. It does not guarantee admissibility. This guide covers the existing H4 report packs in unreleased 7.5; published case timelines and the older timeline evidence pack remain separate outputs.

## Choose the audience and review defaults

Open a case and choose **Make a report**. Criminal referral, civil/attorney, insurance claim, client summary and examiner audiences have different default sections and redactions. Changing the audience resets those defaults, so review them again.

![Five audience choices with the insurance defaults selected in a synthetic Northwind case](../../screenshot-h5-report-make.png)

The example has two synthetic matter inputs and one hypothesis. Warnings about selected records and unfinished review are part of the result, not an instruction to assume the finding is true.

## Preview before making files

Choose sections and redactions, optionally add your own clearly identified summary, and select **Preview**. Preview does not create a report version. The case keeps its original data; the selected redactions affect this report copy.

![A genuine non-writing preview labelled PREVIEW NO FILES MADE](../../screenshot-h5-report-preview.png)

Review excluded content as carefully as included content. A redacted report can omit original exhibits or the full timeline; the source index and redaction record describe what is present.

## Make and keep each version

Choose **Make report** after review. Each report gets a new version; earlier versions are retained. The illustrated report below is an examiner report with no redactions, so it includes the two exhibits.

![A new examiner report in the case list, verified against 14 listed files](../../screenshot-h5-report-list.png)

## Landscape chronology and source precision

New versions use landscape Letter pages and six columns: ID, time/precision,
record type, address/number, explanation and source. Date chapters and repeated
headings keep long rows readable. Explanations are wrapped and continued rather
than silently shortened. Earlier report versions stay as they were made.

![Actual landscape PDF output from eight source-derived synthetic records and four imported exhibits](../../screenshot-landscape-chronology.png)

This example was produced by the report engine from synthetic bank, phone and
statement CSV files. Its pack passed file, four-exhibit, original-import and
source-case custody-anchor checks. Display IDs are deterministic short forms;
the source column and unchanged chronology CSV keep each full record ID.

Keep the source's precision: seconds where recorded, minutes without invented
seconds, dates without an invented midnight, and approximate call ends for
whole-minute lengths. Statements show their event estimate and written date.
An original estimate and a later correction stay attributed. A contradiction
or examiner note does not become an independently observed event.

Coverage limits precede the chronology. Missing browser, network or remote logs
do not prove that no event occurred. A different network, nearby app input or an
earliest retained visit does not alone establish device identity, a supplied
authentication code or deleted history. These checks are synthetic software
evidence; Windows acquisition, frozen third-party parser behavior and physical
media testing remain separate requirements.

## Check the files and the source-case anchor

Open the report in the source case. Read each check separately:

- Files: every listed file's size and SHA-256, plus missing/extra-file checks.
- Anchor: this manifest fingerprint matches a Report made entry in the case's verified custody log.
- Custody copy: the included log's hash chain is intact, when that log is in the pack.
- Exhibits: bytes match the source index; the index matches original import fingerprints held by the matter when the source case is available.
- Signature: 7.5 report packs are unsigned. A custody entry outside the pack is the anchor; a hash chain inside a replaceable pack is not an independent trust anchor.

![Separate file, custody and exhibit results for an intact report in its source case](../../screenshot-h5-report-verify.png)

## Intact files without an established anchor

When the source case is not open, **Files verified, not anchored** is the correct result for this intact example. The pack's files and included chain can be checked, but the original import fingerprints and external custody anchor are not established from the pack alone.

![An intact synthetic pack checked with the source case closed, showing the unanchored warning](../../screenshot-h5-report-unanchored.png)

## A rebuilt manifest does not hide a changed exhibit

This disposable copy has one deliberately changed exhibit and a replacement manifest whose file hashes match the changed bytes. The independent exhibit-to-source-index comparison still fails. The original synthetic report is preserved.

![A changed exhibit is rejected despite 14 of 14 manifest file hashes matching](../../screenshot-h5-report-tampered.png)

A source index and manifest replaced together require the independent original fingerprints in the source case to detect that replacement. Do not claim a standalone hash check proves authenticity.

## Check without traceCORE

Run the checker shipped in the pack with standard-library Python 3.8 or later:

```
python3 verify-report.py <report-folder>
```

The captured intact example returned `Ok: true`, checked 14 of 14 files and checked two exhibits. The app rejected the changed-copy example with `exhibit-changed`. The standalone checker does not have the source case's external anchor. Use a known trusted copy of the checker for untrusted evidence; do not execute a script from an untrusted pack before establishing that trust.

## Save and share

**Save a copy** writes a verified folder and ZIP into the selected destination; **Show in folder** opens its location. Review the audience, redactions, time zone and included exhibits before sharing. These operations do not sign the report. Keep the original case and custody anchor separately protected. See [custody and hashes](custody-and-hashes.md), the [evidence-pack distinction](evidence-pack.md) and the [captioned tour](demo.md).

## Diagram 18: Professional report generation

Five audience defaults shape a reviewed copy, while originals and earlier report versions remain separate.

![Five audience defaults shape a reviewed copy, while originals and earlier report versions remain separate.](../../diagram-18-report-generation.svg)

[Open the scalable diagram](../../diagram-18-report-generation.svg). The illustration is a workflow explanation, not an application screenshot or hardware validation.

**How it works.** The H4 reporting workflow provides criminal-referral, civil/attorney, insurance-claim, client-summary and examiner configurations. Review the selected sections, redactions and any examiner wording after choosing the audience. Preview does not create a report version. Making the report retains a version and records its manifest fingerprint in the source-case custody history; saving a checked copy is the separate folder/ZIP handover step.

**Availability and limits.** Implemented in unreleased 7.5; the stated software evidence does not establish owner hardware validation. Redacted reports may omit exhibits or the complete timeline. Reports are unsigned, and changing presentation does not change the underlying source evidence or guarantee legal admissibility.

**Follow the implementation:** [V75-Reports.ps1](https://github.com/jmorgan895/traceCORE/blob/main/app/V75-Reports.ps1), [verify_report.py](https://github.com/jmorgan895/traceCORE/blob/main/app/exchange/verify_report.py), [reports.ps1](https://github.com/jmorgan895/traceCORE/blob/main/dev/tests/reports.ps1).


## Match the report to its recipient

| Recipient | Useful emphasis | Boundary to retain |
| --- | --- | --- |
| Law enforcement / criminal referral | Source-backed chronology, exhibits, acquisition scope and explicit unanswered questions | A software finding is not an attribution or admissibility decision. Preserve access to originals and source-case trust records. |
| Civil attorney | Chronology, supporting and opposing records, examiner wording and missing sources | Keep observation, statement and inference distinct. A redacted copy may omit material needed for another review. |
| Insurer | Documented event sequence, payment/loss references, coverage gaps and the basis of a finding | Claimed loss and confirmed record content are different; the tool does not decide policy coverage. |
| Client | A readable summary, chosen redactions, scope and practical limits | A summary is a selected view; it does not replace the retained case or full examiner material. |
| Examiner | Full technical references, source indexes, original fingerprints and verification results | Protect unredacted content and recovery material. Read file integrity and custody anchoring separately. |

Use the actual audience defaults, then review sections and redactions. Do not silently turn a statement, rule hit or exposure result into an established fact.
