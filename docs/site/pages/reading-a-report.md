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
