# Chain of custody and hashes

SHA-256 fingerprints make changed bytes detectable when the recorded value is trusted. A matching hash beside a replaced file does not establish that file's origin. traceCORE keeps original import fingerprints and a custody entry outside each report pack so those checks can be compared separately.

## Four distinct questions

| Check | What it establishes | What it needs |
| --- | --- | --- |
| Pack files match the manifest | Listed sizes/hashes match, with missing and extra entries checked | Pack and a trusted checker |
| Included custody chain is intact | Included entries link correctly | The included log; this alone does not prevent wholesale replacement |
| Report has a source-case anchor | Its manifest fingerprint matches Report made in the case's verified custody log | The source case |
| Exhibits match original imports | Exhibit bytes match the source index and the index matches original fingerprints held by the matter | Source index/exhibits; original comparisons also need the source case |

7.5 report packs carry no signature and no trusted-timestamp or admissibility guarantee. Time in a custody entry is not an independently trusted timestamp.

![An intact synthetic report checked outside its source case has verified files but an unestablished anchor](../../screenshot-h5-report-unanchored.png)

## Check files independently

On Windows, compare a file with a separately trusted SHA-256 value:

```
Get-FileHash -Algorithm SHA256 "report.pdf"
```

On Linux, in a folder with its trusted checksum list:

```
sha256sum -c SHA256SUMS.txt
```

On macOS, the corresponding installed tool is:

```
shasum -a 256 -c SHA256SUMS.txt
```

For an H4 report pack, the shipped standalone Python checker also validates its structure and exhibit/index relationships. Establish trust in a checker before running it from an untrusted package. [Read the complete report example](reading-a-report.md).

## Preserve the independent record

Keep original evidence, original import fingerprints, collection scope and the case custody log protected separately from a report copy. Rebuilding a report's manifest changes its fingerprint and does not recreate the original custody anchor. Reanalysis and reports are versioned; do not overwrite old versions or silently alter timestamps and review history.

Live acquisition records state tools, source, time, permissions, errors and target changes. A log gap is not evidence of absence. Software source protection and hardware write blocking are different claims and require separate validation.

## Diagram 08: Chain of custody

Original fingerprints, case custody and a report manifest answer related but different integrity and provenance questions.

![Original fingerprints, case custody and a report manifest answer related but different integrity and provenance questions.](../../diagram-08-chain-of-custody.svg)

[Open the scalable diagram](../../diagram-08-chain-of-custody.svg). The illustration is a workflow explanation, not an application screenshot or hardware validation.

**How it works.** SHA-256 can reveal a change when its recorded comparison value is trustworthy. The case retains original import fingerprints and a custody event that names a report manifest fingerprint. A report may also contain its own manifest and custody-log copy. Check those internal relationships, then compare them with the protected source-case records where available. Replacing both a file and its adjacent hash does not recreate the original external record.

**Availability and limits.** Implemented in unreleased 7.5; the stated software evidence does not establish owner hardware validation. 7.5 report packs are unsigned. An intact included chain alone is not an independent trust anchor, trusted timestamp, attribution proof or admissibility guarantee. Protect originals and the independent case history separately.

**Follow the implementation:** [V74-Custody.ps1](https://github.com/jmorgan895/traceCORE/blob/main/app/V74-Custody.ps1), [V75-Reports.ps1](https://github.com/jmorgan895/traceCORE/blob/main/app/V75-Reports.ps1), [verify_report.py](https://github.com/jmorgan895/traceCORE/blob/main/app/exchange/verify_report.py).

## Diagram 10: Case recovery and locking

Writer ownership and staged replacement protect the last complete state; recovery and takeover must not erase an active writer.

![Writer ownership and staged replacement protect the last complete state; recovery and takeover must not erase an active writer.](../../diagram-10-recovery-locking.svg)

[Open the scalable diagram](../../diagram-10-recovery-locking.svg). The illustration is a workflow explanation, not an application screenshot or hardware validation.

**How it works.** Case-store controls distinguish writer ownership from the content being written. A candidate is staged before replacement, so a partial write is not treated as a completed state. The interruption tests kill actual child processes at observed write/flush/replace/append boundaries and reopen in a separate process. Repeated recovery is checked along with custody and protected bytes. A stale lock is a reason to review ownership, not to take over a live writer silently.

**Availability and limits.** Implemented in unreleased 7.5; the stated software evidence does not establish owner hardware validation. Process-boundary software tests and an owned disposable filesystem are not a physical power-loss or USB-surprise-removal lab result. Do not equate recoverable files with authenticated evidence.

**Follow the implementation:** [V75-CaseStore.ps1](https://github.com/jmorgan895/traceCORE/blob/main/app/V75-CaseStore.ps1), [casestorecrash.ps1](https://github.com/jmorgan895/traceCORE/blob/main/dev/tests/casestorecrash.ps1), [casestore.ps1](https://github.com/jmorgan895/traceCORE/blob/main/dev/tests/casestore.ps1).

## Diagram 19: Independent verification

Read file integrity, exhibit relationships and the source-case anchor separately; an intact pack outside its case can correctly remain unanchored.

![Read file integrity, exhibit relationships and the source-case anchor separately; an intact pack outside its case can correctly remain unanchored.](../../diagram-19-independent-verification.svg)

[Open the scalable diagram](../../diagram-19-independent-verification.svg). The illustration is a workflow explanation, not an application screenshot or hardware validation.

**How it works.** The checker shipped in an H4 pack uses standard-library Python and can compare the pack's files and exhibit/index relationships. A deliberately changed exhibit can fail even after its file manifest is rebuilt. If the exhibit and index are replaced together, comparison with the original import fingerprints held by the source case is essential. A report's manifest fingerprint can also be checked against the external Report made custody entry when that case is available.

**Availability and limits.** Implemented in unreleased 7.5; the stated software evidence does not establish owner hardware validation. A standalone checker does not possess the source case's external trust records. Files verified, not anchored is a meaningful result, not an all-clear or a digital signature. Do not execute a checker from an untrusted pack until its trust is established.

**Follow the implementation:** [verify_report.py](https://github.com/jmorgan895/traceCORE/blob/main/app/exchange/verify_report.py), [V75-Reports.ps1](https://github.com/jmorgan895/traceCORE/blob/main/app/V75-Reports.ps1), [reports.ps1](https://github.com/jmorgan895/traceCORE/blob/main/dev/tests/reports.ps1).
