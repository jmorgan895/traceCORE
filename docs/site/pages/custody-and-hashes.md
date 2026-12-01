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
