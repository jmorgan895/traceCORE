# Evidence packs and report packs

traceCORE has several outputs. Choose the one the recipient needs and explain its limits; exporting is not signing or automatic approval to disclose evidence.

| Output | Purpose | Verification boundary |
| --- | --- | --- |
| Published case timeline | Reviewed, versioned chronology and evidence index | Review and source/hash records; not the same operation as an H4 report |
| Timeline evidence pack | Timeline CSV, selected records, source hashes, custody copy and checksum list | Legacy pack file checks; retain its exact format and stated limitations |
| H4 audience report pack | Criminal, civil, insurance, client or examiner report with selected sections/redactions | Manifest, exhibits/index, and source-case comparisons where the source case is available |
| Exchange package | Original collection run with source metadata, file hashes and provenance | Verified before import into a case; not a whole mixed-matter migration format |

## H4 report contents

The selected sections determine the CSVs and report content. A pack includes `report.pdf`, `manifest.json`, `SHA256SUMS.txt`, `redactions.json` and `verify-report.py`; unredacted source sections can carry exhibits, and custody/timeline content depends on selected sections. Each version is retained. **Save a copy** produces a folder and ZIP at the selected destination.

![A verified, versioned examiner report in its synthetic source case](../../screenshot-h5-report-list.png)

See [Make and read a report](reading-a-report.md) for the full illustrated checks and [custody and hashes](custody-and-hashes.md) for independent trust requirements.

## Before sharing

Review the audience, source scope, time zone, hypotheses, contradictory records, unknowns and redactions. Confirm which original files are included. Share through an authorized channel and keep the source case/custody anchor separately protected. A copied report is not encrypted merely because its source case uses encryption.

A complete mixed-platform matter export/import round trip is being specified and tested during H5. Do not use the current Windows-run exporter as if it preserves an entire matter, Unix provenance, every finding and all review history.
