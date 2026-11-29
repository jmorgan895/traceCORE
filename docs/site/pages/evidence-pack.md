# Evidence pack for police and insurers

From the [unified timeline](timeline.md), **Export evidence pack** writes one folder with everything someone outside your organisation needs to rely on the case.

## What is in the pack

| File | What it is |
| --- | --- |
| `README.txt` | What the pack is, the case, the period, the time zone and how to check it. |
| `timeline.csv` | Every record in the case timeline, with its source, its original time and zone, and UTC. |
| `key-records.pdf` | The records you pinned or flagged, with your notes, and the custody log summary. |
| `sources-sha256.csv` | Every source file with its SHA-256. |
| `custody.jsonl` | The case custody log, with the result of checking its hash chain. |
| `SHA256SUMS.txt` | The SHA-256 of every file in the pack. |

## Before you send it

- Review the pinned records and your notes: they are what the reader sees first.
- Check that the period and time zone in `README.txt` are the ones the reader expects.
- Send the published case timeline PDF with it if you made one.

The reader can check every file with `sha256sum -c SHA256SUMS.txt` or PowerShell's `Get-FileHash`; see [Chain of custody and hashes](custody-and-hashes.md).
