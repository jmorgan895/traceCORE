# Reading a traceCORE report

This page is for the people who receive traceCORE's output: police officers, prosecutors, insurance adjusters and their experts. It explains what a timeline row means and how to check it.

## What traceCORE claims, and what it does not

- Each row **states what one or more records show**, with their source. It does not rate people or draw conclusions.
- Where a person's statement differs from the records, the row says what the record shows and the time it shows; the statement is kept beside it.
- Gaps are printed: logs that were not kept, did not reach back far enough, or could not be read. **An empty result is not proof that nothing happened.**
- The examiner's notes and wording are kept apart from the evidence. The tool's own draft of every edited row is kept in the case.

## A timeline row

| Column | Meaning |
| --- | --- |
| ID | The row number (T01, T02 ...). It never changes once published; rows added later get letters (T03a). |
| Time | When it happened, in the zone printed in the page footer. If the source recorded a different zone, its own time is printed under the row time. |
| Who | Whose activity: the bank, the phone, the computer, a person; with a tag such as Attacker or Fake caller where the case labels say so. |
| Where | The IP address or number, with its label. |
| Records | What the bank, carrier or other outside records show. |
| Computer | What the computer recorded in the same minutes, including what it did **not** record (for example no keyboard input). |
| Account | What a person wrote or said, and how it compares with the records. |
| Source | The source codes (B01, C01, S01 ...) explained under **Sources** on the first page. |

Shaded rows are activity from addresses or numbers labelled attacker or fake, and the computer in the same minutes.

## Following a row back to the original

1. Find the source code in the row and its file in the version's **evidence index** (`...-evidence-index.csv`), with its SHA-256.
2. Check the file's hash (see [Chain of custody and hashes](custody-and-hashes.md)).
3. The case's `records.csv` lists every record with its source code and its place in the original (line, page or record number), the time exactly as the source showed it, that source's time zone, and the moment in UTC.

## Versions and drafts

Every publish is a new version in its own folder; earlier versions are never overwritten. A version marked **Draft** on every page was published before every row was reviewed. The review log (`review-log.csv`) records who changed what, and when.
