# Chain of custody and hashes

traceCORE fingerprints every file it collects or receives with **SHA-256** and records each action in a custody log, so anyone can check that nothing changed after collection.

## What is recorded

- **Custody log** (`custody.jsonl`) in every matter and case folder: one entry per action (case opened, run linked, file imported, record pinned, pack exported ...), with the time in UTC and local time, who, on which computer, the item and the reason. Entries are added, never edited. Each entry carries the hash of the entry before it and its own hash, so a changed or removed entry breaks the chain, and the report says where.
- **Acquisition records** for live response and memory capture: who, when, how, the tool's hash, every file's SHA-256, and whether it changed the computer.
- **Evidence ZIPs** from an incident trace, each with a `.sha256` file, and `evidence-SHA256.csv` listing every file inside. Each file is hashed while it is packed, the ZIP is read back and checked, and only then is the loose copy removed.
- **Imported files** (bank logs, call records, statements, tool output) are copied into the case and fingerprinted; the original is not changed.
- **Published timelines** come with an evidence index: every source file, collected file and case file with its SHA-256.
- **Chain-of-Custody.txt** in every incident trace and offline examination folder.

## Checking a hash yourself

On Windows (PowerShell):

```
Get-FileHash -Algorithm SHA256 "Evidence-01-raw-copies.zip"
```

On macOS or Linux, in the evidence pack folder:

```
sha256sum -c SHA256SUMS.txt
```

Compare the result with the value in the `.sha256` file, the evidence index or `SHA256SUMS.txt`. The same value means the file is bit-for-bit the one traceCORE recorded.

## traceCORE's own files

The app checks every one of its own files against `traceCORE\PACKAGE-SHA256.json` each time it starts and refuses to run if one was changed. Optional tools from their makers are checked against their signature or published SHA-256 when they arrive and before every use.
