# traceCORE exchange packages (7.5)

An exchange package carries collected evidence from one computer to another (for example from a Mac or Linux
collector to a Windows examiner, or a Windows run to a reviewer on a Mac) without losing what is needed to trust it.
Format version 1. Written and checked by `app/exchange/tcx.py` (Python standard library; Windows, macOS, Linux).

## Layout

A folder, optionally zipped as one file (with the folder inside) for transfer. Both are verified the same way.

| Entry | What it holds |
| --- | --- |
| `manifest.json` | Format, package ID, producer; acquisition (collecting OS and computer, examiner, start and end UTC, method, scope, changes made to the target, errors); source (OS and version, device, volume, account); case and evidence IDs; pinned definitions; coverage per definition (collected, partial, absent, disabled, denied, unsupported, failed, skipped by scope, not tested, with why); every file with size, SHA-256, original location, original times and their basis and precision, definition ID and coverage status; limitations |
| `custody.jsonl` | One JSON object per line, hash-chained exactly like traceCORE case folders (each entry carries the hash of the one before). The last entry, "Package sealed", names the SHA-256 of `manifest.json` |
| `files/...` | The collected files as copied, under their package-relative names |
| `manifest.sig` | Optional Ed25519 signature of `manifest.json`. 7.5 does not sign packages; a signature is checked when present |

## What verification checks

`python3 tcx.py verify <folder or zip> --text`

- every listed file is present, the same size and the same SHA-256; nothing unlisted is present
- names are safe on Windows, macOS, Linux and exFAT: no `..`, absolute paths, drive letters, backslashes, colons (data
  streams), reserved device names (CON, NUL, COM1 ...), trailing dots or spaces, control characters, or names that
  differ only by letter case or Unicode form
- no links, junctions or special files; in zips no stored links, encrypted entries, unusual compression or entries
  compressing more than 200 to 1 (zip bombs); size limits for the manifest and the whole package
- the manifest's shape and values, the custody chain, and that its last entry names this manifest
- a signature, when present; weak (small-order) keys are refused, and a valid signature by an unknown key is reported
  as exactly that
- 7.4 evidence packs (`SHA256SUMS.txt` and `custody.jsonl`) with the same command

Verification only reads bytes. It never opens or runs anything in the package. A zip is unpacked only after it
verifies, into a new folder, and checked again there.

## Adding a package to a case

The package is verified, copied into a staging folder in the case, verified again, and only then renamed into the
case's `runs` folder and made read-only. The case custody log records "Package verified" (with the manifest SHA-256)
and "Package imported". Because that entry is outside the package, replacing the package later is detected even
though packages are not signed. A package already in the case, or any package that does not verify, is refused and
nothing is copied. One change at a time per case: a `case.lock` names who holds it; a lock left by an ended session
(or older than 12 hours) is released and logged.

## Limits

A verified package shows the files are unchanged since it was sealed. It does not show who sealed it, that the
collection was complete, or that the times are right. Not a disk image. No trusted timestamp is claimed.
