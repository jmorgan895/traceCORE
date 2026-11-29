# FAQ

## Does traceCORE install anything on the computer?

No. It runs from the drive, and its results, temporary files and logs are written to the drive. The one exception is optional memory capture, which loads a signed driver for the capture and removes it after; it is off unless you choose it, and every record says so.

## Does it change the evidence?

It reads. Locked system files are read straight from NTFS with traceCORE's own reader, and tools run on copies. Files you give it are copied into the case and fingerprinted; the originals are not touched. Your notes and wording are kept apart from the records.

## Does it decrypt passwords or tokens?

No. Password stores and authenticator token files are hashed and listed, never opened. BitLocker keys typed for an offline examination go to Windows and are dropped; they are never saved or logged.

## Does it send data anywhere?

Not by itself. Online checks (for example in Email check) are offered when there is internet and run only when you choose them. Microsoft 365 collection signs in only when you start it, with a code the client's admin approves; tokens are kept in memory only.

## Can a court rely on it?

traceCORE is built so that its output can be checked: every record has its source, the original files are hashed, actions are in a hash-chained custody log, and gaps are stated. Whether evidence is admitted is for the court. traceCORE does not replace a qualified examiner, and its findings should be checked before anyone relies on them.

## Why is Windows blocking traceCORE.exe?

Some Defender rules block unsigned programs started from a USB drive. Use **Start traceCORE.cmd**, which opens the same app through Windows PowerShell. Code-signed releases are planned.

## What does it cost?

Nothing. traceCORE is free and open source under the Apache License 2.0. [Elemental Enterprise](https://elementalenterprise.com) offers incident response and managed IT for organisations that want someone to run the case.

## Where do I report a bug?

On [GitHub issues](https://github.com/jmorgan895/traceCORE/issues). Attach the diagnostics ZIP (Diagnostics > Save diagnostics: logs only) and **never attach case or client data**. Security problems: see [SECURITY.md](../../../SECURITY.md).
