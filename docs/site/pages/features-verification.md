# Read each verification result separately.

A passing file check answers whether the current pack matches its manifest. Exhibit relationships and comparison with a protected source-case custody record answer different questions. An intact standalone pack can correctly remain unanchored.

## Establish trust before running a checker

Use a known trusted checker. A copied verification script inside an untrusted pack does not authenticate itself. Compare member paths, sizes and hashes; review exhibit bytes and source indexes; then use original import fingerprints and the source-case report custody entry where available.

A hash is useful when the comparison value is trusted. Replacing both a file and its adjacent hash does not reproduce an independently protected original record. An intact included chain alone is not an external trust anchor or trusted timestamp.

## Follow the checks

- [Integrity, custody and anchoring](custody-and-hashes.md)
- [Reading the report verification states](reading-a-report.md)
- [Preserved source-package exchange](import-tools.md)

## Availability

Implemented in unreleased 7.5. Reports and per-archive SBOMs remain unsigned. None of these checks automatically establishes authorship, attribution, admissibility or redistribution clearance. Signing, tags and release decisions remain separate owner actions.

![Illustration: Read file integrity, exhibit relationships and the source-case anchor separately; an intact pack outside its case can correctly remain unanchored.](../../diagram-19-independent-verification.svg)

[Open the full-size diagram](../../diagram-19-independent-verification.svg). This is a workflow illustration, not a screenshot or hardware test. The linked task guides contain the implementation references.
