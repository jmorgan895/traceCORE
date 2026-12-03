# Collect within scope. Preserve the source.

Collection starts with authority, source and destination identification, permissions and a recorded question. Windows incident trace, native Unix source packages, read-only Microsoft 365 collection and supplied exports have different prerequisites and coverage.

## What stays with the result

Retain original bytes, source locators, timestamps and precision, manifest fingerprints, acquisition context and reasons for partial or skipped coverage. Keep a protected copy for examination. Review an original artifact behind a normalized event or detection.

Live response changes volatile state and may create operating-system logs or caches. Offline software intent is not validated hardware write blocking. Mac permission denials and Linux mount state remain explicit limits; do not bypass endpoint controls.

Standard Windows offline collection excludes SAM/SECURITY hives and supporting files. Its optional browser-history collection excludes the Web Data autofill database. New runs record the scope in the existing results and custody text; historical runs retain their original record. Read the [offline scope and software-test limits](offline-examination.md#standard-collection-scope) before choosing evidence sources.

Standard live Windows browser acquisition also excludes reusable authentication,
cookie, autofill, key and session stores and their sidecars before copying them.
Ordinary browser history remains eligible. These scope exclusions do not remove
such files from a historical archive or make remaining evidence nonsensitive.

## Read the source-specific guides

- [Windows, Mac and Linux collection](incident-trace.md)
- [Microsoft 365](../../M365.md)
- [Offline examination](offline-examination.md)
- [Source-package imports](import-tools.md)

## Availability

Implemented in unreleased 7.5. Synthetic controls and builds do not establish owner device, tenant, distro or physical USB validation. Optional memory acquisition is a separate chosen action. The static Linux SDK and full optional-tool coverage remain open.

![Illustration: Capture scoped volatile and persistent Windows records, recording what succeeded, changed, failed or was not collected.](../../diagram-04-windows-collection.svg)

[Open the full-size diagram](../../diagram-04-windows-collection.svg). This is a workflow illustration, not a screenshot or hardware test. The linked task guides contain the implementation references.
