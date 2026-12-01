# FAQ

## Is 7.5 released?

No release approval is implied by the 7.5 version in source. Check [Releases](https://github.com/jmorgan895/traceCORE/releases) for actual artifacts and the [roadmap](roadmap.md) for current validation limits.

## Which platforms are supported?

Windows x64, Apple silicon Mac, Intel Mac and Linux x64 are the validation targets. Test evidence and owner hardware results are recorded separately. Linux arm64 is outside the supported drive set. [Setup](setup.md) explains launchers and prerequisites; a cross-build does not establish native hardware support.

## Does portable mean no footprint?

No. The application is not installed on the examined computer, but running it can change OS logs, caches and volatile state. Controlled working files are kept on the drive or approved staging where practical; operating-system side effects remain. Optional memory acquisition has additional effects. Do not disable security policy to make the app run.

## Does case encryption encrypt the whole drive?

No. Sealed case content is encrypted; labels remain readable, an open case has plain working files, and matter inputs and the matter custody log remain plain. Copied reports are not automatically encrypted. Keep recovery material off the case drive and out of screenshots/logs/repositories.

## Does verified mean authentic or admissible?

Read each check. File integrity, included hash chains, original import fingerprints and the external source-case custody anchor answer different questions. 7.5 reports are unsigned and do not claim admissibility. A qualified examiner must review the evidence and limitations. See [custody and hashes](custody-and-hashes.md).

## Can I verify without traceCORE?

Yes, H4 report packs include a standard-library Python checker. Establish trust in that checker before executing code from an untrusted pack. It can check files and exhibits/index relationships without Windows-only dependencies; it cannot establish the source case's external anchor on its own.

## Does it decrypt passwords or automatically query providers?

Password/token extraction is outside scope. External account/provider lookups require the stated authorization, scope and outbound-data review. Offline imports remain useful without provider keys. Never attach secrets or case/client data to a bug report.

## How should I handle a blocked launcher?

Record the refusal and consult the authorized administrator. Use only a permitted launcher or explicitly approved verified staging. Do not disable Gatekeeper, quarantine, noexec or endpoint protection.

## How do I report a bug?

Use [GitHub issues](https://github.com/jmorgan895/traceCORE/issues) with a minimal synthetic reproduction. Inspect diagnostics before sharing and exclude case/client data, keys and tokens. Security reporting instructions are in [SECURITY.md](../../../SECURITY.md).
