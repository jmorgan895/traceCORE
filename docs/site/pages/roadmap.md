# Roadmap and validation status

7.5 is unreleased development work. The earlier 7.4 work was not a separate release; this page does not promise release dates or an artifact that has not been published.

## Implemented and software tested

H4 report screens and exhibit verification are implemented. The corrected baseline passed 41 suites in each repository, both app builds, both native Linux virtual-display checks and Windows/macOS encryption CI. Linux/macOS CI skipped separate-drive recovery; an earlier disposable local APFS test exercised those paths. Those results establish the stated software checks, not all hardware support.

## H5 in progress

The unsigned per-archive SBOM command and process-interruption controls are implemented. The Linux unknown-zone regression has a deterministic failing control and a package-identity repair. The checkpoint includes measured timeline performance and an updated owner matrix.

At the 2 December prepublication review, the legacy-fixture correction had passed 44 suites per repository, both application builds and Windows/macOS encryption. Both native-window jobs then failed in the inventory helper's directory-publish metadata lookup. A narrow helper correction has local real-SDK single-file/directory evidence and 33 passing focused tests per edition. Fresh native CI is required. Read the changelog for the bounded evidence and the current revision's [Actions results](https://github.com/jmorgan895/traceCORE/actions/workflows/build.yml) for the latest publication checks. These observations do not establish owner hardware support.

Whole-matter export/import remains unavailable pending format approval; its mixed-platform round trip is not complete. Complete release-archive coverage, license review, candidate metadata and owner hardware evidence remain release gates. New interfaces need approval before implementation.

## Platform validation targets

| Target | Current positive software evidence | Owner hardware status |
| --- | --- | --- |
| Windows x64 | Existing app build; encryption suites in Windows PowerShell 5.1 | Collection, native workflows and physical USB validation pending |
| Apple silicon Mac | macOS encryption CI and local synthetic engine checks | Owner native host, collection and USB validation pending |
| Intel Mac | Cross-built host/launcher | Native execution and owner hardware validation pending |
| Linux x64 | Synthetic collection/import tests and native host under a virtual display | Real distro/device, permissions, source protection and USB validation pending |

Linux arm64 is outside the supported drive set. Exact OS builds and feature results will be listed when validated. Core native collection/analysis or universal USB failures prevent a full-release claim; the release decision remains owner controlled.

## H6 follows H5 review

The optional x86-64 UEFI Linux boot add-on is experimental, off by default and not implemented. It needs an approved image/license/hash, an approved partition/confirmation interface, read-only source protection, Secure Boot compatibility evidence and owner boot tests. It is separate from native portable operation and the existing Windows PE path. Generic PC multiboot is not promised for Apple silicon or T2 Macs.

## Owner release decisions

Hardware lab results, physical USB round trips, signing/notarization, candidate metadata, tags, release publication and package-manager submission are separate approval steps. No signing, release or support claim follows automatically from a green CI run. See [Releases](https://github.com/jmorgan895/traceCORE/releases) for what is actually available and the [changelog](../../../CHANGELOG.md) for changes.

## Documentation after every update

Each approved main-branch update rebuilds these Pages from that revision, includes the latest technician-facing changelog entry, and displays its source revision. Every update review includes documentation impact, relevant screenshots and known limitations. This policy does not grant permission to push or deploy; owner approval remains required for each publication.
