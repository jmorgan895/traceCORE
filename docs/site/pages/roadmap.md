# Roadmap and validation status

7.5 is unreleased development work. The earlier 7.4 work was not a separate release; this page does not promise release dates or an artifact that has not been published.

## Implemented and software tested

H4 report screens and exhibit verification are implemented. The latest published checkpoint passed the paired regression/build checks and Windows/macOS encryption CI; its exact revision and results appear below. CI's separate-filesystem recovery skips remain distinct from earlier disposable local APFS checks. These results establish the stated software checks, not owner hardware support.

## H5 in progress

The unsigned per-archive SBOM command and process-interruption controls are implemented. The Linux unknown-zone regression has a deterministic failing control and a package-identity repair. The checkpoint includes measured timeline performance and an updated owner matrix.

The published public checkpoint `143884c98b5c6b187c70503d63fc3201b5532ca2` passed all five build jobs and both Pages jobs; the paired private checkpoint passed all three jobs. That includes 44 regression suites and 33 inventory tests per edition, native Linux virtual-display/universal-assembly checks and Windows/macOS encryption CI. These are software/CI results, not owner-device support. Read the [Actions results](https://github.com/jmorgan895/traceCORE/actions/workflows/build.yml) for the actual revision being evaluated.

The next private preparation checkpoint adds explicit, separately gated prepare/publish workflow controls, candidate-to-numeric Mac version mapping and an optional owner-authenticated final-byte provenance input for unsigned inventories. No workflow is dispatched or deployed by preparing that code. Fresh Windows/Linux validation archives remain incomplete release artifacts. The next private collector checkpoint resolves the exact Linux build's technical dependency/notices inventory: 22 static archives, six SDK startup objects, three Foundation Base64 derivations and 19 notice files. Only matching collector/source/policy/notice bytes are accepted; unreviewed Mac collectors remain refused. This is not legal redistribution clearance or native Linux execution. The approved private unsigned reassembly producer refreshes outer manifests and emits pending-authentication evidence; it does not sign or publish. No real Mac signing/notarization or signed-payload validation is claimed.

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
