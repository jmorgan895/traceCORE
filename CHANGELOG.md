# Changelog

## Unreleased (7.4 and 7.5 work)

Nothing after 7.3.0 has been released. The 7.4 work below was never published as a release; it ships in the first
release, which will be 7.5.0. The edition files now say 7.5.0; the release candidate is still the gate for publishing it.

### Incident reliability and landscape reports (private checkpoint)

What's new for the technician
- New report versions use landscape pages with six columns, date groups, full source references, long-row continuation and attributed statements/corrections. Existing audiences and CSV columns stay unchanged.
- Requested packing/custody failures no longer return a successful run. Readable report paths survive packing. Incident dates use the exact selected interval; broader context stays labeled.

What changed in the code
- Correct 64-bit byte arithmetic; retain diagnostics and final ZIP hash checks. Deduplicate packing inputs and reject redirected/outside-root evidence. Qualify remote-client file candidates without turning a filename into a confirmed installation.
- Exclude reusable live browser authentication/autofill/session stores and sidecars while retaining ordinary history. Keep empty, malformed, timeout, partial and completed parser states distinct; bound recovery paths and preserve duplicate versions.
- Qualify missing-evidence and app/network associations; do not infer a supplied code, deleted history or tampering from those observations alone. Separate mutable configuration from immutable program fingerprints.

Tests
- Add synthetic packaging/status/path/scope/detection/attribution, source-time and real-engine report regressions. Retain encryption/recovery checks with existing pinned age binaries and a disposable second filesystem. Match public documentation and synthetic report screenshots locally.
- The owner checkpoint records exact final suite results, failed attempts, ASCII/parse checks and intentionally unrun suites. A passing simulated test is not a native hardware result.

Not verified yet
- Frozen Windows SQLite export/carving, long paths, device retention and physical media need native validation. UTF-8 launcher checks do not establish repair of the existing frozen exporter or malformed B-tree handling.
- The 28 owner hardware/USB cells, full platform packages, release acceptance and redistribution clearance remain open. Four Mac-building collector suites are withheld under the no-signing restriction. Proposal 1 stays held; H6 is proposal-only. No drive rebuild, live collection, push, deployment, signing, tag or release is included.

### Strict no-sign CI publication amendment

What's new for the technician
- Ordinary CI compiles Windows/Linux encryption tools and Linux native hosts only. Mac age, native host and launcher compilation are withheld to avoid creating compiler signatures.

What changed in the code
- Use the existing age platform list, TC_RIDS and universal --platforms options. Preserve workflow/job identifiers, tests and hash pins. No new application command, workflow input or artifact-reuse interface.
- Keep the public age-macos job explicitly skipped and record the coverage limit in CI summaries. Check that the assembled validation drive has no Mac launcher/platform folders.

Tests
- Retain the offline checkpoint's 41 local suites per edition, encryption/recovery and browser evidence. Verify the amendment with workflow parsing, unsafe-baseline rejection, negative controls, existing builder tests and a Linux-only synthetic assembly that refuses any Mac-launcher invocation.
- Expected fresh CI: three active private jobs; four active public code jobs plus the explicitly skipped Mac encryption job; Pages build/deploy. A skipped Mac job is not a pass.

Not verified yet
- Fresh Mac CI coverage needs a separately approved exact-byte reuse or signing policy; no new reuse interface is implemented. Owner hardware/USB, complete release packages and release acceptance remain open. Proposal 1 stays held and H6 stays proposal-only. No signing, tags or releases.

### Offline collection scope and software functionality (private checkpoint)

What's new for the technician
- Standard Windows offline evidence copies omit SAM/SECURITY hives and their supporting files. Browser-history collection omits the Web Data autofill database. Ordinary registry evidence, Security.evtx and browser History remain available.
- New runs explain the exclusions in existing result rows, the run log and chain-of-custody text. Historical runs retain their original records.

What changed in the code
- Narrow source selection and refuse excluded paths before opening or hashing them, including backups, case variants, dot segments and supporting files. No new option, bridge command, request field or restricted-acquisition opt-in.
- Add 23 synthetic offline-scope regression checks, including actual copies and independent source/manifest hashes. Reuse the existing report, import, timeline, findings, encryption and recovery suites.

Tests
- 41 permitted suites pass per edition, including 54 archive-inventory unit tests within that suite count. Encryption (22 checks) and sealing/recovery (43 checks) use existing pinned age binaries and a disposable second filesystem.
- Real-engine report browser checks pass in both editions; the offline result model renders with its scope row at two desktop widths. Both editions pass ASCII/parse checks across 152 PowerShell files and reproduce the generated UI byte for byte. Local documentation checks are retained with the owner checkpoint.

Not verified yet
- Four collector suites per edition that invoke Mac compilation remain unrun under the no-signing restriction. Synthetic software checks do not close the 28 owner hardware/USB acceptance cells, real Windows/BitLocker/WinPE acquisition, native Mac execution or actual tenant/export diversity.
- Complete release packages, redistribution/owner legal clearance, signing/notarization and candidate acceptance remain open. Proposal 1 is held; H6 is proposal-only. No push, fresh CI, signing, tag, release or deployment is included.

### Linux collector notices and unsigned reassembly (private checkpoint)

What's new for the technician
- Linux validation packages can carry the exact reviewed collector, its dependency inventory and 19 notice files. These are unsigned engineering packages, not released downloads.

What changed in the code
- Pin the actual Linux collector and its four source files; record 22 linked static archives, six SDK startup objects and three incorporated Base64 implementations. Require matching dependency metadata and unchanged notice bytes. Unreviewed Mac collectors still fail closed.
- Require a reviewed collector policy for complete release preparation; a synthetic stand-in cannot satisfy that gate.
- Add the owner-approved private unsigned reassembly command. It preserves the original archive and staged inputs, regenerates permitted outer manifests, compares executable code separately from supported signature storage and emits an unsigned evidence payload. It does not sign or establish platform trust.

Tests and limitations
- The owner checkpoint retains focused tests, isolated regression checks, schema/member-hash verification, refusal controls and exact paired patches. No fresh CI is claimed for unpushed work.
- Technical notices coverage is not legal release clearance. Independent SDK reproduction, native Linux collector execution, complete Mac packages, actual signing/notarization, owner hardware/USB checks, optional-tool review and release acceptance remain open. Four local SwiftPM suites remain unrun under the no-signing restriction. Proposal 1 stays held; H6 stays proposal-only. No publication or deployment.

### Release package and tooling preparation (private checkpoint)

What's new for the technician
- Keep validation builds separate from released downloads and refuse compiled collectors whose embedded dependency/notices coverage has not been reviewed.

What changed in the code
- Bind collector identity/hash/license evidence; add approved numeric Mac version mapping and owner-authenticated final-byte inventory input with conservative code-change refusals.
- Prepare private workflow controls for exact source/artifact hashes, explicit prepare/publish operations, candidate status and complete accepted assets. Preserve stable-only package-manager generation and actual Windows archive names.
- Isolate the synthetic custody proof document to its own temporary case root.

Tests
- Retain package, targeted/regression, schema/hash and ASCII evidence in the owner checkpoint; no signing or workflow dispatch is used for development verification.

Not verified yet
- Full collector/toolkit notices and redistribution, complete Mac packages, real signed finalization, owner hardware/USB tests and release acceptance remain open. Proposal 1 is held; H6 is proposal-only. No publication, tag or deployment.

### 7.5 diagram presentation correction

What's new for the technician
- The README uses compact landscape overviews linked to the full architecture and investigation diagrams. The full twenty-guide library and detailed validation tables remain available in expandable sections.
- Documentation pages show bounded diagram previews. Click or press Enter to read the full vector in an accessible viewer; Escape or Close diagram returns to the preview. Full SVG links work without scripting.

What changed in the code
- Add two small overview SVGs, shared preview/viewer styling and a documentation-only enlargement script. Preserve all twenty full illustrations, explanations, source references and American-English wording. No application, version, exchange or boot changes.

Validation and status
- Local review measures desktop/mobile preview limits, full-size expansion, keyboard focus/close behavior, no-script links, all existing pages/media and exact paired patches. Consult the checkpoint for measured results and the revision's Actions after publication.
- This is a separate private correction pending owner publication approval. Proposal 1 remains held, H6 remains proposal-only, and no signing, tag or release is included.

### 7.5 public explanation library: twenty diagrams

What's new for the technician
- Twenty scalable visual guides now explain architecture, collection, custody, encryption, timelines, synthetic fraud review, reports, independent verification and drive updates. Each includes plain-language explanations, limitations and implementation links.
- The README and existing documentation overview index all twenty guides. Existing screenshots, captioned report tour and transcript remain available; report guidance addresses law enforcement, attorneys, insurers, clients and examiners.

What changed in the code
- Add self-hosted static SVG illustrations and a source-hashed provenance registry. Extend site asset copying and search/social metadata. Add the approved documentation layout and navigation while retaining existing guide URLs, application interfaces and version.
- The owner approved the concrete homepage, architecture/feature-page and guided-example design before implementation. The private candidate now includes that layout, five feature pages and local step/audience explanation selectors; these controls run no investigation commands. Proposal 1 remains held, H6 remains proposal-only, and signing, tags and releases remain excluded.

Evidence and current status
- The preceding native inventory correction is published at [db58d0c](https://github.com/jmorgan895/traceCORE/commit/db58d0c10b6498483992668ab5ff47779cd9ae56). [All five public code jobs](https://github.com/jmorgan895/traceCORE/actions/runs/46916137882) and the [Pages build/deployment](https://github.com/jmorgan895/traceCORE/actions/runs/46916137795) passed. Both editions passed 44 suites and 33 inventory tests; Windows/macOS encryption passed. The earlier fixture and native failures are retained in the owner evidence.
- The local illustration/documentation review records exact asset hashes, SVG clipping/accessibility checks, desktop/mobile/light/dark page checks, link checks and privacy review. Publication and fresh CI for this documentation checkpoint require owner approval; consult the revision's Actions results after publication.
- Earlier entries below retain their dated prepublication evidence and limitations. Their statements that a correction had not yet been pushed describe those earlier checkpoints, not the current publication status above. Actual hardware, optional-tool and release validation remains incomplete as documented in the roadmap.

### 7.5 H5 native inventory: directory and single-file publishes

What's new for the technician
- Native build inventory handles dependency metadata beside a directory-published host as well as metadata embedded in a single-file host. Package fingerprints and licence evidence stay mandatory.

What changed in the code
- Read the published dependency file when present; otherwise require exactly one resolved intermediate file. Reject a runtime target that differs from the requested platform. Corrupt published metadata is refused rather than hidden by an intermediate fallback.
- Add six controls covering directory/single-file output, stale or ambiguous intermediate metadata, wrong platforms, corrupt published JSON and changed package bytes. No application, UI, interface or version changes.

Prepublication evidence (2 December 2026)
- The prior legacy-fixture correction passed 44 suites in each repository. Both application builds and Windows/macOS encryption passed. The subsequent native-window jobs failed at inventory preparation for osx-arm64. The original 43/44 fixture failures and these later native failures are retained.
- A real .NET SDK directory publish reproduces the original helper failure despite a valid published dependency file. With the correction, real Linux x64 directory and single-file outputs each produce a schema-valid inventory of three packages with seven notice/metadata files and valid dependency links. A wrong platform is refused.
- Focused inventory suites pass 33 tests per edition. This local evidence is not Mac native execution or a complete universal build. Fresh native CI remains required. Consult the current revision's [Actions results](https://github.com/jmorgan895/traceCORE/actions/workflows/build.yml) for publication checks.
- Proposal 1 remains held and H6 remains proposal-only. No signing workflow, tag or release is included.

### 7.5 H5 CI fixture correction: select the intended package

What's new for the technician
- The legacy-record identity test now selects its imported package by the recorded source folder, even when an unrelated empty email collection sorts first. This changes test setup only; application behavior and interfaces are unchanged.

What changed in the code
- Retain the known package import result, force an empty unrelated collection to sort first, and require exactly one matching package collection with records before exercising legacy IDs and pins.

Tests and current CI status
- The published checkpoint's first CI run passed 43 of 44 suites in each edition. Both failed in the legacy-test setup when the first collection was empty; dependent native/build and Windows/macOS encryption jobs were skipped. Pages deployed successfully, and all 51 live files match the published checkpoint.
- A deterministic local control forces that ordering and reproduces the same missing RecordId error. The corrected Linux suite passes 41 checks in each edition, including preserved legacy IDs/pins, collision refusal and clock controls. Static musl builds remain untested locally because the SDK is absent.
- This correction is prepared locally and has not been pushed or run through CI. No new interface, signing, tag or release is included. Proposal 1 remains held and H6 remains proposal-only.

### 7.5 H5 software checkpoint: archive inventories and recovery controls

What's new for the technician
- Distinct Linux/Mac packages retain distinct timeline identities even when raw line references, device names and import minutes agree. Unambiguous legacy IDs and pins survive a rebuild; ambiguous old identities are refused visibly.
- Replaying an already completed Unix application switch no longer moves the installed program away. Cancellation is checked again after waiting for the app to close. Disposable interruption controls cover case writes, custody append, application update and rollback.
- The approved offline SBOM command creates a new unsigned CycloneDX sidecar for one actual ZIP, with member hashes, component relationships, provenance and packaged notice checks.

What changed in the code
- Namespace Unix record IDs by immutable PackageId and normalized collection folders by its digest; retain original source locators and reject reused package identities with conflicting source manifests.
- Add real child-process interruption tests without production test controls. Guard completed switch scripts by their journal. Exclude runtime configuration and pin reviewed blank-case templates during packaging.
- Share archive inventory with private release tooling without executing that tooling. Add native NuGet, pinned runtime and Go dependency metadata/notices, official offline schema tests and licence corrections. Unreviewed binary toolkit bundles are refused.
- Clarify existing case-encryption text: labels, open working files and matter-level files remain readable. No new controls or interfaces. Add real encrypted-case and explicitly simulated drive-plan captures to the existing guides; retain report visuals, site layout and the deployment policy.

Tests
- Both editions passed 44 suites. Encryption and sealing/recovery executed with pinned age; separate-drive recovery used a disposable APFS filesystem. Final logs, reruns and exact skips are retained in the owner checkpoint.
- SBOM tests cover 27 cases, including metadata, licence/payload tampering, native dependencies, unsafe archives, credential sentinels and no overwrite. Actual unsigned validation ZIP inventories receive separate schema, exhaustive member/hash, graph and deterministic comparison checks.
- Case-store interruption has nine checks; Unix update, rollback and cancellation each execute a real process-boundary control. The Linux zone failure is reproduced by forcing merge order, then passes with stable identities and deterministic fixture clocks, including legacy pins, ambiguous IDs and reused-package refusals. Million-row timing/memory measurements retain the original assertions.
- ASCII/parse, sanitization/history, site/browser and unsigned archive results are recorded with the checkpoint. CI for these local changes has not run; it requires approval to push.

Not verified yet
- Whole-matter exchange remains on hold; its fresh-import/report round trip is not implemented. H6 has a researched image/disk/interface proposal, with no boot interface or image implementation.
- Validation builds reuse the unchanged Windows host from verified earlier CI, omit full toolkit/fixed WebView2 and the Linux collector, and do not establish Mac release-archive coverage. They are not release artifacts. Runtime metadata distinguishes declared transformed payloads from exact NuGet byte matches; licence review remains required.
- Real-device/platform collection, native Windows switch interruption, physical USB removal/round trips and H6 boot/source-protection tests remain unvalidated. Candidate metadata, signing, tags, releases and publication remain owner-controlled.

### 7.5 H5.1: evidence audit, linked report records and public guides

What's new for the technician
- A report now includes a finding's single supporting and single opposing record without requiring either record to be pinned.
- Updated the existing guides for unreleased 7.5, platform validation limits, portable setup, reports, custody, encryption recovery and live-system footprint. Added real synthetic report screenshots and a captioned walkthrough with a transcript.

What changed in the code
- Keep supporting/opposing record lists as arrays before combining them for report chronology. Add a regression covering one unpinned record on each side.
- Replace a shared synthetic external address with a documentation-range address across the related fixtures and tests. Preserve Unicode test data through character codes so the PowerShell source remains ASCII.
- Refresh the existing static site and README; build the overview's latest change from this changelog and show the CI source revision. Schedule the existing gated Pages deployment on every main update, including changes outside docs.

Tests
- Final local results pass all 41 suites per repository. The private run required corrected encryption setup and four targeted reruns; original logs are retained. Each repository executed 22 casecrypt and 43 caseseal checks, including recovery on a disposable separate APFS filesystem.
- The new unpinned supporting/opposing chronology regression passes (26 report checks). The Linux zone suite passes 33 retained checks in each of three controlled host zones; the historical flake is not claimed resolved.
- Both repositories pass ASCII/parse checks across 148 PowerShell files. The site passes 96 desktop/mobile/light/dark page cases, four media checks and five build controls. The supplied sync is deny-list clean; scoped main history covers 111 versions of 24 touched text/code paths with no supplied private-term matches.
- Real-engine browser and standalone checks pass; exhibit tampering is rejected despite rebuilt manifest hashes. CI for this pending local patch has not run.

Not verified yet
- H5 is in progress. Whole-matter exchange and the new unsigned per-archive SBOM interface are proposals, not implemented features.
- Owner hardware collection, Windows/Mac native captures, physical USB round trips, static Linux SDK builds and H6 boot media remain unvalidated. Packs are unsigned; no tag or release is authorized.


### 7.5 H4b build correction: omit discarded Python files before archive checks

What's new for the technician
- Universal-drive assembly no longer rejects case aliases in Python's unused terminal definitions. Checks still reject collisions in files that will be kept on the drive.

What changed in the code
- Omit Python's already-pruned folders before archive collision validation and extraction. Unsafe paths are rejected before omission; download fingerprint checks and the final exFAT audit remain enabled.
- Add terminfo case aliases to the successful build fixture and negative controls for retained Python filename collisions and traversal inside a pruned prefix.

Tests
- The real pinned Linux Python archive reproduces the prior CI failure and passes corrected extraction and the exFAT audit. Both local universal-drive suites pass all 56 checks each.
- Public synchronization, ASCII/PowerShell parse and whitespace checks are required before this commit. The complete CI results for this correction are recorded in the owner checkpoint after publication.

Not verified yet
- The complete native-window CI job for this correction has not run at commit time. Real-device collection and a physical USB round trip remain owner lab items.
- This correction introduces no new application interface and does not authorize signing, tagging or a release.


### 7.5 H4b validation repairs: cross-platform imports, USB checks and encryption

What's new for the technician
- Imported Mac and Linux packages are read correctly when the computer uses temporary-folder aliases. Links outside a package and path traversal remain refused.
- Linux evidence keeps its own distribution metadata when examined on a Mac. The portable launcher checks the exact program's fingerprint with GNU or BSD checksum tools.
- Universal builds reject case, directory-name and Unicode collisions before extracting files; a similarly named program cannot satisfy the window's checksum check.

What changed in the code
- Canonicalize the package root in tcmac.py (also used by the Linux reader), isolate Mac-specific preflight metadata, and make archive validation precede extraction.
- Use explicit standard input and an exact checksum entry in launch.sh. Correct Linux fixture platform selection and scope the launcher's uname stand-in to test child processes.
- Resolve relative age build output paths before running Go in its source checkout. Pinned age version, commit, Go toolchain and binary fingerprints are unchanged. Added package-path escape controls and build/test instructions.

Tests
- All 41 PowerShell suites pass in each repository: 82 runs, zero failed suites. Both encryption suites execute, including all 22 casecrypt and 43 caseseal checks per repository; recovery uses a disposable separate APFS filesystem, not physical USB hardware.
- Previously failing collectui, linuxcollect, maccollect, universal and wirefraudcase suites pass. Existing assertions remain, with additional alias/escape, archive-collision and exact-checksum negative controls.
- Final sanitized export, generated UI reproducibility, report browser, documentation-site, ASCII/parse and JavaScript syntax results are in the approval checkpoint.

Not verified yet
- Static Linux SDK builds were not run on this Mac. Native Windows PowerShell 5.1 execution, real-device collection, actual USB round trips, CI after push and release signing remain unverified.
- This resolves the earlier local regression blocker; it does not publish or approve a release. No release metadata, new application interface, signing workflow or public visual redesign was introduced.

### 7.5 Phase H4b: report screens and exhibit verification (local checkpoint)

What's new for the technician
- Make audience-specific reports from a case, review sections and redactions, preview without making files, and optionally add your own summary. Audience changes reset defaults.
- The case keeps every report version and shows loading, verified, not anchored and failed-check states. Open a report for its file checks, custody anchor and exhibit checks; save a folder/ZIP copy or show its location.
- Verify evidence recognizes report folders and ZIPs. Without the source case it clearly says the custody anchor and original import fingerprints are not established. Packs remain unsigned; admissibility is not claimed.

What changed in the code
- Connected the approved H4 report screens to the existing bridge commands; generated app/ui from src/ui.
- Compare exhibit bytes with sources.csv, and its fingerprints with the matter's original source records. Rewriting the manifest cannot hide changed exhibits. Source-case anchors require an intact custody chain.
- Extended reports.ps1; added real-bridge reportsui.ps1 and an optional real-engine Playwright test. Added docs/REPORT-PACKS.md.

Tests
- Targeted report, source-fingerprint tampering and real-engine UI checks pass locally. The optional browser test exercises all five audiences, preview, make, list and verification states at 1440 x 900.
- Full regression results and exact skips are recorded in the owner checkpoint. The full regression gate is NOT green on this Mac.

Not verified yet
- Collection and universal-launcher regression failures remain; do not treat this checkpoint as a completed all-green phase or release approval.
- age encryption tests need their pinned binaries. Windows PowerShell 5.1 execution, native windows across platforms, real devices and a physical USB round trip are not validated here.
- Nothing has been pushed, published, signed, tagged or released.

### 7.5 Phase H4a: report packs (engine)

- **Five report types**, each a set of sections and default redactions the examiner can change each time:
  criminal referral (source index and custody log first), civil / attorney, insurance claim (documented losses
  first), client summary (plain language) and examiner (full, unredacted, with the full timeline).
- **Sections**: summary, documented losses, incident chronology, affected systems, findings (supported and
  hypothesis kept apart, with their records for and against), what is still unknown (questions not answered and
  coverage gaps), source index and exhibits (with SHA-256), custody log, how the evidence was collected (authority,
  consent, versions, acquisitions), full timeline.
- **Records are chosen, not invented**: the chronology holds the records pinned in the timeline, linked to findings
  and marked in Linked leads; a contradiction marked on a record is carried with it. **Losses are the payments the
  examiner pins**: a bank export also holds payroll and fees, and traceCORE does not decide which payments are
  losses. The same payment in two sources (one reference) is counted once.
- **Redactions**: home IPs (from the client profile), people not involved ("Staff member 1, 2..."), breach exposure
  details, examiner notes, account and card numbers (last four kept). redactions.json records the kinds and counts,
  never the values. A redacted report does not carry the original files; their SHA-256 are listed.
- **Report packs**: report.pdf, the section CSVs, the custody log, exhibits (unredacted reports only),
  redactions.json, manifest.json (every file with size and SHA-256), SHA256SUMS.txt and **verify-report.py**, a
  standalone checker (Python 3, any computer). Packs are kept in the case (an encrypted case keeps them encrypted),
  numbered v1, v2... and never overwritten. The manifest's SHA-256 goes into the case's custody log ("Report made"):
  that entry is the anchor, since 7.5 packs are not signed. Reports never claim the evidence is admissible.
- **Save a copy**: the pack as a folder and a ZIP in a folder you choose; both are verified before it says done, and
  the copy is logged. Making and copying a report are refused on a case opened read-only.
- **Verify evidence learns report packs** (tcx.py verify): a changed, missing or extra file is caught; a pack whose
  manifest was re-made verifies by itself but is shown as not anchored in the custody log.
- New test: reports.ps1 (22 checks). The screens follow in H4b.

### 7.5 Phase H3b-2: Linked leads and Add a matter input (screens), the synthetic wire-fraud case

- **Add a matter input** (a matter's "Add a matter input…"): choose what it is (sign-in log, payments and
  transactions, email originals, document versions, phone records, statement, known values, dated letter, other),
  the file, who provided it and when, and the time zone where it matters. Email originals, document versions,
  payments and spreadsheet logs are read at once and the dialog says what was found (Message-ID and sender checks,
  author and last saved by, references), with any notes (a forward, a PDF saved twice, QuickBooks time zone).
- **Linked leads** (on a matter and on each case): the leads strongest first; a lead's records in time order with
  their precision, source and any contradiction; its limits; **Make a finding from this lead…** (choose the case),
  **Mark a record as contradicting…** (find the record in the matter, add a note), **Open in timeline**.
- **The synthetic cross-platform wire-fraud case** (test): a Windows laptop, a Mac and a Linux server (packages
  from the collector), the Microsoft 365 tenant (mock service) and the matter inputs. It checks one chronology in
  UTC across them, the leads (the attacker's IP from the tenant to the bank's log, the wire reference, the invoice
  attached to the email), a statement kept as a contradiction and carried into a finding, and the gaps the plan
  reports.

### 7.5 Phase H3b-1: fraud inputs and linked leads (engine)

- **Three new matter inputs** (copied into the matter and hashed first, like a sign-in log):
  - **Email originals** (.eml, Outlook .msg): Message-ID, sender, Reply-To (said when it differs from From),
    Return-Path, SPF/DKIM/DMARC results, the first outside server and every server the message passed, and each
    attachment's name, size and SHA-256. Attachments are decoded in memory only to hash them; nothing is saved, opened
    or run. A forward is recognised and the note asks for the original. Times in UTC.
  - **Document versions** (Word, Excel, PowerPoint 2007+, older .doc/.xls/.ppt, PDF): author, last saved by, created,
    saved and printed times, revision, the program that made it, title, company, and the file's SHA-256. A PDF saved
    more than once says so (earlier versions may be inside). A PDF time without a zone is shown as UTC and marked "about".
  - **Payments and transactions** (CSV bank exports, QuickBooks Online audit log; PDF and pictures read like any
    dated document): each row with its references (wire, trace, confirmation, check numbers) kept as "Ref ...".
    A date without a time stays "date only"; QuickBooks times are as written, in the source's time zone.
- **Linked leads** (engine): records from different sources of the matter that share an IP address (public only),
  an account, a Message-ID, a payment reference or a file fingerprint. Strongest first (more sources, closer in
  time). Each lead lists its records in UTC order across time zones, with its limits (NAT/VPN/shared accounts, forged
  headers, separate clocks, day-only records). Leads, not conclusions. Finding them reads the matter's records once
  (about 7 seconds for a million records on the test machine).
- **Mark a record as contradicting** a lead record (logged in the matter, can be taken back), and **make a finding**
  from a lead: a hypothesis with the lead's records for it, contradicting records against it, and its limits as the
  other explanations to consider (custody log).
- The screens for these (Import › the three new inputs, Linked leads) come in H3b-2.

### 7.5 Phase H3a: investigation profiles and the investigation plan

- **New case asks what you are investigating:** one of 12 profiles (General triage, BEC, Wire fraud, Account takeover,
  Remote access, Ransomware, Insider threat, IP loss, Document manipulation, Evidence destruction, Employee
  misconduct, Insurance claim), its questions (untick any), the target, the date range (the matter's) and the sensitive
  sources allowed (off by default). Network stays offline.
- **Investigation plan on the case screen:** per question, the sources that answer it and whether the case has them
  (IN CASE, IN MATTER, CAN COLLECT HERE, NEEDS ADMIN, OTHER COMPUTER, M365 CASE, NOT ADDED, OPT-IN). Click a source
  for what it shows and its limits. Collect what's missing opens the right collection for this computer.
- **Change profile…** with a reason; the custody log keeps the old and new profile and why.
- The profiles live in the artifact definitions pack (2026.11.30.1) as checked data, hashed with the definitions.
  Collect from this computer (Mac, Linux) picks its collection profile from the case.

### 7.5 Phase H2b-2: encrypted cases in use

- **Settings › Case encryption.** Set it up with the drive passphrase. The recovery key is shown once; print it, save
  it to a file (another drive only; the recovery steps are saved with it) or copy it. Finish by ticking that it is
  stored away from the drive and typing its last 6 characters.
- **New cases are encrypted.** A new case works as plain files while it is open; closing it encrypts what changed,
  checks every encrypted copy against the original (SHA-256), then overwrites and removes the plain copies. A new case
  that is not opened is sealed at once. Switching to another case seals the one that was open.
- **Opening an encrypted case asks for the drive passphrase.** The case key stays in memory until the case closes;
  the passphrase is not kept. A wrong passphrase leaves nothing decrypted. **Open read-only** also works and seals
  again on close.
- **Large evidence** (files over 2 GB) stays encrypted at opening and is listed on the case screen with
  **Decrypt now**. Closing without needing it keeps it in the case.
- **The case list** shows ENCRYPTED or NOT ENCRYPTED on each case. A sealed case shows only its name, kind, file count
  and size; everything else, including file names, is encrypted.
- **Encrypt this case** for cases made before setup: it shows the files, time and free space needed, closes the case
  and encrypts it. The custody log records it.
- **Left decrypted:** if traceCORE ended or the drive was pulled out while an encrypted case was open, the next start
  checks the case, seals it again (no passphrase needed) and notes it in the custody log. A case open on another
  computer is left alone.
- **Use the recovery key** (Settings › Case encryption): for a lost passphrase. Every file of a sealed case is
  decrypted into a folder on another drive; the case on the drive stays sealed. A mistyped key is caught.
- Fixed in the engine: files left sealed at opening were dropped when the case was sealed again, and a seal cut off
  while removing plain copies could lose the files already removed. The custody log and case.json are now removed
  last, so a cut-off seal can still be logged.
- Recovery keys are removed from run logs if one ever appears in a message.

### 7.5: the app now says 7.5 everywhere

- **New 7.5 icon** on the drive (Windows program and shortcut icon, the loading screen, the sidebar logo, the README
  image). Mac app bundles now get a proper icon too (`traceCORE.icns`), and the Mac and Linux window shows the
  traceCORE icon (it was looking for a file that did not exist).
- **One version for the whole app.** The program, the window title, Updates, Diagnostics, run logs, the health check,
  usage, evidence and case-timeline reports, the fix-it script and new cases' frozen versions all read the version
  from `edition.json` (now 7.5.0) instead of their own old numbers (7.1, 7.2 and 7.3 were mixed before).
  `traceCORE.exe` and its launcher carry file version 7.5.0.
- Old cases keep the version they were frozen at; text about "matters made before 7.3" is history and stays.

### 7.5 (in progress)

- The interface can now also talk to a native window on macOS and Linux (a small transport addition; Windows is
  unchanged). This is groundwork: there is no macOS or Linux release yet.
- Phase A planning records in docs/7.5 (gap matrix, native host spike and its results) and the spike in
  dev/spikes/native-host.

### 7.5 Phase H2b-1: case encryption engine (age), built into the drive

- **age** (age-encryption.org, BSD-3-Clause) is now on every drive: `traceCORE\bin\age\` on Windows and
  `traceCORE/platform/<os>-<arch>/age/` on Mac and Linux. It is built from the pinned v1.3.2 source; every binary must
  match its pinned SHA-256 (the build is reproducible), and it is listed in each platform manifest.
- **The engine** (no screens yet; they come in H2b-2): a drive key behind the drive passphrase, a recovery key shown
  once and confirmed by its last 6 characters, one key per case (made without the passphrase), sealing and opening a
  case, re-encrypting only what changed, large evidence left sealed until a step needs it.
- **Checked before anything is removed:** every encrypted copy is decrypted once and compared (SHA-256) before the
  plain copy is overwritten and removed. A damaged sealed file stops opening and leaves no plain text behind (age
  writes checked chunks as it goes, so traceCORE always decrypts to a temporary name).
- **Recovery without traceCORE:** with the recovery key, the standard age tool decrypts any sealed file.
- **CI:** age is built and checked in CI; the public repository also runs the encryption suite on Windows (Windows
  PowerShell 5.1) and macOS.

### 7.5 Phase H2a: one writer per case, safe writes, checks after a pulled-out drive

- **One traceCORE writes a case at a time.** Opening a case takes its writer lock (`case-writer.lock`: computer,
  user, window, heartbeat every minute). A case open in another window, or left open on another computer, is not
  opened silently: you choose **Open read-only** (look, search, export; runs, imports, findings and edits are off) or,
  for another computer, **Take over** with a reason that goes in the custody log.
- **A drive that arrives with a case still open** on another computer asks the same question when traceCORE starts,
  and takes no runs until you answer.
- **Checked before taking over** (and after a traceCORE window ended without closing the case): a custody entry cut
  off half way is set aside (kept in a file), half-written files are removed or the last complete version put back,
  an import that never got its record is set aside to import again, one that missed the custody log is recorded,
  runs and Microsoft 365 collections that never finished are marked unfinished, and every case record is read. The
  result shows on the case until dismissed.
- **Safer writes:** case records are written to a temporary file, flushed to the drive and renamed into place; custody
  entries are flushed as they are written.
- **Names that survive exFAT:** imported files and case folders never use names Windows reserves (CON, NUL...),
  forbidden characters or the macOS accent form; names that would clash on exFAT are found.

### 7.5 Phase H1b: copy to a drive, earlier versions, prepare a new drive

- **Updates > This drive > Copy traceCORE to a drive** makes a new traceCORE drive or brings an older one up to
  date, from this drive or from a downloaded release ZIP (only with the release's `update.json` and
  `update.json.sig` beside it, signed with the key the drive trusts). Choose the platforms; Windows always goes.
- **Nothing of the drive's own is touched:** Cases, Reports, `case\`, settings, saved keys and sign-ins and linked
  tools stay as they are (checked before and after; settings and keys by SHA-256). This drive's settings and keys are
  never copied to another drive. Editions are never mixed, and a newer drive is never downgraded.
- **Safe against pulling the drive out:** files go to a holding folder, every file is read back and compared with
  SHA-256, then the drive switches over with a journal. Until then it starts the version it had; the next copy
  reuses what was checked or finishes the switch. The copy is logged in `Reports\_drive\copy-log.json` on that drive.
- **Not offered:** this computer's system disk and internal disks, the drive traceCORE runs from, read-only drives
  and drives holding an operating system (evidence). FAT32 drives are offered with the 4 GB file-size warning.
- **Earlier versions:** the version a copy replaces is kept in `traceCORE\versions\`. Going back checks it against
  its manifest (a changed one is not offered) and switches the moment traceCORE closes, then reopens it. Tidy up
  removes older kept versions.
- **Prepare a new drive (experimental):** erases one USB drive after its size and serial end are typed, makes one
  exFAT partition named TRACECORE and copies traceCORE to it. Windows asks for administrator approval, a Mac for
  your password (diskutil), Linux through pkexec (needs exfatprogs and sfdisk). The drive's identity is checked again
  just before erasing.
- **Command line:** `Drive-Copy.ps1 -To <drive> [-Platforms ...] [-Zip release.zip]` does the same without a window.

### 7.5 Phase H1: the universal drive

- **One drive for Windows, Mac and Linux.** `build.py --universal` adds `Start traceCORE.app` (one launcher for Apple
  silicon and Intel Macs), `Start-traceCORE-linux.sh`, and a folder per platform under `traceCORE/platform/` with the
  window, its own PowerShell 7 and Python 3, and the collector. Windows parts keep their places. Release ZIPs: one
  universal, plus smaller ones for Windows, macOS and Linux x64.
- **Every program file is listed** with its SHA-256 in the platform's manifest; `Start-traceCORE-linux.sh --verify`
  (or `bash traceCORE/platform/launch.sh --verify` on a Mac) checks them and reports changed or added files. The
  window does not open if its program was changed.
- **Without a window:** `collect`, `--verify-package FILE` work over SSH or on a server.
- **Drives that cannot run programs** (noexec, policy): the launcher explains and, only if the examiner agrees, copies
  this computer's programs to a folder in the home folder, checks them and runs from there; `--clean-staging` removes
  only those copies. Gatekeeper, noexec and endpoint policy are never worked around. The window never opens as root.
- **Less left on the examiner's computer:** caches and .NET's unpacked parts stay on the drive (macOS still keeps
  WebKit data in ~/Library, see BUILDING.md).
- Pinned downloads (PowerShell 7.6.9, Python 3.13.18) are refused unless their SHA-256 matches.
- Checked on Linux x64 only (from an exFAT image, and noexec), with made-up runtimes in the tests. Not yet on a real
  USB drive, a Mac or Windows: the owner's lab round trip.

### 7.5 Phase G4: cloud audit exports (Okta, Google Workspace, Exchange Online)

- **The Import screen reads five more exports:** the Okta System Log (JSON), Google Workspace audit from the Reports
  API (JSON) or the admin console (CSV), the Exchange Online message trace (CSV) and inbox rules (Get-InboxRule as JSON
  or CSV). They become timeline records: cloud sign-ins and failures, risk detections, app consents and sign-ins,
  account changes, mail sent and received, and mailbox rules.
- **Tied to the case's tenant:** rows for any other organisation are left out and counted (in the import record and
  the custody log), never mixed in; a file with no row for the tenant is not offered. A Microsoft 365 case gives its
  domain; otherwise the examiner says which domain(s) on the Import screen.
- **Inbox rules have no times:** they are placed at the export time (the file's own, or entered) and say so; a rule
  that forwards outside the tenant is flagged.
- See docs/CLOUD-EXPORTS.md for how to make each export. Tested on made-up exports only.

### 7.5 Phase G3: Microsoft 365 gaps (read only)

- **Three more things to collect from a Microsoft 365 tenant:** risky users and Microsoft's risk detections for the
  range; Conditional Access policies and named locations (a snapshot of how they are now); and the sign-ins people do
  not see: non-interactive token use, service principals and managed identities (Microsoft Graph beta, labelled as
  such).
- On the case timeline: Cloud risk detection, Cloud sign-in (non-interactive), App sign-in, and Conditional Access
  policy created or last changed.
- **Provenance for every answer** (`provenance.json`): the address asked, time, HTTP status, Microsoft's request id
  and a SHA-256 of the raw answer, with the range asked or "current state". Fingerprinted with the collection.
- Missing licences or roles (Entra ID P1/P2, Security Reader) are recorded as gaps that say what is needed.
- The Reader app needs three more read-only permissions (IdentityRiskyUser.Read.All, IdentityRiskEvent.Read.All,
  Policy.Read.All); see docs/M365.md. Nothing in the tenant is changed.

### 7.5 Phase G2: Exposure screen in a case

- **New Exposure button on every case** (all platforms). It opens offline checks first: breached sites at a domain
  (the HIBP catalogue on the drive) and CVE IDs (known exploited per CISA, and the FIRST EPSS score), each saying
  what it does and does not show.
- **Online lookups only after the case allows them**: a dialog asks which lookups and why (recorded in the custody
  log); the band shows who allowed them and when, and Stop lookups turns them off again (recorded too).
- **Before each lookup**, a preview shows exactly what is sent, where, with which key, what is not sent and what is
  kept. The key store passphrase is asked for when the keys are locked.
- **Results** show the site, the breach date, the date added to Have I Been Pwned, the kinds of data and whether HIBP
  verified the breach; "no public record" is never "not exposed"; failed lookups (rate limit, refused, unavailable)
  say why. **Add as a finding** writes a hypothesis citing the saved result and its fingerprint, with the
  alternative explanation written in.
- **Catalogues** can be downloaded or updated from the screen; **Settings > Online lookups** gains the Have I Been
  Pwned key row (tested before it is saved).

### 7.5 Phase G1: exposure and vulnerability lookups (engine)

- **Breach and vulnerability checks for a case, offline by default.** The Have I Been Pwned breach catalogue, the
  CISA Known Exploited Vulnerabilities list and FIRST EPSS scores are downloaded to the drive when the examiner asks
  (nothing about a case is sent), then checked offline: breaches of a domain's sites, and whether CVE IDs are known
  to be exploited and how likely they are to be.
- **Have I Been Pwned account and verified-domain lookups with your own key** (stored in the encrypted key store, with
  a test before saving). A case must allow lookups, with a reason, before anything is sent; traceCORE shows exactly
  what is sent and where first. Every result is saved in the case read-only with its source, scope, time and the
  answer's fingerprint, and recorded in the custody log; failures are recorded too.
- Results keep the breach date, the date HIBP added it and the lookup date apart; "not found" is "no public record",
  never "not exposed". No passwords, stealer logs or pastes. HIBP is credited (CC BY 4.0).
- The screen comes in G2. See docs/EXPOSURE.md.

### 7.5 Phase F2: Collect from this computer (macOS and Linux)

- **New screen on macOS and Linux: Collect from this computer.** With a case open, it runs the collector on the Mac
  or Linux computer traceCORE is running on, read-only, then verifies the package and adds it to the case in one
  step. Choose the profile, the accounts, how many days of logs and whether to take the running state first (and, on
  a Mac, Messages, off by default). The examiner and the matter authority come from the case.
- **What the computer allows is shown before starting:** Full Disk Access on a Mac (with a button to open the
  setting), whether administrator rights are available, and that the package goes to the traceCORE drive, not the
  computer being examined (starting is refused if it would).
- **Administrator rights only when asked for:** tick the box and the system shows its own password prompt (macOS) or
  pkexec (Linux). traceCORE never sees or keeps the password. Without it, what needs it is recorded as denied.
- **Progress and Stop:** each source as it is copied; Stop keeps what was copied, still sealed and verified, and the
  stop is recorded.
- **Done:** the package fingerprint and coverage (collected, partial, denied, not on this computer, skipped), what was
  denied and why, and buttons to build the case timeline, show the case or collect again. The case custody log
  records the start, the verification and the import.
- tccollect gains `--progress-file`, `--stop-file` and `--owner` for the window. Not offered on Windows, where
  Incident trace collects.

### 7.5 Phase F1: traceCORE in a native window on macOS and Linux

- **traceCORE opens on macOS and Linux** in a native window with the same screens as on Windows, reading and writing
  the same drive (Cases, Reports). Cases, exchange packages, the case timeline, findings, the evidence timeline, email
  check, the artifact library, verify evidence, reports, updates, diagnostics and settings work there as on Windows.
- **Tools that read a running Windows PC are greyed out** on macOS and Linux with a WINDOWS tag: the IT health check,
  the usage timeline, the incident trace and the offline examination. Opening one shows why it is switched off, what
  to do instead and what to use on that computer. Their commands answer "Not available on macOS: ..." instead of
  empty results. A band on Home says which computer traceCORE is running on. Nothing changes on Windows.
- The window (`src/host-native`, .NET 10 + Photino.NET) follows the Windows window's rules: the traceCORE folder is
  found from where the program is; only the local interface loads; developer tools are off; only well-formed
  messages reach the engine; the engine starts with fixed arguments and no shell, three at a time like Windows, and
  is restarted if it stops. Builds: Linux x64 and ARM64 (one file each), macOS Apple silicon and Intel (an app,
  signed and notarized on the examiner's Mac by `macos-app.sh`).
- Engine parity under PowerShell 7: computer and examiner names, administrator check, background workers, the bundled
  or installed Python, and diagnostics (operating system instead of the Windows registry) now work on macOS and Linux.
- CI builds all four and opens the Linux window under a virtual display (WebKitGTK) to check the screens and engine talk.

### 7.5 Phase E2: Linux packages in the case timeline

- A Linux package added to a case is read into the case timeline as one run named after the computer, with a part
  per source: the sign-in log (auth.log / secure, rotated .gz copies too: SSH accepted and failed, sudo, su, new
  users and groups), the journal export (SSH, sudo, sessions, user changes, with boot IDs), wtmp sign-ins and
  sign-outs and btmp failed sign-ins, the audit log, software installed (apt with the command and who asked, dnf),
  startup items (cron, systemd units, autostart, authorised keys), Terminal commands with times, recently opened
  documents and files sent to the Trash, and browser history.
- Classic Linux logs have no year and no zone: the year comes from the collection date, and the time is placed with
  the computer's own zone, which the collector now records (from /etc/localtime). Without it the case zone is used
  and the record says so. Windows PowerShell maps common Linux zone names to Windows ones.
- Lines without times (shell history without HISTTIMEFORMAT) and entries not understood are counted, not dropped.
- Reader: `app/exchange/tclinux.py` (Python standard library, sharing tcmac.py's package and database helpers).

### 7.5 Phase E1: Linux collector

- **tccollect now also collects from Linux** (one tool, `src/collectors/tccollect`, renamed from `macos`), built as one
  self-contained file for x86-64 and one for ARM64: nothing needs to be installed on the computer being examined.
- Preflight records the distribution, kernel, systemd, whether the journal survives a reboot, root or not,
  SELinux/AppArmor, container context and boot ID.
- Triage collects auth.log / secure (rotated copies kept as they are), syslog / messages, the journal (raw files plus
  a filtered journalctl export and the list of boots), wtmp / btmp / lastlog, package history (apt, dpkg, dnf),
  cron, systemd units, desktop autostart and SSH authorised keys; shell history, recent files and Trash, browser
  history when chosen; running state (ps, ss, ip, who, last) with `--live`; audit and server logs when chosen.
- **Offline disk:** `--offline <mount>` reads a disk mounted read-only; nothing is run; a writable mount is refused
  unless confirmed; the package names the examined computer from its own disk.
- **Never collected on any system:** /etc/shadow, SSH private and host keys, browser cookies and saved passwords,
  keychains, Wi-Fi secrets, /proc and /sys. A secret location is refused even if the examiner adds it.
- Without root, what cannot be read is recorded as denied, never worked around.
- 16 Linux definitions (TC-LNX-*); pack 2026.11.29.3 (723); the ForensicArtifacts entries they replace are covered.

### 7.5 Phase D2: macOS packages in the case timeline

- A macOS package added to a case (from tccollect) is now read into the case timeline, as one run named after the
  Mac, with one part per source: software installed (install.log and package receipts), launch agents and daemons,
  downloads with their source page (quarantine events), Safari, Chrome and Firefox history, privacy permissions
  granted or refused (TCC), Terminal commands (zsh history with times), and from the system log SSH sign-ins
  (accepted and failed), screen sharing sign-ins, sudo commands and screen unlocks.
- Times are converted from each source's own clock (Mac absolute time, Chrome and Firefox microseconds, log offsets)
  to UTC and shown in the case zone. Every record keeps its source's limit in its detail, for example "a quarantine
  record is not proof the file was opened" or "time = file last modified" for launch items.
- Entries the reader does not understand are counted in the part name, not dropped silently. The package stays
  read-only: databases are read from temporary copies, and it still verifies afterwards.
- Reader: `app/exchange/tcmac.py` (Python standard library), wired in by `V75-MacArtifacts.ps1`.

### 7.5 Phase D1: macOS collector

- **tccollect** (`src/collectors/macos`, Swift, no third-party code): collects macOS evidence read-only from the
  traceCORE drive into an exchange package that any traceCORE examiner verifies and adds to a case.
  `preflight` (macOS version, chip, FileVault, Full Disk Access, administrator, destination; changes nothing),
  `plan` (what the chosen profile and the definitions will collect) and `collect`.
- Collected for triage: software installs (install.log), package receipts, launch agents and daemons, downloads with
  their source (quarantine events), Safari, Chrome and Firefox history (with journal files), privacy permissions
  (TCC), remote support logs, and a filtered system log export (sign-ins, screen sharing, SSH, sudo). Running state
  only with `--live`; Messages only with `--private`; ForensicArtifacts locations only with `--include`.
- Every source is recorded as collected, partial, absent, denied, failed or skipped by scope, with the reason.
  Access macOS refuses is "denied" and never worked around. Links are not followed; nothing is installed, loaded,
  unloaded or snapshotted; the package is not written to the Mac being examined.
- 15 macOS definitions added (TC-MAC-*); pack 2026.11.29.2 (726). Five ForensicArtifacts entries they replace are
  covered by them.
- Built and signed on the examiner's Mac (README and `lab-test.sh`); tested here only on a made-up macOS folder.

### 7.5 Phase C2: exchange screens

- **Verify evidence** (More › Verify evidence): choose a package folder, a zip or an evidence pack; see "Verified" or
  "Not verified" with every problem in plain words, where the package came from, who collected it, when, the scope,
  what was not collected and why, the manifest fingerprint, signature and custody state. Save the report as text.
  "Add to open case" is offered only for a package that verifies.
- **Cases**: the run list is now "Runs and packages". "Add exchange package…" (choose the zip or the package's
  manifest.json) checks the package and shows the same summary before anything is copied. Packages show their source
  computer, account, collector and how many sources were not collected, with "Verify again". Incident traces have
  "Export as package…" (choose a folder, optionally one zip; file count and size shown first).

### 7.5 Phase C1: portable evidence exchange and verifier (engine)

- **Exchange packages** (`app/exchange/tcx.py`, format in `docs/EXCHANGE.md`): a folder, optionally zipped, with
  `manifest.json` (who collected what, from which computer, when, how, with which definitions, every file with its
  SHA-256, original location and times, and a coverage status per source), a hash-chained `custody.jsonl` sealed with
  the manifest's SHA-256, and the files. Plain Python, so the same check runs on Windows, macOS and Linux.
- **Verifier**: checks every file, missing and extra entries, unsafe names (climbing out, absolute paths, drive
  letters, device names, data streams, names that clash on Windows or exFAT), links, zip bombs, sizes, the manifest,
  the custody chain and a signature when present (weak keys refused). Also checks 7.4 evidence packs. It only reads.
- **Adding a package to a case**: verified, staged, verified again, then moved into the case's runs and made
  read-only; the case custody log records the manifest SHA-256, so a package replaced later is detected. Damaged,
  hostile or repeated packages are refused before anything is copied. Packages listed in the case as "Exchange package".
- **Export a run as a package** (and zip) for review on another computer; the export is in the custody log. A packaged
  Windows run gives the same timeline records after the round trip.
- **One change per case at a time**: `case.lock` names who holds the case; a lock left by an ended session is
  released and logged.
- 7.5 does not sign packages (owner decision); signing keys come with Phase H. The screens come in Phase C2.

### 7.5 Phase B3: artifact library screen

- **Artifact library** (More › Artifact library): every artifact definition in the pack in use, searchable by
  name, path, registry key or event ID, with Windows / macOS / Linux tabs and filters for question ("Were USB drives
  or other storage used", "Was it controlled remotely" ...), category, source (traceCORE or ForensicArtifacts),
  validation status and whether it is collected by default.
- Each definition shows plainly what traceCORE does with it (collected and read, collected and kept, location only,
  restricted acquisition only, or not collected yet on macOS and Linux), **what it can establish and what it cannot**,
  where it is kept, the times it gives, the rights it needs, sensitivity, how long it is kept, what it was tested on
  and where it came from.
- With a case open, a banner names the definitions pinned to that case; definitions added since are marked
  "New since this case". Reading the library never changes a pin. New pins record the definition IDs they cover.
- Fixed: the 672 imported ForensicArtifacts locations said "traceCORE keeps a copy"; they are locations only and
  now say so (pack 2026.11.29 rebuilt, same 716 definitions).

### 7.5 Phase B2: Windows registry copies read on any computer

- **USB storage devices** (`V75-WinArtifacts.ps1`): each USB drive the computer saw, with its name, serial, first
  install, last connection and last removal, the drive letter it got and which user accounts opened its volume
  (SYSTEM `Enum\USBSTOR` and `MountedDevices`, `MountPoints2` in each NTUSER.DAT, and `setupapi.dev.log` when the
  device has no install time). A connection does not show that files were copied; every record says so.
- **Networks joined**: every Wi-Fi, wired and mobile network in the SOFTWARE `NetworkList`, first and last
  connection, gateway MAC address and DNS suffix. Times there are the computer's local time: they are converted with
  the time zone in its SYSTEM hive (or the case zone, with a note when that is missing).
- **Saved Wi-Fi network names, never the passwords**: the offline examination no longer needs the profile files.
  It writes `wlan-profiles.json` (name, SSID, security type, connection mode and the SHA-256 of each source file)
  and lists it in the evidence manifest. The key is never read; a profile with a DTD is refused, not resolved.
- **Remote Desktop client history**: computers each user connected to with Remote Desktop, the saved user name and
  the most-recent list (NTUSER.DAT `Terminal Server Client`).
- All four appear in the case timeline beside the 7.4 sources. They are read from copies with traceCORE's existing
  registry reader (the one used for Amcache), so the same files can be examined on Windows, macOS or Linux. A hive
  that was not closed cleanly is reported: its transaction logs are not applied, so the last minutes before the copy
  may be missing.
- Artifact definitions 2026.11.29 (716): five new traceCORE definitions, fixture-tested on new made-up Northwind
  registry files (`fixtures/northwind/windows-artifacts/make_hives.py`). The two ForensicArtifacts entries they
  replace (WindowsMountedDevices, WindowsSetupApiLogs) are now covered by them.

### 7.5 Phase B1: artifact definitions

- **Artifact definitions** (`app/artifacts/artifacts-pack.json`): 713 definitions of where evidence is kept on
  Windows (360), macOS (195) and Linux (158), and how traceCORE may read it. Each says what the source can and
  cannot establish, its sensitivity, privilege and timestamp meaning, and its validation status. 39 are
  traceCORE's own definitions of what it already collects (10 fixture-tested on the made-up Northwind case); 674 are
  locations mapped from the ForensicArtifacts project (Apache-2.0, commit 069e812), all **proposed** and none
  collected by default.
- **Definitions are data, never code.** `app/artifacts/tcdefs.py` (Python standard library) refuses commands,
  scripts, unsafe paths (`..`, fixed drive letters, unknown variables, shell characters), unknown parsers, non-SELECT
  WMI queries, registry keys outside HKEY, unsupported validation claims, secret sources collected by default and
  duplicate IDs. A pack changed after it was built is refused.
- **Pinned per case.** The first time a case uses definitions (an incident trace, an evidence pack), their version
  and hashes are written to `definitions-pin.json` and the custody log; a newer pack never changes that case. The
  evidence pack README names the pinned definitions.
- **Updates only from a signed release.** A newer pack is fetched as a part of the signed update manifest and
  checked again before use; there is no unsigned fallback.
- The release tool lists the pack as a signed part of `update.json`. NOTICE and THIRD-PARTY-NOTICES credit
  ForensicArtifacts.

### 7.4 (unreleased)

- **Public launch prep** (public repository): documentation site on GitHub Pages, demo video, README refresh with new
  screenshots, winget and Scoop manifests (submitted with the first signed release), issue and pull request
  templates. READ-ME.txt no longer says that some screens open their own window.
- **Case timeline in the main window**: no more separate window.
  - A list of the case timelines on the drive (rows needing review, last version published) and New case timeline
    (name, client, period, case time zone, accounts, computers, people).
  - Case and evidence: Add a source (choose the file, a short code, what it is, the time zone of its times, whose
    account): the file is copied into the case, fingerprinted (SHA-256) and read; the original is not changed. Read a
    source again, change the time zone of its times (a source with no zone is held out of the timeline until one is
    set), Bring in collected records from an incident trace run in Reports (or any folder), and the case settings
    (title, client, accounts, computers, people, case zone, period, main period, still to obtain).
  - Known numbers and IPs: label and trust (Ours, Trusted, Suspicious, Attacker or fake) for each, and add new ones.
  - Review the timeline: make or update the draft, rows by day with filters (needs review, highlighted, left out),
    your wording or the tool's draft, Keep or Leave out, the records behind each row with their source, approve or
    turn down a proposed link between a statement and a record, Next to review. Every change is in the review log.
  - Publish: the times can be shown in another zone; rows you edited whose times would be converted are shown for
    checking first. Publish a version (blocked while rows need review or a source has no zone) or a draft; every
    version is new and kept, with Open PDF and its folder, and a preview of page 1.
- The case engine (V72-Case, Draft, Review, Publish) is unchanged. The classic Case-Timeline window stays on the drive.
- **Offline examination in the main window** (when traceCORE runs in Windows): no more separate window. The drives
  of this computer with their size, file system and BitLocker state, whether Windows is on them, and which one is the
  tool drive. Unlock BitLocker drive... with the 48-digit recovery key (any spacing) or the BitLocker password: it goes
  straight to Windows' own unlock call and is dropped, never saved, logged, sent back to the screen or repeated in an
  error message. Choose what to do (evidence copy with browser history and the Windows Update database, deleted files,
  offline health check, look-back, case and examiner) and Start; wrong choices are refused with what to do. While it
  runs: progress, the current step, time left and Stop (the drive is only read; what was copied stays). Results: the
  evidence copy (files verified with SHA-256, any not copied), the health check counts and the most important
  findings, deleted files found and recovered, the chain of custody, and Open the report / Open the folder.
- The offline worker (PE-Run.ps1, V7-Offline.ps1) is unchanged. Booting from the tool USB still opens the classic
  window (PE-Start.ps1): Windows PE has no WebView2.
- **Evidence timeline in the main window**: no more separate window. Four tabs:
  - Add evidence: case name and examiner; Add files... (CSV, Excel, text, PDF or a picture), each with what it is
    (guessed from its name), the time zone of its times, the OCR engine for pictures and whose statement it is. Read
    the files copies them into a review folder in Reports (the originals are not touched), fingerprints them and reads
    them, with progress and Stop.
  - Check what was read: every record editable (include, time, what happened, number, IP or user), only the rows that
    need checking if you like, rows added or removed; times are checked before saving. For a record read from a picture
    or PDF, the picture is shown with the line it came from outlined. The checked copy is saved as reviewed.csv;
    extracted.csv stays exactly as read.
  - Known numbers and IPs: the drive's list, editable, with "Add values from the records that are not listed"; saved
    for this review, or as the drive's default list (the old list kept as .bak).
  - Build the timeline: the matching window, optionally this computer's own records from earlier health checks, usage
    timelines and incident traces, and the combined timeline with Open PDF and Open folder. "Use these records in the
    incident trace" writes the checked sign-ins, statements and "Ours" addresses into the drive's case files, keeping
    the old ones as .bak, only when chosen.
- The evidence engine is unchanged.
- **Computer usage timeline in the main window**: no more separate window. Choose the Windows user (read from the
  computer, with when each last signed in), the period, work hours and work days, the work websites, an optional
  claimed schedule (choose a CSV or create one from the template), whether to keep full web addresses and whether to
  use a shadow copy, and the case number. Wrong choices are refused with what to fix. While it builds: progress, the
  current step, time left and Stop; you can leave the screen and come back. Results: the executive summary (the
  summary sentence, key figures, what is worth discussing, the claimed schedule compared), day by day (work and other
  hours, first and last input, locked time, use outside work hours) and websites (categories, the most used sites and
  how they were opened, searches), with warnings when no program-usage records or no browser history were found, and
  Open executive summary (PDF) / Open folder / Change and rebuild.
- **Usage engine**: also writes summary.json (the executive summary the PDF already has) for the screen. Otherwise
  unchanged: read only, results in Reports with SHA-256 fingerprints.
- **IT health check in the main window**: no more separate window. Choose the areas, the period and the advanced
  options (Sysinternals tools, battery report, network test, missing-updates and winget searches, Fix-it script, ticket,
  technician, reason); the screen says when it is not running as administrator and when a case is open (no Fix-it
  script then). While it runs: progress per area, time left, a live run log with notes and problems, and Stop the
  check; you can leave the screen and come back. Results: the verdict, scores by area, findings "Fix first" or "By
  area" (each marked In Fix-it script, Needs a decision or Recorded, with where it comes from and what to do), the
  Fix-it script's items, security software and its history, and Open PDF / folder / Fix-it script. The last results
  open from the start screen; "Rebuild the last report from its saved data" is in Advanced options. The check engine
  is unchanged: read only, results in Reports with SHA-256 fingerprints.
- **Diagnostics in the main window**: what went wrong in the last 14 days, grouped by kind (access denied, blocked,
  missing tool, not found...) with where and how often, filters by kind, and this computer now. "Save diagnostics for
  support" now names the file it saved (it showed "[object Object]").
- **Compromise check for Microsoft 365 cases**: three tenant questions, worked out from what was collected (nothing
  is read from the tenant again): Was this account used by someone else? How did they get in? Do they still have
  access? A sign-in counts when it comes from a country the account had not used before the incident window and an
  address that is not one of the client's office or home addresses; it is confirmed when the same address or account
  then changed the account or mailbox. Failed sign-ins before a success point to password guessing; multi-factor
  passed from a new country names the fake-sign-in-page (adversary in the middle) possibility. Still having access:
  sign-in methods added after the suspicious sign-in and still registered at collection, apps with mail access still
  granted, inbox rules that forward outside or hide mail, mailbox forwarding outside, and mailbox permissions added.
  Each with its ATT&CK technique, why it counts and what a false alarm looks like. Without the sign-ins (no Entra ID
  P1) or the audit log, the answers say "Can't tell" and why.
- **What to do now for a tenant**: sign the account out and reset the password, remove the sign-in method and app
  consent they added, remove the forwarding and rules, block the address, call the bank and warn payers, export the
  pack first, check the user's computers. Named with the account, device, app and rule. Advice only: traceCORE still
  changes nothing in the tenant.
- **Computer cases** in a matter that has a Microsoft 365 case point to its compromise check.
- **Evidence pack**: m365-collections.csv (every collection and item, with its count or why it is missing) and a
  "Microsoft 365" section in the PDF; a Microsoft 365 case's compromise check goes into compromise-check.csv and the
  PDF like a computer's.
- **Microsoft 365 collection**: a case can now be a Microsoft 365 tenant (New case > "A Microsoft 365 tenant", with
  its domain). Its Microsoft 365 screen signs in with a code that the client's admin enters on their own device, then
  collects, read only, sign-ins, directory changes, the mailbox audit log (inbox rules, forwarding, mailbox
  permissions), every user's sign-in methods and the app permissions granted. Nothing in the tenant is changed.
- **Gaps are said, not hidden**: an item that cannot be read (no Entra ID P1 for sign-ins, a permission not granted,
  the sign-in ended half way) is recorded with Microsoft's reason; a tenant that does not own the case's domain is
  stopped before anything is read.
- **Evidence**: each collection is kept in the case with an acquisition record (who signed in, what was allowed, the
  range, every file's SHA-256), added to the custody log once and listed in the evidence pack's acquisitions.csv.
- **Timeline**: new record kinds Cloud sign-in, Cloud sign-in failed, Cloud account change, App consent, Mailbox rule
  changed, Mailbox forwarding set, Mailbox permission added and Sign-in method registered, with the account, address
  and place.
- **Sign-in kept in memory only**: never written to the drive, logs, cases or diagnostics; "Sign out and forget the
  sign-in" or closing traceCORE drops it. Setup of the "traceCORE Reader" app: docs/M365.md.
- **Rule packs (LOLDrivers, LOLBAS)**: two new rows on the Updates screen download the packs from their makers ("Download
  from the maker"); neither ships with traceCORE (LOLBAS is GPL-3.0). The drive keeps a compact copy with the source
  address, download time, SHA-256 of the downloaded feed and the licence, and refuses a download that is not the feed
  or is far smaller than it (the pack already on the drive is kept).
- **Drivers checked against LOLDrivers**: the drivers live response saw, and driver services among startup items. A
  known malicious driver by hash is evidence for "Are they still here?" (confirmed, T1068); a known vulnerable driver,
  or a name-only match, is "possible", with what a false alarm looks like (legitimate hardware and overclocking tools).
- **Misused Windows programs (LOLBAS)**: command lines from live response, startup items, the timeline and the Run box
  history. A match needs the program and its tell-tale switches together (plain "certutil" or "certutil -hashfile" is
  not a match; "certutil -urlcache -f http..." is), and carries LOLBAS's own ATT&CK technique.
- **YARA on unsigned programs**: during the incident trace, the bundled, integrity-checked YARA rules check every
  unsigned program that was running, loaded as a driver or set to start (read only; at most 200 files and 5 minutes);
  results are kept in the run (yara-unsigned.json), with each rule's author. A match counts as "possible", or "likely"
  when the file was running or set to start.
- **Coverage and the Compromise check** list each rule pack's version, or say it is not on the drive, and whether YARA
  on unsigned programs ran.
- **Import tool output**: a new Import screen per case reads the output of other tools into the case: Hayabusa
  timelines (CSV or JSONL), Chainsaw hunt results (CSV or JSON), Plaso psort (l2tcsv or dynamic CSV, UTC) and KAPE
  output folders (the Eric Zimmerman tool CSVs inside: EvtxECmd, PECmd, AmcacheParser, AppCompatCacheParser, LECmd,
  JLECmd, MFTECmd). Files are recognised by their columns, not their names; anything that cannot be read is shown with
  the reason (for example SRUM from KAPE, a Hayabusa JSON timeline, Plaso in a local time zone). Rows for other
  computers are left out. Before anything is read, the originals are copied into the case, made read-only and
  fingerprinted (SHA-256); who ran the tool and on what is required and kept with the import and in the custody log.
- **Rule hits as evidence leads**: Hayabusa and Chainsaw matches become "Detection" timeline records with their level,
  account, address and ATT&CK techniques. The Compromise check uses high and critical hits, but on their own they
  count as "possible" at most, never as proof. Imported event log records (EvtxECmd) count like collected ones.
- **Evidence pack**: adds imports.csv (every imported file with who ran it, on what, and its SHA-256).
- **Compromise check**: a new screen per case that answers three questions in plain English: Was this computer
  accessed by someone else? How did they get in? Are they still here? Each answer has a confidence (Confirmed, Likely,
  Possible, Clear, Can't tell), the MITRE ATT&CK techniques it involves, a "why not higher" line, and its evidence;
  click any piece of evidence for the record, why it counts and what a false alarm would look like, and jump to it in
  Remote access, Startup items or the Timeline. "Clear" is only given when the logs that would show it cover the
  incident window; otherwise the answer is "Can't tell" and says which source was missing. Worked out from records
  already in the case: remote tool sessions checked against the client's IT profiles, Remote Desktop sign-ins from
  outside, live response, startup items, downloads with their Mark of the Web, Run box commands (ClickFix), Quick
  Assist, installs, and bursts of failed sign-ins before a success (password guessing).
- **What to do now**: an ordered checklist built from the answers (disconnect but leave on, capture memory, change
  passwords from a clean device, call the bank, block the attacker's addresses, export the evidence pack before any
  clean-up, turn on the logging that was off). Each tick is kept in the case with who and when, and in the custody log.
- **Make findings from this**: one hypothesis per answer, linked to its evidence records; never made twice.
- **Evidence pack**: adds compromise-check.csv and a "Compromise check" section in the PDF.
- **Timeline**: failed sign-ins (Security 4625) are now records ("Failed sign-in"), with the address and logon type.
- **Live response (always first)**: every incident trace now starts by recording what is happening on the computer
  right now, before anything else touches it, read only: running programs (with SHA-256 and signer), open network
  connections and the program behind each, the DNS cache, ARP neighbours, routes, shared folders and open sessions,
  who is signed in, running services and drivers. Every file is hashed and listed in an acquisition record
  (acquisitions.jsonl: who, when, how, tool hash, files and their SHA-256s, whether it changed the PC); each
  acquisition is added to the case custody log once.
- **Memory capture (optional)**: a new "Memory capture (RAM)" check copies all of memory to the drive with WinPmem
  4.0 after live response. Off unless the technician chooses it; needs administrator and free space of RAM + 1 GB;
  the check says why when it cannot run. It is the one step that changes the examined computer (WinPmem loads its
  signed driver for the capture and removes it; Windows records System 7045), and every record says so. WinPmem is
  fetched from its maker in Settings > Components and runs only when its SHA-256 matches the one pinned in the
  components list; it is never in the repositories.
- **Remote access: "Running when traceCORE arrived"**: remote tools that were running at collection, with their PID,
  folder, start time and open connections (an open connection means someone may still be connected). When the same
  product is there twice (your IT and someone else's), the instance ID in the program's folder decides which one is
  running; each tool's state line now includes the live result.
- **Timeline**: live response adds "Program running" (at its start time; Microsoft-signed Windows programs left
  out), "Connection open" and "Signed in at collection" records; they are kept even when outside the matter period.
- **Coverage page**: lists live response and memory capture as sources, with what was collected or why it was
  skipped.
- **Evidence pack**: adds acquisitions.csv and a "How the evidence was collected" section in the PDF.
- **Signed updates**: releases now carry `update.json` (every part with its SHA-256), an Ed25519 signature by
  Elemental Enterprise (`update.json.sig`) and a bill of materials (`sbom.cdx.json`, CycloneDX 1.5). traceCORE checks
  the signature with its own checker (no extra software) and refuses a release, or a download, that does not match.
  The Updates screen shows "Verified: signed by Elemental Enterprise". The IT app catalog now updates from the signed
  release; until the first signed release it says that the copy it used was not signed.
- **Automatic tests**: every push runs the script checks and all test suites on the made-up Northwind case.
- **Technician sign-in (internal edition)**: Updates > Private repo access signs a technician in with GitHub
  (device code; read-only access to the private repository). The sign-in is kept encrypted with the drive passphrase
  and can be disconnected at any time; "Download the Elemental IT pack" fetches the private IT profiles pack.
- **What the evidence covers (Coverage page)**: a Coverage button on every case shows, for the newest incident
  trace, how far back each source reached compared with the incident window (Security, System, PowerShell, Remote
  Desktop, Task Scheduler, Defender, DNS and Sysmon logs, the file change journal, SRUM, Prefetch, the firewall log):
  covers the window, starts N days late, switched off, or not there, with plain advice for next time. It also lists
  the logging settings found (process command lines, script block logging, process, sign-in and account auditing,
  Security log size, Remote Desktop, the clock against internet time).
- **Antivirus compatibility record**: per run, the antivirus Windows reported, every traceCORE part it blocked,
  every drive exclusion with the time it was added and removed (or a warning if it was never removed), and a result
  for each part: passed, blocked, needs a check, not tested. Kept across the drive in
  Reports\_compatibility\compatibility.csv.
- **Incident trace**: now records logging settings and retention, read only, in logging-readiness.json (event log
  sizes, state and oldest record; audit policy; logging policies; firewall logging; Sysmon; USN journal size;
  Remote Desktop), and the oldest time the file change journal reaches (usn-coverage.json).
- **Evidence pack**: adds coverage.csv and a "What the evidence covers" section in the PDF, so a reader sees the gaps
  beside the findings and "nothing found" is never read as "nothing happened".
- **Timeline screen**: a Timeline button on every case opens one sorted timeline of everything the case holds.
  Filter by what happened, account and source; search any text; records per hour drawn above the list with the
  incident window shaded; click an hour to zoom in to the minute. Each record opens with its source, UTC time, the
  time as its source wrote it, and any warning (clock moved, back-dated file, time zone not known). Pin records to
  the case, tag them (key event, attacker, user, our IT, follow up), write a note for the report, or make a finding
  from one. Pins, tags and notes are kept beside the evidence, never in it; pins are recorded in the custody log.
- **Evidence pack for police and insurers**: writes README.txt, timeline.csv (every record, spreadsheet-safe, with
  pins, tags and notes), key-records.pdf (summary, authority and consent, pinned records with notes, every record
  with a time warning, how to check the pack), sources-sha256.csv (every source file with its SHA-256),
  custody.jsonl and SHA256SUMS.txt. The export and the SHA-256 of SHA256SUMS.txt go into the custody log.
- **Faster merge**: rebuilding a matter's records now runs in compiled code with the same time-zone and
  clock-change rules (a million records in about 16 s; tested to give exactly the same result as before).
- **Fix**: the index now keeps each record's place in its source, and reads spreadsheet-safe cells back unchanged.
- **Unified timeline engine**: each matter's timeline now also takes files created, renamed and deleted (USN
  change journal, repeated writes merged per file per minute), file creation times from the master file table
  (MFTECmd, when the forensic toolkit ran) with a back-dating (timestomp) check, programs Windows recorded in Amcache
  (copied raw by the NTFS reader and read on the drive by traceCORE's own hive reader), startup items, AnyDesk and
  TeamViewer connection logs, and the case's email checks. Clock checks: the trace now collects "system time
  changed" events and, when online, compares the PC's clock with internet time; records written while the clock was
  off keep their time and say what the real time was about. A sorted index answers filters, text search, paging and
  hourly counts: a two-hour window from a million records in about 20 ms.
- **Startup items (persistence explorer)**: a new screen per case listing everything set to start automatically in 12
  places Windows starts programs from (Run keys, services, scheduled tasks, startup folders, WMI subscriptions,
  Winlogon, Image File Execution Options, per-user COM overrides, BITS jobs, browser extensions, Office add-ins, LSA,
  AppInit and print monitors). Each item is checked for its signature and hash, compared with the client's IT profiles,
  and given plain reasons when it needs review: encoded or hidden PowerShell, Windows look-alikes outside the Windows
  folder, unsigned programs in folders any program can write to, fake Microsoft tasks, sign-in screen back doors,
  extensions outside the web store that read every site. Microsoft items are kept but shown quietly. Collected read
  only by the incident trace into persistence.json; older traces fall back to what they kept.
- **Remote access audit**: a new screen per case listing every remote tool the incident trace found (catalog
  remote-support tools, Quick Assist, Remote Desktop), each checked against the client's IT profiles: your IT, same
  product but not your instance, not in your IT, or built into Windows. For the selected tool: instance, signer, state,
  how it got there, its sessions drawn against the matter's incident window, and every source checked, including those
  that were missing. Reads what the trace preserved (services, installed apps, processes, ScreenConnect sessions,
  AnyDesk and TeamViewer connection logs, Prefetch, Remote Desktop events); one Remote Desktop sign-in seen in several
  logs is counted once. "Make a finding" writes a hypothesis with the sessions linked.
- **IT profiles**: tell traceCORE which tools your own IT runs (ScreenConnect, Defender for Endpoint, Microsoft 365
  and Intune, Edge, Chrome, VMware, Citrix, Webex and more) so they are marked "Your IT" while an attacker's copy of the
  same product is still flagged. Remote-support and management tools only count as yours when their instance matches
  (relay host, tenant, organisation ID, store or server); ordinary apps when signed by the real publisher; Quick Assist
  never. A first-launch wizard detects your tools on a PC you manage (read only). Several profiles, one per IT
  organisation, assigned per client with a default. The app catalog is in `app/itcatalog/catalog.json` and updates from
  this repository; the profiles applied are written to each case's custody log.
- **Findings**: a new Findings screen per case. Each finding is one statement with a status (hypothesis, supported,
  contradicted, inconclusive), why it has that status, other explanations considered, and the records for and against
  it, linked from the matter timeline, the case's incident-trace runs and its email checks. A linked record is kept
  as a snapshot with its source, place in the source and a hash. Supported needs a supporting record and contradicted
  needs one against it. Every change is a new version with a reason; old versions are kept. A reviewer signs as
  themselves (a self-review is shown as one). What the incident trace flags is added as hypotheses for the examiner to
  decide on, never marked supported by the program. Every change goes into the custody log.
- **Authority, scope and consent**: a matter records who authorised the work, how, when, the proof (copied into the
  matter with its SHA-256) and what is in and out of scope; a case records the custodian, who owns the device and the
  basis for examining it. Incident traces and email checks saved into a case are refused until both are filled in.
  A personally owned device needs written consent or a court order. Changes need a reason.
- **Custody log**: every matter and case keeps custody.jsonl, added to and never edited. Each entry carries the hash of
  the one before it, so an edited, removed or reordered entry shows as a broken chain. Logged: case created, opened,
  closed, authority and consent recorded or changed, collection started, email checks, runs linked, antivirus
  exceptions added and removed.
- **Fix-it script** is not written while a case is open, so a case never contains changes made by traceCORE.
- **Spreadsheet-safe CSV files**: cells that start with = + - @ open as plain text in Excel, so evidence text can
  never run as a formula. Plain numbers are untouched, and traceCORE reads its own files back unchanged.
- **Clock changes handled honestly**: a time that did not happen (clocks went forward) is held with a reason instead
  of silently losing its UTC time; a time that happened twice (clocks went back) is flagged with both readings.
- **Northwind test evidence** (made up) and tests for both fixes; threat model in docs/THREAT-MODEL.md.

## 7.3.0

- **Email check** (new): checks one email offline – .eml, Outlook .msg or pasted headers. Sender checks (SPF, DKIM,
  DMARC) and whether they line up, where it started and its path, every link unwrapped (Safe Links, trackers,
  encoded addresses), Microsoft and Google sign-in traps, real services carrying someone else's message, look-alike
  names, attachments. Green, yellow and red at a glance; saved as one HTML report plus JSON.
- **Online checks** when there is internet: today's mail records, server owner, public blocklists, domain age;
  optional VirusTotal, urlscan (search only) and MXToolbox keys, stored encrypted with a drive passphrase.
  Links are never opened.
- **Mail Intel definitions**: phishing links and domains, criminal server ranges, server owners and remote-access
  tools, downloaded from public sources and updated automatically.
- **Clients › matters › cases**: every run and email check belongs to one case; matter inputs keep their
  fingerprints; a run from the wrong computer is stopped; nothing is shared between clients.
- **Updates** screen; full-window layout with side-by-side panes for Email check, Cases, Updates and Online lookups.

## 7.2.2 - first public release

- New app window (`traceCORE.exe`) with a loading screen, the redesigned screens and an icon-rail layout for small
  windows; the classic windows remain for the screens not moved yet and for Windows PE.
- Incident trace progress on one screen: phases, compact steps, what it is working on, what needs attention, a live
  activity log and a **Stop run** button that ends the run cleanly and keeps what was collected.
- Settings > Components: download Sysinternals, Velociraptor, libpff and bulk_extractor from their makers with one
  click; every file is checked on arrival and before every run.
- Evidence is compressed as it is collected into verified ZIPs with a SHA-256 manifest.
- Time limits and live progress for the Sysinternals checks; the computer is kept awake during a run and any sleep
  is recorded.
- Fixes: long paths in browser-tool output, the tamper review from a drive root, fragmented registry hives copying
  as 0 bytes, progress reading under Windows PowerShell 5.1, one preflight at a time.
