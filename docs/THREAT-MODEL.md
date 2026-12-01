# traceCORE threat model

Version 5, 28 Nov 2026 (live response, memory capture, the compromise check, tool-output imports and rule packs added). Reviewed at the start of every phase that changes collection, updates or storage.

traceCORE runs from a USB drive on a Windows PC that may be compromised, reads evidence from it, and keeps cases
on the drive. This page lists what we protect, who could attack it, and how each risk is handled.

## What we protect

| Asset | Why it matters |
| --- | --- |
| Evidence and case files on the drive | Findings must be repeatable and unchanged since collection |
| The examined PC | traceCORE must not change it beyond what is recorded |
| The technician's secrets | Drive passphrase, API keys, GitHub sign-in |
| Client privacy | Case data must never leave the drive unless the technician exports it |
| The update channel | A fake update would reach every drive |

## Who could attack

- **Malware on the examined PC.** It can see the drive, tamper with files, hide from Windows tools, or feed false data.
- **Hostile evidence.** Emails, logs and files written by an attacker, crafted to break a parser or trick a reader.
- **Someone who finds or steals a drive.**
- **Someone who takes over a download or the GitHub repository.**
- **A technician who misuses the tool** to look at a PC they have no right to examine.

## Risks and controls

| Risk | Control | Status |
| --- | --- | --- |
| Evidence changed after collection | SHA-256 at intake, hash lists per run, originals kept read-only; hash-chained custody log | Built (hash-chained custody log in 7.4) |
| A parser runs attacker code | Evidence is only read as data; nothing from a case file is ever executed; links are never opened; email engine uses only the Python standard library | Built |
| Formula injection in exported CSVs | Cells starting with = + - @ get a leading apostrophe; read back unchanged | Built (7.4) |
| Script or HTML injection in reports | All displayed text is escaped; links are defanged | Built |
| Wrong times from clock changes | Times that did not exist are held; times that happened twice are flagged with both readings; a PC clock moved by hand (4616, Kernel-General 1) or found off from internet time at collection is noted on every affected record with the likely real time | Built (7.4) |
| Back-dated (timestomped) files | A file whose standard-information creation time is earlier than its file-name record is flagged and shown at the file-name time | Built (7.4) |
| Data from another computer mixed into a case | Open-case guard checks the computer name; runs are linked, never moved | Built (7.3) |
| Lies from a compromised PC (rootkits, cleared logs) | Report log-clearing and tampering events; offline examination from WinPE reads the disk without the PC's Windows running | Partly built; logging readiness and retention shown per case and in the evidence pack (7.4) |
| Secrets leaked | Passwords and BitLocker keys never saved or logged (in the main window the key goes straight to Windows' unlock call and is cleared; a test searches every file written and every error for it); API keys encrypted (AES-256 + HMAC, PBKDF2 200k); keys never on the command line | Built |
| Stolen drive | Drive passphrase protects keys; BitLocker To Go recommended for the case partition | Partly built |
| Fake update | Ed25519-signed update manifest; signing happens in a protected GitHub environment after the owner starts it; every download is checked against the signed SHA-256 list; a bill of materials ships with each release | Built (7.4); the key is created once by the owner |
| Antivirus blocks a tool | The block is recorded and reported. Defender exclusions only for the drive's own folders, only with the technician's approval, logged and removed after the run, and stated in the report | Built; every block and exclusion kept in the compatibility record per run and across the drive (7.4) |
| Misuse | Authority, scope and consent recorded before collection; run log on the drive | Built (7.4) |
| An attacker's copy of an IT tool passed off as the client's own | IT profiles match remote-support and management tools on their instance and signer, never on the name; Quick Assist is never marked as yours; a tool without recorded instance details never matches | Built (7.4) |
| Persistence hidden among normal startup items | Every place Windows starts programs from is listed with signature, hash and reasons; Microsoft items are shown, never hidden; names alone never make an item trusted | Built (7.4) |
| An exported pack altered after it leaves the drive | SHA256SUMS.txt covers every file; its own SHA-256 is written to the case custody log at export | Built (7.4) |
| Examiner opinion mixed into evidence | Pins, tags and notes are stored beside the records (timeline-marks.json) and shown as the examiner's; records are never edited | Built (7.4) |
| Volatile evidence lost before collection | Live response always runs first, read only, before any other check: processes (with hashes and signers), connections, DNS and ARP caches, routes, shares, sessions, services and drivers, each file hashed and listed in an acquisition record that goes into the custody log | Built (7.4) |
| A collection step that changes the examined PC | The one step that does (memory capture: WinPmem loads its driver, Windows records System 7045) is off by default, needs administrator and room for all of RAM, runs only a WinPmem whose SHA-256 matches the pinned one, and is recorded as "changed the PC: yes" in the acquisition record, custody log and evidence pack; a skipped capture is recorded with the reason | Built (7.4) |
| A "nothing found" read as "nothing happened" | The compromise check gives "Clear" only when the logs that would show access cover the incident window; otherwise "Can't tell" with the missing source named. Every answer carries its confidence, a "why not higher" line and what a false alarm looks like | Built (7.4) |
| An automated verdict taken as proof | Compromise check answers become findings only as hypotheses, linked to their records, for the examiner to decide on; the check never edits records or changes the computer | Built (7.4) |
| Third-party results of unknown origin mixed into the evidence | Imported tool output must say who ran the tool and on what; the originals are copied in read-only and hashed before reading, the import is in the custody log and listed in the evidence pack; rows for other computers are left out; rule hits count as leads ("possible"), never proof | Built (7.4) |
| A crafted import file | Imported files are only parsed as CSV or JSON text; nothing in them is run; a file that is not recognised by its columns is refused with the reason | Built (7.4) |
| A tampered or wrong rule pack | Packs come only from their makers' addresses over HTTPS; the SHA-256 of each download is kept and shown; a download that is not the feed, or far smaller than it, is refused and the pack already on the drive is kept; a missing pack is stated in Coverage and the Compromise check, never read as "clear" | Built (7.4) |
| Running a scanner on the examined PC | YARA runs only from the drive, only after its files match their recorded fingerprints, only reads the unsigned programs it is given, and is time-limited | Built (7.4) |
| A cloud sign-in token leaked | Microsoft 365 tokens are held in memory only and passed to the collector on its standard input; never written to the drive, logs, cases or diagnostics; forgotten on sign-out or close; the app registration has no secret | Built (7.4) |
| Changing a client's tenant | Only read permissions are requested; the collector issues no write calls; actions in the tenant are left to the client's IT | Built (7.4) |
| Collecting the wrong tenant | The signed-in tenant must own the case's domain or the collection stops before anything is read | Built (7.4) |
| A cloud verdict that blames a traveller | A new-country sign-in is "likely", not "confirmed", until the same address or account changes the account or mailbox; every piece of evidence says what a false alarm looks like (travel, VPN, a new phone, IT changes); verdicts become findings only as hypotheses | Built (7.4) |
| Client data published | Export scripts scrub names and stop if a known client name, IP or address is still present | Built |

## Out of scope

- Proving who sat at the keyboard. Artifacts show what an account or program did, not which person did it.
- Defeating antivirus or EDR. traceCORE never hides from, disables or bypasses security software.
- Court admissibility. traceCORE keeps a checkable record; admissibility needs documented procedure and legal review.


## Portable operation and encryption limits in 7.5

Portable does not mean zero footprint. The operating system can write logs and caches, live collection changes volatile state, and optional memory capture has additional effects. Controlled working files are kept on the drive or approved staging where practical; denied access and endpoint policy are recorded rather than bypassed. Do not disable Gatekeeper, quarantine, noexec or other protection to obtain a demonstration.

Sealed case content is encrypted with age; case labels remain readable and open cases use a plain working copy. Matter inputs and the matter custody log remain plain. Copied report packs are not automatically encrypted. Keep recovery material off the case drive and out of logs, screenshots, diagnostics and repositories. Flash wear levelling limits claims about erasing old plaintext.

Hashes and included chains do not prevent wholesale replacement. A report's original import comparisons and external custody anchor depend on the source case, separately protected. Reports are unsigned; no trusted timestamp or admissibility guarantee is implied. Establish trust in a verifier before running code obtained from an untrusted pack.
