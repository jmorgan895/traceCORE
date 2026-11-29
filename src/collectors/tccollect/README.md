# tccollect - traceCORE collector for macOS and Linux (7.5)

Collects macOS or Linux evidence, read-only, into a traceCORE exchange package (`docs/EXCHANGE.md`) that any traceCORE
examiner can verify and add to a case. Swift, Foundation only, no third-party packages. Nothing is installed on the
Mac being examined: the tool runs from the traceCORE drive.

## What it does and does not do

- **Plan from the definitions.** The artifact definitions pack (`app/artifacts/artifacts-pack.json`) and the chosen
  profile decide what is collected; `tccollect plan` shows the list first. Definitions say where evidence is; how it
  is read is fixed in this tool (definitions never carry commands).
- **Order:** running state first (only with `--live`), then files, then the system log.
- **Files** are opened read-only, never through links, hashed while copied and checked again on the drive. Databases
  are copied with their journal, WAL and SHM files; a live copy is not atomic and the package says so.
- **System log:** `log show --style ndjson` with a fixed filter (sign-ins, screen sharing, SSH, sudo, authorisation)
  over `--log-days` (default 7). Marked "partial": it is not the whole log.
- **Running state:** `ps`, `lsof -i`, `netstat -rn`, `who`, `last` with fixed arguments.
- **Coverage:** every source is collected, partial, absent, denied, failed or skipped by scope, with the reason.
  Access macOS refuses (no Full Disk Access, permissions) is recorded as **denied**; it is never worked around.
- **Never:** snapshots, installs, loading or unloading launch items, keychains, cookies, passwords or private keys.
  Messages only with `--private`. The package is not written to the Mac being examined (refused unless
  `--allow-target-volume`, which must be justified in the case notes).

## Build, sign and notarise (on the examiner's Mac; the signing credentials never leave it)

Needs Xcode 15 or later and the Elemental Enterprise Developer ID Application certificate in the login keychain.

```sh
cd src/collectors/tccollect
swift build -c release --arch arm64 --arch x86_64          # one universal binary for Apple silicon and Intel
BIN=.build/apple/Products/Release/tccollect
codesign --force --options runtime --timestamp --sign "Developer ID Application: <name> (<team id>)" "$BIN"
ditto -c -k --keepParent "$BIN" tccollect.zip
xcrun notarytool submit tccollect.zip --keychain-profile "<profile>" --wait   # profile made once with notarytool store-credentials
codesign --verify --strict --verbose=2 "$BIN" && spctl --assess --type execute --verbose "$BIN"
```

A bare command-line binary cannot carry a stapled ticket; Gatekeeper checks notarisation online the first time.
Copy the signed binary to `platform/macos/tccollect` on the drive (Phase H builds this into the release).

## Use

```sh
./tccollect preflight --out /Volumes/TRACECORE/Cases/x              # what this Mac allows; changes nothing
./tccollect plan --profile triage
./tccollect collect --profile triage --examiner "J. Morgan" --case "<case id>" --authority "<how authorised>" \
    --out /Volumes/TRACECORE/Exchange/<computer>_<date>
```

Profiles: triage, bec, wire-fraud, insider, ip-loss, ransomware, account-takeover, remote-access, misconduct.
Options: `--user <name>` (repeat), `--live`, `--private`, `--log-days N` (1 to 30), `--include <definition id>`.
Ctrl-C stops the collection; what was collected is still sealed and the stop is recorded.

traceCORE's window ("Collect from this computer", 7.5 F2) runs the same command with three more options:
`--progress-file F` (one JSON line per source as it goes, and the result; nothing on the screen), `--stop-file F`
(the collection stops when F appears: works when the window asked for administrator rights) and `--owner uid:gid`
(with administrator rights, the finished package is handed to the examiner's account). The window asks the system
for administrator rights only when the examiner ticks the box: macOS shows its own password prompt (osascript), Linux
uses pkexec. traceCORE never sees or keeps the password.

Full Disk Access is a permission the Mac's user grants in System Settings > Privacy & Security; it is not required
for every profile. Without it, Safari history, the TCC databases and Messages are recorded as denied.

## Tests

`dev/tests/maccollect.ps1` builds the tool (Linux or macOS) and runs it on a made-up macOS folder
(`fixtures/northwind/macos/make_macroot.py`) with stand-in programs. `--root` and the `TCCOLLECT_TEST*` settings exist
only for that test and are refused otherwise. These tests are not validation on a Mac: see `lab-test.sh`.

## Linux (7.5 Phase E)

The same tool, built for Linux as one self-contained file per chip (no Swift or other libraries needed on the
computer being examined):

```sh
swift sdk install <static Linux SDK bundle> --checksum <sha256 from swift.org>     # once, on the build machine
swift build -c release --swift-sdk x86_64-swift-linux-musl -Xswiftc -gnone          # -> .build/x86_64-swift-linux-musl/release/tccollect
swift build -c release --swift-sdk aarch64-swift-linux-musl -Xswiftc -gnone         # -> .build/aarch64-swift-linux-musl/release/tccollect
sha256sum .build/*-swift-linux-musl/release/tccollect                               # recorded in the release manifest (Phase H)
```

Linux collects sign-in logs (auth.log / secure, rotated copies kept as they are), syslog / messages, the journal (raw
files plus a filtered journalctl export with the list of boots), wtmp / btmp / lastlog, the audit log (when chosen),
package history (apt, dpkg, dnf), cron, systemd units, desktop autostart, SSH authorised keys, shell history, recent
files and Trash, Firefox and Chrome history; running state (`ps`, `ss`, `ip route`, `ip neigh`, `who`, `last`)
with `--live`; web and Samba server logs only when chosen.

Without root, what the account cannot read is recorded as denied (system logs need root or the adm /
systemd-journal group); it never asks to be run as root. Never collected on any system: /etc/shadow and gshadow,
SSH private and host keys, browser cookies and saved passwords, keychains, NetworkManager Wi-Fi secrets, /proc and
/sys, process environments.

**Offline disk:** `tccollect collect --offline /mnt/evidence --examiner ... --out ...` reads a disk the examiner
mounted read-only (for ext4: `mount -o ro,noload`). Nothing is run; a writable mount is refused unless
`--allow-writable-mount` is given (record why). `--platform macos` reads a Mac disk mounted this way.
