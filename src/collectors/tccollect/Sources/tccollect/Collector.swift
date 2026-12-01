// What to collect (from the artifact definitions), the checks before collecting, and the collection itself.
// Read-only: files are opened read-only and never followed through links; commands are fixed programs with fixed
// arguments; nothing is installed, loaded, unloaded or changed. Access macOS refuses is recorded as "denied".
import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Musl)
import Musl   // static Linux build
#else
import Glibc
#endif

struct Options {
    var root = "/"                 // the Mac's root; a made-up folder in tests (then the test-only settings below apply)
    var out = ""                   // package folder to create (on the traceCORE drive)
    var profile = "triage"
    var users: [String] = []       // empty = every user folder in /Users
    var include: [String] = []     // definition IDs added by the examiner (e.g. a ForensicArtifacts location)
    var live = false               // running state (processes, connections, sessions)
    var privateContent = false     // Messages and other private content
    var logDays = 7
    var examiner = ""
    var caseId = ""
    var evidenceId = ""
    var authority = ""
    var defsPath = ""
    var allowTargetVolume = false
    var offline = false            // --offline <mount>: a disk mounted read-only by the examiner; no commands run
    var allowWritableMount = false
    var platform = Collector.hostPlatform   // "macos" or "linux": which definitions apply
    var progressFile = ""          // traceCORE's window: one JSON line per source as the collection goes (appended)
    var stopFile = ""              // traceCORE's window: the collection stops when this file appears (works when elevated)
    var owner = ""                 // uid:gid that gets the package when run with administrator rights for the window
    var testMode: Bool { root != "/" && !offline }
    var prefixed: Bool { root != "/" }
}

struct Source {
    let def: [String: Any]
    var id: String { def["id"] as? String ?? "" }
    var name: String { def["name"] as? String ?? "" }
    var adapter: String { def["adapter"] as? String ?? "" }
    var sourceType: String { def["source_type"] as? String ?? "" }
    var sensitivity: String { def["sensitivity"] as? String ?? "" }
    var profiles: [String] { def["profiles"] as? [String] ?? [] }
    var defaultCollect: Bool { def["default_collect"] as? Bool ?? false }
    var native: Bool { (def["origin"] as? String ?? "") == "traceCORE" }
    var paths: [(String, [String])] {
        (def["selectors"] as? [[String: Any]] ?? []).compactMap { s in (s["path"] as? String).map { ($0, s["supporting"] as? [String] ?? []) } }
    }
}

struct PlanItem { let source: Source; let selected: Bool; let why: String }

final class Collector {
    var o: Options
    let fm = FileManager.default
    var pack: [String: Any] = [:]
    var packSha = ""
    var cancelled = false
    var log: [String] = []
    var files: [[String: Any]] = []
    var coverage: [[String: Any]] = []
    var errors: [String] = []
    var stage = URL(fileURLWithPath: "/")
    var written = Set<String>()

    init(_ o: Options) { self.o = o }

    func progress(_ e: [String: Any]) {
        guard !o.progressFile.isEmpty else { return }
        Collector.appendLine(o.progressFile, JSON.line(e))
    }
    static func appendLine(_ path: String, _ line: String) {
        let fd = open(path, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW, 0o644)
        guard fd >= 0 else { return }
        let d = Array((line + "\n").utf8); _ = d.withUnsafeBytes { write(fd, $0.baseAddress, $0.count) }; close(fd)
    }
    func say(_ s: String) { log.append(Clock.now() + "  " + s); if o.progressFile.isEmpty { FileHandle.standardError.write(Data((s + "\n").utf8)) } }

    // ------------------------------------------------------------ definitions
    func loadDefinitions() throws {
        var p = o.defsPath
        if p.isEmpty {
            let exe = URL(fileURLWithPath: CommandLine.arguments[0]).resolvingSymlinksInPath().deletingLastPathComponent()
            for c in ["../artifacts/artifacts-pack.json", "../../artifacts/artifacts-pack.json", "artifacts-pack.json"] {
                let u = exe.appendingPathComponent(c).standardized
                if fm.fileExists(atPath: u.path) { p = u.path; break }
            }
        }
        guard !p.isEmpty, let d = fm.contents(atPath: p), let j = try? JSONSerialization.jsonObject(with: d) as? [String: Any],
              (j["Kind"] as? String) == "traceCORE artifact definitions" else { throw Fail.refuse("The artifact definitions (artifacts-pack.json) were not found or are not a traceCORE pack. Use --defs.") }
        pack = j; packSha = SHA256.of(d)
    }

    func plan() -> [PlanItem] {
        let defs = (pack["Definitions"] as? [[String: Any]] ?? []).map(Source.init).filter { ($0.def["platform"] as? String) == o.platform }
        return defs.map { s in
            if s.sensitivity == "secret" { return PlanItem(source: s, selected: false, why: "secrets: restricted acquisition only, never by this tool") }
            if o.offline && (s.adapter == "live_response" || s.adapter == "native_log_export") { return PlanItem(source: s, selected: false, why: "offline disk: nothing is run (read the copied logs instead)") }
            if o.include.contains(s.id) { return PlanItem(source: s, selected: true, why: "chosen by the examiner") }
            if !s.native { return PlanItem(source: s, selected: false, why: "location only (not collected unless chosen with --include)") }
            if s.sensitivity == "private-content" && !o.privateContent { return PlanItem(source: s, selected: false, why: "private content: not chosen (--private)") }
            if s.adapter == "live_response" && !o.live { return PlanItem(source: s, selected: false, why: "running state: not chosen (--live)") }
            if !s.profiles.contains(o.profile) && !(s.sensitivity == "private-content" && o.privateContent) && !(s.adapter == "live_response" && o.live) {
                return PlanItem(source: s, selected: false, why: "not in the \(o.profile) profile")
            }
            return PlanItem(source: s, selected: true, why: "in the \(o.profile) profile")
        }
    }

    // ------------------------------------------------------------ preflight (changes nothing)
    func target(_ p: String) -> String { o.prefixed ? (o.root as NSString).appendingPathComponent(p) : p }
    var macOS: Bool { o.platform == "macos" }
    var place: String { macOS ? "Mac" : "computer" }
    static var hostPlatform: String {
        #if os(macOS)
        return "macos"
        #else
        return "linux"
        #endif
    }

    func preflight() -> [String: Any] {
        var r: [String: Any] = [:]
        var u = utsname(); uname(&u)
        let machine = withUnsafeBytes(of: &u.machine) { String(decoding: $0.prefix(while: { $0 != 0 }), as: UTF8.self) }
        r["Collector"] = ["Tool": "tccollect", "Version": Version.text, "Arch": machine, "Pid": Int(getpid())]
        r["Host"] = ProcessInfo.processInfo.hostName
        r["Administrator"] = getuid() == 0
        r["TestMode"] = o.testMode
        r["Platform"] = o.platform
        r["Offline"] = o.offline
        r["TimeZone"] = zoneOfTarget()
        if o.offline || !macOS {
            r["RootReadOnly"] = Collector.readOnlyMount(o.root)
        }
        if !macOS {
            let rel = (try? String(contentsOfFile: target("/etc/os-release"), encoding: .utf8)) ?? ""
            for line in rel.split(separator: "\n") where line.hasPrefix("PRETTY_NAME=") || line.hasPrefix("VERSION_ID=") || line.hasPrefix("ID=") {
                let kv = line.split(separator: "=", maxSplits: 1); r["OsRelease_" + String(kv[0])] = String(kv[1]).trimmingCharacters(in: CharacterSet(charactersIn: "\""))
            }
            r["Version"] = r["OsRelease_PRETTY_NAME"] ?? "unknown Linux"
            r["Systemd"] = fm.fileExists(atPath: target("/run/systemd/system")) || fm.fileExists(atPath: target("/etc/systemd/system"))
            r["Journal"] = fm.fileExists(atPath: target("/var/log/journal")) ? "kept on disk (/var/log/journal)" : (fm.fileExists(atPath: target("/run/log/journal")) ? "volatile (/run/log/journal, lost at reboot)" : "none found")
            if !o.offline {
                r["Kernel"] = withUnsafeBytes(of: &u.release) { String(decoding: $0.prefix(while: { $0 != 0 }), as: UTF8.self) }
                r["BootId"] = ((try? String(contentsOfFile: target("/proc/sys/kernel/random/boot_id"), encoding: .utf8)) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                r["Container"] = fm.fileExists(atPath: target("/.dockerenv")) || fm.fileExists(atPath: target("/run/.containerenv")) ? "yes (inside a container: only the container is seen)" : "no sign of a container"
                r["SELinux"] = ((try? String(contentsOfFile: target("/sys/fs/selinux/enforce"), encoding: .utf8)).map { $0.hasPrefix("1") ? "enforcing" : "permissive" }) ?? "not present"
                r["AppArmor"] = ((try? String(contentsOfFile: target("/sys/module/apparmor/parameters/enabled"), encoding: .utf8)).map { $0.hasPrefix("Y") ? "enabled" : "disabled" }) ?? "not present"
            }
        }
        if macOS {
        #if os(macOS)
        r["OsVersion"] = ProcessInfo.processInfo.operatingSystemVersionString
        r["Chip"] = machine == "arm64" ? "Apple silicon" : "Intel"
        r["FileVault"] = quick("/usr/bin/fdesetup", ["status"])
        r["Build"] = quick("/usr/bin/sw_vers", ["-buildVersion"])
        r["Version"] = quick("/usr/bin/sw_vers", ["-productVersion"])
        var sf = statfs()
        if statfs(o.root, &sf) == 0 { r["RootFileSystem"] = withUnsafeBytes(of: &sf.f_fstypename) { String(decoding: $0.prefix(while: { $0 != 0 }), as: UTF8.self) } }
        #else
        r["OsVersion"] = ProcessInfo.processInfo.operatingSystemVersionString
        #endif
        } else {
            r["OsVersion"] = r["Version"]
        }
        if macOS {
            // Full Disk Access: can the system TCC database be opened for reading? (opened read-only and closed at once)
            let tcc = target("/Library/Application Support/com.apple.TCC/TCC.db")
            let fd = deny(tcc) == nil ? open(tcc, O_RDONLY | O_NOFOLLOW) : -1
            if fd >= 0 { close(fd); r["FullDiskAccess"] = "yes" }
            else { let e = deny(tcc) ?? errno; r["FullDiskAccess"] = (e == EPERM || e == EACCES) ? "no (macOS refused; Safari history, TCC and Messages will be denied)" : "unknown (\(String(cString: strerror(e))))" }
        }
        // Destination
        let outParent = URL(fileURLWithPath: o.out).deletingLastPathComponent().path
        if let a = try? fm.attributesOfFileSystem(forPath: outParent) { r["DestinationFreeBytes"] = (a[.systemFreeSize] as? NSNumber)?.int64Value ?? 0 }
        let (ds, _) = FileStat.of(outParent), (rs, _) = FileStat.of(o.root)
        r["DestinationOnTargetVolume"] = ds != nil && rs != nil && ds!.dev == rs!.dev
        return r
    }

    /// The examined computer's time zone (IANA name) from /etc/localtime (a link into zoneinfo) or /etc/timezone.
    /// Classic Linux text logs carry local times without a zone; the reader needs this to place them.
    func zoneOfTarget() -> String {
        if let l = try? fm.destinationOfSymbolicLink(atPath: target("/etc/localtime")), let r = l.range(of: "zoneinfo/") { return String(l[r.upperBound...]) }
        let t = ((try? String(contentsOfFile: target("/etc/timezone"), encoding: .utf8)) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        return t.isEmpty ? "" : t
    }

    /// true when the file system holding path is mounted read-only.
    static func readOnlyMount(_ path: String) -> Bool {
        var v = statvfs()
        guard statvfs(path, &v) == 0 else { return false }
        return (UInt(v.f_flag) & UInt(ST_RDONLY)) != 0
    }

    func quick(_ exe: String, _ args: [String]) -> String {
        let tmp = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("tccollect-\(UUID().uuidString)")
        defer { try? fm.removeItem(at: tmp) }
        let (c, e) = Runner.run(exe, args, to: tmp, timeout: 20)
        if c != 0 { return "not read (\(e.isEmpty ? "exit \(c)" : e))" }
        return ((try? String(contentsOf: tmp, encoding: .utf8)) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
    }

    // ------------------------------------------------------------ test-only: refused access in a made-up folder
    func deny(_ path: String) -> Int32? {
        guard o.testMode, let d = ProcessInfo.processInfo.environment["TCCOLLECT_TEST_DENY"], !d.isEmpty else { return nil }
        return d.split(separator: ",").contains(where: { path.contains($0) }) ? EPERM : nil
    }

    // ------------------------------------------------------------ users and paths
    func homes() -> [(String, String)] {
        let home = macOS ? "/Users" : "/home"
        let base = target(home)
        let names = ((try? fm.contentsOfDirectory(atPath: base)) ?? []).sorted().filter { n in
            !n.hasPrefix(".") && n != "Shared" && n != "Guest" && (o.users.isEmpty || o.users.contains(n))
        }
        return names.compactMap { n in
            let (st, _) = FileStat.of((base as NSString).appendingPathComponent(n))
            return (st?.isDir ?? false) ? (n, home + "/" + n) : nil
        }
    }

    /// Every concrete path a selector names, for every user when it uses {home}/{user}. "*" matches within one part.
    func expand(_ pattern: String) -> [(path: String, user: String)] {
        var bases: [(String, String)] = []
        if pattern.contains("{home}") || pattern.contains("{user}") {
            for (u, h) in homes() { bases.append((pattern.replacingOccurrences(of: "{home}", with: h).replacingOccurrences(of: "{user}", with: u), u)) }
        } else { bases.append((pattern, "")) }
        var out: [(String, String)] = []
        for (p, u) in bases {
            var cur = ["/"]
            for part in p.split(separator: "/").map(String.init) {
                var next: [String] = []
                for c in cur {
                    if part.contains("*") {
                        let names = (try? fm.contentsOfDirectory(atPath: target(c))) ?? []
                        for n in names.sorted() where wildcard(n, part) { next.append((c as NSString).appendingPathComponent(n)) }
                    } else { next.append((c as NSString).appendingPathComponent(part)) }
                }
                cur = next
            }
            out.append(contentsOf: cur.map { ($0, u) })
        }
        return out
    }

    func wildcard(_ s: String, _ p: String) -> Bool {
        let parts = p.components(separatedBy: "*")
        guard s.hasPrefix(parts.first!), s.count >= parts.joined().count else { return false }
        var rest = Substring(s.dropFirst(parts.first!.count))
        for (i, mid) in parts.dropFirst().enumerated() {
            if i == parts.count - 2 { return rest.hasSuffix(mid) }
            guard let r = rest.range(of: mid) else { return false }
            rest = rest[r.upperBound...]
        }
        return true
    }

    // ------------------------------------------------------------ copying
    enum Got { case copied, absent, denied(String), skipped(String), failed(String) }

    func relName(_ original: String, prefix: String = "") -> String {
        var segs = original.split(separator: "/").map(String.init)
        if Names.problem(segs.joined(separator: "/")) != "" { segs = segs.map(Names.clean) }
        var rel = "files/" + prefix + segs.joined(separator: "/")
        var n = 2
        while written.contains(rel.lowercased()) { rel = "files/" + prefix + segs.joined(separator: "/") + "~\(n)"; n += 1 }
        return rel
    }

    static let neverPatterns = ["/etc/shadow", "/etc/gshadow", "/etc/shadow-", "/etc/gshadow-", "/etc/sudoers", "/.ssh/id_", "/etc/ssh/ssh_host_", "/proc/", "/sys/",
                                "/etc/NetworkManager/system-connections/", "/Library/Keychains/", "/private/var/db/SystemPolicyConfiguration", "/var/db/dslocal/nodes/Default/users/",
                                "/Cookies", "/Login Data", "/key4.db", "/logins.json", "/cookies.sqlite"]
    func never(_ original: String) -> Bool {
        if original.hasSuffix("_key") && original.contains("/.ssh/") { return true }
        return Collector.neverPatterns.contains { original.contains($0) || original.hasPrefix($0.trimmingCharacters(in: CharacterSet(charactersIn: "/")).isEmpty ? "//" : $0) }
    }

    func copyFile(_ original: String, defId: String, user: String, maxBytes: Int64 = 2 << 30) -> Got {
        if never(original) { return .skipped("never collected (secrets or system internals)") }
        let src = target(original)
        if let e = deny(src) { return .denied(String(cString: strerror(e))) }
        let (st, e) = FileStat.of(src)
        guard let s = st else { return e == ENOENT || e == ENOTDIR ? .absent : (e == EPERM || e == EACCES ? .denied(String(cString: strerror(e))) : .failed(String(cString: strerror(e)))) }
        if s.isLink { return .skipped("link, not followed") }
        if !s.isFile { return .skipped("not a regular file") }
        if s.size > maxBytes { return .skipped("larger than \(maxBytes / 1_048_576) MB") }
        let fd = open(src, O_RDONLY | O_NOFOLLOW)
        if fd < 0 { let er = errno; return er == EPERM || er == EACCES ? .denied(String(cString: strerror(er))) : .failed(String(cString: strerror(er))) }
        defer { close(fd) }
        let rel = relName(original)
        let dst = stage.appendingPathComponent(rel)
        do { try fm.createDirectory(at: dst.deletingLastPathComponent(), withIntermediateDirectories: true) } catch { return .failed("cannot write to the drive: \(error.localizedDescription)") }
        let ofd = open(dst.path, O_WRONLY | O_CREAT | O_EXCL, 0o644)
        if ofd < 0 { return .failed("cannot write to the drive: \(String(cString: strerror(errno)))") }
        var h = SHA256(), size: Int64 = 0
        var buf = [UInt8](repeating: 0, count: 1 << 20)
        while true {
            let n = buf.withUnsafeMutableBytes { read(fd, $0.baseAddress, $0.count) }
            if n < 0 { close(ofd); return .failed("read error: \(String(cString: strerror(errno)))") }
            if n == 0 { break }
            buf.withUnsafeBytes { p in h.update(UnsafeRawBufferPointer(rebasing: p[0..<n])); _ = write(ofd, p.baseAddress, n) }
            size += Int64(n)
        }
        close(ofd)
        let sha = h.hex()
        var check = SHA256()
        if let d = fm.contents(atPath: dst.path) { check.update(d) }
        if check.hex() != sha { return .failed("the copy on the drive does not match what was read") }
        written.insert(rel.lowercased())
        var times: [String: Any] = ["ModifiedUtc": Clock.stamp(s.mtime), "ChangedUtc": Clock.stamp(s.ctime), "AccessedUtc": Clock.stamp(s.atime), "Basis": "file system times as read on the Mac (UTC)", "Precision": "1 ms as written here (file system: 1 ns)"]
        if let b = s.birth { times["CreatedUtc"] = Clock.stamp(b) }
        files.append(["Path": rel, "Size": Int(size), "Sha256": sha, "Original": original, "OriginalTimes": times, "Definition": defId, "Coverage": "collected",
                      "Owner": Int(s.uid), "Mode": String(format: "%o", s.mode), "User": user, "Note": size != s.size ? "size changed while it was read (file in use)" : ""])
        return .copied
    }

    /// A folder: every regular file under it (links not followed), at most 6 levels and 5,000 files.
    func copyTree(_ original: String, defId: String, user: String) -> (Int, Int, [String]) {
        let src = target(original)
        if deny(src) != nil { return (0, 1, ["\(original): denied"]) }
        let (st, e) = FileStat.of(src)
        guard let s = st else { return (0, e == ENOENT ? 0 : 1, e == ENOENT ? [] : ["\(original): \(String(cString: strerror(e)))"]) }
        if !s.isDir { return (0, 0, ["\(original): not a folder"]) }
        var ok = 0, bad = 0, notes: [String] = []
        var stack: [(String, Int)] = [(original, 0)]
        while let (dir, depth) = stack.popLast() {
            if cancelled || ok >= 5000 { if ok >= 5000 { notes.append("stopped at 5,000 files") }; break }
            guard let names = try? fm.contentsOfDirectory(atPath: target(dir)) else { bad += 1; notes.append("\(dir): folder not readable"); continue }
            for n in names.sorted() {
                let p = (dir as NSString).appendingPathComponent(n)
                let (cs, _) = FileStat.of(target(p))
                if cs?.isDir == true && cs?.isLink == false { if depth < 6 { stack.append((p, depth + 1)) } else { notes.append("\(p): deeper than 6 levels, not copied") }; continue }
                switch copyFile(p, defId: defId, user: user) {
                case .copied: ok += 1
                case .absent: break
                case .denied(let w): bad += 1; notes.append("\(p): denied (\(w))")
                case .skipped(let w): notes.append("\(p): \(w)")
                case .failed(let w): bad += 1; notes.append("\(p): \(w)")
                }
            }
        }
        return (ok, bad, notes)
    }

    // ------------------------------------------------------------ fixed commands (running state, system log)
    func program(_ path: String) -> String {
        if o.testMode, let fake = ProcessInfo.processInfo.environment["TCCOLLECT_FAKE_BIN"] { return (fake as NSString).appendingPathComponent((path as NSString).lastPathComponent) }
        return path
    }

    func runInto(_ label: String, _ exe: String, _ args: [String], rel: String, defId: String, timeout: TimeInterval) -> Got {
        let dst = stage.appendingPathComponent(rel)
        try? fm.createDirectory(at: dst.deletingLastPathComponent(), withIntermediateDirectories: true)
        let started = Date()
        let (code, err) = Runner.run(program(exe), args, to: dst, timeout: timeout)
        if code != 0 {
            try? fm.removeItem(at: dst)
            return err.lowercased().contains("not permitted") || err.lowercased().contains("must be run as root") ? .denied(err) : .failed(err.isEmpty ? "exit \(code)" : err)
        }
        guard let d = fm.contents(atPath: dst.path) else { return .failed("output not readable") }
        written.insert(rel.lowercased())
        files.append(["Path": rel, "Size": d.count, "Sha256": SHA256.of(d), "Original": "\(exe) \(args.joined(separator: " "))", "Definition": defId, "Coverage": "collected",
                      "OriginalTimes": ["ProducedUtc": Clock.stamp(started), "Basis": "time the command ran on the Mac (its own clock)", "Precision": "1 ms"], "Note": label])
        return .copied
    }

    /// The first of a fixed list of locations where a program exists (never searched for along PATH).
    func locate(_ candidates: [String]) -> String? {
        if o.testMode, ProcessInfo.processInfo.environment["TCCOLLECT_FAKE_BIN"] != nil { return candidates.first }
        return candidates.first { fm.isExecutableFile(atPath: $0) }
    }

    func liveState(_ s: Source) -> (String, String) {
        let spec: [(String, [String], [String])] = macOS ? [
            ("processes", ["/bin/ps"], ["-axo", "pid,ppid,user,lstart,command"]),
            ("network connections", ["/usr/sbin/lsof"], ["-nP", "-i"]),
            ("routes", ["/usr/sbin/netstat"], ["-rn"]),
            ("signed-in users", ["/usr/bin/who"], []),
            ("recent logins", ["/usr/bin/last"], ["-50"])] : [
            ("processes", ["/usr/bin/ps", "/bin/ps"], ["-eo", "pid,ppid,user,lstart,args"]),
            ("network connections", ["/usr/bin/ss", "/usr/sbin/ss", "/bin/ss", "/sbin/ss"], ["-tunap"]),
            ("routes", ["/usr/sbin/ip", "/usr/bin/ip", "/sbin/ip", "/bin/ip"], ["route", "show", "table", "all"]),
            ("neighbours", ["/usr/sbin/ip", "/usr/bin/ip", "/sbin/ip", "/bin/ip"], ["neigh", "show"]),
            ("signed-in users", ["/usr/bin/who", "/bin/who"], []),
            ("recent logins", ["/usr/bin/last", "/bin/last"], ["-F", "-w", "-n", "100"])]
        var cmds: [(String, String, [String])] = []
        var notes: [String] = []
        for (label, cand, args) in spec { if let e = locate(cand) { cmds.append((label, e, args)) } else { notes.append("\(label): \((cand.first! as NSString).lastPathComponent) is not on this \(place) (not installed)") } }
        var ok = 0
        for (label, exe, args) in cmds {
            if cancelled { break }
            let name = (exe as NSString).lastPathComponent + (args.first.map { ["route", "neigh"].contains($0) ? "-" + $0 : "" } ?? "")
            switch runInto(label, exe, args, rel: "files/live/" + name + ".txt", defId: s.id, timeout: 60) {
            case .copied: ok += 1
            case .denied(let w): notes.append("\(label): denied (\(w))")
            case .failed(let w), .skipped(let w): notes.append("\(label): \(w)")
            case .absent: break
            }
        }
        return (ok == spec.count ? "collected" : (ok > 0 ? "partial" : "failed"), notes.joined(separator: "; "))
    }

    func systemLog(_ s: Source) -> (String, String) {
        if !macOS { return journal(s) }
        let start = Clock.logStart.string(from: Date().addingTimeInterval(-Double(o.logDays) * 86400))
        let predicate = "process IN {\"loginwindow\", \"sshd\", \"sshd-session\", \"sudo\", \"screensharingd\", \"authd\", \"SecurityAgent\"} OR subsystem == \"com.apple.Authorization\""
        let r = runInto("system log, \(o.logDays) days, fixed filter", "/usr/bin/log", ["show", "--style", "ndjson", "--info", "--start", start, "--predicate", predicate], rel: "files/unified-log/signins-remote-sudo.ndjson", defId: s.id, timeout: 900)
        switch r {
        case .copied: return ("partial", "filtered export of \(o.logDays) days (sign-ins, screen sharing, SSH, sudo, authorisation), not the whole log")
        case .denied(let w): return ("denied", w)
        case .failed(let w), .skipped(let w): return ("failed", w)
        case .absent: return ("absent", "")
        }
    }

    func journal(_ s: Source) -> (String, String) {
        guard let jc = locate(["/usr/bin/journalctl", "/bin/journalctl"]) else { return ("unsupported", "no systemd journal on this computer (journalctl not present); the text logs are collected instead") }
        let since = Clock.utc.string(from: Date().addingTimeInterval(-Double(o.logDays) * 86400))
        var notes: [String] = []
        if case .copied = runInto("boots known to the journal", jc, ["--list-boots", "--no-pager", "-o", "json", "--utc"], rel: "files/journal-export/boots.json", defId: s.id, timeout: 120) {} else { notes.append("list of boots not read") }
        let matches = ["sshd", "sshd-session", "sudo", "su", "systemd-logind", "NetworkManager", "cron", "CRON", "crond", "useradd", "usermod", "userdel", "groupadd", "passwd", "login", "gdm-session-worker", "xrdp", "xrdp-sesman"].map { "_COMM=" + $0 }
        let r = runInto("journal, \(o.logDays) days, fixed filter", jc, ["--no-pager", "-o", "json", "--utc", "--since", since + " UTC"] + matches, rel: "files/journal-export/signins-sudo-network.jsonl", defId: s.id, timeout: 900)
        switch r {
        case .copied:
            let note = getuid() == 0 ? "" : "; not run as root: other users' and system entries may be missing"
            return ("partial", "filtered export of \(o.logDays) days (SSH, sudo, su, logind sessions, NetworkManager, cron, user changes), not the whole journal" + note + (notes.isEmpty ? "" : "; " + notes.joined(separator: "; ")))
        case .denied(let w): return ("denied", w)
        case .failed(let w), .skipped(let w): return ("failed", w)
        case .absent: return ("absent", "")
        }
    }

    // ------------------------------------------------------------ the run
    func collect(_ plan: [PlanItem], pre: [String: Any]) throws -> [String: Any] {
        let outURL = URL(fileURLWithPath: o.out)
        if fm.fileExists(atPath: o.out) { throw Fail.refuse("The package folder already exists: \(o.out)") }
        stage = URL(fileURLWithPath: o.out + ".writing")
        if fm.fileExists(atPath: stage.path) { throw Fail.refuse("An unfinished package is in the way: \(stage.path). Move it aside first.") }
        try fm.createDirectory(at: stage.appendingPathComponent("files"), withIntermediateDirectories: true)
        let started = Clock.now()
        var custody: [[String: Any]] = []
        let who = o.examiner, computer = (pre["Host"] as? String) ?? ""
        func addCustody(_ action: String, _ item: String, _ reason: String = "") {
            var e: [String: Any] = ["Seq": custody.count + 1, "TimeUtc": Clock.now(), "TimeLocal": Clock.local.string(from: Date()), "Who": who, "Computer": computer,
                                    "Action": action, "Item": item, "Reason": reason, "Prev": custody.last?["Hash"] as? String ?? "", "Hash": ""]
            e["Hash"] = SHA256.of(["Seq", "TimeUtc", "Who", "Computer", "Action", "Item", "Reason", "Prev"].map { k in (e[k].map { "\($0)" } ?? "") }.joined(separator: "\n"))
            custody.append(e)
        }
        addCustody("Collection started", "profile \(o.profile) on \(computer)", o.authority)
        // order: running state first (it changes fastest), then files, then the system log
        let ordered = plan.filter { $0.selected && $0.source.adapter == "live_response" } + plan.filter { $0.selected && $0.source.adapter != "live_response" && $0.source.adapter != "native_log_export" } + plan.filter { $0.selected && $0.source.adapter == "native_log_export" }
        for item in plan where !item.selected && item.source.native { coverage.append(["Definition": item.source.id, "Name": item.source.name, "Status": "skipped by scope", "Why": item.why]) }
        let locations = plan.filter { !$0.selected && !$0.source.native }
        if !locations.isEmpty { coverage.append(["Definition": "", "Name": "\(locations.count) ForensicArtifacts locations", "Status": "skipped by scope", "Why": "location-only definitions are not collected unless chosen (--include); listed in the definitions pack \(pack["Version"] ?? "")"]) }
        progress(["Event": "start", "Count": ordered.count, "Profile": o.profile, "TimeUtc": started])
        for (n, item) in ordered.enumerated() {
            let s = item.source
            let stageName = s.adapter == "live_response" ? "running state" : (s.adapter == "native_log_export" ? "system log" : "files")
            defer { progress(["Event": "source", "Index": n + 1, "Count": ordered.count, "Id": s.id, "Name": s.name, "Stage": stageName, "Status": (coverage.last?["Status"] as? String) ?? ""]) }
            if !cancelled { progress(["Event": "source", "Index": n + 1, "Count": ordered.count, "Id": s.id, "Name": s.name, "Stage": stageName, "Status": "running"]) }
            if cancelled { coverage.append(["Definition": s.id, "Name": s.name, "Status": "skipped by scope", "Why": "collection stopped by the examiner"]); continue }
            say("Collecting \(s.id) \(s.name)")
            var status = "absent", why = ""
            if s.adapter == "live_response" { (status, why) = liveState(s) }
            else if s.adapter == "native_log_export" { (status, why) = systemLog(s) }
            else {
                var ok = 0, bad = 0, notes: [String] = [], seen = 0
                for (pattern, supporting) in s.paths {
                    for (path, user) in expand(pattern) {
                        seen += 1
                        let (st, _) = FileStat.of(target(path))
                        if st?.isDir == true && st?.isLink == false {
                            let (a, b, n) = copyTree(path, defId: s.id, user: user); ok += a; bad += b; notes += n
                        } else {
                            switch copyFile(path, defId: s.id, user: user) {
                            case .copied:
                                ok += 1
                                for sp in supporting {                  // journal, WAL and SHM beside a database: same moment, same set
                                    let sup = sp.replacingOccurrences(of: "{home}", with: user.isEmpty ? "" : (macOS ? "/Users/" : "/home/") + user).replacingOccurrences(of: "{user}", with: user)
                                    let dir = (path as NSString).deletingLastPathComponent, name = (sup as NSString).lastPathComponent
                                    let real = sup.contains("*") ? (dir as NSString).appendingPathComponent(name) : sup
                                    if case .denied(let w) = copyFile(real, defId: s.id, user: user) { bad += 1; notes.append("\(real): denied (\(w))") }
                                }
                            case .absent: break
                            case .denied(let w): bad += 1; notes.append("\(path): denied (\(w))")
                            case .skipped(let w): notes.append("\(path): \(w)")
                            case .failed(let w): bad += 1; notes.append("\(path): \(w)")
                            }
                        }
                    }
                }
                status = ok > 0 ? (bad > 0 ? "partial" : "collected") : (bad > 0 ? (notes.contains { $0.contains("denied") } ? "denied" : "failed") : "absent")
                if status == "denied" || notes.contains(where: { $0.contains("denied") }) { why = macOS ? "macOS refused access to some items (Full Disk Access or permissions). " : "Permission denied for some items (system logs need root or the adm/systemd-journal group; not worked around). " }
                if s.sourceType == "sqlite" && ok > 0 { why += "Live copy of a database in use: not atomic; journal files copied with it. " }
                why += notes.prefix(20).joined(separator: "; ") + (notes.count > 20 ? "; and \(notes.count - 20) more" : "")
                if status == "absent" && why.isEmpty { why = (seen == 0 && s.paths.allSatisfy { $0.0.contains("{home}") } && homes().isEmpty) ? "no user folders in scope" : "not found on this \(place)" }
            }
            coverage.append(["Definition": s.id, "Name": s.name, "Status": status, "Why": why.trimmingCharacters(in: .whitespaces)])
        }
        let ended = Clock.now()
        if cancelled { errors.append("Collection stopped by the examiner; the package holds what was collected before that.") }
        // the collector's own records, inside the package
        let colDir = stage.appendingPathComponent("files/_collector")
        try fm.createDirectory(at: colDir, withIntermediateDirectories: true)
        for (name, data) in [("preflight.json", JSON.data(pre)), ("collection-log.txt", Data((log.joined(separator: "\n") + "\n").utf8))] {
            let rel = "files/_collector/" + name
            try data.write(to: stage.appendingPathComponent(rel))
            files.append(["Path": rel, "Size": data.count, "Sha256": SHA256.of(data), "Original": "tccollect", "Definition": "", "Coverage": "collected"])
        }
        addCustody("Collection finished", "\(files.count) files; \(coverage.filter { ($0["Status"] as? String) == "denied" }.count) source(s) denied", cancelled ? "stopped by the examiner" : "")
        let users = o.users.isEmpty ? homes().map { $0.0 } : o.users
        let ro = Collector.readOnlyMount(o.root)
        let programs = macOS ? "log, ps, lsof, netstat, who, last" : "journalctl, ps, ss, ip, who, last"
        let method: String = o.offline ? "offline: a disk mounted at \(o.root) by the examiner (" + (ro ? "read-only" : "WRITABLE, confirmed by the examiner") + "); files opened read-only, links not followed, nothing run"
                                       : "live collection, read-only (tccollect: files opened read-only, links not followed, fixed commands only)"
        let scope: String = "profile \(o.profile); users \(users.joined(separator: ", ")); system log \(o.logDays) days" + (o.live ? "; running state" : "") + (o.privateContent ? "; private content" : "")
        let changes: String = o.offline ? "None: the disk was read through a mount; nothing ran on it." : "None made by traceCORE. The programs it ran (" + programs + ") may leave their own traces in the " + place + "'s logs."
        var producer: [String: Any] = ["Tool": "tccollect", "Version": Version.text]
        producer["Arch"] = (pre["Collector"] as? [String: Any])?["Arch"] ?? ""
        producer["Note"] = o.testMode ? "TEST RUN on a made-up folder (--root); not evidence" : ""
        var acq: [String: Any] = ["Os": Collector.hostPlatform, "Computer": computer, "Examiner": o.examiner, "StartUtc": started, "EndUtc": ended]
        acq["Method"] = method; acq["Scope"] = scope; acq["TargetChanges"] = changes; acq["Errors"] = errors
        acq["Administrator"] = pre["Administrator"] ?? false
        if macOS { acq["FullDiskAccess"] = pre["FullDiskAccess"] ?? "" }
        var device = computer
        if o.offline {   // the examined computer's own name, from its disk; the examiner's computer stays in Acquisition
            let hn = ((try? String(contentsOfFile: target("/etc/hostname"), encoding: .utf8)) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            device = hn.isEmpty ? "not known (offline disk without /etc/hostname)" : hn
        }
        var src: [String: Any] = ["Os": o.platform, "Device": device, "Volume": o.root, "Account": users.joined(separator: ", ")]
        src["OsVersion"] = pre["Version"] ?? pre["OsVersion"] ?? ""
        for k in ["Build", "Chip", "FileVault", "Systemd", "Journal", "BootId", "Container", "Kernel", "SELinux", "AppArmor", "TimeZone"] { if let v = pre[k] { src[k] = v } }
        let limits: String = (o.offline ? "Offline collection from a mounted disk: nothing that only exists while the computer runs (running state, volatile journal) is included. "
                                        : "Live collection from a running " + place + ": files in use may change while they are read, and databases are copied with their journals but not atomically. ")
                             + "Not a disk image. Access that was refused is recorded, never worked around. Hashes show the files are unchanged since packaging, not who packaged them."
        var manifest: [String: Any] = ["Format": "traceCORE exchange package", "FormatVersion": 1, "PackageId": UUID().uuidString.lowercased(), "CreatedUtc": Clock.now()]
        manifest["Producer"] = producer; manifest["Acquisition"] = acq; manifest["Source"] = src
        manifest["Case"] = ["CaseId": o.caseId, "EvidenceId": o.evidenceId, "Authority": o.authority]
        manifest["Definitions"] = ["Version": pack["Version"] ?? "", "ContentSha256": pack["ContentSha256"] ?? "", "FileSha256": packSha]
        manifest["Coverage"] = coverage; manifest["Files"] = files; manifest["Limitations"] = limits
        let mdata = JSON.data(manifest)
        try mdata.write(to: stage.appendingPathComponent("manifest.json"))
        addCustody("Package created", "\(files.count) files, \(files.reduce(0) { $0 + (($1["Size"] as? Int) ?? 0) }) bytes")
        addCustody("Package sealed", "manifest.json SHA-256 " + SHA256.of(mdata))
        try Data((custody.map { JSON.line($0) }.joined(separator: "\n") + "\n").utf8).write(to: stage.appendingPathComponent("custody.jsonl"))
        try fm.moveItem(at: stage, to: outURL)
        return ["Ok": true, "Package": o.out, "Files": files.count, "ManifestSha256": SHA256.of(mdata), "Coverage": coverage.filter { !(($0["Definition"] as? String) ?? "").isEmpty }.map { "\($0["Definition"] ?? "") \($0["Status"] ?? "")" }]
    }

}

enum Fail: Error { case refuse(String) }
enum Version { static let text = "7.5.0-dev" }
