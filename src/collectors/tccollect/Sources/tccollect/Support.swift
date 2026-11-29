// Small helpers: times, JSON, names that are safe on every OS (same rules as app/exchange/tcx.py), file status.
import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Musl)
import Musl   // static Linux build
#else
import Glibc
#endif

enum Clock {
    static let utc: DateFormatter = { let f = DateFormatter(); f.locale = Locale(identifier: "en_US_POSIX"); f.timeZone = TimeZone(identifier: "UTC"); f.dateFormat = "yyyy-MM-dd HH:mm:ss"; return f }()
    static let utcMs: DateFormatter = { let f = DateFormatter(); f.locale = Locale(identifier: "en_US_POSIX"); f.timeZone = TimeZone(identifier: "UTC"); f.dateFormat = "yyyy-MM-dd HH:mm:ss.SSS"; return f }()
    static let local: DateFormatter = { let f = DateFormatter(); f.locale = Locale(identifier: "en_US_POSIX"); f.dateFormat = "yyyy-MM-dd HH:mm:ss '(UTC'xxx')'"; return f }()
    static let logStart: DateFormatter = { let f = DateFormatter(); f.locale = Locale(identifier: "en_US_POSIX"); f.dateFormat = "yyyy-MM-dd HH:mm:ssZ"; return f }()
    static func now() -> String { utc.string(from: Date()) + " UTC" }
    static func stamp(_ d: Date) -> String { utcMs.string(from: d) + " UTC" }
}

enum JSON {
    static func data(_ o: Any, pretty: Bool = true) -> Data {
        var opt: JSONSerialization.WritingOptions = [.sortedKeys]
        if pretty { opt.insert(.prettyPrinted) }
        if #available(macOS 10.15, *) { opt.insert(.withoutEscapingSlashes) }
        return (try? JSONSerialization.data(withJSONObject: o, options: opt)) ?? Data("{}".utf8)
    }
    static func line(_ o: Any) -> String { String(decoding: data(o, pretty: false), as: UTF8.self) }
}

enum Names {
    static let reserved: Set<String> = Set(["CON", "PRN", "AUX", "NUL"] + (1...9).map { "COM\($0)" } + (1...9).map { "LPT\($0)" })
    /// "" when a package-relative name (forward slashes) is safe on Windows, macOS, Linux and exFAT.
    static func problem(_ rel: String) -> String {
        if rel.isEmpty { return "empty name" }
        if rel.count > 1024 { return "name too long" }
        if rel.unicodeScalars.contains(where: { $0.value < 32 || "<>\"|?*\\:".unicodeScalars.contains($0) }) { return "reserved character" }
        if rel.hasPrefix("/") { return "absolute path" }
        for seg in rel.split(separator: "/", omittingEmptySubsequences: false).map(String.init) {
            if seg.isEmpty || seg == "." || seg == ".." { return "path goes up or has an empty part" }
            if seg.hasSuffix(" ") || seg.hasSuffix(".") { return "part ends with a space or dot" }
            if reserved.contains(seg.split(separator: ".", maxSplits: 1, omittingEmptySubsequences: false).first.map { String($0).uppercased() } ?? "") { return "reserved device name" }
            if seg.utf8.count > 255 { return "part too long" }
        }
        return ""
    }
    /// A safe stand-in for an unsafe part, keeping it readable.
    static func clean(_ seg: String) -> String {
        var s = String(seg.unicodeScalars.map { ($0.value < 32 || "<>\"|?*\\:/".unicodeScalars.contains($0)) ? "_" : Character($0) })
        while s.hasSuffix(" ") || s.hasSuffix(".") { s.removeLast() }
        if s.isEmpty || s == "." || s == ".." { s = "_" }
        if reserved.contains(s.split(separator: ".", maxSplits: 1, omittingEmptySubsequences: false).first.map { String($0).uppercased() } ?? "") { s = "_" + s }
        return String(s.prefix(200))
    }
}

struct FileStat {
    var isLink = false, isDir = false, isFile = false
    var size: Int64 = 0, mode: UInt32 = 0, uid: UInt32 = 0, dev: UInt64 = 0
    var mtime = Date(timeIntervalSince1970: 0), ctime = Date(timeIntervalSince1970: 0), atime = Date(timeIntervalSince1970: 0)
    var birth: Date? = nil

    /// nil + errno when the item cannot be looked at.
    static func of(_ path: String) -> (FileStat?, Int32) {
        var st = stat()
        if lstat(path, &st) != 0 { return (nil, errno) }
        var f = FileStat()
        let fmt = UInt32(st.st_mode) & UInt32(S_IFMT)
        f.isLink = fmt == UInt32(S_IFLNK); f.isDir = fmt == UInt32(S_IFDIR); f.isFile = fmt == UInt32(S_IFREG)
        f.size = Int64(st.st_size); f.mode = UInt32(st.st_mode) & 0o7777; f.uid = UInt32(st.st_uid); f.dev = UInt64(st.st_dev)
        #if canImport(Darwin)
        f.mtime = date(st.st_mtimespec); f.ctime = date(st.st_ctimespec); f.atime = date(st.st_atimespec); f.birth = date(st.st_birthtimespec)
        #else
        f.mtime = date(st.st_mtim); f.ctime = date(st.st_ctim); f.atime = date(st.st_atim)
        #endif
        return (f, 0)
    }
    private static func date(_ t: timespec) -> Date { Date(timeIntervalSince1970: Double(t.tv_sec) + Double(t.tv_nsec) / 1e9) }
}

/// Runs a fixed program with fixed arguments (no shell). Output goes to a file; returns exit code and first error line.
enum Runner {
    static func run(_ exe: String, _ args: [String], to out: URL, timeout: TimeInterval) -> (Int32, String) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: exe)
        p.arguments = args
        p.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "en_US.UTF-8"]
        guard FileManager.default.createFile(atPath: out.path, contents: nil), let fh = try? FileHandle(forWritingTo: out) else { return (-1, "cannot write the output file") }
        let errURL = out.appendingPathExtension("stderr")
        guard FileManager.default.createFile(atPath: errURL.path, contents: nil), let eh = try? FileHandle(forWritingTo: errURL) else { try? fh.close(); return (-1, "cannot write the error file") }
        defer { try? FileManager.default.removeItem(at: errURL) }
        p.standardOutput = fh; p.standardError = eh; p.standardInput = FileHandle.nullDevice   // files, not pipes: a full pipe would stall the program
        do { try p.run() } catch { try? fh.close(); try? eh.close(); return (-1, "\(exe) could not be started: \(error.localizedDescription)") }
        let deadline = Date().addingTimeInterval(timeout)
        while p.isRunning && Date() < deadline { usleep(100_000) }
        if p.isRunning { p.terminate(); try? fh.close(); try? eh.close(); return (-2, "stopped after \(Int(timeout)) seconds") }
        try? fh.close(); try? eh.close()
        let e = (try? String(contentsOf: errURL, encoding: .utf8)) ?? ""
        return (p.terminationStatus, e.split(separator: "\n").first.map(String.init) ?? "")
    }
}
