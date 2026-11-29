// tccollect - traceCORE macOS collector (7.5 Phase D1).
//
//   tccollect preflight --out <package folder>                       what this Mac allows; changes nothing
//   tccollect plan      [--profile triage] [--live] [--private] [--include ID ...]
//   tccollect collect   --out <package folder> --examiner <name> [--case ID] [--evidence ID] [--authority text]
//                       [--profile triage] [--user sam ...] [--live] [--private] [--log-days 7] [--include ID ...]
//                       [--defs artifacts-pack.json] [--allow-target-volume]
//                       [--progress-file F] [--stop-file F] [--owner uid:gid]   (traceCORE's window: progress, stop, owner)
//
// The output is a traceCORE exchange package (docs/EXCHANGE.md) that any traceCORE examiner can verify and add to a
// case. The last line printed is one JSON object. Exit codes: 0 done, 1 error, 2 refused before collecting.
import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Musl)
import Musl   // static Linux build
#else
import Glibc
#endif

var stopRequested = false
signal(SIGINT) { _ in stopRequested = true }

func usage() -> Never {
    FileHandle.standardError.write(Data("""
    traceCORE macOS collector \(Version.text)
    usage: tccollect preflight|plan|collect [options]   (see the README beside this tool)

    """.utf8))
    exit(1)
}

var progressFile = ""
func emit(_ o: [String: Any]) {
    let line = JSON.line(o)
    if progressFile.isEmpty { print(line); return }
    var r = o; r["Event"] = "result"; Collector.appendLine(progressFile, JSON.line(r))   // traceCORE's window reads the file
}

var o = Options()
let args = Array(CommandLine.arguments.dropFirst())
guard let cmd = args.first else { usage() }
var i = 1
func value() -> String { i += 1; guard i < args.count else { usage() }; return args[i] }
while i < args.count {
    switch args[i] {
    case "--root": o.root = value()
    case "--out": o.out = value()
    case "--profile": o.profile = value()
    case "--user": o.users.append(value())
    case "--include": o.include.append(value())
    case "--live": o.live = true
    case "--private": o.privateContent = true
    case "--log-days": o.logDays = max(1, min(30, Int(value()) ?? 7))
    case "--examiner": o.examiner = value()
    case "--case": o.caseId = value()
    case "--evidence": o.evidenceId = value()
    case "--authority": o.authority = value()
    case "--defs": o.defsPath = value()
    case "--allow-target-volume": o.allowTargetVolume = true
    case "--offline": o.root = value(); o.offline = true
    case "--allow-writable-mount": o.allowWritableMount = true
    case "--progress-file": o.progressFile = value(); progressFile = o.progressFile
    case "--stop-file": o.stopFile = value()
    case "--owner": o.owner = value()
    case "--platform": let v = value(); guard ["macos", "linux"].contains(v) else { usage() }; o.platform = v
    default: FileHandle.standardError.write(Data("unknown option \(args[i])\n".utf8)); usage()
    }
    i += 1
}
if o.offline {
    var isDir: ObjCBool = false
    if o.root == "/" || !FileManager.default.fileExists(atPath: o.root, isDirectory: &isDir) || !isDir.boolValue { emit(["Ok": false, "Refused": "--offline needs the folder where the examined disk is mounted (not /)."]); exit(2) }
    if !Collector.readOnlyMount(o.root) && !o.allowWritableMount && ProcessInfo.processInfo.environment["TCCOLLECT_TEST"] != "1" {
        emit(["Ok": false, "Refused": "\(o.root) is mounted writable. Mount the examined disk read-only (mount -o ro,noload for ext4), or add --allow-writable-mount and record why."]); exit(2)
    }
}
if o.platform != Collector.hostPlatform && !o.offline && !o.testMode { emit(["Ok": false, "Refused": "--platform \(o.platform) only applies to an offline disk (--offline)."]); exit(2) }
if o.testMode && ProcessInfo.processInfo.environment["TCCOLLECT_TEST"] != "1" {
    emit(["Ok": false, "Refused": "--root is for tests on made-up folders only (set TCCOLLECT_TEST=1)."]); exit(2)
}

if !o.owner.isEmpty {
    let parts = o.owner.split(separator: ":").compactMap { UInt32($0) }
    if parts.count != 2 || o.owner.split(separator: ":").count != 2 { emit(["Ok": false, "Refused": "--owner takes uid:gid."]); exit(2) }
}
let c = Collector(o)
/// With administrator rights for traceCORE's window: the package (and the progress file) go to the examiner's
/// account, so the window can add it to the case. Links are not followed (lchown).
func giveToOwner(_ path: String) {
    guard !o.owner.isEmpty, getuid() == 0 else { return }
    let p = o.owner.split(separator: ":").compactMap { UInt32($0) }; guard p.count == 2 else { return }
    _ = lchown(path, p[0], p[1])
    if let e = FileManager.default.enumerator(atPath: path) { for case let rel as String in e { _ = lchown(path + "/" + rel, p[0], p[1]) } }
}
do {
    try c.loadDefinitions()
    switch cmd {
    case "preflight":
        if o.out.isEmpty { o.out = FileManager.default.currentDirectoryPath + "/x"; c.o = o }
        emit(["Ok": true, "Preflight": c.preflight()])
    case "plan":
        let p = c.plan()
        emit(["Ok": true, "Profile": o.profile, "Definitions": c.pack["Version"] ?? "",
              "Collect": p.filter { $0.selected }.map { ["Id": $0.source.id, "Name": $0.source.name, "Why": $0.why] },
              "Skip": p.filter { !$0.selected && $0.source.native }.map { ["Id": $0.source.id, "Name": $0.source.name, "Why": $0.why] },
              "LocationsOnly": p.filter { !$0.selected && !$0.source.native }.count])
    case "collect":
        guard !o.out.isEmpty, !o.examiner.isEmpty else { emit(["Ok": false, "Refused": "--out and --examiner are required."]); exit(2) }
        let pre = c.preflight()
        if (pre["DestinationOnTargetVolume"] as? Bool) == true && !o.allowTargetVolume && !o.testMode {
            emit(["Ok": false, "Refused": "The package would be written to the Mac being examined. Choose the traceCORE drive (or add --allow-target-volume and record why).", "Preflight": pre]); exit(2)
        }
        let plan = c.plan()
        if plan.filter({ $0.selected }).isEmpty { emit(["Ok": false, "Refused": "Nothing to collect for profile \(o.profile)."]); exit(2) }
        let stopFile = o.stopFile
        let watcher = Thread { while true { if stopRequested || (!stopFile.isEmpty && FileManager.default.fileExists(atPath: stopFile)) { c.cancelled = true }; usleep(200_000) } }
        watcher.start()
        var r = try c.collect(plan, pre: pre)
        r["Cancelled"] = c.cancelled
        giveToOwner(o.out)
        emit(r)
        if !o.progressFile.isEmpty { giveToOwner(o.progressFile) }
    default: usage()
    }
} catch Fail.refuse(let why) {
    emit(["Ok": false, "Refused": why]); exit(2)
} catch {
    emit(["Ok": false, "Error": "\(error)"]); exit(1)
}
