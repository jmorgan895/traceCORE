// swift-tools-version:5.9
// traceCORE macOS collector. Foundation only, no third-party packages. Built and signed on the examiner's Mac
// (see README.md); the Linux build exists only to run the tests on made-up macOS folders.
import PackageDescription

let package = Package(
    name: "tccollect",
    platforms: [.macOS(.v12)],
    targets: [
        .executableTarget(name: "tccollect", path: "Sources/tccollect")
    ]
)
