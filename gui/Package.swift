// swift-tools-version:5.9
// Only for Xcode's previews of the app's views (open this file in Xcode). The app itself is built by build-app.sh.
import PackageDescription

let package = Package(
    name: "Ocluso",
    platforms: [.macOS(.v14)],
    targets: [.executableTarget(name: "Ocluso", path: "Sources")]
)
