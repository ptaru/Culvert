// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "Culvert",
    platforms: [.macOS(.v13), .iOS(.v16)],
    products: [
        .library(name: "Culvert", targets: ["Culvert"])
    ],
    targets: [
        .target(name: "Culvert"),
        .testTarget(name: "CulvertTests", dependencies: ["Culvert"])
    ]
)
