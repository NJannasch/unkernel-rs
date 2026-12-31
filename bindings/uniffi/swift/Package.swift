// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "Unkernel",
    platforms: [
        .macOS(.v13),
        .iOS(.v16),
    ],
    products: [
        .library(
            name: "Unkernel",
            targets: ["Unkernel"]
        ),
    ],
    targets: [
        .binaryTarget(
            name: "UnkernelFFI",
            path: "UnkernelFFI.xcframework"
        ),
        .target(
            name: "Unkernel",
            dependencies: ["UnkernelFFI"],
            path: "Sources/Unkernel"
        ),
    ]
)
