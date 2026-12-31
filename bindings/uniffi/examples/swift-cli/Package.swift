// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "UnkernelSwiftExample",
    platforms: [
        .macOS(.v13),
    ],
    dependencies: [
        .package(path: "../../swift"),
    ],
    targets: [
        .executableTarget(
            name: "UnkernelSwiftExample",
            dependencies: [
                .product(name: "Unkernel", package: "swift"),
            ],
            path: "Sources/UnkernelSwiftExample"
        ),
    ]
)
