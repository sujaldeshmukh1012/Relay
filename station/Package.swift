// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "RelayStation",
    platforms: [.macOS(.v14)],
    products: [.library(name: "StationCore", targets: ["StationCore"])],
    dependencies: [.package(path: "../ios/RelayCore")],
    targets: [
        .target(name: "StationCore", dependencies: [
            .product(name: "RelayProtocol", package: "RelayCore"),
            .product(name: "RelayStore", package: "RelayCore"),
            .product(name: "RelayKit", package: "RelayCore"),
        ]),
        .testTarget(name: "StationCoreTests", dependencies: ["StationCore"]),
    ],
    swiftLanguageModes: [.v5]
)
