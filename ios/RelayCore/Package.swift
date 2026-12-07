// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "RelayCore",
    platforms: [.iOS(.v16), .macOS(.v13)],
    products: [
        .library(name: "RelayProtocol", targets: ["RelayProtocol"]),
        .library(name: "RelayFabric", targets: ["RelayFabric"]),
        .library(name: "RelayStore", targets: ["RelayStore"]),
        .library(name: "RelayProsp", targets: ["RelayProsp"]),
        .library(name: "RelayBLE", targets: ["RelayBLE"]),
        .library(name: "RelayLinks", targets: ["RelayLinks"]),
        .library(name: "RelayKit", targets: ["RelayKit"]),
        .library(name: "RelayConformance", targets: ["RelayConformance"]),
        .executable(name: "relay-tool", targets: ["relay-tool"]),
    ],
    targets: [
        .target(name: "RelayProtocol"),
        .target(name: "RelayFabric", dependencies: ["RelayProtocol"]),
        .target(name: "RelayStore", dependencies: ["RelayProtocol", "RelayFabric"]),
        .target(name: "RelayProsp", dependencies: ["RelayProtocol"]),
        .target(name: "RelayBLE", dependencies: ["RelayProtocol", "RelayFabric"]),
        .target(name: "RelayLinks"),
        .target(name: "RelayKit", dependencies: ["RelayProtocol", "RelayFabric", "RelayStore", "RelayProsp"]),
        .target(name: "RelayConformance", dependencies: ["RelayProtocol", "RelayFabric", "RelayStore", "RelayProsp", "RelayKit"]),
        .executableTarget(name: "relay-tool", dependencies: ["RelayProtocol", "RelayKit", "RelayStore", "RelayConformance"]),
        .testTarget(name: "RelayProtocolTests", dependencies: ["RelayProtocol", "RelayConformance"]),
        .testTarget(name: "RelayGoldenVectorTests", dependencies: ["RelayProtocol", "RelayFabric", "RelayProsp", "RelayConformance"]),
        .testTarget(name: "RelayProspTests", dependencies: ["RelayProtocol", "RelayProsp", "RelayKit"]),
        .testTarget(name: "RelayFabricTests", dependencies: ["RelayProtocol", "RelayFabric", "RelayStore", "RelayKit"]),
        .testTarget(name: "RelayLinksTests", dependencies: ["RelayLinks"]),
        .testTarget(name: "RelayStoreTests", dependencies: ["RelayProtocol", "RelayFabric", "RelayStore", "RelayKit"]),
    ],
    swiftLanguageModes: [.v5]
)
