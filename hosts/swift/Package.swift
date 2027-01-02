// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "FerroWebConnectors",
    platforms: [
        .macOS(.v14),
    ],
    products: [
        .library(name: "FerroWebConnectorsKit", targets: ["FerroWebConnectorsKit"]),
        .library(name: "FerroWebConnectorsOAuth", targets: ["FerroWebConnectorsOAuth"]),
        .library(name: "FerroWebAccounts", targets: ["FerroWebAccounts"]),
        .library(name: "FerroWebConnectorsAgent", targets: ["FerroWebConnectorsAgent"]),
        .library(name: "FerroWebConnectorsMCP", targets: ["FerroWebConnectorsMCP"]),
        .library(name: "FerroWebConnectorsMobbin", targets: ["FerroWebConnectorsMobbin"]),
        .library(name: "FerroWebConnectorsUI", targets: ["FerroWebConnectorsUI"]),
    ],
    targets: [
        .target(
            name: "FerroWebConnectorsKit"
        ),
        .target(
            name: "FerroWebConnectorsOAuth",
            dependencies: ["FerroWebConnectorsKit"]
        ),
        .target(
            name: "FerroWebAccounts",
            dependencies: ["FerroWebConnectorsKit", "FerroWebConnectorsOAuth"]
        ),
        .target(
            name: "FerroWebConnectorsAgent",
            dependencies: ["FerroWebConnectorsKit", "FerroWebConnectorsOAuth"]
        ),
        .target(
            name: "FerroWebConnectorsMCP",
            dependencies: ["FerroWebConnectorsKit", "FerroWebConnectorsOAuth"]
        ),
        .target(
            name: "FerroWebConnectorsMobbin",
            dependencies: ["FerroWebConnectorsKit", "FerroWebConnectorsOAuth", "FerroWebConnectorsMCP"]
        ),
        .target(
            name: "FerroWebConnectorsUI",
            dependencies: [
                "FerroWebConnectorsKit",
                "FerroWebConnectorsOAuth",
                "FerroWebConnectorsMobbin",
            ]
        ),
        .target(
            name: "FerroWebConnectorsTestSupport",
            dependencies: ["FerroWebConnectorsKit", "FerroWebConnectorsOAuth"],
            path: "Tests/FerroWebConnectorsTestSupport"
        ),
        .testTarget(
            name: "FerroWebConnectorsKitTests",
            dependencies: ["FerroWebConnectorsKit"]
        ),
        .testTarget(
            name: "FerroWebConnectorsOAuthTests",
            dependencies: ["FerroWebConnectorsOAuth", "FerroWebConnectorsKit", "FerroWebConnectorsTestSupport"]
        ),
        .testTarget(
            name: "FerroWebAccountsTests",
            dependencies: ["FerroWebAccounts", "FerroWebConnectorsOAuth", "FerroWebConnectorsKit", "FerroWebConnectorsTestSupport"]
        ),
        .testTarget(
            name: "FerroWebConnectorsAgentTests",
            dependencies: ["FerroWebConnectorsAgent", "FerroWebConnectorsOAuth", "FerroWebConnectorsKit", "FerroWebConnectorsTestSupport"]
        ),
        .testTarget(
            name: "FerroWebConnectorsMCPTests",
            dependencies: ["FerroWebConnectorsMCP", "FerroWebConnectorsOAuth", "FerroWebConnectorsKit", "FerroWebConnectorsTestSupport"]
        ),
        .testTarget(
            name: "FerroWebConnectorsMobbinTests",
            dependencies: ["FerroWebConnectorsMobbin", "FerroWebConnectorsOAuth", "FerroWebConnectorsKit", "FerroWebConnectorsTestSupport"]
        ),
        .testTarget(
            name: "FerroWebConnectorsUITests",
            dependencies: ["FerroWebConnectorsUI", "FerroWebConnectorsKit", "FerroWebConnectorsOAuth", "FerroWebConnectorsMobbin"]
        ),
    ]
)
