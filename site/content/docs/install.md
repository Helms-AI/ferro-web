# Install Ferro Web

Add the Swift package to a Mac app.

## Get it

Run this in the folder that holds your app’s `Package.swift`:

```sh
git clone --depth 1 --branch v0.3.0 https://github.com/Helms-AI/ferro-web.git && swift build --package-path ferro-web/hosts/swift
```

The package sits in a folder inside the repository, so you can’t add it to Xcode by its web address. Use the copy on your disk.

## Add it to your package

```swift
// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "App",
    platforms: [.macOS(.v14)],
    dependencies: [
        .package(name: "FerroWebConnectors", path: "ferro-web/hosts/swift"),
    ],
    targets: [
        .executableTarget(name: "App", dependencies: [
            .product(name: "FerroWebConnectorsKit", package: "FerroWebConnectors"),
            .product(name: "FerroWebConnectorsOAuth", package: "FerroWebConnectors"),
            .product(name: "FerroWebConnectorsMCP", package: "FerroWebConnectors"),
            .product(name: "FerroWebConnectorsUI", package: "FerroWebConnectors"),
        ]),
    ]
)
```

In an Xcode project, choose File, Add Package Dependencies, Add Local, and pick `ferro-web/hosts/swift`.

## Check that it works

This asks nobody to sign in. Put it in `Sources/App/main.swift`:

```swift
import FerroWebConnectorsKit

for service in try EmbeddedProviderCatalog.providers() {
    print(service.displayName, "-", service.signIn?.kind.rawValue ?? "none")
}
```

`swift run App` prints the twelve services, from `Mobbin - mcp_authorization` to `S3-Compatible - access_key`.

## What you need

- macOS 14 or later
- Swift 6

## The parts

| Product | What it does |
|---|---|
| `FerroWebConnectorsKit` | The list of services, the accounts and Keychain. |
| `FerroWebConnectorsOAuth` | Signing in, renewing and signing out. |
| `FerroWebConnectorsMCP` | Calls the tools of a service. |
| `FerroWebConnectorsUI` | A [ready-made screen](screen). |
| `FerroWebConnectorsMobbin` | Searches Mobbin for screens and flows. |
| `FerroWebConnectorsAgent` | Shares sign-ins between apps, if you write the helper that holds them. |
