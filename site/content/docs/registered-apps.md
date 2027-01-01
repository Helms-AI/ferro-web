# Register your app

Some services want to know your app before they let people in.

## 1. Register it with the service

On the service’s developer page, add this redirect address:

```text
http://127.0.0.1:47821/oauth/callback
```

Dropbox, Figma and Canva compare the whole address. So add the same one with `47822` and `47823`, in case the first port is taken. Google Drive, OneDrive and GitHub accept any port.

The service gives you a client ID. It isn’t a secret.

## 2. Hand the client ID to Ferro Web

```swift
import Foundation
import FerroWebConnectorsKit
import FerroWebConnectorsOAuth

struct MyApps: OAuthAppDirectory {
    func app(forProvider providerID: String) async throws -> OAuthApp? {
        switch providerID {
        case "dropbox": return OAuthApp(clientID: "your-dropbox-client-id")
        default: return nil
        }
    }
    func clientMetadataDocumentURL() async throws -> URL? { nil }
}

func makeSignIn() throws -> ConnectorSignInCoordinator {
    ConnectorSignInCoordinator(environment: SignInEnvironment(
        providers: FixedProviderDirectory(try EmbeddedProviderCatalog.providers()),
        apps: MyApps(),
        clientName: "My App"
    ))
}
```

Without an app for a service, sign-in fails with `setup_unavailable`.

## Change IDs without an update

`RemoteOAuthAppConfigSource` reads the client IDs from an address of yours. You sign the file with an Ed25519 key, and the app checks it. If the file is missing or wrong, the last good one is used.

```swift
import CryptoKit
import Foundation
import FerroWebConnectorsOAuth

func remoteApps(at address: URL, key: Curve25519.Signing.PublicKey) -> some OAuthAppDirectory {
    ConfiguredOAuthApps(source: RemoteOAuthAppConfigSource(url: address, trustedPublicKeys: ["2027-01": key]))
}
```

The file format is in the repository, in [oauth-app-config.md](https://github.com/Helms-AI/ferro-web/blob/v0.3.0/docs/oauth-app-config.md).

**Never put a client secret in the app or in that file.** If a service wants one, [run a broker](broker).
