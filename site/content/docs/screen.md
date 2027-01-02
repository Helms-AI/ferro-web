# Use the ready-made screen

A SwiftUI view that lists the services and connects them.

<img src="../../shots/connectors.avif" width="1520" height="1410" alt="The Connectors screen in light mode. Twelve services are listed. Linear and Notion are connected, and the others have a Connect button." loading="lazy">

This is the real view, with two made-up accounts.

```swift
import SwiftUI
import FerroWebConnectorsKit
import FerroWebConnectorsOAuth
import FerroWebConnectorsUI

struct ConnectorsPane: View {
    let services: [ProviderSpec]
    let signIn: ConnectorSignInCoordinator
    @State private var accounts: [AccountRecord] = []
    @State private var problem: String?

    var body: some View {
        VStack {
            ConnectorsManagerView(
                providers: services,
                accounts: accounts,
                onConnect: { service in Task { await connect(service) } },
                onDisconnect: { account in Task { await disconnect(account) } },
                onSetDefaultAccount: { _ in },
                onAddCustomService: { _, _ in }
            )
            if let problem { Text(problem) }
        }
        .task { accounts = await signIn.accounts() }
    }

    private func connect(_ service: ProviderSpec) async {
        do {
            _ = try await signIn.signIn(providerID: service.id)
            problem = nil
        } catch {
            problem = error.localizedDescription
        }
        accounts = await signIn.accounts()
    }

    private func disconnect(_ account: AccountRecord) async {
        if let handle = try? AccountHandleID(value: account.accountHandleID) { _ = await signIn.disconnect(handle) }
        accounts = await signIn.accounts()
    }
}
```

## The view asks, your app acts

The view changes nothing by itself. Each button calls one of your closures. Two are empty above:

- `onSetDefaultAccount`: someone picked another account for a service.
- `onAddCustomService`: someone filled in the Add Service steps.

## Hide what you can’t offer

Every service gets a Connect button, also the ones that [`signIn` doesn’t do](services#the-other-two) or that you haven’t set up. Filter the list first:

```swift
import FerroWebConnectorsKit

let ready: Set<String> = ["mobbin", "linear", "jira", "notion"]
let services = try EmbeddedProviderCatalog.providers().filter { ready.contains($0.id) }
print(services.count)
```
