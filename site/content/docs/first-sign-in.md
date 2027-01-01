# Your first sign-in

Sign a person in to Linear, and list what you can do there.

Linear needs no setup, so this works as it is:

```swift
import Foundation
import FerroWebConnectorsKit
import FerroWebConnectorsMCP
import FerroWebConnectorsOAuth

func connectLinear() async throws {
    let signIn = ConnectorSignInCoordinator(environment: SignInEnvironment(
        providers: FixedProviderDirectory(try EmbeddedProviderCatalog.providers()),
        clientName: "My App"
    ))
    let account: AccountHandleID
    do {
        let record = try await signIn.signIn(providerID: "linear") { step in
            if case .waitingForBrowser = step { print("Finish in your browser.") }
        }
        account = try AccountHandleID(value: record.accountHandleID)
    } catch let failure as SignInFailure {
        print(failure.localizedDescription)
        return
    }
    let linear = MCPHTTPClient(serverURL: URL(string: "https://mcp.linear.app/mcp")!, account: account, tokens: signIn)
    for tool in try await linear.listTools() { print(tool.name) }
}
```

Keep one `ConnectorSignInCoordinator` for your whole app. It stops two sign-ins to the same service from getting in each other’s way.

## What the person sees

1. Their browser opens on Linear’s own page, with your app’s name on it.
2. They agree, or don’t.
3. The browser says that they can go back to your app.

They never type a password into your app.

## What happens behind it

1. **It finds out how.** It asks Linear where to sign in, and registers your app there.
2. **It opens the browser.** The request carries a one-time proof, so a stolen reply is useless.
3. **It waits on this Mac.** The reply comes to `127.0.0.1`, and only once.
4. **It checks the reply.** It must belong to this sign-in, and come from the right service.
5. **It saves the sign-in** to Keychain, and gives you an account handle.

## Show progress

The closure gets each step:

| Step | Say something like |
|---|---|
| `.discovering` | Looking up the service… |
| `.registering` | Setting up… |
| `.waitingForBrowser(url)` | Finish in your browser. |
| `.exchangingCode` | Almost there… |
| `.connected` | Connected. |

Offer the `url` as a link too, in case the browser didn’t open.

## Let people stop

`await signIn.cancel(providerID: "linear")` ends a sign-in that is waiting. It also ends by itself after five minutes. Change that with `timeoutSeconds` in `SignInEnvironment`.

## More than one account

Give each one a label: `signIn(providerID: "linear", label: "work")`. The same label again replaces that account.
