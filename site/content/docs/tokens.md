# Get a token

For the calls that you make yourself.

## Ask each time

```swift
import Foundation
import FerroWebConnectorsKit
import FerroWebConnectorsOAuth

func request(_ url: URL, as account: AccountHandleID, signIn: ConnectorSignInCoordinator) async throws -> Data {
    let token = try await signIn.accessToken(for: account)
    var request = URLRequest(url: url)
    request.setValue("Bearer \(token.exposeUTF8() ?? "")", forHTTPHeaderField: "Authorization")
    return try await URLSession.shared.data(for: request).0
}
```

Don’t keep the token. `accessToken(for:)` gives you one that works now, and renews it when less than a minute is left.

## It prints nothing by accident

The token comes in a `ZeroizingBuffer`. Printing one, or writing it to a log, doesn’t show the token. You see it only when you call `exposeUTF8()`.

## Several apps at once

Renewing twice at the same moment can end a sign-in. So only one process renews, and the others wait for its result.

## Lend one for a short time

```swift
import FerroWebConnectorsKit
import FerroWebConnectorsOAuth

func lend(_ account: AccountHandleID, signIn: ConnectorSignInCoordinator) async throws -> AccessTokenLease {
    try await signIn.lease(for: account, scopes: ["read"], maximumLifetime: 60)
}
```

A lease ends after the time you choose, or when the token does. It never holds the part that gets new tokens. A lease tells your code when to ask again. It can’t stop the service from taking the token after that.

## When there is no token

| Error | What to do |
|---|---|
| `not_connected` | Offer to connect. |
| `needs_sign_in` | The sign-in has ended. Ask the person to connect again. |
| `temporarily_unavailable` | The service or the network is down. Keep the account, and try later. |
| `scope_not_granted` | The person didn’t allow this much. Ask them to connect again. |
