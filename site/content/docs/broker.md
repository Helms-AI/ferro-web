# Run a token broker

A small server of yours that keeps the client secret.

Figma, GitHub and Canva want a client secret. People can take an app apart and read what is in it. So the app sends its request to your broker, and the broker adds the secret.

## Tell the app where it is

```swift
import Foundation
import FerroWebConnectorsOAuth

let figma = OAuthApp(
    clientID: "your-figma-client-id",
    brokerURL: URL(string: "https://broker.example.com")!,
    redirectPorts: [47821]
)
print(figma.clientID)
```

Return it from your [list of apps](registered-apps#2-hand-the-client-id-to-ferro-web).

## What it must answer

All requests are form-encoded.

| Request | Fields |
|---|---|
| `POST /v1/token/{service}` | `grant_type=authorization_code`, `client_id`, `code`, `redirect_uri`, `code_verifier` |
| `POST /v1/token/{service}` | `grant_type=refresh_token`, `client_id`, `refresh_token` |
| `POST /v1/revoke/{service}` | `client_id`, `token`, `token_type_hint` |

For each one: add the client secret, pass it on to the service, and send the service’s reply back unchanged.

## Keep it safe

- Check `client_id`, and refuse the ones that aren’t yours.
- Don’t write codes or tokens to your logs.
- Use HTTPS.

Ferro Web has no broker for you to run. If yours can’t be reached, people see “Sign-in service unavailable. Try again later.”
