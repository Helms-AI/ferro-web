# Supply registered OAuth apps to the sign-in engine

Some services need an OAuth app that you registered with them. This library ships none. `RemoteOAuthAppConfigSource` reads yours from an address you choose.

```swift
let source = RemoteOAuthAppConfigSource(url: configURL, trustedPublicKeys: ["2027-01": publicKey])
let environment = SignInEnvironment(providers: providers, apps: ConfiguredOAuthApps(source: source))
```

## What the server returns

```json
{
  "payload": "<base64 of the payload bytes>",
  "signature": { "algorithm": "ed25519", "status": "signed", "key_id": "2027-01", "value": "<base64>" }
}
```

Sign the payload bytes exactly as you send them. The payload is this JSON:

```json
{
  "schema_version": 1,
  "issued_at": 1800000000,
  "expires_at": 1800086400,
  "broker_url": "https://broker.example.com",
  "client_metadata_document_url": "https://apps.example.com/client.json",
  "apps": [
    { "provider_id": "figma", "client_id": "…", "uses_broker": true, "redirect_ports": [47821] }
  ]
}
```

- Times are Unix seconds.
- `broker_url`, `client_metadata_document_url`, `uses_broker` and `redirect_ports` are optional.
- `redirect_ports` replaces the ports in the catalog. List the ports that you registered with the provider.
- Register `http://127.0.0.1:<port>/oauth/callback` as the redirect address.
- Never put a client secret in the payload.

## When a reply is not used

The library ignores a reply that has a bad signature, has expired, or is older than the saved one. It then uses the last verified config, saved in `~/.config/ferro/web/connectors/oauth-apps.json`. That saved config works offline even after it expires. With no saved config, sign-in fails with "Sign-in setup unavailable". Services that let an app register itself still work.

## What the token broker must accept

For an app with `uses_broker`, the library sends form-encoded requests to the broker and never to the provider's token address:

| Request | Fields |
| :--- | :--- |
| `POST {broker_url}/v1/token/{provider_id}` | `grant_type=authorization_code`, `client_id`, `code`, `redirect_uri`, `code_verifier` |
| `POST {broker_url}/v1/token/{provider_id}` | `grant_type=refresh_token`, `client_id`, `refresh_token` |
| `POST {broker_url}/v1/revoke/{provider_id}` | `client_id`, `token`, `token_type_hint` |

The broker adds the client secret and passes on the provider's reply.
