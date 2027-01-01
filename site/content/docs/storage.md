# What is saved, and where

Tokens go to Keychain. Names go to a folder.

## In Keychain

One item for each account holds both tokens, when they end, and where to renew them. The items belong to the service name `ai.ferro.web.connectors`.

They open only while the Mac is unlocked, and never move to another Mac.

## In a folder

`~/.config/ferro/web/connectors/` holds no tokens:

| File | What is in it |
|---|---|
| `accounts.json` | The service, the label and the state of each account. |
| `grants.json` | Which app may use which account. |
| `events.jsonl` | A line for each time an account is connected or disconnected. |
| `audit.jsonl` | A record of use, with secrets removed. |
| `refresh.lock` | Lets one process renew at a time. |

`accounts.json` and `grants.json` can be read only by you. The code refuses to write something that looks like a token to `accounts.json`.

## Who can use them

Every app that uses this package shares that folder. Keychain decides which app may open an item. To share sign-ins between your own apps, give the package a Keychain access group:

```swift
import FerroWebConnectorsKit

let shared = KeychainGrantVault(secrets: KeychainSecretVault(accessGroup: "TEAMID.com.example.shared"))
print(type(of: shared))
```

Pass it as `grants` in `SignInEnvironment`.

## Remove everything

[Sign out](sign-out) of each account first, so that the Keychain items go too. Then you can delete the folder.
