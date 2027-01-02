# The twelve services

What each one needs from you before people can sign in.

| Service | `providerID` | Before you start |
|---|---|---|
| Mobbin | `mobbin` | Nothing |
| Linear | `linear` | Nothing |
| Jira | `jira` | Nothing |
| Notion | `notion` | Nothing |
| Google Drive | `google-drive` | [Register your app](registered-apps) |
| Dropbox | `dropbox` | [Register your app](registered-apps) |
| OneDrive | `onedrive` | [Register your app](registered-apps) |
| Figma | `figma` | Register your app, and [run a broker](broker) |
| GitHub | `github` | Register your app, and [run a broker](broker) |
| Canva | `canva` | Register your app, and [run a broker](broker) |
| Claude Design | `claude-design` | `signIn` doesn’t do this one |
| S3-Compatible | `s3` | `signIn` doesn’t do this one |

## Nothing to set up

Mobbin, Linear, Jira and Notion let an app register itself. An administrator can still block that, and then you get `registration_refused`.

## Register your app

Google Drive, Dropbox and OneDrive want to know your app first. They don’t need a secret, so no server is involved.

## Run a broker

Figma, GitHub and Canva ask for a client secret. A secret inside an app isn’t secret, so it has to stay on a server of yours.

## The other two

Claude Design signs in through the `claude` command, and S3 uses access keys. Both are in the list so that your app can show them. `signIn` answers `not_offered` for both.

## What it asks for

Each service has a fixed list of permissions, for example `read` for Linear. Two are broad, so look before you ship:

- **GitHub** asks for `repo`, which can also write to private repositories.
- **Dropbox** asks for `files.content.write`.

See them all:

```swift
import FerroWebConnectorsKit

for service in try EmbeddedProviderCatalog.providers() {
    print(service.id, service.scopes.joined(separator: " "))
}
```
