# Call a service’s tools

Search Linear or Notion with the sign-in you have.

Mobbin, Linear, Jira and Notion each have a server for the [Model Context Protocol](https://modelcontextprotocol.io). It offers named tools. `MCPHTTPClient` calls them as the person who signed in.

```swift
import Foundation
import FerroWebConnectorsKit
import FerroWebConnectorsMCP
import FerroWebConnectorsOAuth

func run(_ tool: String, with arguments: [String: JSONValue], as account: AccountHandleID, signIn: ConnectorSignInCoordinator) async throws {
    let client = MCPHTTPClient(
        serverURL: URL(string: "https://mcp.linear.app/mcp")!,
        account: account,
        tokens: signIn
    )
    let result = try await client.callTool(tool, arguments: arguments)
    for part in result.content {
        if case .text(let text) = part { print(text) }
    }
    if result.isError { print("The tool reported a problem.") }
}
```

Ask the server what it offers first, with `listTools()`. Each tool has a `name`, a `description` and an `inputSchema` that says which arguments it takes.

## It looks after the connection

- It opens a session when you first call.
- If the service refuses the token, it gets a new one and tries once more.
- If the service ends the session, it opens another one, once.

## Addresses

| Service | Server |
|---|---|
| Mobbin | `https://api.mobbin.com/mcp` |
| Linear | `https://mcp.linear.app/mcp` |
| Jira | `https://mcp.atlassian.com/v2/mcp` |
| Notion | `https://mcp.notion.com/mcp` |

For the other services, [get a token](tokens) and call their own web API.
