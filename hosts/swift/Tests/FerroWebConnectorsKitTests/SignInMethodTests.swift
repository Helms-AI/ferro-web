import XCTest
@testable import FerroWebConnectorsKit

final class SignInMethodTests: XCTestCase {
    private func decode(_ signIn: String) throws -> SignInMethod? {
        let json = #"{"id":"x","display_name":"X","sign_in":\#(signIn)}"#
        return try JSONDecoder().decode(ProviderSpec.self, from: Data(json.utf8)).signIn
    }

    private func catalogFile() throws -> Data {
        let root = (0..<5).reduce(URL(fileURLWithPath: #filePath)) { url, _ in url.deletingLastPathComponent() }
        return try Data(contentsOf: root.appendingPathComponent("catalog/providers.json"))
    }

    func testEveryKindDecodesAndEncodesBack() throws {
        let methods: [SignInMethod] = [
            .mcpAuthorization(MCPServerSignIn(serverURL: try url("https://mcp.example.com/mcp"), scopes: ["openid"])),
            .publicClient(PublicClientSignIn(
                authorizeURL: try url("https://a.example.com/authorize"), tokenURL: try url("https://a.example.com/token"),
                revocationURL: try url("https://a.example.com/revoke"), scopes: ["files"],
                authorizeParameters: [AuthorizeParameter(name: "access_type", value: "offline")], redirect: .loopbackAnyPort
            )),
            .brokeredClient(BrokeredClientSignIn(
                authorizeURL: try url("https://b.example.com/authorize"), tokenURL: try url("https://b.example.com/token"),
                revocationURL: nil, scopes: [], authorizeParameters: [], redirect: .loopbackFixedPorts([47821, 47822])
            )),
            .delegatedCLI(DelegatedCLISignIn(tool: .claude)),
            .accessKey(AccessKeySignIn(fields: [AccessKeyField(id: "region", label: "Region", isSecret: false)])),
            .notOffered(.noDataAccess),
        ]
        for method in methods {
            let text = String(decoding: try JSONEncoder().encode(method), as: UTF8.self)
            XCTAssertEqual(try decode(text), method, text)
        }
    }

    func testAnythingUnknownOrIncompleteFailsClosed() throws {
        for text in [
            #"{"kind":"telepathy"}"#,
            #"{"kind":"mcp_authorization"}"#,
            #"{"kind":"mcp_authorization","server_url":"http://mcp.example.com/mcp","scopes":[]}"#,
            #"{"kind":"public_client","authorize_url":"https://a.example.com","token_url":"ftp://a.example.com","scopes":[],"redirect":{"policy":"loopback_any_port"}}"#,
            #"{"kind":"public_client","authorize_url":"https://a.example.com","token_url":"https://a.example.com","scopes":[],"redirect":{"policy":"custom_scheme"}}"#,
            #"{"kind":"public_client","authorize_url":"https://a.example.com","token_url":"https://a.example.com","scopes":[],"redirect":{"policy":"loopback_fixed_ports","ports":[]}}"#,
            #"{"kind":"delegated_cli","tool":"sh"}"#,
            #""mcp_authorization""#, "{}", "7",
        ] {
            XCTAssertEqual(try decode(text), .notOffered(.unrecognizedMethod), text)
        }
    }

    func testAnEntryWithoutASignInMethodHasNone() throws {
        let spec = try JSONDecoder().decode(ProviderSpec.self, from: Data(#"{"id":"x"}"#.utf8))
        XCTAssertNil(spec.signIn)
        let encoded = String(decoding: try JSONEncoder().encode(spec), as: UTF8.self)
        XCTAssertFalse(encoded.contains("sign_in"), "older catalog signatures must stay valid")
    }

    func testTheCatalogGivesAll12ServicesAMethod() throws {
        let document = try JSONDecoder().decode(CatalogDocument.self, from: try catalogFile())
        let methods = Dictionary(uniqueKeysWithValues: document.providers.map { ($0.id, $0.signIn) })
        let kinds = methods.mapValues { $0?.kind }
        XCTAssertEqual(kinds, [
            "mobbin": .mcpAuthorization, "linear": .mcpAuthorization, "notion": .mcpAuthorization, "jira": .mcpAuthorization,
            "google-drive": .publicClient, "dropbox": .publicClient, "onedrive": .publicClient,
            "github": .brokeredClient, "figma": .brokeredClient, "canva": .brokeredClient,
            "claude-design": .delegatedCLI, "s3": .accessKey,
        ])
        XCTAssertEqual(methods["mobbin"], .mcpAuthorization(MCPServerSignIn(
            serverURL: try url("https://api.mobbin.com/mcp"), scopes: ["openid"]
        )))
        guard case .publicClient(let dropbox) = methods["dropbox"] else { return XCTFail("dropbox") }
        XCTAssertEqual(dropbox.authorizeParameters, [AuthorizeParameter(name: "token_access_type", value: "offline")])
        XCTAssertEqual(dropbox.redirect, .loopbackFixedPorts([47821, 47822, 47823]))
    }

    func testTheEmbeddedCatalogMatchesTheFile() throws {
        let file = try JSONDecoder().decode(CatalogDocument.self, from: try catalogFile())
        XCTAssertEqual(try EmbeddedProviderCatalog.document(), file)
        XCTAssertEqual(Set(try EmbeddedProviderCatalog.providers().map(\.sourceLayer)), [.signedOfficialCatalog])
    }

    func testTheCatalogHoldsNoSecretClientIDOrBroker() throws {
        let data = try catalogFile()
        func visit(_ value: Any, key: String) {
            switch value {
            case let object as [String: Any]:
                for (name, child) in object { visit(child, key: name) }
            case let list as [Any]:
                for child in list { visit(child, key: key) }
            case let text as String:
                XCTAssertFalse(SecretRedactor.looksLikeSecret(text), "\(key): \(text)")
            default:
                break
            }
            XCTAssertFalse(["client_id", "client_secret", "broker_url"].contains(key), key)
        }
        visit(try JSONSerialization.jsonObject(with: data), key: "")
        XCTAssertFalse(String(decoding: data, as: UTF8.self).lowercased().contains("helms"))
    }

    private func url(_ text: String) throws -> URL { try XCTUnwrap(URL(string: text)) }
}
