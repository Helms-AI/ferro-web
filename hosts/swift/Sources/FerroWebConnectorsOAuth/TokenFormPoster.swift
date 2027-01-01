import Foundation
import FerroWebConnectorsKit

/// The form fields of one token-endpoint call, and which of them are secret.
struct TokenForm {
    private(set) var fields: [(name: String, value: String)]
    private(set) var secrets: [String]

    static func exchange(_ request: AuthorizationCodeExchange) -> TokenForm {
        let code = request.code.exposeUTF8() ?? ""
        let verifier = request.codeVerifier.exposeUTF8() ?? ""
        var form = TokenForm(
            fields: [
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", request.redirectURI),
                ("code_verifier", verifier),
            ],
            secrets: [code, verifier]
        )
        form.addResource(request.resource)
        return form
    }

    static func refresh(_ request: RefreshTokenExchange) -> TokenForm {
        let token = request.refreshToken.exposeUTF8() ?? ""
        var form = TokenForm(fields: [("grant_type", "refresh_token"), ("refresh_token", token)], secrets: [token])
        form.addResource(request.resource)
        return form
    }

    static func revoke(_ request: TokenRevocation) -> TokenForm {
        let token = request.token.exposeUTF8() ?? ""
        return TokenForm(fields: [("token", token), ("token_type_hint", request.kind.rawValue)], secrets: [token])
    }

    private mutating func addResource(_ resource: String?) {
        if let resource, !resource.isEmpty { fields.append(("resource", resource)) }
    }

    mutating func addSecretField(_ name: String, _ value: String) {
        fields.append((name, value))
        secrets.append(value)
    }

    mutating func addField(_ name: String, _ value: String) {
        fields.append((name, value))
    }
}

struct TokenFormPoster: Sendable {
    let transport: any HTTPTransport

    func requestTokens(_ form: TokenForm, at url: URL, client: ClientIdentity) async throws -> TokenLeaseResponse {
        let body = try await post(form, to: url, client: client)
        guard !OAuthDiscovery.hasDuplicateTopLevelKey(in: String(decoding: body, as: UTF8.self)),
              let reply = try? JSONDecoder().decode(TokenReply.self, from: body), !reply.accessToken.isEmpty else {
            throw TokenEndpointFailure.malformedReply
        }
        return TokenLeaseResponse(
            accessToken: ZeroizingBuffer(utf8String: reply.accessToken),
            refreshToken: reply.refreshToken.flatMap { $0.isEmpty ? nil : ZeroizingBuffer(utf8String: $0) },
            expiresInSeconds: reply.expiresIn,
            scope: reply.scope
        )
    }

    func post(_ form: TokenForm, to url: URL, client: ClientIdentity) async throws -> Data {
        _ = try OAuthDiscovery.validateURL(url.absoluteString, allowLoopbackHTTP: true)
        var form = form
        form.addField("client_id", client.clientID)
        var request = URLRequest(url: url, timeoutInterval: 20)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if case .registeredSecret(let registered) = client.tokenAuth, let secret = registered.secret.exposeUTF8() {
            switch registered.placement {
            case .requestBody:
                form.addSecretField("client_secret", secret)
            case .basicHeader:
                let pair = "\(FormBody.escape(client.clientID)):\(FormBody.escape(secret))"
                request.setValue("Basic \(Data(pair.utf8).base64EncodedString())", forHTTPHeaderField: "Authorization")
            }
        }
        request.httpBody = FormBody.encode(form.fields)

        let reply: HTTPReply
        do {
            reply = try await transport.send(request)
        } catch let error as URLError where error.code == .cancelled {
            throw CancellationError()
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            throw TokenEndpointFailure.unreachable
        }
        // Some services (GitHub) report a refusal with HTTP 200 and an `error` field.
        let refusal = try? JSONDecoder().decode(TokenRefusal.self, from: reply.body)
        switch refusal?.error {
        case "invalid_grant", "bad_refresh_token", "bad_verification_code":
            throw TokenEndpointFailure.invalidGrant
        case "invalid_client", "unauthorized_client", "incorrect_client_credentials":
            throw TokenEndpointFailure.invalidClient
        default:
            guard reply.isSuccess, refusal == nil else {
                throw TokenEndpointFailure.rejected(status: reply.statusCode, detail: Self.safeDetail(reply.body, hiding: form.secrets))
            }
            return reply.body
        }
    }

    private static func safeDetail(_ body: Data, hiding secrets: [String]) -> String {
        var text = SecretRedactor.redact(String(decoding: body, as: UTF8.self))
        for secret in secrets where !secret.isEmpty {
            text = text.replacingOccurrences(of: secret, with: "[REDACTED]")
        }
        return String(text.prefix(160))
    }
}

private struct TokenRefusal: Decodable {
    let error: String
}

private struct TokenReply: Decodable {
    let accessToken: String
    let refreshToken: String?
    let expiresIn: Int?
    let scope: String?

    enum CodingKeys: String, CodingKey {
        case accessToken = "access_token"
        case refreshToken = "refresh_token"
        case expiresIn = "expires_in"
        case scope
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        accessToken = try c.decode(String.self, forKey: .accessToken)
        refreshToken = try c.decodeIfPresent(String.self, forKey: .refreshToken)
        scope = try? c.decodeIfPresent(String.self, forKey: .scope)
        if let seconds = try? c.decodeIfPresent(Double.self, forKey: .expiresIn) {
            expiresIn = Int(exactly: seconds.rounded())
        } else {
            expiresIn = (try? c.decodeIfPresent(String.self, forKey: .expiresIn)).flatMap { Int($0) }
        }
    }
}
