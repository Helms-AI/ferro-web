import Foundation
import FerroWebConnectorsKit
import FerroWebConnectorsOAuth

public struct LeaseRequest: Equatable, Sendable {
    public let providerID: String
    public let scopes: [String]
    public let appID: String

    public init(providerID: String, scopes: [String], appID: String) {
        self.providerID = providerID
        self.scopes = scopes
        self.appID = appID
    }
}

public enum AgentCommand: Equatable, Sendable {
    /// Asks whether the agent is there and which contract it speaks.
    case hello
    case list
    case connect(providerID: String)
    case disconnect(account: AccountHandleID)
    case lease(LeaseRequest)

    var name: String {
        switch self {
        case .hello: return "hello"
        case .list: return "list"
        case .connect: return "connect"
        case .disconnect: return "disconnect"
        case .lease: return "lease"
        }
    }
}

public struct AgentRequest: Equatable, Sendable {
    public let contractVersion: Int
    public let command: AgentCommand

    public init(contractVersion: Int = ConnectorAgentContract.version, command: AgentCommand) {
        self.contractVersion = contractVersion
        self.command = command
    }
}

public enum AgentAnswer: Sendable {
    case ready
    case account(AccountRecord)
    case accounts([AccountRecord])
    case disconnected(DisconnectOutcome)
    case lease(AccessTokenLease)
    case failure(ConnectorAccessFailure)
}

public struct AgentReply: Sendable {
    public let contractVersion: Int
    public let answer: AgentAnswer

    public init(contractVersion: Int = ConnectorAgentContract.version, answer: AgentAnswer) {
        self.contractVersion = contractVersion
        self.answer = answer
    }
}

/// The one encoding both sides use. Key order is fixed, so messages can be compared byte for byte.
public enum AgentMessageCoder {
    public static func encode<Message: Encodable>(_ message: Message) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        encoder.dateEncodingStrategy = .secondsSince1970
        return try encoder.encode(message)
    }

    public static func decode<Message: Decodable>(_ type: Message.Type, from data: Data) throws -> Message {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .secondsSince1970
        return try decoder.decode(type, from: data)
    }
}

extension AgentRequest: Codable {
    private enum CodingKeys: String, CodingKey {
        case contractVersion = "contract_version"
        case command
        case providerID = "provider_id"
        case account = "account_handle_id"
        case scopes
        case appID = "app_id"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        contractVersion = try c.decode(Int.self, forKey: .contractVersion)
        switch try c.decode(String.self, forKey: .command) {
        case "hello":
            command = .hello
        case "list":
            command = .list
        case "connect":
            command = .connect(providerID: try c.decode(String.self, forKey: .providerID))
        case "disconnect":
            command = .disconnect(account: try AccountHandleID(value: try c.decode(String.self, forKey: .account)))
        case "lease":
            command = .lease(LeaseRequest(
                providerID: try c.decode(String.self, forKey: .providerID),
                scopes: try c.decode([String].self, forKey: .scopes),
                appID: try c.decode(String.self, forKey: .appID)
            ))
        default:
            throw DecodingError.dataCorruptedError(forKey: .command, in: c, debugDescription: "Unknown command.")
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(contractVersion, forKey: .contractVersion)
        try c.encode(command.name, forKey: .command)
        switch command {
        case .hello, .list:
            break
        case .connect(let providerID):
            try c.encode(providerID, forKey: .providerID)
        case .disconnect(let account):
            try c.encode(account.value, forKey: .account)
        case .lease(let request):
            try c.encode(request.providerID, forKey: .providerID)
            try c.encode(request.scopes, forKey: .scopes)
            try c.encode(request.appID, forKey: .appID)
        }
    }
}

extension AgentReply: Codable {
    private enum CodingKeys: String, CodingKey {
        case contractVersion = "contract_version"
        case answer, account, accounts, outcome, lease, failure
    }

    private enum Kind: String, Codable {
        case ready, account, accounts, disconnected, lease, failure
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        contractVersion = try c.decode(Int.self, forKey: .contractVersion)
        switch try c.decode(Kind.self, forKey: .answer) {
        case .ready: answer = .ready
        case .account: answer = .account(try c.decode(AccountRecord.self, forKey: .account))
        case .accounts: answer = .accounts(try c.decode([AccountRecord].self, forKey: .accounts))
        case .disconnected: answer = .disconnected(try c.decode(DisconnectOutcome.self, forKey: .outcome))
        case .lease: answer = .lease(try c.decode(AccessTokenLease.self, forKey: .lease))
        case .failure: answer = .failure(try c.decode(ConnectorAccessFailure.self, forKey: .failure))
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(contractVersion, forKey: .contractVersion)
        switch answer {
        case .ready:
            try c.encode(Kind.ready, forKey: .answer)
        case .account(let account):
            try c.encode(Kind.account, forKey: .answer)
            try c.encode(account, forKey: .account)
        case .accounts(let accounts):
            try c.encode(Kind.accounts, forKey: .answer)
            try c.encode(accounts, forKey: .accounts)
        case .disconnected(let outcome):
            try c.encode(Kind.disconnected, forKey: .answer)
            try c.encode(outcome, forKey: .outcome)
        case .lease(let lease):
            try c.encode(Kind.lease, forKey: .answer)
            try c.encode(lease, forKey: .lease)
        case .failure(let failure):
            try c.encode(Kind.failure, forKey: .answer)
            try c.encode(failure, forKey: .failure)
        }
    }
}
