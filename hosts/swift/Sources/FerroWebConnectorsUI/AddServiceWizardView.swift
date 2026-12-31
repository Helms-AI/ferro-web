import SwiftUI
import FerroWebConnectorsKit
import FerroWebConnectorsOAuth

public struct AddServiceDraft: Equatable, Sendable {
    public var serviceID: String = ""
    public var displayName: String = ""
    public var endpointURL: String = ""
    public var clientID: String = ""
    public var accountLabel: String = "work"
    public var discoveredAuthEndpoint: String = ""
    public var discoveredTokenEndpoint: String = ""

    public init() {}

    public var validationReason: String? {
        if serviceID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return "Enter a service ID to continue."
        }
        if endpointURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return "Enter an issuer or MCP URL to continue."
        }
        if accountLabel.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return "Enter an account label (e.g. work)."
        }
        return nil
    }
}

/// Two-step `+ Add OAuth / MCP Service` wizard with RFC 9728 / RFC 8414 `.well-known` auto-discovery.
public struct AddServiceWizardView: View {
    @State private var step: Int = 1
    @State private var draft = AddServiceDraft()
    @State private var isDiscovering = false
    @State private var discoveryNote: String?
    @State private var errorMessage: String?

    private let discoveryClient: OAuthDiscoveryClient
    private let onSave: (ProviderSpec, String) -> Void
    private let onCancel: () -> Void

    public init(
        discoveryClient: OAuthDiscoveryClient = OAuthDiscoveryClient(),
        onSave: @escaping (ProviderSpec, String) -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.discoveryClient = discoveryClient
        self.onSave = onSave
        self.onCancel = onCancel
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Add OAuth or MCP Service")
                        .font(.headline)
                    Text("Step \(step) of 2")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("Close", action: onCancel)
                    .buttonStyle(.borderless)
            }

            Divider()

            if step == 1 {
                VStack(alignment: .leading, spacing: 12) {
                    labeledField("Service ID", placeholder: "e.g. linear", text: $draft.serviceID)
                    labeledField("Display Name", placeholder: "e.g. Linear", text: $draft.displayName)
                    labeledField("Issuer or MCP URL", placeholder: "https://mcp.example.com", text: $draft.endpointURL)
                    labeledField("Account Label", placeholder: "work or personal", text: $draft.accountLabel)
                    if let note = discoveryNote {
                        Text(note)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    if let err = errorMessage {
                        Text(err)
                            .font(.caption)
                            .foregroundStyle(.red)
                    }
                }
            } else {
                VStack(alignment: .leading, spacing: 12) {
                    Text("Confirm endpoints and optional client ID.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    labeledField("OAuth Client ID", placeholder: "Optional client ID", text: $draft.clientID)
                    labeledField("Authorize Endpoint", placeholder: "https://auth.example.com/authorize", text: $draft.discoveredAuthEndpoint)
                    labeledField("Token Endpoint", placeholder: "https://auth.example.com/token", text: $draft.discoveredTokenEndpoint)
                    Label("Credentials stored securely in Keychain", systemImage: "lock.fill")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            Spacer(minLength: 8)

            HStack {
                if step > 1 {
                    Button("Previous Step") {
                        step = 1
                    }
                    .buttonStyle(.bordered)
                }
                Spacer()
                if step == 1 {
                    VStack(alignment: .trailing, spacing: 4) {
                        Button(isDiscovering ? "Discovering…" : "Discover & Continue") {
                            Task { await runDiscoveryAndAdvance() }
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(draft.validationReason != nil || isDiscovering)

                        if let reason = draft.validationReason {
                            Text(reason)
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }
                } else {
                    Button("Add Service") {
                        saveService()
                    }
                    .buttonStyle(.borderedProminent)
                }
            }
        }
        .padding(20)
        .frame(minWidth: 460, minHeight: 340)
    }

    private func labeledField(_ title: String, placeholder: String, text: Binding<String>) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title)
                .font(.caption.weight(.medium))
            TextField(placeholder, text: text)
                .textFieldStyle(.roundedBorder)
        }
    }

    @MainActor
    private func runDiscoveryAndAdvance() async {
        errorMessage = nil
        discoveryNote = nil
        isDiscovering = true
        defer { isDiscovering = false }

        do {
            let meta = try await discoveryClient.discoverAuthServer(fromResourceOrIssuer: draft.endpointURL)
            draft.discoveredAuthEndpoint = meta.authorizationEndpoint.absoluteString
            draft.discoveredTokenEndpoint = meta.tokenEndpoint.absoluteString
            discoveryNote = "Discovered RFC 8414 endpoints supporting PKCE S256."
            step = 2
        } catch {
            discoveryNote = "No .well-known metadata found. You can enter endpoints manually."
            step = 2
        }
    }

    private func saveService() {
        let id = draft.serviceID.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let name = draft.displayName.trimmingCharacters(in: .whitespacesAndNewlines)
        let label = draft.accountLabel.trimmingCharacters(in: .whitespacesAndNewlines)
        let spec = ProviderSpec(
            id: id,
            displayName: name.isEmpty ? id : name,
            category: "custom",
            authKind: .oauthPKCEOrMCP,
            issuer: draft.endpointURL.trimmingCharacters(in: .whitespacesAndNewlines),
            authorizeURL: draft.discoveredAuthEndpoint.trimmingCharacters(in: .whitespacesAndNewlines),
            tokenURL: draft.discoveredTokenEndpoint.trimmingCharacters(in: .whitespacesAndNewlines),
            sourceLayer: .userCustom
        )
        onSave(spec, label.isEmpty ? "work" : label)
    }
}
