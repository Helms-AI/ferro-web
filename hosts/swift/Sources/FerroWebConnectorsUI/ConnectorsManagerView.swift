import SwiftUI
import FerroWebConnectorsKit
import FerroWebConnectorsOAuth

/// Drop-in connector management surface.
/// Enforces strict badge budget (at most 1 status + 1 category per row) and 1 primary CTA per surface.
public struct ConnectorsManagerView: View {
    public let providers: [ProviderSpec]
    public let accounts: [AccountRecord]
    public let deadLetterCount: Int
    public let onConnect: (ProviderSpec) -> Void
    public let onDisconnect: (AccountRecord) -> Void
    public let onSetDefaultAccount: (AccountRecord) -> Void
    public let onAddCustomService: (ProviderSpec, String) -> Void

    @State private var showAddWizard = false

    public init(
        providers: [ProviderSpec],
        accounts: [AccountRecord],
        deadLetterCount: Int = 0,
        onConnect: @escaping (ProviderSpec) -> Void,
        onDisconnect: @escaping (AccountRecord) -> Void,
        onSetDefaultAccount: @escaping (AccountRecord) -> Void,
        onAddCustomService: @escaping (ProviderSpec, String) -> Void
    ) {
        self.providers = providers
        self.accounts = accounts
        self.deadLetterCount = deadLetterCount
        self.onConnect = onConnect
        self.onDisconnect = onDisconnect
        self.onSetDefaultAccount = onSetDefaultAccount
        self.onAddCustomService = onAddCustomService
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .center) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Connectors")
                        .font(.title3.weight(.semibold))
                    Text(headerSubtitle)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("Add Service") {
                    showAddWizard = true
                }
                .buttonStyle(.borderedProminent)
            }

            Divider()

            List(providers) { provider in
                let linked = accounts.filter { $0.providerID == provider.id }
                let primaryAccount = linked.first(where: \.isDefault) ?? linked.first
                HStack(spacing: 12) {
                    VStack(alignment: .leading, spacing: 3) {
                        HStack(spacing: 8) {
                            Text(provider.displayName)
                                .font(.body.weight(.medium))
                            Text(provider.categoryDisplayName)
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                        Text("\(provider.authKind.displayName) · Protected · Keychain")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }

                    Spacer()

                    if !linked.isEmpty {
                        AccountSwitcher(
                            providerName: provider.displayName,
                            accounts: linked,
                            onSelectDefault: onSetDefaultAccount
                        )
                    }

                    statusIndicator(for: provider, account: primaryAccount)

                    if let acct = primaryAccount {
                        Button("Disconnect") {
                            onDisconnect(acct)
                        }
                        .buttonStyle(.bordered)
                    } else if !provider.blockedByPolicy {
                        Button("Connect") {
                            onConnect(provider)
                        }
                        .buttonStyle(.bordered)
                    }
                }
                .padding(.vertical, 4)
            }
            .listStyle(.inset)
        }
        .padding(16)
        .sheet(isPresented: $showAddWizard) {
            AddServiceWizardView(
                onSave: { spec, label in
                    onAddCustomService(spec, label)
                    showAddWizard = false
                },
                onCancel: {
                    showAddWizard = false
                }
            )
        }
    }

    private var headerSubtitle: String {
        if deadLetterCount > 0 {
            return "\(providers.count) services · \(deadLetterCount) queued retries"
        }
        return "\(providers.count) services · Tokens protected in Keychain"
    }

    @ViewBuilder
    private func statusIndicator(for provider: ProviderSpec, account: AccountRecord?) -> some View {
        let label: String = {
            if provider.blockedByPolicy { return "Policy Locked" }
            return account?.status.displayName ?? "Not Connected"
        }()
        let dotColor: Color = {
            if provider.blockedByPolicy { return .orange }
            guard let status = account?.status else { return .secondary }
            switch status {
            case .connected: return .green
            case .needsReauth, .circuitOpen: return .orange
            case .disconnected: return .secondary
            }
        }()
        HStack(spacing: 5) {
            Circle()
                .fill(dotColor)
                .frame(width: 7, height: 7)
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }
}
