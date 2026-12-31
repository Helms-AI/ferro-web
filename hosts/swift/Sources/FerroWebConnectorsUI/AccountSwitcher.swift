import SwiftUI
import FerroWebConnectorsKit

/// Switches between multiple connected accounts (`work`, `personal`, etc.) for a provider.
/// Displays only opaque metadata labels and status — never raw credentials.
public struct AccountSwitcher: View {
    public let providerName: String
    public let accounts: [AccountRecord]
    public let onSelectDefault: (AccountRecord) -> Void

    public init(
        providerName: String,
        accounts: [AccountRecord],
        onSelectDefault: @escaping (AccountRecord) -> Void
    ) {
        self.providerName = providerName
        self.accounts = accounts
        self.onSelectDefault = onSelectDefault
    }

    public var body: some View {
        if accounts.isEmpty {
            Text("No accounts linked")
                .font(.caption)
                .foregroundStyle(.secondary)
        } else {
            let active = accounts.first(where: \.isDefault) ?? accounts[0]
            Menu {
                ForEach(accounts) { account in
                    Button {
                        onSelectDefault(account)
                    } label: {
                        if account.isDefault {
                            Label("\(account.label) (Default)", systemImage: "checkmark")
                        } else {
                            Text(account.label)
                        }
                    }
                }
            } label: {
                HStack(spacing: 4) {
                    Text(active.label)
                        .font(.caption)
                    Image(systemName: "chevron.down")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
            .menuStyle(.borderlessButton)
            .accessibilityLabel("Active account for \(providerName)")
        }
    }
}
