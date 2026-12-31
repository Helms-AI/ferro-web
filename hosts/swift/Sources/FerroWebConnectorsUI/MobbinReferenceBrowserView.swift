import SwiftUI
import FerroWebConnectorsKit
import FerroWebConnectorsMobbin

/// Typed Mobbin reference browser supporting MCP bridge or OAuth lease execution.
/// Provides purposeful static poster fallback when thumbnail URLs are unavailable.
public struct MobbinReferenceBrowserView: View {
    public let client: MobbinClient

    @State private var queryText = ""
    @State private var platform: MobbinPlatform = .web
    @State private var screens: [MobbinScreen] = []
    @State private var isLoading = false
    @State private var errorMessage: String?

    public init(client: MobbinClient) {
        self.client = client
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Search References")
                        .font(.caption.weight(.medium))
                    TextField("Search flows & screens…", text: $queryText)
                        .textFieldStyle(.roundedBorder)
                        .onSubmit {
                            Task { await performSearch() }
                        }
                }

                VStack(alignment: .leading, spacing: 4) {
                    Text("Platform")
                        .font(.caption.weight(.medium))
                    Picker("Platform", selection: $platform) {
                        ForEach(MobbinPlatform.allCases, id: \.self) { p in
                            Text(p.displayName).tag(p)
                        }
                    }
                    .labelsHidden()
                    .frame(width: 120)
                }

                VStack(alignment: .leading, spacing: 4) {
                    Text(" ")
                        .font(.caption)
                    Button(isLoading ? "Searching…" : "Search") {
                        Task { await performSearch() }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(queryText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || isLoading)
                }
            }

            if let errorMessage {
                Text(errorMessage)
                    .font(.caption)
                    .foregroundStyle(.red)
            }

            Divider()

            if screens.isEmpty && !isLoading {
                VStack(spacing: 6) {
                    Image(systemName: "rectangle.stack")
                        .font(.title2)
                        .foregroundStyle(.secondary)
                    Text("Search Mobbin via \(client.transportMode.displayName)")
                        .font(.subheadline.weight(.medium))
                    Text("Results stay scoped to your active account.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView {
                    LazyVGrid(columns: [GridItem(.adaptive(minimum: 180), spacing: 12)], spacing: 12) {
                        ForEach(screens) { screen in
                            VStack(alignment: .leading, spacing: 6) {
                                screenPoster(for: screen)
                                Text(screen.title)
                                    .font(.caption.weight(.medium))
                                    .lineLimit(1)
                                Text("\(screen.appName) · \(screen.platform.displayName)")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                            .padding(8)
                            .background(Color.secondary.opacity(0.08))
                            .clipShape(RoundedRectangle(cornerRadius: 8))
                        }
                    }
                }
            }
        }
        .padding(16)
        .frame(minWidth: 480, minHeight: 320)
    }

    @ViewBuilder
    private func screenPoster(for screen: MobbinScreen) -> some View {
        if let url = screen.imageURL {
            AsyncImage(url: url) { phase in
                switch phase {
                case .success(let image):
                    image.resizable().scaledToFill()
                default:
                    staticPosterFallback(platform: screen.platform)
                }
            }
            .frame(height: 120)
            .clipShape(RoundedRectangle(cornerRadius: 6))
        } else {
            staticPosterFallback(platform: screen.platform)
                .frame(height: 120)
                .clipShape(RoundedRectangle(cornerRadius: 6))
        }
    }

    private func staticPosterFallback(platform: MobbinPlatform) -> some View {
        ZStack {
            RoundedRectangle(cornerRadius: 6)
                .fill(Color.secondary.opacity(0.14))
            VStack(spacing: 4) {
                Image(systemName: platform == .web ? "macwindow" : "iphone")
                    .font(.title3)
                    .foregroundStyle(.secondary)
                Text(platform.displayName)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
        }
    }

    @MainActor
    private func performSearch() async {
        errorMessage = nil
        isLoading = true
        defer { isLoading = false }
        do {
            screens = try await client.searchScreens(MobbinSearchQuery(query: queryText, platform: platform))
        } catch {
            errorMessage = SecretRedactor.redact(error.localizedDescription)
        }
    }
}
