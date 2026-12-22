import SwiftUI

/// On a key's page, under More, for an AWS key: whether commands get a one-hour key instead of the key itself.
/// Whether each use asks you is set in the "How careful" row (Standard or Ask) and by "Ask for Touch ID Every
/// Time" in the key's menu, so it is not repeated here.
struct KeyUse: View {
    let token: Token
    @EnvironmentObject var store: TokenStore
    @State private var working = false

    /// Whether there is anything to show for this key.
    static func shows(_ t: Token) -> Bool { t.provider == "aws" && t.hasValue && !t.isElsewhere }
    private var short: Bool { token.short_lived == true }

    var body: some View {
        if Self.shows(token) {
            line("One-hour keys", short ? "Commands get a key that ends by itself. It can't change IAM" : "Commands get this key itself") {
                Toggle("One-hour keys", isOn: Binding(get: { short }, set: { on in
                    act {
                        let r = await store.perform(["edit", token.name, on ? "--short-lived" : "--no-short-lived"])
                        if !r.ok { store.failed(r.message) }
                    }
                })).toggleStyle(.switch).labelsHidden().controlSize(.small)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .disabled(working || store.loadState == .cliMissing)
        }
    }

    private func act(_ f: @escaping @MainActor () async -> Void) {
        working = true
        Task { await f(); working = false; await Logins.shared.refresh() }
    }

    /// The label, then the control; what the choice means is in the tooltip.
    private func line<C: View>(_ title: String, _ meaning: String, @ViewBuilder control: () -> C) -> some View {
        HStack(spacing: 10) {
            Text(title).font(.ui(size: 11.5)).foregroundStyle(Theme.faint).fixedSize()
            Spacer(minLength: 8)
            control()
        }
        .help(meaning)
        .accessibilityElement(children: .contain).accessibilityHint(meaning)
    }
}
