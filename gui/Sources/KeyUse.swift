import SwiftUI

/// On a key's page: whether each use asks you, and, for AWS, whether commands get a one-hour key instead.
struct KeyUse: View {
    let token: Token
    @EnvironmentObject var store: TokenStore
    @State private var working = false

    private var isAWS: Bool { token.provider == "aws" && token.hasValue && !token.isElsewhere }
    private var short: Bool { token.short_lived == true }

    var body: some View {
        if token.hasValue, !token.isElsewhere {
            VStack(alignment: .leading, spacing: 10) {
                line("Each use", token.asksTouchID ? "Asks you with \(Sensor.has ? "Touch ID" : "your Mac password"), and says who wants it" : "Goes ahead without a question") {
                    Segments(options: [("no", "No question"), ("touch", Sensor.has ? "Touch ID" : "Mac password")], selection: Binding(get: { token.asksTouchID ? "touch" : "no" }, set: { v in
                        guard (v == "touch") != token.asksTouchID else { return }
                        act { await store.setTouchID(token, v == "touch") }
                    }))
                }
                if isAWS {
                    line("One-hour keys", short ? "Commands get a key that ends by itself. It can't change IAM" : "Commands get this key itself") {
                        Toggle("One-hour keys", isOn: Binding(get: { short }, set: { on in
                            act {
                                let r = await store.perform(["edit", token.name, on ? "--short-lived" : "--no-short-lived"])
                                if !r.ok { store.failed(r.message) }
                            }
                        })).toggleStyle(.switch).labelsHidden().controlSize(.small)
                    }
                }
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
