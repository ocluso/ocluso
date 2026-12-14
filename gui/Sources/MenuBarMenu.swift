import SwiftUI

/// What the menu bar icon shows: a menu, as Apple's guidelines ask. What needs you, your keys,
/// and the way into the window. Anything that needs typing (an agent asking for a key, a pasted key) happens there.
struct MenuBarMenu: View {
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @Environment(\.openSettings) private var openSettings
    private static let shown = 5

    var body: some View {
        Text(summary)
        if let hold = store.clipboard {
            Button("Clear \(hold.name) from the Clipboard") { store.clearClipboard() }
        }
        if store.loadState != .cliMissing {
            ForEach(store.asks.prefix(3)) { a in
                Button("\(a.who) Is Waiting for You\u{2026}") { open(.keys) }
            }
            let rest = nav.needs.filter { if case .ask = $0 { return false }; return true }
            if !rest.isEmpty {
                Divider()
                ForEach(rest.prefix(Self.shown)) { n in item(n) }
                if rest.count > Self.shown { Button("\(rest.count - Self.shown) More\u{2026}") { open(.keys) } }
            }
            if !store.tokens.isEmpty {
                Divider()
                Menu("Keys") {
                    ForEach(nav.working.isEmpty ? store.tokens : store.tokens.filter(\.needsAttention) + nav.working, id: \.name) { t in
                        Menu(t.name) {
                            Button("Open") { store.show(.key(t.name)) }
                            Divider()
                            MenuItems(entries: nav.actions(t))
                        }
                    }
                }
            }
        }
        Divider()
        Button("Find or Add a Key\u{2026}") { HotKey.shared.pressed() }
        Button("Check All Keys") { Task { await store.check() } }.disabled(store.busy || store.tokens.isEmpty || store.loadState == .cliMissing)
        // Ends every Touch ID approval that lasts for a while (`ocluso lock`); the next use asks again.
        Button("Lock Open Keys Now") { Task { _ = await CLI.run(["lock"]) } }.disabled(store.loadState == .cliMissing)
        Button("Open Ocluso") { store.show() }.keyboardShortcut("o")
        Divider()
        Button("Settings\u{2026}") {
            // Without a Dock icon the app is not active, and Settings would open behind other windows.
            NSApp.setActivationPolicy(.regular); NSApp.activate(ignoringOtherApps: true); openSettings()
        }.keyboardShortcut(",")
        Button("Quit Ocluso") { NSApp.terminate(nil) }.keyboardShortcut("q")
    }

    /// "Replace STRIPE_KEY…", "curl with STRIPE_KEY reached collect.example.net…": the row's own action, or the window.
    @ViewBuilder private func item(_ n: Need) -> some View {
        switch n {
        case .key(let t):
            let a = nav.mainAction(t)
            Button("\(a.title) \(t.name)\u{2026}") { store.show(.key(t.name)); a.run() }.disabled(!a.enabled)
        case .tip(let t):
            Button(t.title + "\u{2026}") { store.show(); t.run() }
        case .ask:
            EmptyView()
        }
    }

    private func open(_ p: Nav.Page) { store.show(); nav.go(p) }

    private var summary: String {
        let n = nav.needs.count
        switch store.loadState {
        case .loading where store.tokens.isEmpty: return "Loading your keys\u{2026}"
        case .cliMissing: return "The ocluso command is missing"
        default:
            if store.tokens.isEmpty { return "No keys yet" }
            let checked = store.tokens.compactMap { $0.last_check?.at }.max().map { " · checked \(Fmt.ago($0))" } ?? ""
            return (n == 0 ? "All in order" : (n == 1 ? "1 thing needs you" : "\(n) things need you")) + checked
        }
    }
}
