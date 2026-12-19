import SwiftUI

struct MenuBarLabel: View {
    @ObservedObject var store: TokenStore
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        let n = store.attentionCount
        let live = store.agentLive
        let silenced = SafetySwitches.shared.warnings // a switched-off alert keeps the dot until it is on again
        HStack(spacing: 3) {
            (store.clipboard != nil ? Image(systemName: "doc.on.clipboard.fill") : Image(nsImage: Brand.menuBar(live: live, dot: n > 0 || !silenced.isEmpty)))
                .accessibilityLabel("Ocluso" + (n == 1 && store.asks.isEmpty ? ", 1 thing needs you" : "") + (silenced.isEmpty ? "" : ", \(silenced.map(\.title).joined(separator: " and ")) off") + (live ? ", an agent is using a key" : ""))
            // A waiting agent says so in words: it is the one thing that can't wait.
            if !store.asks.isEmpty { Text(store.asks.count == 1 ? "1 waiting" : "\(store.asks.count) waiting").accessibilityLabel(store.asks.count == 1 ? "An agent is waiting for you" : "\(store.asks.count) agents are waiting for you") }
            else if n > 1 { Text("\(n)").accessibilityLabel("\(n) things need you") }
        }
        // This view lives as long as the app, so notifications and the shortcut can open the window through it.
        .onAppear { store.openMainWindow = { openWindow(id: "main") } }
    }
}

/// The panel under the menu bar icon.
struct MenuBarPanel: View {
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @ObservedObject private var hotKey = HotKey.shared
    @State private var adding = false // stays while the panel is closed to go and copy the key
    @State private var query = ""
    @State private var focus = 0
    private static let rows = 5

    var body: some View {
        VStack(spacing: 0) {
            if adding, store.loadState != .cliMissing { TokenForm(mode: .add, close: { adding = false }) } else { overview }
        }
        .frame(width: S(348))
        .background(Theme.bg).tint(Theme.accent)
        .id(store.textSize)
        // Open, the panel is ready to type or paste into. macOS would choose its first button.
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.didBecomeKeyNotification)) { n in
            guard let w = n.object as? NSWindow, "\(type(of: w))".contains("MenuBarExtra") else { return }
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.12) { focus += 1 } // after SwiftUI made its own choice
        }
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.didResignKeyNotification)) { n in
            if let w = n.object as? NSWindow, "\(type(of: w))".contains("MenuBarExtra") { query = "" }
        }
    }

    private var q: String { query.trimmingCharacters(in: .whitespaces) }
    /// What needs you first, then the key used last. Or what was typed.
    private var keys: [Token] {
        let all = store.tokens.filter(\.needsAttention).sorted { ($0.rank, $0.ends ?? .distantFuture, $0.name) < ($1.rank, $1.ends ?? .distantFuture, $1.name) } + nav.working
        guard !q.isEmpty else { return all }
        return all.filter { $0.name.localizedCaseInsensitiveContains(q) || ProviderStyle.info($0.provider).label.localizedCaseInsensitiveContains(q) || ($0.commands ?? []).contains { $0.localizedCaseInsensitiveContains(q) } }
    }

    @ViewBuilder private var overview: some View {
        let keys = keys
        // An agent that waits is shown even while searching.
        let first = (q.isEmpty || !store.asks.isEmpty) && store.loadState != .cliMissing ? nav.needs.first : nil
        let shown = q.isEmpty ? Array(nav.needs.prefix(3)) : [first].compactMap { $0 }
        let rest = keys.filter { k in !shown.contains { if case .key(let t) = $0 { return t.name == k.name }; return false } }
        header
        if store.loadState != .cliMissing, !store.tokens.isEmpty {
            FindField { SearchField(text: $query, prompt: "Find, or paste a key to add it", focus: focus, pasted: { query = ""; adding = true }, entered: { if let t = rest.first, !q.isEmpty { store.show(.key(t.name)); query = "" } }) } trailing: { EmptyView() }
                .padding(.horizontal, 12).padding(.bottom, 12)
        }
        if let n = store.notice {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text(n.text).font(.ui(size: 12, weight: n.isError ? .regular : .medium)).foregroundStyle(n.isError ? Theme.bad : Theme.good).lineLimit(3).fixedSize(horizontal: false, vertical: true).frame(maxWidth: .infinity, alignment: .leading)
                if n.isError { Button { store.dismissNotice() } label: { Image(systemName: "xmark") }.buttonStyle(LinkButton(quiet: true)).accessibilityLabel("Dismiss") }
            }
            .padding(.horizontal, 14).padding(.bottom, 10)
        }
        if q.isEmpty { now }
        // What can't wait is answered right here, without opening the window.
        if let first {
            let more = q.isEmpty ? Array(nav.needs.dropFirst().filter { if case .ask = $0 { return false }; return true }.prefix(2)) : []
            section("Needs you")
            if case .ask = first { AskCard(need: first, compact: true).id(first.id).padding(.horizontal, 12).padding(.bottom, 8) } else { PanelNeed(need: first).id(first.id) }
            ForEach(more) { PanelNeed(need: $0, quiet: true).id($0.id) }
            if q.isEmpty, nav.needs.count > 1 + more.count {
                Button { store.show(); nav.go(.keys) } label: { MoreLabel("\(nav.needs.count - 1 - more.count) more").frame(maxWidth: .infinity, alignment: .trailing) }
                    .buttonStyle(LinkButton()).padding(.horizontal, 14).padding(.vertical, 8)
            }
            Hairline()
        }
        if !rest.isEmpty {
            VStack(spacing: 0) {
                ForEach(rest.prefix(q.isEmpty ? Self.rows : 8)) { PanelRow(token: $0) }
                if q.isEmpty, rest.count > Self.rows {
                    Button { store.show(); nav.go(.vault) } label: { MoreLabel("All \(keys.count) keys").frame(maxWidth: .infinity, minHeight: S(26), alignment: .trailing) }
                        .buttonStyle(LinkButton()).padding(.horizontal, 14)
                }
            }
            .padding(.vertical, 5)
        } else if !q.isEmpty {
            Text("No key matches").font(.ui(size: 13)).foregroundStyle(Theme.soft).frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 14).padding(.bottom, 14)
        }
        Hairline()
        HStack(spacing: 8) {
            Button { adding = true } label: { Label("Add key", systemImage: "plus") }.buttonStyle(MainButton(strong: nav.needs.isEmpty))
                .disabled(store.loadState == .cliMissing)
            Button("Open Ocluso") { store.show() }.buttonStyle(MainButton(strong: false))
                .help(hotKey.active ? "\(HotKey.label) from anywhere" : "")
            Spacer(minLength: 0)
            SettingsLink { Image(systemName: "gearshape") }.buttonStyle(IconButton()).help("Settings").accessibilityLabel("Settings")
                // Without a Dock icon the app is not active, and Settings would open behind other windows.
                .simultaneousGesture(TapGesture().onEnded { NSApp.setActivationPolicy(.regular); NSApp.activate(ignoringOtherApps: true) })
            Button { NSApp.terminate(nil) } label: { Image(systemName: "power") }.buttonStyle(IconButton()).help("Quit Ocluso").accessibilityLabel("Quit Ocluso")
        }
        .padding(.leading, 12).padding(.trailing, 8).padding(.vertical, 10)
    }

    private var header: some View {
        HStack(spacing: 9) {
            Mark(size: 20)
            Text(summary).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Theme.ink).lineLimit(2).fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 6)
            if let hold = store.clipboard {
                ClipboardCountdown(hold: hold).font(.ui(size: 12)).foregroundStyle(Theme.soft).lineLimit(2).multilineTextAlignment(.trailing)
                Button("Clear") { store.clearClipboard() }.buttonStyle(PillButton())
            } else {
                Text(store.busy ? "Checking…" : second).font(.ui(size: 12)).foregroundStyle(Theme.soft).lineLimit(1)
                if !store.tokens.isEmpty, store.loadState != .cliMissing {
                    Button { Task { await store.check() } } label: { Image(systemName: "arrow.clockwise") }.buttonStyle(IconButton()).disabled(store.busy).help("Check all keys now").accessibilityLabel("Check all keys now")
                }
            }
        }
        .padding(.leading, 14).padding(.trailing, 8).padding(.vertical, 8).frame(minHeight: S(46))
    }

    private func section(_ title: String) -> some View {
        Text(title).font(.ui(size: 11.5, weight: .semibold)).foregroundStyle(Theme.faint).frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 14).padding(.top, 10).padding(.bottom, 6).accessibilityAddTraits(.isHeader)
    }

    /// Sessions an agent is working in, or was in the last quarter hour. Click one to see it in Activity.
    @ViewBuilder private var now: some View {
        let recent = store.tasks.filter { $0.isUse && $0.isAgent && Date().timeIntervalSince($0.last) < 900 }.prefix(3)
        if !recent.isEmpty {
            section("Now")
            ForEach(Array(recent)) { t in
                let live = Date().timeIntervalSince(t.last) < 150
                Button { store.show(); nav.open(.task(t.id)) } label: {
                    HStack(spacing: 8) {
                        ActorMark(actor: t.mark, size: 20)
                        VStack(alignment: .leading, spacing: 1) {
                            Text(t.who + (t.place.map { " · \(Folder.name($0))" } ?? "")).font(.ui(size: 12.5, weight: .semibold)).foregroundStyle(Theme.ink)
                            Text((t.tokens.first ?? "a key") + " " + (live ? "now" : Fmt.ago(t.last)) + (t.blocked.isEmpty ? "" : " · \(t.blocked.count) blocked"))
                                .font(.ui(size: 12)).foregroundStyle(t.blocked.isEmpty ? (live ? Theme.accent : Theme.soft) : Theme.blocked)
                        }
                        .lineLimit(1)
                        Spacer(minLength: 0)
                    }
                    .padding(.horizontal, 14).frame(minHeight: S(38)).contentShape(Rectangle())
                }
                .buttonStyle(.plain).help("See this session in Activity")
            }
            Hairline().padding(.top, 6)
        }
    }

    private var second: String {
        if store.tokens.isEmpty { return "" }
        let checked = store.tokens.compactMap { $0.last_check?.at }.max()
        return checked.map { "Checked \(Fmt.ago($0))" } ?? "Not checked yet"
    }

    private var summary: String {
        let n = nav.needs.count
        if !store.tokens.isEmpty { return store.asks.isEmpty ? (n == 0 ? "All in order" : (n == 1 ? "1 thing needs you" : "\(n) things need you")) : (store.asks.count == 1 ? "\(store.asks[0].who) is waiting" : "\(store.asks.count) agents are waiting") }
        switch store.loadState {
        case .loading: return "Loading your keys…"
        case .loaded: return "No keys yet. Add your first one below."
        case .cliMissing: return "The ocluso command is missing"
        case .failed: return "Your keys could not be loaded"
        }
    }
}

/// The most pressing thing, in one row with its button.
private struct PanelNeed: View {
    let need: Need
    var quiet = false // after the first: no fill, smaller button
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    var body: some View {
        VStack(spacing: 0) {
            if !quiet { Hairline() }
            HStack(spacing: 8) {
                switch need {
                case .key(let t):
                    let main = nav.mainAction(t)
                    Button { store.show(.key(t.name)) } label: { words(ProviderMark(provider: t.provider, name: t.name), t.name, KeyWords.short(t), t.rank == 0 ? Theme.bad : Theme.warn, mono: true) }.buttonStyle(.plain).help("Open \(t.name)")
                    Button(main.title == "Open" ? "Replace" : main.title) { store.show(); if main.title == "Open" { store.sheet = .rotate(t) } else { main.run() } }.buttonStyle(MainButton(strong: !quiet)).disabled(!main.enabled)
                case .tip(let t):
                    words(SymbolMark(symbol: t.symbol), t.title, t.short, Theme.soft, mono: false)
                    Button(t.button) { store.show(); t.run() }.buttonStyle(MainButton(strong: !quiet))
                case .ask: EmptyView()
                }
            }
            .padding(.leading, 14).padding(.trailing, 12).padding(.vertical, quiet ? 7 : 10).background(quiet ? .clear : Theme.pane)
            if !quiet { Hairline() }
        }
    }
    private func words(_ mark: some View, _ title: String, _ detail: String, _ tint: Color, mono: Bool) -> some View {
        HStack(spacing: 8) {
            mark
            VStack(alignment: .leading, spacing: 1) {
                Text(title).font(.ui(size: mono ? 12.5 : 13, weight: mono ? .medium : .semibold, design: mono ? .monospaced : .default)).foregroundStyle(Theme.ink).truncationMode(.middle)
                Text(detail).font(.ui(size: 12)).foregroundStyle(tint)
            }
            .lineLimit(1)
            Spacer(minLength: 6)
        }
        .contentShape(Rectangle())
    }
}

private struct PanelRow: View {
    let token: Token
    @EnvironmentObject var store: TokenStore
    @State private var over = false
    var body: some View {
        let t = token
        Button { store.show(.key(t.name)) } label: {
            HStack(spacing: 8) {
                KeyMark(token: t)
                Text(t.name).font(.ui(size: 12.5, weight: .medium, design: .monospaced)).foregroundStyle(Theme.ink).truncationMode(.middle)
                Spacer(minLength: 6)
                Text(detail(t)).font(.ui(size: 12)).monospacedDigit().foregroundStyle(t.needsAttention ? (t.rank == 0 ? Theme.bad : Theme.warn) : Theme.soft).layoutPriority(1)
            }
            .lineLimit(1).padding(.horizontal, 14).frame(minHeight: S(34))
            .background(over ? Theme.hover : .clear)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain).onHover { over = $0 }
        .contextMenu { MenuItems(entries: Nav.shared.actions(t)) }
        .accessibilityLabel(KeyWords.spoken(t)).help(t.name)
    }
    private func detail(_ t: Token) -> String {
        if t.isInvalid { return "stopped working" }
        if t.ends != nil { return KeyWords.left(t) }
        return t.isUnverified && KeyWords.hasCheck(t) ? KeyWords.trailing(t) : ""
    }
}
