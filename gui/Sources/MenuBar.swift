import SwiftUI

struct MenuBarLabel: View {
    @ObservedObject var store: TokenStore
    @ObservedObject private var pause = PauseState.shared
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        let n = Nav.shared.needCount // the same number as Home's headline
        let live = store.agentLive
        let silenced = SafetySwitches.shared.warnings // a switched-off alert keeps the dot until it is on again
        HStack(spacing: 4) {
            (store.clipboard != nil ? Image(systemName: "doc.on.clipboard.fill") : Image(nsImage: Brand.menuBar(live: live, dot: n > 0 || !store.asks.isEmpty || !silenced.isEmpty, paused: pause.all != nil)))
                .accessibilityLabel("Ocluso" + (n == 1 && store.asks.isEmpty ? ", 1 thing needs you" : "") + (silenced.isEmpty ? "" : ", \(silenced.map(\.title).joined(separator: " and ")) off") + (live ? ", an agent is using a key" : ""))
            // A waiting agent says so in words: it is the one thing that can't wait.
            if !store.asks.isEmpty { Text(store.asks.count == 1 ? "1 waiting" : "\(store.asks.count) waiting").accessibilityLabel(store.asks.count == 1 ? "An agent is waiting for you" : "\(store.asks.count) agents are waiting for you") }
            else if n > 1 { Text("\(n)").accessibilityLabel("\(n) things need you") }
        }
        // This view lives as long as the app, so notifications and the shortcut can open the window through it.
        .onAppear { store.openMainWindow = { openWindow(id: "main") } }
        .onChange(of: store.activityRevision) { Moments.shared.look(store) }
        .task { while !Task.isCancelled { await pause.refresh(force: true); try? await Task.sleep(for: .seconds(60)) } }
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
    @State private var allPaused = false
    @State private var windows: [OpenWindow] = []
    @State private var acting = false
    private static let rows = 5

    struct OpenWindow: Decodable, Hashable { var scope: String; var who: String; var until: Date; var keys: [String]?; var session: String? }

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
            Task { await loadState() }
        }
        .task { await loadState() }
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
                .padding(.horizontal, 16).padding(.bottom, 12)
        }
        if let n = store.notice {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text(n.text).font(.ui(size: 11.5, weight: n.isError ? .regular : .medium)).foregroundStyle(n.isError ? Theme.bad : Theme.good).lineLimit(3).fixedSize(horizontal: false, vertical: true).frame(maxWidth: .infinity, alignment: .leading)
                if n.isError { Button { store.dismissNotice() } label: { Image(systemName: "xmark") }.buttonStyle(LinkButton(quiet: true)).accessibilityLabel("Dismiss") }
            }
            .padding(.horizontal, 16).padding(.bottom, 12)
        }
        // What can't wait is answered right here, without opening the window.
        if let first {
            let more = q.isEmpty ? Array(nav.needs.dropFirst().filter { if case .ask = $0 { return false }; return true }.prefix(2)) : []
            section("Needs you")
            if case .ask = first { AskCard(need: first, compact: true).id(first.id).padding(.horizontal, 16).padding(.bottom, 8) } else { PanelNeed(need: first).id(first.id) }
            ForEach(more) { PanelNeed(need: $0, quiet: true).id($0.id) }
            if q.isEmpty, nav.needs.count > 1 + more.count {
                Button { store.show(); nav.go(.keys); HomeState.shared.all = true } label: { MoreLabel("\(nav.needs.count - 1 - more.count) more").frame(maxWidth: .infinity, alignment: .trailing) }
                    .buttonStyle(LinkButton()).padding(.horizontal, 16).padding(.vertical, 8)
            }
            if !q.isEmpty, !rest.isEmpty { Hairline() }
        }
        if q.isEmpty { now }
        if q.isEmpty { notes }
        if !q.isEmpty, !rest.isEmpty {
            VStack(spacing: 0) {
                ForEach(rest.prefix(q.isEmpty ? Self.rows : 8)) { PanelRow(token: $0) }
                if q.isEmpty, rest.count > Self.rows {
                    Button { store.show(); nav.go(.vault) } label: { MoreLabel("All \(keys.count) keys").frame(maxWidth: .infinity, minHeight: S(26), alignment: .trailing) }
                        .buttonStyle(LinkButton()).padding(.horizontal, 16)
                }
            }
            .padding(.vertical, 4)
        } else if !q.isEmpty {
            Text("No key matches").font(.ui(size: 13)).foregroundStyle(Theme.soft).frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 16).padding(.bottom, 16)
        }
        Hairline()
        VStack(spacing: 0) {
            FooterRow(title: "Open Ocluso", shortcut: hotKey.active ? HotKey.label : nil) { store.show() }
            FooterRow(title: "Add a Key…") { adding = true }.disabled(store.loadState == .cliMissing)
            SettingsLink { FooterLabel(title: "Settings…", shortcut: "⌘,") }.buttonStyle(.plain)
                // Without a Dock icon the app is not active, and Settings would open behind other windows.
                .simultaneousGesture(TapGesture().onEnded { NSApp.setActivationPolicy(.regular); NSApp.activate(ignoringOtherApps: true) })
            FooterRow(title: "Quit", shortcut: "⌘Q") { NSApp.terminate(nil) }
        }
        .padding(.vertical, 4)
    }

    /// Whether all agents are paused, and which Touch ID windows are open.
    private func loadState() async {
        struct Paused: Decodable { var agents: Date? }
        struct Locks: Decodable { var open: [OpenWindow]? }
        let p: Paused? = await CLI.run(["pause", "--list", "--json"], timeout: 10).json()
        allPaused = p?.agents != nil
        let l: Locks? = await CLI.run(["lock", "--list", "--json"], timeout: 10).json()
        windows = (l?.open ?? []).filter { $0.until > Date() }.sorted { $0.until < $1.until }
    }

    private func act(_ args: [String]) async {
        acting = true
        defer { acting = false }
        _ = await store.perform(args)
        await loadState()
        await PauseState.shared.refresh(force: true)
    }

    /// Open Touch ID windows and a key on the clipboard: each with the one thing to do about it.
    @ViewBuilder private var notes: some View {
        if !windows.isEmpty || store.clipboard != nil {
            Hairline()
            VStack(spacing: 0) {
                ForEach(windows.prefix(3), id: \.self) { w in
                    let left = max(1, Int(w.until.timeIntervalSinceNow / 60))
                    NoteRow(text: "\((w.keys ?? []).first ?? (w.scope.isEmpty ? "Keys" : Folder.name(w.scope))) open · \(w.who) · \(left)m", button: "Close") {
                        Task { await act(w.session.map { ["lock", "--session", $0] } ?? ["lock"]) }
                    }
                    .disabled(acting)
                }
                if let hold = store.clipboard {
                    HStack(spacing: 8) {
                        ClipboardCountdown(hold: hold).font(.ui(size: 11.5)).foregroundStyle(Palette.soft).lineLimit(1)
                        Spacer(minLength: 6)
                        Button("Clear") { store.clearClipboard() }.buttonStyle(PillButton())
                    }
                    .padding(.horizontal, 16).frame(minHeight: S(32))
                }
            }
            .padding(.vertical, 4)
        }
    }

    private var header: some View {
        HStack(alignment: .center, spacing: 8) {
            Mark(size: 20)
            VStack(alignment: .leading, spacing: 2) {
                Text(allPaused ? "All agents paused" : summary).font(.ui(size: 13, weight: .semibold)).foregroundStyle(allPaused ? Palette.red : Palette.ink).lineLimit(2).fixedSize(horizontal: false, vertical: true)
                Text(allPaused ? "Your terminals still work" : store.busy ? "Checking…" : second).font(.ui(size: 11.5)).foregroundStyle(Palette.faint).lineLimit(1)
            }
            Spacer(minLength: 6)
            if store.loadState != .cliMissing, !store.tokens.isEmpty {
                Button { Task { await act(allPaused ? ["resume", "--agents"] : ["pause", "--agents"]) } } label: {
                    Text(allPaused ? "Resume all" : "Pause all").foregroundStyle(allPaused ? Palette.ink : Palette.red)
                }
                .buttonStyle(PillButton()).disabled(acting)
                .help(allPaused ? "AI agents get keys again" : "No AI agent gets a key until you resume. Terminals keep working")
            }
        }
        .padding(.horizontal, 16).padding(.vertical, 8).frame(minHeight: S(50))
    }

    private func section(_ title: String) -> some View {
        Text(title).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 16).padding(.top, 12).padding(.bottom, 6).accessibilityAddTraits(.isHeader)
    }

    /// Conversations that used a key in the last quarter hour: a lane of minutes each, as on Home.
    @ViewBuilder private var now: some View {
        let nowDate = Date()
        let recent = Lanes.conversations(store.activity, span: .hour, now: nowDate)
            .filter { $0.slots.suffix(15).contains { $0.uses > 0 } || $0.marks.contains { $0.slot >= 45 } }.prefix(4)
        if !recent.isEmpty {
            Hairline() // each part draws the line above it, so two never meet
            section("Now · last 15 min")
            ForEach(Array(recent), id: \.id) { l in
                let bars = l.slots.suffix(15).map(\.uses)
                let n = bars.reduce(0, +)
                let waiting = store.asks.contains { a in l.session != nil && a.session == l.session }
                let hot = bars.filter { $0 > 2 }.count >= 5
                Button { store.show(); nav.open(.conversation(l.id)) } label: {
                    HStack(spacing: 8) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(l.session.flatMap { SessionNames.shared.name($0) }.map { "\(Agents.label(l.actor)) · \(Outside.name($0, max: 40))" } ?? l.title).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink)
                            Text(allPaused && l.actor != "human" ? "paused · keys refused" : waiting ? "waiting for you" : hot ? "busy · a loop?" : l.folder)
                                .font(.ui(size: 11.5)).foregroundStyle(waiting || hot ? Palette.amber : Palette.faint)
                        }
                        .lineLimit(1).truncationMode(.middle)
                        Spacer(minLength: 6)
                        HStack(alignment: .bottom, spacing: 1.5) {
                            ForEach(bars.indices, id: \.self) { i in
                                RoundedRectangle(cornerRadius: 1).fill(bars[i] > 2 ? Palette.amberFill : bars[i] > 0 ? Palette.bar : Palette.track)
                                    .frame(width: 3, height: bars[i] > 0 ? min(18, 3 + CGFloat(bars[i]) * 4) : 1)
                            }
                        }
                        .frame(height: 18, alignment: .bottom).accessibilityHidden(true)
                        Text("\(n)").font(.ui(size: 11.5)).monospacedDigit().foregroundStyle(hot ? Palette.amber : Palette.soft).frame(minWidth: 22, alignment: .trailing)
                        if l.actor != "human", let s = l.session, !allPaused { PauseButton(session: s, compact: true) }
                    }
                    .opacity(allPaused && l.actor != "human" ? 0.45 : 1)
                    .padding(.horizontal, 16).frame(minHeight: S(38)).contentShape(Rectangle())
                }
                .buttonStyle(.plain).help("Open this conversation")
                .accessibilityLabel("\(l.title), \(Fmt.count(n, "use")) in 15 minutes")
            }
            Color.clear.frame(height: 6)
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
            .padding(.horizontal, 16).padding(.vertical, quiet ? 8 : 12).background(quiet ? .clear : Theme.pane)
            if !quiet { Hairline() }
        }
    }
    private func words(_ mark: some View, _ title: String, _ detail: String, _ tint: Color, mono: Bool) -> some View {
        HStack(spacing: 8) {
            mark
            VStack(alignment: .leading, spacing: 2) {
                Said(title, key: mono ? title : nil, weight: .semibold).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Theme.ink).truncationMode(.middle)
                Said(detail, size: 11.5).font(.ui(size: 11.5)).foregroundStyle(tint)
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
                Text(t.name).font(.ui(size: 13, weight: .medium, design: .monospaced)).foregroundStyle(Theme.ink).truncationMode(.middle)
                Spacer(minLength: 6)
                Text(detail(t)).font(.ui(size: 11.5)).monospacedDigit().foregroundStyle(t.needsAttention ? (t.rank == 0 ? Theme.bad : Theme.warn) : Theme.soft).layoutPriority(1)
            }
            .lineLimit(1).padding(.horizontal, 16).frame(minHeight: S(34))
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

/// A row at the foot of the panel, like a menu item.
private struct FooterRow: View {
    let title: String
    var shortcut: String?
    let run: () -> Void
    var body: some View { Button(action: run) { FooterLabel(title: title, shortcut: shortcut) }.buttonStyle(.plain) }
}

private struct FooterLabel: View {
    let title: String
    var shortcut: String?
    @State private var over = false
    var body: some View {
        HStack {
            Text(title).font(.ui(size: 13)).foregroundStyle(Palette.ink)
            Spacer()
            if let shortcut { Text(shortcut).font(.ui(size: 11.5)).foregroundStyle(Palette.faint) }
        }
        .padding(.horizontal, 16).frame(minHeight: S(28))
        .background(over ? Theme.hover : .clear).contentShape(Rectangle()).onHover { over = $0 }
    }
}

/// Something open for a while, and the one way to end it.
private struct NoteRow: View {
    let text: String
    let button: String
    let run: () -> Void
    var body: some View {
        HStack(spacing: 8) {
            Circle().strokeBorder(Palette.green, lineWidth: 2).frame(width: 10, height: 10)
            Text(text).font(.ui(size: 11.5)).foregroundStyle(Palette.soft).lineLimit(1).truncationMode(.middle)
            Spacer(minLength: 6)
            Button(button, action: run).buttonStyle(PillButton())
        }
        .padding(.horizontal, 16).frame(minHeight: S(32))
    }
}
