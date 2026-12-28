import SwiftUI

/// One thing that needs the user: an agent's question, a key, or a suggestion.
enum Need: Identifiable {
    case ask(Ask), key(Token), tip(Tip)
    var id: String {
        switch self {
        case .ask(let a): return "ask-" + a.id
        case .key(let t): return "key-" + t.name
        case .tip(let t): return "tip-" + t.id
        }
    }
    var item: Nav.Item {
        switch self {
        case .ask(let a): return .ask(a.id)
        case .key(let t): return .key(t.name)
        case .tip(let t): return .tip(t.id)
        }
    }
}

extension Agents {
    /// The name an agent goes by in the log, for a tool `setup` connects.
    static func actor(tool id: String) -> String { ["claude": "claude-code", "gemini": "gemini-cli", "claude_desktop": "claude-desktop", "vs-code": "vscode", "jetbrains": "junie"][id] ?? id }
}

extension TokenStore {
    /// Whether an agent is using keys now. The menu bar icon asks this on every change, so only the newest entries are looked at.
    var agentLive: Bool {
        let from = Date().addingTimeInterval(-150)
        return activity.prefix { $0.time > from }.contains { $0.isAgent && ($0.event == "access" || $0.event == "denied") }
    }

    /// Keys still readable by any program, by where they are.
    var plainKeys: (shell: Int, env: Int, mcp: Int, files: Int) {
        let env = envFiles.values.flatMap { $0 }.reduce(0) { $0 + ($1.plain?.count ?? 0) }
        let mcp = (integrations?.mcp_servers ?? []).filter { $0.status == "exposed" }.reduce(0) { $0 + max($1.keys?.count ?? 1, 1) }
        return (rcFindings.count, env, mcp, looseFiles.count)
    }
}

extension TokenStore {
    /// When a key was last used and by whom ("human", "claude-code"…), as far as the log goes back.
    func lastUse(of name: String) -> (when: Date, who: String?)? {
        if let use = lastUses[name] { return use }
        let places = self.places?.tokens.first { $0.name == name }?.places ?? []
        guard let p = places.filter({ $0.last != nil }).max(by: { $0.last! < $1.last! }), let when = p.last else { return nil }
        return (when, p.agents?.first)
    }
}

/// "All 9 keys", and on to them.
struct MoreLabel: View {
    let text: String
    init(_ text: String) { self.text = text }
    var body: some View { Onward(text) }
}

/// A request that was just answered says so for a moment, then goes.
struct AskDone: View {
    let done: TokenStore.Answered
    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: done.stored ? "checkmark" : "xmark").font(.ui(size: 13, weight: .semibold)).foregroundStyle(done.stored ? Theme.good : Theme.soft).frame(width: S(22))
            VStack(alignment: .leading, spacing: 2) {
                Text(done.stored ? (done.ask.isRotation ? "Replaced \(done.ask.name)" : "Stored \(done.ask.name)") : "Declined").font(.ui(size: 13, weight: .semibold)).foregroundStyle(Theme.ink)
                Text(done.stored ? "\(done.ask.who) is carrying on. It was only told the key is there." : "\(done.ask.who) was told no. It can ask again in two minutes.").font(.ui(size: 13)).foregroundStyle(Theme.soft)
            }
            Spacer(minLength: 0)
        }
        .padding(16).boxed(edge: done.stored ? Palette.green : Palette.separator)
        .accessibilityElement(children: .combine)
    }
}

/// An agent's question, with the field that answers it.
struct AskCard: View {
    let need: Need
    var compact = false // in the menu bar panel
    var body: some View {
        if case .ask(let a) = need {
            VStack(alignment: .leading, spacing: compact ? 12 : 16) {
                HStack(spacing: 8) {
                    ActorMark(actor: a.agent, size: compact ? 22 : 24)
                    VStack(alignment: .leading, spacing: 2) {
                        Said(a.title, size: compact ? 13 : 17, weight: .semibold).font(.ui(size: compact ? 13 : 17, weight: .semibold)).foregroundStyle(Theme.ink).lineLimit(2).fixedSize(horizontal: false, vertical: true)
                        Text(since(a)).font(.ui(size: 11.5, weight: .medium)).foregroundStyle(Theme.accent).lineLimit(1)
                    }
                    Spacer(minLength: 0)
                }
                AskForm(ask: a, compact: compact)
            }
            .padding(compact ? 12 : 16).frame(maxWidth: .infinity, alignment: .leading)
            .boxed(edge: Palette.mint)
        }
    }
    private func since(_ a: Ask) -> String {
        let s = a.at.map { "waiting since \($0.formatted(date: .omitted, time: .shortened))" } ?? "waiting for you"
        return SessionNames.shared.name(a.session).map { "\($0) · \(s)" } ?? KeyWords.sentence(s)
    }
}

/// A filled dot for a state, an empty ring for none.
struct StateDot: View {
    let tint: Color?
    var body: some View {
        Circle().fill(tint ?? .clear).strokeBorder(tint ?? Theme.faint, lineWidth: 1.5).frame(width: 8, height: 8).accessibilityHidden(true)
    }
}

// MARK: - Keys

/// Keys as a table. Columns go when there is no room for them, the least needed first.
struct KeyTable: View {
    let keys: [Token]
    let selected: Nav.Item?
    let width: CGFloat
    var all = true // every row can be chosen with the arrow keys
    var brief = false // on Home: only whether it works, when it was used and when it ends
    var sort: Binding<String>? = nil // the Keys page: click a column to sort by it
    @EnvironmentObject var store: TokenStore

    struct Columns {
        let goes: Bool, works: Bool, bar: Bool, kept: Bool, brief: Bool, uses: Bool
        var provider = false, hosts = false
        var widths: [String: CGFloat] = [:] // set by dragging a column's edge
        /// A column's width: what the user dragged it to, or what it starts as.
        func w(_ key: String, _ start: CGFloat) -> CGFloat { widths[key] ?? start }
        /// Where each key is kept is only worth a column when there are several places.
        init(_ width: CGFloat, places: Int, brief: Bool, recording: Bool = false) {
            self.brief = brief; kept = !brief && places > 1 && width > S(1000); goes = false; works = width > S(620); bar = width > S(560); uses = !brief && width > S(700)
            provider = !brief && width > S(920); hosts = !brief && recording && width > S(1020) // the name comes first
        }
    }

    @State private var widths = KeyTable.savedWidths()

    var body: some View {
        var c = Columns(width, places: Set(store.tokens.map(\.storeLabel)).count, brief: brief, recording: store.tokens.contains { $0.record_hosts == true })
        if !brief { c.widths = widths }
        return VStack(spacing: 0) {
            HStack(spacing: 12) {
                head("Name", "name").frame(maxWidth: .infinity, alignment: .leading)
                if c.provider { head("Provider", "provider").frame(width: c.w("provider", S(100)), alignment: .leading).overlay(alignment: .trailing) { edge("provider", S(100)) } }
                head(c.works ? "Works" : "", "works").frame(width: c.works ? c.w("works", S(96)) : S(16), alignment: .leading).overlay(alignment: .trailing) { if c.works { edge("works", S(96)) } }
                if c.kept { Text("Kept in").frame(width: c.w("kept", S(130)), alignment: .leading).overlay(alignment: .trailing) { edge("kept", S(130)) } }
                if c.goes { Text("Goes to").frame(width: c.w("goes", S(120)), alignment: .leading).overlay(alignment: .trailing) { edge("goes", S(120)) } }
                if c.hosts { Text("Connected to").frame(width: c.w("hosts", S(140)), alignment: .leading).overlay(alignment: .trailing) { edge("hosts", S(140)) } }
                if c.uses { head("Uses", "uses").frame(width: c.w("uses", S(64)), alignment: .trailing).overlay(alignment: .trailing) { edge("uses", S(64)) } }
                head("Last used", "used").frame(width: c.w("used", S(92)), alignment: .leading).overlay(alignment: .trailing) { edge("used", S(92)) }
                head("Runs out", "ends").frame(width: c.bar ? c.w("ends", S(150)) : S(90), alignment: .leading)
                Color.clear.frame(width: S(68), height: 1)
            }
            .font(.ui(size: 11.5, weight: .medium)).foregroundStyle(Theme.faint).lineLimit(1).padding(.horizontal, 8).padding(.bottom, 6).accessibilityHidden(sort == nil)
            ForEach(keys, id: \.name) { t in
                Hairline()
                let counts = all || !t.needsAttention
                KeyRow(token: t, columns: c, selected: counts && selected == .key(t.name)).id(counts ? Nav.Item.key(t.name) : .command("row " + t.name))
            }
            Hairline()
        }
        .padding(.horizontal, -8)
    }

    /// The right edge of a column's title, on the Keys page: drag it to make the column wider or narrower,
    /// double-click it to put it back. The widths are kept.
    @ViewBuilder private func edge(_ key: String, _ start: CGFloat) -> some View {
        if sort != nil {
            ColumnEdge(width: Binding(get: { widths[key] ?? start }, set: { widths[key] = $0 }), range: S(48)...S(360)) {
                widths[key] = nil
            } done: { KeyTable.save(widths) }
            .offset(x: 9)
        }
    }

    static func savedWidths() -> [String: CGFloat] {
        (UserDefaults.standard.dictionary(forKey: "keyColumns") as? [String: Double] ?? [:]).mapValues { CGFloat($0) }
    }
    static func save(_ w: [String: CGFloat]) { UserDefaults.standard.set(w.mapValues { Double($0) }, forKey: "keyColumns") }

    /// A column's title; on the Keys page a button that sorts by it, and again to undo.
    @ViewBuilder private func head(_ title: String, _ key: String) -> some View {
        if let s = sort, !title.isEmpty {
            Button { s.wrappedValue = s.wrappedValue == key ? "" : key } label: {
                HStack(spacing: 4) {
                    Text(title).foregroundStyle(s.wrappedValue == key ? Theme.ink : Theme.faint)
                    if s.wrappedValue == key { Image(systemName: "chevron.down").font(.ui(size: 10, weight: .semibold)).foregroundStyle(Theme.ink) }
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain).help(s.wrappedValue == key ? "Back to the usual order" : "Sort by \(title.lowercased())")
            .accessibilityAddTraits(s.wrappedValue == key ? .isSelected : [])
        } else { Text(title) }
    }
}

private struct KeyRow: View {
    let token: Token
    let columns: KeyTable.Columns
    let selected: Bool
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @State private var over = false

    var body: some View {
        let t = token
        let use = store.lastUse(of: t.name)
        let state = KeyWords.works(t)
        Button { nav.open(.key(t.name)) } label: {
            HStack(spacing: 12) {
                HStack(spacing: 8) {
                    KeyMark(token: t)
                    Text(t.name).font(.ui(size: 13, weight: .medium, design: .monospaced)).foregroundStyle(Theme.ink).truncationMode(.middle)
                    if t.agents != nil { Image(systemName: "hand.raised").font(.ui(size: 10)).foregroundStyle(Theme.faint).help(KeyWords.agents(t)) }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                if columns.provider { Text(ProviderStyle.info(t.provider).label).foregroundStyle(Theme.soft).truncationMode(.tail).frame(width: columns.w("provider", S(100)), alignment: .leading) }
                HStack(spacing: 6) {
                    Group { if let s = state.symbol { Image(systemName: s).font(.ui(size: 10, weight: .semibold)).foregroundStyle(state.tint) } else { StateDot(tint: nil) } }.frame(width: S(12))
                    if columns.works { Text(state.word).foregroundStyle(state.symbol == nil ? Theme.soft : (t.isInvalid ? Theme.bad : Theme.ink)) }
                }
                .frame(width: columns.works ? columns.w("works", S(96)) : S(16), alignment: .leading).help(state.word)
                if columns.kept { Text(t.hasValue ? t.storeLabel : "AWS sign-in").foregroundStyle(Theme.soft).truncationMode(.tail).frame(width: columns.w("kept", S(130)), alignment: .leading).help(t.from ?? t.storeLabel) }
                if columns.goes { Text(t.key_file?.isSSH == true ? "ssh, git" : (t.commands ?? []).joined(separator: ", ")).font(.ui(size: 13, design: .monospaced)).foregroundStyle(Theme.soft).frame(width: columns.w("goes", S(120)), alignment: .leading) }
                if columns.hosts { connectedTo(t).frame(width: columns.w("hosts", S(140)), alignment: .leading) }
                if columns.uses {
                    let n = store.places?.tokens.first { $0.name == t.name }?.uses ?? 0
                    Text(n == 0 ? "–" : n.formatted(.number)).foregroundStyle(n == 0 ? Theme.faint : Theme.soft).frame(width: columns.w("uses", S(64)), alignment: .trailing)
                }
                last(use).frame(width: columns.w("used", S(92)), alignment: .leading)
                ends(t).frame(width: columns.bar ? columns.w("ends", S(150)) : S(90), alignment: .leading)
                Color.clear.frame(width: S(68), height: 1)
            }
            .font(.ui(size: 13)).monospacedDigit().lineLimit(1)
            .padding(.horizontal, 8).frame(minHeight: S(36))
            .background(selected ? Theme.selection : (over ? Theme.hover : .clear))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .contextMenu { MenuItems(entries: nav.actions(t)) }
        .accessibilityElement(children: .ignore).accessibilityLabel(KeyWords.spoken(t) + (use.map { ", last used \(Fmt.ago($0.when))" } ?? ", never used"))
        .accessibilityAddTraits(selected ? [.isButton, .isSelected] : .isButton)
        .accessibilityAction { nav.open(.key(t.name)) }
        // On top of the row, because a button inside a button gets no clicks.
        .overlay(alignment: .trailing) {
            if t.needsAttention {
                let a = nav.mainAction(t)
                Button(a.title.count > 9 ? "Open" : a.title) { if a.title.count > 9 { nav.open(.key(t.name)) } else { a.run() } }.buttonStyle(PillButton()).disabled(!a.enabled || store.loadState == .cliMissing).padding(.trailing, 8)
            } else if !columns.brief {
                Menu { MenuItems(entries: nav.actions(t)) } label: { Image(systemName: "ellipsis").font(.ui(size: 13, weight: .semibold)).foregroundStyle(over ? Theme.ink : Theme.soft).frame(width: S(28), height: S(24)) }
                    .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize().padding(.trailing, 16)
                    .help("Replace, check, and more").accessibilityLabel("More for \(t.name)")
            }
        }
        .onHover { over = $0 }
    }

    /// "api.github.com", or "2 hosts" with how many are new; "not noted" for a key that doesn't record them.
    @ViewBuilder private func connectedTo(_ t: Token) -> some View {
        let hosts = store.places?.tokens.first { $0.name == t.name }?.sent_to ?? []
        let fresh = AlertWatch.shared.items.filter { $0.kind == "host" && $0.tokens?.contains(t.name) == true }.count
        HStack(spacing: 6) {
            if hosts.isEmpty { Text(t.record_hosts == true ? "nothing yet" : "not noted").foregroundStyle(Theme.faint) }
            else { Text(hosts.count == 1 ? Outside.name(hosts[0].host, max: 40) : "\(hosts.count) hosts").foregroundStyle(Theme.soft).truncationMode(.middle) }
            if fresh > 0 { Badge(text: "\(fresh) new", tint: Theme.warn, help: "A command with this key reached a new host; see Needs you") }
        }
        .help(hosts.map(\.host).joined(separator: ", "))
    }

    @ViewBuilder private func last(_ use: (when: Date, who: String?)?) -> some View {
        if let u = use {
            let now = Date().timeIntervalSince(u.when) < 150
            HStack(spacing: 4) {
                if let w = u.who { ActorMark(actor: w, size: 18) }
                Text(now ? "now" : Fmt.ago(u.when).replacingOccurrences(of: " ago", with: "")).fontWeight(now ? .semibold : .regular).foregroundStyle(now ? Theme.accent : Theme.soft)
            }
            .help("Last used \(Fmt.ago(u.when))" + (u.who.map { " by \($0 == "human" ? "you" : Agents.label($0))" } ?? ""))
        } else { Text("never").foregroundStyle(Theme.faint) }
    }

    private func ends(_ t: Token) -> some View {
        let tint = t.needsAttention ? (t.rank == 0 ? Theme.bad : Theme.warn) : Theme.soft
        return HStack(spacing: 8) {
            if columns.brief, t.ends == nil { EmptyView() } else {
            if columns.bar { LifeBar(spent: t.lifeSpent, tint: tint).frame(width: S(48)) }
            Text(KeyWords.left(t)).fontWeight(t.needsAttention && t.ends != nil ? .semibold : .regular).foregroundStyle(t.ends == nil ? Theme.faint : tint)
            }
        }
        .help(t.ends.map { (t.endIsReminder ? "Replace it by " : "Runs out on ") + Fmt.long($0) } ?? "It has no end date")
    }
}

extension KeyWords {
    /// "Last used 3 days ago", for a card that already says what is wrong.
    @MainActor static func lastUsed(_ t: Token) -> String { TokenStore.shared.lastUse(of: t.name).map { "last used \(Fmt.ago($0.when))" } ?? "not used yet" }

    /// "39 days", for the table.
    static func left(_ t: Token) -> String {
        guard let e = t.ends else { return "no end date" }
        let n = Int((e.timeIntervalSinceNow / 86400).rounded())
        if e <= Date() { return t.endIsReminder ? "due" : "ran out" }
        return n == 0 ? "today" : Fmt.count(n, "day")
    }
    /// What the last check said, in a word.
    static func works(_ t: Token) -> (word: String, symbol: String?, tint: Color) {
        if t.isInvalid { return ("Stopped", "xmark", Theme.bad) }
        if let k = t.key_file { return (k.isSSH ? "SSH key" : "Key file", nil, Theme.soft) }
        if t.last_check?.status == "valid" { return ("Works", "checkmark", Theme.good) }
        return (t.last_check?.status == "error" ? "Couldn't check" : (hasCheck(t) ? "Not checked" : "No check"), nil, Theme.soft)
    }
}

// MARK: - The last 24 hours


// MARK: - Agents


/// A thin handle on a column's edge that resizes it.
struct ColumnEdge: View {
    @Binding var width: CGFloat
    let range: ClosedRange<CGFloat>
    let reset: () -> Void
    let done: () -> Void
    @State private var start: CGFloat?
    @State private var over = false

    var body: some View {
        Rectangle().fill(over || start != nil ? Theme.line : .clear).frame(width: 1, height: 14)
            .frame(width: 9).contentShape(Rectangle())
            .onHover { over = $0; if $0 { NSCursor.resizeLeftRight.push() } else { NSCursor.pop() } }
            .gesture(DragGesture(minimumDistance: 1).onChanged { g in
                if start == nil { start = width }
                width = min(max((start ?? width) + g.translation.width, range.lowerBound), range.upperBound)
            }.onEnded { _ in start = nil; done() })
            .onTapGesture(count: 2) { reset(); done() }
            .help("Drag to resize; double-click to put it back")
            .accessibilityHidden(true)
    }
}

/// Puts a key off on Needs you: until tomorrow, for three days, or until the day before it runs out.
/// It comes back by itself then, or as soon as it stops working.
struct LaterMenu: View {
    let token: Token
    @EnvironmentObject var store: TokenStore
    var body: some View {
        let cal = Calendar.current
        let morning = { (d: Date) in cal.date(bySettingHour: 9, minute: 0, second: 0, of: d) ?? d }
        Menu {
            Button("Tomorrow") { store.snooze(token, until: morning(cal.date(byAdding: .day, value: 1, to: Date())!)) }
            Button("In 3 Days") { store.snooze(token, until: morning(cal.date(byAdding: .day, value: 3, to: Date())!)) }
            if let e = token.ends, let before = cal.date(byAdding: .day, value: -1, to: e), before.timeIntervalSinceNow > 86400, before.timeIntervalSinceNow <= TokenStore.snoozeCap {
                Button("The Day Before It Runs Out (\(before.formatted(.dateTime.weekday(.abbreviated).day().month(.abbreviated))))") { store.snooze(token, until: morning(before)) }
            }
        } label: {
            Text("Later").font(.ui(size: 13, weight: .medium)).foregroundStyle(Theme.soft)
        }
        .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
        .help("Hide it here for a while. It comes back by itself, or at once if it stops working")
        .accessibilityLabel("Remind me later about \(token.name)")
    }
}

/// "SCALR_TOKEN put off until Sat · Show now", under the list.
struct SnoozedLine: View {
    @EnvironmentObject var store: TokenStore
    var body: some View {
        let keys = store.tokens.filter { $0.needsAttention && store.isSnoozed($0) }
        if !keys.isEmpty {
            HStack(spacing: 8) {
                Image(systemName: "clock").font(.ui(size: 10)).foregroundStyle(Theme.faint)
                Said(keys.count == 1 ? "\(keys[0].name) put off until \(store.snoozed[keys[0].name]!.formatted(.dateTime.weekday(.abbreviated).hour().minute()))" : "\(Fmt.count(keys.count, "key")) put off for later", key: keys.count == 1 ? keys[0].name : nil, size: 11.5)
                    .font(.ui(size: 11.5)).foregroundStyle(Theme.soft).lineLimit(1).truncationMode(.middle)
                    .help(keys.map { "\($0.name): until \(store.snoozed[$0.name]!.formatted(date: .abbreviated, time: .shortened))" }.joined(separator: "\n"))
                Button("Show now") { for k in keys { store.unsnooze(k.name) } }.buttonStyle(LinkButton())
            }
        }
    }
}
