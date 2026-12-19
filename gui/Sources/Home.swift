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

/// What one agent, or you, did with keys in the last 24 hours.
struct AgentDay: Identifiable {
    let actor: String
    var client: String?
    var uses: [AuditEntry] = []
    var blocked: [AuditEntry] = []
    var tool: IntegrationsResponse.Tool?

    var id: String { actor }
    var isYou: Bool { actor == "human" }
    var last: Date? { (uses.first?.time).flatMap { u in blocked.first.map { max(u, $0.time) } ?? u } ?? blocked.first?.time }
    var live: Bool { last.map { Date().timeIntervalSince($0) < Self.recent } ?? false }
    static let recent: TimeInterval = 150
    var label: String {
        if isYou { return "You" }
        if actor.hasPrefix("mcp"), let c = client, !c.isEmpty { return Outside.name(c, max: 30) }
        return Agents.known.contains(actor) ? Agents.label(actor) : Outside.name(Agents.label(actor), max: 30)
    }
    /// Its conversations today, the latest first.
    var sessions: [String] {
        var seen = Set<String>()
        return (uses + blocked).sorted { $0.time > $1.time }.compactMap(\.session).filter { seen.insert($0).inserted }
    }
    /// Keys it used, the most used first.
    var keys: [(name: String, count: Int)] {
        var n: [String: Int] = [:]
        for e in uses { for t in e.tokens ?? [] { n[t, default: 0] += 1 } }
        return n.sorted { ($0.value, $1.key) > ($1.value, $0.key) }.map { ($0.key, $0.value) }
    }
}

extension Agents {
    /// The name an agent goes by in the log, for a tool `setup` connects.
    static func actor(tool id: String) -> String { ["claude": "claude-code", "gemini": "gemini-cli", "claude_desktop": "claude-desktop", "vs-code": "vscode", "jetbrains": "junie"][id] ?? id }
}

extension TokenStore {
    /// Everyone who used a key today, the latest first, then the connected agents that were quiet, then you.
    var agentDays: [AgentDay] {
        var days: [String: AgentDay] = [:]
        for e in activity where e.event == "access" || e.event == "denied" { // newest first
            // In place: taking the day out and putting it back copies its whole list for every entry.
            let new = AgentDay(actor: e.actor, client: e.client)
            if e.event == "access" { days[e.actor, default: new].uses.append(e) } else { days[e.actor, default: new].blocked.append(e) }
        }
        for t in tools where t.id != "shell" && t.status != "not_installed" {
            let a = Agents.actor(tool: t.id)
            var d = days[a] ?? AgentDay(actor: a)
            d.tool = t
            days[a] = d
        }
        return days.values.sorted { a, b in
            if a.isYou != b.isYou { return b.isYou }
            if let x = a.last, let y = b.last { return x > y }
            if (a.last == nil) != (b.last == nil) { return a.last != nil }
            return a.label.localizedStandardCompare(b.label) == .orderedAscending // goose and opencode are written in lower case
        }
    }

    /// Whether an agent is using keys now. The menu bar icon asks this on every change, so only the newest entries are looked at.
    var agentLive: Bool {
        let from = Date().addingTimeInterval(-AgentDay.recent)
        return activity.prefix { $0.time > from }.contains { $0.isAgent && ($0.event == "access" || $0.event == "denied") }
    }

    /// Keys still readable by any program, by where they are.
    var plainKeys: (shell: Int, env: Int, mcp: Int, files: Int) {
        let env = envFiles.values.flatMap { $0 }.reduce(0) { $0 + ($1.plain?.count ?? 0) }
        let mcp = (integrations?.mcp_servers ?? []).filter { $0.status == "exposed" }.reduce(0) { $0 + max($1.keys?.count ?? 1, 1) }
        return (rcFindings.count, env, mcp, looseFiles.count)
    }
}

// MARK: - Home

extension TokenStore {
    /// When a key was last used and by whom ("human", "claude-code"…), as far as the log goes back.
    func lastUse(of name: String) -> (when: Date, who: String?)? {
        if let use = lastUses[name] { return use }
        let places = self.places?.tokens.first { $0.name == name }?.places ?? []
        guard let p = places.filter({ $0.last != nil }).max(by: { $0.last! < $1.last! }), let when = p.last else { return nil }
        return (when, p.agents?.first)
    }
}

/// The first page: what needs you, the last 24 hours, and your keys.
struct HomePage: View {
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    private static let rows = 8

    var body: some View {
        let needs = nav.needs
        let asks = needs.filter { if case .ask = $0 { return true }; return false }
        let rest = needs.filter { if case .ask = $0 { return false }; return true }
        let keys = KeysPage.sorted(store, nav)
        let selected = nav.selected
        GeometryReader { g in
            let width = min(g.size.width, S(1120)) - 56
            ScrollViewReader { proxy in
                Scroll {
                    VStack(alignment: .leading, spacing: 24) {
                        VStack(alignment: .leading, spacing: 14) {
                            PageTop(title: headline(needs), text: sub) {
                                if store.tokens.isEmpty, store.loadState == .loaded { Button("Set up this Mac") { SetupRun.shared.start() }.buttonStyle(MainButton(strong: false)) }
                                else { Button { Task { await store.check() } } label: { Label("Check all", systemImage: "arrow.clockwise") }.buttonStyle(MainButton(strong: false))
                                    .disabled(store.busy || store.loadState == .cliMissing).help("Ask every provider whether your keys still work (⇧⌘K)") }
                            }
                            if let done = store.justAnswered { AskDone(done: done).transition(.opacity) }
                            ForEach(asks) { AskCard(need: $0).id($0.item).transition(.opacity) }
                            if !rest.isEmpty {
                                VStack(spacing: 0) {
                                    ForEach(Array(rest.enumerated()), id: \.element.id) { i, n in
                                        if i > 0 { Hairline() }
                                        NeedRow(need: n, first: i == 0 && asks.isEmpty, wide: width > S(620), selected: selected == n.item).id(n.item)
                                    }
                                }
                                .card()
                            }
                        }
                        DayLanes(wide: width > S(640))
                        if !keys.isEmpty {
                            VStack(alignment: .leading, spacing: 8) {
                                Heading(text: "Keys") {
                                    if keys.count > Self.rows { Button { nav.go(.vault) } label: { MoreLabel("All \(keys.count) keys") }.buttonStyle(LinkButton()) }
                                }
                                // A key that needs you is marked above, so the arrow keys skip it here.
                                KeyTable(keys: Array(keys.prefix(Self.rows)), selected: selected, width: width, all: false, brief: true)
                            }
                        }
                    }
                    .page()
                    .animation(reduceMotion ? nil : .easeOut(duration: 0.2), value: asks.map(\.id))
                    .animation(reduceMotion ? nil : .easeOut(duration: 0.2), value: store.justAnswered)
                }
                .onChange(of: selected) { _, s in if let s { withAnimation(reduceMotion ? nil : .easeOut(duration: 0.12)) { proxy.scrollTo(s) } } }
            }
        }
    }

    private func headline(_ needs: [Need]) -> String {
        if store.asks.count > 1 { return "\(store.asks.count) agents are waiting for you" }
        if let a = store.asks.first { return "\(a.who) is waiting for you" }
        return needs.isEmpty ? (store.tokens.isEmpty ? "No keys yet" : "Everything is in order") : (needs.count == 1 ? "1 thing needs you" : "\(needs.count) things need you")
    }

    /// Whether your keys work. Nothing if nobody knows.
    private var sub: String {
        let keys = store.tokens
        let bad = keys.filter(\.isInvalid).count
        let can = keys.filter { KeyWords.hasCheck($0) || $0.last_check?.status == "valid" }
        let works = can.filter { $0.last_check?.status == "valid" }.count
        if bad > 0 { return bad == 1 ? "1 key stopped working" : "\(bad) keys stopped working" }
        if can.isEmpty { return "" }
        return works == keys.count ? (works == 1 ? "Your key works" : "All \(works) keys work") : "\(works) of \(Fmt.count(keys.count, "key")) confirmed to work"
    }
}

/// "All 9 keys ›"
struct MoreLabel: View {
    let text: String
    init(_ text: String) { self.text = text }
    var body: some View { HStack(spacing: 3) { Text(text); Image(systemName: "chevron.right").font(.ui(size: 8.5, weight: .bold)) } }
}

/// A request that was just answered says so for a moment, then goes.
struct AskDone: View {
    let done: TokenStore.Answered
    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: done.stored ? "checkmark" : "xmark").font(.ui(size: 13, weight: .semibold)).foregroundStyle(done.stored ? Theme.good : Theme.soft).frame(width: S(22))
            VStack(alignment: .leading, spacing: 2) {
                Text(done.stored ? (done.ask.isRotation ? "Replaced \(done.ask.name)" : "Stored \(done.ask.name)") : "Declined").font(.ui(size: 13, weight: .semibold)).foregroundStyle(Theme.ink)
                Text(done.stored ? "\(done.ask.who) is carrying on. It was only told the key is there." : "\(done.ask.who) was told no. It can ask again in two minutes.").font(.ui(size: 12.5)).foregroundStyle(Theme.soft)
            }
            Spacer(minLength: 0)
        }
        .padding(14).card(tint: done.stored ? Theme.good : nil)
        .accessibilityElement(children: .combine)
    }
}

/// An agent's question, with the field that answers it.
struct AskCard: View {
    let need: Need
    var compact = false // in the menu bar panel
    var body: some View {
        if case .ask(let a) = need {
            VStack(alignment: .leading, spacing: compact ? 10 : 14) {
                HStack(spacing: 10) {
                    ActorMark(actor: a.agent, size: compact ? 22 : 24)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(a.title).font(.ui(size: compact ? 13 : 15, weight: .semibold)).foregroundStyle(Theme.ink).lineLimit(2).fixedSize(horizontal: false, vertical: true)
                        Text(since(a)).font(.ui(size: 12, weight: .medium)).foregroundStyle(Theme.accent).lineLimit(1)
                    }
                    Spacer(minLength: 0)
                }
                AskForm(ask: a, compact: compact)
            }
            .padding(compact ? 14 : 18).frame(maxWidth: .infinity, alignment: .leading)
            .card(tint: Theme.accent)
        }
    }
    private func since(_ a: Ask) -> String {
        let s = a.at.map { "waiting since \($0.formatted(date: .omitted, time: .shortened))" } ?? "waiting for you"
        return SessionNames.shared.name(a.session).map { "\($0) · \(s)" } ?? KeyWords.sentence(s)
    }
}

/// One thing that needs you: what it is, why, and the button that settles it.
struct NeedRow: View {
    let need: Need
    let first: Bool
    let wide: Bool
    let selected: Bool
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @State private var over = false

    @ObservedObject private var alerts = AlertWatch.shared

    /// The alert this row stands for, when it is open.
    private var openAlert: AlertsResponse.Item? {
        guard case .tip(let t) = need, t.id.hasPrefix("alert-"), let id = alerts.opened, t.id == "alert-\(id)" else { return nil }
        return alerts.items.first { $0.id == id }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            row
            if let a = openAlert {
                let group = alerts.members(a)
                Group {
                    if group.count > 1 { AlertGroupDetail(items: group).id(a.group) } else { AlertDetail(item: a) }
                }
                .background(selected ? Theme.selection : .clear).transition(.opacity)
            }
        }
    }

    private var row: some View {
        let layout = wide ? AnyLayout(HStackLayout(alignment: .firstTextBaseline, spacing: 14)) : AnyLayout(VStackLayout(alignment: .leading, spacing: 2))
        return HStack(spacing: 12) {
            StateDot(tint: tint)
            layout {
                title.font(.ui(size: isKey ? 12.5 : 13, weight: isKey ? .medium : .semibold, design: isKey ? .monospaced : .default)).foregroundStyle(Theme.ink).lineLimit(wide ? 1 : 2).truncationMode(.middle).help(more)
                    .frame(width: wide && !why.isEmpty ? S(230) : nil, alignment: .leading)
                if !why.isEmpty { Text(why).font(.ui(size: 13)).foregroundStyle(Theme.soft).lineLimit(1).help(why) }
            }
            .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 8)
            if case .tip(let t) = need, t.hideable {
                Button { store.hiddenTips.formUnion([t.id] + t.covers) } label: { Image(systemName: "xmark").font(.ui(size: 10, weight: .semibold)) }.buttonStyle(IconButton()).fixedSize().help("Don't suggest this again").accessibilityLabel("Don't suggest this again")
            }
            if case .key(let t) = need, t.rank != 0 { LaterMenu(token: t) }
            if openAlert != nil {
                Button("Close") { alerts.opened = nil }.buttonStyle(MainButton(strong: false))
            } else if let a = action { Button(a.title) { nav.select(need.item); a.run() }.buttonStyle(MainButton(strong: first)).disabled(!a.enabled || store.loadState == .cliMissing) }
        }
        .padding(.leading, 14).padding(.trailing, 8).padding(.vertical, 8).frame(minHeight: S(44))
        .background(selected ? Theme.selection : (over ? Theme.hover : .clear))
        .contentShape(Rectangle())
        .onTapGesture {
            nav.select(need.item)
            switch need {
            case .key(let t): nav.open(.key(t.name))
            case .tip(let t): if store.loadState != .cliMissing { t.run() }
            case .ask: break
            }
        }
        .onHover { over = $0 }
        .contextMenu { if case .key(let t) = need { MenuItems(entries: nav.actions(t)) } }
        .accessibilityElement(children: .contain)
    }

    private var more: String { if case .tip(let t) = need { return t.text }; return name }
    private var isKey: Bool { if case .key = need { return true }; return false }
    private var title: Text { Text(name) }
    private var name: String {
        switch need {
        case .ask(let a): return a.title
        case .key(let t): return t.name
        case .tip(let t): return t.title
        }
    }
    /// Amber and red are for what is broken or about to be; a suggestion has an empty ring.
    private var tint: Color? {
        switch need {
        case .ask: return Theme.accent
        case .key(let t): return t.rank == 0 ? Theme.bad : Theme.warn
        case .tip(let t): return !t.hideable || t.symbol == "eye" || t.id == "ssh" || t.id.hasPrefix("file-") ? Theme.warn : nil
        }
    }
    private var why: String {
        switch need {
        case .ask(let a): return a.reason ?? ""
        case .tip: return "" // its title says enough; the rest is in the tooltip
        case .key(let t):
            var s = KeyWords.short(t)
            if !t.isInvalid, let e = t.ends, e > Date() { s = (t.endIsReminder ? "Replace it by " : "Runs out ") + e.formatted(.dateTime.weekday(.abbreviated).day().month(.abbreviated)) }
            return s
        }
    }
    private var action: MenuEntry? {
        switch need {
        case .ask: return nil
        case .key(let t): return nav.mainAction(t)
        case .tip(let t): return MenuEntry(title: t.button, run: t.run)
        }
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
                HStack(spacing: 3) {
                    Text(title).foregroundStyle(s.wrappedValue == key ? Theme.ink : Theme.faint)
                    if s.wrappedValue == key { Image(systemName: "chevron.down").font(.ui(size: 8.5, weight: .bold)).foregroundStyle(Theme.ink) }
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
                    Text(t.name).font(.ui(size: 12.5, weight: .medium, design: .monospaced)).foregroundStyle(Theme.ink).truncationMode(.middle)
                    if t.agents != nil { Image(systemName: "hand.raised").font(.ui(size: 10)).foregroundStyle(Theme.faint).help(KeyWords.agents(t)) }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                if columns.provider { Text(ProviderStyle.info(t.provider).label).foregroundStyle(Theme.soft).truncationMode(.tail).frame(width: columns.w("provider", S(100)), alignment: .leading) }
                HStack(spacing: 6) {
                    Group { if let s = state.symbol { Image(systemName: s).font(.ui(size: 10.5, weight: .semibold)).foregroundStyle(state.tint) } else { StateDot(tint: nil) } }.frame(width: S(12))
                    if columns.works { Text(state.word).foregroundStyle(state.symbol == nil ? Theme.soft : (t.isInvalid ? Theme.bad : Theme.ink)) }
                }
                .frame(width: columns.works ? columns.w("works", S(96)) : S(16), alignment: .leading).help(state.word)
                if columns.kept { Text(t.hasValue ? t.storeLabel : "AWS sign-in").foregroundStyle(Theme.soft).truncationMode(.tail).frame(width: columns.w("kept", S(130)), alignment: .leading).help(t.from ?? t.storeLabel) }
                if columns.goes { Text(t.key_file?.isSSH == true ? "ssh, git" : (t.commands ?? []).joined(separator: ", ")).font(.ui(size: 12, design: .monospaced)).foregroundStyle(Theme.soft).frame(width: columns.w("goes", S(120)), alignment: .leading) }
                if columns.hosts { connectedTo(t).frame(width: columns.w("hosts", S(140)), alignment: .leading) }
                if columns.uses {
                    let n = store.places?.tokens.first { $0.name == t.name }?.uses ?? 0
                    Text(n == 0 ? "–" : n.formatted(.number)).foregroundStyle(n == 0 ? Theme.faint : Theme.soft).frame(width: columns.w("uses", S(64)), alignment: .trailing)
                }
                last(use).frame(width: columns.w("used", S(92)), alignment: .leading)
                ends(t).frame(width: columns.bar ? columns.w("ends", S(150)) : S(90), alignment: .leading)
                Color.clear.frame(width: S(68), height: 1)
            }
            .font(.ui(size: 12.5)).monospacedDigit().lineLimit(1)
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
                Menu { MenuItems(entries: nav.actions(t)) } label: { Image(systemName: "ellipsis").font(.ui(size: 12, weight: .semibold)).foregroundStyle(over ? Theme.ink : Theme.soft).frame(width: S(28), height: S(24)) }
                    .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize().padding(.trailing, 14)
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
        return HStack(spacing: 10) {
            if columns.brief, t.ends == nil { EmptyView() } else {
            if columns.bar { LifeBar(spent: t.lifeSpent, tint: tint).frame(width: S(48)) }
            Text(KeyWords.left(t)).fontWeight(t.needsAttention && t.ends != nil ? .semibold : .regular).foregroundStyle(t.ends == nil ? Theme.faint : tint)
            }
        }
        .help(t.ends.map { (t.endIsReminder ? "Replace it by " : "Runs out on ") + Fmt.long($0) } ?? "It has no end date")
    }
}

extension KeyWords {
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

/// Every key, the ones that need you first.
struct KeysPage: View {
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @AppStorage("keysView") private var view = "cards" // cards | table
    @AppStorage("keysSort") private var sort = "" // with the table: name | works | uses | used | ends; "" keeps the usual order

    /// The table, in the order its column says; the usual order breaks ties.
    private func ordered(_ keys: [Token]) -> [Token] {
        let at = Dictionary(uniqueKeysWithValues: keys.enumerated().map { ($1.name, $0) })
        let uses = { (t: Token) in store.places?.tokens.first { $0.name == t.name }?.uses ?? 0 }
        let works = { (t: Token) in t.isInvalid ? 0 : (t.last_check?.status == "valid" ? 2 : 1) }
        func by<T: Comparable>(_ f: (Token) -> T, _ asc: Bool) -> [Token] {
            keys.sorted { a, b in let x = f(a), y = f(b); return x == y ? at[a.name]! < at[b.name]! : (asc ? x < y : x > y) }
        }
        switch sort {
        case "name": return by({ $0.name.lowercased() }, true)
        case "provider": return by({ ProviderStyle.info($0.provider).label.lowercased() }, true)
        case "works": return by(works, true)
        case "uses": return by(uses, false)
        case "used": return by({ store.lastUse(of: $0.name)?.when ?? .distantPast }, false)
        case "ends": return by({ $0.ends ?? .distantFuture }, true)
        default: return keys
        }
    }

    static func sorted(_ store: TokenStore, _ nav: Nav) -> [Token] { (store.tokens.filter(\.needsAttention).sorted { ($0.rank, $0.name) < ($1.rank, $1.name) } + nav.working).filter { nav.keyFilter.keeps($0, store) } }

    var body: some View {
        // The table has no filter bar, so it shows every key.
        let keys = view == "table" ? store.tokens.filter(\.needsAttention).sorted { ($0.rank, $0.name) < ($1.rank, $1.name) } + nav.working : Self.sorted(store, nav)
        let filtered = view != "table" && !nav.keyFilter.isEmpty
        GeometryReader { g in
            ScrollViewReader { proxy in
                Scroll {
                    VStack(alignment: .leading, spacing: 18) {
                        PageTop(title: "Keys", text: (filtered ? "\(keys.count) of \(Fmt.count(store.tokens.count, "key"))" : Fmt.count(keys.count, "key")) + " in \(store.storesInUse)") {
                            if !store.tokens.isEmpty {
                                ViewSwitch(choices: ["Cards", "Table"], picked: Binding(get: { view == "table" ? 1 : 0 }, set: { view = $0 == 1 ? "table" : "cards" }))
                                    .help("Show the keys as cards, or as a table you can sort")
                            }
                            Button("New SSH Key") { store.sheet = .newSSH(old: nil, name: nil, resume: nil) }.buttonStyle(MainButton(strong: false)).disabled(store.loadState == .cliMissing)
                            Button { Task { await store.check() } } label: { Label("Check all", systemImage: "arrow.clockwise") }.buttonStyle(MainButton(strong: false)).disabled(store.busy || store.tokens.isEmpty || store.loadState == .cliMissing)
                        }
                        if store.tokens.count > 1, view != "table" { KeyFilterBar() } // the table sorts by its columns instead
                        if keys.isEmpty, filtered {
                            Text("No key matches these filters.").font(.ui(size: 13)).foregroundStyle(Theme.soft).padding(.vertical, 8)
                        } else {
                            let width = min(g.size.width, S(1120)) - 56
                            if view == "table" {
                                KeyTable(keys: ordered(keys), selected: nav.selected, width: width, all: true, sort: $sort)
                            } else {
                                KeyCards(keys: keys, selected: nav.selected, width: width)
                            }
                        }
                    }
                    .page()
                }
                .onChange(of: nav.selected) { _, s in if let s { withAnimation(NSWorkspace.shared.accessibilityDisplayShouldReduceMotion ? nil : .easeOut(duration: 0.12)) { proxy.scrollTo(s) } } }
            }
        }
    }
}

// MARK: - Filters

/// Which keys the Keys page shows. An empty value means every key of that kind.
@MainActor struct KeyFilter: Equatable {
    var status = "" // needs | works | unchecked | stopped
    var type = ""
    var provider = ""
    var used = ""   // today | week | idle | never
    var ends = ""   // gone | week | month | none

    var isEmpty: Bool { self == KeyFilter() }

    static let statuses = [("needs", "Needs you"), ("works", "Works"), ("unchecked", "Not checked"), ("stopped", "Doesn't work")]
    static let uses = [("today", "Today"), ("week", "This week"), ("idle", "Not in 30 days"), ("never", "Never")]
    static let endings = [("gone", "Ran out"), ("week", "Within 7 days"), ("month", "Within 30 days"), ("none", "No end date")]

    /// One state per key, the most pressing first.
    static func status(_ t: Token) -> String {
        if t.isInvalid { return "stopped" }
        if t.needsAttention { return "needs" }
        if t.last_check?.status == "valid" { return "works" }
        return t.key_file == nil ? "unchecked" : "file"
    }

    /// What the key is: text, a kind of file, or a way to sign in.
    static func type(_ t: Token) -> (id: String, name: String) {
        if t.aws_profile != nil { return ("aws-login", "AWS sign-in") }
        guard let k = t.key_file else { return ("text", "Text key") }
        switch k.kind {
        case "ssh", "putty": return ("ssh", "SSH key")
        case "pem": return ("pem", "PEM file")
        case "certificate": return ("certificate", "Certificate")
        case "bundle": return ("bundle", ".p12 or .pfx file")
        case "keystore": return ("keystore", "Java keystore")
        case "apple": return ("apple", "Apple .p8 key")
        case "github-app": return ("github-app", "GitHub App key")
        case "google": return ("google", "Google service account")
        default: return ("file", "Key file")
        }
    }

    static func provider(_ t: Token) -> (id: String, name: String) {
        KeyWords.providerName(t).map { (t.provider ?? "", $0) } ?? ("", "Other")
    }

    @MainActor func keeps(_ t: Token, _ store: TokenStore) -> Bool {
        if !status.isEmpty, Self.status(t) != status { return false }
        if !type.isEmpty, Self.type(t).id != type { return false }
        if !provider.isEmpty, Self.provider(t).id != (provider == "other" ? "" : provider) { return false }
        if !used.isEmpty {
            let ago = store.lastUse(of: t.name).map { -$0.when.timeIntervalSinceNow }
            switch used {
            case "today": if !(ago.map { $0 < 86400 } ?? false) { return false }
            case "week": if !(ago.map { $0 < 7 * 86400 } ?? false) { return false }
            case "idle": if let a = ago, a < 30 * 86400 { return false }
            default: if ago != nil { return false }
            }
        }
        if !ends.isEmpty {
            let left = t.ends.map { $0.timeIntervalSinceNow }
            switch ends {
            case "gone": if !(left.map { $0 <= 0 } ?? false) { return false }
            case "week": if !(left.map { $0 > 0 && $0 <= 7 * 86400 } ?? false) { return false }
            case "month": if !(left.map { $0 > 0 && $0 <= 30 * 86400 } ?? false) { return false }
            default: if left != nil { return false }
            }
        }
        return true
    }
}

/// The filters over the Keys page: states as buttons, the rest as menus. Each count says what choosing it would leave.
struct KeyFilterBar: View {
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared

    var body: some View {
        let f = nav.keyFilter
        let types = Dictionary(grouping: store.tokens, by: { KeyFilter.type($0).id }).map { (id: $0.key, name: KeyFilter.type($0.value[0]).name) }.sorted { $0.name < $1.name }
        let providers = Dictionary(grouping: store.tokens, by: { KeyFilter.provider($0).id }).map { (id: $0.key.isEmpty ? "other" : $0.key, name: KeyFilter.provider($0.value[0]).name) }
            .sorted { ($0.id == "other" ? 1 : 0, $0.name) < ($1.id == "other" ? 1 : 0, $1.name) }
        FlowLayout(spacing: 6) {
            ForEach(KeyFilter.statuses, id: \.0) { s in
                let n = count { $0.status = s.0 }
                if store.tokens.contains(where: { KeyFilter.status($0) == s.0 }) || f.status == s.0 {
                    chip(s.1, n: n, on: f.status == s.0, tint: s.0 == "needs" ? Theme.warn : (s.0 == "stopped" ? Theme.bad : Theme.accent)) { nav.keyFilter.status = f.status == s.0 ? "" : s.0 }
                }
            }
            if types.count > 1 || !f.type.isEmpty { menu("Type", types, \.type) }
            if providers.count > 1 || !f.provider.isEmpty { menu("Provider", providers, \.provider) }
            menu("Last used", KeyFilter.uses.map { (id: $0.0, name: $0.1) }, \.used)
            menu("Runs out", KeyFilter.endings.map { (id: $0.0, name: $0.1) }, \.ends)
            if !f.isEmpty { Button("Clear") { nav.keyFilter = KeyFilter() }.buttonStyle(LinkButton()).frame(minHeight: S(28)) }
        }
    }

    /// How many keys there would be with this change to the filters.
    private func count(_ change: (inout KeyFilter) -> Void) -> Int {
        var g = nav.keyFilter
        change(&g)
        return store.tokens.filter { g.keeps($0, store) }.count
    }

    private func chip(_ title: String, n: Int, on: Bool, tint: Color, pick: @escaping () -> Void) -> some View {
        Button(action: pick) {
            HStack(spacing: 6) {
                Text(title).font(.ui(size: 12.5, weight: on ? .semibold : .medium)).foregroundStyle(on ? Theme.ink : Theme.soft).lineLimit(1)
                Text("\(n)").font(.ui(size: 11.5)).monospacedDigit().foregroundStyle(on ? tint : Theme.faint)
            }
            .padding(.horizontal, 11).frame(minHeight: S(28))
            .background(on ? Theme.selection : Theme.raised, in: Theme.shape)
            .overlay(Theme.shape.strokeBorder(on ? tint : Theme.line))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain).opacity(n == 0 && !on ? 0.5 : 1)
        .help(on ? "Show every key again" : "Show only these keys")
        .accessibilityLabel("\(title), \(n)").accessibilityAddTraits(on ? .isSelected : [])
    }

    private func menu(_ title: String, _ options: [(id: String, name: String)], _ key: WritableKeyPath<KeyFilter, String>) -> some View {
        FilterMenu(title: title, options: options.map { o in (o.id, o.name, count { $0[keyPath: key] = o.id }) },
                   selection: Binding(get: { nav.keyFilter[keyPath: key] }, set: { nav.keyFilter[keyPath: key] = $0 }))
    }
}

/// A filter that picks one of many: a chip that names the choice, with a menu of the others and what each would leave.
struct FilterMenu: View {
    let title: String
    let options: [(id: String, name: String, count: Int)]
    @Binding var selection: String
    var note = "" // shown at the top of the menu

    var body: some View {
        let chosen = selection.isEmpty ? nil : (options.first { $0.id == selection }?.name ?? selection)
        Menu {
            if !note.isEmpty { Text(note) }
            Button("Any") { selection = "" }
            Divider()
            ForEach(options, id: \.id) { o in
                Button { selection = o.id } label: {
                    if o.id == selection { Label("\(o.name)  \(o.count)", systemImage: "checkmark") } else { Text("\(o.name)  \(o.count)") }
                }
                .disabled(o.count == 0 && o.id != selection)
            }
        } label: {
            HStack(spacing: 5) {
                Text(chosen.map { "\(title): \($0)" } ?? title).font(.ui(size: 12.5, weight: chosen == nil ? .medium : .semibold)).foregroundStyle(chosen == nil ? Theme.soft : Theme.ink).lineLimit(1).truncationMode(.middle)
                Image(systemName: "chevron.down").font(.ui(size: 9, weight: .semibold)).foregroundStyle(chosen == nil ? Theme.faint : Theme.accent)
            }
            .padding(.horizontal, 11).frame(minHeight: S(28)).frame(maxWidth: S(300))
            .background(chosen == nil ? Theme.raised : Theme.selection, in: Theme.shape)
            .overlay(Theme.shape.strokeBorder(chosen == nil ? Theme.line : Theme.accent))
            .contentShape(Rectangle())
        }
        .menuStyle(.button).buttonStyle(.plain).menuIndicator(.hidden).fixedSize()
        .help(chosen.map { "\(title): \($0)" } ?? "")
        .accessibilityLabel(chosen.map { "\(title): \($0)" } ?? "\(title): any")
    }
}

// MARK: - The last 24 hours

/// Everyone who used a key today, each on a line of time.
private struct DayLanes: View {
    let wide: Bool
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared

    var body: some View {
        let days = store.agentDays.filter { $0.last != nil }
        VStack(alignment: .leading, spacing: 8) {
            let layout = wide ? AnyLayout(HStackLayout(alignment: .firstTextBaseline, spacing: 12)) : AnyLayout(VStackLayout(alignment: .leading, spacing: 5))
            layout {
                Text("Last 24 hours").font(.ui(size: 13, weight: .semibold)).foregroundStyle(Theme.ink).accessibilityAddTraits(.isHeader)
                if wide { Spacer(minLength: 0) }
                numbers
            }
            VStack(spacing: 0) {
                Hairline()
                if days.isEmpty {
                    HStack(spacing: 10) {
                        Text(store.tools.contains { $0.id != "shell" && $0.status == "connected" } ? "No key was used" : "No AI agent is connected").font(.ui(size: 13)).foregroundStyle(Theme.soft).fixedSize(horizontal: false, vertical: true)
                        Spacer(minLength: 0)
                        if !store.tools.contains(where: { $0.id != "shell" && $0.status == "connected" }) { Button("Connect") { store.sheet = .agents }.buttonStyle(PillButton()) }
                    }
                    .padding(.vertical, 12)
                    Hairline()
                }
                ForEach(days.prefix(6)) { d in LaneRow(day: d, names: wide ? S(190) : S(130)); Hairline() }
                if !days.isEmpty { LaneAxis().padding(.leading, wide ? S(190) : S(130)).padding(.trailing, S(52)).padding(.top, 5) }
            }
        }
    }

    /// Today in a few numbers. Each one opens Activity with just those.
    private var numbers: some View {
        let uses = store.activity.filter { $0.event == "access" }
        let agents = uses.filter(\.isAgent).count, stopped = store.activity.filter { $0.event == "denied" }.count
        return HStack(spacing: 14) {
            if agents > 0 { number(agents, "by agents", Theme.ink) { nav.clearFilters(); nav.who = "agents"; nav.kind = "access" } }
            if uses.count > agents { number(uses.count - agents, "by you", Theme.ink) { nav.clearFilters(); nav.who = "human"; nav.kind = "access" } }
            if stopped > 0 { number(stopped, "stopped", Theme.blocked) { nav.clearFilters(); nav.kind = "denied" } }
        }
        .lineLimit(1).fixedSize()
    }
    private func number(_ n: Int, _ label: String, _ tint: Color, filter: @escaping () -> Void) -> some View {
        Button { filter(); nav.go(.activity) } label: {
            (Text("\(n) ").fontWeight(.semibold).foregroundStyle(n > 0 ? tint : Theme.soft) + Text(label).foregroundStyle(Theme.soft)).font(.ui(size: 12)).monospacedDigit().contentShape(Rectangle())
        }
        .buttonStyle(.plain).help("Show them in Activity")
    }
}

private struct LaneRow: View {
    let day: AgentDay
    let names: CGFloat
    @ObservedObject private var nav = Nav.shared
    @ObservedObject private var sessions = SessionNames.shared
    @State private var over = false
    var body: some View {
        let title = day.sessions.lazy.compactMap { sessions.name($0) }.first
        Button { nav.clearFilters(); nav.who = day.actor; nav.go(.activity) } label: {
            HStack(spacing: 0) {
                HStack(spacing: 8) {
                    ActorMark(actor: day.actor)
                    VStack(alignment: .leading, spacing: 0) {
                        Text(day.label).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Theme.ink)
                        if let t = title { Text(t).font(.ui(size: 11.5)).foregroundStyle(Theme.soft) }
                    }
                    .lineLimit(1)
                }
                .frame(width: names - 12, alignment: .leading).padding(.trailing, 12)
                DayLane(day: day).frame(height: 24)
                Text(day.live ? "now" : (day.last.map { Fmt.ago($0).replacingOccurrences(of: " ago", with: "") } ?? "")).font(.ui(size: 12, weight: day.live ? .semibold : .regular)).monospacedDigit()
                    .foregroundStyle(day.live ? Theme.accent : Theme.soft).lineLimit(1).frame(width: S(52), alignment: .trailing)
            }
            .frame(minHeight: S(40)).background(over ? Theme.hover : .clear).contentShape(Rectangle())
        }
        .buttonStyle(.plain).onHover { over = $0 }
        .help("\(day.label): \(Fmt.count(day.uses.count, "command")) with a key, \(day.blocked.count) stopped. Click to see them")
        .accessibilityElement(children: .ignore).accessibilityAddTraits(.isButton)
        .accessibilityLabel("\(day.label), \(Fmt.count(day.uses.count, "command")) with a key and \(day.blocked.count) stopped in the last 24 hours" + (day.live ? ", working now" : ""))
        .accessibilityAction { nav.clearFilters(); nav.who = day.actor; nav.go(.activity) }
    }
}

/// The hours under the lanes, where their lines are.
struct LaneAxis: View {
    var body: some View {
        GeometryReader { g in
            let few = g.size.width < S(230) // no room for every label
            ForEach(few ? [0, 4] : [0, 1, 2, 3, 4], id: \.self) { i in
                Text(i == 4 ? "now" : Date().addingTimeInterval(Double(i - 4) * 6 * 3600).formatted(date: .omitted, time: .shortened)).font(.ui(size: 11)).monospacedDigit().foregroundStyle(Theme.faint).fixedSize()
                    .frame(width: 60, alignment: i == 4 ? .trailing : .leading).offset(x: i == 4 ? g.size.width - 60 : g.size.width * CGFloat(i) / 4)
            }
        }
        .frame(height: S(14)).accessibilityHidden(true)
    }
}

/// 24 hours from left to right: a tick for each command with a key, a diamond for each stopped attempt.
struct DayLane: View {
    let day: AgentDay
    var ground = Theme.bg
    var body: some View {
        let tint = day.isYou ? Theme.you : Theme.agent
        Canvas { c, size in
            let now = Date()
            let x = { (t: Date) -> CGFloat in (size.width - 3) * CGFloat(1 - min(max(now.timeIntervalSince(t) / 86400, 0), 1)) }
            for i in 0..<4 { c.fill(Path(CGRect(x: (size.width * CGFloat(i) / 4).rounded(), y: 0, width: 1, height: size.height)), with: .color(Theme.line)) }
            for e in day.uses.prefix(600) { c.fill(Path(CGRect(x: x(e.time).rounded(), y: (size.height - 14) / 2, width: 2.5, height: 14)), with: .color(tint)) }
            for e in day.blocked.prefix(100) {
                let m = CGPoint(x: min(max(x(e.time), 6), size.width - 6), y: size.height / 2)
                let d = { (r: CGFloat) in Path { p in p.move(to: CGPoint(x: m.x, y: m.y - r)); p.addLine(to: CGPoint(x: m.x + r, y: m.y)); p.addLine(to: CGPoint(x: m.x, y: m.y + r)); p.addLine(to: CGPoint(x: m.x - r, y: m.y)); p.closeSubpath() } }
                c.fill(d(8.5), with: .color(ground))
                c.fill(d(6), with: .color(Theme.blocked))
            }
        }
        .accessibilityHidden(true)
    }
}

/// The diamond, next to words.
struct Diamond: View {
    var body: some View { Rectangle().fill(Theme.blocked).frame(width: 6.5, height: 6.5).rotationEffect(.degrees(45)).frame(width: 10, height: 10).accessibilityHidden(true) }
}

// MARK: - Agents

/// Each agent's last 24 hours, the terminal, and the MCP servers agents start.
struct AgentsBoard: View {
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared

    var body: some View {
        let days = store.agentDays
        let shell = store.tools.first { $0.id == "shell" }
        let servers = store.integrations?.mcp_servers ?? []
        let selected = nav.selected
        let on = store.tools.filter { $0.id != "shell" && $0.status == "connected" }.count
        Scroll {
            VStack(alignment: .leading, spacing: 24) {
                PageTop(title: "Agents", text: on == 0 ? "None connected yet" : "\(Fmt.count(on, "agent")) connected") {
                    Button("Connect…") { store.sheet = .agents }.buttonStyle(MainButton(strong: on == 0)).disabled(store.loadState == .cliMissing)
                }
                if !store.problems.isEmpty {
                    let p = store.problems
                    line(SymbolMark(symbol: "stethoscope", tint: Theme.warn), p.count == 1 ? KeyWords.sentence(p[0].title) : "\(p.count) things to fix in your setup", p.count == 1 ? KeyWords.sentence(p[0].detail ?? "") : p.prefix(3).map(\.title).joined(separator: ", "), Theme.warn, selected == .health) { nav.open(.health) } action: {
                        Button("Show") { nav.open(.health) }.buttonStyle(PillButton())
                    }
                    .card(tint: Theme.warn)
                }
                // Who used keys today, on one line of time each under one axis; the quiet ones in a line of their own.
                let busy = days.filter { $0.last != nil }
                let quiet = days.filter { $0.last == nil && $0.tool != nil }
                if !days.isEmpty {
                    VStack(alignment: .leading, spacing: 8) {
                        Heading(text: "Last 24 hours") {
                            HStack(spacing: 14) {
                                legend { Rectangle().fill(Theme.agent).frame(width: 2.5, height: 11) } text: { "command with a key" }
                                legend { Diamond() } text: { "stopped" }
                            }
                        }
                        VStack(spacing: 0) {
                            if !busy.isEmpty { LaneAxis().padding(.leading, 14 + S(22) + 10).padding(.trailing, 14).padding(.top, 10) }
                            ForEach(Array(busy.enumerated()), id: \.element.id) { i, d in
                                if i > 0 { Hairline() }
                                AgentRow(day: d, axis: false).padding(14).frame(maxWidth: .infinity, alignment: .leading)
                                    .background(d.tool.map { selected == .tool($0.id) } == true ? Theme.selection : .clear)
                            }
                            if !quiet.isEmpty {
                                if !busy.isEmpty { Hairline() }
                                QuietAgents(days: quiet)
                            }
                        }
                        .card()
                    }
                }
                if let t = shell {
                    VStack(alignment: .leading, spacing: 8) {
                        Heading(text: "Terminal")
                        line(ToolMark(id: "shell"), IntegrationWords.tool(t.status), t.status == "connected" ? "Commands like gh and tofu get their keys by themselves" : "Once connected, commands like gh and tofu get their keys by themselves", Theme.soft, selected == .tool("shell")) { nav.open(.tool("shell")) } action: {
                            if let a = nav.toolAction(t) { Button(a.title) { a.run() }.buttonStyle(PillButton(strong: t.status != "connected")) }
                        }
                        .card()
                    }
                }
                if !servers.isEmpty {
                    VStack(alignment: .leading, spacing: 8) {
                        Heading(text: "MCP servers", detail: "\(servers.count)")
                        VStack(spacing: 0) {
                            ForEach(Array(servers.sorted { rank($0) < rank($1) }.enumerated()), id: \.element.id) { i, s in
                                if i > 0 { Hairline() }
                                line(SymbolMark(symbol: "server.rack", tint: s.status == "exposed" ? Theme.warn : Theme.soft), s.title, [s.appName, IntegrationWords.server(s.status)].compactMap { $0 }.joined(separator: " · "), s.status == "exposed" ? Theme.warn : Theme.soft, selected == .server(s.id)) { nav.open(.server(s.id)) } action: {
                                    if s.status == "exposed", s.move != nil { Button("Move into Ocluso") { store.sheet = .moveMCP(s) }.buttonStyle(PillButton()) }
                                    else if s.status == "protected" { Image(systemName: "checkmark").font(.ui(size: 11, weight: .semibold)).foregroundStyle(Theme.good).accessibilityLabel("Its key is in Ocluso") }
                                }
                            }
                        }
                        .card()
                    }
                }
            }
            .page()
        }
    }

    private func rank(_ s: IntegrationsResponse.Server) -> Int { ["exposed": 0, "check": 1, "protected": 2][s.status] ?? 3 }

    private func legend(@ViewBuilder _ mark: () -> some View, text: () -> String) -> some View {
        HStack(spacing: 6) { mark(); Text(text()).font(.ui(size: 12)).foregroundStyle(Theme.soft) }.accessibilityHidden(true)
    }

    /// One thing in a line of its own: what it is, how it stands, and its button.
    private func line(_ mark: some View, _ title: String, _ detail: String, _ tint: Color, _ selected: Bool, open: @escaping () -> Void, @ViewBuilder action: () -> some View) -> some View {
        HStack(spacing: 10) {
            mark
            VStack(alignment: .leading, spacing: 1) {
                Text(title).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Theme.ink).lineLimit(1).truncationMode(.middle)
                if !detail.isEmpty { Text(detail).font(.ui(size: 12)).foregroundStyle(tint).lineLimit(2).fixedSize(horizontal: false, vertical: true) }
            }
            Spacer(minLength: 8)
            action()
        }
        .padding(.horizontal, 14).padding(.vertical, 8).frame(minHeight: S(50))
        .background(selected ? Theme.selection : .clear)
        .contentShape(Rectangle())
        .onTapGesture(perform: open)
    }
}

/// Agents that used no key today, in one line: those not connected, with one button to connect them.
private struct QuietAgents: View {
    let days: [AgentDay]
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    var body: some View {
        let off = days.filter { $0.tool?.status != "connected" }
        let on = days.filter { $0.tool?.status == "connected" }
        HStack(spacing: 10) {
            HStack(spacing: -4) { ForEach(days.prefix(4), id: \.id) { ActorMark(actor: $0.actor, size: 18) } }
            VStack(alignment: .leading, spacing: 1) {
                if !off.isEmpty { names("Not connected", off) }
                if !on.isEmpty { names("Connected, quiet today", on) }
            }
            Spacer(minLength: 8)
            if !off.isEmpty { Button("Connect\u{2026}") { store.sheet = .agents }.buttonStyle(PillButton()).disabled(store.loadState == .cliMissing) }
        }
        .padding(.horizontal, 14).padding(.vertical, 10)
    }
    private func names(_ title: String, _ ds: [AgentDay]) -> some View {
        HStack(spacing: 4) {
            Text(title + ":").foregroundStyle(Theme.soft)
            ForEach(Array(ds.enumerated()), id: \.element.id) { i, d in
                Button(d.label + (i < ds.count - 1 ? "," : "")) { if let t = d.tool { nav.open(.tool(t.id)) } }.buttonStyle(.plain).foregroundStyle(Theme.ink)
                    .help("Details for \(d.label)")
            }
        }
        .font(.ui(size: 12.5)).lineLimit(1)
    }
}

struct AgentRow: View {
    let day: AgentDay
    var axis = true // false where the rows share one axis
    var links = true // false on the agent's own page
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @ObservedObject private var names = SessionNames.shared
    @State private var over = false

    var body: some View {
        let keys = day.keys
        let titles = day.sessions.compactMap { names.name($0) }
        HStack(alignment: .top, spacing: 10) {
            ActorMark(actor: day.actor)
            VStack(alignment: .leading, spacing: 8) {
                Button { nav.clearFilters(); nav.who = day.actor; nav.go(.activity) } label: {
                    HStack(alignment: .firstTextBaseline, spacing: 8) {
                        Text(day.label).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Theme.ink)
                        Text(summary).font(.ui(size: 12)).foregroundStyle(Theme.soft)
                        Spacer(minLength: 8)
                        Text(when).font(.ui(size: 12, weight: day.live ? .semibold : .regular)).monospacedDigit().foregroundStyle(day.live ? Theme.accent : Theme.soft)
                    }
                    .lineLimit(1).contentShape(Rectangle()).opacity(over ? 0.75 : 1)
                }
                .buttonStyle(.plain).onHover { over = $0 && day.last != nil }.allowsHitTesting(day.last != nil).padding(.top, 2)
                .help(day.last == nil ? "" : "Show what \(day.label == "You" ? "you" : day.label) did")
                if !titles.isEmpty {
                    Text(titles.prefix(3).joined(separator: "  ·  ") + (titles.count > 3 ? "  +\(titles.count - 3)" : "")).font(.ui(size: 12)).foregroundStyle(Theme.soft).lineLimit(2).padding(.top, -5)
                        .help("The sessions that used a key today")
                }
                if day.last != nil {
                    VStack(spacing: 3) { DayLane(day: day).frame(height: 24); if axis { LaneAxis() } }
                        .accessibilityElement().accessibilityLabel("\(Fmt.count(day.uses.count, "command")) with a key and \(day.blocked.count) stopped in the last 24 hours")
                }
                if !keys.isEmpty {
                    FlowLayout(spacing: 6) {
                        ForEach(keys.prefix(4), id: \.name) { k in KeyChip(name: k.name, count: k.count) }
                        if keys.count > 4 { Text("+\(keys.count - 4)").font(.ui(size: 12, weight: .medium)).foregroundStyle(Theme.soft).frame(minHeight: S(24)) }
                    }
                }
                if let b = day.blocked.first {
                    Button { nav.clearFilters(); nav.who = day.actor; nav.kind = "denied"; nav.go(.activity) } label: {
                        HStack(alignment: .firstTextBaseline, spacing: 6) {
                            Diamond()
                            Text("\(day.blocked.count) stopped: \(Outside.text(b.reason, max: 120))").lineLimit(2).multilineTextAlignment(.leading)
                        }
                        .font(.ui(size: 12, weight: .medium)).foregroundStyle(Theme.blocked).contentShape(Rectangle())
                    }
                    .buttonStyle(.plain).help("Show what was blocked")
                }
                if links { connection }
            }
        }
    }

    private var summary: String {
        guard day.last != nil else { return day.tool.map { $0.status == "connected" ? "quiet" : "" } ?? "" }
        return Fmt.count(day.uses.count, "command") + " with a key"
    }
    private var when: String { day.live ? "working now" : (day.last.map { Fmt.ago($0) } ?? "") }

    /// How it stands with Ocluso, and the way to change that.
    @ViewBuilder private var connection: some View {
        if let t = day.tool {
            if t.status == "missing" || t.status == "partial" {
                HStack(spacing: 10) {
                    Text(t.status == "partial" ? "Partly connected" : "Not connected").font(.ui(size: 12)).foregroundStyle(t.status == "partial" ? Theme.warn : Theme.soft)
                    if let a = nav.toolAction(t), t.automatic != false { Button(a.title) { a.run() }.buttonStyle(PillButton()) }
                    Button("Details") { nav.open(.tool(t.id)) }.buttonStyle(LinkButton())
                }
            } else if t.id == "claude", let n = store.notes.first(where: { $0.id == "claude-hooks" }) {
                HStack(spacing: 10) {
                    Text("Guard off: your company switched off its hooks").font(.ui(size: 12)).foregroundStyle(Theme.warn).help(KeyWords.sentence(n.detail ?? "") + ".")
                    Button("Details") { nav.open(.tool(t.id)) }.buttonStyle(LinkButton())
                }
            } else if t.status == "connected" {
                HStack(spacing: 10) {
                    HStack(spacing: 5) { Image(systemName: "checkmark").font(.ui(size: 10, weight: .semibold)).foregroundStyle(Theme.good); Text("Connected").foregroundStyle(Theme.soft) }.font(.ui(size: 12))
                    Button("Details") { nav.open(.tool(t.id)) }.buttonStyle(LinkButton())
                }
            }
        }
    }
}

/// A key an agent used, and how often. Opens the key.
struct KeyChip: View {
    let name: String
    var count: Int? // how often it was used; nil leaves the number out
    @EnvironmentObject var store: TokenStore
    var body: some View {
        let t = store.tokens.first { $0.name == name }
        Button { if t != nil { Nav.shared.open(.key(name)) } } label: {
            HStack(spacing: 5) {
                KeyMark(token: t, name: name, size: 17)
                Text(Outside.name(name, max: 28)).font(.ui(size: 11.5, weight: .medium, design: .monospaced)).foregroundStyle(Theme.ink).lineLimit(1)
                if let count { Text("\(count)").font(.ui(size: 11.5)).monospacedDigit().foregroundStyle(Theme.soft) }
            }
            .padding(.leading, 5).padding(.trailing, 8).frame(minHeight: S(24))
            .background(Theme.raised, in: Theme.shape)
            .overlay(Theme.shape.strokeBorder(Theme.line))
        }
        .buttonStyle(.plain).disabled(t == nil)
        .accessibilityLabel(count.map { "\(name), used \(Fmt.count($0, "time"))" } ?? name).help(t == nil ? "" : "Open \(name)")
    }
}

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
            Text("Later").font(.ui(size: 12.5, weight: .medium)).foregroundStyle(Theme.soft)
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
                Image(systemName: "clock").font(.ui(size: 11)).foregroundStyle(Theme.faint)
                Text(keys.count == 1 ? "\(keys[0].name) put off until \(store.snoozed[keys[0].name]!.formatted(.dateTime.weekday(.abbreviated).hour().minute()))" : "\(Fmt.count(keys.count, "key")) put off for later")
                    .font(.ui(size: 12)).foregroundStyle(Theme.soft).lineLimit(1).truncationMode(.middle)
                    .help(keys.map { "\($0.name): until \(store.snoozed[$0.name]!.formatted(date: .abbreviated, time: .shortened))" }.joined(separator: "\n"))
                Button("Show now") { for k in keys { store.unsnooze(k.name) } }.buttonStyle(LinkButton())
            }
        }
    }
}
