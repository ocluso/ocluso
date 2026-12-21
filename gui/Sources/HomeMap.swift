import SwiftUI

/// Home in Detailed (APP_DESIGN.md §6, canvas "Combo"): one lane per agent conversation over the last hour,
/// flowing into the keys it reached. Clicking a key lights its bars in every lane.
struct HomeMap: View {
    @State private var showNeeds = false
    private static let shown = 10
    @State private var allLanes = false
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @ObservedObject private var usual = Usual.shared
    @ObservedObject private var alerts = AlertWatch.shared
    @ObservedObject private var names = SessionNames.shared
    @AppStorage(ViewMode.key) private var mode = ViewMode.standard
    @AppStorage(ViewMode.hintKey) private var hintDone = false
    @State private var focus: String?
    @State private var focusLane: String?
    /// The Time Machine's minute, 0–59; nil is now.
    @State private var at: Int?
    @State private var picked: PickedSlot?

    var body: some View {
        TimelineView(.periodic(from: .now, by: 60)) { t in page(now: t.date) }
        .task { await usual.refresh() }

    }

    @ViewBuilder private func page(now: Date) -> some View {
        let lanes = Lanes.conversations(store.activity, span: .hour, now: now, newHosts: Self.newHosts(alerts.items))
        let hot = hotKeys(lanes, now: now)
        // What needs a look comes first: asking now, then far above its usual rate, then the latest.
        let order = lanes.filter { asking($0) } + lanes.filter { !asking($0) && hot[$0.id] != nil } + lanes.filter { !asking($0) && hot[$0.id] == nil }
        let few = allLanes ? order : Array(order.prefix(Self.shown))
        Scroll {
            VStack(alignment: .leading, spacing: 16) {
                top(lanes, hot: hot)
                if needCount > 0 {
                    MapLink(title: showNeeds ? "Hide" : needCount == 1 ? "1 thing needs you" : "\(needCount) things need you") { showNeeds.toggle() }
                    if showNeeds { AllNeeds() }
                }
                if SimpleHint.shows(mode: mode, done: hintDone, newHome: true) { SimpleHint() }
                ForEach(asks) { AskCard(need: $0) }
                if let a = store.justAnswered { AskDone(done: a) }
                if mode == .simple {
                    VStack(spacing: 0) {
                        if lanes.isEmpty { quiet }
                        ForEach(Array(rows(few, hot: hot).enumerated()), id: \.element.id) { i, r in
                            if i > 0 { Divider() }
                            SimpleRow(lane: r.lane, note: hot[r.id].map { "That\u{2019}s \(Int($0.times.rounded()))× its usual rate." }, session: r.lane.actor == "human" ? nil : r.lane.session) {
                                focus = nil
                                focusLane = r.id
                                mode = .detailed
                            }
                        }
                    }
                    .padding(.horizontal, 16)
                    .background(Palette.box, in: Palette.card)
                    .overlay(Palette.card.strokeBorder(Palette.separator))
                    HStack {
                        BackToDetailed()
                        Spacer()
                        more(order.count)
                        MapLink(title: "History") { nav.go(.activity) }
                    }
                } else {
                MapBox {
                    if lanes.isEmpty {
                        quiet
                    } else {
                        let window = at.map { TimeWindow(at: $0) }
                        let hosts = Self.newHosts(alerts.items)
                        TimeMachineBar(at: $at, events: events(lanes),
                                       note: window?.sentence(store.activity, lanes: lanes, now: now, newHosts: hosts)
                                           ?? "")
                            .padding(.top, 6)
                        LaneMap(rows: rows(few, hot: hot, window: window, now: now), nodes: nodes(few, hot: hot), axis: axisLabels(.hour, now: now),
                                nodesTitle: at == nil ? "Keys · this hour" : "Keys · 10 minutes", now: now,
                                focus: $focus, focusLane: $focusLane, open: { n in nav.open(.key(n.id)) }, openLane: { nav.open(.conversation($0)) },
                                window: window?.slots, picked: $picked, popover: { p in AnyView(minute(p, lanes: lanes, now: now)) })
                    }
                } foot: {
                    LegendItem(look: .bar, text: "uses in that minute")
                    LegendItem(look: .stopped, text: "stopped or refused")
                    LegendItem(look: .newPlace, text: "new place")
                    LegendItem(look: .asking, text: "asking now")
                    if lanes.contains(where: { $0.marks.contains { $0.kind == .decoy || $0.kind == .decoyQuiet } }) { LegendItem(look: .decoy, text: "touched a decoy") }
                    Spacer(minLength: 8)
                    more(order.count)
                    MapLink(title: "History") { nav.go(.activity) }
                    if !alerts.items.isEmpty { MapLink(title: "Alerts · \(alerts.items.count) open") { nav.go(.alerts) } }
                    MapLink(title: "All \(Fmt.count(store.tokens.count, "key"))") { nav.go(section: .keys) }
                }
                }
            }
            .page()
        }
    }

    private func asking(_ l: LaneData) -> Bool { l.marks.contains { $0.kind == .asking } }

    @ViewBuilder private func more(_ n: Int) -> some View {
        if n > Self.shown { MapLink(title: allLanes ? "Show fewer" : "\(n - Self.shown) more") { allLanes.toggle() } }
    }

    // MARK: Words

    private func top(_ lanes: [LaneData], hot: [String: (key: String, times: Double)]) -> some View {
        let agents = lanes.filter { $0.actor != "human" }
        let text = agents.isEmpty ? "No agent used a key this hour." : agents.count == 1 ? "1 agent conversation at work." : "\(agents.count) agent conversations at work."
        return HStack(alignment: .bottom, spacing: 16) {
            MapHeadline(eyebrow: "Right now", text: text)
            Spacer(minLength: 0)
            if let (id, h) = hot.first, let lane = lanes.first(where: { $0.id == id }) {
                Button {
                    focus = nil
                    focusLane = nil
                    at = nil
                    if let s = lane.slots.indices.last(where: { (lane.slots[$0].byKey[h.key] ?? 0) > 0 }) { picked = PickedSlot(row: id, slot: s) }
                } label: {
                    HStack(spacing: 8) {
                        Circle().fill(Palette.amberFill).frame(width: 8, height: 8)
                        Text("\(h.key) \(Int(h.times.rounded()))× usual" + (hot.count > 1 ? " · \(hot.count - 1) more" : ""))
                            .font(.ui(size: 12)).foregroundStyle(Palette.ink).lineLimit(1)
                    }
                    .padding(.horizontal, 12).frame(height: 32)
                    .background(Palette.amberBg, in: Capsule())
                    .overlay(Capsule().strokeBorder(Palette.amberEdge))
                }
                .buttonStyle(.plain).help("What it ran in its last busy minute")
            }
        }
    }

    private var quiet: some View {
        VStack(spacing: 6) {
            Text("Nothing used a key in the last hour").font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink)
            Button("Show History") { nav.go(.activity) }.buttonStyle(PillButton())
        }
        .frame(maxWidth: .infinity).padding(.vertical, 40)
    }

    private var asks: [Need] { store.asks.map(Need.ask) }
    private var needCount: Int { nav.needs.filter { if case .ask = $0 { return false }; return true }.count }

    // MARK: Data

    static func newHosts(_ items: [AlertsResponse.Item]) -> Set<String> {
        Set(items.flatMap { [$0.host, $0.use].compactMap { $0 } })
    }

    /// Lanes far above their usual rate: lane id -> the key and how many times usual.
    private func hotKeys(_ lanes: [LaneData], now: Date) -> [String: (key: String, times: Double)] {
        var out: [String: (key: String, times: Double)] = [:]
        for l in lanes {
            for (k, r) in l.reach {
                if let x = usual.farAbove(k, uses: r.uses, at: now), x > (out[l.id]?.times ?? 0) { out[l.id] = (k, x) }
            }
        }
        return out
    }

    /// Minutes with a mark (stopped, new place, asked), for ‹ Event and Event ›.
    private func events(_ lanes: [LaneData]) -> [Int] {
        Array(Set(lanes.flatMap { $0.marks.map(\.slot) })).sorted()
    }

    /// What each lane reached in the Time Machine's ten minutes, by lane.
    private func windowReach(_ w: TimeWindow, now: Date) -> [String: [String: Reach]] {
        let (from, to) = w.range(now: now)
        let inside = store.activity.filter { $0.time >= from && $0.time < to && $0.event != "request" }
        let lanes = Lanes.conversations(inside, span: .hour, now: now, newHosts: Self.newHosts(alerts.items))
        return Dictionary(uniqueKeysWithValues: lanes.map { ($0.id, $0.reach) })
    }

    private func minute(_ p: PickedSlot, lanes: [LaneData], now: Date) -> some View {
        let lane = lanes.first { $0.id == p.row }
        let these = Lanes.entries(store.activity, lane: p.row, slot: p.slot, span: .hour, now: now)
        let hour = store.activity.filter { $0.time >= now.addingTimeInterval(-3600) && Lanes.laneID($0) == p.row }
        let f = DateFormatter()
        f.dateFormat = "HH:mm"
        var who = lane?.title ?? ""
        if let l = lane, let n = names.name(l.session) { who = "\(Agents.label(l.actor)) · \(Outside.name(n, max: 30))" }
        let title = "\(f.string(from: Lanes.time(of: p.slot, span: .hour, now: now))) · \(who) · \(Fmt.count(these.count, "call"))"
        return MinutePopover(title: title, entries: these, hour: hour, openKey: { k in picked = nil; nav.open(.key(k)) }, session: lane?.actor == "human" ? nil : lane?.session)
    }

    private func rows(_ lanes: [LaneData], hot: [String: (key: String, times: Double)], window: TimeWindow? = nil, now: Date = Date()) -> [MapRow] {
        let inWindow = window.map { windowReach($0, now: now) }
        return lanes.map { l in
            var lane = l
            if let s = l.session, let n = names.name(s) { lane.title = "\(Agents.label(l.actor)) · \(Outside.name(n, max: 40))" }
            let h = hot[l.id]
            let note = h.map { h in "\(l.reach[h.key]?.uses ?? 0) uses of \(h.key) · usually \(Usual.said(usual.usual(h.key, at: Date()) ?? 0))" }
            let label = Button { focus = nil; focusLane = focusLane == l.id ? nil : l.id } label: {
                LaneLabel(lane: lane, note: note, noteTone: Palette.amber)
            }
            .buttonStyle(.plain)
            .modifier(SpeaksLane(note: note))
            .accessibilityHint("Shows only this conversation's lines")
            return MapRow(lane: lane, height: 64, hot: h.map { [$0.key] } ?? [], windowReach: inWindow.map { $0[l.id] ?? [:] }, label: AnyView(label))
        }
    }

    private func nodes(_ lanes: [LaneData], hot: [String: (key: String, times: Double)]) -> [MapNode] {
        var total: [String: Reach] = [:]
        for l in lanes { for (k, r) in l.reach { total[k, default: Reach()].uses += r.uses; total[k, default: Reach()].stopped += r.stopped; total[k, default: Reach()].asking += r.asking } }
        let hotByKey = Dictionary(hot.values.map { ($0.key, $0.times) }, uniquingKeysWith: max)
        func node(_ k: String, _ r: Reach) -> (MapNode, Int) {
            let t = store.tokens.first { $0.name == k }
            let open = t == nil ? nil : "Open \(k)"
            if r.asking > 0 { return (MapNode(id: k, name: k, state: "asked for now", tone: .warn, openTitle: open), 0) }
            if let x = hotByKey[k] { return (MapNode(id: k, name: k, state: "\(r.uses) this hour · \(Int(x.rounded()))× usual", tone: .warn, openTitle: open), 1) }
            guard let t else { return (MapNode(id: k, name: k, state: "not in ocluso", tone: .quiet), 4) }
            if t.rank == 0 { return (MapNode(id: k, name: k, state: KeyWords.short(t), tone: .bad, openTitle: open), 2) }
            if t.needsAttention { return (MapNode(id: k, name: k, state: KeyWords.short(t), tone: .warn, openTitle: open), 3) }
            if r.uses == 0 { return (MapNode(id: k, name: k, state: "refused \(Fmt.count(r.stopped, "time"))", tone: .bad, openTitle: open), 2) }
            return (MapNode(id: k, name: k, state: "working · \(Fmt.count(r.uses, "use"))", openTitle: open), 5)
        }
        return total.map { node($0.key, $0.value) }
            .sorted { ($0.1, -(total[$0.0.id]?.uses ?? 0), $0.0.id) < ($1.1, -(total[$1.0.id]?.uses ?? 0), $1.0.id) }
            .map(\.0)
    }
}

/// Everything that needs you, as cards: what "N things need you" opens under Home's headline.
struct AllNeeds: View {
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    var body: some View {
        let needs = nav.needs
        LazyVGrid(columns: [GridItem(.adaptive(minimum: 230), spacing: 12, alignment: .top)], spacing: 12) {
            ForEach(needs.filter { if case .ask = $0 { return false }; return true }) { n in
                switch n {
                case .ask: EmptyView()
                case .key(let t):
                    let a = nav.mainAction(t)
                    NeedCard(title: "\(t.name): \(KeyWords.short(t))", detail: KeyWords.lastUsed(t), button: a.title, tone: t.rank == 0 ? .bad : .warn,
                             act: { if a.title == "Open" { nav.open(.key(t.name)) } else { a.run() } }, show: { nav.open(.key(t.name)) }, later: t)
                case .tip(let t):
                    NeedCard(title: t.title, detail: t.short, button: t.button, act: { t.run() })
                }
            }
        }
    }
}
