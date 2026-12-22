import SwiftUI

/// A lane's label on Keys and Projects: the name in a box, a state chip and who or what, and optional
/// controls at its end. Clicking it focuses the lane.
struct BoxLabel<Trailing: View>: View {
    let name: String
    var mono = true
    /// The whole name, when `name` is a short form of it.
    var help: String?
    let state: String
    var tone: Node.Tone = .plain
    var detail: String
    var focused = false
    let action: () -> Void
    @ViewBuilder var trailing: Trailing

    var body: some View {
        HStack(spacing: 6) {
            Button(action: action) {
                VStack(alignment: .leading, spacing: 5) {
                    Text(name).font(mono ? .mono(size: 11.5, weight: .semibold) : .ui(size: 11.5, weight: .semibold)).foregroundStyle(Palette.ink)
                        .lineLimit(1).truncationMode(.middle)
                    HStack(spacing: 6) {
                        Text(state).font(.ui(size: 10, weight: .semibold)).foregroundStyle(chipText)
                            .padding(.horizontal, 7).padding(.vertical, 1).background(chipFill, in: Capsule())
                            .lineLimit(1).fixedSize()
                        Text(detail).font(.ui(size: 10)).foregroundStyle(Palette.faint).lineLimit(1).truncationMode(.tail)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .help(help ?? name)
            .modifier(SpeaksLane(lead: "\(name), \(state)", note: detail.isEmpty ? nil : detail))
            trailing
        }
        .padding(.leading, 12).padding(.trailing, 6).padding(.vertical, 8)
        .background(focused ? Palette.mintBg : Palette.window.opacity(0.5), in: Palette.card)
        .overlay(Palette.card.strokeBorder(focused ? Palette.mint : edge, lineWidth: focused ? 1.5 : 1))
        .padding(.trailing, 12)
    }

    private var chipText: Color {
        switch tone { case .good, .plain: Palette.green; case .warn: Palette.amber; case .bad: Palette.red; case .new: Palette.blue; case .quiet: Palette.faint }
    }
    private var chipFill: Color { tone == .quiet ? Palette.field : chipText.opacity(0.14) }
    private var edge: Color {
        switch tone { case .warn: Palette.amberEdge; case .bad: Palette.red.opacity(0.5); default: Palette.separator }
    }
}

extension BoxLabel where Trailing == EmptyView {
    init(name: String, mono: Bool = true, help: String? = nil, state: String, tone: Node.Tone = .plain, detail: String, focused: Bool = false, action: @escaping () -> Void) {
        self.init(name: name, mono: mono, help: help, state: state, tone: tone, detail: detail, focused: focused, action: action) { EmptyView() }
    }
}

/// Keys in Detailed (canvas "Keys"): what needs you, then one lane per key over 24 hours flowing into who used it.
struct KeysMap: View {
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @ObservedObject private var usual = Usual.shared
    @ObservedObject private var alerts = AlertWatch.shared
    @State private var focus: String?
    @State private var focusLane: String?
    /// Only the keys nothing used for a month: Review on that card.
    @State private var quietOnly = false
    @State private var allNeeds = false
    /// A lane each for the first keys, those that need you and the most used first; the rest behind "N more".
    private static let shown = 30
    @State private var allKeys = false
    /// The card opened in place.
    @State private var open: String? = KeysMap.previewOpen
    /// For pictures: the card that starts open.
    nonisolated(unsafe) static var previewOpen: String?
    @ObservedObject private var decoys = DecoyWatch.shared
    @AppStorage(ViewMode.key) private var mode = ViewMode.standard

    var body: some View {
        TimelineView(.periodic(from: .now, by: 60)) { t in page(now: t.date) }
        .task { await usual.refresh() }

    }

    @ViewBuilder private func page(now: Date) -> some View {
        let lanes = Lanes.keys(store.activity, span: .day, now: now, newHosts: HomeMap.newHosts(alerts.items))
        let keys = sorted(lanes).filter { !quietOnly || Self.state($0, uses: lanes[$0.name]?.total ?? 0, usual: usual).0 == "Quiet 30+ days" }
        let few = allKeys ? keys : Array(keys.prefix(Self.shown))
        Scroll {
            VStack(alignment: .leading, spacing: 16) {
                top
                let cards = needs(lanes)
                if mode == .simple {
                    needList(lanes)
                } else if !cards.isEmpty {
                    NeedGrid(count: cards.count) { all in ForEach(all ? Array(cards) : Array(cards.prefix(3))) { $0.view } }
                }
                if store.tokens.isEmpty {
                    Blank(title: "No keys yet") { Button("Add a Key") { store.show(sheet: .add) }.buttonStyle(MintButton()) }
                } else if mode == .simple {
                    KeyCards(keys: few, day: lanes, hour: Lanes.keys(store.activity, span: .hour, now: now), now: now, open: $open)
                    HStack { Spacer(); more(keys.count) }
                    KeysLegend()
                    BackToDetailed()
                } else {
                MapBox {
                    LaneMap(rows: few.map { row($0, lanes[$0.name], now: now) }, nodes: who(lanes), axis: axisLabels(.day, now: now),
                            nodesTitle: "Who used them", labelWidth: 272, now: now, focus: $focus, focusLane: $focusLane)
                } foot: {
                    LegendItem(look: .used, text: "used · number = uses")
                    LegendItem(look: .asking, text: "asking now")
                    LegendItem(look: .refused, text: "stopped or refused")
                    LegendItem(look: .newPlace, text: "new place")
                    Spacer(minLength: 8)
                    more(keys.count)
                }
                BackToDetailed()
                }
                SnoozedLine()
                // Off, decoys are one line in the legend; planted, they have their card.
                if mode != .simple || (decoys.list?.planted ?? 1) > 0 { DecoysCard() }
                if mode == .simple, !store.tokens.isEmpty { PageHint("keys", "Click a key to see who used it. Drop a .env file on this window to move its keys in.") }
            }
            .page()
        }
    }

    @ViewBuilder private func more(_ n: Int) -> some View {
        if n > Self.shown { MapLink(title: allKeys ? "Show fewer" : "\(n - Self.shown) more") { allKeys.toggle() } }
    }

    private var waiting: Int { store.tokens.filter { $0.needsAttention && !store.isSnoozed($0) }.count }

    private var top: some View {
        return VStack(alignment: .leading, spacing: 6) {
            if !store.tokens.isEmpty { MapHeadline(text: "\(Fmt.count(store.tokens.count, "key")).", warn: Self.headline(store.tokens.filter { $0.needsAttention && !store.isSnoozed($0) })) }
        }
    }

    /// "1 ends on Friday.", "1 was refused by OpenAI.", "3 need you."
    static func headline(_ waiting: [Token]) -> String? {
        if waiting.isEmpty { return nil }
        return waiting.count == 1 ? "1 \(NeedRow.says(waiting[0]))." : "\(waiting.count) need you."
    }

    private func needItems(_ lanes: [String: LaneData]) -> [Need] {
        var out: [Need] = store.tokens.filter { $0.needsAttention && !store.isSnoozed($0) }.sorted { $0.rank < $1.rank }.map { .key($0) }
        let quiet = usual.loaded ? store.tokens.filter { Self.state($0, uses: lanes[$0.name]?.total ?? 0, usual: usual).0 == "Quiet 30+ days" } : []
        if !quiet.isEmpty {
            let names = quiet.prefix(3).map(\.name).joined(separator: ", ") + (quiet.count > 3 ? " and \(quiet.count - 3) more" : "")
            out.append(.tip(Tip(id: "quiet", symbol: "moon", title: "", short: "", text: "", button: quietOnly ? "Show All" : "Review", hideable: false,
                                line: (quiet.count == 1 ? "1 key" : "\(quiet.count) keys", "\(quiet.count == 1 ? "wasn\u{2019}t" : "weren\u{2019}t") used for a month: \(names)"),
                                run: { quietOnly.toggle() })))
        }
        return out
    }

    /// What needs you, one line each: the keys that stopped working or end soon, then those nothing used for a month.
    @ViewBuilder private func needList(_ lanes: [String: LaneData]) -> some View {
        let needs = needItems(lanes)
        if !needs.isEmpty {
            let shown = allNeeds ? needs : Array(needs.prefix(3))
            VStack(spacing: 0) {
                ForEach(Array(shown.enumerated()), id: \.element.id) { i, n in
                    if i > 0 { Hairline() }
                    NeedRow(need: n)
                }
                if needs.count > 3 {
                    Hairline()
                    Button { allNeeds.toggle() } label: {
                        Text(allNeeds ? "Show fewer" : "Show all \(needs.count) \u{2192}").font(.ui(size: 13)).foregroundStyle(Palette.mint)
                            .frame(maxWidth: .infinity, minHeight: S(42), alignment: .leading).padding(.horizontal, 16).contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            }
            .background(Palette.box, in: HomeTiles.shape)
            .overlay(HomeTiles.shape.strokeBorder(Palette.separator))
        }
    }

    // MARK: Lanes

    private func sorted(_ lanes: [String: LaneData]) -> [Token] {
        store.tokens.sorted { a, b in
            let (x, y) = (a.needsAttention ? a.rank : 9, b.needsAttention ? b.rank : 9)
            if x != y { return x < y }
            let (u, v) = (lanes[a.name]?.total ?? 0, lanes[b.name]?.total ?? 0)
            return u != v ? u > v : a.name.localizedStandardCompare(b.name) == .orderedAscending
        }
    }

    private func row(_ t: Token, _ lane: LaneData?, now: Date) -> MapRow {
        let l = lane ?? LaneData(id: t.name, title: t.name, folder: "", actor: "key", span: .day, slots: Array(repeating: UseSlot(), count: 24), marks: [], reach: [:])
        let (state, tone) = Self.state(t, uses: l.total, usual: usual)
        let who = l.reach.keys.sorted().joined(separator: ", ")
        let detail = who.isEmpty ? idle(t) : who
        let label = BoxLabel(name: t.name, state: state, tone: tone, detail: detail, focused: focusLane == t.name) {
            focus = nil
            focusLane = focusLane == t.name ? nil : t.name
        } trailing: {
            Button { nav.open(.key(t.name)) } label: { Image(systemName: "chevron.right").font(.ui(size: 11, weight: .semibold)) }
                .buttonStyle(IconButton()).help("Open \(t.name)").accessibilityLabel("Open \(t.name)")
        }
        return MapRow(lane: l, height: 58, label: AnyView(label))
    }

    /// "Working", "Runs out in 3 days", "Quiet 41 days".
    static func state(_ t: Token, uses: Int, usual: Usual) -> (String, Node.Tone) {
        if t.needsAttention { let s = NeedRow.says(t); return (s.prefix(1).uppercased() + s.dropFirst(), t.rank == 0 ? .bad : .warn) } // the headline's words
        if uses > 0 { return ("Working", .good) }
        if usual.loaded, usual.lastUse[t.name] == nil, (t.created_at ?? .distantPast) < Date().addingTimeInterval(-30 * 86400) { return ("Quiet 30+ days", .quiet) }
        return (t.isUnverified ? "Not checked" : "Working", t.isUnverified ? .quiet : .good)
    }

    private func idle(_ t: Token) -> String {
        guard usual.loaded else { return KeyWords.providerName(t) ?? "" }
        if let d = usual.lastUse[t.name] { return "Last used \(Fmt.ago(d))" }
        return "Not used in 30 days"
    }

    private func who(_ lanes: [String: LaneData]) -> [MapNode] {
        var total: [String: Int] = [:]
        for l in lanes.values { for (w, r) in l.reach { total[w, default: 0] += r.uses } }
        return total.sorted { ($0.key == "You · Terminal" ? 1 : 0, -$0.value, $0.key) < ($1.key == "You · Terminal" ? 1 : 0, -$1.value, $1.key) }
            .map { MapNode(id: $0.key, name: $0.key, state: "\(Fmt.count($0.value, "use")) today", mono: false) }
    }

    // MARK: Needs

    private struct Card: Identifiable {
        let id: String
        let view: NeedCard
    }

    /// Refused first, then ending soon, then keys nothing used for a month.
    private func needs(_ lanes: [String: LaneData]) -> [Card] {
        var out: [Card] = []
        for t in store.tokens where t.needsAttention && !store.isSnoozed(t) {
            let users = lanes[t.name]?.reach.keys.sorted() ?? []
            let detail = users.isEmpty ? KeyWords.lastUsed(t) : "used today by \(users.count > 2 ? "\(users.count) agents" : users.joined(separator: ", "))"
            let act: () -> Void = { if t.canReplace { store.show(.key(t.name), sheet: .rotate(t)) } else { nav.open(.key(t.name)) } }
            out.append(Card(id: t.name, view: NeedCard(title: "\(t.name): \(KeyWords.short(t).lowercased())", detail: detail,
                                                      button: t.canReplace ? "Replace" : "Open", tone: t.rank == 0 ? .bad : .warn, act: act,
                                                      show: { focus = nil; focusLane = t.name; mode = .detailed }, later: t)))
        }
        out.sort { a, b in (store.tokens.first { $0.name == a.id }?.rank ?? 9) < (store.tokens.first { $0.name == b.id }?.rank ?? 9) }
        if usual.loaded {
            let quiet = store.tokens.filter { Self.state($0, uses: lanes[$0.name]?.total ?? 0, usual: usual).0 == "Quiet 30+ days" }
            if !quiet.isEmpty {
                out.append(Card(id: "quiet", view: NeedCard(title: quiet.count == 1 ? "1 key quiet for a month" : "\(quiet.count) keys quiet for a month",
                                                           detail: quiet.map(\.name).joined(separator: ", "), button: quietOnly ? "Show All" : "Review", tone: .warn,
                                                           act: { quietOnly.toggle() })))
            }
        }
        return out
    }
}
