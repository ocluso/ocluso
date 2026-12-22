import SwiftUI

/// Home (APP_DESIGN.md §6, canvas "Combo"): an overview, then the last hour: one card per project in Simple,
/// in Detailed a map of conversations, grouped by project, flowing into the keys they reached.
struct HomeMap: View {
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @ObservedObject private var usual = Usual.shared
    @ObservedObject private var alerts = AlertWatch.shared
    @ObservedObject private var names = SessionNames.shared
    @AppStorage(ViewMode.key) private var mode = ViewMode.standard
    @AppStorage(ViewMode.hintKey) private var hintDone = false
    @State private var width: CGFloat = 0
    /// The last 30 minutes or the whole hour, once picked.
    @State private var minutes: Int?

    var body: some View {
        TimelineView(.periodic(from: .now, by: 60)) { t in page(now: t.date) }
            .task { await usual.refresh() }
            .task { await PauseState.shared.refresh() }
            .task { await SealedState.shared.refresh() }
    }

    static func newHosts(_ items: [AlertsResponse.Item]) -> Set<String> {
        Set(items.flatMap { [$0.host, $0.use].compactMap { $0 } })
    }

    @ViewBuilder private func page(now: Date) -> some View {
        let hosts = Self.newHosts(alerts.items)
        let groups = HomeGroup.list(store.activity, now: now, hosts: hosts, roots: store.roots, asked: Set(store.asks.map(\.name)))
        let recent = groups.allSatisfy { $0.rows.allSatisfy { $0.entries.allSatisfy { now.timeIntervalSince($0.time) <= 1800 } } }
        let span = minutes ?? (recent ? 30 : 60)
        Scroll {
            VStack(alignment: .leading, spacing: 14) {
                HomeOverview(width: width)
                if SimpleHint.shows(mode: mode, done: hintDone, newHome: true) { SimpleHint() }
                ForEach(store.asks.map(Need.ask)) { AskCard(need: $0) }
                if let a = store.justAnswered { AskDone(done: a) }
                head(groups).padding(.top, 10)
                if groups.isEmpty {
                    HStack(spacing: 10) {
                        if store.dayState == .loading { ProgressView().controlSize(.small) }
                        Text(store.dayState.says ?? "Nothing used a key.").font(.ui(size: 14)).foregroundStyle(store.dayState.failed ? Palette.amber : Palette.soft)
                            .help({ if case .unreadable(let why) = store.dayState { return Outside.text(why, max: 400) }; return "" }())
                        Spacer()
                        MapLink(title: "History") { nav.go(.activity) }
                    }
                    .padding(16).background(Palette.box, in: HomeTiles.shape).overlay(HomeTiles.shape.strokeBorder(Palette.separator))
                } else if mode == .simple {
                    HomeCards(groups: groups)
                    HStack { BackToDetailed(); Spacer(); MapLink(title: "History") { nav.go(.activity) } }
                } else {
                    HomeLanes(groups: groups, now: now, span: span, hosts: hosts, width: width)
                    foot(groups, span: span, now: now)
                }
            }
            .background(GeometryReader { g in Color.clear.onAppear { width = g.size.width }.onChange(of: g.size.width) { width = g.size.width } })
            .page()
        }
    }

    /// "In the last hour  5 conversations. Nothing unusual."
    private func head(_ groups: [HomeGroup]) -> some View {
        let rows = groups.flatMap(\.rows), agents = rows.filter { !$0.isYou }
        let hot = agents.filter { $0.hot != nil }.count, marks = rows.flatMap(\.lane.marks)
        let stopped = marks.filter { $0.kind == .stopped }.count, new = marks.filter { $0.kind == .newPlace }.count
        let decoy = marks.contains { $0.kind == .decoy }
        let warn = store.dayState.failed ? "The latest couldn\u{2019}t be read." : decoy ? "A decoy was used." : hot > 0 ? "\(hot) \(hot == 1 ? "is" : "are") far above \(hot == 1 ? "its" : "their") usual rate."
            : stopped > 0 ? "\(stopped) stopped or refused." : new > 0 ? "A key went to a new place." : ""
        return HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text("In the last hour").font(.ui(size: 18, weight: .bold)).foregroundStyle(Palette.ink).accessibilityAddTraits(.isHeader)
            if !groups.isEmpty {
                (Text(agents.isEmpty ? "No agent used a key." : Fmt.count(agents.count, "conversation") + (warn.isEmpty ? ". Nothing unusual." : ". "))
                    + Text(warn).foregroundColor(Palette.amber).fontWeight(.semibold))
                    .font(.ui(size: 14)).foregroundStyle(Palette.soft)
            }
        }
    }

    /// How far back, only the marks that are on screen, and the two pages behind it.
    private func foot(_ groups: [HomeGroup], span: Int, now: Date) -> some View {
        let from = 60 - span
        let marks = Set(groups.flatMap(\.rows).flatMap(\.lane.marks).filter { $0.slot >= from }.map(\.kind))
        return ViewThatFits(in: .horizontal) {
            HStack(spacing: 18) { spans(span); legend(marks); Spacer(minLength: 8); links }
            VStack(alignment: .leading, spacing: 8) { HStack(spacing: 18) { legend(marks) }; HStack(spacing: 18) { spans(span); Spacer(minLength: 8); links } }
        }
        .font(.ui(size: 12.5)).foregroundStyle(Palette.faint)
    }
    private func spans(_ span: Int) -> some View {
        HStack(spacing: 8) { pick("Last 30 minutes", 30, span); Text("·").accessibilityHidden(true); pick("1 hour", 60, span) }
            .fixedSize().accessibilityElement(children: .contain).accessibilityLabel("How far back")
    }
    private func pick(_ title: String, _ m: Int, _ span: Int) -> some View {
        Button(title) { minutes = m; HomeState.shared.minute = nil }.buttonStyle(.plain).foregroundStyle(span == m ? Palette.ink : Palette.mint)
            .accessibilityAddTraits(span == m ? .isSelected : [])
    }
    @ViewBuilder private func legend(_ marks: Set<MarkKind>) -> some View {
        if marks.contains(.stopped) { LegendItem(look: .stopped, text: "stopped or refused") }
        if marks.contains(.newPlace) { LegendItem(look: .newPlace, text: "new place") }
        if marks.contains(.asking) { LegendItem(look: .asking, text: "asking now") }
        if marks.contains(.decoy) || marks.contains(.decoyQuiet) { LegendItem(look: .decoy, text: "touched a decoy") }
    }
    private var links: some View {
        HStack(spacing: 18) { MapLink(title: "Alerts") { nav.go(.alerts) }; MapLink(title: "History") { nav.go(.activity) } }
    }
}

// MARK: - Simple

/// One card per project: a sentence, then its conversations with their uses.
struct HomeCards: View {
    let groups: [HomeGroup]
    @ObservedObject private var nav = Nav.shared
    @ObservedObject private var pause = PauseState.shared
    @State private var open: Set<String> = []
    private static let few = 6

    var body: some View {
        LazyVGrid(columns: [GridItem(.adaptive(minimum: 320), spacing: 14, alignment: .top)], spacing: 14) {
            ForEach(groups) { card($0) }
        }
    }

    private func card(_ g: HomeGroup) -> some View {
        let all = open.contains(g.id), rows = all ? g.rows : Array(g.rows.prefix(Self.few))
        return VStack(alignment: .leading, spacing: 0) {
            GroupName(group: g, size: 15)
            Text(Self.sentence(g)).font(.ui(size: 14)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true).padding(.top, 4).padding(.bottom, 12)
            ForEach(rows) { r in
                Hairline()
                Button { r.open() } label: {
                    let (note, bad) = r.note(paused: pause.sessions)
                    HStack(spacing: 10) {
                        Text(r.title).lineLimit(1).truncationMode(.tail).frame(maxWidth: .infinity, alignment: .leading).foregroundStyle(Palette.ink)
                        if !note.isEmpty { Text(note).font(.ui(size: 12, weight: .semibold)).foregroundStyle(bad ? Palette.red : Palette.amber).fixedSize() }
                        Text(Fmt.count(r.lane.total, "use")).foregroundStyle(Palette.faint).monospacedDigit().fixedSize()
                    }
                    .font(.ui(size: 13)).frame(minHeight: S(36)).contentShape(Rectangle())
                }
                .buttonStyle(.plain).help(r.title)
            }
            if g.rows.count > Self.few {
                Hairline()
                Button(all ? "Show fewer" : "\(g.rows.count - Self.few) more") { if all { open.remove(g.id) } else { open.insert(g.id) } }
                    .buttonStyle(.plain).font(.ui(size: 13)).foregroundStyle(Palette.mint).frame(minHeight: S(36))
            }
        }
        .padding(.horizontal, 16).padding(.top, 14).padding(.bottom, 8)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Palette.box, in: HomeTiles.shape)
        .overlay(HomeTiles.shape.strokeBorder(Palette.separator))
    }

    /// "Claude Code used GITHUB_TOKEN 15 times and 2 other keys. 2 refused."
    static func sentence(_ g: HomeGroup) -> String {
        var uses: [String: Int] = [:]
        for r in g.rows { for (k, v) in r.lane.reach where v.uses > 0 { uses[k, default: 0] += v.uses } }
        let actors = Set(g.rows.map(\.lane.actor))
        let who = g.kind == .you ? "You" : actors.count == 1 ? Agents.label(actors.first!) : "\(actors.count) agents"
        let top = uses.sorted { ($0.value, $1.key) > ($1.value, $0.key) }
        let stopped = g.rows.reduce(0) { $0 + $1.lane.stopped }
        let no = stopped > 0 ? " \(stopped) stopped or refused." : ""
        guard let f = top.first else { return "\(who) used no key." + no }
        let times = f.value == 1 ? "once" : f.value == 2 ? "twice" : "\(f.value) times"
        return "\(who) used \(f.key) \(times)" + (top.count > 1 ? " and \(Fmt.count(top.count - 1, "other key"))." : ".") + no
    }
}

/// A project's name, which opens the project.
struct GroupName: View {
    let group: HomeGroup
    var size: CGFloat = 14
    var body: some View {
        Button {
            switch group.kind {
            case .project: Nav.shared.open(.folder(group.id))
            case .you: Nav.shared.showHistory(actor: "human")
            default: Nav.shared.go(.activity)
            }
        } label: {
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                Text(group.name).font(.ui(size: size, weight: size > 14 ? .semibold : .bold)).foregroundStyle(Palette.ink)
                if !group.sub.isEmpty { Text(group.sub).font(.ui(size: 12.5)).foregroundStyle(Palette.faint) }
            }
            .lineLimit(1).contentShape(Rectangle())
        }
        .buttonStyle(.plain).help(group.kind == .project ? "Open \(group.id)" : "Show in History")
        .accessibilityAddTraits(.isHeader)
    }
}

extension HomeRow {
    @MainActor func open() {
        if isYou { Nav.shared.showHistory(actor: "human", search: lane.folder == "~" ? "" : Folder.name(lane.folder)) } else { Nav.shared.open(.conversation(id)) }
    }

    /// The one note on a row, and whether it is red.
    func note(paused: Set<String>) -> (String, Bool) {
        if let s = lane.session, paused.contains(s) { return ("Paused", true) }
        if lane.marks.contains(where: { $0.kind == .decoy }) { return ("used a decoy", true) }
        if lane.marks.contains(where: { $0.kind == .asking }) { return ("asking now", false) }
        if let h = hot { return ("\(Int(h.times.rounded()))× usual", false) }
        let no = entries.filter { $0.event == "denied" }
        if !no.isEmpty { return (no.contains { !($0.result ?? "").hasPrefix("guard: ") } ? "refused" : "stopped", true) }
        return ("", false)
    }
}

// MARK: - Detailed

/// The map: rows of 38 points grouped by project, one line per project and key, the keys on the right.
struct HomeLanes: View {
    let groups: [HomeGroup]
    let now: Date
    let span: Int // minutes shown
    let hosts: Set<String>
    let width: CGFloat
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @ObservedObject private var home = HomeState.shared
    @ObservedObject private var pause = PauseState.shared

    private static let top: CGFloat = 42, nodeH: CGFloat = 48, nodeGap: CGFloat = 10
    private var rowH: CGFloat { S(38) }
    private var headH: CGFloat { S(32) }
    private var firstSlot: Int { 60 - span }
    private var window: TimeWindow? { home.back ? home.at.map { TimeWindow(at: max($0, firstSlot)) } : nil }

    /// Where the columns are: labels, bars, lines, keys. Narrow windows name the keys on the row instead.
    private struct Columns {
        let label: CGFloat, bars: CGFloat, barsW: CGFloat, end: CGFloat, nodes: CGFloat, nodeW: CGFloat, wide: Bool
        init(_ w: CGFloat) {
            wide = w >= 860
            nodeW = w >= 1000 ? 206 : 184
            let flow: CGFloat = w >= 1000 ? 150 : 110, right = wide ? flow + nodeW + 16 : 160
            let room = max(w - 12 - right, 320)
            label = (room * (w >= 1000 ? 0.52 : 0.6)).rounded()
            bars = 12 + label + 6
            barsW = room - label - 20
            end = 12 + room
            nodes = end + flow
        }
    }

    /// A line into a key, from a row or from the bracket round a project's rows.
    private struct Flow { let key: String; let x: CGFloat; let y: CGFloat; let n: Int; let uses: Int; var row: String?; var hot = false, asking = false, bad = false }
    private struct Placed { let row: HomeRow; let y: CGFloat; let height: CGFloat; let reach: [String: Reach]; let commands: [Command] }
    private struct Command: Identifiable { let id: String; let count: String; let ago: String; let tone: Color }
    private struct KeyBox: Identifiable { let id: String; var y: CGFloat; let uses: Int; let mine: Int; let lit: Bool; let stopped: Int; let asking: Bool; let times: Double? }

    var body: some View {
        let c = Columns(width)
        let (heads, rows, bottom) = layout()
        let (flows, brackets) = flows(rows, c)
        let (keys, height) = keys(flows, rows, bottom: bottom)
        VStack(spacing: 0) {
            if home.back { timeBar(c, rows); Hairline() }
            ZStack(alignment: .topLeading) {
                axis(c)
                if let w = window { shade(w, c, height: height) }
                if c.wide { lines(flows, brackets, keys, c).frame(width: c.nodes - c.end, height: height).offset(x: c.end).allowsHitTesting(false).accessibilityHidden(true) }
                ForEach(heads, id: \.group.id) { h in // in this order for VoiceOver: a project, its rows, then the keys
                    GroupName(group: h.group).frame(height: S(30)).offset(x: 24, y: h.y)
                        .opacity(home.row != nil && !h.group.rows.contains { $0.id == home.row } ? 0.4 : 1)
                    ForEach(rows.filter { p in h.group.rows.contains { $0.id == p.row.id } }, id: \.row.id) { p in row(p, c).offset(x: 12, y: p.y) }
                }
                if c.wide { ForEach(keys) { k in keyBox(k, c).offset(x: c.nodes, y: k.y) } }
                corner.frame(width: max(width - 16, 0), alignment: .trailing).offset(y: 9)
            }
            .frame(width: max(width, 1), height: height, alignment: .topLeading)
            .accessibilityElement(children: .contain)
        }
        .background(Palette.box, in: HomeTiles.shape)
        .overlay(HomeTiles.shape.strokeBorder(Palette.separator))
        .onChange(of: [Set(rows.map(\.row.id)), Set(rows.flatMap(\.reach.keys)), Set([home.row, home.key].compactMap { $0 })], initial: true) { _, now in home.keep(rows: now[0], keys: now[1]) }
    }

    // MARK: Layout

    private func layout() -> (heads: [(group: HomeGroup, y: CGFloat)], rows: [Placed], bottom: CGFloat) {
        var y = Self.top, heads: [(HomeGroup, CGFloat)] = [], rows: [Placed] = []
        let start = Lanes.time(of: firstSlot, span: .hour, now: now)
        let (from, to) = window.map { $0.range(now: now) } ?? (start, now)
        for g in groups {
            heads.append((g, y))
            y += headH
            for r in g.rows {
                var reach = r.reach(from: from, to: to, hosts: hosts)
                if window != nil { for k in reach.keys { reach[k]!.asking = 0 }; reach = reach.filter { $0.value.uses + $0.value.stopped > 0 } }
                let cmds = home.row == r.id ? commands(r, since: start) : []
                let h = home.row == r.id ? rowH + CGFloat(cmds.count) * S(24) + S(46) : rowH
                rows.append(Placed(row: r, y: y, height: h, reach: reach, commands: cmds))
                y += h
            }
            y += 10
        }
        return (heads, rows, y)
    }

    /// One line per project and key; a conversation has its own when it is unusual, asking or refused, when it is
    /// open, or when its key is picked.
    private func flows(_ rows: [Placed], _ c: Columns) -> ([Flow], [(CGFloat, CGFloat)]) {
        var out: [Flow] = [], brackets: [(CGFloat, CGFloat)] = []
        for g in groups {
            let mine = rows.filter { p in g.rows.contains { $0.id == p.row.id } }
            guard let first = mine.first, let last = mine.last else { continue }
            var sum: [String: Int] = [:]
            for p in mine {
                for (k, r) in p.reach {
                    let bad = r.uses == 0 && r.stopped > 0, hot = p.row.hot?.key == k && window == nil
                    if hot || r.asking > 0 || bad || home.row != nil || home.key != nil || mine.count == 1 {
                        out.append(Flow(key: k, x: 0, y: p.y + rowH / 2 + 2, n: r.uses > 0 ? r.uses : r.stopped, uses: r.uses, row: p.row.id, hot: hot, asking: r.asking > 0, bad: bad))
                    } else { sum[k, default: 0] += r.uses }
                }
            }
            guard !sum.isEmpty else { continue }
            brackets.append((first.y + 8, last.y + last.height - 8))
            for (k, n) in sum { out.append(Flow(key: k, x: 6, y: (first.y + last.y + last.height) / 2, n: n, uses: n)) }
        }
        return (out, brackets)
    }

    /// Each key sits level with what reached it; then they are moved apart.
    private func keys(_ flows: [Flow], _ rows: [Placed], bottom: CGFloat) -> ([KeyBox], CGFloat) {
        let H = Self.nodeH, G = Self.nodeGap
        var out = Dictionary(grouping: flows, by: \.key).map { k, f -> KeyBox in
            let mine = f.filter { $0.row != nil && $0.row == home.row }
            let y = (mine.first?.y ?? f.map(\.y).reduce(0, +) / CGFloat(f.count)) - H / 2
            let uses = f.reduce(0) { $0 + $1.uses }
            // The key's own rate, as its page says it: every use of it this hour against its usual.
            let hot = rows.contains { $0.row.hot?.key == k }
            return KeyBox(id: k, y: y, uses: uses, mine: mine.reduce(0) { $0 + $1.uses }, lit: !mine.isEmpty,
                          stopped: rows.reduce(0) { $0 + ($1.reach[k]?.stopped ?? 0) }, asking: f.contains(where: \.asking),
                          times: window == nil && hot ? Usual.shared.farAbove(k, uses: store.usesThisHour(k, now: now), at: now) : nil)
        }.sorted { ($0.y, $0.id) < ($1.y, $1.id) }
        // On a map taller than the window they start at the top, where they are in sight.
        if bottom > 620 {
            let lit = out.filter(\.lit).map(\.y).max(), order = { (k: KeyBox) in (k.asking ? 3 : k.times != nil ? 2 : k.uses == 0 ? 1 : 0, k.uses) }
            for i in out.indices where !out[i].lit { out[i].y = lit.map { $0 + 1 } ?? 46 }
            out.sort { $0.y != $1.y ? $0.y < $1.y : order($0) != order($1) ? order($0) > order($1) : $0.id < $1.id }
        }
        for i in out.indices { out[i].y = max(out[i].y, i > 0 ? out[i - 1].y + H + G : 46) }
        let height = max(bottom + 8, 46 + CGFloat(out.count) * (H + G) + 6)
        for i in out.indices.reversed() { out[i].y = min(out[i].y, (i == out.count - 1 ? height - 14 : out[i + 1].y - G) - H) }
        return (out, height)
    }

    // MARK: Lines

    private func lines(_ flows: [Flow], _ brackets: [(CGFloat, CGFloat)], _ keys: [KeyBox], _ c: Columns) -> some View {
        let at = Dictionary(uniqueKeysWithValues: keys.map { ($0.id, $0.y + Self.nodeH / 2) })
        return Canvas { ctx, size in
            for (a, b) in brackets {
                var p = Path()
                p.move(to: CGPoint(x: 0, y: a)); p.addLine(to: CGPoint(x: 6, y: a)); p.addLine(to: CGPoint(x: 6, y: b)); p.addLine(to: CGPoint(x: 0, y: b))
                ctx.stroke(p, with: .color(Palette.line.opacity(0.7)), style: StrokeStyle(lineWidth: 1.5, lineCap: .round))
            }
            var labels: [(CGPoint, CGPoint, Int, Color)] = []
            for f in flows {
                guard let y = at[f.key] else { continue }
                let dim = (home.row != nil && f.row != home.row) || (home.key != nil && f.key != home.key), mid = size.width / 2
                var p = Path()
                p.move(to: CGPoint(x: f.x, y: f.y))
                p.addCurve(to: CGPoint(x: size.width, y: y), control1: CGPoint(x: mid, y: f.y), control2: CGPoint(x: mid, y: y))
                let colour = f.bad ? Palette.red : f.asking || f.hot ? Palette.amberFill : Palette.mint
                let strong = f.asking || f.bad || f.hot || home.row != nil || home.key != nil
                ctx.stroke(p, with: .color(colour.opacity(dim ? 0.07 : strong ? 1 : 0.65)),
                           style: StrokeStyle(lineWidth: f.asking ? 2.5 : min(7, 1 + 1.1 * CGFloat(log2(Double(max(1, f.n)) + 1))), lineCap: .round, dash: f.asking || f.bad ? [6, 5] : []))
                if f.n >= 5, !dim { labels.append((CGPoint(x: f.x, y: f.y), CGPoint(x: size.width, y: y), f.n, f.hot ? Palette.amber : Palette.soft)) }
            }
            for (l, at) in zip(labels, Self.places(labels.map { ($0.0, $0.1, $0.2) })) {
                guard let at else { continue }
                let (n, colour) = (l.2, l.3)
                let t = Text("\(n)").font(.mono(size: 11, weight: .semibold))
                for d in [(-1.5, 0.0), (1.5, 0), (0, -1.5), (0, 1.5), (-1, -1), (1, 1), (-1, 1), (1, -1)] { ctx.draw(t.foregroundStyle(Palette.box), at: CGPoint(x: at.x + d.0, y: at.y + d.1)) }
                ctx.draw(t.foregroundStyle(colour), at: at)
            }
        }
    }

    /// Where each line's count goes: beside its curve, two thirds along or, where another count is there already, further
    /// back or on. The biggest count chooses first; one that fits nowhere is left out, as the line's width says enough.
    static func places(_ lines: [(from: CGPoint, to: CGPoint, n: Int)]) -> [CGPoint?] {
        var out = [CGPoint?](repeating: nil, count: lines.count), taken: [CGRect] = []
        for i in lines.indices.sorted(by: { (lines[$0].n, $1) > (lines[$1].n, $0) }) {
            let (a, b, n) = lines[i], mid = (a.x + b.x) / 2, w = CGFloat(String(n).count) * 7 + 4
            for t in [0.64, 0.52, 0.76, 0.4, 0.28] as [CGFloat] {
                let u = 1 - t, x = u * u * u * a.x + 3 * u * t * mid + t * t * t * b.x
                let p = CGPoint(x: x, y: (u * u * u + 3 * u * u * t) * a.y + (3 * u * t * t + t * t * t) * b.y - 10)
                let box = CGRect(x: p.x - w / 2, y: p.y - 7, width: w, height: 14)
                if !taken.contains(where: { $0.intersects(box) }) { out[i] = p; taken.append(box); break }
            }
        }
        return out
    }

    // MARK: Rows

    private func row(_ p: Placed, _ c: Columns) -> some View {
        let r = p.row, on = home.row == r.id, focus = home.key
        let uses = focus.map { p.reach[$0]?.uses ?? 0 } ?? p.reach.values.reduce(0) { $0 + $1.uses }
        let has = focus.map { r.lane.reach[$0] != nil } ?? true
        let opacity = (home.row != nil && !on) || !has ? 0.4 : window != nil && p.reach.isEmpty ? 0.45 : 1
        let (note, bad) = window == nil ? r.note(paused: pause.sessions) : ("", false)
        let ago = window == nil ? Self.ago(r.last, now) : ""
        return ZStack(alignment: .topLeading) {
            if on { RoundedRectangle(cornerRadius: 9, style: .continuous).fill(Palette.mint.opacity(0.08)).overlay(RoundedRectangle(cornerRadius: 9, style: .continuous).strokeBorder(Palette.mintEdge)) }
            HStack(spacing: 0) {
                Button { toggle(r) } label: {
                    HStack(spacing: 10) {
                        LaneBadge(actor: r.lane.actor, size: S(18)).frame(width: S(22), height: S(22))
                            .background(Palette.field, in: RoundedRectangle(cornerRadius: 6, style: .continuous))
                        Text(r.title).font(.ui(size: 13.5, weight: on ? .semibold : .regular)).foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.tail)
                        if !note.isEmpty { Text(note).font(.ui(size: 12, weight: .semibold)).foregroundStyle(bad ? Palette.red : Palette.amber).fixedSize() }
                        Spacer(minLength: 0)
                        Text("\(uses)").font(.ui(size: 12.5, weight: .semibold)).foregroundStyle(Palette.ink).monospacedDigit().fixedSize()
                        Text(c.wide ? ago : ago.replacingOccurrences(of: " ago", with: "")).font(.ui(size: 12)).foregroundStyle(Palette.faint).monospacedDigit().lineLimit(1).fixedSize().frame(width: S(c.wide ? 66 : 40), alignment: .trailing)
                    }
                    .padding(.horizontal, 12).frame(width: c.label, height: rowH).contentShape(Rectangle())
                }
                .buttonStyle(.plain).help(r.title)
                .accessibilityLabel([r.isYou ? "You" : Agents.label(r.lane.actor), r.title == Agents.label(r.lane.actor) ? "" : r.title, Fmt.count(uses, "use"), ago, note].filter { !$0.isEmpty }.joined(separator: ", "))
                .accessibilityHint(on ? "Closes it" : "Opens it here, with its last commands")
                .accessibilityAddTraits(on ? .isSelected : [])
                .accessibilityChartDescriptor(UseBars(slots: r.lane.slots, span: .hour, now: now))
                .accessibilityAction(named: "Show its busiest minute") { // a click on a bar
                    if let s = r.lane.slots.indices.max(by: { r.lane.slots[$0].uses < r.lane.slots[$1].uses }), r.lane.slots[s].uses > 0 { home.minute = PickedSlot(row: r.id, slot: s) }
                }
                bars(r, c).padding(.leading, 6)
                if !c.wide { chips(p).padding(.leading, 14).frame(width: 150, alignment: .leading) }
            }
            if on { opened(p).padding(.leading, S(44)).padding(.trailing, 14).padding(.top, rowH + 2) }
        }
        .frame(width: c.end - 12 + (c.wide ? 0 : 150), height: p.height, alignment: .topLeading)
        .opacity(opacity)
    }

    /// A bar for each minute, marks above them. A bar opens its minute.
    private func bars(_ r: HomeRow, _ c: Columns) -> some View {
        let first = firstSlot, n = span, slots = r.lane.slots
        let picked = home.minute.flatMap { $0.row == r.id ? $0.slot : nil }
        let marks = r.lane.marks.filter { $0.slot >= first }.map { m in LaneMark(id: m.id, slot: m.slot - first, kind: m.kind, key: m.key, text: m.text) }
        let w = window?.slots, focus = home.key, max = S(26)
        return ZStack(alignment: .top) {
            Canvas { ctx, size in
                let step = size.width / CGFloat(n), base = size.height - 8
                ctx.fill(Path(CGRect(x: 0, y: base, width: size.width, height: 1)), with: .color(Palette.track))
                for i in 0..<n {
                    let s = slots[first + i], uses = focus.map { s.byKey[$0] ?? 0 } ?? s.uses
                    guard uses > 0 else { continue }
                    let h = min(max, 5 + CGFloat(uses) * 5)
                    let hot = r.hot.map { (s.byKey[$0.key] ?? 0) > 0 } ?? false
                    let colour = picked == first + i ? Palette.mintFill : hot ? Palette.amberFill : Palette.bar
                    let fade = w.map { first + i > $0.upperBound ? 0.12 : $0.contains(first + i) ? 1 : 0.4 } ?? 1
                    ctx.fill(Path(roundedRect: CGRect(x: CGFloat(i) * step, y: base - h, width: Swift.max(step - 1, 1), height: h), cornerRadius: 1.5), with: .color(colour.opacity(fade)))
                }
            }
            .contentShape(Rectangle())
            .gesture(SpatialTapGesture().onEnded { t in
                let s = first + Int(t.location.x / c.barsW * CGFloat(n))
                guard slots.indices.contains(s), slots[s].uses > 0 else { return }
                home.minute = picked == s ? nil : PickedSlot(row: r.id, slot: s)
            })
            EventMarks(marks: marks, slots: n, focus: focus, after: w.map { $0.upperBound - first }).allowsHitTesting(false)
        }
        .frame(width: c.barsW, height: rowH)
        .overlay(alignment: .bottomLeading) {
            if let s = picked, s >= first {
                Color.clear.frame(width: 2, height: 2)
                    .padding(.leading, c.barsW * (CGFloat(s - first) + 0.5) / CGFloat(n) - 1).padding(.bottom, 6)
                    .popover(isPresented: Binding(get: { home.minute != nil }, set: { if !$0 { home.minute = nil } }), arrowEdge: .bottom) { minute(r, s) }
            }
        }
        .accessibilityHidden(true) // the row speaks for them
    }

    private func minute(_ r: HomeRow, _ slot: Int) -> some View {
        let these = Lanes.entries(r.entries, lane: r.id, slot: slot, span: .hour, now: now)
        return MinutePopover(title: "\(Lanes.clock(Lanes.time(of: slot, span: .hour, now: now))) · \(Fmt.count(these.filter { $0.event == "access" }.count, "use"))", entries: these, hour: r.entries,
                             openKey: { k in home.minute = nil; nav.open(.key(k)) }, session: r.isYou ? nil : r.lane.session)
    }

    /// In a narrow window the lines go; each row names what it reached instead.
    private func chips(_ p: Placed) -> some View {
        let top = p.reach.sorted { ($0.value.uses, $1.key) > ($1.value.uses, $0.key) }
        return HStack(spacing: 4) {
            if let (k, v) = top.first {
                Text(k).font(.mono(size: 11)).foregroundStyle(v.uses == 0 ? Palette.red : Palette.soft).lineLimit(1).truncationMode(.middle)
                if top.count > 1 { Text("+\(top.count - 1)").font(.ui(size: 11)).foregroundStyle(Palette.faint).fixedSize() }
            }
        }
        .help(top.map { "\($0.key) \($0.value.uses)" }.joined(separator: "\n"))
    }

    // MARK: A row, open

    private func opened(_ p: Placed) -> some View {
        let r = p.row
        return VStack(alignment: .leading, spacing: 0) {
            ForEach(p.commands) { q in
                HStack(spacing: 14) {
                    Text(q.id).font(.mono(size: 12)).foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.middle).frame(maxWidth: 330, alignment: .leading).help(q.id)
                    Text(q.count).foregroundStyle(q.tone).monospacedDigit().fixedSize().frame(width: S(80), alignment: .leading)
                    Text(q.ago).foregroundStyle(Palette.faint).fixedSize()
                    Spacer(minLength: 0)
                }
                .font(.ui(size: 12.5)).frame(height: S(24))
            }
            HStack(spacing: 8) {
                Button(r.isYou ? "Open in History" : "Open conversation") { r.open() }.buttonStyle(HomeButton(strong: true))
                if !r.isYou, let s = r.lane.session {
                    Button(pause.sessions.contains(s) ? "Resume its keys" : "Pause its keys") { Task { await pause.toggle(s) } }.buttonStyle(HomeButton()).disabled(pause.working || pause.all != nil)
                        .help(pause.all != nil ? "All agents are paused" : pause.sessions.contains(s) ? "It gets keys again" : "It gets no key until you resume it. Terminals keep working")
                }
                Text(why(r)).font(.ui(size: 12.5)).foregroundStyle(Palette.amber).lineLimit(2).padding(.leading, 6)
            }
            .padding(.top, 8)
        }
    }

    /// One reason, if it is unusual.
    private func why(_ r: HomeRow) -> String {
        guard let h = r.hot, r.lane.session.map({ !pause.sessions.contains($0) }) ?? true else { return "" }
        return Lanes.loop(r.entries) ?? "\(h.uses) uses of \(h.key), usually \(Usual.said(Usual.shared.usual(h.key, at: now) ?? 0)) in this hour."
    }

    /// Its last three commands: how often, and when last.
    private func commands(_ r: HomeRow, since: Date) -> [Command] {
        var order: [String] = [], by: [String: [AuditEntry]] = [:]
        for e in r.entries where e.time >= since { // newest first
            let c = MinutePopover.command(e)
            if by[c] == nil { order.append(c) }
            by[c, default: []].append(e)
        }
        return order.prefix(3).map { c in
            let all = by[c]!, no = all.filter { $0.event == "denied" }, asks = all.contains { $0.event == "request" }
            let word = no.contains { ($0.result ?? "").hasPrefix("guard: ") } ? "stopped" : "refused"
            let count = asks ? "asking" : no.isEmpty ? "\(all.count)×" : no.count == 1 ? word : "\(word) \(no.count)×"
            return Command(id: c, count: count, ago: Self.ago(all[0].time, now), tone: asks ? Palette.amber : no.isEmpty ? Palette.soft : Palette.red)
        }
    }

    private func toggle(_ r: HomeRow) {
        home.row = home.row == r.id ? nil : r.id
        home.key = nil
        home.minute = nil
    }

    /// "now", "9 min ago".
    static func ago(_ d: Date, _ now: Date) -> String {
        let m = Int(now.timeIntervalSince(d) / 60)
        return m < 1 ? "now" : "\(m) min ago"
    }

    // MARK: Keys

    private func keyBox(_ k: KeyBox, _ c: Columns) -> some View {
        let (state, tone) = says(k), on = home.key == k.id
        let dim = (home.key != nil && !on) || (home.row != nil && !k.lit)
        let shape = RoundedRectangle(cornerRadius: 10, style: .continuous)
        return Button { home.key = on ? nil : k.id; home.row = nil; home.minute = nil } label: {
            VStack(alignment: .leading, spacing: 2) {
                Text(k.id).font(.mono(size: 12, weight: .semibold)).foregroundStyle(Palette.ink).truncationMode(.middle)
                Text(state).font(.ui(size: 11.5)).foregroundStyle(tone == .bad ? Palette.red : tone == .warn ? Palette.amber : Palette.faint)
            }
            .lineLimit(1).padding(.horizontal, 12).frame(width: c.nodeW, height: Self.nodeH, alignment: .leading)
            .background(on ? Palette.mintBg : Palette.window, in: shape)
            .overlay(shape.strokeBorder(on ? Palette.mint : tone == .bad ? Palette.red.opacity(0.5) : tone == .warn ? Palette.amberEdge : Palette.separator))
            .contentShape(shape)
        }
        .buttonStyle(.plain).help(k.id).opacity(dim ? 0.4 : 1)
        .accessibilityLabel("\(k.id), \(state)").accessibilityHint("Shows which conversations used it").accessibilityAddTraits(on ? .isSelected : [])
    }

    private func says(_ k: KeyBox) -> (String, Node.Tone) {
        let uses = Fmt.count(k.uses, "use")
        if home.row != nil, k.lit, !k.asking { return ("\(k.mine) of \(uses)", .plain) }
        if window != nil { return (uses, .plain) }
        if k.asking { return ("asked for now", .warn) }
        guard let t = store.tokens.first(where: { $0.name == k.id }) else { return ("\(uses) · not in ocluso", .plain) }
        if t.rank == 0 { return (t.isInvalid ? "refused · replace it" : "expired · replace it", .bad) }
        if k.uses == 0 { return ("refused \(Fmt.count(k.stopped, "time"))", .bad) }
        if let x = k.times { return ("\(uses) · \(Int(x.rounded()))× usual", .warn) }
        if t.needsAttention { return ("\(uses) · " + (t.ends.map { t.endIsReminder ? "replace it" : "ends \(NeedRow.when($0).replacingOccurrences(of: "on ", with: ""))" } ?? "needs a look"), .warn) }
        return (uses + (t.last_check?.status == "valid" ? " · works" : ""), .plain)
    }

    // MARK: Time

    private func axis(_ c: Columns) -> some View {
        HStack(spacing: 0) {
            ForEach(c.barsW < S(240) ? [0, 3] : [0, 1, 2, 3], id: \.self) { i in
                Text(i == 3 ? "now" : Lanes.clock(now.addingTimeInterval(-Double(span) * 60 * Double(3 - i) / 3))).foregroundStyle(i == 3 ? Palette.ink : Palette.dim)
                if i < 3 { Spacer(minLength: 2) }
            }
        }
        .font(.mono(size: 11)).frame(width: c.barsW).offset(x: c.bars, y: 18).accessibilityHidden(true)
    }

    @ViewBuilder private var corner: some View {
        HStack(spacing: 14) {
            if let k = home.key { MapLink(title: "Open this key") { nav.open(.key(k)) } }
            if !home.back {
                Button { home.back = true; home.at = nil; home.minute = nil } label: {
                    if Columns(width).wide { Label("Go back in time", systemImage: "clock") } else { Image(systemName: "clock") }
                }
                .buttonStyle(HomeButton()).help("Go back in time").accessibilityLabel("Go back in time")
            }
        }
    }

    private func shade(_ w: TimeWindow, _ c: Columns, height: CGFloat) -> some View {
        let step = c.barsW / CGFloat(span)
        let x0 = c.bars + CGFloat(max(w.slots.lowerBound, firstSlot) - firstSlot) * step, x1 = c.bars + CGFloat(w.at + 1 - firstSlot) * step
        return ZStack(alignment: .topLeading) {
            Rectangle().fill(Palette.blue.opacity(0.08)).frame(width: max(x1 - x0, 0), height: height - 44).offset(x: x0, y: 36)
            Rectangle().fill(Palette.blue).frame(width: 1.5, height: height - 44).offset(x: x1 - 0.75, y: 36)
        }
        .allowsHitTesting(false).accessibilityHidden(true)
    }

    /// Drag to any minute, jump between events, back to now; one sentence says what happened then.
    private func timeBar(_ c: Columns, _ rows: [Placed]) -> some View {
        let first = firstSlot, at = home.at.map { max($0, first) }
        let events = Array(Set(rows.flatMap { $0.row.lane.marks.filter { $0.kind != .asking }.map(\.slot) })).filter { $0 >= first }.sorted()
        let lanes = rows.map { p in var l = p.row.lane; l.title = p.row.title; return l }
        let note = window?.sentence(rows.flatMap(\.row.entries).sorted { $0.time > $1.time }, lanes: lanes, now: now, newHosts: hosts) ?? "Showing now"
        let slider = Slider(value: Binding(get: { Double(at ?? 59) }, set: { v in home.at = Int(v.rounded()) >= 59 ? nil : Int(v.rounded()) }), in: Double(first)...59)
            .tint(Palette.blue).controlSize(.small).accessibilityLabel("The minute to look at")
            .accessibilityValue(at.map { Lanes.clock(Lanes.time(of: $0, span: .hour, now: now)) } ?? "now")
        let buttons = HStack(spacing: 6) {
            Button("‹ Event") { home.at = events.last { $0 < (at ?? 59) } ?? first }.disabled(!events.contains { $0 < (at ?? 59) }).help("The event before")
            Button("Event ›") { home.at = events.first { $0 > (at ?? 59) }.flatMap { $0 >= 59 ? nil : $0 } }.disabled(at == nil).help("The event after")
            Button("Back to now") { home.back = false; home.at = nil }.buttonStyle(BlueButton())
        }
        .buttonStyle(HomeButton()).fixedSize()
        return VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 0) {
                Text("Drag to any minute").font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).padding(.leading, 24).frame(width: c.bars, alignment: .leading)
                slider.frame(width: c.barsW)
                Spacer(minLength: 10)
                if c.wide { buttons.padding(.trailing, 16) }
            }
            HStack {
                Text(note).font(.ui(size: 12.5)).foregroundStyle(at == nil ? Palette.faint : Palette.blue).lineLimit(c.wide ? 1 : 2).padding(.leading, 24)
                    .frame(maxWidth: c.wide ? c.bars + c.barsW : .infinity, alignment: c.wide ? .trailing : .leading).help(note)
                if !c.wide { Spacer(minLength: 10); buttons.padding(.trailing, 16) }
            }
        }
        .padding(.vertical, 10)
    }
}
