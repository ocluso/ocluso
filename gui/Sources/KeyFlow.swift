import SwiftUI

// One key's picture (APP_DESIGN.md §6, canvas "ComboKey" and "ComboAlert"): the conversations that used it on
// the left, the key in the middle, the places it went on the right.

/// A place a key went: a host, how often, and whether it was the first time.
struct KeyHost: Identifiable, Hashable {
    var id: String { host }
    let host: String
    var uses: Int
    var new = false
    var alert: String? // the alert to open for it
}

enum KeyFacts {
    /// Uses of `key` in the span, as conversation lanes keyed by the key itself.
    static func lanes(_ key: String, entries: [AuditEntry], span: LaneSpan, now: Date, newHosts: Set<String>) -> [LaneData] {
        Lanes.conversations(entries.filter { ($0.tokens ?? []).contains(key) }, span: span, now: now, newHosts: newHosts)
    }

    /// Where its commands connected, most used first; new places first of all.
    static func hosts(_ key: String, entries: [AuditEntry], since: Date, alerts: [AlertsResponse.Item]) -> [KeyHost] {
        var out: [String: KeyHost] = [:]
        for e in entries where e.time >= since && e.event == "access" && (e.tokens ?? []).contains(key) {
            for h in e.hosts ?? [] { out[h, default: KeyHost(host: h, uses: 0)].uses += 1 }
        }
        for a in alerts where a.kind == "host" && (a.tokens ?? []).contains(key) {
            guard let h = a.host else { continue }
            var k = out[h] ?? KeyHost(host: h, uses: 0)
            k.new = true
            k.alert = a.id
            out[h] = k
        }
        return out.values.sorted { ($0.new ? 0 : 1, -$0.uses, $0.host) < ($1.new ? 0 : 1, -$1.uses, $1.host) }
    }
}

/// Lanes → the key → hosts. Lines from each lane into the key are as thick as its use; lines out of the key go to
/// each place, a new one dashed blue. Under 900 points the right side becomes chips below the lanes.
struct KeyFlow: View {
    let key: String
    let lanes: [LaneData]
    private let hosts: [KeyHost]
    var title: String
    /// A lane that stays lit while the others dim, such as the conversation that went somewhere new.
    var lit: String?
    var keyLine: String
    var keyTone: Color = Palette.mint
    var now = Date()
    var openKey: (() -> Void)?
    var openHost: ((KeyHost) -> Void)?
    @State private var focusLane: String?

    /// At most 8 places are drawn; the rest are counted in one more node.
    init(key: String, lanes: [LaneData], hosts: [KeyHost], title: String, lit: String? = nil, keyLine: String, keyTone: Color = Palette.mint,
         now: Date = Date(), openKey: (() -> Void)? = nil, openHost: ((KeyHost) -> Void)? = nil) {
        (self.key, self.lanes, self.title, self.lit, self.keyLine, self.keyTone, self.now, self.openKey, self.openHost) = (key, lanes, title, lit, keyLine, keyTone, now, openKey, openHost)
        if hosts.count > 8 {
            // The busiest places, and up to three new ones, so a burst of new places doesn't hide where it usually goes.
            let news = hosts.filter(\.new), used = hosts.filter { !$0.new }.sorted { $0.uses > $1.uses }
            var pick = Array(news.prefix(3)) + Array(used.prefix(7 - min(3, news.count)))
            if pick.count < 7 { pick += news.dropFirst(3).prefix(7 - pick.count) }
            let chosen = Set(pick.map(\.host))
            let rest = hosts.filter { !chosen.contains($0.host) }
            self.hosts = pick.sorted { ($0.uses, $1.host) > ($1.uses, $0.host) } + [KeyHost(host: "+ \(rest.count) more places", uses: rest.reduce(0) { $0 + $1.uses })]
        } else {
            self.hosts = hosts
        }
    }

    private var rowH: CGFloat { S(55) } // three lines of text, at any text size
    private let label: CGFloat = 196, gap: CGFloat = 10, top: CGFloat = 28
    private let box = CGSize(width: 200, height: 96), hostW: CGFloat = 210
    /// From here the places it went are drawn; under it, chips below the picture say them.
    static let wideFrom: CGFloat = 860

    var body: some View {
        GeometryReader { g in
            let wide = g.size.width >= Self.wideFrom
            // The lines give way first, so the last column never runs past the box.
            let lines = min(110, max(40, (g.size.width - label - 160 - box.width - hostW) / 2))
            let track = max(160, g.size.width - label - (wide ? lines * 2 + box.width + hostW : 0))
            ZStack(alignment: .topLeading) {
                header(track: track, lines: lines, wide: wide)
                if wide {
                    let boxX = label + track + lines
                    FlowLines(links: inLinks, focusLane: active).frame(width: lines, height: height).offset(x: label + track).allowsHitTesting(false)
                    FlowLines(links: outLinks, labelFrom: 2).frame(width: lines, height: height).offset(x: boxX + box.width).allowsHitTesting(false)
                    keyBox.offset(x: boxX, y: keyY - box.height / 2)
                    ForEach(Array(hosts.enumerated()), id: \.element.id) { i, h in
                        Node(name: h.host, state: h.new ? "new place" + (h.uses > 0 ? " · \(Fmt.count(h.uses, "use"))" : "") : Fmt.count(h.uses, "use"),
                             tone: h.new ? .new : .plain) { openHost?(h) }
                            .frame(width: hostW).offset(x: boxX + box.width + lines, y: hostY(i))
                    }
                }
                ForEach(Array(lanes.enumerated()), id: \.element.id) { i, l in
                    HStack(spacing: 0) {
                        Button { focusLane = focusLane == l.id ? nil : l.id } label: { small(l) }.buttonStyle(.plain).modifier(SpeaksLane()).environment(\.mapLane, l).frame(width: label, alignment: .leading)
                        LaneTrack(lane: l, focus: nil, now: now).accessibilityHidden(true).frame(width: track, height: rowH, alignment: .bottom)
                    }
                    .opacity(active.map { $0 == l.id ? 1 : 0.35 } ?? 1)
                    .offset(y: laneY(i))
                }
            }
            .frame(width: g.size.width, height: height + 8, alignment: .topLeading)
        }
        .frame(height: height + 8)
    }

    private var active: String? { focusLane ?? lit }

    // MARK: Layout

    private func laneY(_ i: Int) -> CGFloat { top + CGFloat(i) * (rowH + gap) }
    private var lanesBottom: CGFloat { laneY(max(lanes.count, 1)) - gap }
    private var hostsHeight: CGFloat { CGFloat(hosts.count) * (Node.size.height + 12) - 12 }
    private var height: CGFloat { max(lanesBottom, top + box.height, top + hostsHeight) }
    private var keyY: CGFloat { top + (height - top) / 2 }
    private func hostY(_ i: Int) -> CGFloat { keyY - hostsHeight / 2 + CGFloat(i) * (Node.size.height + 12) }

    private var inLinks: [FlowLink] {
        lanes.enumerated().compactMap { i, l in
            guard let r = l.reach[key] else { return nil }
            return FlowLink(id: l.id, lane: l.id, fromY: laneY(i) + rowH - 14, toY: keyY, key: key, count: r.uses + (r.uses == 0 ? r.stopped : 0),
                            style: FlowLink.style(r, hot: l.id == lit && r.newPlace == 0 && r.uses > UseBars.busy))
        }
    }
    private var outLinks: [FlowLink] {
        hosts.enumerated().map { i, h in
            FlowLink(id: h.host, fromY: keyY, toY: hostY(i) + Node.size.height / 2, key: h.host, count: h.uses, style: h.new ? .newPlace : .used)
        }
    }

    // MARK: Parts

    private func header(track: CGFloat, lines: CGFloat, wide: Bool) -> some View {
        HStack(spacing: 0) {
            Text(title.uppercased()).font(.ui(size: 10, weight: .medium)).tracking(0.8).foregroundStyle(Palette.dim).frame(width: label, alignment: .leading)
            HStack(spacing: 0) {
                let all = axisLabels(lanes.first?.span ?? .day, now: now)
                let axis = track < 220 ? [all.first, all.last].compactMap { $0 } : all
                ForEach(Array(axis.enumerated()), id: \.offset) { i, t in
                    Text(t).foregroundStyle(i == axis.count - 1 ? Palette.ink : Palette.dim)
                    if i < axis.count - 1 { Spacer(minLength: 4) }
                }
            }
            .font(.ui(size: 10)).monospacedDigit().frame(width: track)
            if wide {
                Color.clear.frame(width: lines * 2 + box.width)
                Text("WENT TO").font(.ui(size: 10, weight: .medium)).tracking(0.8).foregroundStyle(Palette.dim)
            }
        }
        .frame(height: 16)
        .accessibilityHidden(true)
    }

    private func small(_ l: LaneData) -> some View {
        VStack(alignment: .leading, spacing: 1) {
            Text(l.title).font(.ui(size: 11.5, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(1)
            Text(l.folder).font(.mono(size: 10)).foregroundStyle(Palette.faint).lineLimit(1).truncationMode(.middle)
            Text(note(l)).font(.ui(size: 10, weight: .semibold)).foregroundStyle(l.id == lit ? Palette.blue : Palette.faint).lineLimit(1)
        }
        .padding(.horizontal, 10).padding(.vertical, 6)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Palette.window.opacity(0.5), in: RoundedRectangle(cornerRadius: 9, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 9, style: .continuous).strokeBorder(l.id == lit ? Palette.blue : focusLane == l.id ? Palette.mint : Palette.separator))
        .padding(.trailing, 12)
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
        .accessibilityLabel(LaneLabel.spoken(l, note: nil))
    }

    private func note(_ l: LaneData) -> String {
        if l.id == lit, l.marks.contains(where: { $0.kind == .newPlace }) { return "went somewhere new" }
        let r = l.reach[key] ?? Reach()
        return r.stopped > 0 && r.uses == 0 ? "stopped \(Fmt.count(r.stopped, "time"))" : Fmt.count(r.uses, "use")
    }

    private var keyBox: some View {
        Button { openKey?() } label: {
            VStack(alignment: .leading, spacing: 4) {
                Text(key).font(.mono(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(2).truncationMode(.middle)
                Text(keyLine).font(.ui(size: 11.5)).foregroundStyle(Palette.soft).lineLimit(2)
            }
            .padding(16)
            .frame(width: box.width, height: box.height, alignment: .leading)
            .background(keyTone.opacity(0.1), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(keyTone))
        }
        .buttonStyle(.plain).allowsHitTesting(openKey != nil)
    }
}

/// "Went to: api.github.com · 41 uses" chips, for Simple and narrow windows.
struct HostChips: View {
    let hosts: [KeyHost]
    var open: ((KeyHost) -> Void)?
    var body: some View {
        if !hosts.isEmpty {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text("Went to:").font(.ui(size: 11.5)).foregroundStyle(Palette.soft)
                FlowRow(spacing: 6) {
                    ForEach(hosts) { h in
                        Button { open?(h) } label: { CardChip(text: "\(h.host) · " + (h.new ? "new" : "\(h.uses)"), look: h.new ? .ask : .plain) }
                            .buttonStyle(.plain).allowsHitTesting(open != nil && h.new) // not .disabled: that greys a place that is only not clickable
                    }
                }
            }
        }
    }
}

// MARK: - The key page's top

/// The key page in the A + C look: name, facts as chips, the main actions; then its picture (Detailed) or its
/// conversations as cards (Simple). The page's details follow underneath.
struct KeyTop: View {
    let token: Token
    /// The latest conversations; the rest behind "N more", so what the key may do stays in reach.
    private static let shown = 8
    @State private var allLanes = false
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @ObservedObject private var alerts = AlertWatch.shared
    @ObservedObject private var usual = Usual.shared
    @ObservedObject private var sealed = SealedState.shared
    @ObservedObject private var names = SessionNames.shared
    @AppStorage(ViewMode.key) private var mode = ViewMode.standard

    var body: some View {
        TimelineView(.periodic(from: .now, by: 60)) { t in content(now: t.date) }
            .task { await usual.refresh() }
    }

    @ViewBuilder private func content(now: Date) -> some View {
        let t = token
        let lanes = titled(KeyFacts.lanes(t.name, entries: store.activity, span: .day, now: now, newHosts: HomeMap.newHosts(alerts.items)))
        let hosts = KeyFacts.hosts(t.name, entries: store.activity, since: now.addingTimeInterval(-86400), alerts: alerts.items)
        let total = lanes.reduce(0) { $0 + ($1.reach[t.name]?.uses ?? 0) }
        VStack(alignment: .leading, spacing: 16) {
            header(t, now: now)
            if mode == .simple || lanes.isEmpty {
                // Words first: what is unusual and its one action, then one picture of who used it and where it went.
                KeyHotBar(token: t, now: now)
                if let day = Lanes.keys(store.activity, span: .day, now: now)[t.name], !day.reach.isEmpty {
                    let width = min(nav.width, S(1120)) - 56 - 36
                    KeyLine(key: t.name, day: day, hour: Lanes.keys(store.activity, span: .hour, now: now)[t.name], hosts: hosts,
                            times: usual.farAbove(t.name, uses: store.usesThisHour(t.name, now: now), at: now), width: width,
                            waiting: Pulse.waiting(t.name, store), openHost: { if let a = $0.alert { nav.open(.alert(a)) } })
                        .padding(18).frame(maxWidth: .infinity, alignment: .leading)
                        .background(Palette.box, in: HomeTiles.shape).overlay(HomeTiles.shape.strokeBorder(Palette.separator))
                        .accessibilityElement(children: .contain).accessibilityLabel(sentence(lanes, hosts: hosts, total: total))
                } else {
                    Text(sentence(lanes, hosts: hosts, total: total)).font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
                }
                if !lanes.isEmpty { BackToDetailed() }
            } else {
                KeyHotBar(token: t, now: now)
                MapBox {
                    KeyFlow(key: t.name, lanes: allLanes ? lanes : Array(lanes.prefix(Self.shown)), hosts: hosts, title: "Conversations · 24 h", keyLine: "\(Fmt.count(total, "use")) today" + stops(lanes),
                            now: now, openHost: { if let a = $0.alert { nav.open(.alert(a)) } })
                } foot: {
                    LegendItem(look: .used, text: "used · number = uses")
                    LegendItem(look: .refused, text: "stopped or refused")
                    LegendItem(look: .newPlace, text: "new place")
                    Spacer(minLength: 8)
                    if lanes.count > Self.shown { MapLink(title: allLanes ? "Show fewer" : "\(lanes.count - Self.shown) more") { allLanes.toggle() } }
                }
                if narrow { HostChips(hosts: hosts) { if let a = $0.alert { nav.open(.alert(a)) } } }
                BackToDetailed()
            }
        }
    }

    /// The page and the box take up to 112 points of the window.
    private var narrow: Bool { nav.width < KeyFlow.wideFrom + 112 }

    private func titled(_ lanes: [LaneData]) -> [LaneData] {
        lanes.map { l in
            var l = l
            if let s = l.session, let n = names.name(s) { l.title = "\(Agents.label(l.actor)) · \(Outside.name(n, max: 40))" }
            return l
        }
    }

    private func stops(_ lanes: [LaneData]) -> String {
        let n = lanes.reduce(0) { $0 + ($1.reach[token.name]?.stopped ?? 0) }
        return n == 0 ? "" : " · \(n) stopped"
    }

    private func header(_ t: Token, now: Date) -> some View {
        let main = nav.mainAction(t)
        return HStack(alignment: .top, spacing: 16) {
            VStack(alignment: .leading, spacing: 10) {
                Text(t.name).font(.mono(size: 24, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(2).truncationMode(.middle)
                    .textSelection(.enabled).accessibilityAddTraits(.isHeader)
                FlowRow(spacing: 8) { ForEach(facts(t, now: now), id: \.0) { FactChip(text: $0.0, tone: $0.1) } }
            }
            Spacer(minLength: 8)
            HStack(spacing: 8) {
                Menu { MenuItems(entries: nav.actions(t)) } label: { Image(systemName: "ellipsis").font(.ui(size: 13, weight: .bold)) }
                    .menuStyle(.borderlessButton).menuIndicator(.hidden).frame(width: 30, height: 30).help("More actions (⇧⌘A)").accessibilityLabel("More actions")
                if t.canReplace, main.title != "Replace" {
                    Button("Replace\u{2026}") { store.show(.key(t.name), sheet: .rotate(t)) }.buttonStyle(PillButton()).controlSize(.large)
                }
                if main.title != "Open" { // it is open
                    Button(main.title == "Replace" ? "Replace\u{2026}" : main.title) { main.run() }.buttonStyle(MintButton()).disabled(!main.enabled || store.loadState == .cliMissing)
                }
            }
        }
    }

    /// "GitHub · fine-grained", "Touch ID every time", "Never ends", "6× usual this hour".
    private func facts(_ t: Token, now: Date) -> [(String, FactChip.Tone)] {
        var out: [(String, FactChip.Tone)] = []
        let s = KeyWords.status(t)
        out.append((s.word, t.rank == 0 ? .bad : .plain))
        // What needs you about it, in the words Keys and Home use: "Ends on Friday".
        if t.needsAttention, t.rank != 0, !t.isInvalid { let w = NeedRow.says(t); out.append((w.prefix(1).uppercased() + w.dropFirst(), .warn)) }
        if let p = KeyWords.providerName(t) { out.append((p, .plain)) }
        out.append(("in " + t.storeLabel, .plain))
        if t.asksTouchID { out.append((Sensor.has ? "Touch ID every time" : "Mac password every time", .plain)) }
        let raw = sealed.raw(t.name)
        if !raw.isEmpty { out.append(("Weaker for \(AgentPage.names(raw, max: 2))", .warn)) } // they get the key itself
        if t.agent_denied == true { out.append(((t.agents_allowed ?? []).isEmpty ? "No agents" : "Only " + (t.agents_allowed ?? []).map(Agents.label).joined(separator: ", "), .plain)) }
        if t.ends == nil, t.hasValue { out.append(("Never ends", .plain)) } else if let e = t.ends, !t.needsAttention { out.append(("Ends \(Fmt.short(e))", .plain)) }
        if let x = usual.farAbove(t.name, uses: store.usesThisHour(t.name, now: now), at: now) { out.append(("\(Int(x.rounded()))× usual this hour", .warn)) }
        return out
    }

    private func sentence(_ lanes: [LaneData], hosts: [KeyHost], total: Int) -> String {
        guard total > 0 || !lanes.isEmpty else {
            if let d = usual.lastUse[token.name] { return "Not used today. Last used \(Fmt.ago(d))." }
            return usual.loaded ? "Not used in the last 30 days." : "Not used today."
        }
        var s = "Used \(Fmt.count(total, "time")) today by \(Fmt.count(lanes.count, "conversation"))."
        if !hosts.isEmpty {
            let new = hosts.filter(\.new).count
            s += " It went to \(Fmt.count(hosts.count, "place"))" + (new == 0 ? "." : new == 1 ? ", one of them new." : ", \(new) of them new.")
        }
        return s
    }
}

/// A fact about a key, as a bordered capsule.
struct FactChip: View {
    enum Tone { case plain, warn, bad, blue }
    let text: String
    var tone: Tone = .plain
    var body: some View {
        Text(text).font(.ui(size: 11.5)).lineLimit(1).foregroundStyle(colour)
            .padding(.horizontal, 10).padding(.vertical, 4)
            .overlay(Capsule(style: .circular).strokeBorder(edge)) // the default capsule leaves a short straight line at each end
            .fixedSize()
    }
    private var colour: Color { switch tone { case .plain: Palette.soft; case .warn: Palette.amber; case .bad: Palette.red; case .blue: Palette.blue } }
    private var edge: Color { switch tone { case .plain: Palette.separator; case .warn: Palette.amberEdge; case .bad: Palette.red.opacity(0.5); case .blue: Palette.blue.opacity(0.6) } }
}

// MARK: - New place

/// One new-place alert (canvas "ComboAlert"): what went where, the conversation that did it lit among the others,
/// and the answers. Opened from Home, the key page and notifications; Escape goes back.
struct PlacePage: View {
    let id: String
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @ObservedObject private var watch = AlertWatch.shared
    @ObservedObject private var names = SessionNames.shared
    @AppStorage(ViewMode.key) private var mode = ViewMode.standard

    var body: some View {
        if let a = watch.items.first(where: { $0.id == id }), a.isDecoy {
            DecoyHitPage(alert: a) // canvas "Moment · decoy hit"
        } else if let a = watch.items.first(where: { $0.id == id }) {
            TimelineView(.periodic(from: .now, by: 60)) { t in page(a, now: t.date) }
        } else {
            Blank(title: "Answered", text: "This alert has been answered or has gone.") { Button("Back") { nav.close() }.buttonStyle(MainButton(strong: false)) }
        }
    }

    @ViewBuilder private func page(_ a: AlertsResponse.Item, now: Date) -> some View {
        let key = (a.tokens ?? []).first ?? ""
        let group = a.group.map { g in watch.items.filter { $0.group == g } } ?? [a]
        let span: LaneSpan = now.timeIntervalSince(a.at) < 3600 ? .hour : .day
        let lanes = KeyFacts.lanes(key, entries: store.activity, span: span, now: now, newHosts: HomeMap.newHosts(watch.items)).map { l -> LaneData in
            var l = l
            if let s = l.session, let n = names.name(s) { l.title = "\(Agents.label(l.actor)) · \(Outside.name(n, max: 40))" }
            return l
        }
        let lit = lanes.first { l in (a.session != nil && l.session == a.session) || l.marks.contains { $0.kind == .newPlace } }?.id
        let hosts = KeyFacts.hosts(key, entries: store.activity, since: now.addingTimeInterval(-span.length), alerts: watch.items)
        Scroll {
            VStack(alignment: .leading, spacing: 16) {
                VStack(alignment: .leading, spacing: 6) {
                    Text((a.kind == "host" ? "New place · " : "First use · ") + a.at.formatted(date: .omitted, time: .shortened)).font(.ui(size: 11.5)).foregroundStyle(Palette.blue)
                    MapHeadline(text: a.kind != "host" ? "\(a.name) used \(a.keys) for the first time." : group.count > 1 ? "A key went to \(group.count) new places." : "A key went somewhere new.", warn: nil)
                    if let p = a.place { Text(p.says).font(.ui(size: 17, weight: .semibold)).foregroundStyle(p.odd ? Palette.amber : Palette.faint) }
                }
                question(a, group: group)
                if mode == .detailed, !lanes.isEmpty, !key.isEmpty {
                    MapBox {
                        KeyFlow(key: key, lanes: lanes, hosts: hosts, title: "\(key) · \(span == .hour ? "this hour" : "24 h")", lit: lit,
                                keyLine: "Open the key →", keyTone: Palette.blue, now: now, openKey: { nav.open(.key(key)) })
                    } foot: {
                        LegendItem(look: .newPlace, text: "new place")
                        LegendItem(look: .stopped, text: "stopped or refused")
                        Spacer(minLength: 8)
                        if store.tokens.contains(where: { $0.name == key }) { MapLink(title: "Open \(key)") { nav.open(.key(key)) } }
                    }
                } else {
                    HostChips(hosts: hosts)
                }
            }
            .page()
        }
    }

    /// Who, what and where, with the answers: the same ones as before (That's fine, Not me, Ask Claude, Trace).
    private func question(_ a: AlertsResponse.Item, group: [AlertsResponse.Item]) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            (Text(a.name).fontWeight(.semibold) + Text(a.folder.map { " in \(Outside.name($0, max: 60))" } ?? ""))
                .font(.ui(size: 13)).foregroundStyle(Palette.soft)
            if group.count > 1 {
                AlertGroupDetail(items: group).padding(.leading, -40).padding(.trailing, -14)
            } else {
                Text(a.reached).font(.ui(size: 17, weight: .semibold)).foregroundStyle(Palette.ink).fixedSize(horizontal: false, vertical: true)
                AlertDetail(item: a).padding(.leading, -40).padding(.trailing, -14)
            }
        }
        .padding(18)
        .frame(maxWidth: 860, alignment: .leading)
        .background(Palette.blue.opacity(0.08), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).strokeBorder(Palette.blue.opacity(0.5)))
    }
}
