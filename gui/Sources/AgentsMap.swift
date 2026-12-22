import SwiftUI

extension Lanes {
    /// One lane per agent over the span (you in a terminal left out), flowing into the keys it used.
    static func agents(_ entries: [AuditEntry], span: LaneSpan, now: Date, newHosts: Set<String> = []) -> [String: LaneData] {
        let start = now.addingTimeInterval(-span.length)
        var lanes: [String: LaneData] = [:]
        for e in entries where e.time >= start && e.time < now && onLane(e) && e.actor != "human" {
            let id = e.client?.lowercased() ?? e.actor
            let slot = min(span.slots - 1, max(0, Int(e.time.timeIntervalSince(start) / span.slotLength)))
            var lane = lanes[id] ?? LaneData(id: id, title: Agents.label(id), folder: "", actor: id, span: span,
                                             slots: Array(repeating: UseSlot(), count: span.slots), marks: [], reach: [:])
            for k in e.tokens ?? [] { lane.add(e, kind: mark(e, newHosts), slot: slot, to: k) }
            lanes[id] = lane
        }
        return lanes
    }
}

/// Agents (APP_DESIGN.md §6, canvas "Agents"): what needs you in their set-up, then one lane per agent over
/// 24 hours flowing into the keys it used; an agent's count opens its conversations as thin lanes.
struct AgentsMap: View {
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @ObservedObject private var alerts = AlertWatch.shared
    @ObservedObject private var names = SessionNames.shared
    @AppStorage(ViewMode.key) private var mode = ViewMode.standard
    @State private var focus: String?
    @State private var focusLane: String?
    @State private var open: Set<String> = []
    @State private var adding = false

    var body: some View {
        TimelineView(.periodic(from: .now, by: 60)) { t in page(now: t.date) }
    }

    /// An agent on the page: its set-up, if ocluso knows the tool, and its lane id in the log.
    private struct Agent: Identifiable {
        var id: String // the actor in the log
        var name: String
        var tool: IntegrationsResponse.Tool?
    }

    /// Installed agents ocluso knows, then any other that used a key today.
    private func agents(_ lanes: [String: LaneData]) -> [Agent] {
        var out = store.tools.filter { $0.id != "shell" && $0.status != "not_installed" }.map { Agent(id: Agents.actor(tool: $0.id), name: $0.name, tool: $0) }
        let known = Set(out.map(\.id))
        out += lanes.keys.filter { !known.contains($0) }.sorted().map { Agent(id: $0, name: Agents.label($0)) }
        return out.sorted { a, b in
            let (x, y) = (lanes[a.id]?.total ?? 0, lanes[b.id]?.total ?? 0)
            return x != y ? x > y : a.name.localizedStandardCompare(b.name) == .orderedAscending
        }
    }

    @ViewBuilder private func page(now: Date) -> some View {
        let hosts = HomeMap.newHosts(alerts.items)
        let lanes = Lanes.agents(store.activity, span: .day, now: now, newHosts: hosts)
        let talks = Lanes.conversations(store.activity, span: .day, now: now, newHosts: hosts).filter { $0.actor != "human" }
        let list = agents(lanes)
        let cards = needs
        Scroll {
            VStack(alignment: .leading, spacing: 16) {
                VStack(alignment: .leading, spacing: 6) {
                    MapHeadline(text: !cards.isEmpty ? "" : list.count == 1 ? "1 agent on this Mac." : "\(list.count) agents on this Mac.",
                                warn: cards.isEmpty ? nil : cards.count == 1 ? "1 thing needs you." : "\(cards.count) things need you.")
                    HStack(spacing: 16) {
                        MapLink(title: "MCP servers") { nav.go(.mcp) }
                        MapLink(title: "Connect") { store.show(sheet: .agents) }
                        MapLink(title: "One is missing") { adding = true }
                    }
                    if adding { AddAITool(open: $adding).padding(.top, 6) }
                }
                if !cards.isEmpty {
                    NeedGrid(count: cards.count) { all in ForEach(all ? Array(cards) : Array(cards.prefix(3))) { $0.view } }
                }
                LockdownSection()
                MonthlyReview()
                if mode == .simple {
                    CardGrid { ForEach(list) { card($0, lanes[$0.id], talks: talks, now: now) } }
                    StripLegend()
                    BackToDetailed()
                } else {
                    MapBox {
                        LaneMap(rows: rows(list, lanes: lanes, talks: talks, now: now), nodes: keys(lanes), axis: axisLabels(.day, now: now),
                                nodesTitle: "Keys they used", labelWidth: 272, now: now, focus: $focus, focusLane: $focusLane) { n in nav.open(.key(n.id)) }
                    } foot: {
                        LegendItem(look: .used, text: "used · number = uses")
                        LegendItem(look: .refused, text: "stopped or refused")
                        LegendItem(look: .newPlace, text: "new place")
                        Spacer(minLength: 8)
                    }
                }
            }
            .page()
        }
    }

    // MARK: Lanes

    private func state(_ a: Agent) -> (String, Node.Tone) {
        guard let t = a.tool else { return ("Not set up", .quiet) }
        switch t.status {
        case "connected": return t.guarded || t.parts == nil ? ("Connected", .good) : ("Connected, no guard", .warn)
        case "partial": return ("Partly connected", .warn)
        case "missing": return ("Not connected", .warn)
        default: return (t.status, .quiet)
        }
    }

    /// "1 running · 3 ended today": a conversation that used a key in the last 15 minutes counts as running.
    private func sessions(_ mine: [LaneData], now: Date) -> String {
        guard !mine.isEmpty else { return "No conversations today" }
        let running = mine.filter { l in
            let last = max(l.lastUse ?? -1, l.marks.map(\.slot).max() ?? -1)
            return last >= 0 && now.timeIntervalSince(Lanes.time(of: last, span: .day, now: now)) < 3600 + 900
        }.count
        let ended = mine.count - running
        return [running > 0 ? "\(running) active" : nil, ended > 0 ? "\(ended) earlier today" : nil].compactMap { $0 }.joined(separator: " · ")
    }

    private func rows(_ list: [Agent], lanes: [String: LaneData], talks: [LaneData], now: Date) -> [MapRow] {
        var out: [MapRow] = []
        for a in list {
            let lane = lanes[a.id] ?? LaneData(id: a.id, title: a.name, folder: "", actor: a.id, span: .day, slots: Array(repeating: UseSlot(), count: 24), marks: [], reach: [:])
            let mine = talks.filter { $0.actor == a.id }
            let (s, tone) = state(a)
            let expanded = open.contains(a.id)
            let label = BoxLabel(name: a.name, mono: false, state: s, tone: tone, detail: sessions(mine, now: now), focused: focusLane == a.id) {
                focus = nil
                focusLane = focusLane == a.id ? nil : a.id
            } trailing: {
                if !mine.isEmpty {
                    Button { if expanded { open.remove(a.id) } else { open.insert(a.id) } } label: {
                        Text("\(mine.count)").font(.ui(size: 11, weight: .semibold)).monospacedDigit().frame(minWidth: 14)
                    }
                    .buttonStyle(IconButton())
                    .help(expanded ? "Hide its conversations" : "Show its \(Fmt.count(mine.count, "conversation")) today")
                    .accessibilityLabel(expanded ? "Hide conversations" : "\(Fmt.count(mine.count, "conversation")) today")
                }
                if let t = a.tool {
                    Button { nav.open(.tool(t.id)) } label: { Image(systemName: "chevron.right").font(.system(size: 11, weight: .semibold)) }
                        .buttonStyle(IconButton()).help("Open \(a.name)").accessibilityLabel("Open \(a.name)")
                }
            }
            out.append(MapRow(lane: lane, height: 58, label: AnyView(label)))
            if expanded { out += mine.map { session($0, now: now) } }
        }
        return out
    }

    /// A conversation under its agent: its title and folder, when it last used a key, its uses. Read-only.
    private func session(_ l: LaneData, now: Date) -> MapRow {
        var lane = l
        lane.id = "session:" + l.id
        let title = l.session.flatMap { names.name($0) }.map { Outside.name($0, max: 40) } ?? Folder.name(l.folder)
        let last = l.lastUse.map { Lanes.time(of: $0, span: .day, now: now) }
        let f = DateFormatter()
        f.dateFormat = "HH:mm"
        let recent = last.map { now.timeIntervalSince($0) <= 3600 } ?? false // the hour slot that ends now
        let status = recent ? "active this hour" : last.map { "last use before \(f.string(from: $0.addingTimeInterval(3600)))" } ?? ""
        let label = HStack(spacing: 0) {
            Rectangle().fill(Palette.separator).frame(width: 2).padding(.trailing, 14)
            VStack(alignment: .leading, spacing: 1) {
                (Text(title).font(.ui(size: 11.5, weight: .semibold)) + Text(" · " + status).font(.ui(size: 10.5)).foregroundColor(recent ? Palette.green : Palette.dim))
                    .foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.middle)
                Text("\(l.folder) · \(Fmt.count(l.total, "use"))").font(.ui(size: 10.5)).foregroundStyle(Palette.faint).lineLimit(1).truncationMode(.middle)
            }
            Spacer(minLength: 0)
        }
        .padding(.leading, 12).padding(.trailing, 12)
        .contentShape(Rectangle())
        let open = Button { nav.open(.conversation(l.id)) } label: { label }.buttonStyle(.plain)
            .accessibilityElement(children: .combine).accessibilityHint("Opens this conversation")
        return MapRow(lane: lane, height: 36, sub: true, label: AnyView(open))
    }

    private func keys(_ lanes: [String: LaneData]) -> [MapNode] {
        var uses: [String: Reach] = [:]
        for l in lanes.values { for (k, r) in l.reach { uses[k, default: Reach()].uses += r.uses; uses[k, default: Reach()].stopped += r.stopped } }
        return uses.sorted { ($0.value.uses, $1.key) > ($1.value.uses, $0.key) }.map { k, r in
            guard let t = store.tokens.first(where: { $0.name == k }) else { return MapNode(id: k, name: k, state: "not in ocluso", tone: .quiet) }
            if t.needsAttention { return MapNode(id: k, name: k, state: KeyWords.short(t), tone: t.rank == 0 ? .bad : .warn, openTitle: "Open \(k)") }
            if r.uses == 0 { return MapNode(id: k, name: k, state: "refused \(Fmt.count(r.stopped, "time"))", tone: .bad, openTitle: "Open \(k)") }
            return MapNode(id: k, name: k, state: "\(Fmt.count(r.uses, "use")) by agents today", tone: .good, openTitle: "Open \(k)")
        }
    }

    private func card(_ a: Agent, _ lane: LaneData?, talks: [LaneData], now: Date) -> HealthCard {
        let l = lane ?? LaneData(id: a.id, title: a.name, folder: "", actor: a.id, span: .day, slots: Array(repeating: UseSlot(), count: 24), marks: [], reach: [:])
        let (s, tone) = state(a)
        var chips: [(String, CardChip.Look)] = l.reach.sorted { ($0.value.uses, $1.key) > ($1.value.uses, $0.key) }.map { k, r in
            r.uses == 0 && r.stopped > 0 ? ("\(k) · refused", .refused) : ("\(k) \(r.uses)", .plain)
        }
        if chips.isEmpty { chips = [("No keys used today", .quiet)] }
        return HealthCard(name: a.name, mono: false, state: s, tone: tone, who: sessions(talks.filter { $0.actor == a.id }, now: now),
                          total: l.total, lane: l, chips: chips, now: now) {
            focus = nil
            focusLane = a.id
            mode = .detailed
        }
    }

    // MARK: Needs

    private struct Card: Identifiable {
        let id: String
        let view: NeedCard
    }

    /// An agent not (fully) connected, a key in plain text in an MCP settings file, a set-up check that failed.
    private var needs: [Card] {
        var out: [Card] = []
        for t in store.tools where t.id != "shell" && (t.status == "partial" || t.status == "missing") {
            let action = nav.toolAction(t)
            let missing = (t.parts ?? []).filter { !$0.ok }.map(\.name)
            let detail = missing.isEmpty ? (t.note.map { Outside.name($0, max: 120) } ?? "") : "Missing: " + missing.joined(separator: ", ")
            out.append(Card(id: "tool-" + t.id, view: NeedCard(title: t.status == "missing" ? "\(t.name) isn\u{2019}t connected" : "\(t.name) is only partly connected",
                                                             detail: detail.isEmpty ? "Its guard or hooks are missing" : detail,
                                                             button: action?.title ?? "Show", act: { if let action { action.run() } else { nav.open(.tool(t.id)) } },
                                                             show: { nav.open(.tool(t.id)) })))
        }
        for s in store.integrations?.mcp_servers ?? [] where s.status == "exposed" {
            let action = nav.serverAction(s)
            out.append(Card(id: "mcp-" + s.id, view: NeedCard(title: "\(s.appName ?? "An app") keeps a key in plain text",
                                                            detail: [s.file.map(Folder.short), s.title].compactMap { $0 }.joined(separator: " · "),
                                                            button: action?.title ?? "Show", act: { if let action { action.run() } else { nav.open(.server(s.id)) } },
                                                            show: { nav.open(.server(s.id)) })))
        }
        return out
    }
}
