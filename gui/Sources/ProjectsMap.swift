import SwiftUI

/// Projects in Detailed (canvas "Projects"): what needs you, then one lane per folder over 24 hours flowing
/// into the keys its .ocluso.toml lists or it used. A folder's count opens its conversations as thin lanes
/// (read-only for now: pausing and closing need the CLI work in APP_DESIGN.md §7).
struct ProjectsMap: View {
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @ObservedObject private var alerts = AlertWatch.shared
    @ObservedObject private var names = SessionNames.shared
    @State private var focus: String?
    @State private var focusLane: String?
    @State private var open: Set<String> = []
    @AppStorage(ViewMode.key) private var mode = ViewMode.standard

    var body: some View {
        TimelineView(.periodic(from: .now, by: 60)) { t in page(now: t.date) }

    }

    @ViewBuilder private func page(now: Date) -> some View {
        let hosts = HomeMap.newHosts(alerts.items)
        let lanes = Lanes.folders(store.activity, span: .day, now: now, roots: store.roots, newHosts: hosts)
        let talks = Lanes.conversations(store.activity, span: .day, now: now, newHosts: hosts)
        let folders = folders(lanes)
        Scroll {
            VStack(alignment: .leading, spacing: 16) {
                MapHeadline(text: folders.count == 1 ? "1 folder uses keys." : "\(folders.count) folders use keys.",
                            warn: waiting == 0 ? nil : waiting == 1 ? "1 needs you." : "\(waiting) need you.")
                let cards = needs
                if !cards.isEmpty {
                    NeedGrid(count: cards.count, cards: { ForEach(cards.prefix(3)) { $0.view } }, more: { nav.classic = true })
                }
                if mode == .simple {
                    CardGrid { ForEach(folders) { card($0, lanes: lanes, talks: talks, now: now) } }
                    StripLegend()
                    BackToDetailed()
                } else {
                MapBox {
                    if folders.isEmpty {
                        Text("No folder used a key today, and none asks for one.").font(.ui(size: 12)).foregroundStyle(Palette.faint)
                            .frame(maxWidth: .infinity).padding(.vertical, 40)
                    } else {
                        LaneMap(rows: rows(folders, lanes: lanes, talks: talks, now: now), nodes: keys(folders, lanes: lanes),
                                axis: axisLabels(.day, now: now), nodesTitle: "Keys it uses or asks for", labelWidth: 272, now: now,
                                focus: $focus, focusLane: $focusLane) { n in nav.open(.key(n.id)) }
                    }
                } foot: {
                    LegendItem(look: .used, text: "used · number = uses")
                    LegendItem(look: .refused, text: "stopped, refused or missing")
                    HStack(spacing: 6) {
                        Path { p in p.move(to: CGPoint(x: 0, y: 1)); p.addLine(to: CGPoint(x: 18, y: 1)) }
                            .stroke(Palette.line, style: StrokeStyle(lineWidth: 1, lineCap: .round, dash: [1, 4])).frame(width: 18, height: 2)
                        Text("listed, not used today")
                    }
                    Spacer(minLength: 8)
                    MapLink(title: "Folder list") { nav.classic = true }
                }
                }
            }
            .page()
        }
    }

    private var waiting: Int { store.projects.filter { $0.waits || !$0.notStored.isEmpty }.count }

    // MARK: Folders

    private struct Folder1: Identifiable {
        var id: String
        var project: ProjectInfo?
    }

    /// Projects first (waiting ones on top), then other folders that used keys today, then scratch folders.
    private func folders(_ lanes: [String: LaneData]) -> [Folder1] {
        let projects = store.projects.filter { $0.kind == "folder" }
        var out = projects.map { Folder1(id: $0.path, project: $0) }
        let known = Set(out.map(\.id))
        out += lanes.keys.filter { !known.contains($0) && $0 != Lanes.scratch && $0 != "~" && $0 != "/" }
            .sorted { (lanes[$0]?.total ?? 0) > (lanes[$1]?.total ?? 0) }.map { Folder1(id: $0) }
        if lanes[Lanes.scratch] != nil { out.append(Folder1(id: Lanes.scratch)) }
        return out
    }

    private func state(_ f: Folder1) -> (String, Node.Tone) {
        guard f.id != Lanes.scratch else { return ("Not a project", .quiet) }
        guard let p = f.project else { return ("No project file", .quiet) }
        switch p.state {
        case "untrusted": return ("Not approved", .warn)
        case "changed": return ("List changed", .warn)
        case "missing": return ("Folder gone", .quiet)
        default: return p.notStored.isEmpty ? ("Approved", .good) : ("Key missing", .warn)
        }
    }

    private func rows(_ folders: [Folder1], lanes: [String: LaneData], talks: [LaneData], now: Date) -> [MapRow] {
        var out: [MapRow] = []
        for f in folders {
            let lane = lanes[f.id] ?? LaneData(id: f.id, title: f.id, folder: f.id, actor: "folder", span: .day, slots: Array(repeating: UseSlot(), count: 24), marks: [], reach: [:])
            let mine = talks.filter { Lanes.folder(of: $0.folder, roots: store.roots) == f.id }
            let (s, tone) = state(f)
            let who = Set(mine.map { $0.actor == "human" ? "you" : Agents.label($0.actor) }).sorted().joined(separator: ", ")
            let detail = who.isEmpty ? (f.project.map { $0.tokens.isEmpty ? "lists no keys" : "lists \(Fmt.count($0.tokens.count, "key"))" } ?? "") : who
            let name = f.id == Lanes.scratch ? "Scratch folders" : Folder.name(f.id)
            let expanded = open.contains(f.id)
            let label = BoxLabel(name: name, mono: f.id != Lanes.scratch, help: f.id == Lanes.scratch ? "/tmp and agents\u{2019} scratch space" : f.id, state: s, tone: tone, detail: detail, focused: focusLane == f.id) {
                focus = nil
                focusLane = focusLane == f.id ? nil : f.id
            } trailing: {
                if !mine.isEmpty {
                    Button { if expanded { open.remove(f.id) } else { open.insert(f.id) } } label: {
                        Text("\(mine.count)").font(.ui(size: 11, weight: .semibold)).monospacedDigit().frame(minWidth: 14)
                    }
                    .buttonStyle(IconButton())
                    .help(expanded ? "Hide its conversations" : "Show its \(Fmt.count(mine.count, "conversation")) today")
                    .accessibilityLabel(expanded ? "Hide conversations" : "\(Fmt.count(mine.count, "conversation")) today")
                }
                if f.id != Lanes.scratch {
                    Button { nav.open(.folder(f.id)) } label: { Image(systemName: "chevron.right").font(.system(size: 11, weight: .semibold)) }
                        .buttonStyle(IconButton()).help("Open \(name)").accessibilityLabel("Open \(name)")
                }
            }
            var listed: [String: FlowStyle] = [:]
            for k in f.project?.tokens ?? [] { listed[k] = .unused }
            for k in f.project?.notStored ?? [] { listed[k] = .refused }
            out.append(MapRow(lane: lane, height: 58, listed: listed, label: AnyView(label)))
            if expanded { out += mine.map { session($0, now: now) } }
        }
        return out
    }

    /// The Simple view's card: its state, who worked there, a 24-hour strip, and its keys as chips.
    private func card(_ f: Folder1, lanes: [String: LaneData], talks: [LaneData], now: Date) -> HealthCard {
        let lane = lanes[f.id] ?? LaneData(id: f.id, title: f.id, folder: f.id, actor: "folder", span: .day, slots: Array(repeating: UseSlot(), count: 24), marks: [], reach: [:])
        let (s, tone) = state(f)
        let mine = talks.filter { Lanes.folder(of: $0.folder, roots: store.roots) == f.id }
        let who = Set(mine.map { $0.actor == "human" ? "you" : Agents.label($0.actor) }).sorted().joined(separator: ", ")
        var chips: [(String, CardChip.Look)] = lane.reach.sorted { ($0.value.uses, $1.key) > ($1.value.uses, $0.key) }.map { k, r in
            r.asking > 0 ? ("\(k) · asks", .ask) : r.uses == 0 && r.stopped > 0 ? ("\(k) · refused", .refused) : ("\(k) \(r.uses)", .plain)
        }
        for k in f.project?.tokens ?? [] where lane.reach[k] == nil { chips.append(("\(k) · not used today", .quiet)) }
        for k in f.project?.notStored ?? [] { chips.append(("\(k) · missing", .missing)) }
        let name = f.id == Lanes.scratch ? "Scratch folders" : Folder.name(f.id)
        return HealthCard(name: name, mono: f.id != Lanes.scratch, state: s, tone: tone, who: who.isEmpty ? (f.id == Lanes.scratch ? "/tmp" : f.id) : who,
                          total: lane.total, lane: lane, chips: chips, now: now) {
            focus = nil
            focusLane = f.id
            mode = .detailed
        }
    }

    /// A conversation under its folder: its name, when it last used a key, and its uses. Read-only.
    private func session(_ l: LaneData, now: Date) -> MapRow {
        var lane = l
        lane.id = "session:" + l.id
        if let s = l.session, let n = names.name(s) { lane.title = "\(Agents.label(l.actor)) · \(Outside.name(n, max: 40))" }
        let last = l.marks.isEmpty && l.lastUse == nil ? nil : Lanes.time(of: max(l.lastUse ?? 0, l.marks.map(\.slot).max() ?? 0), span: .day, now: now)
        let f = DateFormatter()
        f.dateFormat = "HH:mm"
        let recent = last.map { now.timeIntervalSince($0) <= 3600 } ?? false // the hour slot that ends now
        let status = recent ? "active this hour" : last.map { "last use before \(f.string(from: $0.addingTimeInterval(3600)))" } ?? ""
        let label = HStack(spacing: 0) {
            Rectangle().fill(Palette.separator).frame(width: 2).padding(.trailing, 14)
            VStack(alignment: .leading, spacing: 1) {
                (Text(lane.title).font(.ui(size: 11.5, weight: .semibold)) + Text(" · " + status).font(.ui(size: 10.5)).foregroundColor(recent ? Palette.green : Palette.dim))
                    .foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.middle)
                Text(Fmt.count(l.total, "use")).font(.ui(size: 10.5)).foregroundStyle(Palette.faint)
            }
            Spacer(minLength: 0)
        }
        .padding(.leading, 12).padding(.trailing, 12)
        .accessibilityElement(children: .combine)
        return MapRow(lane: lane, height: 36, sub: true, label: AnyView(label))
    }

    private func keys(_ folders: [Folder1], lanes: [String: LaneData]) -> [MapNode] {
        var uses: [String: Int] = [:]
        var all = Set<String>()
        for f in folders {
            for (k, r) in lanes[f.id]?.reach ?? [:] { uses[k, default: 0] += r.uses; all.insert(k) }
            for k in (f.project?.tokens ?? []) + (f.project?.notStored ?? []) { all.insert(k) }
        }
        let missing = Set(folders.flatMap { $0.project?.notStored ?? [] })
        func node(_ k: String) -> (MapNode, Int) {
            let open = "Open \(k)"
            if missing.contains(k) || !store.tokens.contains(where: { $0.name == k }) {
                return (MapNode(id: k, name: k, state: "not in ocluso", tone: .bad), 0)
            }
            let t = store.tokens.first { $0.name == k }!
            if t.needsAttention { return (MapNode(id: k, name: k, state: KeyWords.short(t), tone: t.rank == 0 ? .bad : .warn, openTitle: open), 1) }
            let n = uses[k] ?? 0
            return (MapNode(id: k, name: k, state: n > 0 ? "\(Fmt.count(n, "use")) today" : "not used today", tone: n > 0 ? .good : .quiet, openTitle: open), n > 0 ? 2 : 3)
        }
        return all.map(node).sorted { ($0.1, -(uses[$0.0.id] ?? 0), $0.0.id) < ($1.1, -(uses[$1.0.id] ?? 0), $1.0.id) }.map(\.0)
    }

    // MARK: Needs

    private struct Card: Identifiable {
        let id: String
        let view: NeedCard
    }

    /// A folder waiting for approval, a key list changed since approval, a listed key ocluso doesn't have.
    private var needs: [Card] {
        var out: [Card] = []
        for p in store.projects where p.kind == "folder" {
            let go = { nav.open(.folder(p.path)) }
            let show = { focus = nil; focusLane = p.path; mode = .detailed }
            switch p.state {
            case "untrusted":
                out.append(Card(id: "wait-" + p.path, view: NeedCard(title: "\(Folder.name(p.path)) wants \(Fmt.count(p.tokens.count, "key"))",
                                                                   detail: p.tokens.joined(separator: ", "), button: "Review", act: go, show: show)))
            case "changed":
                out.append(Card(id: "changed-" + p.path, view: NeedCard(title: "\(Folder.name(p.path))\u{2019}s key list changed",
                                                                      detail: p.tokens.joined(separator: ", "), button: "Review", act: go, show: show)))
            default: break
            }
            for k in p.notStored {
                out.append(Card(id: "missing-\(p.path)-\(k)", view: NeedCard(title: "\(Folder.name(p.path)) lists a key you don\u{2019}t have", detail: k,
                                                                           button: "Add \(k)", tone: .bad, act: { store.show(sheet: .addNamed(k)) }, show: show)))
            }
        }
        return out
    }
}
