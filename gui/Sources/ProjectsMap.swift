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
    /// The card opened in place.
    @State private var card: String? = ProjectsMap.previewOpen
    /// For pictures: the card that starts open.
    nonisolated(unsafe) static var previewOpen: String?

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
                if mode == .simple {
                    simple(folders, lanes: lanes, talks: talks, now: now)
                } else {
                MapHeadline(text: waiting > 0 ? "" : folders.count == 1 ? "1 folder uses keys." : "\(folders.count) folders use keys.",
                            warn: waiting == 0 ? nil : waiting == 1 ? "1 project needs you." : "\(waiting) projects need you.")
                let cards = needs
                if !cards.isEmpty {
                    NeedGrid(count: cards.count) { all in ForEach(all ? Array(cards) : Array(cards.prefix(3))) { $0.view } }
                }
                MapBox {
                    if folders.isEmpty {
                        Blank(title: "No folder uses a key yet") {
                            Button("Set Up a Project") { if let url = AppCommands.chooseProject() { store.show(sheet: .setUpProject(url)) } }.buttonStyle(MintButton())
                        }
                    } else {
                        LaneMap(rows: rows(folders, lanes: lanes, talks: talks, now: now), nodes: keys(folders, lanes: lanes),
                                axis: axisLabels(.day, now: now), nodesTitle: "Keys", labelWidth: 272, now: now,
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
                }
                BackToDetailed()
                }
            }
            .page()
        }
    }

    private var waiting: Int { store.projects.filter { $0.waits || !$0.notStored.isEmpty }.count }

    // MARK: Words first

    /// What waits for you, one line each; then a card per folder, the clicked one open across the page.
    @ViewBuilder private func simple(_ folders: [Folder1], lanes: [String: LaneData], talks: [LaneData], now: Date) -> some View {
        let real = folders.filter { $0.id != Lanes.scratch }
        if !folders.isEmpty { // with none, the page says so once, in the middle
            MapHeadline(text: real.isEmpty ? "No project uses a key yet." : real.count == 1 ? "1 project uses keys." : "\(real.count) projects use keys.",
                        warn: waiting == 0 ? nil : waiting == 1 ? "1 is waiting for you." : "\(waiting) are waiting for you.")
        }
        let tips = needTips
        if !tips.isEmpty {
            VStack(spacing: 0) {
                ForEach(Array(tips.prefix(4).enumerated()), id: \.element.id) { i, t in
                    if i > 0 { Hairline() }
                    NeedRow(need: .tip(t))
                }
            }
            .background(Palette.box, in: HomeTiles.shape)
            .overlay(HomeTiles.shape.strokeBorder(Palette.separator))
        }
        if folders.isEmpty {
            Blank(title: "No project uses a key yet", text: "Set one up to say which keys it may use. A teammate who clones it is asked once, and copies no key.") {
                Button("Set Up a Project") { if let url = AppCommands.chooseProject() { store.show(sheet: .setUpProject(url)) } }.buttonStyle(MintButton())
            }
        } else {
            let mine = Dictionary(grouping: talks) { Lanes.folder(of: $0.folder, roots: store.roots) }.mapValues { $0.sorted { ($0.total, $1.id) > ($1.total, $0.id) } }
            ProjectCards(folders: folders, lanes: lanes, talks: mine, no: refusals(now: now), now: now, open: $card)
            HStack(spacing: 4) {
                Text("A project with no file gets the keys you linked to its commands.")
                Button("Set one up") { if let url = AppCommands.chooseProject() { store.show(sheet: .setUpProject(url)) } }.buttonStyle(.plain).foregroundStyle(Palette.mint)
                Text("to say which keys it may use.")
            }
            .font(.ui(size: 11.5)).foregroundStyle(Palette.faint)
        }
        BackToDetailed()
        if store.canConvert { PageHint("projects", "Drop a project folder on this window to set it up. A teammate who clones it is asked once, and copies no key.") }
    }

    /// By folder: today's commands the guard stopped, and those refused a key.
    private func refusals(now: Date) -> [String: (stopped: Int, refused: Int)] {
        let from = now.addingTimeInterval(-LaneSpan.day.length)
        var out: [String: (stopped: Int, refused: Int)] = [:]
        for e in store.activity where e.event == "denied" && e.time >= from && e.time < now && Lanes.onLane(e) {
            guard let cwd = e.cwd, !cwd.isEmpty else { continue }
            let id = Lanes.folder(of: Folder.short(cwd), roots: store.roots)
            if (e.result ?? "").hasPrefix("guard: ") { out[id, default: (0, 0)].stopped += 1 } else { out[id, default: (0, 0)].refused += 1 }
        }
        return out
    }

    /// A folder waiting for approval, a key list changed since approval, a listed key you don't have: one line each.
    private var needTips: [Tip] {
        var out: [Tip] = []
        for p in store.projects where p.kind == "folder" {
            let name = Outside.text(Folder.name(p.path), max: 60)
            let go: @MainActor () -> Void = { Nav.shared.open(.folder(p.path)) }
            if p.state == "untrusted" {
                out.append(Tip(id: "wait-" + p.path, symbol: "", title: "", short: "", text: "", button: "Review\u{2026}", hideable: false, line: (name, Self.asks(p)), run: go))
            } else if p.state == "changed" {
                out.append(Tip(id: "changed-" + p.path, symbol: "", title: "", short: "", text: "", button: "Review\u{2026}", hideable: false,
                               line: (name + "\u{2019}s", "key list changed since you approved it"), run: go))
            } else if let k = p.notStored.first {
                let more = p.notStored.count - 1
                out.append(Tip(id: "missing-" + p.path, symbol: "", title: "", short: "", text: "", button: "Add \(k)\u{2026}", hideable: false, bad: true,
                               line: (name, "lists \(k)\(more > 0 ? " and \(more) more" : ""), which you don\u{2019}t have"), run: { TokenStore.shared.show(sheet: .addNamed(k)) }))
            }
        }
        return out
    }

    /// "asks for 2 keys: GITHUB_TOKEN, which you have, and SENTRY_AUTH_TOKEN, which you don't"
    static func asks(_ p: ProjectInfo) -> String {
        let lack = p.notStored, have = p.tokens.filter { !lack.contains($0) }
        let n = have.count + lack.count
        func list(_ l: [String]) -> String { l.count > 3 ? l.prefix(2).joined(separator: ", ") + " and \(l.count - 2) more" : l.formatted(.list(type: .and)) }
        if n == 0 { return "has a project file that lists no keys" }
        var s = n == 1 ? "asks for " : "asks for \(n) keys: "
        if !have.isEmpty { s += list(have) + (lack.isEmpty ? "" : ", which you have, and ") }
        if !lack.isEmpty { s += list(lack) + ", which you don\u{2019}t" + (have.isEmpty ? " have" : "") }
        return s
    }

    // MARK: Folders

    struct Folder1: Identifiable {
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

    private func state(_ f: Folder1) -> (String, Node.Tone) { Self.state(f) }

    static func state(_ f: Folder1) -> (String, Node.Tone) {
        guard f.id != Lanes.scratch else { return ("Not a project", .quiet) }
        guard let p = f.project else { return ("No project file", .quiet) }
        switch p.state {
        case "untrusted": return ("Waiting for you", .warn)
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
            let label = BoxLabel(name: name, mono: false, help: f.id == Lanes.scratch ? "/tmp and agents\u{2019} scratch space" : f.id, state: s, tone: tone, detail: detail, focused: focusLane == f.id) {
                focus = nil
                focusLane = focusLane == f.id ? nil : f.id
            } trailing: {
                if !mine.isEmpty {
                    Button { if expanded { open.remove(f.id) } else { open.insert(f.id) } } label: {
                        Text("\(mine.count)").font(.ui(size: 11.5, weight: .semibold)).monospacedDigit().frame(minWidth: 14)
                    }
                    .buttonStyle(IconButton())
                    .help(expanded ? "Hide its conversations" : "Show its \(Fmt.count(mine.count, "conversation")) today")
                    .accessibilityLabel(expanded ? "Hide conversations" : "\(Fmt.count(mine.count, "conversation")) today")
                }
                if f.id != Lanes.scratch {
                    Button { nav.open(.folder(f.id)) } label: { Image(systemName: "chevron.right").font(.ui(size: 11, weight: .semibold)) }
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
                (Text(lane.title).font(.ui(size: 11.5, weight: .semibold)) + Text(" · " + status).font(.ui(size: 10)).foregroundColor(recent ? Palette.green : Palette.dim))
                    .foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.middle)
                Text(Fmt.count(l.total, "use")).font(.ui(size: 10)).foregroundStyle(Palette.faint)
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
