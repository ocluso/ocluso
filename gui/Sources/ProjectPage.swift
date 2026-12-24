import SwiftUI

/// One project's page, words first: its name and state, what happened there today in the words its card uses, what
/// waits for you, one line from its day to the keys it used or lists, its conversations today as rows, its keys split
/// into those kept to it and yours for every project, and what its .ocluso.toml asks for. The timeline view keeps
/// its conversations flowing into its keys. The page's file cards (.ocluso.toml, .env files) follow underneath.
struct ProjectTop: View {
    let folder: String // short, as Folder.short gives it
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @ObservedObject private var alerts = AlertWatch.shared
    @ObservedObject private var names = SessionNames.shared
    @AppStorage(ViewMode.key) private var mode = ViewMode.standard
    @State private var focus: String?
    @State private var focusLane: String?

    var body: some View {
        TimelineView(.periodic(from: .now, by: 60)) { t in content(now: t.date) }
            .task { await Usual.shared.refresh() } // its sentence says when a conversation here is far above its usual rate
    }

    private var places: [(name: String, place: WhereResponse.Place)] { store.knownFolders.first { $0.folder == folder }?.keys ?? [] }
    /// The approved key lists in this folder or below it: a repository's page covers repo/terraform/tailnet's file.
    private var here: [ProjectInfo] { store.projects.filter { $0.kind == "folder" && ($0.path == folder || $0.path.hasPrefix(folder + "/")) } }
    /// The key list the top of the page speaks of: one that waits for you, else the folder's own, else the first below it.
    private var project: ProjectInfo? { here.first(where: \.waits) ?? here.first { $0.path == folder } ?? here.first }
    private var listedKeys: [String] { here.flatMap(\.tokens) }
    private var notStored: [String] { here.flatMap(\.notStored) }
    private var gone: Bool { !places.isEmpty && !places.contains { !$0.place.isGone } }

    /// Keys kept to this project (`add --only`), and the rest it uses or lists.
    private var keys: (own: [String], shared: [String]) {
        var all = places.map(\.name)
        for k in listedKeys + notStored where !all.contains(k) { all.append(k) }
        let full = Folder.full(folder)
        let own = all.filter { k in store.tokens.first { $0.name == k }?.only?.contains { full == $0 || full.hasPrefix($0 + "/") } == true }
        return (own, all.filter { !own.contains($0) })
    }

    @ViewBuilder private func content(now: Date) -> some View {
        let hosts = HomeMap.newHosts(alerts.items)
        let lanes = Lanes.conversations(store.activity, span: .day, now: now, newHosts: hosts)
            .filter { Lanes.folder(of: $0.folder, roots: store.roots) == folder }
            .map { l -> LaneData in
                var l = l
                if let s = l.session, let n = names.name(s) { l.title = "\(Agents.label(l.actor)) · \(Outside.name(n, max: 40))" }
                return l
            }
        let k = keys
        // Its day as the Projects page draws it: the folder's 24 hours, flowing into the keys used there.
        let day = Lanes.folders(store.activity, span: .day, now: now, roots: store.roots, newHosts: hosts)[folder]
            ?? LaneData(id: folder, title: folder, folder: folder, actor: "folder", span: .day, slots: Array(repeating: UseSlot(), count: 24), marks: [], reach: [:])
        let busiest = lanes.sorted { ($0.total, $1.id) > ($1.total, $0.id) }
        let card = { (part: ProjectCard.Part) in
            ProjectCard(folder: ProjectsMap.Folder1(id: folder, project: project), lane: day, talks: busiest, no: refusals(now: now), isOpen: true, now: now, show: part) {}
        }
        VStack(alignment: .leading, spacing: 16) {
            header(own: k.own.count, shared: k.shared.count, says: card(.says))
            waiting
            if mode == .simple || lanes.isEmpty {
                if !day.reach.isEmpty { LineBoxed { card(.line) }.accessibilityElement(children: .contain) }
                if !busiest.isEmpty { talks(busiest, now: now) }
            } else {
                MapBox {
                    LaneMap(rows: lanes.map(row), nodes: nodes(k.own + k.shared), axis: axisLabels(.day, now: now),
                            nodesTitle: "Keys it uses or asks for", now: now, focus: $focus, focusLane: $focusLane) { n in nav.open(.key(n.id)) }
                } foot: {
                    LegendItem(look: .used, text: "used · number = uses")
                    LegendItem(look: .refused, text: "stopped, refused or missing")
                    Spacer(minLength: 8)
                }
            }
            if !lanes.isEmpty { BackToDetailed() }
            let side = nav.width < 700 ? AnyLayout(VStackLayout(alignment: .leading, spacing: 14)) : AnyLayout(HStackLayout(alignment: .top, spacing: 14))
            side {
                group("Only for this project", "Refused in any other folder", k.own,
                      empty: "None. A key you add with “Only this project” is given here and refused everywhere else.")
                group("Yours, for every project", "Used here too, unless this project picks another", k.shared, empty: "None used here yet.")
            }
            asks
            if !gone { PageHint("project", "Add a key for this project and it is given here, and refused in any other folder.") }
        }
    }

    // MARK: Parts

    /// The name with its state, what happened here today in the words its card uses, and facts as chips.
    private func header(own: Int, shared: Int, says: ProjectCard) -> some View {
        // Three buttons beside the name leave it no room on a narrow window: there they go under it.
        let narrow = nav.width < 900
        let sides = narrow ? AnyLayout(VStackLayout(alignment: .leading, spacing: 12)) : AnyLayout(HStackLayout(alignment: .top, spacing: 16))
        return sides {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 10) {
                    Text(Folder.name(folder)).font(.ui(size: 24, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.middle)
                        .textSelection(.enabled).accessibilityAddTraits(.isHeader)
                    stateChip
                    otherState
                }
                // What waits is said once, in the box below.
                if !gone, project?.waits != true {
                    says.font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true).multilineTextAlignment(.leading)
                }
                FlowRow(spacing: 8) { ForEach(facts(own: own, shared: shared), id: \.0) { FactChip(text: $0.0, tone: $0.1) } }
            }
            if !narrow { Spacer(minLength: 8) }
            HStack(spacing: 8) {
                if !gone { AskEachProject(folder: folder) }
                if !gone { Button("Show in Finder") { Nav.reveal(folder) }.buttonStyle(HomeButton()) }
                Button("Add a key for this project\u{2026}") { store.addOnlyHere = Folder.full(folder); store.show(sheet: .add) }
                    .buttonStyle(HomeButton(strong: project?.waits != true && notStored.isEmpty))
                    .disabled(store.loadState == .cliMissing)
            }
        }
    }

    /// The chip for a project file that waits for you. Its own piece: what reviews and approves a file hangs here.
    @ViewBuilder private var stateChip: some View {
        if let p = project, p.waits {
            StateChip(text: p.state == "changed" ? "List changed" : "Not approved", tone: .warn)
        }
    }

    /// Any other state, in the words the project's card uses: "Approved", "Key missing", "No project file".
    @ViewBuilder private var otherState: some View {
        if project?.waits != true {
            let s = ProjectsMap.state(ProjectsMap.Folder1(id: folder, project: project))
            StateChip(text: gone ? "Folder gone" : s.0, tone: gone ? .quiet : s.1)
        }
    }

    /// "~/Projects/shop-api", "3 keys here", "1 only for this project".
    private func facts(own: Int, shared: Int) -> [(String, FactChip.Tone)] {
        var out: [(String, FactChip.Tone)] = [(Outside.text(folder, max: 60), .plain)]
        if gone { return out + [("This folder is gone", .warn)] }
        let n = own + shared
        out.append((n == 0 ? "No keys here yet" : Fmt.count(n, "key") + " here", .plain))
        if own > 0 { out.append(("\(own) only for this project", .plain)) }
        if let p = project, p.state == "trusted", let d = p.since { out.append(("Approved \(Fmt.short(d))", .plain)) }
        return out
    }

    /// What waits for you here, first on the page, with its one button: a file to approve, or a key it lists and you lack.
    @ViewBuilder private var waiting: some View {
        if let p = project, p.waits, !gone {
            wait(lead: p.state == "changed" ? "Its key list changed since you approved it." : "Its key list is not approved yet.",
                 rest: " Commands here get none of its keys until you approve it.",
                 bad: false, button: "Review\u{2026}", help: "See what its key list asks for, and approve it") { store.show(sheet: .approve(p)) }
        } else if let k = notStored.first, !gone {
            let more = notStored.count - 1
            wait(lead: "Its file lists \(k)\(more > 0 ? " and \(more) more" : ""), which you don\u{2019}t have.", rest: "",
                 bad: true, button: "Add \(k)\u{2026}", help: "") { store.show(sheet: .addNamed(k)) }
        }
    }

    private func wait(lead: String, rest: String, bad: Bool, button: String, help: String, act: @escaping () -> Void) -> some View {
        HStack(spacing: 12) {
            Circle().fill(bad ? Palette.red : Palette.amberFill).frame(width: 9, height: 9).accessibilityHidden(true)
            (Text(lead).fontWeight(.semibold).foregroundColor(Palette.ink) + Text(rest))
                .font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true).frame(maxWidth: .infinity, alignment: .leading)
            Button(button, action: act).buttonStyle(HomeButton(strong: true)).disabled(store.loadState == .cliMissing).help(help)
        }
        .padding(.horizontal, 16).padding(.vertical, 10)
        .background(Palette.box, in: HomeTiles.shape)
        .overlay(HomeTiles.shape.strokeBorder(bad ? Palette.red.opacity(0.5) : Palette.amberEdge))
        .accessibilityElement(children: .contain)
    }

    /// Today's commands here the guard stopped, and those refused a key, as the Projects page counts them.
    private func refusals(now: Date) -> (stopped: Int, refused: Int) {
        let from = now.addingTimeInterval(-LaneSpan.day.length)
        var out = (stopped: 0, refused: 0)
        for e in store.activity where e.event == "denied" && e.time >= from && e.time < now && Lanes.onLane(e) {
            guard let cwd = e.cwd, !cwd.isEmpty, Lanes.folder(of: Folder.short(cwd), roots: store.roots) == folder else { continue }
            if (e.result ?? "").hasPrefix("guard: ") { out.stopped += 1 } else { out.refused += 1 }
        }
        return out
    }

    /// Its conversations today, the busiest first: one sentence each, and the button that opens it.
    private func talks(_ lanes: [LaneData], now: Date) -> some View {
        let hot = Set(HotTalk.now(store, now: now).map(\.lane)) // far above their usual rate this hour
        return VStack(alignment: .leading, spacing: 8) {
            Text("Conversations today").font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).accessibilityAddTraits(.isHeader)
            VStack(spacing: 0) {
                ForEach(Array(lanes.enumerated()), id: \.element.id) { i, l in
                    if i > 0 { Hairline() }
                    talk(l, hot: hot)
                }
            }
            .background(Palette.box, in: HomeTiles.shape)
            .overlay(HomeTiles.shape.strokeBorder(Palette.separator))
        }
    }

    private func talk(_ l: LaneData, hot: Set<String>) -> some View {
        let you = l.actor == "human"
        let name = you ? "You, in Terminal" : names.name(l.session).map { "\(Agents.label(l.actor)) \u{00B7} \(Outside.text($0, max: 80))" } ?? Agents.label(l.actor)
        let used = l.reach.filter { $0.value.uses > 0 }.keys.sorted()
        let stopped = l.reach.values.reduce(0) { $0 + $1.stopped }
        let did = Text(used.isEmpty ? " used no key." : " used \(AgentPage.names(used, max: 2)) \(Fmt.count(l.total, "time")).")
        let no = Text(stopped == 0 ? "" : stopped == 1 ? " 1 command was stopped or refused." : " \(stopped) commands were stopped or refused.").foregroundColor(Palette.red)
        let far = Text(hot.contains(l.id) ? " Far above its usual rate." : "").foregroundColor(Palette.amber)
        return HStack(spacing: 12) {
            ActorMark(actor: l.actor, size: 22).accessibilityHidden(true)
            (Text(name).fontWeight(.semibold).foregroundColor(Palette.ink) + did + far + no)
                .font(.ui(size: 13)).foregroundStyle(Palette.soft).lineLimit(2).fixedSize(horizontal: false, vertical: true).frame(maxWidth: .infinity, alignment: .leading)
            Button("Open") { nav.open(.conversation(l.id)) }.buttonStyle(HomeButton()).accessibilityLabel("Open \(name)")
        }
        .padding(.horizontal, 16).padding(.vertical, 6).frame(minHeight: S(48))
        .accessibilityElement(children: .contain)
    }

    private func row(_ l: LaneData) -> MapRow {
        let label = Button { focus = nil; focusLane = focusLane == l.id ? nil : l.id } label: { LaneLabel(lane: l) }.buttonStyle(.plain).modifier(SpeaksLane())
        var listed: [String: FlowStyle] = [:]
        for k in listedKeys { listed[k] = .unused }
        for k in notStored { listed[k] = .refused }
        return MapRow(lane: l, height: 64, listed: listed, label: AnyView(label))
    }

    private func nodes(_ names: [String]) -> [MapNode] {
        let missing = Set(notStored)
        return names.map { k in
            guard !missing.contains(k), let t = store.tokens.first(where: { $0.name == k }) else { return MapNode(id: k, name: k, state: "not in Ocluso", tone: .bad) }
            let p = places.first { $0.name == k }?.place
            if t.needsAttention { return MapNode(id: k, name: k, state: KeyWords.short(t), tone: t.rank == 0 ? .bad : .warn, openTitle: "Open \(k)") }
            return MapNode(id: k, name: k, state: p?.uses.map { "\(Fmt.count($0, "use")) here" } ?? "listed", tone: p?.uses == nil ? .quiet : .good, openTitle: "Open \(k)")
        }
    }

    /// A box of keys: each with its state, the commands that get it here, and its use here.
    private func group(_ title: String, _ sub: String, _ names: [String], empty: String) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink)
                Text(sub).font(.ui(size: 11.5)).foregroundStyle(Palette.faint)
            }
            .padding(.horizontal, 16).padding(.vertical, 12)
            Divider()
            if names.isEmpty {
                Text(empty).font(.ui(size: 11.5)).foregroundStyle(Palette.faint).fixedSize(horizontal: false, vertical: true).padding(16)
            }
            ForEach(Array(names.enumerated()), id: \.element) { i, k in
                if i > 0 { Divider().padding(.leading, 34) }
                keyRow(k)
            }
        }
        .frame(maxWidth: .infinity, alignment: .topLeading)
        .background(Palette.box, in: Palette.card)
        .overlay(Palette.card.strokeBorder(Palette.separator))
    }

    private func keyRow(_ k: String) -> some View {
        let t = store.tokens.first { $0.name == k }
        let p = places.first { $0.name == k }?.place
        let missing = t == nil || notStored.contains(k)
        let tone: Color = missing ? Palette.red : t?.rank == 0 ? Palette.red : t?.needsAttention == true ? Palette.amberFill : Palette.green
        let state = missing ? "not in Ocluso" : [p?.uses.flatMap { $0 > 0 ? Fmt.count($0, "time") : nil }, p?.last.map { Fmt.ago($0) }].compactMap { $0 }.joined(separator: ", ")
        return Button { if missing { store.show(sheet: .addNamed(k)) } else { nav.open(.key(k)) } } label: {
            HStack(spacing: 10) {
                RoundedRectangle(cornerRadius: 2).fill(tone).frame(width: 8, height: 8)
                VStack(alignment: .leading, spacing: 1) {
                    Text(k).font(.mono(size: 11.5, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.middle)
                    let how = p.map(FolderRow.how) ?? (listedKeys.contains(k) ? "listed in .ocluso.toml" : "")
                    if !how.isEmpty { Text(how).font(.ui(size: 11.5)).foregroundStyle(Palette.faint).lineLimit(1) }
                }
                Spacer(minLength: 8)
                Text(missing ? "Add it" : state).font(.ui(size: 11.5)).foregroundStyle(missing ? Palette.mint : Palette.soft).fixedSize()
            }
            .padding(.horizontal, 16).padding(.vertical, 9).contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help(missing ? "Add \(k)" : "Open \(k)")
    }

    /// What the repository asks for: one line per key list in it, with Review where one waits for you.
    @ViewBuilder private var asks: some View {
        if !here.isEmpty {
            VStack(alignment: .leading, spacing: 6) {
                Text("What the repository asks for").font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink)
                ForEach(here) { p in
                    HStack(alignment: .firstTextBaseline, spacing: 8) {
                        (Text(fileLabel(p)).font(.mono(size: 13)) + Text(" " + Self.asks(p)))
                            .font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
                        Spacer(minLength: 8)
                        if p.waits, p.id != project?.id {
                            Button("Review\u{2026}") { store.show(sheet: .approve(p)) }.buttonStyle(HomeButton())
                        }
                    }
                }
                Text("It can name keys; it can\u{2019}t choose one of yours that is kept to another project.").font(.ui(size: 11.5)).foregroundStyle(Palette.faint)
            }
            .padding(.horizontal, 16).padding(.vertical, 12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Palette.box, in: Palette.card)
            .overlay(Palette.card.strokeBorder(Palette.separator))
        }
    }

    /// terraform/tailnet/.ocluso.toml on the repository's page, .ocluso.toml for its own.
    private func fileLabel(_ p: ProjectInfo) -> String {
        let f = p.file ?? (p.path + "/.ocluso.toml")
        return f.hasPrefix(folder + "/") ? String(f.dropFirst(folder.count + 1)) : f
    }

    /// "names A and B. Approved on 15 Dec 2026."
    static func asks(_ p: ProjectInfo) -> String {
        let names = p.tokens + p.notStored.filter { !p.tokens.contains($0) }
        let state: String = {
            switch p.state {
            case "trusted": return p.since.map { "Approved on \($0.formatted(date: .abbreviated, time: .omitted))." } ?? "Approved."
            case "changed": return "It changed since you approved it, so commands here get none of these until you approve it again."
            case "missing": return "The folder is gone."
            default: return "Not approved yet: commands here get these keys once you approve it."
            }
        }()
        return (names.isEmpty ? "names no keys. " : "names \(names.formatted(.list(type: .and))). ") + state
    }
}
