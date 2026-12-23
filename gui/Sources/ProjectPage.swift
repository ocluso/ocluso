import SwiftUI

/// One project's page in the A + C look (canvas "Key scopes · project"): what it is, its conversations flowing
/// into its keys, its keys split into those kept to it and yours for every project, and what its .ocluso.toml asks for.
/// The page's file cards (.ocluso.toml, .env files) follow underneath.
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
    }

    private var places: [(name: String, place: WhereResponse.Place)] { store.knownFolders.first { $0.folder == folder }?.keys ?? [] }
    /// The approved key lists in this folder or below it: a repository's page covers repo/terraform/tailnet's file.
    private var here: [ProjectInfo] { store.projects.filter { $0.kind == "folder" && ($0.path == folder || $0.path.hasPrefix(folder + "/")) } }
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
        let lanes = Lanes.conversations(store.activity, span: .day, now: now, newHosts: HomeMap.newHosts(alerts.items))
            .filter { Lanes.folder(of: $0.folder, roots: store.roots) == folder }
            .map { l -> LaneData in
                var l = l
                if let s = l.session, let n = names.name(s) { l.title = "\(Agents.label(l.actor)) · \(Outside.name(n, max: 40))" }
                return l
            }
        let k = keys
        VStack(alignment: .leading, spacing: 16) {
            header(own: k.own.count, shared: k.shared.count)
            if mode == .simple || lanes.isEmpty {
                Text(sentence(lanes)).font(.ui(size: 13.5)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
                if mode == .simple, !lanes.isEmpty { CardGrid { ForEach(lanes) { card($0, now: now) } } }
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
            HStack(alignment: .top, spacing: 14) {
                group("Only for this project", "Refused in any other folder", k.own,
                      empty: "None. A key you add with “Only this project” is given here and refused everywhere else.")
                group("Yours, for every project", "Used here too, unless this project picks another", k.shared, empty: "None used here yet.")
            }
            asks
        }
    }

    // MARK: Parts

    private func header(own: Int, shared: Int) -> some View {
        HStack(alignment: .top, spacing: 16) {
            VStack(alignment: .leading, spacing: 6) {
                Text(Folder.name(folder)).font(.mono(size: 24, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.middle)
                    .textSelection(.enabled).accessibilityAddTraits(.isHeader)
                Text(gone ? "\(folder) · this folder is gone" : "\(folder) · " + summary(own: own, shared: shared))
                    .font(.ui(size: 13)).foregroundStyle(Palette.soft).lineLimit(2).truncationMode(.middle)
            }
            Spacer(minLength: 8)
            HStack(spacing: 8) {
                if let p = here.first(where: \.waits) {
                    Button { store.show(sheet: .approve(p)) } label: {
                        StateChip(text: p.state == "changed" ? "List changed · Review" : "Not approved · Review", tone: .warn)
                    }
                    .buttonStyle(.plain).help("See what its key list asks for, and approve it")
                }
                if !gone { AskEachProject(folder: folder) }
                if !gone { Button("Show in Finder") { Nav.reveal(folder) }.buttonStyle(PillButton()) }
                Button { store.addOnlyHere = Folder.full(folder); store.show(sheet: .add) } label: { Label("Add a Key for This Project", systemImage: "plus") }.buttonStyle(MintButton())
                    .disabled(store.loadState == .cliMissing)
            }
        }
    }

    /// "7 keys here: 2 only for this project, 5 of yours for every project."
    private func summary(own: Int, shared: Int) -> String {
        let n = own + shared
        guard n > 0 else { return "no keys here yet" }
        guard own > 0 else { return Fmt.count(n, "key") + " here, all yours for every project" }
        return "\(Fmt.count(n, "key")) here: \(own) only for this project, \(shared) of yours for every project"
    }

    private func sentence(_ lanes: [LaneData]) -> String {
        guard !lanes.isEmpty else { return "No conversation used a key here today." }
        let uses = lanes.reduce(0) { $0 + $1.total }
        let who = Set(lanes.map { $0.actor == "human" ? "you" : Agents.label($0.actor) }).sorted()
        return "\(Fmt.count(lanes.count, "conversation")) used keys here today, \(Fmt.count(uses, "time")): \(who.formatted(.list(type: .and)))."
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
            guard !missing.contains(k), let t = store.tokens.first(where: { $0.name == k }) else { return MapNode(id: k, name: k, state: "not in ocluso", tone: .bad) }
            let p = places.first { $0.name == k }?.place
            if t.needsAttention { return MapNode(id: k, name: k, state: KeyWords.short(t), tone: t.rank == 0 ? .bad : .warn, openTitle: "Open \(k)") }
            return MapNode(id: k, name: k, state: p?.uses.map { "\(Fmt.count($0, "use")) here" } ?? "listed", tone: p?.uses == nil ? .quiet : .good, openTitle: "Open \(k)")
        }
    }

    private func card(_ l: LaneData, now: Date) -> HealthCard {
        HealthCard(name: l.title, mono: false, state: l.stopped > 0 ? "Stopped" : "Used keys", tone: l.stopped > 0 ? .bad : .good,
                   who: l.reach.keys.sorted().joined(separator: ", "), total: l.total, lane: l, now: now) {
            focusLane = l.id
            mode = .detailed
        }
    }

    /// A box of keys: each with its state, the commands that get it here, and its use here.
    private func group(_ title: String, _ sub: String, _ names: [String], empty: String) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink)
                Text(sub).font(.ui(size: 11)).foregroundStyle(Palette.faint)
            }
            .padding(.horizontal, 16).padding(.vertical, 12)
            Divider()
            if names.isEmpty {
                Text(empty).font(.ui(size: 12)).foregroundStyle(Palette.faint).fixedSize(horizontal: false, vertical: true).padding(16)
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
        let state = missing ? "not in ocluso" : [p?.uses.flatMap { $0 > 0 ? Fmt.count($0, "time") : nil }, p?.last.map { Fmt.ago($0) }].compactMap { $0 }.joined(separator: ", ")
        return Button { if missing { store.show(sheet: .addNamed(k)) } else { nav.open(.key(k)) } } label: {
            HStack(spacing: 10) {
                RoundedRectangle(cornerRadius: 2).fill(tone).frame(width: 8, height: 8)
                VStack(alignment: .leading, spacing: 1) {
                    Text(k).font(.mono(size: 11.5, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.middle)
                    let how = p.map(FolderRow.how) ?? (listedKeys.contains(k) ? "listed in .ocluso.toml" : "")
                    if !how.isEmpty { Text(how).font(.ui(size: 11)).foregroundStyle(Palette.faint).lineLimit(1) }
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
                        (Text(fileLabel(p)).font(.mono(size: 12)) + Text(" " + Self.asks(p)))
                            .font(.ui(size: 12.5)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
                        Spacer(minLength: 8)
                        if p.waits {
                            Button("Review\u{2026}") { store.show(sheet: .approve(p)) }.buttonStyle(PillButton(strong: true))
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
