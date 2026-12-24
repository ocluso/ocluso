import SwiftUI

/// The MCP servers that AI apps on this Mac start. Words first: how many there are, each one that keeps a key in
/// plain text as a line with the move that fixes it, then a card per server saying which app starts it and where
/// its key is kept. The timeline and the table are the lanes view.
struct MCPPage: View {
    var preview: [IntegrationsResponse.Server]? // the previews' servers, instead of the CLI's
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @AppStorage(ViewMode.key) private var mode = ViewMode.standard
    @State private var focus: String?
    @State private var focusLane: String?
    @State private var allNeeds = false
    /// The servers that hold no key are listed.
    @State private var showQuiet = MCPPage.previewQuiet
    /// For pictures.
    nonisolated(unsafe) static var previewQuiet = false
    /// The card opened in place.
    @State private var open: String? = MCPPage.previewOpen
    /// For pictures: the server whose card starts open, and how often each made-up server started today.
    nonisolated(unsafe) static var previewOpen: String?
    nonisolated(unsafe) static var previewStarts: [String: Int] = [:]

    private typealias Server = IntegrationsResponse.Server

    var body: some View {
        let all = (preview ?? store.integrations?.mcp_servers ?? []).filter { !$0.isWholeFile }
        let broken = (store.integrations?.mcp_servers ?? []).filter(\.isWholeFile)
        Scroll {
            VStack(alignment: .leading, spacing: 16) {
                if all.isEmpty {
                    none(broken)
                } else if mode == .simple {
                    simple(all, broken: broken)
                } else {
                    lanes(all, broken: broken)
                }
            }
            .page()
        }
    }

    // MARK: Words first

    @ViewBuilder private func simple(_ all: [Server], broken: [Server]) -> some View {
        let plain = sorted(all).filter { $0.status == "exposed" }
        MapHeadline(text: Self.headline(all), warn: Self.warn(all))
        needs(plain, broken)
        // A card each for the servers that have a key. Those without one say the same thing twenty times
        // over as cards, so from four on they are one box with a line each.
        let quiet = sorted(all).filter { !Self.hasKey($0) }
        let grouped = quiet.count > Self.quietCards
        ServerCards(servers: grouped ? sorted(all).filter(Self.hasKey) : sorted(all), starts: starts(all), open: $open)
        if grouped { noKey(quiet) }
        BackToDetailed()
        hint
    }

    /// Whether its settings hold a key, in plain text or as a name Ocluso fills in, or might.
    static func hasKey(_ s: IntegrationsResponse.Server) -> Bool { ["exposed", "protected", "check"].contains(s.status) }
    /// Up to this many servers without a key still get a card each.
    static let quietCards = 3

    /// "17 servers hold no key." and, on request, a line for each: its name, and the app that starts it.
    private func noKey(_ quiet: [Server]) -> some View {
        VStack(spacing: 0) {
            HStack(spacing: 12) {
                (Text("\(quiet.count) servers hold no key.").fontWeight(.semibold).foregroundColor(Palette.ink)
                    + Text(" Their settings name none, so there is nothing to move.").foregroundColor(Palette.soft))
                    .font(.ui(size: 13)).fixedSize(horizontal: false, vertical: true).frame(maxWidth: .infinity, alignment: .leading)
                Button(showQuiet ? "Hide them" : "Show them") { withMotion { showQuiet.toggle() } }.buttonStyle(HomeButton())
                    .accessibilityLabel(showQuiet ? "Hide the servers without a key" : "Show the servers without a key")
            }
            .padding(.horizontal, 16).padding(.vertical, 8).frame(minHeight: S(48))
            if showQuiet {
                ForEach(quiet) { s in
                    Hairline()
                    let folder: String? = s.folder.flatMap { $0.isEmpty || Folder.short($0) == "~" ? nil : Outside.text(Folder.name($0), max: 40) }
                    HStack(spacing: 12) {
                        ToolMark(id: (s.appName ?? "An app").lowercased().replacingOccurrences(of: " ", with: "-"), size: 20).accessibilityHidden(true)
                        Text(s.heading).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.middle)
                            .frame(width: S(nav.width >= 900 ? 240 : 150), alignment: .leading)
                        Text("\(s.appName ?? "An app") starts it\(folder.map { " in \($0)" } ?? "").").font(.ui(size: 13)).foregroundStyle(Palette.soft).lineLimit(1).truncationMode(.tail)
                            .frame(maxWidth: .infinity, alignment: .leading)
                        MapLink(title: "Open") { nav.open(.server(s.id)) }.accessibilityLabel("Open \(s.heading)")
                    }
                    .padding(.horizontal, 16).frame(minHeight: S(40))
                    .accessibilityElement(children: .combine)
                    .transition(.opacity)
                }
            }
        }
        .background(Palette.box, in: HomeTiles.shape)
        .overlay(HomeTiles.shape.strokeBorder(Palette.separator))
    }

    /// "3 MCP servers in 2 apps." With nothing to do, it also says that none keeps a key in plain text.
    static func headline(_ all: [IntegrationsResponse.Server]) -> String {
        let apps = Set(all.compactMap(\.app)).count
        let count = Fmt.count(all.count, "MCP server") + (apps > 0 ? " in \(Fmt.count(apps, "app"))." : ".")
        return warn(all) == nil ? count + " None keeps a key in plain text." : count
    }

    /// The amber part: "1 keeps a key in plain text.", else "1 needs a look."
    static func warn(_ all: [IntegrationsResponse.Server]) -> String? {
        let plain = all.filter { $0.status == "exposed" }.count, look = all.filter { $0.status == "check" }.count
        if plain > 0 { return plain == 1 ? "1 keeps a key in plain text." : "\(plain) keep a key in plain text." }
        return look == 0 ? nil : look == 1 ? "1 needs a look." : "\(look) need a look."
    }

    /// By server: how often Ocluso handed it its key in the last 24 hours. Only where Ocluso starts it, so only there it knows.
    private func starts(_ all: [Server]) -> [String: Int] {
        let from = Date().addingTimeInterval(-86_400)
        var out: [String: Int] = [:]
        for s in all where s.status == "protected" {
            out[s.id] = preview != nil ? Self.previewStarts[s.server] : Self.uses(s.server, entries: store.activity).filter { $0.time >= from }.count
        }
        return out
    }

    /// What needs you, one line each: a key in plain text with its move, and a settings file Ocluso couldn't read.
    @ViewBuilder private func needs(_ plain: [Server], _ broken: [Server]) -> some View {
        let tips = plain.map(tip) + broken.map(unread)
        if !tips.isEmpty {
            let shown = allNeeds ? tips : Array(tips.prefix(3))
            VStack(spacing: 0) {
                ForEach(Array(shown.enumerated()), id: \.element.id) { i, t in
                    if i > 0 { Hairline() }
                    NeedRow(need: .tip(t))
                }
                if tips.count > 3 {
                    Hairline()
                    Button { allNeeds.toggle() } label: {
                        Text(allNeeds ? "Show fewer" : "Show all \(tips.count) \u{2192}").font(.ui(size: 13)).foregroundStyle(Palette.mint)
                            .frame(maxWidth: .infinity, minHeight: S(42), alignment: .leading).padding(.horizontal, 16).contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            }
            .background(Palette.box, in: HomeTiles.shape)
            .overlay(HomeTiles.shape.strokeBorder(Palette.separator))
        }
    }

    /// "github keeps GITHUB_PERSONAL_ACCESS_TOKEN in plain text in ~/Projects/shop-api/.mcp.json" and Move.
    private func tip(_ s: Server) -> Tip {
        let keys = (s.keys ?? []).map { Outside.name($0, max: 48) }
        let what = keys.isEmpty ? "a key" : keys.count > 2 ? "\(keys.count) keys" : keys.joined(separator: " and ")
        let place = s.file.map { " in \(Outside.text(Folder.short($0), max: 70))" } ?? ""
        return Tip(id: "mcp-" + s.id, symbol: "", title: "", short: "", text: "", button: s.move != nil ? "Move\u{2026}" : "Show it", hideable: false,
                   line: (s.title, "keeps \(what) in plain text" + place), run: { [store] in
            if s.move != nil { store.sheet = .moveMCP(s) } else { Nav.shared.open(.server(s.id)) }
        })
    }

    /// "~/.cursor/mcp.json couldn't be read (not JSON)" and the way to its page, which can check again.
    private func unread(_ b: Server) -> Tip {
        let why = b.reason.flatMap { $0.isEmpty ? nil : " (\(Outside.text($0, max: 120)))" } ?? ""
        return Tip(id: "mcp-file-" + b.id, symbol: "", title: "", short: "", text: "", button: "Show it", hideable: false,
                   line: (b.file.map { Outside.text(Folder.short($0), max: 70) } ?? b.title, "couldn\u{2019}t be read" + why), run: { Nav.shared.open(.server(b.id)) })
    }

    /// A Mac where no app lists a server: what one is, and what this page does about its key.
    @ViewBuilder private func none(_ broken: [Server]) -> some View {
        let looking = store.integrations == nil && preview == nil
        MapHeadline(text: looking ? "Looking\u{2026}" : "No AI app on this Mac lists an MCP server.")
        if !looking {
            Text("An MCP server is a program an AI app starts to reach a service, such as GitHub. Its key is often written in the app\u{2019}s settings file, where any program can read it. Ocluso lists the servers here and can move such a key out of the file.")
                .font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true).frame(maxWidth: S(640), alignment: .leading)
        }
        needs([], broken)
    }

    private var hint: some View {
        PageHint("mcp", "Move a server\u{2019}s key and its settings file keeps a placeholder where the key was. The app that starts the server works as before.")
    }

    // MARK: Lanes

    /// The timeline and the table: bars are starts, a line goes from each server to its key.
    @ViewBuilder private func lanes(_ all: [Server], broken: [Server]) -> some View {
        let plain = all.filter { $0.status == "exposed" }
        let apps = Set(all.compactMap(\.app))
        VStack(alignment: .leading, spacing: 6) {
            MapHeadline(text: Self.headline(all), warn: Self.warn(all))
            if !apps.isEmpty {
                Text("Found in " + apps.sorted().joined(separator: ", ")).font(.ui(size: 13)).foregroundStyle(Palette.faint)
            }
        }
        if !plain.isEmpty {
            LazyVGrid(columns: [GridItem(.adaptive(minimum: 300), spacing: 12)], alignment: .leading, spacing: 12) {
                ForEach(plain) { s in need(s) }
            }
        }
        let keyed = sorted(all).filter { !($0.keys ?? []).isEmpty }
        if !keyed.isEmpty { diagram(keyed) }
        VStack(spacing: 0) {
            HStack {
                Text("SERVER · STARTED BY").frame(maxWidth: .infinity, alignment: .leading)
                Text("STARTS · 24 H").frame(width: 150, alignment: .leading)
                Text("ITS KEY").frame(width: 260, alignment: .leading)
            }
            .font(.ui(size: 11.5, weight: .semibold)).tracking(0.5).foregroundStyle(Palette.faint)
            .padding(.horizontal, 14).padding(.vertical, 8)
            ForEach(sorted(all)) { s in
                row(s).overlay(alignment: .top) { Palette.separator.frame(height: 1) }
            }
        }
        .background(Palette.card.fill(Palette.box))
        .overlay(Palette.card.strokeBorder(Palette.separator))
        HStack(spacing: 14) {
            LegendItem(look: .bar, text: "each time an app started the server")
            Spacer()
        }
        .font(.ui(size: 11.5))
        ForEach(broken) { b in
            Text("Couldn\u{2019}t read \(b.file.map(Folder.short) ?? b.title)\(b.reason.map { " (\($0))" } ?? "").")
                .font(.ui(size: 11.5)).foregroundStyle(Palette.amber).fixedSize(horizontal: false, vertical: true)
        }
        BackToDetailed()
        hint
    }

    /// Servers flowing into the keys they use, as on the other maps: bars are starts, a dashed red line is a
    /// key written in the app's settings file.
    private func diagram(_ servers: [Server]) -> some View {
        let now = Date()
        let rows = servers.map { s -> MapRow in
            let starts = Self.starts(s.server, entries: store.activity, now: now)
            var lane = LaneData(id: s.id, title: "\(s.heading) · \(s.appName ?? "an app")", folder: s.status == "exposed" ? (s.file.map { Folder.short($0) } ?? "") : "key in Ocluso",
                                actor: "mcp", span: .day, slots: Array(repeating: UseSlot(), count: 24), marks: [], reach: [:])
            for (i, n) in starts.enumerated() where n > 0 { lane.slots[i].uses = n; for k in s.keys ?? [] { lane.slots[i].byKey[k] = n } }
            var listed: [String: FlowStyle] = [:]
            for k in s.keys ?? [] {
                if s.status == "exposed" { listed[k] = .refused } else if starts.reduce(0, +) == 0 { listed[k] = .unused } else { lane.reach[k] = Reach(uses: starts.reduce(0, +)) }
            }
            return MapRow(lane: lane, height: 48, listed: listed, label: AnyView(LaneLabel(lane: lane, note: s.status == "exposed" ? "key in plain text" : nil, noteTone: Palette.red)
                .accessibilityElement(children: .combine).modifier(SpeaksLane(note: s.status == "exposed" ? "key in plain text" : nil))))
        }
        var where_: [String: (String, Node.Tone)] = [:]
        for s in servers { for k in s.keys ?? [] { where_[k] = s.status == "exposed" ? ("in \(s.file.map { ($0 as NSString).lastPathComponent } ?? "a settings file")", .bad) : (where_[k] ?? ("in Ocluso", .good)) } }
        let nodes = where_.keys.sorted().map { k in MapNode(id: k, name: k, state: where_[k]!.0, tone: where_[k]!.1, openTitle: store.tokens.contains { $0.name == k } ? "Open \(k)" : nil) }
        return MapBox {
            LaneMap(rows: rows, nodes: nodes, axis: axisLabels(.day, now: now), nodesTitle: "ITS KEY", now: now, focus: $focus, focusLane: $focusLane, open: { n in nav.open(.key(n.id)) })
        } foot: {
            LegendItem(look: .bar, text: "each time an app started it")
            LegendItem(look: .refused, text: "key written in the app's settings file")
        }
    }

    /// Plain keys first, then those to look at, then those Ocluso hands over, then the rest; by name.
    private func sorted(_ all: [Server]) -> [Server] {
        let rank = ["exposed": 0, "check": 1, "protected": 2, "no_key": 3]
        return all.sorted { (rank[$0.status] ?? 4, $0.server, $0.app ?? "") < (rank[$1.status] ?? 4, $1.server, $1.app ?? "") }
    }

    private func need(_ s: Server) -> some View {
        let keys = (s.keys ?? []).joined(separator: ", ")
        return VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                RoundedRectangle(cornerRadius: 2).fill(Palette.red).frame(width: 9, height: 9)
                Text("\(s.title) keeps \(keys.isEmpty ? "a key" : keys) in plain text").font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(2)
            }
            Text((s.file.map { "In \(Folder.short($0))" } ?? "In its settings file") + (s.appName.map { ", read by \($0)" } ?? "") + (s.in_git == true ? ". Git has the file too." : "."))
                .font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
            if s.move != nil {
                Button("Move key…") { store.sheet = .moveMCP(s) }.buttonStyle(MintButton())
            } else if let f = s.fix, !f.isEmpty {
                Text(f).font(.ui(size: 13, design: .monospaced)).foregroundStyle(Palette.soft).textSelection(.enabled)
            }
        }
        .padding(14).frame(maxWidth: .infinity, alignment: .leading)
        .background(Palette.card.fill(Palette.box))
        .overlay(Palette.card.strokeBorder(Palette.red.opacity(0.45)))
    }

    private func row(_ s: Server) -> some View {
        let look: (String, Color) = switch s.status {
        case "exposed": ("Key in plain text", Palette.red)
        case "protected": ("Key in Ocluso", Palette.green)
        case "check": ("Check it", Palette.amber)
        default: ("Needs no key", Palette.faint)
        }
        let starts = Self.starts(s.server, entries: store.activity)
        return HStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 3) {
                Text("\(s.heading) · \(s.appName ?? "an app")").font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.middle)
                HStack(spacing: 6) {
                    Text(look.0).font(.ui(size: 11.5, weight: .medium)).foregroundStyle(look.1)
                        .padding(.horizontal, 6).frame(height: 18).background(look.1.opacity(0.12), in: RoundedRectangle(cornerRadius: 4))
                    if let f = s.folder { Text(Folder.short(f)).font(.ui(size: 11.5)).foregroundStyle(Palette.faint).lineLimit(1).truncationMode(.middle) }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            HStack(alignment: .bottom, spacing: 2) {
                ForEach(starts.indices, id: \.self) { i in
                    RoundedRectangle(cornerRadius: 1).fill(starts[i] > 0 ? Palette.bar : Palette.track)
                        .frame(width: 4, height: starts[i] > 0 ? min(20, 4 + CGFloat(starts[i]) * 4) : 1)
                }
            }
            .frame(width: 150, height: 22, alignment: .bottomLeading)
            .help(starts.reduce(0, +) == 0 ? "Ocluso saw no start today" : "Started \(Fmt.count(starts.reduce(0, +), "time")) today")
            Group {
                if let k = s.keys, !k.isEmpty {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(k.joined(separator: ", ")).font(.ui(size: 13, weight: .medium, design: .monospaced)).foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.middle)
                        Text(s.status == "exposed" ? "in \(s.file.map { ($0 as NSString).lastPathComponent } ?? "its settings file")" : "handed over by Ocluso")
                            .font(.ui(size: 11.5)).foregroundStyle(s.status == "exposed" ? Palette.red : Palette.faint)
                    }
                } else {
                    Text("—").font(.ui(size: 11.5)).foregroundStyle(Palette.faint)
                }
            }
            .frame(width: 260, alignment: .leading)
        }
        .padding(.horizontal, 14).padding(.vertical, 10)
        .accessibilityElement(children: .combine)
    }

    /// Each time Ocluso handed this server its key.
    static func uses(_ server: String, entries: [AuditEntry]) -> [AuditEntry] {
        entries.filter { $0.via == "mcp-server" && $0.event == "access" && ($0.command ?? "").contains(server) }
    }

    /// Starts per hour over the last day: each time Ocluso handed this server its key.
    static func starts(_ server: String, entries: [AuditEntry], now: Date = Date()) -> [Int] {
        var out = Array(repeating: 0, count: 24)
        let start = now.addingTimeInterval(-86_400)
        for e in uses(server, entries: entries) where e.time >= start {
            out[min(23, max(0, Int(e.time.timeIntervalSince(start) / 3600)))] += 1
        }
        return out
    }
}
