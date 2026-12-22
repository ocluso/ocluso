import SwiftUI

/// The MCP servers that AI apps on this Mac start, as the canvas's MCP board draws them: how many,
/// which hold a key in plain text (each with the move that fixes it), and one row per server with
/// its app, how it runs, the starts ocluso saw over a day, and its key.
struct MCPPage: View {
    var preview: [IntegrationsResponse.Server]? // the previews' servers, instead of the CLI's
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @State private var focus: String?
    @State private var focusLane: String?

    private typealias Server = IntegrationsResponse.Server

    var body: some View {
        let all = (preview ?? store.integrations?.mcp_servers ?? []).filter { !$0.isWholeFile }
        let broken = (store.integrations?.mcp_servers ?? []).filter(\.isWholeFile)
        let plain = all.filter { $0.status == "exposed" }
        let apps = Set(all.compactMap(\.app))
        Scroll {
            VStack(alignment: .leading, spacing: 16) {
                VStack(alignment: .leading, spacing: 6) {
                    (Text("\(Fmt.count(all.count, "MCP server")) in \(Fmt.count(apps.count, "app")). ").foregroundColor(Palette.ink)
                     + Text(plain.isEmpty ? "None keeps a key in plain text." : plain.count == 1 ? "1 keeps a key in plain text." : "\(plain.count) keep a key in plain text.")
                        .foregroundColor(plain.isEmpty ? Palette.green : Palette.red))
                        .font(.ui(size: 24, weight: .semibold)).fixedSize(horizontal: false, vertical: true).accessibilityAddTraits(.isHeader)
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
                if all.isEmpty {
                    Text(store.integrations == nil ? "Looking…" : "No AI app on this Mac lists an MCP server.").font(.ui(size: 13)).foregroundStyle(Palette.faint)
                } else {
                    VStack(spacing: 0) {
                        HStack {
                            Text("SERVER · STARTED BY").frame(maxWidth: .infinity, alignment: .leading)
                            Text("STARTS · 24 H").frame(width: 150, alignment: .leading)
                            Text("ITS KEY").frame(width: 260, alignment: .leading)
                        }
                        .font(.ui(size: 11.5, weight: .semibold)).tracking(0.5).foregroundStyle(Palette.faint)
                        .padding(.horizontal, 14).padding(.vertical, 8)
                        ForEach(Array(sorted(all).enumerated()), id: \.element.id) { i, s in
                            row(s).overlay(alignment: .top) { if i >= 0 { Palette.separator.frame(height: 1) } }
                        }
                    }
                    .background(Palette.card.fill(Palette.box))
                    .overlay(Palette.card.strokeBorder(Palette.separator))
                    HStack(spacing: 14) {
                        LegendItem(look: .bar, text: "each time an app started the server")
                        Spacer()
                    }
                    .font(.ui(size: 11.5))
                }
                ForEach(broken) { b in
                    Text("Couldn't read \(b.file.map(Folder.short) ?? b.title)\(b.reason.map { " (\($0))" } ?? "").")
                        .font(.ui(size: 11.5)).foregroundStyle(Palette.amber).fixedSize(horizontal: false, vertical: true)
                }
                if !all.isEmpty, preview == nil {
                    PageHint("mcp", "Move a server\u{2019}s key and its settings file keeps a placeholder where the key was. The app that starts the server works as before.")
                }
            }
            .padding(.horizontal, 28).padding(.vertical, 20)
            .frame(maxWidth: S(1120), alignment: .leading).frame(maxWidth: .infinity)
        }
    }

    /// Servers flowing into the keys they use, as on the other maps: bars are starts, a dashed red line is a
    /// key written in the app's settings file.
    private func diagram(_ servers: [Server]) -> some View {
        let now = Date()
        let rows = servers.map { s -> MapRow in
            let starts = Self.starts(s.server, entries: store.activity, now: now)
            var lane = LaneData(id: s.id, title: "\(s.title) · \(s.appName ?? "an app")", folder: s.status == "exposed" ? (s.file.map { Folder.short($0) } ?? "") : "key in ocluso",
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
        for s in servers { for k in s.keys ?? [] { where_[k] = s.status == "exposed" ? ("in \(s.file.map { ($0 as NSString).lastPathComponent } ?? "a settings file")", .bad) : (where_[k] ?? ("in ocluso", .good)) } }
        let nodes = where_.keys.sorted().map { k in MapNode(id: k, name: k, state: where_[k]!.0, tone: where_[k]!.1, openTitle: store.tokens.contains { $0.name == k } ? "Open \(k)" : nil) }
        return MapBox {
            LaneMap(rows: rows, nodes: nodes, axis: axisLabels(.day, now: now), nodesTitle: "ITS KEY", now: now, focus: $focus, focusLane: $focusLane, open: { n in nav.open(.key(n.id)) })
        } foot: {
            LegendItem(look: .bar, text: "each time an app started it")
            LegendItem(look: .refused, text: "key written in the app's settings file")
        }
    }

    /// Plain keys first, then those ocluso hands over, then the rest; by name.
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
        case "protected": ("Key in ocluso", Palette.green)
        case "check": ("Check it", Palette.amber)
        default: ("Needs no key", Palette.faint)
        }
        let starts = Self.starts(s.server, entries: store.activity)
        return HStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 3) {
                Text("\(s.title) · \(s.appName ?? "an app")").font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.middle)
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
                        Text(s.status == "exposed" ? "in \(s.file.map { ($0 as NSString).lastPathComponent } ?? "its settings file")" : "handed over by ocluso")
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

    /// Each time ocluso handed this server its key.
    static func uses(_ server: String, entries: [AuditEntry]) -> [AuditEntry] {
        entries.filter { $0.via == "mcp-server" && $0.event == "access" && ($0.command ?? "").contains(server) }
    }

    /// Starts per hour over the last day: each time ocluso handed this server its key.
    static func starts(_ server: String, entries: [AuditEntry], now: Date = Date()) -> [Int] {
        var out = Array(repeating: 0, count: 24)
        let start = now.addingTimeInterval(-86_400)
        for e in uses(server, entries: entries) where e.time >= start {
            out[min(23, max(0, Int(e.time.timeIntervalSince(start) / 3600)))] += 1
        }
        return out
    }
}
