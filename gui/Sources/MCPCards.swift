import SwiftUI

// MCP servers, words first: one card per server an AI app starts, saying which app starts it and where its key
// is kept. The one you click opens in place across the page and draws the only line on it: the server and its key.

/// The cards, two to a row where they fit. The open one takes a row of its own, where its row was.
struct ServerCards: View {
    let servers: [IntegrationsResponse.Server]
    /// By server: how often Ocluso handed it its key in the last 24 hours. Without an entry, Ocluso can't know.
    let starts: [String: Int]
    @Binding var open: String?
    @ObservedObject private var nav = Nav.shared

    var body: some View {
        let width = min(nav.width, S(1120)) - 56
        let cols = servers.count > 1 && width >= 2 * S(400) + 12 ? 2 : 1 // a lone server has the row to itself
        let opened = servers.first { $0.id == open }
        let rest = servers.filter { $0.id != open }
        let rows = stride(from: 0, to: rest.count, by: cols).map { Array(rest[$0..<min($0 + cols, rest.count)]) }
        // Where its row was, so the page doesn't jump away from the click.
        let at = servers.firstIndex { $0.id == open }.map { min($0 / cols, rows.count) }
        VStack(spacing: 12) {
            ForEach(Array(rows.enumerated()), id: \.offset) { i, row in
                if i == at, let o = opened { card(o, open: true) }
                HStack(alignment: .top, spacing: 12) {
                    ForEach(row) { card($0, open: false) }
                    ForEach(0..<(cols - row.count), id: \.self) { _ in Color.clear.frame(maxWidth: .infinity).frame(height: 1) }
                }
                .fixedSize(horizontal: false, vertical: true)
            }
            if at == rows.count, let o = opened { card(o, open: true) }
        }
    }

    private func card(_ s: IntegrationsResponse.Server, open isOpen: Bool) -> some View {
        ServerCard(server: s, starts: starts[s.id], isOpen: isOpen) {
            withMotion { open = isOpen ? nil : s.id }
        }
    }
}

/// One server: the app that starts it, and in a sentence which key it has and where that key is kept. Open, it
/// draws the server and its key as one line, and leads to its file, its key and its own page.
struct ServerCard: View {
    typealias Server = IntegrationsResponse.Server
    let server: Server
    /// How often Ocluso handed it its key in the last 24 hours. nil where Ocluso can't know.
    let starts: Int?
    let isOpen: Bool
    let toggle: () -> Void
    @EnvironmentObject private var store: TokenStore
    @ObservedObject private var nav = Nav.shared

    private static let shape = RoundedRectangle(cornerRadius: 12, style: .continuous)
    private var app: String { server.appName ?? "An app" }
    private var plain: Bool { server.status == "exposed" }
    private var needsYou: Bool { plain || server.status == "check" }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Button(action: toggle) { closed }
                .buttonStyle(.plain)
                .accessibilityElement(children: .combine)
                .accessibilityHint(isOpen ? "Closes it" : "Shows its key and what you can do")
                .accessibilityAddTraits(isOpen ? [.isButton, .isSelected] : .isButton)
            if isOpen { opened.padding(.horizontal, 16).padding(.bottom, 16).transition(.opacity) }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .background(Palette.box, in: Self.shape)
        .overlay(Self.shape.strokeBorder(isOpen ? Palette.mintEdge : needsYou ? Palette.amberEdge : Palette.separator))
        .modifier(Lift(on: !isOpen))
    }

    // MARK: Closed

    private var closed: some View {
        HStack(alignment: .top, spacing: 12) {
            // The app that starts it, as its mark.
            ToolMark(id: app.lowercased().replacingOccurrences(of: " ", with: "-"), size: 28).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 8) {
                    Text(server.heading).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.middle)
                    StateChip(text: Self.state(server).0, tone: Self.state(server).1)
                    Spacer(minLength: 0)
                }
                says.font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true).multilineTextAlignment(.leading)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .topLeading)
        .contentShape(Rectangle())
    }

    /// "Key in plain text", "Key in Ocluso", "Needs a look", "No key".
    static func state(_ s: Server) -> (String, Node.Tone) {
        switch s.status {
        case "exposed": ("Key in plain text", .warn)
        case "protected": ("Key in Ocluso", .good)
        case "check": ("Needs a look", .warn)
        default: ("No key", .quiet)
        }
    }

    /// The keys written in its file, or those Ocluso starts it with.
    private var keys: [String] {
        let k = plain ? (server.keys ?? []) : (server.tokens ?? [])
        return k.isEmpty ? (server.keys ?? []) : k
    }

    private func named(_ names: [String]) -> Text {
        names.prefix(3).enumerated().reduce(Text("")) { acc, x in
            acc + Text(x.offset == 0 ? "" : x.offset == names.count - 1 ? " and " : ", ") + Text(Outside.name(x.element, max: 48)).font(.mono(size: 13))
        } + Text(names.count > 3 ? " and \(names.count - 3) more" : "")
    }

    /// "Claude Code starts it in shop-api. Its key is GITHUB_PERSONAL_ACCESS_TOKEN."
    private var says: Text {
        // The project it belongs to. Your home folder is no project.
        let folder: String? = server.folder.flatMap { $0.isEmpty || Folder.short($0) == "~" ? nil : Outside.text(Folder.name($0), max: 40) }
        let lead = Text("\(app) starts it\(folder.map { " in \($0)" } ?? "").")
        switch server.status {
        case "exposed":
            // The line above the cards says that it is in plain text, and in which file: here only its name.
            return keys.isEmpty ? lead : lead + Text(keys.count == 1 ? " Its key is " : " Its keys are ") + named(keys) + Text(".")
        case "protected":
            let kept = keys.isEmpty ? Text(" Ocluso keeps its key and hands it over at each start.")
                : Text(keys.count == 1 ? " Ocluso keeps its key " : " Ocluso keeps its keys ") + named(keys) + Text(keys.count == 1 ? " and hands it over at each start." : " and hands them over at each start.")
            let today: String = starts.map { $0 == 0 ? " Not started today." : " Started \(Fmt.count($0, "time")) today." } ?? ""
            return lead + kept + Text(today)
        case "check":
            return lead + Text(" " + Self.sentence(server.reason, or: "Ocluso can\u{2019}t tell whether its key is safe."))
        default:
            let note: String = server.reason.flatMap { $0.isEmpty ? nil : " " + Self.sentence($0, or: "") } ?? ""
            return lead + Text(" Its settings hold no key." + note)
        }
    }

    /// The CLI's own words as a sentence.
    private static func sentence(_ s: String?, or other: String) -> String {
        guard let s, !s.isEmpty else { return other }
        let t = KeyWords.sentence(Outside.text(s, max: 240))
        return t.hasSuffix(".") ? t : t + "."
    }

    // MARK: Open

    private var opened: some View {
        VStack(alignment: .leading, spacing: 12) {
            if !keys.isEmpty { line }
            if let a = about { a.font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true) }
            if plain, server.move == nil, let f = server.fix, !f.isEmpty {
                Text(Outside.text(f, max: 300)).font(.mono(size: 13)).foregroundStyle(Palette.soft).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
            }
            FlowRow(spacing: 8) {
                if server.move != nil {
                    Button("Move\u{2026}") { store.sheet = .moveMCP(server) }.buttonStyle(HomeButton(strong: true)).disabled(store.loadState == .cliMissing)
                        .help("Into Ocluso. The file keeps a placeholder where the key was").accessibilityLabel("Move the key of \(server.title)")
                } else if !plain, let k = (server.tokens ?? []).first(where: { n in store.tokens.contains { $0.name == n } }) {
                    Button("Show the key") { nav.open(.key(k)) }.buttonStyle(HomeButton())
                }
                if let f = server.file {
                    Button("View file") { store.sheet = .file(path: Folder.full(f), server: server.isWholeFile ? nil : server.server) }.buttonStyle(HomeButton())
                        .help("The file, with its keys as dots")
                }
                Button("Open this server") { nav.open(.server(server.id)) }.buttonStyle(HomeButton())
            }
        }
    }

    /// What the closed card leaves out: the file, git, and a package that isn't pinned.
    private var about: Text? {
        var parts: [String] = []
        if let f = server.file { parts.append("Listed in \(Outside.text(Folder.short(f), max: 70)).") }
        if plain, server.in_git == true { parts.append("Git has this file, so its history keeps the key. Replace the key after moving it.") }
        if plain, server.move == nil { parts.append(Self.sentence(server.reason, or: "Ocluso can\u{2019}t move this key for you.")) }
        if let p = server.package, !p.pinned { parts.append("It isn\u{2019}t pinned to a version, so it runs whatever its registry serves at each start.") }
        return parts.isEmpty ? nil : Text(parts.joined(separator: " "))
    }

    /// The server, and a line to each key it has: mint where Ocluso keeps the key, dashed amber where it is in plain text.
    private var line: some View {
        let top = Array(keys.prefix(4)), more = keys.count - top.count
        let boxH = S(44), gap: CGFloat = 6, n = top.count + (more > 0 ? 1 : 0)
        let height = CGFloat(n) * boxH + CGFloat(max(n - 1, 0)) * gap
        let colour: Color = plain ? Palette.amberFill : server.status == "protected" ? Palette.mintFill : Palette.line
        let started: String = starts.map { $0 == 0 ? " \u{00B7} not today" : " \u{00B7} \(Fmt.count($0, "time")) today" } ?? ""
        return DrawnIn { t in HStack(spacing: 0) {
            box(server.heading, "started by \(app)" + started, mono: false, tone: Palette.faint, edge: Palette.separator, height: boxH)
                .frame(minWidth: 110, maxWidth: S(250))
            Canvas { ctx, size in
                for i in 0..<top.count {
                    let y = CGFloat(i) * (boxH + gap) + boxH / 2
                    var p = Path()
                    p.move(to: CGPoint(x: 2, y: size.height / 2))
                    p.addCurve(to: CGPoint(x: size.width - 2, y: y), control1: CGPoint(x: size.width * 0.55, y: size.height / 2), control2: CGPoint(x: size.width * 0.45, y: y))
                    ctx.stroke(p.trimmedPath(from: 0, to: t), with: .color(colour),
                               style: StrokeStyle(lineWidth: server.status == "protected" ? 2.5 : 1.5, lineCap: .round, dash: server.status == "protected" ? [] : [3, 4]))
                }
            }
            .frame(minWidth: 28, maxWidth: S(96)).frame(height: height).accessibilityHidden(true)
            VStack(spacing: gap) {
                ForEach(top, id: \.self) { k in key(k, height: boxH) }
                if more > 0 { Text("\(more) more").font(.ui(size: 11.5)).foregroundStyle(Palette.faint).frame(maxWidth: .infinity, minHeight: boxH, alignment: .leading).padding(.leading, 10) }
            }
            .frame(minWidth: 150, maxWidth: S(320))
        }
        .frame(maxWidth: .infinity, alignment: .leading) }
    }

    /// A key at the line's end: where it is kept. One that is in Ocluso opens its page.
    @ViewBuilder private func key(_ name: String, height: CGFloat) -> some View {
        let file: String = server.file.map { Outside.text(($0 as NSString).lastPathComponent, max: 40) } ?? "its settings file"
        let mine = !plain && store.tokens.contains { $0.name == name }
        let says = plain ? "in plain text in \(file)" : server.status == "protected" ? "kept in Ocluso" : "named in \(file)"
        let face = box(Outside.name(name, max: 60), says, mono: true, tone: plain ? Palette.amber : Palette.faint, edge: plain ? Palette.amberFill : Palette.separator, height: height)
        if mine {
            Button { nav.open(.key(name)) } label: { face.contentShape(Rectangle()) }.buttonStyle(.plain).help("Open \(name)").accessibilityLabel("\(name), \(says)")
        } else {
            face
        }
    }

    private func box(_ name: String, _ says: String, mono: Bool, tone: Color, edge: Color, height: CGFloat) -> some View {
        VStack(alignment: .leading, spacing: 1) {
            Text(name).font(mono ? .mono(size: 13, weight: .semibold) : .ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.middle)
            Text(says).font(.ui(size: 11.5)).foregroundStyle(tone).lineLimit(1).truncationMode(.middle)
        }
        .padding(.horizontal, 10).frame(maxWidth: .infinity, minHeight: height, maxHeight: height, alignment: .leading)
        .background(Palette.window, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(edge))
        .accessibilityElement(children: .combine)
    }
}
