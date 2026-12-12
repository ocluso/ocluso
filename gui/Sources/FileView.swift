import SwiftUI

/// Mirrors `ocluso view FILE --json`: a settings file with its keys as dots. The app never reads these files itself.
struct FileShown: Codable, Equatable {
    struct Line: Codable, Hashable { var n: Int; var text: String }
    struct Span: Codable, Hashable { var from: Int; var to: Int }
    struct Record: Codable, Equatable { var at: Date; var what: String; var change: FileChange }
    var file: String
    var kind: String // env | shell | config
    var total: Int
    var focus: Span? // the server asked for
    var lines: [Line]
    var changes: [Record]? // what Ocluso changed in it, the newest first
}

/// What happens to a file, or did. In a long file the lines far from any change are left out.
struct FileChange: Codable, Equatable {
    struct Line: Codable, Hashable { var op: String; var old: Int?; var new: Int?; var text: String }
    var lines: [Line]
    var added: Int
    var removed: Int

    var before: [CodeRow] { lines.filter { $0.op != "+" }.map { CodeRow(number: $0.old, op: $0.op, text: $0.text) } }
    var after: [CodeRow] { lines.filter { $0.op != "-" }.map { CodeRow(number: $0.new, op: $0.op, text: $0.text) } }
    /// The lines that change, with three around them.
    var changes: [CodeRow] {
        let near = 3
        var keep = IndexSet()
        for (i, l) in lines.enumerated() where l.op != " " { keep.insert(integersIn: max(0, i - near)...min(lines.count - 1, i + near)) }
        return keep.map { let l = lines[$0]; return CodeRow(number: l.op == "-" ? l.old : l.new, op: l.op, text: l.text, old: l.old) }
    }
    var summary: String { added == removed ? "\(Fmt.count(added, "line")) \(added == 1 ? "changes" : "change")" : [removed > 0 ? "\(removed) removed" : "", added > 0 ? "\(added) added" : ""].filter { !$0.isEmpty }.joined(separator: ", ") }
}

/// One line of code to show.
struct CodeRow: Hashable {
    var number: Int?
    var op = " " // " ", "-" or "+"
    var text: String
    var old: Int?
}

/// Lines of a file with their numbers; removed ones red, added ones green. Long lines scroll sideways together.
struct CodeLines: View {
    let rows: [CodeRow]
    var signs = false // a − or + in front, for changes in one column
    var maxHeight: CGFloat = 380

    private static let line: CGFloat = 19
    var body: some View {
        let digits = max(2, String(rows.compactMap(\.number).max() ?? 0).count)
        GeometryReader { g in
            ScrollView([.vertical, .horizontal]) {
                LazyVStack(alignment: .leading, spacing: 0) {
                    ForEach(Array(rows.enumerated()), id: \.offset) { i, r in
                        if i > 0, jumps(rows[i - 1], r) {
                            Text("\u{22EF}").font(.ui(size: 11)).foregroundStyle(Theme.faint).frame(height: S(Self.line)).padding(.leading, 12).accessibilityLabel("Some lines left out")
                        }
                        row(r, digits)
                    }
                }
                .padding(.vertical, 6).frame(minWidth: g.size.width, alignment: .leading)
            }
        }
        // A long line can bring a scroll bar, which must not cover the last one.
        .frame(height: min(S(Self.line) * CGFloat(rows.count + gaps) + 14 + (rows.contains { $0.text.count > 70 } ? 14 : 0), maxHeight))
        .textSelection(.enabled)
    }

    private var gaps: Int { zip(rows, rows.dropFirst()).filter { jumps($0, $1) }.count }
    private func jumps(_ a: CodeRow, _ b: CodeRow) -> Bool {
        guard a.op == " ", b.op == " ", let x = a.number, let y = b.number else { return false }
        return y > x + 1
    }

    private func row(_ r: CodeRow, _ digits: Int) -> some View {
        HStack(spacing: 0) {
            Text(r.number.map(String.init) ?? "").foregroundStyle(Theme.faint).frame(width: S(CGFloat(digits) * 7.5 + 14), alignment: .trailing).accessibilityHidden(true)
            if signs { Text(r.op == "-" ? "\u{2212}" : r.op).foregroundStyle(r.op == "-" ? Theme.bad : Theme.good).frame(width: S(20)).accessibilityLabel(r.op == "-" ? "Removed" : (r.op == "+" ? "Added" : "")) }
            else { Spacer().frame(width: 12) }
            Self.text(r.text.replacingOccurrences(of: "\t", with: "    ")).fixedSize().padding(.trailing, 14)
            Spacer(minLength: 0)
        }
        .font(.ui(size: 11.5, design: .monospaced)).frame(height: S(Self.line)).frame(maxWidth: .infinity, alignment: .leading)
        .background { Rectangle().fill(r.op == "-" ? Theme.bad.opacity(0.1) : (r.op == "+" ? Theme.good.opacity(0.1) : .clear)) }
    }

    /// Hidden keys are fainter than what the file really says.
    static func text(_ s: String) -> Text {
        s.components(separatedBy: "••••••••").enumerated().reduce(Text("")) { t, p in
            t + (p.offset > 0 ? Text("••••••••").foregroundColor(Theme.faint) : Text("")) + Text(p.element).foregroundColor(Theme.ink)
        }
    }
}

/// The bar on top of a file: its path, a word about it, and what can be done.
private struct FileBar<Trailing: View>: View {
    let path: String
    let note: String
    @ViewBuilder var trailing: Trailing
    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: "doc.text").font(.ui(size: 12)).foregroundStyle(Theme.soft).accessibilityHidden(true)
            Text(Folder.short(path)).font(.ui(size: 12, design: .monospaced)).foregroundStyle(Theme.ink).lineLimit(1).truncationMode(.middle).textSelection(.enabled).help(path)
            if !note.isEmpty { Text(note).font(.ui(size: 12)).foregroundStyle(Theme.soft).lineLimit(1).fixedSize() }
            Spacer(minLength: 8)
            trailing
        }
        .padding(.leading, 12).padding(.trailing, 8).frame(minHeight: S(38))
    }
}

/// Before, after, or only what changes: one column, so it fits any width.
struct ChangeView: View {
    let path: String
    let change: FileChange
    var maxHeight: CGFloat = 300
    @State private var picked = 2
    var body: some View {
        VStack(spacing: 0) {
            FileBar(path: path, note: change.summary) { ViewSwitch(choices: ["Before", "After", "Changes"], picked: $picked) }
            Hairline()
            CodeLines(rows: picked == 0 ? change.before : (picked == 1 ? change.after : change.changes), signs: picked == 2, maxHeight: maxHeight)
        }
        .card()
    }
}

/// A settings file on a page: the lines that matter first, then the whole file, and what Ocluso changed in it. Read only.
struct FileCard: View {
    let path: String
    var server: String?
    var folder: String? // with server: the project it was added for
    var tall = false // in a window of its own
    var looked = false // the user has let Ocluso look in this folder already
    @EnvironmentObject var store: TokenStore
    @State private var shown: FileShown?
    @State private var problem: String?
    @State private var asked = false // in a folder macOS guards, only after a click
    @State private var whole = false
    @State private var view = 0 // the file, or what changed
    @State private var which = 0 // which change

    private var waits: Bool {
        let dir = Folder.short((path as NSString).deletingLastPathComponent)
        return !asked && !looked && dir != "~" && Folder.isPrivate(dir) // the home folder's own files need no leave
    }

    var body: some View {
        VStack(spacing: 0) {
            FileBar(path: path, note: note) {
                if let c = shown?.changes, !c.isEmpty { ViewSwitch(choices: ["File", "What changed"], picked: $view) }
                Button("Open in Editor") { Self.edit(path) }.buttonStyle(PillButton()).help("Opens the real file, with its keys, in your editor")
                Button { Nav.reveal(path) } label: { Image(systemName: "folder") }.buttonStyle(IconButton()).help("Show in Finder").accessibilityLabel("Show in Finder")
            }
            if waits {
                Hairline()
                HStack(spacing: 10) {
                    Text("macOS may ask before Ocluso looks in this folder.").font(.ui(size: 12.5)).foregroundStyle(Theme.soft)
                    Spacer(minLength: 8)
                    Button("Show the File") { asked = true }.buttonStyle(PillButton())
                }
                .padding(12)
            } else if let p = problem {
                Hairline()
                Text(KeyWords.sentence(p)).font(.ui(size: 12.5)).foregroundStyle(Theme.soft).fixedSize(horizontal: false, vertical: true).frame(maxWidth: .infinity, alignment: .leading).padding(12)
            } else if let s = shown {
                Hairline()
                if view == 1, let c = s.changes, c.indices.contains(which) { changed(c) } else { file(s) }
            }
        }
        .card()
        .task(id: "\(path) \(server ?? "") \(asked) \(store.activityRevision)") { if !waits { await load() } }
    }

    private var note: String {
        guard view == 0, let s = shown else { return "" }
        if let f = s.focus, !whole { return f.from == f.to ? "line \(f.from)" : "lines \(f.from)\u{2013}\(f.to)" }
        return Fmt.count(s.total, "line")
    }

    @ViewBuilder private func file(_ s: FileShown) -> some View {
        let part = s.focus.map { f in s.lines.filter { $0.n >= f.from && $0.n <= f.to } }
        let lines = whole || part == nil ? s.lines : part!
        if lines.isEmpty { Text("The file is empty.").font(.ui(size: 12.5)).foregroundStyle(Theme.soft).frame(maxWidth: .infinity, alignment: .leading).padding(12) }
        else { CodeLines(rows: lines.map { CodeRow(number: $0.n, text: $0.text) }, maxHeight: tall ? 520 : 380) }
        if part != nil, s.total > (part?.count ?? 0) || lines.count < s.total {
            Hairline()
            HStack(spacing: 10) {
                if part != nil { Button(whole ? "Show only this server" : "Show the whole file (\(Fmt.count(s.total, "line")))") { whole.toggle() }.buttonStyle(LinkButton()) }
                if whole || part == nil, lines.count < s.total { Text("Lines \(lines.first?.n ?? 0)\u{2013}\(lines.last?.n ?? 0) of \(s.total)").font(.ui(size: 12)).foregroundStyle(Theme.soft) }
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 12).frame(minHeight: S(34))
        }
    }

    @ViewBuilder private func changed(_ c: [FileShown.Record]) -> some View {
        let r = c[which]
        HStack(spacing: 8) {
            Text(Outside.text(r.what, max: 120)).font(.ui(size: 12.5, weight: .medium)).foregroundStyle(Theme.ink).lineLimit(1).truncationMode(.middle)
            Text(Fmt.ago(r.at)).font(.ui(size: 12)).foregroundStyle(Theme.soft).fixedSize().help(r.at.formatted(date: .abbreviated, time: .shortened))
            Spacer(minLength: 8)
            if c.count > 1 {
                Text("\(which + 1) of \(c.count)").font(.ui(size: 12)).monospacedDigit().foregroundStyle(Theme.soft)
                Button { which += 1 } label: { Image(systemName: "chevron.left") }.buttonStyle(IconButton()).disabled(which == c.count - 1).help("The change before this one").accessibilityLabel("Older change")
                Button { which -= 1 } label: { Image(systemName: "chevron.right") }.buttonStyle(IconButton()).disabled(which == 0).help("The change after this one").accessibilityLabel("Newer change")
            }
        }
        .padding(.leading, 12).padding(.trailing, 8).frame(minHeight: S(36))
        Hairline()
        CodeLines(rows: r.change.changes, signs: true, maxHeight: tall ? 520 : 380)
    }

    private func load() async {
        let r = await CLI.run(["view", path, "--json"] + (server.map { ["--server", $0] } ?? []) + (folder.flatMap { $0.isEmpty ? nil : ["--folder", $0] } ?? []), timeout: 20)
        guard !Task.isCancelled else { return }
        if let s = r.json(FileShown.self) {
            if s != shown { shown = s; which = 0; if s.changes?.isEmpty != false { view = 0 } }
            problem = nil
        } else {
            shown = nil
            problem = r.message.contains("unknown command") ? "Update the ocluso command to see files here" : r.message
        }
    }

    /// The file's own app; TextEdit where there is none, and where opening would run it.
    static func edit(_ path: String) {
        let url = URL(fileURLWithPath: Folder.full(path))
        let textEdit = URL(fileURLWithPath: "/System/Applications/TextEdit.app")
        var app = NSWorkspace.shared.urlForApplication(toOpen: url) ?? textEdit
        let id = Bundle(url: app)?.bundleIdentifier?.lowercased() ?? ""
        if ["terminal", "iterm", "ghostty", "warp", "kitty", "wezterm", "alacritty", "ocluso"].contains(where: { id.contains($0) }) { app = textEdit }
        NSWorkspace.shared.open([url], withApplicationAt: app, configuration: NSWorkspace.OpenConfiguration())
    }
}

/// A file in a sheet, from a list that has no room for it.
struct FileSheet: View {
    let path: String
    var server: String?
    @Environment(\.dismiss) private var dismiss
    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            PageHeader(title: (path as NSString).lastPathComponent, text: "Keys show as dots, and nothing here can change the file") { SymbolMark(symbol: "doc.text.fill", size: 40) } action: { EmptyView() }
            FileCard(path: path, server: server, tall: true)
            HStack { Spacer(); Button("Done") { dismiss() }.keyboardShortcut(.cancelAction).buttonStyle(MainButton()) }.controlSize(.large)
        }
        .padding(22).frame(width: 760).fixedSize(horizontal: false, vertical: true).background(Theme.paper)
    }
}

/// The diff `ocluso setup --diff` prints, for the same viewer: a file after each "# [tool] action path".
struct SetupDiff: Identifiable {
    let id: Int
    let title: String
    var rows: [CodeRow] = []

    static func parse(_ text: String) -> [SetupDiff] {
        var out: [SetupDiff] = []
        var old = 0, new = 0
        for l in text.split(separator: "\n", omittingEmptySubsequences: false).map(String.init) {
            if l.hasPrefix("# [") { out.append(SetupDiff(id: out.count, title: String(l.dropFirst(2)))); continue }
            guard !out.isEmpty, !l.hasPrefix("--- "), !l.hasPrefix("+++ ") else { continue }
            if l.hasPrefix("@@ ") {
                let n = l.split(whereSeparator: { !$0.isNumber }).compactMap { Int($0) }
                if n.count >= 3 { old = n[0]; new = l.contains("+") ? Int(l.split(separator: "+")[1].prefix { $0.isNumber }) ?? n[2] : n[2] }
                continue
            }
            let i = out.count - 1
            switch l.first {
            case "+": out[i].rows.append(CodeRow(number: new, op: "+", text: String(l.dropFirst()))); new += 1
            case "-": out[i].rows.append(CodeRow(number: old, op: "-", text: String(l.dropFirst()))); old += 1
            case " ": out[i].rows.append(CodeRow(number: new, text: String(l.dropFirst()))); old += 1; new += 1
            default: continue
            }
        }
        return out
    }
}
