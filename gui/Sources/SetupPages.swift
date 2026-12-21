import SwiftUI

// The pages around the setup (APP_DESIGN.md §11, canvas "Extras"): Your setup, one MCP server, the terminal, and
// an agent that isn't on this Mac. One frame for all: an icon, a headline of one fact, a chip, buttons, then cards.

/// The frame these pages share.
struct SetupPage<Icon: View, Buttons: View, Cards: View>: View {
    let head: String
    var soft = ""
    var chip: (text: String, tone: Color)?
    /// What just worked, in green.
    var done = ""
    var error: String?
    /// Simple says it in one paragraph instead of the cards.
    var simple: String?
    @ViewBuilder var icon: Icon
    @ViewBuilder var buttons: Buttons
    @ViewBuilder var cards: Cards
    @AppStorage(ViewMode.key) private var mode = ViewMode.standard

    var body: some View {
        Scroll {
            VStack(alignment: .leading, spacing: 14) {
                HStack(alignment: .center, spacing: 16) {
                    icon.frame(width: 40, height: 40)
                    VStack(alignment: .leading, spacing: 8) {
                        (Text(head).foregroundColor(Palette.ink) + Text(soft.isEmpty ? "" : " " + soft).foregroundColor(Palette.faint))
                            .font(.ui(size: 23, weight: .bold)).fixedSize(horizontal: false, vertical: true).accessibilityAddTraits(.isHeader)
                        if let c = chip {
                            HStack(spacing: 6) {
                                Circle().fill(c.tone).frame(width: 7, height: 7)
                                Text(c.text).font(.ui(size: 11.5)).foregroundStyle(c.tone).lineLimit(1)
                            }
                            .padding(.horizontal, 9).frame(height: 22).background(c.tone.opacity(0.13), in: Capsule())
                        }
                    }
                    Spacer(minLength: 8)
                    HStack(spacing: 8) { buttons }
                }
                if !done.isEmpty { Text(done).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.green) }
                if let e = error { InlineError(text: e) }
                if mode == .simple, let s = simple {
                    Text(s).font(.ui(size: 14)).foregroundStyle(Palette.ink).lineSpacing(3).fixedSize(horizontal: false, vertical: true)
                        .padding(16).frame(maxWidth: .infinity, alignment: .leading)
                        .background(Palette.box, in: Palette.card).overlay(Palette.card.strokeBorder(Palette.separator))
                } else { cards }
            }
            .padding(.horizontal, 28).padding(.vertical, 20)
            .frame(maxWidth: S(1120), alignment: .leading).frame(maxWidth: .infinity)
        }
    }
}

/// A titled card of rows.
struct SetupCard<Rows: View>: View {
    let title: String
    var link: (title: String, run: () -> Void)?
    @ViewBuilder var rows: Rows
    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .firstTextBaseline) {
                Text(title).font(.ui(size: 14, weight: .semibold)).foregroundStyle(Palette.ink).accessibilityAddTraits(.isHeader)
                Spacer(minLength: 8)
                if let l = link { MapLink(title: l.title, run: l.run) }
            }
            .padding(.top, 12).padding(.bottom, 2)
            _VariadicView.Tree(Lined()) { rows }
        }
        .padding(.horizontal, 16).padding(.bottom, 6)
        .background(Palette.box, in: Palette.card).overlay(Palette.card.strokeBorder(Palette.separator))
    }
    private struct Lined: _VariadicView_MultiViewRoot {
        func body(children: _VariadicView.Children) -> some View {
            ForEach(Array(children.enumerated()), id: \.element.id) { i, child in
                if i > 0 { Palette.separator.frame(height: 1) }
                child
            }
        }
    }
}

/// One row: a mark, what it is, one line on it, and at most one thing to do.
struct SetupRow<Trailing: View>: View {
    enum Mark { case bad, warn, good, off, busy, none }
    var mark = Mark.none
    let title: String
    var sub = ""
    var mono = false
    var warn = false
    var info: String?
    @ViewBuilder var trailing: Trailing

    var body: some View {
        HStack(spacing: 12) {
            Group {
                switch mark {
                case .bad: Circle().fill(Palette.red).frame(width: 9, height: 9).accessibilityLabel("Broken")
                case .warn: Image(systemName: "exclamationmark.triangle.fill").font(.ui(size: 11)).foregroundStyle(Palette.amber).accessibilityLabel("Needs a look")
                case .good: Image(systemName: "checkmark").font(.ui(size: 11, weight: .bold)).foregroundStyle(Palette.green).accessibilityLabel("Fine")
                case .off: Circle().strokeBorder(Palette.faint, lineWidth: 1.5).frame(width: 10, height: 10).accessibilityLabel("Not set up")
                case .busy: ProgressView().controlSize(.small)
                case .none: Color.clear
                }
            }
            .frame(width: 20)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(title).font(mono ? .mono(size: 12.5, weight: .medium) : .ui(size: 13, weight: .medium)).foregroundStyle(Palette.ink)
                    if let info { InfoDot(info) }
                }
                if !sub.isEmpty { Text(sub).font(.ui(size: 12.5)).foregroundStyle(warn ? Palette.amber : Palette.faint).textSelection(.enabled) }
            }
            .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 8)
            trailing
        }
        .padding(.vertical, 10)
        .accessibilityElement(children: .contain)
    }
}

extension SetupRow where Trailing == EmptyView {
    init(mark: Mark = .none, title: String, sub: String = "", mono: Bool = false, warn: Bool = false, info: String? = nil) {
        self.init(mark: mark, title: title, sub: sub, mono: mono, warn: warn, info: info) { EmptyView() }
    }
}

/// A command to run yourself, in one line with Copy.
struct CopyCommand: View {
    let command: String
    @State private var copied = false
    var body: some View {
        HStack(spacing: 8) {
            Text(command).font(.mono(size: 11.5)).foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.middle).textSelection(.enabled).help(command)
            Button(copied ? "Copied" : "Copy") {
                Copier.copy(command)
                copied = true
                DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { copied = false }
            }
            .buttonStyle(PillButton())
        }
        .padding(.leading, 10).padding(.trailing, 4).frame(height: 30).frame(maxWidth: 420)
        .background(Palette.field, in: RoundedRectangle(cornerRadius: 7, style: .continuous))
    }
}

/// Puts words, never a key, on the clipboard.
enum Copier {
    static func copy(_ s: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(s, forType: .string)
    }
}

// MARK: - Your setup

/// What the app does about something `ocluso doctor` found. Only commands named here are ever run: a check's own
/// `fix` is text, so anything else is shown to copy.
@MainActor enum SetupFix: Equatable {
    case run([String]), connect, permissions, replace(String), it, copy(String), say(String), none

    static func of(_ c: DoctorResponse.Check) -> SetupFix {
        if c.id == "claude-hooks" { return .it }
        let fix = (c.fix ?? "").trimmingCharacters(in: .whitespaces)
        let command = fix.components(separatedBy: "   ")[0].trimmingCharacters(in: .whitespaces)
        switch command {
        case "": return .none
        case "ocluso shims sync": return .run(["shims", "sync"])
        case "ocluso ssh on": return .run(["ssh", "on"])
        case "ocluso setup", "ocluso setup, then open a new terminal": return .connect
        case "chmod -R go-rwx ~/.config/ocluso": return .permissions
        default: break
        }
        if ["values", "keys"].contains(c.id), command.hasPrefix("ocluso rotate \(c.title)") { return .replace(c.title) }
        let first = command.prefix { $0 != " " }
        if ["ocluso", "sudo", "chmod", "rm", "security", "brew", "export"].contains(String(first)), !command.contains(", ") { return .copy(command) }
        return .say(KeyWords.sentence(fix))
    }

    /// Done without a question or another window, so Fix all can do it.
    var quiet: Bool { switch self { case .run, .permissions: true; default: false } }
    var fixable: Bool { quiet || self == .connect }

    /// What it breaks, in one line.
    static func says(_ c: DoctorResponse.Check) -> String {
        let d = c.detail ?? ""
        if c.id == "claude-hooks" { return "The guard can\u{2019}t stop it printing a key: company settings switch off hooks." }
        if c.id == "shims", let r = d.range(of: "missing or damaged for ") { return "\(d[r.upperBound...]) get no keys: their links are broken." }
        return KeyWords.sentence(d) + (d.isEmpty || d.hasSuffix(".") ? "" : ".")
    }

    /// What the setup check found, a line each. Three or more keys with the same trouble are one line. A warning can be
    /// hidden, by what it says, so it comes back when that changes; what has failed can't.
    static func tips(_ checks: [DoctorResponse.Check]) -> [Tip] {
        let alike = Dictionary(grouping: checks.filter { $0.id == "values" }, by: { $0.detail ?? "" }).filter { $0.value.count >= 3 }
        var out = alike.sorted { $0.key < $1.key }.map { d, l in
            let bad = l.contains { $0.status == "fail" }
            return Tip(id: "health-values-" + Moments.stable(d + l.map(\.title).joined()), symbol: "stethoscope", title: "\(l.count) keys", short: d, text: l.map(\.title).joined(separator: ", "), button: "Show", command: "ocluso doctor",
                       hideable: !bad, bad: bad, line: ("\(l.count) keys", d.hasPrefix("it has ") ? "have " + d.dropFirst(7) : "have the same problem: " + d)) { Nav.shared.open(.health) }
        }
        var seen: [String: Int] = [:]
        for c in checks where !(c.id == "values" && alike[c.detail ?? ""] != nil) {
            let id = "health-\(c.id)-" + Moments.stable("\(c.title)|\(c.detail ?? "")")
            seen[id, default: 0] += 1
            out.append(tip(c, id: seen[id] == 1 ? id : "\(id)-\(seen[id]!)"))
        }
        return out
    }

    private static func tip(_ c: DoctorResponse.Check, id: String) -> Tip {
        let fix = of(c), title = KeyWords.sentence(c.title)
        let detail = (c.detail ?? "").components(separatedBy: ", so ")[0] // what follows from it is on Your setup
        let button: String = switch fix { case .run, .connect: "Fix"; case .replace: "Replace…"; case .it: "What to ask IT"; default: "Show" }
        return Tip(id: id, symbol: "stethoscope", title: title, short: says(c), text: says(c), button: button, command: "ocluso doctor", hideable: c.status != "fail", bad: c.status == "fail",
                   line: fix == .it ? (title, "has its guard switched off by your company") : detail.hasPrefix("it ") ? (title, String(detail.dropFirst(3))) : (title + ":", detail)) {
            let store = TokenStore.shared
            switch fix {
            case .connect: store.show(sheet: .agents)
            case .replace(let n): if let t = store.tokens.first(where: { $0.name == n }) { store.show(.key(n), sheet: t.canReplace ? .rotate(t) : nil) }
            case .run(let args): Task {
                let r = await store.perform(args)
                if r.ok { store.succeeded("Fixed") } else { store.failed(r.message) }
                await store.refreshReports()
            }
            default: Nav.shared.open(.health)
            }
        }
    }

    static let noteForIT = """
    Our company settings for Claude Code switch off hooks. The tool I use to keep API keys out of AI conversations, ocluso, \
    needs its hooks to stop commands that would print a key. Please allow ocluso\u{2019}s hooks in Claude Code\u{2019}s managed settings.
    """
}

struct YourSetupPage: View {
    @EnvironmentObject var store: TokenStore
    @State private var progress: TokenStore.CheckProgress?
    @State private var checking = false
    @State private var working = false
    @State private var done = ""
    @State private var error: String?
    @State private var copied = false
    var preview: DoctorResponse? // for renders
    var previewProgress: TokenStore.CheckProgress?

    private var checks: [DoctorResponse.Check] { (preview ?? store.doctor)?.checks ?? [] }
    private var bad: [DoctorResponse.Check] {
        let all = preview == nil ? store.problems + store.notes : checks.filter { $0.status != "ok" }
        return all.filter { $0.status == "fail" } + all.filter { $0.status != "fail" }
    }
    private var fine: [String] { var seen = Set<String>(); return checks.filter { $0.status == "ok" }.map(\.title).filter { seen.insert($0).inserted } }
    private var busy: Bool { checking || previewProgress != nil }

    var body: some View {
        let bad = bad, fixable = bad.filter { SetupFix.of($0).fixable }
        SetupPage(head: "Your setup.", soft: busy ? "Checking\u{2026}" : bad.isEmpty ? "All in order." : "\(bad.count) to fix.", done: done, error: error, simple: busy ? nil : simple(bad)) {
            SymbolMark(symbol: "gearshape", tint: Palette.soft, size: 40)
        } buttons: {
            if working { ProgressView().controlSize(.small) }
            if !busy {
                if fixable.count >= 2 { Button("Fix all") { Task { await fixAll(fixable) } }.buttonStyle(MintButton()).disabled(working) }
                Button("Check again") { Task { await check() } }.buttonStyle(PillButton()).controlSize(.large).disabled(working)
            }
        } cards: {
            if busy {
                let p = previewProgress ?? progress
                SetupCard(title: "Checking") {
                    SetupRow(mark: .busy, title: p.map { "Checking\u{2026} \($0.done) of \($0.of)" } ?? "Checking\u{2026}", sub: p?.title ?? "")
                }
            } else {
                if !bad.isEmpty {
                    SetupCard(title: "To fix") {
                        ForEach(Array(bad.enumerated()), id: \.offset) { i, c in row(c, first: i == 0 && fixable.count < 2) }
                    }
                }
                if !fine.isEmpty {
                    SetupCard(title: "Fine") {
                        SetupRow(mark: .good, title: "\(Fmt.count(fine.count, "check")) passed", sub: fine.prefix(8).joined(separator: ", ") + (fine.count > 8 ? "\u{2026}" : ""))
                    }
                }
            }
        }
    }

    @ViewBuilder private func row(_ c: DoctorResponse.Check, first: Bool) -> some View {
        let fix = SetupFix.of(c)
        let said: String? = if case .say(let s) = fix { s } else { nil }
        let files = (c.files ?? []).map { "\($0.tool): \($0.paths.joined(separator: ", "))" }.joined(separator: "\n")
        SetupRow(mark: c.status == "fail" ? .bad : .warn, title: KeyWords.sentence(c.title), sub: SetupFix.says(c), info: said ?? (files.isEmpty ? nil : files)) {
            switch fix {
            case .run, .permissions, .connect, .replace:
                let title = if case .replace = fix { "Replace\u{2026}" } else { "Fix" }
                if first { Button(title) { Task { await run(c, fix) } }.buttonStyle(MintButton()).disabled(working) } else { Button(title) { Task { await run(c, fix) } }.buttonStyle(PillButton()).disabled(working) }
            case .it:
                Button(copied ? "Copied" : "Copy a note for IT") { Copier.copy(SetupFix.noteForIT); copied = true }.buttonStyle(PillButton())
            case .copy(let cmd): CopyCommand(command: cmd)
            case .say, .none: EmptyView()
            }
        }
    }

    private func simple(_ bad: [DoctorResponse.Check]) -> String {
        if bad.isEmpty { return "All \(fine.count) checks passed." }
        return "\(Fmt.count(bad.count, "thing")) to fix. " + bad.prefix(3).map { "\(KeyWords.sentence($0.title)): \(SetupFix.says($0))" }.joined(separator: " ")
    }

    private func check() async {
        (checking, done, error, progress) = (true, "", nil, nil)
        await store.recheck { progress = $0 }
        checking = false
    }

    private func run(_ c: DoctorResponse.Check, _ fix: SetupFix) async {
        (done, error) = ("", nil)
        switch fix {
        case .connect: store.sheet = .agents
        case .replace(let n): if let t = store.tokens.first(where: { $0.name == n }) { store.show(.key(n), sheet: t.canReplace ? .rotate(t) : nil) }
        default:
            if await repair([fix]) { done = c.id == "shims" ? "Fixed. " + SetupFix.says(c).replacingOccurrences(of: #" get no keys.*"#, with: " get keys again.", options: .regularExpression) : "Fixed." }
        }
    }

    /// The quiet repairs one after the other, then the Connect sheet if that is one of them.
    private func fixAll(_ list: [DoctorResponse.Check]) async {
        (done, error) = ("", nil)
        let fixes = list.map(SetupFix.of), quiet = fixes.filter(\.quiet)
        if await repair(quiet), !quiet.isEmpty { done = "Fixed \(quiet.count)." }
        if error == nil, fixes.contains(.connect) { store.sheet = .agents }
    }

    private func repair(_ fixes: [SetupFix]) async -> Bool {
        working = true
        defer { working = false }
        for f in fixes {
            let r: CLI.Result
            switch f {
            case .run(let args): r = await store.perform(args)
            case .permissions: r = await CLI.run(["-R", "go-rwx", NSHomeDirectory() + "/.config/ocluso"], executable: "/bin/chmod")
            default: continue
            }
            if !r.ok { error = r.message; await store.refreshReports(); return false }
        }
        await store.refreshReports()
        return true
    }
}

// MARK: - One MCP server

struct MCPServerPage: View {
    typealias Server = IntegrationsResponse.Server
    let server: Server
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @State private var quitAsk = false
    @State private var working = false
    @State private var done = ""
    @State private var error: String?
    @State private var running: NSRunningApplication?

    private var app: String { server.appName ?? "the app" }

    var body: some View {
        let s = server
        SetupPage(head: s.title, soft: "MCP server in \(app)", chip: chip, done: done, error: error, simple: quitAsk ? nil : simple) { // the step to take is a row
            SymbolMark(symbol: "server.rack", tint: s.status == "exposed" ? Palette.red : Palette.soft, size: 40)
        } buttons: {
            if working { ProgressView().controlSize(.small) }
            if s.move != nil {
                if !quitAsk { Button("Move into Ocluso") { quitAsk = true }.buttonStyle(MintButton()) }
            } else if let k = s.tokens?.first, store.tokens.contains(where: { $0.name == k }) {
                Button("Show the key") { nav.open(.key(k)) }.buttonStyle(PillButton()).controlSize(.large)
            } else if let f = s.file {
                Button("Show the file") { Nav.reveal(Folder.full(f)) }.buttonStyle(PillButton()).controlSize(.large)
            }
        } cards: {
            if s.isWholeFile { unread } else {
                holds
                lastDay
                if let f = s.file {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("The file").font(.ui(size: 14, weight: .semibold)).foregroundStyle(Palette.ink).accessibilityAddTraits(.isHeader)
                        FileCard(path: Folder.full(f), server: s.server, folder: s.folder).id(s.id)
                    }
                    .padding(.top, 4)
                }
            }
        }
        .task { while !Task.isCancelled { running = openApp(); try? await Task.sleep(for: .seconds(1)) } }
    }

    private var chip: (text: String, tone: Color) {
        if server.isWholeFile { return ("Couldn\u{2019}t be read", Palette.amber) }
        switch server.status {
        case "exposed": return ("Key in plain text", Palette.red)
        case "protected": return ("Key in ocluso", Palette.green)
        case "check": return ("Needs a look", Palette.amber)
        default: return ("Needs no key", Palette.faint)
        }
    }

    private var unread: some View {
        SetupCard(title: "The file") {
            SetupRow(mark: .warn, title: KeyWords.sentence(server.reason ?? "Ocluso couldn\u{2019}t read it."), sub: server.file.map(Folder.short) ?? "") {
                Button("Check again") { Task { working = true; await store.refreshReports(); working = false } }.buttonStyle(PillButton()).disabled(working)
            }
        }
    }

    @ViewBuilder private var holds: some View {
        let s = server, keys = (s.keys ?? []).joined(separator: ", ")
        SetupCard(title: "What it holds") {
            if quitAsk, s.move != nil {
                SetupRow(mark: .warn, title: "Quit \(app) first", sub: "It reads this file only when it starts.") {
                    if let r = running { Button("Quit \(r.localizedName ?? app)") { r.terminate() }.buttonStyle(MintButton()) }
                    else { Button("I quit it \u{00B7} Move") { Task { await move() } }.buttonStyle(MintButton()).disabled(working) }
                }
            }
            if let f = s.folder, !f.isEmpty { SetupRow(title: "For", sub: Folder.short(f)) }
            if !keys.isEmpty || s.tokens?.isEmpty == false {
                SetupRow(title: "Holds", sub: s.status == "exposed" ? "\(keys), written in the file" : "\((s.tokens ?? s.keys ?? []).joined(separator: ", ")), as a name only")
            } else { SetupRow(title: "Holds", sub: "No key") }
            if let p = s.package {
                if p.pinned { SetupRow(mark: .good, title: "Pinned", sub: Outside.text(p.spec, max: 120)) }
                else {
                    SetupRow(mark: .warn, title: "Not pinned", sub: "Runs whatever its registry serves at each start, with the key.") {
                        if let v = p.version { Button("Pin \(v)") { Task { await pin() } }.buttonStyle(PillButton()).disabled(working) }
                    }
                }
            } else if s.status == "check", let r = s.reason, !r.isEmpty {
                SetupRow(mark: .warn, title: "Needs a look", sub: KeyWords.sentence(r))
            }
            if s.in_git == true, s.status == "exposed" { SetupRow(mark: .warn, title: "Git tracks this file", sub: "Its history keeps the key. Replace it after moving.", warn: true) }
            if s.move == nil, s.status == "exposed" || s.status == "check", s.package?.version == nil, let f = s.fix, CLI.suggested(f) != nil {
                SetupRow(title: "In a terminal") { CopyCommand(command: f) }
            }
        }
    }

    private var lastDay: some View {
        let mine = MCPPage.uses(server.server, entries: store.activity).filter { $0.time > Date().addingTimeInterval(-86400) }
        return SetupCard(title: "Last 24 hours", link: ("History", { nav.showHistory(search: server.server) })) {
            SetupRow(title: mine.isEmpty ? "Not started with a key" : "Started with its key \(Fmt.count(mine.count, "time"))",
                     sub: mine.map(\.time).max().map { "Last at \($0.formatted(date: .omitted, time: .shortened))" } ?? "")
        }
    }

    private var simple: String {
        let s = server, key = s.keys?.first ?? "Its key", file = s.file.map(Folder.short) ?? "its settings file"
        let loose = s.package.map { !$0.pinned } == true
        if s.isWholeFile { return "Ocluso couldn\u{2019}t read \(file). \(KeyWords.sentence(s.reason ?? "")) Then check again." }
        switch s.status {
        case "exposed": return "\(key) is written in plain text in \(file)\(loose ? ", and the server isn\u{2019}t pinned" : ""). Move into Ocluso takes it out."
        case "protected": return "Its key is in Ocluso; the file holds only its name." + (loose ? " The server isn\u{2019}t pinned, so each start may run other code." : "")
        case "check": return KeyWords.sentence(s.reason ?? "It needs a look.")
        default: return "There is no key in its settings."
        }
    }

    private func openApp() -> NSRunningApplication? {
        let name = ["Claude Desktop": "Claude", "Cursor": "Cursor", "Windsurf": "Windsurf", "VS Code": "Code", "Zed": "Zed"][server.appName ?? ""]
        return NSWorkspace.shared.runningApplications.first { $0.activationPolicy == .regular && $0.localizedName == name }
    }

    private func move() async {
        guard let m = server.move else { return }
        if await act(m.args + ["--yes", "--json"], cwd: m.cwd) { quitAsk = false; done = "Moved. Reopen \(app)." }
    }

    private func pin() async {
        let file = server.file.map { ["--file", Folder.full($0)] } ?? []
        if await act(["mcp-keys", "pin", server.server] + file + ["--yes", "--json"]) { done = "Pinned. Reopen \(app)." }
    }

    private func act(_ args: [String], cwd: String? = nil) async -> Bool {
        working = true
        defer { working = false }
        (done, error) = ("", nil)
        let r = await store.perform(args, cwd: cwd)
        if !r.ok { error = r.message }
        await store.refreshReports()
        return r.ok
    }
}

// MARK: - The terminal

struct TerminalPage: View {
    let tool: IntegrationsResponse.Tool
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @State private var files: [String: Bool] = [:]
    @State private var working = false
    @State private var done = ""
    @State private var error: String?

    private var connected: Bool { tool.status == "connected" }
    private var shell: String { ((ProcessInfo.processInfo.environment["SHELL"] ?? "/bin/zsh") as NSString).lastPathComponent }

    /// Commands you ran that got a key, by program, the most used first.
    static func top(_ entries: [AuditEntry]) -> [(program: String, count: Int, keys: [String])] {
        Dictionary(grouping: entries.filter { $0.event == "access" && !$0.isAgent }) { program($0) }
            .map { p, l in (p, l.count, Array(Set(l.flatMap { $0.tokens ?? [] })).sorted()) }
            .sorted { ($0.1, $1.0) > ($1.1, $0.0) }
    }
    static func program(_ e: AuditEntry) -> String {
        ((e.command ?? "").split(separator: " ").first.map(String.init) as NSString?)?.lastPathComponent ?? "a command"
    }

    var body: some View {
        let day = store.activity.filter { $0.time > Date().addingTimeInterval(-86400) }
        let top = Self.top(day), stopped = day.filter { $0.event == "denied" && !$0.isAgent }
        let commands = Array(Set(store.tokens.flatMap { $0.commands ?? [] })).sorted()
        SetupPage(head: "Terminal.", soft: connected ? "Connected." : tool.status == "partial" ? "Partly connected." : "Not connected.",
                  chip: connected ? (commands.isEmpty ? shell : "\(shell) \u{00B7} \(AgentPage.names(commands, max: 3)) get keys by themselves", Palette.mint) : nil,
                  done: done, error: error, simple: simple(top, stopped: stopped)) {
            SymbolMark(symbol: "terminal", tint: Palette.soft, size: 40)
        } buttons: {
            if working { ProgressView().controlSize(.small) }
            if connected { Button("Disconnect\u{2026}") { store.sheet = .disconnect(tool) }.buttonStyle(PillButton()).controlSize(.large) }
            else { Button("Connect\u{2026}") { store.sheet = .connect(tool) }.buttonStyle(MintButton()) }
        } cards: {
            SetupCard(title: "Last 24 hours", link: ("History", { nav.showHistory(actor: "human") })) {
                if top.isEmpty, stopped.isEmpty { SetupRow(title: "No command got a key") }
                ForEach(top.prefix(5), id: \.program) { t in
                    SetupRow(title: t.program, sub: "\(Fmt.count(t.count, "command")) \u{00B7} \(AgentPage.names(t.keys, max: 3))", mono: true)
                }
                if let last = stopped.max(by: { $0.time < $1.time }) {
                    SetupRow(mark: .bad, title: "\(stopped.count) stopped", sub: ConversationPage.short(last.command ?? "", max: 60)) {
                        Button("Show them") { nav.showHistory(actor: "human", event: "Stopped") }.buttonStyle(PillButton())
                    }
                }
            }
            SetupCard(title: connected ? "What connecting did" : "What connecting does") {
                ForEach(["~/.zshrc", "~/.bashrc"].filter { files[$0] == true || $0.contains(shell) }, id: \.self) { f in
                    SetupRow(mark: files[f] == true ? .good : .off, title: f, sub: "Ocluso\u{2019}s line, so commands get their keys", mono: true)
                }
                SetupRow(mark: connected ? .good : .off, title: "Commands", sub: commands.isEmpty ? "None gets a key yet" : commands.joined(separator: ", "))
                if connected, shell == "zsh", files["~/.bashrc"] == false {
                    SetupRow(mark: .off, title: "~/.bashrc", sub: "Not set up. Only matters if you use bash.", mono: true) {
                        Button("Connect bash") { Task { await connectBash() } }.buttonStyle(PillButton()).disabled(working)
                    }
                }
            }
            HStack(spacing: 6) {
                Text("For scripts:").font(.ui(size: 12.5)).foregroundStyle(Palette.faint)
                Text("ocluso run -- COMMAND").font(.mono(size: 12)).foregroundStyle(Palette.soft).textSelection(.enabled)
            }
        }
        .onAppear(perform: look)
    }

    private func simple(_ top: [(program: String, count: Int, keys: [String])], stopped: [AuditEntry]) -> String {
        let n = top.reduce(0) { $0 + $1.count }
        var s = n == 0 ? "No command in your terminal got a key today." : "\(Fmt.count(n, "command")) got a key in your terminal today, mostly \(top[0].program)."
        if !stopped.isEmpty { s += " \(stopped.count == 1 ? "1 was" : "\(stopped.count) were") stopped." }
        return s + (connected ? " \(shell) is connected." : " \(shell) isn\u{2019}t connected.")
    }

    /// Whether ocluso's marked lines are in the shell files. Nothing else in them is looked at.
    private func look() {
        for f in [".zshrc", ".bashrc"] {
            let text = try? String(contentsOfFile: NSHomeDirectory() + "/" + f, encoding: .utf8)
            files["~/" + f] = text?.contains(">>> ocluso >>>") == true
        }
    }

    private func connectBash() async {
        working = true
        defer { working = false }
        (done, error) = ("", nil)
        // setup connects the shell it is told about; zsh stays connected.
        let r = await store.perform(["setup", "--only", "shell", "--yes"], shell: "/bin/bash")
        if r.ok { done = "bash is connected. Open a new terminal." } else { error = r.message }
        await store.refreshReports()
        look()
    }
}

/// An agent that isn't on this Mac.
struct MissingAgentPage: View {
    let tool: IntegrationsResponse.Tool
    var body: some View {
        SetupPage(head: "\(tool.name).", soft: "Not on this Mac.") { ToolMark(id: tool.id, size: 40).saturation(0) } buttons: {} cards: {
            SetupCard(title: "When you install it") { SetupRow(title: "It shows up under Agents.", sub: "Then Connect gives it keys without showing them.") }
        }
    }
}
