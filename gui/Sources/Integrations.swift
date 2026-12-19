import SwiftUI

@MainActor enum IntegrationWords {
    static func tool(_ s: String) -> String {
        switch s {
        case "connected": return "Connected"
        case "partial": return "Partly connected"
        case "missing": return "Not connected"
        default: return "Not on this Mac"
        }
    }
    static func server(_ s: String) -> String {
        switch s {
        case "protected": return "Its key is in Ocluso"
        case "exposed": return "Its key is in plain text"
        case "no_key": return "Needs no key"
        default: return "Needs a look"
        }
    }
    static func about(_ t: IntegrationsResponse.Tool) -> String {
        if t.status == "not_installed" { return "Ocluso didn't find it here. Install it, and it shows up under “Still missing”." }
        switch t.id {
        case "shell": return t.status == "connected" ? "Commands like gh and tofu get their keys by themselves in every new terminal." : "Once connected, commands like gh and tofu get their keys by themselves."
        default: return t.status == "connected" ? "\(t.name) can use your keys through Ocluso, which doesn't show them\(t.guarded ? " and blocks the usual ways to read one" : "")." : "Once connected, \(t.name) can use your keys without being shown them."
        }
    }
    /// The CLI's names for the parts, without jargon.
    static func part(_ s: String) -> String {
        switch s.lowercased() {
        case "commands", "shims": return "Commands get their keys"
        case "guard", "hook", "hooks": return "The usual ways to read a key are blocked"
        case "instructions", "skill": return "It knows how to ask Ocluso"
        case "mcp", "mcp server": return "Can ask Ocluso for keys by itself (MCP)"
        default: return KeyWords.sentence(s)
        }
    }
}

struct ToolMark: View {
    let id: String
    var size: CGFloat = 22
    var body: some View {
        switch id {
        case "shell": SymbolMark(symbol: "terminal.fill", size: size)
        case "claude", "claude-code": ActorMark(actor: "claude-code", size: size)
        case "codex", "cursor": ActorMark(actor: id, size: size)
        case "claude-desktop", "claude_desktop": ActorMark(actor: "claude-desktop", size: size)
        case "gemini", "gemini-cli": ActorMark(actor: "gemini-cli", size: size)
        case "windsurf": ActorMark(actor: "windsurf", size: size)
        case "vscode", "vs-code": ActorMark(actor: "vscode", size: size)
        case "jetbrains", "junie": ActorMark(actor: "junie", size: size)
        case "zed", "cline", "opencode", "amp", "goose": ActorMark(actor: id, size: size)
        default: SymbolMark(symbol: "app", size: size)
        }
    }
}

/// Right side of the Integrations page.
struct IntegrationDetail: View {
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @State private var olderFor: String? // the agent whose older page was asked for

    var body: some View {
        switch nav.opened ?? nav.selected {
        case .tool(let id):
            if let t = store.tools.first(where: { $0.id == id }) {
                if t.id != "shell", t.status != "not_installed", olderFor != t.id { AgentPage(tool: t) { olderFor = t.id }.id(t.id) } else { page { tool(t) } }
            }
        case .server(let id): if let s = store.integrations?.mcp_servers?.first(where: { $0.id == id }) { page { server(s) } }
        case .health: page { health }
        default:
            if !nav.q.isEmpty {
                Blank(title: "Nothing matches") { Button("Clear search") { nav.query = "" }.buttonStyle(MainButton(strong: false)) }
            } else if store.reportsLoaded {
                Blank(title: "Nothing to show", text: "The ocluso command didn't say what is connected. Try it in a terminal: ocluso setup --status", failed: true) { Button("Try again") { Task { await store.retry() } }.buttonStyle(MainButton()).disabled(store.busy) }
            } else {
                ProgressView("Looking at what is connected…").frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
    }

    private func page(@ViewBuilder _ content: () -> some View) -> some View {
        Scroll {
            VStack(alignment: .leading, spacing: 18) { content() }
                .page()
        }
    }

    @ViewBuilder private func tool(_ t: IntegrationsResponse.Tool) -> some View {
        PageHeader(title: t.name, text: IntegrationWords.tool(t.status)) { ToolMark(id: t.id, size: 44) } action: {
            if let a = nav.toolAction(t) { Button(a.title) { a.run() }.buttonStyle(MainButton(strong: t.status != "connected")) }
        }
        body(IntegrationWords.about(t))
        let actor = Agents.actor(tool: t.id)
        if let day = store.agentDays.first(where: { $0.actor == actor }), day.last != nil {
            card("Last 24 hours") {
                Button { nav.clearFilters(); nav.who = actor; nav.go(.activity) } label: {
                    MoreLabel("Show in Activity")
                }
                .buttonStyle(LinkButton())
            } content: { AgentRow(day: day, links: false) }
        }
        if let parts = t.parts, !parts.isEmpty, t.status != "not_installed" {
            card(t.status == "connected" ? "How it is connected" : "What connecting does") { EmptyView() } content: {
                VStack(alignment: .leading, spacing: 9) {
                    ForEach(parts, id: \.self) { p in
                        HStack(spacing: 10) {
                            Image(systemName: p.ok ? "checkmark" : "circle.dashed").font(.ui(size: 11, weight: .semibold)).frame(width: S(14)).foregroundStyle(p.ok ? Theme.good : Theme.warn).accessibilityLabel(p.ok ? "In place" : "Missing")
                            Text(IntegrationWords.part(p.name)).font(.ui(size: 13)).foregroundStyle(Theme.ink)
                        }
                    }
                }
            }
        }
        if t.id != "shell", t.status != "not_installed", !store.tokens.isEmpty {
            let may = store.tokens.filter { $0.agents.map { $0.contains(actor) } ?? true }
            let not = store.tokens.filter { !($0.agents.map { $0.contains(actor) } ?? true) }
            card("Keys it can use") {
                Text("\(may.count) of \(store.tokens.count)").font(.ui(size: 12)).monospacedDigit().foregroundStyle(Theme.soft)
            } content: {
                VStack(alignment: .leading, spacing: 10) {
                    if may.isEmpty { Text("None. Every key is off-limits to it.").font(.ui(size: 13)).foregroundStyle(Theme.soft) }
                    else { FlowLayout(spacing: 6) { ForEach(may, id: \.name) { KeyChip(name: $0.name) } } }
                    if !not.isEmpty {
                        HStack(alignment: .firstTextBaseline, spacing: 6) {
                            Image(systemName: "hand.raised").font(.ui(size: 10)).accessibilityHidden(true)
                            Text("Off-limits to it: " + not.map(\.name).formatted(.list(type: .and)))
                        }
                        .font(.ui(size: 12.5)).foregroundStyle(Theme.warn).fixedSize(horizontal: false, vertical: true)
                    }
                    Text(t.status == "connected" ? "It uses them through Ocluso and is never shown one. Open a key to change who may use it." : "Once connected. Open a key to change who may use it.")
                        .font(.ui(size: 12)).foregroundStyle(Theme.faint).fixedSize(horizontal: false, vertical: true)
                }
            }
        }
        if let f = t.fix, !f.isEmpty, t.status == "missing" || t.status == "partial" {
            VStack(alignment: .leading, spacing: 6) {
                if t.snippet == nil { Text(t.automatic == false ? "Connect it in a terminal:" : "Or in a terminal:").font(.ui(size: 13)).foregroundStyle(Theme.soft) }
                FixText(fix: f)
                if let s = t.snippet, !s.isEmpty { CommandSnippet(command: s) }
                if let p = t.file, !p.isEmpty, t.snippet != nil {
                    HStack(spacing: 10) {
                        Text(Folder.short(p)).font(.ui(size: 12, design: .monospaced)).foregroundStyle(Theme.soft).textSelection(.enabled).lineLimit(2).truncationMode(.middle)
                        Button("Show the file") { Nav.reveal(FileManager.default.fileExists(atPath: p) ? p : (p as NSString).deletingLastPathComponent) }.buttonStyle(PillButton())
                    }
                }
            }
        }
        if let n = t.note, !n.isEmpty { Text(KeyWords.sentence(n)).font(.ui(size: 13)).foregroundStyle(Theme.soft).fixedSize(horizontal: false, vertical: true) }
    }

    @ViewBuilder private func server(_ s: IntegrationsResponse.Server) -> some View {
        PageHeader(title: s.title, text: s.isWholeFile ? "Couldn't be read" + (s.appName.map { ", settings of \($0)" } ?? "") : "MCP server" + (s.appName.map { " in \($0)" } ?? "")) { SymbolMark(symbol: "server.rack", tint: s.status == "exposed" ? Theme.warn : Theme.accent, size: 44) } action: {
            if s.status == "exposed" || s.status == "protected" || s.file == nil, let a = nav.serverAction(s) { Button(a.title) { a.run() }.buttonStyle(MainButton(strong: s.status == "exposed")) }
        }
        switch s.status {
        case "exposed": body("Any program on this Mac can read the key in this file, AI agents included. Moved into Ocluso, the server still gets it when it starts, and the file holds only its name.")
        case "protected": body("The settings file holds only the key's name. Ocluso hands the key over when the server starts.")
        case "no_key": body("There is no key in this server's settings.")
        default: EmptyView()
        }
        if let r = s.reason, !r.isEmpty { body(KeyWords.sentence(r)) }
        if s.folder?.isEmpty == false || s.keys?.isEmpty == false || s.tokens?.isEmpty == false { Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 18, verticalSpacing: 9) {
            if let f = s.folder, !f.isEmpty { fact("For") { Text(Folder.short(f)) } }
            if let k = s.keys, !k.isEmpty { fact("Holds") { ChipRow(items: k) } }
            if let k = s.tokens, !k.isEmpty { fact("Kept as") { ChipRow(items: k) } }
        }
        .font(.ui(size: 13)).foregroundStyle(Theme.ink) }
        if let f = s.file { FileCard(path: Folder.full(f), server: s.isWholeFile ? nil : s.server, folder: s.folder).id(s.id) }
        if s.in_git == true, s.status == "exposed" { Text("This file is in a Git repository, so its history may keep the old key. Replace the key after moving it.").font(.ui(size: 13)).foregroundStyle(Theme.warn).fixedSize(horizontal: false, vertical: true) }
        if let f = s.fix, !f.isEmpty, s.status == "exposed" || s.status == "check" { FixText(fix: f) }
    }

    @ViewBuilder private var health: some View {
        PageHeader(title: "Your setup", text: "\(Fmt.count(store.problems.count, "thing")) to fix") { SymbolMark(symbol: "stethoscope", tint: Theme.warn, size: 44) } action: {
            Button("Check again") { Task { await store.retry() } }.buttonStyle(MainButton(strong: false)).disabled(store.busy)
        }
        ForEach(Array(store.problems.enumerated()), id: \.offset) { _, c in
            VStack(alignment: .leading, spacing: 6) {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Image(systemName: c.status == "fail" ? "xmark.octagon.fill" : "exclamationmark.triangle.fill").foregroundStyle(c.status == "fail" ? Theme.bad : Theme.warn).accessibilityLabel(c.status == "fail" ? "Broken" : "Warning")
                    Text(KeyWords.sentence(c.title)).font(.ui(size: 14, weight: .semibold)).foregroundStyle(Theme.ink)
                }
                if let d = c.detail, !d.isEmpty { body(KeyWords.sentence(d) + (d.hasSuffix(".") ? "" : ".")) }
                if let f = c.fix, !f.isEmpty { FixText(fix: f) }
                if let files = c.files, !files.isEmpty {
                    card("Files it updates") { EmptyView() } content: {
                        Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 18, verticalSpacing: 9) {
                            ForEach(files, id: \.self) { f in
                                fact(f.tool) { Text(f.paths.joined(separator: "\n")).lineSpacing(2.5).textSelection(.enabled).fixedSize(horizontal: false, vertical: true) }
                            }
                        }
                        .font(.ui(size: 13)).foregroundStyle(Theme.ink)
                    }
                    .padding(.top, 8)
                }
            }
            .padding(.bottom, 4)
        }
    }

    /// A part of the page in a card.
    private func card(_ title: String, @ViewBuilder trailing: () -> some View, @ViewBuilder content: () -> some View) -> some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .firstTextBaseline) { Eyebrow(text: title); Spacer(minLength: 8); trailing() }
            content()
        }
        .padding(16).frame(maxWidth: .infinity, alignment: .leading)
        .card()
    }

    private func body(_ s: String) -> some View { Text(s).font(.ui(size: 13.5)).foregroundStyle(Theme.ink).lineSpacing(2.5).textSelection(.enabled).fixedSize(horizontal: false, vertical: true) }
    private func fact(_ label: String, @ViewBuilder value: () -> some View) -> some View {
        GridRow { Text(label).foregroundStyle(Theme.soft).fixedSize(); value().frame(maxWidth: .infinity, alignment: .leading) }
    }
}

// MARK: - Moving an MCP server's key

/// Shows what `mcp-keys move` would do, then does exactly that.
struct MoveMCPView: View {
    let server: IntegrationsResponse.Server
    @EnvironmentObject var store: TokenStore
    @Environment(\.dismiss) private var dismiss
    @State private var plan: [MCPKeysResponse.Server]?
    @State private var moved: [String]?
    @State private var files: [MCPKeysResponse.File] = []
    @State private var error: String?
    @State private var moving = false
    @State private var running: NSRunningApplication?


    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            PageHeader(title: moved == nil ? "Move \(server.title)'s key into Ocluso" : "Moved", text: server.file.map(Folder.short) ?? "") { SymbolMark(symbol: "server.rack", size: 40) } action: { EmptyView() }
            if let moved {
                Text("The key is now in Ocluso\(moved.isEmpty ? "" : " as \(moved.formatted(.list(type: .and)))"). Open \(server.appName ?? "the app") and check that \(server.title) still connects. It may ask you to approve the change.")
                Text("It was in plain text until now, so replace it at its provider when you can.").foregroundStyle(Theme.soft)
            } else if let plan {
                ForEach(plan) { p in
                    if p.action == "move" {
                        step("key.fill", "Store \((p.keys ?? []).formatted(.list(type: .and))) in \(Token.storeLabel(store.defaultStore))")
                        step("doc.text", "Leave only the name in \(Folder.short(p.file))")
                        step("play.fill", "Start \(Outside.name(p.server)) through Ocluso from now on")
                        if p.in_git == true { Text("This file is in a Git repository. Its history may keep the old key, and teammates would need Ocluso too.").foregroundStyle(Theme.warn) }
                    } else {
                        Text("\(Outside.name(p.server)) stays as it is: \(p.reason ?? "it can't be moved safely").")
                    }
                }
                if let r = running {
                    HStack(spacing: 10) {
                        Text("\(r.localizedName ?? "The app") is open. Quit it first, or it may write its old settings back.").foregroundStyle(Theme.warn)
                        Button("Quit \(r.localizedName ?? "it")") { r.terminate() }.buttonStyle(PillButton())
                    }
                } else if canMove, ["Claude Code", "Gemini CLI"].contains(server.appName ?? "") {
                    Text("Close open \(server.appName ?? "") sessions first. They can write their old settings back.").foregroundStyle(Theme.soft)
                }
            } else if error == nil {
                ProgressView().frame(maxWidth: .infinity)
            }
            ForEach(files, id: \.file) { f in ChangeView(path: f.file, change: f.change, maxHeight: 260) }
            if let e = error { InlineError(text: e) }
            HStack(spacing: 8) {
                if moving { ProgressView().controlSize(.small) }
                Spacer()
                Button(moved == nil ? "Cancel" : "Done") { dismiss() }.keyboardShortcut(.cancelAction).buttonStyle(MainButton(strong: false)).disabled(moving)
                if moved == nil { Button("Move the key") { Task { await move() } }.keyboardShortcut(.defaultAction).buttonStyle(MainButton()).disabled(moving || !canMove || running != nil) }
            }
            .controlSize(.large)
        }
        .font(.ui(size: 13.5)).foregroundStyle(Theme.ink).fixedSize(horizontal: false, vertical: true)
        .padding(22).frame(width: files.isEmpty ? 520 : 660).background(Theme.paper)
        .interactiveDismissDisabled(moving)
        .task { await load() }
        .task { while !Task.isCancelled { running = openApp(); try? await Task.sleep(for: .seconds(1)) } }
    }

    private var canMove: Bool { plan?.contains { $0.action == "move" } == true }

    private func openApp() -> NSRunningApplication? {
        let name = ["Claude Desktop": "Claude", "Cursor": "Cursor", "Windsurf": "Windsurf", "VS Code": "Code", "Zed": "Zed"][server.appName ?? ""]
        return NSWorkspace.shared.runningApplications.first { $0.activationPolicy == .regular && $0.localizedName == name }
    }

    private func step(_ symbol: String, _ text: String) -> some View {
        HStack(spacing: 11) { SymbolMark(symbol: symbol, size: 24); Text(text) }
    }

    private func load() async {
        guard let move = server.move else { error = "Move this one in a terminal: ocluso mcp-keys move"; return }
        let r = await CLI.run(move.args + ["--dry-run", "--json"], cwd: move.cwd)
        guard let d = r.json(MCPKeysResponse.self) else { error = r.message; return }
        plan = d.servers
        files = d.files ?? []
    }

    private func move() async {
        guard let cmd = server.move else { return }
        moving = true
        defer { moving = false }
        error = nil
        let r = await store.perform(cmd.args + ["--yes", "--json"], cwd: cmd.cwd)
        guard r.ok, let d = r.json(MCPKeysResponse.self) else { error = r.message; return }
        moved = d.servers.flatMap { $0.tokens ?? [] }
        files = d.files ?? files
        await store.refreshReports()
    }
}

// MARK: - Connecting the terminal and agents

struct AgentSetupView: View {
    @EnvironmentObject var store: TokenStore
    @Environment(\.dismiss) private var dismiss
    var tool: IntegrationsResponse.Tool? // nil: everything
    @State private var diff = ""
    @State private var loading = true
    @State private var working = false
    @State private var removing = false
    @State private var showDiff = false
    @State private var result: String?
    @State private var failed = false // the plan could not be made
    @State private var applyFailed = false

    private var nothing: Bool { diff.hasPrefix("Nothing") }
    /// Connecting can need the terminal too; disconnecting one tool leaves that alone.
    private var command: [String] {
        (removing ? ["teardown"] : ["setup"]) + (tool.map { ["--only", removing ? $0.id : ($0.only ?? $0.id)] } ?? [])
    }
    /// Headings in the diff look like "# [shell] modify /Users/maya/.zshrc".
    private var files: [String] {
        diff.split(separator: "\n").compactMap { l in
            guard l.hasPrefix("# ["), let end = l.firstIndex(of: "]") else { return nil }
            let rest = l[l.index(after: end)...].split(separator: " ", maxSplits: 1)
            return rest.count == 2 ? "\(Folder.short(String(rest[1])))  (\(rest[0]))" : String(l.dropFirst(2))
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            PageHeader(title: removing ? "Disconnect \(tool?.name ?? "")" : "Connect \(tool?.name ?? "your terminal and AI apps")", text: removing ? "Your keys stay stored. Only the connection goes." : (tool == nil ? "Commands get their keys by themselves, and AI apps can use keys without being shown them." : "It can then use your keys without being shown them.")) { if let t = tool { ToolMark(id: t.id, size: 40) } else { SymbolMark(symbol: "sparkles", size: 40) } } action: {
                Picker("", selection: $removing) { Text("Connect").tag(false); Text("Disconnect").tag(true) }.pickerStyle(.segmented).labelsHidden().fixedSize().disabled(working)
            }
            if tool == nil { FlowLayout(spacing: 8) {
                ForEach(store.tools.filter { $0.automatic != false && $0.status != "not_installed" }) { t in
                    HStack(spacing: 7) {
                        ToolMark(id: t.id, size: 20)
                        Text(t.name).font(.ui(size: 13, weight: .medium))
                        Image(systemName: t.status == "connected" ? "checkmark" : (t.status == "partial" ? "circle.lefthalf.filled" : "circle")).font(.ui(size: 10, weight: .bold)).foregroundStyle(t.status == "connected" ? Theme.good : Theme.soft)
                    }
                    .padding(.leading, 6).padding(.trailing, 11).frame(minHeight: S(30)).background(Theme.pane, in: Theme.shape)
                    .accessibilityElement(children: .combine).accessibilityLabel("\(t.name), \(IntegrationWords.tool(t.status))")
                }
            } }
            Group {
                if loading { ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity) }
                else if nothing { Blank(title: removing ? "Nothing is connected" : "Everything is connected", text: removing ? "" : "There is nothing left to change.") }
                else if failed { Blank(title: "That didn't work", text: diff, failed: true) { Button("Try again") { Task { await reload() } }.buttonStyle(MainButton()) } }
                else if showDiff || files.isEmpty { SetupChanges(text: diff) }
                else { fileList }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(Theme.raised, in: Theme.shape)
            .overlay(Theme.shape.strokeBorder(Theme.line))
            if !removing { Seatbelt() }
            if let r = result { if applyFailed { InlineError(text: r) } else { Label(r, systemImage: "checkmark.circle.fill").foregroundStyle(Theme.good).font(.callout) } }
            HStack(spacing: 8) {
                if !loading, !nothing, !failed, !files.isEmpty { Toggle("Show every changed line", isOn: $showDiff).toggleStyle(.checkbox).font(.ui(size: 13)) }
                Spacer()
                if working { ProgressView().controlSize(.small) }
                Button(result != nil && !applyFailed ? "Done" : "Cancel") { dismiss() }.keyboardShortcut(.cancelAction).buttonStyle(MainButton(strong: false)).disabled(working)
                Button(removing ? "Disconnect" : "Connect") { Task { await apply() } }
                    .keyboardShortcut(.defaultAction).buttonStyle(MainButton())
                    .disabled(loading || working || nothing || failed)
            }
            .controlSize(.large)
        }
        .padding(22).frame(width: 720, height: 560).background(Theme.paper)
        .interactiveDismissDisabled(working)
        .task(id: removing) { result = nil; applyFailed = false; await reload() }
    }

    private var fileList: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 9) {
                Text(removing ? "These files change back. Ones you haven't touched since are restored exactly." : "These files change. Your own settings in them are kept, and Disconnect undoes all of it.")
                    .font(.ui(size: 13)).foregroundStyle(Theme.soft).padding(.bottom, 3)
                ForEach(files, id: \.self) { f in Label(f, systemImage: "doc.text").font(.ui(size: 12, design: .monospaced)).foregroundStyle(Theme.ink) }
            }
            .frame(maxWidth: .infinity, alignment: .leading).padding(14)
        }
    }

    private func apply() async {
        working = true
        defer { working = false }
        let r = await store.perform(command + ["--yes"])
        await store.refreshSetup()
        await store.refreshReports()
        await reload()
        applyFailed = !r.ok
        result = r.ok ? (removing ? "Disconnected. Your keys are still stored." : (tool.map { "Connected. Quit and reopen \($0.name)." } ?? "Connected. Open a new terminal, and quit and reopen your AI apps.")) : r.message
    }

    private func reload() async {
        loading = true
        let r = await CLI.run(command + ["--dry-run", "--diff"])
        guard !Task.isCancelled else { return }
        failed = !r.ok
        diff = r.ok ? r.stdout : r.message
        loading = false
    }
}

/// Every line that connecting changes, file by file.
struct SetupChanges: View {
    let text: String
    var body: some View {
        let files = SetupDiff.parse(text)
        if files.isEmpty {
            ScrollView { Text(text).font(.ui(size: 11.5, design: .monospaced)).foregroundStyle(Theme.soft).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading).padding(12) }
        } else {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    ForEach(files) { f in
                        VStack(alignment: .leading, spacing: 6) {
                            Text(f.title).font(.ui(size: 12, weight: .semibold, design: .monospaced)).foregroundStyle(Theme.ink).lineLimit(1).truncationMode(.middle).textSelection(.enabled)
                            if !f.rows.isEmpty { CodeLines(rows: f.rows, signs: true, maxHeight: 300).card() }
                        }
                    }
                }
                .padding(12)
            }
        }
    }
}
