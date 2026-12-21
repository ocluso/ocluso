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
        case "zed", "cline", "opencode", "amp", "goose", "devin", "copilot", "grok", "antigravity", "kiro", "augment": ActorMark(actor: id, size: size)
        default: SymbolMark(symbol: "app", size: size)
        }
    }
}

/// What opens from Agents: an agent, the terminal, an MCP server, or your setup.
struct IntegrationDetail: View {
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    var body: some View {
        switch nav.opened {
        case .tool(let id):
            if let t = store.tools.first(where: { $0.id == id }) {
                if t.id == "shell" { TerminalPage(tool: t) } else if t.status == "not_installed" { MissingAgentPage(tool: t) } else { AgentPage(tool: t).id(t.id) }
            }
        case .server(let id): if let s = store.integrations?.mcp_servers?.first(where: { $0.id == id }) { MCPServerPage(server: s).id(s.id) }
        case .health: YourSetupPage()
        default: EmptyView()
        }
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
