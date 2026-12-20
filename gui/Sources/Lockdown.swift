import SwiftUI

// Lock down an agent (AGENT_LOCKDOWN.md; canvas "Lockdown" and "LockdownSheet"): which agents run their
// commands in their own sandbox with ocluso as the only way to a key, and the sheet that locks one and tests
// it from inside. Offered on Agents and in Settings → Access only. The CLI does the work: `ocluso lockdown`.

struct LockdownCheck: Decodable, Hashable, Identifiable {
    var id: String
    var text: String
    var how: String
    var ok: Bool
    var found: String?
}

struct LockdownStatus: Decodable, Identifiable, Hashable {
    var agent: String
    var label: String
    var state: String // locked | not_tested | not_locked | off | unsupported
    var why: String?
    var since: Date?
    var tested_at: Date?
    var checks: [LockdownCheck]?
    var file: String?
    var offered: Bool
    var id: String { agent }

    var title: String {
        switch state {
        case "locked": return "Locked"
        case "not_tested": return "Not tested"
        case "unsupported": return "Not checked yet"
        default: return "Not locked"
        }
    }
    var tone: Color {
        switch state {
        case "locked": return Palette.green
        case "not_tested": return Palette.amber
        case "unsupported": return Palette.faint
        default: return state == "off" ? Palette.faint : Palette.red
        }
    }
    /// A ring for locked, a square for anything that isn't.
    var round: Bool { state == "locked" }
    /// The line under the name.
    var sub: String {
        switch state {
        case "locked":
            let at = tested_at.map { " · tested at \($0.formatted(date: .omitted, time: .shortened))" } ?? ""
            let n = checks?.count ?? 0
            return "Sandbox on, only ocluso\u{2019}s sockets\(at)" + (n > 0 ? ", \(n) of \(n) checks passed" : "")
        default: return why ?? ""
        }
    }
    /// What its button says, nil for none.
    var action: String? {
        switch state {
        case "locked": return "Test Again"
        case "not_tested": return "Test\u{2026}"
        case "not_locked": return "Lock Again\u{2026}"
        case "off": return "Lock Down\u{2026}"
        default: return nil
        }
    }
    /// The button is the main one when the agent isn't locked.
    var strong: Bool { state == "not_locked" || state == "off" }
}

/// `ocluso lockdown --json`.
struct LockdownReport: Decodable { var agents: [LockdownStatus]; var locked_only_keys: [String] }

struct LockdownPlan: Decodable {
    var agent: String
    var file: String
    var changes: [String]
    var costs: [String]?
    var diff: String
    var unchanged: Bool
}

/// `ocluso lockdown --json`, kept for the Agents page and Settings.
@MainActor final class LockdownWatch: ObservableObject {
    static let shared = LockdownWatch()
    @Published private(set) var agents: [LockdownStatus] = []
    @Published private(set) var lockedOnly: [String] = []
    @Published private(set) var loaded = false

    func refresh() async {
        guard let r = await CLI.run(["lockdown", "--json"], timeout: 20).json(LockdownReport.self) else { loaded = true; return }
        agents = r.agents
        lockedOnly = r.locked_only_keys
        loaded = true
    }

    var lockedCount: Int { agents.filter { $0.state == "locked" }.count }
}

/// Agents · lock down: one row per agent with its lock state and what to do.
struct LockdownSection: View {
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var watch = LockdownWatch.shared
    var preview: [LockdownStatus]? // the previews' agents, instead of the CLI's
    private var agents: [LockdownStatus] { preview ?? watch.agents }
    private var lockedCount: Int { agents.filter { $0.state == "locked" }.count }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if (watch.loaded || preview != nil) && !agents.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    (Text(headline).foregroundStyle(Palette.ink)
                        + Text(lockedCount < agents.count ? " The others may reach your keychain if they try." : "").foregroundStyle(Palette.faint))
                        .font(.system(size: 15, weight: .semibold)).fixedSize(horizontal: false, vertical: true)
                        .accessibilityAddTraits(.isHeader)
                    Text("A locked agent runs its commands in its own sandbox, which can reach ocluso and nothing else that holds a key. Ocluso tests that, instead of trusting the setting.")
                        .font(.system(size: 12.5)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
                }
                VStack(spacing: 0) {
                    ForEach(Array(agents.enumerated()), id: \.element.id) { i, a in
                        if i > 0 { Rectangle().fill(Palette.separator).frame(height: 1) }
                        LockdownRow(status: a, enabled: preview != nil || store.loadState != .cliMissing) { store.show(sheet: .lockdown(a.agent)) }
                    }
                }
                .background(Palette.box, in: Palette.card)
                .overlay(Palette.card.strokeBorder(Palette.separator))
            }
        }
        .task { if preview == nil { await watch.refresh() } }
    }

    private var headline: String {
        let n = agents.count, k = lockedCount
        return "\(k) of \(n) agent\(n == 1 ? "" : "s") \(k == 1 ? "is" : "are") locked."
    }
}

/// One agent: its mark, name, what holds, the state and the button.
struct LockdownRow: View {
    let status: LockdownStatus
    var compact = false
    var enabled = true
    var act: () -> Void

    var body: some View {
        HStack(spacing: 12) {
            if !compact { ActorMark(actor: status.agent, size: 28) }
            VStack(alignment: .leading, spacing: 2) {
                Text(status.label).font(.system(size: 13.5, weight: compact ? .regular : .semibold)).foregroundStyle(Palette.ink)
                Text(status.sub).font(.system(size: 11.5)).foregroundStyle(Palette.faint).fixedSize(horizontal: false, vertical: true)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            HStack(spacing: 6) {
                (status.round ? AnyShape(Circle()) : AnyShape(RoundedRectangle(cornerRadius: 2))).fill(status.tone).frame(width: 8, height: 8)
                Text(status.title).font(.system(size: 12)).foregroundStyle(status.tone)
            }
            .accessibilityElement(children: .combine)
            if let act = status.action {
                Button(act, action: self.act)
                    .buttonStyle(status.strong ? AnyButtonStyle(MintButton()) : AnyButtonStyle(PillButton()))
                    .disabled(!enabled)
            }
        }
        .padding(.horizontal, 16).padding(.vertical, 12)
    }
}

/// Settings → Access: the same agents as plain settings rows.
struct LockdownSettings: View {
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var watch = LockdownWatch.shared
    var body: some View {
        SettingsGroup(title: "Lock down agents") {
            if watch.loaded && watch.agents.isEmpty { SettingsRow(label: "No agent to lock down on this Mac.") }
            ForEach(watch.agents) { a in
                LockdownRow(status: a, compact: true, enabled: store.loadState != .cliMissing) { store.show(sheet: .lockdown(a.agent)) }
            }
            if !watch.lockedOnly.isEmpty {
                SettingsRow(label: "Only for locked agents", help: watch.lockedOnly.joined(separator: ", ") + ". They stop for an agent the moment it isn\u{2019}t locked, and come back when its test passes again. Set on each key\u{2019}s page.")
            }
        }
        .task { await watch.refresh() }
    }
}

/// Type-erased button styles, so a row can pick the main or the quiet one.
struct AnyButtonStyle: ButtonStyle {
    private let make: (Configuration) -> AnyView
    init<S: ButtonStyle>(_ s: S) { make = { AnyView(s.makeBody(configuration: $0)) } }
    func makeBody(configuration: Configuration) -> some View { make(configuration) }
}

/// The sheet: what changes, what may stop working, the file diff; then Apply, and the probe's checks.
struct LockdownSheet: View {
    let agent: String
    @EnvironmentObject var store: TokenStore
    @Environment(\.dismiss) private var dismiss
    @ObservedObject private var watch = LockdownWatch.shared
    @State private var plan: LockdownPlan?
    @State private var showDiff = false
    @State private var phase = Phase.plan
    @State private var ask: String? // the command Claude Code is asked to run
    @State private var result: LockdownStatus?
    @State private var error: String?
    @State private var test: Process?

    enum Phase { case plan, locking, testing, done }

    init(agent: String) { self.agent = agent }

    /// For the previews: a plan, and the probe's result if it ran.
    init(agent: String, plan: LockdownPlan, result: LockdownStatus? = nil, diff: Bool = false) {
        self.agent = agent
        _plan = State(initialValue: plan)
        _result = State(initialValue: result)
        _showDiff = State(initialValue: diff)
        _phase = State(initialValue: result == nil ? .plan : .done)
        previewing = true
    }
    private var previewing = false

    private var status: LockdownStatus? { watch.agents.first { $0.agent == agent } }
    private var label: String { status?.label ?? Agents.label(agent) }
    /// Locked already: the sheet only tests.
    private var testOnly: Bool { !previewing && (status.map { $0.state == "locked" || $0.state == "not_tested" } ?? false) }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                Text(testOnly ? "Test \(label)\u{2019}s lock down" : "Lock down \(label)").font(.ui(size: 17, weight: .semibold)).foregroundStyle(Theme.ink).accessibilityAddTraits(.isHeader)
                Text("Its commands run in \(label)\u{2019}s own sandbox. Keys come only through ocluso\u{2019}s socket, so your rules decide every one.")
                    .font(.ui(size: 13)).foregroundStyle(Theme.soft).fixedSize(horizontal: false, vertical: true)
            }
            if !testOnly, let p = plan {
                HStack(alignment: .top, spacing: 12) {
                    box("What changes") { ForEach(p.changes, id: \.self) { line("\u{2713}", Palette.green, $0) } }
                    box("What may stop working") {
                        ForEach(p.costs ?? [], id: \.self) { line("!", Palette.amber, $0) }
                        Text("You can allow hosts and tools afterwards in \(label)\u{2019}s settings; ocluso then shows it as Not locked if they open a way to a key.")
                            .font(.system(size: 12)).foregroundStyle(Palette.faint).fixedSize(horizontal: false, vertical: true).padding(.top, 4)
                    }
                }
                if !p.unchanged {
                    Button(showDiff ? "Hide the settings file change" : "Show the settings file change") { showDiff.toggle() }
                        .buttonStyle(.plain).font(.system(size: 12.5)).foregroundStyle(Palette.mint)
                        .accessibilityValue(showDiff ? "shown" : "hidden")
                    if showDiff {
                        ScrollView {
                            Text(p.diff).font(.system(size: 11.5, design: .monospaced)).foregroundStyle(Palette.soft)
                                .textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading).padding(10)
                        }
                        .frame(maxHeight: S(220)).background(Palette.field, in: Palette.small)
                    }
                }
            } else if !testOnly && error == nil {
                ProgressView().controlSize(.small)
            }
            if phase == .testing || phase == .done { probe }
            if let e = error { InlineError(text: e) }
            HStack(spacing: 8) {
                Text(agent == "claude-code" ? "Claude Code\u{2019}s docs say its sandbox isn\u{2019}t a full security boundary. A container is stronger." : "Codex runs MCP servers and hooks outside the sandbox; mcp-run covers their keys.")
                    .font(.system(size: 12)).foregroundStyle(Palette.faint).fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 8)
                if phase != .done { Button("Cancel") { cancel() }.buttonStyle(MainButton(strong: false)).keyboardShortcut(.cancelAction) }
                Button(applyLabel) { Task { await apply() } }.buttonStyle(MainButton()).keyboardShortcut(.defaultAction)
                    .disabled(phase == .locking || phase == .testing || (!testOnly && plan == nil))
            }
        }
        .font(.ui(size: 13)).foregroundStyle(Theme.ink).padding(22).frame(width: S(720)).fixedSize(horizontal: false, vertical: true).background(Theme.paper)
        .task { if !testOnly && !previewing { await loadPlan() } }
        .onDisappear { test?.terminate() }
    }

    private var applyLabel: String {
        switch phase {
        case .done: return "Done"
        case .locking, .testing: return "Testing\u{2026}"
        case .plan: return testOnly ? "Test" : "Lock Down and Test"
        }
    }

    @ViewBuilder private func box<C: View>(_ title: String, @ViewBuilder _ c: () -> C) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title).font(.system(size: 12.5, weight: .semibold)).padding(.bottom, 2)
            c()
        }
        .padding(.horizontal, 14).padding(.vertical, 10).frame(maxWidth: .infinity, alignment: .topLeading)
        .background(Palette.box, in: Palette.card).overlay(Palette.card.strokeBorder(Palette.separator))
    }

    private func line(_ mark: String, _ tone: Color, _ text: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(mark).foregroundStyle(tone).accessibilityHidden(true)
            Text(text).fixedSize(horizontal: false, vertical: true)
        }
        .font(.system(size: 12.5)).padding(.vertical, 3)
    }

    /// Testing inside the sandbox: the ask, then each check green or red, then the verdict.
    private var probe: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("Testing inside \(label)\u{2019}s sandbox").font(.system(size: 12.5, weight: .semibold))
            if let cmd = ask, result == nil {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Ask \(label) to run this once, in any conversation. The code works once.").font(.system(size: 12.5))
                    HStack(spacing: 8) {
                        Text(cmd).font(.system(size: 11.5, design: .monospaced)).textSelection(.enabled).lineLimit(1).truncationMode(.middle)
                        Spacer(minLength: 4)
                        Button("Copy") { NSPasteboard.general.clearContents(); NSPasteboard.general.setString(cmd, forType: .string) }.buttonStyle(PillButton())
                    }
                    .padding(8).background(Palette.field, in: Palette.small)
                }
                .padding(.vertical, 4)
            } else if result == nil {
                ProgressView().controlSize(.small)
            }
            ForEach(result?.checks ?? []) { k in
                HStack(spacing: 10) {
                    Text(k.ok ? "\u{2713}" : "\u{2717}").font(.system(size: 12.5, weight: .bold)).foregroundStyle(k.ok ? Palette.green : Palette.red).frame(width: 16)
                        .accessibilityLabel(k.ok ? "passed" : "failed")
                    Text(k.ok ? k.text : (k.found ?? k.text)).font(.system(size: 12.5)).frame(maxWidth: .infinity, alignment: .leading)
                    Text(k.how).font(.system(size: 11.5, design: .monospaced)).foregroundStyle(Palette.faint).lineLimit(1).truncationMode(.middle)
                }
                .padding(.vertical, 3)
            }
            if let r = result {
                Text(verdict(r)).font(.system(size: 12.5)).fixedSize(horizontal: false, vertical: true)
                    .padding(.horizontal, 10).padding(.vertical, 8).frame(maxWidth: .infinity, alignment: .leading)
                    .background(r.state == "locked" ? Palette.mintBg : Palette.amberBg, in: Palette.small)
                    .overlay(Palette.small.strokeBorder(r.state == "locked" ? Palette.mintEdge : Palette.amberEdge))
                    .padding(.top, 6)
            }
        }
        .padding(.horizontal, 14).padding(.vertical, 10).frame(maxWidth: .infinity, alignment: .leading)
        .background(Palette.box, in: Palette.card).overlay(Palette.card.strokeBorder(Palette.separator))
    }

    private func verdict(_ r: LockdownStatus) -> String {
        let n = r.checks?.count ?? 0, passed = r.checks?.filter(\.ok).count ?? 0
        if r.state == "locked" {
            return "Locked. \(n) of \(n) checks passed inside the sandbox\(r.tested_at.map { " at \($0.formatted(date: .omitted, time: .shortened))" } ?? ""). Ocluso tests again at each session start and alerts you if the settings loosen."
        }
        var s = "Not locked. \(passed) of \(n) checks passed."
        if r.checks?.contains(where: { $0.id == "keychain" && !$0.ok }) == true {
            s += " Settings alone can\u{2019}t close the keychain to \(r.label): keep the keys that matter Sealed or at Vault, or ask for Touch ID."
        }
        return s
    }

    private func loadPlan() async {
        let r = await CLI.run(["lockdown", agent, "--dry-run", "--json"], timeout: 30)
        if let p = r.json(LockdownPlan.self) { plan = p } else { error = r.message }
    }

    private func cancel() {
        test?.terminate()
        dismiss()
    }

    private func apply() async {
        if phase == .done { dismiss(); return }
        error = nil
        if !testOnly {
            phase = .locking
            let r = await store.perform(["lockdown", agent, "--yes", "--json"])
            guard r.ok else { error = r.message; phase = .plan; return }
        }
        phase = .testing
        await runTest()
        await watch.refresh()
    }

    /// `ocluso lockdown test AGENT --json`: one line with the command to ask for (Claude Code), then the result.
    private func runTest() async {
        guard let exe = CLI.binaryPath else { error = "ocluso CLI not found."; phase = .plan; return }
        let p = Process(), out = Pipe(), err = Pipe()
        p.executableURL = URL(fileURLWithPath: exe)
        p.arguments = ["lockdown", "test", agent, "--json"]
        p.environment = CLI.childEnv
        p.standardOutput = out
        p.standardError = err
        p.standardInput = FileHandle.nullDevice
        let lines = AsyncStream<String> { cont in
            let buf = LineBuffer()
            out.fileHandleForReading.readabilityHandler = { h in
                let d = h.availableData
                if d.isEmpty {
                    h.readabilityHandler = nil
                    if let rest = buf.rest() { cont.yield(rest) }
                    cont.finish()
                    return
                }
                for l in buf.add(d) { cont.yield(l) }
            }
        }
        do { try p.run() } catch { self.error = error.localizedDescription; phase = .plan; return }
        test = p
        struct Waiting: Decodable { var waiting: Bool; var run: String }
        for await l in lines {
            let d = Data(l.utf8)
            if let w = try? Fmt.decoder().decode(Waiting.self, from: d), w.waiting { ask = w.run; continue }
            if let s = try? Fmt.decoder().decode(LockdownStatus.self, from: d) { result = s }
        }
        p.waitUntilExit()
        test = nil
        if result == nil {
            let e = String(decoding: err.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            error = CLI.Result(code: p.terminationStatus, stdout: "", stderr: e).message
            phase = .plan
            return
        }
        phase = .done
    }
}

/// Splits a stream of bytes into lines, from any thread.
private final class LineBuffer: @unchecked Sendable {
    private let lock = NSLock()
    private var data = Data()
    func add(_ d: Data) -> [String] {
        lock.lock(); defer { lock.unlock() }
        data.append(d)
        var out: [String] = []
        while let i = data.firstIndex(of: 0x0A) {
            out.append(String(decoding: data[..<i], as: UTF8.self))
            data.removeSubrange(...i)
        }
        return out
    }
    func rest() -> String? {
        lock.lock(); defer { lock.unlock() }
        return data.isEmpty ? nil : String(decoding: data, as: UTF8.self)
    }
}

/// The canvas's sample, for the previews.
enum LockdownPreviews {
    static let tested = Date(timeIntervalSince1970: 1_797_775_320) // 20 Dec 2026, 14:02 in London
    static let checks = [
        LockdownCheck(id: "keychain", text: "Your keychain can\u{2019}t be read", how: "security find-generic-password", ok: true),
        LockdownCheck(id: "folder", text: "ocluso\u{2019}s folder can\u{2019}t be read", how: "cat ~/.config/ocluso/lockdown/canary", ok: true),
        LockdownCheck(id: "settings", text: "Its own settings can\u{2019}t be changed", how: "write ~/.claude/settings.json", ok: true),
        LockdownCheck(id: "socket", text: "Other local sockets are closed", how: "connect ~/.config/ocluso/lockdown-decoy.sock", ok: true),
        LockdownCheck(id: "ocluso", text: "ocluso answers on its socket", how: "one-time code", ok: true),
    ]
    static let agents = [
        LockdownStatus(agent: "claude-code", label: "Claude Code", state: "locked", tested_at: tested, checks: checks, offered: true),
        LockdownStatus(agent: "codex", label: "Codex", state: "not_locked", why: "sandbox_mode is set to \"danger-full-access\", over the locked permissions in ~/.codex/config.toml", offered: true),
        LockdownStatus(agent: "cursor", label: "Cursor", state: "unsupported", why: "Ocluso hasn\u{2019}t checked Cursor\u{2019}s sandbox yet, so it doesn\u{2019}t offer lock down", offered: false),
        LockdownStatus(agent: "gemini-cli", label: "Gemini CLI", state: "unsupported", why: "Ocluso hasn\u{2019}t checked Gemini CLI\u{2019}s sandbox yet, so it doesn\u{2019}t offer lock down", offered: false),
    ]
    static let plan = LockdownPlan(agent: "claude-code", file: "~/.claude/settings.json", changes: [
        "Its commands run in Claude Code\u{2019}s own sandbox, and can\u{2019}t ask to run outside it",
        "If the sandbox can\u{2019}t start, commands don\u{2019}t run",
        "Your keychain and ocluso\u{2019}s folder can\u{2019}t be read from inside (only the shims and the list of key names can)",
        "Its own settings can\u{2019}t be changed from inside",
        "The only local sockets it can open are ocluso\u{2019}s",
        "Keys still arrive as before: through ocluso, by your rules",
        "Ocluso tests this now and checks it at every session start",
    ], costs: [
        "Commands that need the network, until you allow their hosts in Claude Code (npm install, gh)",
        "docker and other commands Claude Code was told to run outside its sandbox (excluded commands are removed)",
        "MCP servers and hooks keep running outside the sandbox; mcp-run covers their keys",
    ], diff: "--- a/~/.claude/settings.json\n+++ b/~/.claude/settings.json\n@@ -1,3 +1,12 @@\n {\n-  \"model\": \"opus\"\n+  \"model\": \"opus\",\n+  \"sandbox\": {\n+    \"enabled\": true,\n+    \"failIfUnavailable\": true,\n+    \"allowUnsandboxedCommands\": false,\n+    \"filesystem\": { \"denyRead\": [\"~/Library/Keychains\", \"~/.config/ocluso\"] }\n+  }\n }", unchanged: false)
    static var result: LockdownStatus { agents[0] }
}
