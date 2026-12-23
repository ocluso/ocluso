import SwiftUI

/// An AI agent's request for a key, as `ocluso _asks` describes it. It never
/// holds a value: the user types that here, and it goes to the CLI.
struct Ask: Codable, Identifiable, Hashable {
    var id: String
    var kind: String // add | rotate
    var name: String
    var env: [String]?
    var commands: [String]?
    var provider: String?
    var reason: String? // the agent's own words
    var `for`: String?  // the command it wants to run
    var agent: String
    var at: Date?
    var session: String? // the agent's own id for its conversation
    var page: String?   // where such a key is made; from the CLI's own list
    var `where`: String?

    var isRotation: Bool { kind == "rotate" }
    /// "Claude Code", from what the agent calls itself.
    var who: String { Agents.known.contains(agent) || agent == "devin" || agent == "copilot" ? Agents.label(agent) : Outside.name(Agents.label(agent), max: 34) }
    var title: String { isRotation ? "\(who) says \(name) stopped working" : "\(who) asks for \(name)" }
    var short: String { isRotation ? "Wants a new one" : "Waiting for you" }
    /// Only a plain https address is ever opened.
    var makeURL: URL? { page.flatMap(URL.init(string:)).flatMap { $0.scheme == "https" && $0.host() != nil ? $0 : nil } }
}

struct AsksResponse: Codable { var asks: [Ask] }

/// Keeps `ocluso _asks --listen` running for as long as the app does. While it
/// runs, agents put their requests here instead of opening a system dialog. It
/// ends by itself when the app goes away, because its input closes.
@MainActor final class AskListener {
    static let shared = AskListener()
    private var process: Process?
    private var input: Pipe?
    private var buffer = Data()
    private var failures = 0

    func start() {
        guard process == nil else { return }
        guard let exe = CLI.binaryPath else { return again() }
        let p = Process(), out = Pipe(), inp = Pipe()
        p.executableURL = URL(fileURLWithPath: exe)
        p.arguments = ["_asks", "--listen"]
        p.environment = CLI.childEnv
        p.standardOutput = out
        p.standardInput = inp
        p.standardError = FileHandle.nullDevice
        out.fileHandleForReading.readabilityHandler = { h in
            let d = h.availableData
            if d.isEmpty { h.readabilityHandler = nil; return }
            DispatchQueue.main.async { MainActor.assumeIsolated { AskListener.shared.got(d) } }
        }
        p.terminationHandler = { _ in DispatchQueue.main.async { MainActor.assumeIsolated { AskListener.shared.ended() } } }
        guard (try? p.run()) != nil else { return again() }
        _ = fcntl(inp.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1)
        process = p
        input = inp
        buffer = Data()
    }

    func stop() {
        try? input?.fileHandleForWriting.close()
        input = nil
    }

    private func got(_ d: Data) {
        buffer.append(d)
        guard let end = buffer.lastIndex(of: 0x0A) else { return }
        let lines = buffer[..<end].split(separator: 0x0A)
        buffer = Data(buffer[buffer.index(after: end)...])
        guard let last = lines.last, let r = try? Fmt.decoder().decode(AsksResponse.self, from: Outside.json(String(decoding: last, as: UTF8.self))) else { return }
        failures = 0
        TokenStore.shared.setAsks(r.asks)
    }

    private func ended() {
        process = nil
        input = nil
        TokenStore.shared.setAsks([])
        again()
    }

    /// An older ocluso command doesn't have this and ends at once: try again later, it may get updated.
    private func again() {
        failures += 1
        let wait = min(Double(failures) * 20, 300)
        DispatchQueue.main.asyncAfter(deadline: .now() + wait) { MainActor.assumeIsolated { AskListener.shared.start() } }
    }
}

/// The agent's words, what it wants to run, and the one field that answers it.
struct AskForm: View {
    let ask: Ask
    var compact = false   // in the menu bar panel: buttons under the field
    var takesFocus = false // on a page the user chose; never where it would take typing away
    @EnvironmentObject var store: TokenStore
    @State private var value = ""
    @State private var pasted = PasteWatch()
    @State private var error: String?
    @State private var working = false
    @FocusState private var typing: Bool

    private var trimmed: String { value.trimmingCharacters(in: .whitespacesAndNewlines) }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if let r = ask.reason, !r.isEmpty {
                HStack(alignment: .top, spacing: 10) {
                    RoundedRectangle(cornerRadius: 1).fill(Theme.accent.opacity(0.6)).frame(width: 2)
                    VStack(alignment: .leading, spacing: 3) {
                        Eyebrow(text: "It says")
                        Text(Outside.text(r, max: 240)).font(.ui(size: 13)).foregroundStyle(Theme.ink).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                    }
                }
                .fixedSize(horizontal: false, vertical: true)
            }
            if let c = ask.for, !c.isEmpty {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Text("To run").font(.ui(size: 11.5)).foregroundStyle(Theme.soft)
                    Text(Outside.text(c, max: 160)).font(.ui(size: 13, design: .monospaced)).foregroundStyle(Theme.ink).lineLimit(2).truncationMode(.middle).textSelection(.enabled)
                }
            }
            let layout = compact ? AnyLayout(VStackLayout(alignment: .leading, spacing: 8)) : AnyLayout(HStackLayout(spacing: 8))
            layout {
                SecureField("Key", text: Binding(get: { value }, set: { pasted.changed(from: value, to: $0); value = $0 }), prompt: Text(ask.isRotation ? "Paste the new key" : "Paste the key"))
                    .focused($typing).disabled(working).modifier(FieldLook(on: typing))
                    .onSubmit { Task { await answer() } }
                    .accessibilityLabel(ask.isRotation ? "New key for \(ask.name)" : "Key for \(ask.name)")
                HStack(spacing: 8) {
                    Button(ask.isRotation ? "Replace" : "Store") { Task { await answer() } }.buttonStyle(MainButton()).disabled(trimmed.isEmpty || working)
                    Button("Decline") { Task { await store.decline(ask) } }.buttonStyle(MainButton(strong: false)).disabled(working)
                        .help("Tells the agent no. It won't ask again for a few minutes")
                }
            }
            .controlSize(.large)
            if let e = error { InlineError(text: e) }
            HStack(spacing: 6) {
                Image(systemName: "eye.slash.fill").font(.ui(size: 10)).foregroundStyle(Theme.good).accessibilityHidden(true)
                Text("Goes into \(ask.where ?? "your keychain") as \(arrives). \(ask.who) is only told that it is there.").font(.ui(size: 11.5)).foregroundStyle(Theme.soft).fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 8)
                if !compact, let u = ask.makeURL, let host = u.host() {
                    Button(ask.isRotation ? "Make a new one at \(host)" : "Make one at \(host)") { NSWorkspace.shared.open(u) }
                        .buttonStyle(LinkButton()).fixedSize()
                }
            }
        }
        .onAppear { if takesFocus { typing = true } }
    }

    private var arrives: String {
        let env = (ask.env ?? []).first ?? ask.name
        let cmds = ask.commands ?? []
        return "$" + env + (cmds.isEmpty ? "" : ", for " + cmds.formatted(.list(type: .and)))
    }

    private func answer() async {
        guard !trimmed.isEmpty, !working else { return }
        working = true
        defer { working = false }
        error = await store.answer(ask, with: trimmed)
        if error == nil {
            value = ""
            pasted.clear()
        }
    }
}

/// What an AI coding session is called, so that "Claude Code" becomes the one you recognise.
/// Read from the agent's own files on this Mac: only the line that holds the title.
@MainActor final class SessionNames: ObservableObject {
    static let shared = SessionNames()
    @Published private var names: [String: String] = [:]
    private var asked: [String: Date] = [:]

    /// nil until it is known, and for sessions without a title.
    func name(_ id: String?) -> String? {
        guard let id else { return nil }
        if asked[id].map({ Date().timeIntervalSince($0) > 300 }) ?? true { lookUp(id) } // a title can change
        return names[id].flatMap { $0.isEmpty ? nil : $0 }
    }

    private func lookUp(_ id: String) {
        asked[id] = Date()
        guard id.range(of: #"^[0-9A-Za-z][0-9A-Za-z_-]{7,63}$"#, options: .regularExpression) != nil else { return }
        Task.detached(priority: .utility) {
            let n = Self.read(id) ?? ""
            await MainActor.run { if SessionNames.shared.names[id] != n { SessionNames.shared.names[id] = n } }
        }
    }

    /// Claude Code keeps one file per session and writes its title there again and again, so the end of the file has it.
    nonisolated private static func read(_ id: String) -> String? {
        let base = (ProcessInfo.processInfo.environment["CLAUDE_CONFIG_DIR"] ?? NSHomeDirectory() + "/.claude") + "/projects"
        guard let dirs = try? FileManager.default.contentsOfDirectory(atPath: base) else { return nil }
        struct Line: Decodable { var type: String; var customTitle: String? }
        for d in dirs {
            guard let h = FileHandle(forReadingAtPath: "\(base)/\(d)/\(id).jsonl") else { continue }
            defer { try? h.close() }
            let size = (try? h.seekToEnd()) ?? 0
            try? h.seek(toOffset: size > 600_000 ? size - 600_000 : 0)
            guard let data = try? h.readToEnd() else { return nil }
            for line in data.split(separator: 0x0A).reversed() where line.count < 4000 {
                guard let l = try? JSONDecoder().decode(Line.self, from: line), l.type == "custom-title", let t = l.customTitle, !t.isEmpty else { continue }
                return Outside.text(t, max: 200) // whole: each place cuts it to its own room
            }
            return nil
        }
        return nil
    }
}
