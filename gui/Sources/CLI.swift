import Foundation

/// Thin wrapper around the `ocluso` CLI. The GUI never handles a stored
/// value except transiently for copy-to-clipboard; new values typed into the
/// GUI are passed to the CLI on stdin.
enum CLI {
    struct Result {
        let code: Int32
        let stdout: String
        let stderr: String
        var timedOut = false
        var ok: Bool { code == 0 }
        /// What a person should read of what the CLI said. After it refuses an AI agent, the CLI goes on to tell
        /// the agent how to use keys; that part is not for the app's window. And when the CLI takes the app
        /// itself for an agent (the app was started from one), say what to do about that.
        static func forPeople(_ said: String) -> String {
            var s = said
            if let r = s.range(of: "How to use tokens with ocluso") { s = String(s[..<r.lowerBound]) }
            s = s.trimmingCharacters(in: .whitespacesAndNewlines)
            guard s.contains("not available to AI agents") else { return s }
            var who = "an AI agent"
            if let a = s.range(of: "(detected: "), let b = s.range(of: ")", range: a.upperBound..<s.endIndex) { who = Agents.label(String(s[a.upperBound..<b.lowerBound])) }
            return "Ocluso was started from \(who), so it may look but not change anything. Quit Ocluso and open it from the Dock or Finder."
        }

        var message: String {
            var s = Outside.text(Self.forPeople(stderr), lines: true, max: 1500)
            for prefix in ["ocluso: ", "error: "] where s.hasPrefix(prefix) { s.removeFirst(prefix.count) }
            // A sentence starts with a capital, but a key name stays as it is.
            if !s.isEmpty { return s.prefix(while: { !$0.isWhitespace }).allSatisfy(\.isLetter) ? s.prefix(1).uppercased() + s.dropFirst() : s }
            let o = Outside.text(stdout.trimmingCharacters(in: .whitespacesAndNewlines), lines: true)
            return o.isEmpty ? "ocluso gave no output (exit code \(code))." : o
        }
    }

    /// Where an installed CLI is looked for, in order.
    static var installPaths: [String] {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        return ["\(home)/.local/bin/ocluso", "/opt/homebrew/bin/ocluso", "/usr/local/bin/ocluso"]
    }

    /// For pictures of the app (gui/render-pages.sh): once this is set, no program is ever started. Every
    /// question to the CLI is answered by it instead, from made-up data, and there is no CLI to find. The app
    /// itself never sets it.
    nonisolated(unsafe) static var canned: (@Sendable (_ args: [String], _ executable: String?) -> Result)?

    static var bundledPath: String? { canned != nil ? nil : Bundle.main.url(forResource: "ocluso", withExtension: nil)?.path }

    /// Resolved on every use, so installing the CLI while the app is open works.
    /// An installed CLI always wins over the bundled copy, because shims and agent
    /// settings point at the CLI that wrote them. Of several, the newest.
    static var binaryPath: String? {
        if canned != nil { return nil }
        let found = installPaths.filter { FileManager.default.isExecutableFile(atPath: $0) }
        let best = found.enumerated().max { a, b in
            let (x, y) = (version(a.element) ?? "", version(b.element) ?? "")
            return x == y ? a.offset > b.offset : x.compare(y, options: .numeric) == .orderedAscending
        }?.element
        return best ?? bundledPath.flatMap { FileManager.default.isExecutableFile(atPath: $0) ? $0 : nil }
    }

    private static let lock = NSLock()
    private static var versions: [String: (changed: Date, version: String)] = [:]
    /// What `loadVersions` found out, unless the file has changed since.
    static func version(_ path: String) -> String? {
        lock.lock(); defer { lock.unlock() }
        guard let v = versions[path], v.changed == changed(path) else { return nil }
        return v.version
    }
    private static func changed(_ path: String) -> Date {
        (try? FileManager.default.attributesOfItem(atPath: URL(fileURLWithPath: path).resolvingSymlinksInPath().path)[.modificationDate] as? Date) ?? .distantPast
    }
    /// Asks every CLI there is for its version ("ocluso 0.3.0").
    static func loadVersions() async {
        for p in installPaths + [bundledPath].compactMap({ $0 }) where FileManager.default.isExecutableFile(atPath: p) && version(p) == nil {
            let at = changed(p)
            let r = await run(["version"], executable: p, timeout: 5)
            guard let v = r.stdout.split(whereSeparator: \.isWhitespace).last, v.first?.isNumber == true else { continue }
            remember(p, at, String(v))
        }
    }
    private static func remember(_ p: String, _ at: Date, _ v: String) { lock.lock(); versions[p] = (at, v); lock.unlock() }

    // MARK: The user's PATH

    private static var shellPath: [String] = []
    private static var asked: Task<Void, Never>?
    /// An app started from the Dock does not have the PATH of a terminal, so it
    /// would miss programs from nvm, asdf, mise or tfenv. Asks the login shell
    /// once, the way a new terminal starts it. Without an answer the usual
    /// folders have to do.
    static func loadPath() async { await pathTask().value }
    private static func pathTask() -> Task<Void, Never> {
        lock.lock(); defer { lock.unlock() }
        let t = asked ?? Task.detached { await askShell() }
        asked = t
        return t
    }
    private static func askShell() async {
        let shell = childEnv["SHELL"] ?? "/bin/zsh"
        guard shell.hasPrefix("/"), ["zsh", "bash", "fish"].contains((shell as NSString).lastPathComponent), FileManager.default.isExecutableFile(atPath: shell) else { return }
        let mark = "OCLUSO-PATH-" + UUID().uuidString // startup files may print things of their own
        let r = await run(["-i", "-l", "-c", "printf '%s%s%s' \(mark) \"$PATH\" \(mark)"], executable: shell, cwd: NSHomeDirectory(), timeout: 8)
        let parts = r.stdout.components(separatedBy: mark)
        guard parts.count == 3 else { return }
        // Not our own shims: the CLI looks for the real programs.
        setPath(parts[1].split(separator: ":").map(String.init).filter { $0.hasPrefix("/") && !$0.hasSuffix("/ocluso/shims") && !$0.hasSuffix("/tokenward/shims") })
    }
    private static func setPath(_ p: [String]) { lock.lock(); shellPath = p; lock.unlock() }

    /// Environment for child processes: drop agent markers (the GUI is a human UI).
    /// Whether a terminal would find this program.
    static func finds(_ command: String) -> Bool {
        (childEnv["PATH"] ?? "").split(separator: ":").contains { FileManager.default.isExecutableFile(atPath: "\($0)/\(command)") }
    }

    /// What AI tools set to say that a command is theirs, as the CLI reads them (internal/agent/detect.go). The app is
    /// a person's, also when an AI tool opened it, so none of these reach the CLI. A Go test keeps the two lists equal.
    static let agentMarkers = ["OCLUSO_AGENT", "CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "CODEX_SANDBOX", "CODEX_SANDBOX_NETWORK_DISABLED", "CODEX_CI",
                               "CODEX_THREAD_ID", "CODEX_MANAGED_BY_NPM", "CURSOR_AGENT", "GEMINI_CLI", "AIDER_MODEL", "OPENCODE", "AMP_AGENT", "GOOSE_TERMINAL",
                               "COPILOT_CLI", "COPILOT_AGENT_SESSION_ID", "ANTIGRAVITY_AGENT", "GROK_AGENT", "AI_AGENT", "AGENT"]

    static var childEnv: [String: String] {
        var env = ProcessInfo.processInfo.environment
        for k in ["SHLVL"] /* this is no shell, so `doctor` leaves out shell checks */ + agentMarkers {
            env.removeValue(forKey: k)
        }
        if env["SHELL"] == nil { env["SHELL"] = "/bin/zsh" }
        // Apps get a minimal PATH, so custom check commands (aws, gh…) would not be found.
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        lock.lock()
        let mine = shellPath
        lock.unlock()
        var path = (env["PATH"] ?? "/usr/bin:/bin:/usr/sbin:/sbin").split(separator: ":").map(String.init)
        for d in ["/usr/local/bin", "/opt/homebrew/sbin", "/opt/homebrew/bin", "\(home)/.local/bin"] where !path.contains(d) { path.insert(d, at: 0) }
        path = mine + path.filter { !mine.contains($0) }
        env["PATH"] = path.joined(separator: ":")
        return env
    }

    /// Splits a command the CLI suggests ("ocluso mcp-keys move 'my db' --file x") into
    /// arguments, so it can be run without a shell. Understands a leading "cd DIR &&".
    /// nil unless it is a plain `ocluso` command.
    static func suggested(_ line: String) -> (args: [String], cwd: String?)? {
        var words: [String] = [], word = "", inWord = false, quoted = false, escaped = false
        for c in line {
            if escaped { word.append(c); escaped = false } // only outside quotes
            else if quoted { if c == "'" { quoted = false } else { word.append(c) } }
            else if c == "'" { quoted = true; inWord = true }
            else if c == "\\" { escaped = true; inWord = true }
            else if c == " " { if inWord { words.append(word) }; word = ""; inWord = false }
            else if ";|<>()$`\"\n*?".contains(c) { return nil }
            else { word.append(c); inWord = true }
        }
        guard !quoted, !escaped else { return nil }
        if inWord { words.append(word) }
        var cwd: String?
        if words.count > 3, words[0] == "cd", words[2] == "&&" { cwd = words[1]; words.removeFirst(3) }
        guard words.first == "ocluso", !words.contains("&&") else { return nil }
        return (Array(words.dropFirst()), cwd)
    }

    /// Starts the CLI without waiting for it. It keeps running if the app dies.
    @discardableResult static func spawn(_ args: [String], stdin: String) -> Process? {
        guard let exe = binaryPath else { return nil }
        let p = Process(), inp = Pipe()
        p.executableURL = URL(fileURLWithPath: exe)
        p.arguments = args
        p.environment = childEnv
        p.standardInput = inp
        p.standardOutput = FileHandle.nullDevice
        p.standardError = FileHandle.nullDevice
        guard (try? p.run()) != nil else { return nil }
        _ = fcntl(inp.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1)
        try? inp.fileHandleForWriting.write(contentsOf: Data(stdin.utf8))
        try? inp.fileHandleForWriting.close()
        return p
    }

    private final class Output {
        private let lock = NSLock()
        private var out = Data(), err = Data()
        func set(out o: Data? = nil, err e: Data? = nil) { lock.lock(); out = o ?? out; err = e ?? err; lock.unlock() }
        var both: (Data, Data) { lock.lock(); defer { lock.unlock() }; return (out, err) }
    }

    /// Runs the CLI and hands over each line of its output as it comes.
    @MainActor static func stream(_ args: [String], line: @escaping @MainActor (String) -> Void) async {
        guard let exe = binaryPath else { return }
        let p = Process(), out = Pipe()
        p.executableURL = URL(fileURLWithPath: exe)
        p.arguments = args
        p.environment = childEnv
        p.standardOutput = out
        p.standardError = FileHandle.nullDevice
        p.standardInput = FileHandle.nullDevice
        guard (try? p.run()) != nil else { return }
        do { for try await l in out.fileHandleForReading.bytes.lines { line(l) } } catch { p.terminate() }
    }

    static func decode<T: Decodable>(_ type: T.Type, _ line: String) -> T? { Result(code: 0, stdout: line, stderr: "").json(type) }

    /// `timeout` (seconds) is for reports nobody asked for: they must never hang around.
    static func run(_ args: [String], stdin: String? = nil, executable: String? = nil, cwd: String? = nil, timeout: Double? = nil, shell: String? = nil) async -> Result {
        if let canned { return canned(args, executable) }
        guard let exe = executable ?? binaryPath else {
            return Result(code: 127, stdout: "", stderr: "ocluso CLI not found. Install it (see README) to ~/.local/bin.")
        }
        return await withCheckedContinuation { cont in
            DispatchQueue.global(qos: .userInitiated).async {
                let p = Process()
                p.executableURL = URL(fileURLWithPath: exe)
                p.arguments = args
                p.environment = shell.map { sh in childEnv.merging(["SHELL": sh]) { $1 } } ?? childEnv
                if let cwd { p.currentDirectoryURL = URL(fileURLWithPath: cwd) }
                let out = Pipe(), err = Pipe(), inp = Pipe()
                p.standardOutput = out
                p.standardError = err
                p.standardInput = inp
                do { try p.run() } catch {
                    cont.resume(returning: Result(code: 126, stdout: "", stderr: error.localizedDescription))
                    return
                }
                let late = DispatchSemaphore(value: 0) // signalled if it took too long
                if let timeout {
                    DispatchQueue.global().asyncAfter(deadline: .now() + timeout) {
                        guard p.isRunning else { return }
                        late.signal()
                        kill(p.processIdentifier, SIGKILL) // an interactive shell ignores a polite request
                    }
                }
                // A command that stops without reading its input must not take the app down.
                _ = fcntl(inp.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1)
                if let s = stdin { try? inp.fileHandleForWriting.write(contentsOf: Data(s.utf8)) }
                try? inp.fileHandleForWriting.close()
                // Read both pipes concurrently to avoid deadlock on large output.
                let got = Output()
                let g = DispatchGroup()
                g.enter(); DispatchQueue.global().async { got.set(out: out.fileHandleForReading.readDataToEndOfFile()); g.leave() }
                g.enter(); DispatchQueue.global().async { got.set(err: err.fileHandleForReading.readDataToEndOfFile()); g.leave() }
                // Something a killed shell started may hold the pipes open for good.
                if let timeout { _ = g.wait(timeout: .now() + timeout + 1) } else { g.wait() }
                p.waitUntilExit()
                let (outData, errData) = got.both
                cont.resume(returning: Result(code: p.terminationStatus,
                                              stdout: String(decoding: outData, as: UTF8.self),
                                              stderr: String(decoding: errData, as: UTF8.self),
                                              timedOut: late.wait(timeout: .now()) == .success))
            }
        }
    }
}
