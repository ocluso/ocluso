import Foundation

// What the CLI's reports say. Older CLIs lack some of these commands; then
// decoding gives nil and the app leaves that part out. None contains a value.

/// Mirrors `ocluso where --json`.
struct WhereResponse: Codable, Equatable {
    struct Place: Codable, Hashable, Identifiable {
        var id: String { folder }
        var folder: String
        var exists: Bool?
        var commands: [String]?
        var uses: Int?
        var last: Date?
        var agents: [String]?
        var declared: [String]? // ocluso.toml | use | env | mcp
        var mcp_servers: [String]? // "github (Cursor)"
        var evidence: [String]? // declared | seen
        var stale: Bool? // seen, but not for 90 days
        var repo: String? // "github.com/owner/name", the same on every computer
        /// An MCP server started outside any folder, say.
        var isUnknown: Bool { folder.isEmpty }
        var isGone: Bool { exists == false && !isUnknown }
    }
    /// A place outside this computer that has the key too.
    struct Copy: Codable, Hashable {
        var place: String
        var by_hand: Bool?
        var at: Date?
        var behind: Bool? // it has an older value than the one stored
    }
    struct Entry: Codable, Equatable {
        var name: String
        var commands: [String]?
        var places: [Place]?
        var copies: [Copy]?
        var version: Int?
        var uses: Int? // every use, as far as the log goes back; nil from older CLIs
        var folders: Int?
        var record_hosts: Bool?
        var sent_to: [Host]? // with record_hosts: where its commands connected, most used first
    }
    struct Host: Codable, Hashable, Identifiable {
        var id: String { host }
        var host: String
        var uses: Int
        var first: Date
        var last: Date
        var commands: [String]?
        var actors: [String]? // "human" or an agent
    }
    var since: Date?
    var tokens: [Entry]
    var projects: [String: String]? // a folder whose project isn't above it (a git worktree elsewhere) -> that project
}

/// One row of `ocluso trust --list --json`: a project file, .env file or config file you approved.
struct TrustRow: Codable, Hashable {
    var path: String
    var state: String // trusted | changed | missing
    var trusted_at: Date?
    var tokens: [String]?
    var commands: [String]?
    var refs: [String: String]? // set for a .env file
    var config_file: Bool?
    var not_stored: [String]? // approved, but no key has the name
    var not_set_up: [String]? // approved, but `ocluso trust` has to finish it
    var now_tokens: [String]? // changed since approved: what it asks for now
    var now_commands: [String]?
}

/// A folder that asks for keys, whether or not you approved it.
struct ProjectInfo: Identifiable, Hashable {
    var id: String { path }
    let path: String // short, as Folder.short gives it
    var kind = "folder" // folder | env
    var state: String // trusted | changed | missing | untrusted
    var since: Date?
    var tokens: [String] = []
    var commands: [String] = []
    var notStored: [String] = []
    var notSetUp: [String] = []
    var file: String? // the .ocluso.toml itself, short; nil when only `where` named the folder
    var nowTokens: [String]? // changed since approved: what it asks for now
    var nowCommands: [String]?
    var waits: Bool { state == "untrusted" || state == "changed" }
}

/// Mirrors `ocluso impact NAME --json`: what replacing a key touches. Names only, never a value.
struct ImpactResponse: Codable, Equatable {
    struct Copy: Codable, Hashable {
        var place: String
        var by_hand: Bool // only you can update it; else Ocluso sends the new value there
        var at: Date?
        var behind: Bool? // the key was replaced after that copy was made
    }
    var name: String
    var version: Int?
    var provider: String?
    var places: [WhereResponse.Place]
    var copies: [Copy]
    var idle_commands: [String]? // it goes to them, but they never used it
    var steps: [String]
    var coverage: String
}

/// Mirrors `ocluso integrations --json`.
struct IntegrationsResponse: Codable, Equatable {
    struct Part: Codable, Hashable { var name: String; var ok: Bool }
    struct Tool: Codable, Hashable, Identifiable {
        var id: String
        var name: String
        var status: String // connected | partial | missing | not_installed
        var automatic: Bool?
        var parts: [Part]?
        var fix: String?
        var file: String?    // where snippet goes
        var snippet: String? // goes inside "mcpServers"
        var note: String?
        /// What `setup --only` needs to connect just this tool, from the CLI's own command. nil: connect everything.
        var only: String? {
            guard let c = CLI.suggested(fix ?? ""), c.args.count == 3, c.args[0] == "setup", c.args[1] == "--only" else { return nil }
            return c.args[2]
        }
        var guarded: Bool { parts?.contains { $0.name == "guard" && $0.ok } == true }
        /// It can have a guard and hasn't. Claude Desktop, and VS Code without Copilot, list no such part: there is none to turn on.
        var guardOff: Bool { parts?.contains { $0.name == "guard" && !$0.ok } == true }
    }
    struct Server: Codable, Hashable, Identifiable {
        var id: String { "\(file ?? "")|\(folder ?? "")|\(app ?? "")|\(server)" }
        /// The file itself is the problem: it could not be read.
        var isWholeFile: Bool { server == "(whole file)" }
        var title: String { Outside.name(isWholeFile ? (file.map { ($0 as NSString).lastPathComponent } ?? "Settings file") : server) }
        /// The same name where it stands alone, as a card's or a row's title: no quote marks, which are for a
        /// name inside a sentence.
        var heading: String { Outside.shorten(Outside.text(isWholeFile ? (file.map { ($0 as NSString).lastPathComponent } ?? "Settings file") : server), 40) }
        var appName: String? { app.map { Outside.shorten($0, 30) } }
        /// The CLI's own command for moving the key, as arguments. nil if it offers none.
        var move: (args: [String], cwd: String?)? {
            guard status == "exposed", var c = CLI.suggested(fix ?? ""), c.args.starts(with: ["mcp-keys", "move"]) else { return nil }
            // Only in this file: other apps may have a server of the same name.
            if !c.args.contains("--file"), let f = file, !f.isEmpty {
                guard !f.contains(",") else { return nil } // the option takes a list
                c.args += ["--file", Folder.full(f)]
            }
            return c
        }
        var server: String
        var app: String?
        var file: String?
        var status: String // protected | exposed | no_key | check
        var keys: [String]?
        var tokens: [String]?
        var reason: String?
        var in_git: Bool?
        var fix: String?
        var folder: String? // the project it belongs to
        /// The package its command downloads at each start, if it does.
        struct Package: Codable, Hashable {
            var spec: String
            var pinned: Bool
            var pin: String? // the exact version npx has now
            /// "0.6.2" of "@acme/mcp@0.6.2".
            var version: String? { pin.flatMap { $0.range(of: "@", options: .backwards) }.map { String(pin![$0.upperBound...]) } }
        }
        var package: Package?
    }
    var tools: [Tool]
    var mcp_servers: [Server]?
}

/// Mirrors `ocluso mcp-keys move SERVER --dry-run --json`.
struct MCPKeysResponse: Codable {
    struct Server: Codable, Hashable, Identifiable {
        var id: String { "\(file)|\(server)" }
        var file: String
        var server: String
        var keys: [String]?
        var action: String // move | keep
        var reason: String?
        var tokens: [String]?
        var in_git: Bool?
    }
    struct File: Codable { var file: String; var change: FileChange }
    var servers: [Server]
    var files: [File]? // with move: what it does to each settings file, or did
}

/// Mirrors `ocluso doctor --json`.
struct DoctorResponse: Codable, Equatable {
    struct Check: Codable, Hashable {
        var id: String // can repeat
        var title: String
        var status: String // ok | warn | fail
        var detail: String?
        var fix: String? // to show, never to run
        /// The files it is about, by tool, if `detail` only counts them.
        struct Files: Codable, Hashable { var tool: String; var paths: [String] }
        var files: [Files]?
    }
    var ok: Bool
    var checks: [Check]
}

/// Mirrors `ocluso log --to --json`: whether activity is sent somewhere.
struct LogToResponse: Codable, Equatable {
    var on: Bool
    var to: String
    var level: String // names | full | trace
    var by: String // you | company
    var last_success: Date?
    var backlog: Int
    var dropped: Int
    var error: String
    /// Each place it goes to: your company's, your own. Missing before ocluso 0.15, which had one.
    var destinations: [LogPlace]?
    var places: [LogPlace] {
        if let d = destinations { return d }
        return on ? [LogPlace(to: to, level: level, by: by, last_success: last_success, backlog: backlog, dropped: dropped, refused: nil, refused_why: nil, error: error)] : []
    }
    var own: LogPlace? { places.first { $0.by != "company" } }
    var company: LogPlace? { places.first { $0.by == "company" } }
    var host: String { URLComponents(string: to)?.host ?? to }
    var text: String {
        let what = switch level {
        case "trace": "key names, who used them, programs, folders, your user name, this Mac's name, the AI session, where a key went and key fingerprints (level trace)"
        case "full": "key names, who used them, programs and folders (level full)"
        default: "key names and who used them (level names)"
        }
        let late = error.isEmpty ? "" : " Nothing is arriving there right now."
        return (by == "company" ? "Your company's policy sends this activity there: " : "You send this activity there: ") + what + ". Never a key." + late
    }
}

/// One place the activity goes to.
struct LogPlace: Codable, Equatable, Identifiable {
    var to: String
    var level: String
    var by: String // company | you
    var ca: String? // the name of the file with the server's own certificate
    var last_success: Date?
    var backlog: Int
    var dropped: Int
    var refused: Int?
    var refused_why: String?
    var error: String
    var id: String { by }
    var product: LogProduct { LogProduct.of(to) }
    var address: String { LogProduct.address(of: to) }
    /// Lines wait for longer than the sender normally takes.
    var stuck: Bool { !error.isEmpty || backlog > 0 && (last_success.map { $0.timeIntervalSinceNow < -300 } ?? false) }
}

/// What kind of log server an address is for. The part before "+https" says so.
enum LogProduct: String, CaseIterable, Identifiable {
    case splunk, datadog, loki, elastic, otlp, https, syslog
    var id: String { rawValue }
    var name: String {
        switch self {
        case .splunk: "Splunk"
        case .datadog: "Datadog"
        case .loki: "Loki"
        case .elastic: "Elastic"
        case .otlp: "OTLP"
        case .https: "HTTPS"
        case .syslog: "Syslog"
        }
    }
    /// Said where there is room.
    var long: String {
        switch self {
        case .loki: "Grafana Loki"
        case .elastic: "Elasticsearch"
        case .otlp: "OpenTelemetry"
        case .https: "Your own server"
        default: name
        }
    }
    var scheme: String {
        switch self {
        case .https: "https://"
        case .syslog: "syslog+tls://"
        default: rawValue + "+https://"
        }
    }
    var hint: String {
        switch self {
        case .splunk: "http-inputs-acme.splunkcloud.com"
        case .datadog: "http-intake.logs.datadoghq.eu"
        case .loki: "logs-prod-012.grafana.net"
        case .elastic: "es.example.com:9243/ocluso-activity"
        case .otlp: "collector.example.com:4318"
        case .https: "logs.example.com/ocluso"
        case .syslog: "logs.example.com:6514"
        }
    }
    /// What it takes to sign in, or nil if it has no sign-in.
    var token: String? {
        switch self {
        case .splunk: "HEC token"
        case .datadog: "API key"
        case .loki: "USER:TOKEN, or empty for your own Loki"
        case .elastic: "Encoded API key"
        case .otlp: "TOKEN or USER:TOKEN"
        case .https: "Token, if it wants one"
        case .syslog: nil
        }
    }
    /// What to know before you hand over the token.
    var warning: String? { self == .datadog ? "This key isn't limited to logs: it can add any kind of data to your Datadog." : nil }
    /// The kind an address names itself, as "loki+https://…" does. nil for a plain one, which fits several.
    static func pasted(_ s: String) -> LogProduct? {
        let t = s.trimmingCharacters(in: .whitespacesAndNewlines)
        return allCases.first { $0 != .https && t.hasPrefix($0.scheme) }
    }
    /// http:// without the s, also as in "loki+http://".
    static func isPlain(_ s: String) -> Bool { s.trimmingCharacters(in: .whitespacesAndNewlines).range(of: "^([a-z]+\\+)?http://", options: [.regularExpression, .caseInsensitive]) != nil }
    static func of(_ to: String) -> LogProduct {
        if to.hasPrefix("syslog") { return .syslog }
        let kind = to.components(separatedBy: "+https://").first ?? ""
        return to.hasPrefix("https://") ? .https : LogProduct(rawValue: kind) ?? .https
    }
    static func address(of to: String) -> String { to.range(of: "://").map { String(to[$0.upperBound...]) } ?? to }
}

/// Mirrors `ocluso _dotenv --json`.
struct DotenvResponse: Codable, Equatable {
    struct Ref: Codable, Hashable {
        var `var`: String
        var token: String?
        var stored: Bool?
    }
    struct Plain: Codable, Hashable {
        var `var`: String
        var line: Int?
        var reason: String? // empty: can be moved
    }
    struct File: Codable, Hashable, Identifiable {
        var id: String { file }
        var file: String
        var trust: String? // trusted | untrusted | changed | replaced | none
        var in_git: Bool?
        var refs: [Ref]?
        var plain: [Plain]?
        var problem: String?
    }
    var files: [File]
}

/// Mirrors `ocluso sources --json`: other secret managers a key can stay in.
struct SourcesResponse: Codable, Equatable {
    struct Source: Codable, Hashable, Identifiable {
        var id: String
        var name: String
        var scheme: String
        var installed: Bool?
        var example: String?
        /// Ocluso can write there: Replace puts the new key there, and added keys can be kept there.
        var writes: Bool?
        /// How a place for several keys is written, such as "vault://secret/team".
        var place: String?
    }
    var sources: [Source]
}

enum Folder {
    /// "/Users/maya/api" -> "~/api"
    static func short(_ path: String) -> String {
        for home in homes {
            if path == home { return "~" }
            if path.hasPrefix(home + "/") { return "~" + path.dropFirst(home.count) }
        }
        return path
    }
    /// The home folder as paths spell it: macOS puts /private in front of /tmp and /var for some programs.
    private static let homes: [String] = {
        let h = NSHomeDirectory()
        return h.hasPrefix("/private/") ? [h, String(h.dropFirst(8))] : [h, "/private" + h]
    }()
    /// "shop-api": the folder's own name, for a title.
    static func name(_ path: String) -> String {
        let s = short(path)
        return s == "~" ? "Home folder" : (s as NSString).lastPathComponent
    }
    static func full(_ path: String) -> String {
        path == "~" || path.hasPrefix("~/") ? NSHomeDirectory() + path.dropFirst() : path
    }
    /// Safe to paste into a shell, with a leading ~ still working.
    static func quoted(_ path: String) -> String {
        let p = short(path)
        if p.range(of: "^[A-Za-z0-9~/._@+][A-Za-z0-9~/._@+-]*$", options: .regularExpression) != nil { return p }
        let q = { (s: String) in "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'" }
        return p.hasPrefix("~/") ? "~/" + q(String(p.dropFirst(2))) : q(p)
    }
    /// A temporary folder, such as an agent's scratchpad, whose path says little.
    static func isScratch(_ path: String) -> Bool {
        let p = full(path)
        if short(p).hasPrefix("~") { return false } // the home folder may itself be in one, as in a test
        return ["/tmp/", "/private/tmp/", "/var/folders/", "/private/var/folders/"].contains { p.hasPrefix($0) }
    }
    /// macOS asks the user before an app may look in these, so only go there when they ask.
    static func isPrivate(_ path: String) -> Bool {
        let p = short(full(path))
        return p == "~" || ["~/Documents", "~/Desktop", "~/Downloads", "~/Library", "~/Pictures", "~/Movies", "~/Music", "/Volumes", "/Network"]
            .contains { p == $0 || p.hasPrefix($0 + "/") }
    }
}

// MARK: - Activity by task

/// What one person or agent did in one folder in one go, or one kind of change.
struct ActivityTask: Identifiable, Hashable {
    let id: String // of its oldest entry, so it stays the same while the task goes on
    let actor: String
    let folder: String?
    let entries: [AuditEntry] // newest first

    var last: Date { entries[0].time }
    var used: [AuditEntry] { entries.filter { $0.event == "access" } }
    var blocked: [AuditEntry] { entries.filter { $0.event == "denied" } }
    var isUse: Bool { ["access", "denied"].contains(entries[0].event) }
    /// The agent's conversation this happened in, if it said.
    var session: String? { entries.first { $0.session != nil }?.session }
    var isAgent: Bool { actor != "human" }
    var mark: String { entries[0].event == "check" ? "check" : actor } // for ActorMark
    var tokens: [String] {
        var seen = Set<String>()
        return entries.flatMap { $0.tokens ?? [] }.filter { seen.insert($0).inserted }
    }
    var failed: Int { used.filter { $0.exit != nil && $0.exit != "exit 0" }.count }

    /// Breaks longer than this start a new task.
    static let pause: TimeInterval = 45 * 60

    /// Takes entries newest first. `roots` are known folders, so work in ~/api/src counts as ~/api.
    static func group(_ entries: [AuditEntry], roots: [String] = []) -> [ActivityTask] {
        struct Open { var actor: String; var folder: String?; var entries: [AuditEntry] }
        var tasks: [Open] = []
        var open: [String: Int] = [:]
        var known: [String: String] = [:] // cwd -> folder
        for e in entries {
            let use = e.event == "access" || e.event == "denied"
            var folder: String?
            if use, let cwd = e.cwd, !cwd.isEmpty {
                let f = known[cwd] ?? root(of: Folder.short(cwd), in: roots)
                known[cwd] = f
                folder = f
            }
            let who = e.actor + "|" + (e.client ?? "")
            // Checks, additions and deletions often come in batches; other changes are told apart by key.
            let batch = ["check", "add", "remove"].contains(e.event)
            let key = use ? "\(who)|in|\(folder ?? "")|\(e.session ?? "")" : "\(who)|\(e.event)|\(batch ? "" : (e.tokens ?? []).joined(separator: ","))"
            if let i = open[key], let prev = tasks[i].entries.last, prev.time.timeIntervalSince(e.time) <= (use || e.event == "request" ? pause : 300),
               Calendar.current.isDate(prev.time, inSameDayAs: e.time) {
                tasks[i].entries.append(e)
            } else {
                open[key] = tasks.count
                tasks.append(Open(actor: e.actor, folder: folder, entries: [e]))
            }
        }
        return tasks.map { ActivityTask(id: $0.entries.last!.id, actor: $0.actor, folder: $0.folder, entries: $0.entries) }
    }

    /// Folders whose project is somewhere else, such as a git worktree outside its repository; from `where`.
    nonisolated(unsafe) static var moved: [String: String] = [:] // set on the main thread, read while grouping there

    private static func root(of folder: String, in roots: [String]) -> String {
        if let m = moved.first(where: { folder == $0.key || folder.hasPrefix($0.key + "/") }) { return m.value }
        return roots.filter { folder == $0 || folder.hasPrefix($0 + "/") }.max { $0.count < $1.count } ?? folder
    }

    /// The name an MCP app gave itself, if there is one.
    var who: String {
        guard isAgent else { return "You" }
        // An MCP app names itself; the ones Ocluso knows go by their usual name.
        if let c = entries[0].client, !Agents.known.contains(c.lowercased()) { return Outside.name(c, max: 30) }
        return Agents.label(entries[0].client?.lowercased() ?? actor)
    }
    /// The folder, for a sentence.
    var place: String? { folder.map { Outside.name($0, max: 60) } }
    private var keys: String {
        let t = tokens
        return t.isEmpty ? "a key" : (t.count <= 2 ? t.joined(separator: " and ") : Fmt.count(t.count, "key"))
    }

    /// The host in "on: loki+https://logs.example.com (trace)".
    private var logHost: String {
        let to = entries[0].result?.dropFirst(4).split(separator: " ").first.map(String.init) ?? ""
        return to.isEmpty ? "another place" : Outside.name(LogProduct.address(of: to), max: 60)
    }

    /// "Claude Code in ~/api", or "You replaced NPM_TOKEN".
    var title: String {
        if isUse { return place.map { "\(who) in \($0)" } ?? who }
        switch entries[0].event {
        case "check": return "Checked \(keys)"
        case "send": return entries[0].result?.hasPrefix("sent") == true ? "\(who) sent \(keys) to another place" : "\(who) changed the list of copies of \(keys)"
        case "move": return "\(who) moved the list of keys between computers"
        case "copy": return "\(who) copied \(keys)"
        case "add": return "\(who) added \(keys)"
        case "log-to": return entries[0].result?.hasPrefix("off") == true ? "\(who) stopped sending the log elsewhere" : "\(who) started sending the log to \(logHost)"
        case "rotate": return "\(who) replaced \(keys)"
        case "edit": return "\(who) changed \(keys)"
        case "remove": return "\(who) deleted \(keys)"
        case "setup": return "\(who) connected tools to Ocluso"
        case "teardown": return "\(who) disconnected tools from Ocluso"
        case "request": return "\(who) asked for \(keys)"
        case "trust": return "\(who) approved a folder"
        case "untrust": return "\(who) withdrew a folder's approval"
        case "failed": return "\(who) could not use \(keys)"
        case "read": return "Ocluso read \(keys)"
        case "cleanup": return "\(who) removed plain-text copies of \(keys)"
        default: return "\(who): \(entries[0].event.replacingOccurrences(of: "_", with: " "))"
        }
    }

    /// "3 commands, 1 blocked"
    var summary: String {
        guard isUse else {
            if entries[0].event == "request", entries.count > 1 { return "\(entries.count) times" }
            guard entries[0].event == "check" else { return "" }
            let bad = entries.filter { !($0.result ?? "").hasPrefix("valid") }.count
            return bad > 0 ? "\(bad) didn't pass" : (entries.count == 1 ? "works" : "all work")
        }
        var parts: [String] = []
        if !used.isEmpty { parts.append(Fmt.count(used.count, "command")) }
        if failed > 0 { parts.append("\(failed) failed") }
        if !blocked.isEmpty { parts.append("\(blocked.count) blocked") }
        return parts.joined(separator: ", ")
    }

    func matches(_ q: String) -> Bool {
        q.isEmpty || title.localizedCaseInsensitiveContains(q) || entries.contains { e in
            ((e.tokens ?? []) + [e.command, e.cwd, e.client].compactMap { $0 }).contains { $0.localizedCaseInsensitiveContains(q) }
        }
    }
}

extension AuditEntry {
    /// Why it was blocked, in plain words.
    var reason: String {
        let r = result ?? ""
        if r.hasPrefix("guard: ") {
            switch String(r.dropFirst(7)) {
            case "env-dump": return "it would list every variable, keys included"
            case "keychain-file", "keyring-file": return "it would read the files keys are kept in"
            case "project-trust": return "only you can approve a folder"
            case "audit-tamper": return "it would change Ocluso's log"
            default: return "it could have shown a key"
            }
        }
        if r.contains("off-limits") { return "this key is off-limits to AI agents" }
        if r.contains("copying a value to the clipboard") { return "it tried to copy a key" }
        if r.contains("not available to agents") { return "only you can do that" }
        if r.hasPrefix("project file not trusted") { return "you haven't approved this folder's settings" }
        if r.contains("not an approved MCP server") { return "this MCP server isn't approved" }
        return r.replacingOccurrences(of: "token", with: "key")
    }
}
