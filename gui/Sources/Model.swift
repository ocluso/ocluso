import Foundation
import AppKit
import CryptoKit
import LocalAuthentication
import UserNotifications

struct LastCheck: Codable, Hashable {
    var at: Date?
    var status: String
    var message: String?
    var identity: String?
    var scopes: [String]?
}

struct CustomCheck: Codable, Hashable {
    var command: String?
    var url: String?
    var headers: [String]?
    var with: [String]?
}

struct HealthReport: Codable, Hashable {
    var level: Int
    var status: String
    var reasons: [String]?
    var expires_in_days: Int?
    var rotation_due: Date?
    var rotation_in_days: Int?
}

/// Mirrors `ocluso list --json`. Metadata only: there is no value field.
struct Token: Codable, Identifiable, Hashable {
    var id: String { name }
    var name: String
    var env: [String]?
    var provider: String?
    var api_url: String?
    var commands: [String]?
    var command_env: [String: [String]]?
    var store: String?
    var store_label: String? // what to call it, if the CLI says so
    var writes: Bool? // kept in another secret manager that Ocluso can write a new key to
    /// A Kubernetes login. One with a certificate is more than one value.
    struct Kube: Codable, Hashable { var cert: String?; var box: String? }
    var kube: Kube?
    var isWholeLogin: Bool { kube?.cert != nil || kube?.box != nil }
    var login: String? // the program this is the own login of: gh, npm, aws:PROFILE
    var from: String? // a reference such as "vault://…" if the value stays in another secret manager
    var aws_profile: String? // temporary credentials for this AWS profile; nothing stored
    var short_lived: Bool? // AWS: commands get a temporary key made from it
    var agent_denied: Bool?
    var agents_allowed: [String]? // if set, only these agents (with agent_denied)
    var only: [String]? // the folders it is given in (`add --only`); nil: every folder
    var packs: [String]? // its programs that ocluso's rules sort into read, write and admin; the rest is "unknown"
    var elsewhere: String? // outside `only`: "" refuses, "touch-id" asks each time
    var record_hosts: Bool? // note which hosts its commands connect to
    var locked_only: Bool? // AI agents get it only while locked down (ocluso lockdown)
    var note: String?
    var created_at: Date?
    var rotated_at: Date?
    var expires_at: Date?
    var expiry_source: String?
    var rotate_every_days: Int?
    var warn_days: Int?
    var check: CustomCheck?
    var last_check: LastCheck?
    var copies: [Copy]?
    var key_file: KeyFileInfo? // a file, not a line of text
    var version: Int? // 1 for the first value, one more for each replacement; nil from older CLIs
    var health: HealthReport

    /// A place outside this Mac that has the key too (`ocluso send`).
    struct Copy: Codable, Hashable {
        var place: String
        var secret: String? // its name there; nil = the user put it there
        var app: String?
        var env: String?
        var at: Date?
        var label: String {
            guard let s = secret else { return Outside.text(place, max: 80) }
            return Outside.text("\(place) (\(s)\(env.map { ", environment \($0)" } ?? app.map { ", \($0)" } ?? ""))", max: 160)
        }
    }
    /// Copies made before the key was last replaced.
    var oldCopies: [Copy] { (copies ?? []).filter { c in c.at.map { $0 < (lastRotated ?? .distantPast) } ?? true } }

    var lastRotated: Date? { rotated_at ?? created_at }
    var inOnePassword: Bool { store == "1password" }
    /// Its value is in the login keychain. The CLI writes "macos-keychain"; older entries say nothing.
    var inLoginKeychain: Bool { hasValue && from == nil && [nil, "", "keychain", "macos-keychain"].contains(store) }
    /// Locked by the Secure Enclave: every use asks, and only `ocluso` can open it.
    var asksTouchID: Bool { store == "touch-id" }
    /// "$GITHUB_TOKEN", "$GH_TOKEN (gh)"…
    var envLabels: [String] {
        var out = (env ?? [name]).map { "$" + $0 }
        for cmd in (command_env ?? [:]).keys.sorted() {
            for e in command_env?[cmd] ?? [] { out.append("$\(e) (\(cmd))") }
        }
        return out
    }
    var storeLabel: String {
        if let l = store_label, !l.isEmpty { return l }
        return from.map(Self.managerLabel) ?? Self.storeLabel(store)
    }
    /// The value stays in another secret manager, so it is changed and copied there.
    var isElsewhere: Bool { from?.isEmpty == false }
    /// Kept in another secret manager, where Replace writes the new key for everyone who reads it there.
    var writesElsewhere: Bool { isElsewhere && writes == true }
    static func managerLabel(_ ref: String) -> String {
        switch ref.prefix(while: { $0 != ":" }) {
        case "op": return "1Password"
        case "vault": return "HashiCorp Vault"
        case "aws-sm": return "AWS Secrets Manager"
        case "aws-ssm": return "AWS Parameter Store"
        case "gcp-sm": return "Google Secret Manager"
        case "azure-kv": return "Azure Key Vault"
        case "bw": return "Bitwarden"
        case "doppler": return "Doppler"
        case "infisical": return "Infisical"
        case "keeper": return "Keeper"
        case "pass": return "Proton Pass"
        case "dl": return "Dashlane"
        case "lastpass": return "LastPass"
        default: return "another secret manager"
        }
    }
    /// The manager's name where room is short: one choice among several.
    static func managerShort(_ ref: String) -> String {
        switch ref.prefix(while: { $0 != ":" }) {
        case "vault": return "Vault"
        case "aws-sm": return "AWS Secrets"
        case "aws-ssm": return "AWS Parameters"
        case "gcp-sm": return "Google Secrets"
        case "azure-kv": return "Azure Key Vault"
        default: return managerLabel(ref)
        }
    }
    /// `nil` = every agent, empty = none.
    var agents: [String]? {
        if let some = agents_allowed, !some.isEmpty { return some } // agent_denied is also set then
        return agent_denied == true ? [] : nil
    }
    static func storeLabel(_ store: String?) -> String {
        switch store {
        case "1password": return "1Password"
        case "aws-profile": return "AWS profile"
        case "touch-id": return "Touch ID on this Mac"
        case nil, "", "keychain", "macos-keychain": return "macOS Keychain"
        case let other?: return other
        }
    }
    /// Where the value is kept, inside a sentence: "your keychain", or the manager's name.
    var keptIn: String { isElsewhere || store == "1password" ? storeLabel : "your keychain" }
    /// False for AWS profiles, which have no value to copy or replace.
    var hasValue: Bool { aws_profile == nil }
    var canCopy: Bool { hasValue && !isElsewhere && !asksTouchID && key_file == nil && !isWholeLogin } // in a terminal: ocluso copy NAME
    var canReplace: Bool { hasValue && (!isElsewhere || writesElsewhere) && key_file == nil && !isWholeLogin }
    /// Something the user has to act on. A check that could not run is usually
    /// just being offline, so it is not enough on its own.
    /// An old copy elsewhere is not a reason to replace the key; its page says so.
    var needsAttention: Bool { (health.level == 1 && health.status != "old_copy") || health.level == 2 || !alerts(seen: []).isEmpty }
    /// Nothing is known to be wrong, but the last check did not confirm it works.
    var isUnverified: Bool { !needsAttention && last_check?.status != "valid" }
    /// List order: doesn't work, runs out soon, not confirmed, works.
    var rank: Int { needsAttention ? (health.level == 2 ? 0 : 1) : (isUnverified ? 2 : 3) }

    /// When it stops working or should be replaced, whichever comes first.
    var ends: Date? { [expires_at, health.rotation_due].compactMap { $0 }.min() }
    /// The end is a reminder to replace it, not the provider's expiry date.
    var endIsReminder: Bool { ends != nil && ends != expires_at }
    var isInvalid: Bool { last_check?.status == "invalid" }

    /// Everything worth a notification, such as ["expiring-3", "rotation_due"].
    /// Taken from the facts, because `health.status` only holds the worst one.
    /// A failed check is usually just being offline, so it is not one of them.
    func alerts(seen: [String]) -> [String] {
        var out: [String] = []
        // Tied to the value, so a new value that is also invalid counts as news.
        let invalid = "invalid" + (rotated_at.map { "@\(Int($0.timeIntervalSince1970))" } ?? "")
        // While checks fail, an invalid key is still invalid as far as we know.
        if last_check?.status == "invalid" || (last_check?.status == "error" && seen.contains(invalid)) { out.append(invalid) }
        let warn = warn_days ?? 14
        if let e = expires_at, let d = health.expires_in_days, d <= warn || e <= Date() {
            let milestone = [1, 3, 7].first { d <= $0 }
            out.append(e <= Date() ? "expired" : "expiring" + (milestone.map { "-\($0)" } ?? ""))
        }
        if let due = health.rotation_due, let d = health.rotation_in_days, d <= warn || due <= Date() {
            out.append(due <= Date() ? "rotation_overdue" : "rotation_due")
        }
        return out
    }
}

struct ListResponse: Codable {
    var tokens: [Token]; var removed_keys: Int?
    /// Where new keys go, as `ocluso backend --json` says it: read with every list, so a change made in a terminal shows.
    var backend: String?; var keep_at: String?
}

/// Mirrors `ocluso policy --json`, as far as the app needs it.
struct PolicyResponse: Decodable {
    let status: String // none | active | ignored | error
    let no_copy: [String]
}

/// Mirrors `ocluso check --json`.
struct CheckResponse: Codable {
    struct Outcome: Codable {
        var status: String // valid | invalid | error | skipped
        var message: String?
        var identity: String?
    }
    struct Item: Codable {
        var name: String
        var result: Outcome
        var health: HealthReport
        var dead: Bool? // surely not accepted any more; "invalid" alone can have other reasons
    }
    var results: [Item]

    init(results: [Item]) { self.results = results }

    /// The result the CLI recorded for `t`, e.g. by `rotate --check`.
    init(recorded t: Token) {
        let c = t.last_check
        results = [Item(name: t.name, result: Outcome(status: c?.status ?? "skipped", message: c?.message, identity: c?.identity), health: t.health)]
    }

    /// False when a token was rejected or could not be checked, or when nothing was verified.
    var passed: Bool {
        results.contains { $0.result.status == "valid" } && !results.contains { ["invalid", "error"].contains($0.result.status) }
    }

    var summary: String {
        if results.count == 1, let r = results.first {
            let detail = r.result.message.map { ": \($0)" } ?? "."
            switch r.result.status {
            case "valid":
                var s = "\(r.name) works"
                if let id = r.result.identity, !id.isEmpty { s += " (\(id))" }
                if let d = r.health.expires_in_days, d > 0 { s += ", runs out in \(Fmt.count(d, "day"))" }
                return s + "."
            case "invalid": return "\(r.name) doesn't work\(detail)"
            case "skipped": return "\(r.name) was not checked\(detail)"
            default: return "\(r.name) could not be checked\(detail)"
            }
        }
        if results.isEmpty { return "There are no keys to check." }
        let labels = [("valid", "work"), ("invalid", "don't work"), ("error", "could not be checked"), ("skipped", "with no check set up")]
        let parts = labels.compactMap { status, label -> String? in
            let n = results.filter { $0.result.status == status }.count
            return n > 0 ? "\(n) \(label)" : nil
        }
        return "\(results.count) keys: " + parts.joined(separator: ", ") + "."
    }
}

/// One line of `ocluso log --json` (never contains a value).
struct AuditEntry: Codable, Identifiable, Hashable {
    var id: String { "\(baseID)-\(seq)" }
    private var baseID: String { "\(time.timeIntervalSince1970)-\(pid ?? 0)-\(event)-\(entryID ?? "")-\((tokens ?? []).joined(separator: ","))" }
    /// Tells apart entries written in the same millisecond. Set by `joined`.
    private var seq = 0
    var time: Date
    var entryID: String?
    var event: String
    var actor: String
    var client: String? // what an MCP client calls itself
    var via: String?
    var tokens: [String]?
    var command: String?
    var cwd: String?
    var pid: Int?
    var parent: String?
    var session: String? // the agent's own id for its conversation, if it gave one
    /// The conversation it belongs to when it gave none. Worked out by `Lanes.joinTalks`, never read from the log.
    var talk: String?
    var project: String? // where the conversation started (#96): a folder, or "none"
    var in_project: String? // the folder's own project, when it isn't that one
    var result: String?
    var duration_ms: Int?
    var hidden: Int? // how often a value was masked in the output
    var hosts: [String]? // where the command connected, for keys with --record-hosts; joined from "end"
    /// Nobody was asked about this use: the earlier yes that let it through ("yes for ~/infra, open until 15:04").
    /// An "end" has it for a new host a kept yes covered; `joined` puts that on the use.
    var earlier: String?
    /// For "access": how the command ended. Filled in by `joined`.
    var exit: String?
    var took: Int?
    /// What `log --trace` takes. Uses have their id; anything else a ref made from when and what.
    var ref: String?
    /// In a trace: focus | session | change.
    var role: String?

    enum CodingKeys: String, CodingKey {
        case time, event, actor, client, via, tokens, command, cwd, pid, parent, session, project, in_project, result, duration_ms, hidden, hosts, earlier, ref, role
        case entryID = "id"
    }

    var isAgent: Bool { actor != "human" }
    /// The command got the key itself from the key holder: a tool named for it, with Touch ID.
    var gotKeyItself: Bool { event == "access" && (result ?? "").contains("the key itself, from the key holder") }

    /// The key holder logs its side of a use too: the key it gave out, the gateway it opened, the signature it made.
    /// Those fold into the command's own line, and only into the one they belong to: the holder logs the process that
    /// asked, which is the ocluso that logs the use. What has no such line stays, as somebody asked the holder and not
    /// through ocluso. A key given out folds only into a use that says it got the key itself, one for one.
    static func foldHolder(_ log: [AuditEntry]) -> [AuditEntry] {
        guard log.contains(where: { $0.via == "holder" }) else { return log }
        struct Line: Hashable { var key: String, pid: Int? }
        var uses: [Line: [Date]] = [:], given = uses, refusals = uses, signed = uses
        for e in log where e.via != "holder" {
            for k in e.tokens ?? [] {
                let l = Line(key: k, pid: e.pid)
                switch e.event {
                case "access":
                    uses[l, default: []].append(e.time)
                    if e.gotKeyItself { given[l, default: []].append(e.time) }
                    // ocluso's SSH agent logs the ssh that asked it, not itself: by time, one for one.
                    if e.result == "signed in the key holder" { signed[Line(key: k, pid: nil), default: []].append(e.time) }
                case "denied": refusals[l, default: []].append(e.time)
                default: break
                }
            }
        }
        /// The closest of `times` for e's key and process, within so many seconds. `once` uses it up.
        func take(_ e: AuditEntry, _ times: inout [Line: [Date]], within: TimeInterval, once: Bool, anyProcess: Bool = false) -> Bool {
            guard let k = e.tokens?.first, anyProcess || e.pid != nil else { return false }
            let l = Line(key: k, pid: anyProcess ? nil : e.pid)
            guard let i = times[l]?.indices.min(by: { abs(times[l]![$0].timeIntervalSince(e.time)) < abs(times[l]![$1].timeIntervalSince(e.time)) }),
                  abs(times[l]![i].timeIntervalSince(e.time)) <= within else { return false }
            if once { times[l]!.remove(at: i) }
            return true
        }
        // Ten minutes: a command may wait for Touch ID on its other keys before it starts.
        return log.filter { e in
            guard e.via == "holder" else { return true }
            switch e.event {
            case "unlock": return !take(e, &given, within: 600, once: true)
            case "gateway": return !take(e, &uses, within: 600, once: false) // a command may open several
            case "sign": return !take(e, &signed, within: 30, once: true, anyProcess: true)
            case "denied": return !take(e, &refusals, within: 600, once: false)
            default: return true
            }
        }
    }

    /// An agent ran an ocluso command that is for people only ("alerts is not available to agents"). Nothing was at
    /// risk, so it isn't counted as refused or stopped.
    var peopleOnly: Bool { event == "denied" && (result ?? "").hasSuffix(" is not available to agents") }

    /// Folds each "end" entry into the "access" it belongs to. Takes the log
    /// oldest first and returns it newest first.
    static func joined(_ log: [AuditEntry]) -> [AuditEntry] {
        var ends: [String: AuditEntry] = [:]
        for e in log where e.event == "end" { if let id = e.entryID { ends[id] = e } }
        var count: [String: Int] = [:]
        let folded = log.compactMap { e -> AuditEntry? in
            if e.event == "end" { return nil }
            var e = e
            e.seq = count[e.baseID, default: 0]
            count[e.baseID] = e.seq + 1
            if e.event == "access", let id = e.entryID, let end = ends[id] {
                e.exit = end.result
                e.took = end.duration_ms
                e.hidden = end.hidden ?? e.hidden
                e.hosts = end.hosts
                if let more = end.earlier { e.earlier = e.earlier.map { $0 + "; " + more } ?? more }
            }
            return e
        }
        return Lanes.joinTalks(foldHolder(folded.reversed()))
    }
}

struct LogResponse: Codable { var entries: [AuditEntry]; var path: String? }

/// The last 24 hours of the activity log as they were read, so that a refresh only reads what is new.
struct LogDay {
    /// Tells whether the log was written to.
    struct File: Equatable {
        var changed: Date, size: Int
        init?(_ path: String) {
            guard let a = try? FileManager.default.attributesOfItem(atPath: path), let d = a[.modificationDate] as? Date, let s = a[.size] as? Int else { return nil }
            changed = d; size = s
        }
    }
    var file: File?
    var raw: [AuditEntry] // oldest first, each "end" on its own
    var read: Date // when `raw` was last brought up to date
    var full: Date // when all of it was last read

    /// How far back to look again: an entry gets its time a moment before it is written.
    static let overlap: TimeInterval = 120

    /// False if all of it must be read again: the log was replaced or cut, the clock was set back, or an hour went by.
    func continues(to now: File?, at time: Date) -> Bool {
        guard let file, let now, now.size >= file.size else { return false }
        return time >= read && time.timeIntervalSince(full) < 3600
    }

    /// `new` has everything from `time` on.
    static func join(_ old: [AuditEntry], _ new: [AuditEntry], at time: Date) -> [AuditEntry] {
        old.filter { $0.time < time } + new.filter { $0.time >= time }
    }
}

/// Mirrors `ocluso _scan-rc --json --no-compare`: a token exported in a shell file.
struct RCFinding: Codable, Identifiable, Hashable {
    var id: String { location }
    var file: String
    var line: Int
    var name: String
    var kind: String // literal | command-substitution
    var stored_as: String?

    var location: String { "\(file):\(line)" }
}

struct RCResponse: Codable { var findings: [RCFinding] }

/// Mirrors `ocluso cleanup --json` for shell-file lines (never contains a value).
struct CleanupResponse: Codable {
    struct Line: Codable {
        var name: String
        var line: Int
        var stored_as: String?
        var action: String // remove | keep
        var reason: String?
        var in_git: Bool?
        var unbound: Bool? // no command gets the stored token automatically
    }
    var rc: [Line]
}

/// Mirrors `ocluso providers --json`.
struct ProviderInfo: Codable, Identifiable, Hashable {
    var id: String { name }
    var name: String
    var label: String
    var page: String?
    // What Ocluso can do for this provider's keys; nil from older CLIs.
    var check: Bool?
    var identity: Bool?
    var scopes: Bool?
    var expiry: Bool?
    var rotate: Bool?
    var cancel: Bool?
    var notes: [String: String]? // by capability: when it works
    /// Set once at launch, so plain functions can look labels up.
    @MainActor static var all: [ProviderInfo] = []
}

struct ProvidersResponse: Codable { var providers: [ProviderInfo] }

/// Mirrors `ocluso aws-profiles --json`.
struct AWSProfile: Codable, Identifiable, Hashable {
    var id: String { name }
    var name: String
    var sso: Bool
    var region: String?
    var login: String? // the SSO profile to sign in to
}

struct AWSProfilesResponse: Codable { var profiles: [AWSProfile] }

/// Mirrors `ocluso import --json` (never contains a value).
struct ImportResponse: Codable {
    struct Item: Codable, Identifiable {
        var id: String { "\(file):\(line):\(name)" }
        var file: String
        var line: Int
        var name: String
        var provider: String?
        var action: String // import | skip | imported
        var reason: String?
        var cleaned: Bool? // with --clean: its value left the file, or would
        var kept: String?  // or why it stays
    }
    var items: [Item]
}

/// Mirrors `ocluso backend --json`.
struct BackendResponse: Codable {
    var `default`: String
    /// A place in another secret manager where added keys are kept, such as "vault://secret/team".
    var keep_at: String?
}

enum SheetKind: Identifiable {
    case add, addNamed(String), setUpProject(URL), edit(Token), rotate(Token), agents, connect(IntegrationsResponse.Tool), disconnect(IntegrationsResponse.Tool), importRC, awsProfile, importFile(URL), moveMCP(IntegrationsResponse.Server), convert(URL), addFor(name: String, file: URL), keep(path: String, replacing: Token?), cleanUp(trash: Bool), newSSH(old: String?, name: String?, resume: String?), sendKube(Token), file(path: String, server: String?), sendLog, seal(Token), vault(Token?), lockdown(String), approve(ProjectInfo)
    var id: String {
        switch self {
        case .add: return "add"
        case .addNamed(let n): return "add-named-\(n)"
        case .setUpProject(let u): return "project-\(u.path)"
        case .edit(let t): return "edit-\(t.name)"
        case .rotate(let t): return "rotate-\(t.name)"
        case .agents: return "agents"
        case .connect(let t): return "connect-\(t.id)"
        case .disconnect(let t): return "disconnect-\(t.id)"
        case .importRC: return "import"
        case .awsProfile: return "aws-profile"
        case .importFile(let u): return "import-\(u.path)"
        case .convert(let u): return "convert-\(u.path)"
        case .addFor(let n, _): return "add-\(n)"
        case .moveMCP(let s): return "mcp-\(s.id)"
        case .keep(let p, _): return "keep-\(p)"
        case .sendKube(let t): return "k8s-\(t.name)"
        case .sendLog: return "send-log"
        case .seal(let t): return "seal-\(t.name)"
        case .vault(let t): return "vault-\(t?.name ?? "")"
        case .lockdown(let a): return "lockdown-\(a)"
        case .approve(let p): return "approve-\(p.file ?? p.path)"
        case .newSSH(let o, _, let r): return "ssh-\(o ?? r ?? "new")"
        case .cleanUp(let trash): return trash ? "clean-trash" : "clean-keep"
        case .file(let p, let s): return "file-\(p)-\(s ?? "")"
        }
    }
}

enum Agents {
    /// The agents `ocluso setup` connects.
    static let known = ["claude-code", "codex", "cursor", "claude-desktop", "gemini-cli", "windsurf", "vscode", "opencode", "junie", "zed", "cline", "amp", "goose",
                        "copilot", "grok", "antigravity", "kiro", "augment"]
    static func label(_ name: String) -> String {
        switch name {
        case "claude-code": return "Claude Code"
        case "codex": return "Codex"
        case "cursor": return "Cursor"
        case "claude-desktop": return "Claude Desktop"
        case "gemini-cli": return "Gemini CLI"
        case "windsurf": return "Windsurf"
        case "devin": return "Devin"
        case "vscode": return "VS Code"
        case "copilot": return "Copilot"
        case "opencode": return "opencode"
        case "junie": return "Junie"
        case "zed": return "Zed"
        case "cline": return "Cline"
        case "amp": return "Amp"
        case "goose": return "goose"
        case "grok": return "Grok"
        case "antigravity": return "Antigravity"
        case "kiro": return "Kiro"
        case "augment": return "Augment"
        case "qwen-code": return "Qwen Code"
        case "crush": return "Crush"
        case "aider": return "Aider"
        case "ai-agent": return "An AI tool"
        case "mcp-client": return "Unknown MCP app"
        default: return name.hasPrefix("mcp:") ? "\(name.dropFirst(4)) (MCP)" : name
        }
    }
}

enum Fmt {
    /// For the CLI, so independent of the user's calendar and digits.
    static let day: DateFormatter = {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.calendar = Calendar(identifier: .gregorian)
        f.dateFormat = "yyyy-MM-dd"
        return f
    }()
    static let rel: RelativeDateTimeFormatter = { let f = RelativeDateTimeFormatter(); f.unitsStyle = .abbreviated; return f }()
    static func count(_ n: Int, _ word: String) -> String { "\(n) \(word)\(n == 1 ? "" : "s")" }
    /// "16 Dec", with the year only if it is a year or more away.
    static func short(_ d: Date) -> String {
        abs(d.timeIntervalSinceNow) < 330 * 86400 ? d.formatted(.dateTime.day().month(.abbreviated)) : d.formatted(.dateTime.day().month(.abbreviated).year())
    }
    static func took(_ ms: Int) -> String {
        ms < 1000 ? "\(ms) ms" : (ms < 60000 ? String(format: "%.1f s", Double(ms) / 1000) : "\(ms / 60000) min")
    }
    static func date(_ d: Date?) -> String { d.map { day.string(from: $0) } ?? "—" }
    static func ago(_ d: Date?) -> String {
        guard let d else { return "never" }
        if abs(d.timeIntervalSinceNow) < 60 { return "just now" }
        return rel.localizedString(for: d, relativeTo: Date())
    }
    static func long(_ d: Date?) -> String {
        guard let d else { return "—" }
        let f = DateFormatter(); f.dateStyle = .medium; f.timeStyle = .none
        return f.string(from: d)
    }

    static func decoder() -> JSONDecoder {
        let dec = JSONDecoder()
        let withFrac = ISO8601DateFormatter()
        withFrac.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        let plain = ISO8601DateFormatter()
        dec.dateDecodingStrategy = .custom { d in
            let s = try d.singleValueContainer().decode(String.self)
            if let t = withFrac.date(from: s) ?? plain.date(from: s) { return t }
            throw DecodingError.dataCorrupted(.init(codingPath: d.codingPath, debugDescription: "bad date \(s)"))
        }
        return dec
    }
}

/// Whether the token list could be read. Owned by `refresh()`.
enum LoadState: Equatable {
    case loading, loaded, cliMissing, failed(String)

    var problem: String? {
        switch self {
        case .loading, .loaded: return nil
        case .cliMissing: return "The ocluso command-line tool was not found, so this may be out of date."
        case .failed(let m): return "Could not refresh your keys: \(m)"
        }
    }
}

/// The outcome of something the user did. Never touched by `refresh()`.
struct Notice: Identifiable, Equatable {
    let id = UUID()
    let text: String
    let isError: Bool
}

@MainActor
final class TokenStore: ObservableObject {
    /// For pictures (CLI.canned), the one store is a still one: it starts no watcher, listener or timer.
    static let shared = CLI.canned == nil ? TokenStore() : TokenStore(still: true)

    @Published var tokens: [Token] = []
    @Published var removedKeys = 0 // taken out of plain-text files so far
    /// The last 24 hours, newest first.
    @Published private(set) var activity: [AuditEntry] = [] {
        didSet {
            lastUses = [:]
            for e in activity where e.event == "access" { for t in e.tokens ?? [] where lastUses[t] == nil { lastUses[t] = (e.time, e.actor) } }
        }
    }
    /// Key to its newest use in `activity`. Lists sort by it, so it is not looked up each time.
    private(set) var lastUses: [String: (when: Date, who: String?)] = [:]
    /// Goes up whenever `activity` changes, including when a running command ends.
    @Published private(set) var activityRevision = 0
    /// Whether the last 24 hours have been read. Until then, or if they can't be, nothing may say that nothing happened.
    enum DayState: Equatable {
        case loading, read, unreadable(String)
        var failed: Bool { if case .unreadable = self { return true }; return false }
        /// What to say instead of what the log holds; nil once it is read.
        var says: String? { switch self { case .loading: return "Reading the log\u{2026}"; case .read: return nil; case .unreadable: return "The log couldn\u{2019}t be read" } }
    }
    @Published private(set) var dayState = DayState.loading
    @Published private(set) var loadState = LoadState.loading
    @Published private(set) var notice: Notice?
    @Published private(set) var clipboard: ClipboardHold?
    @Published var sheet: SheetKind?
    @Published var deleting: Token? // waiting for confirmation
    var presenting: Bool { sheet != nil || deleting != nil }
    /// Component ("shell", "claude"…) to status, from `setup --status`. Empty until loaded.
    @Published private(set) var setupStatus: [String: String] = [:]
    @Published private(set) var rcFindings: [RCFinding] = []
    @Published private(set) var awsProfiles: [AWSProfile] = []
    @Published private(set) var providers: [ProviderInfo] = []
    // Reports, nil until loaded and in CLIs that don't have them.
    @Published private(set) var places: WhereResponse?
    @Published private(set) var integrations: IntegrationsResponse?
    @Published private(set) var doctor: DoctorResponse?
    @Published private(set) var sources: [SourcesResponse.Source] = []
    /// Folder to the .env files in it that were looked at.
    @Published private(set) var envFiles: [String: [DotenvResponse.File]] = [:]
    @Published private(set) var reportsLoaded = false
    @Published var settingUp = false // the first-run button is at work
    /// This CLI has `ocluso convert`.
    @Published private(set) var canConvert = false
    /// `activity` by task, newest first.
    @Published private(set) var tasks: [ActivityTask] = []
    /// Where new tokens go: "keychain" or "1password".
    @Published var defaultStore = "keychain"
    /// A place in another secret manager, such as "vault://secret/team", where new keys are kept instead.
    /// Logins, key files and Touch ID keys still go to `defaultStore`.
    @Published var keepAt: String?
    /// A key that is about to be moved to `keepAt`, once the user says yes.
    @Published var movingAway: Token?
    /// The same inside a sentence: "the keychain", or the manager's name.
    var keptWhere: String { keepAt != nil || defaultStore == "1password" ? addedKeysLabel : "the keychain" }
    /// Where a new key goes when you don't choose, as shown to people.
    var addedKeysLabel: String { keepAt.map(Token.managerLabel) ?? Token.storeLabel(defaultStore) }
    /// Opens the main window. Set by a view, because only views can do that.
    var openMainWindow: () -> Void = {}
    @Published private var running = 0 // user actions in progress; they can overlap
    var busy: Bool { running > 0 }
    /// Commands at work that change something. Quitting waits for them.
    private(set) var writing = 0
    /// .env file to the keys just added for its empty lines: those lines may have them.
    var addedFor: [String: Set<String>] = [:]
    /// A key pasted into the search field, on its way to the Add form. Never shown.
    var caught = ""
    var addInFull = false // the next Add form shows every option
    var addOnlyHere: String? // the next Add form keeps the key to this project (a full path)

    @Published var backgroundChecks: Bool = UserDefaults.standard.object(forKey: "backgroundChecks") as? Bool ?? true {
        didSet { UserDefaults.standard.set(backgroundChecks, forKey: "backgroundChecks") }
    }
    @Published var checkIntervalHours: Int = UserDefaults.standard.object(forKey: "checkIntervalHours") as? Int ?? 12 {
        didSet { UserDefaults.standard.set(checkIntervalHours, forKey: "checkIntervalHours") }
    }

    /// Hide the Dock icon while no window is open, and start without a window.
    @Published var menuBarOnly = UserDefaults.standard.bool(forKey: "menuBarOnly") {
        didSet { UserDefaults.standard.set(menuBarOnly, forKey: "menuBarOnly") }
    }
    /// Ask for Touch ID or the password before Copy Value. A speed bump against
    /// anything clicking around in this app, not a Keychain access control.
    @Published var authBeforeCopy = UserDefaults.standard.object(forKey: "authBeforeCopy") as? Bool ?? true {
        didSet { UserDefaults.standard.set(authBeforeCopy, forKey: "authBeforeCopy") }
    }
    /// Control-Option-O opens the window from anywhere.
    /// Key files in ~/.ssh, and in Downloads if the user lets Ocluso look there.
    @Published var keyFiles: [KeyFound] = []
    var knownDownloads: Set<String>? // after the first look that worked
    /// Kept by ocluso where agents can't change it (`ocluso notify downloads`). Setting it asks the CLI,
    /// which asks for Touch ID to turn it off; SafetySwitches starts or stops the watch once it has.
    var watchDownloads: Bool {
        get { SafetySwitches.shared.on("downloads") }
        set { Task { await SafetySwitches.shared.set("downloads", newValue) } }
    }
    @Published var autoKeep = UserDefaults.standard.bool(forKey: "autoKeep") { didSet { UserDefaults.standard.set(autoKeep, forKey: "autoKeep") } }
    /// 0 standard, 1 large, 2 larger. The window and the panel are drawn anew when it changes.
    @Published var textSize = UserDefaults.standard.integer(forKey: "textSize") {
        willSet { Theme.scale = Theme.scale(newValue) }
        didSet { UserDefaults.standard.set(textSize, forKey: "textSize") }
    }
    @Published var shortcutOn = UserDefaults.standard.object(forKey: "shortcutOn") as? Bool ?? true {
        didSet { UserDefaults.standard.set(shortcutOn, forKey: "shortcutOn"); HotKey.shared.update(on: shortcutOn) }
    }
    /// What AI agents are asking for right now. They wait for an answer here.
    @Published private(set) var asks: [Ask] = []
    func setAsks(_ new: [Ask]) {
        guard new != asks else { return }
        let fresh = new.filter { n in !asks.contains { $0.id == n.id } }
        asks = new
        for a in fresh { Notifier.post(id: "ask-\(a.id)", title: a.title, body: "Answer in Ocluso. The key goes into your keychain, not to the agent.", ask: a.id) }
        if !fresh.isEmpty { Task { await refresh() } }
    }
    /// The request that was just answered, for the moment its card says so.
    struct Answered: Equatable { let ask: Ask; let stored: Bool }
    @Published private(set) var justAnswered: Answered?
    private func show(_ a: Answered) {
        justAnswered = a
        Task {
            try? await Task.sleep(for: .seconds(2.6))
            if justAnswered == a { justAnswered = nil }
        }
    }
    /// Stores the key the user typed for an agent's request. Returns what went wrong, if anything.
    func answer(_ a: Ask, with value: String) async -> String? {
        let r = await perform(["_ask", "store", a.id], stdin: value)
        guard r.ok else { return r.message }
        show(Answered(ask: a, stored: true))
        return nil
    }
    func decline(_ a: Ask) async {
        let r = await CLI.run(["_ask", "decline", a.id])
        if r.ok { show(Answered(ask: a, stored: false)) } else { failed(r.message) }
    }

    /// Suggestions the user doesn't want to see again.
    @Published var hiddenTips = Set(UserDefaults.standard.stringArray(forKey: "hiddenTips") ?? []) {
        didSet { UserDefaults.standard.set(Array(hiddenTips), forKey: "hiddenTips") }
    }
    /// Replacements that were started but not finished: key name to when. Kept
    /// on disk, so quitting halfway never loses track of an old key to revoke.
    @Published private(set) var replacing = UserDefaults.standard.dictionary(forKey: "replacing") as? [String: Date] ?? [:] {
        didSet { UserDefaults.standard.set(replacing, forKey: "replacing") }
    }
    // MARK: Replacing

    /// Keys whose unfinished replacement stored more than one new value.
    var storedTwice = Set(UserDefaults.standard.stringArray(forKey: "storedTwice") ?? []) {
        didSet { UserDefaults.standard.set(Array(storedTwice), forKey: "storedTwice") }
    }

    func startReplacing(_ t: Token) {
        if replacing[t.name] == nil { replacing[t.name] = Date() }
    }
    func finishReplacing(_ name: String) { replacing[name] = nil; storedTwice.remove(name) }
    enum ReplaceStage { case none, started, stored }
    /// How far an unfinished replacement got. The new value counts as stored
    /// once the CLI has recorded it, even if the app quit meanwhile.
    func replaceStage(_ t: Token) -> ReplaceStage {
        guard let since = replacing[t.name] else { return .none }
        return (t.rotated_at ?? .distantPast) >= since.addingTimeInterval(-1) ? .stored : .started
    }

    // MARK: Where keys are used

    /// Copies of a key elsewhere, as `ocluso where` knows them.
    func copies(of name: String) -> [WhereResponse.Copy] {
        places?.tokens.first { $0.name == name }?.copies ?? []
    }
    func folders(of name: String) -> [WhereResponse.Place] {
        (places?.tokens.first { $0.name == name }?.places ?? []).sorted { ($0.last ?? .distantPast, $1.folder) > ($1.last ?? .distantPast, $0.folder) }
    }
    /// Every known folder with the keys used there, last used first.
    /// Every use of a key in the last hour, by anyone: what "N× usual" is worked out from, on Home and on the key's page.
    func usesThisHour(_ key: String, now: Date) -> Int {
        activity.filter { $0.event == "access" && $0.time > now.addingTimeInterval(-3600) && ($0.tokens ?? []).contains(key) }.count
    }

    var knownFolders: [(folder: String, keys: [(name: String, place: WhereResponse.Place)])] {
        var out: [String: [(String, WhereResponse.Place)]] = [:]
        for e in places?.tokens ?? [] { for p in e.places ?? [] where !p.isUnknown { out[Folder.short(p.folder), default: []].append((e.name, p)) } }
        return out.map { (folder: $0.key, keys: $0.value.map { (name: $0.0, place: $0.1) }, last: $0.value.compactMap { $0.1.last }.max() ?? .distantPast) }
            .sorted { ($0.last, $1.folder) > ($1.last, $0.folder) }
            .map { ($0.folder, $0.keys) }
    }

    /// Opens the main window at `item`, optionally with a sheet. An open sheet
    /// is left alone, so nothing typed into it is lost.
    func show(_ item: Nav.Item? = nil, sheet: SheetKind? = nil) {
        if !presenting {
            if let item { Nav.shared.open(item) }
            if let sheet { self.sheet = sheet }
        }
        // Before activating: switching later can leave another app's menu bar showing.
        NSApp.setActivationPolicy(.regular)
        openMainWindow()
        // What comes next is on the main window: Settings would stay in front of it.
        for w in NSApp.windows where w.identifier?.rawValue.contains("Settings_window") == true && w.isVisible { w.close() }
        NSApp.activate(ignoringOtherApps: true)
        DispatchQueue.main.async { NSApp.windows.first { $0.identifier?.rawValue.hasPrefix("main") == true }?.makeKeyAndOrderFront(nil) }
    }


    /// Keys put off with "Later" on Needs you: name -> until when. Kept across launches.
    @Published var snoozed: [String: Date] = (UserDefaults.standard.dictionary(forKey: "snoozed") as? [String: Date]) ?? [:] {
        didSet { UserDefaults.standard.set(snoozed.filter { $0.value > Date() }, forKey: "snoozed") }
    }
    /// The longest a key is put off. Anything later in the preferences wasn't put there by this app.
    static let snoozeCap: TimeInterval = 14 * 86400
    /// Put off until then, unless it has stopped working or run out: that is never put off.
    func isSnoozed(_ t: Token) -> Bool { t.rank != 0 && (snoozed[t.name].map { $0 > Date() && $0.timeIntervalSinceNow <= Self.snoozeCap } ?? false) }
    func snooze(_ t: Token, until: Date) { snoozed[t.name] = min(until, Date().addingTimeInterval(Self.snoozeCap)); objectWillChange.send() }
    func unsnooze(_ name: String) { snoozed[name] = nil }

    private var refreshTimer: Timer?
    private var asked = 0, answered = 0 // `list` calls started, and the newest one shown
    private var lastAttempt = Date.distantPast // of a background check
    private var notified: [String: String] {
        get { UserDefaults.standard.dictionary(forKey: "notifiedStatus") as? [String: String] ?? [:] }
        set { UserDefaults.standard.set(newValue, forKey: "notifiedStatus") }
    }

    /// For pictures of a view: asks the CLI nothing and starts no watcher, listener or timer.
    init(still: Bool) {}

    init() {
        Notifier.requestAuthorization()
        Task {
            await CLI.loadVersions()
            AskListener.shared.start()
            SafetySwitches.shared.start()
            AlertWatch.shared.start()
            LogWatch.shared.start()
            await refresh()
            await CLI.loadPath()
            await refreshSetup()
            await refreshReports()
            PlainWatch.shared.start()
            await Updates.shared.tick()
        }
        // Offline refresh every minute; network checks per the user's interval.
        DownloadsWatch.shared.update(on: watchDownloads)
        refreshTimer = Timer.scheduledTimer(withTimeInterval: 60, repeats: true) { [weak self] _ in
            Task { @MainActor in await self?.tick() }
        }
        refreshTimer?.tolerance = 15
    }

    func tick() async {
        // What no command of ocluso's sees: the Touch ID helper's refusals, guards that went. New alerts reach AlertWatch.
        _ = await CLI.run(["_sweep"], timeout: 40)
        await LockdownWatch.shared.refresh() // a locked agent the sweep found loosened shows within the minute
        await refresh()
        await refreshTrusted()
        await Updates.shared.tick()
        guard backgroundChecks else { return }
        let last = UserDefaults.standard.object(forKey: "lastBackgroundCheck") as? Date ?? .distantPast
        guard Date().timeIntervalSince(last) >= Double(checkIntervalHours) * 3600, Date().timeIntervalSince(lastAttempt) >= 600 else { return }
        lastAttempt = Date()
        let start = Date().addingTimeInterval(-1)
        let r = await CLI.run(["check", "--quiet"])
        await refresh()
        // Offline, say: that was no check, so try again in ten minutes.
        let fresh = tokens.compactMap(\.last_check).filter { ($0.at ?? .distantPast) >= start }
        guard (0...3).contains(r.code), fresh.isEmpty || fresh.contains(where: { $0.status != "error" }) else { return }
        UserDefaults.standard.set(Date(), forKey: "lastBackgroundCheck")
    }

    func refresh() async {
        asked += 1
        let turn = asked
        await loadPolicy() // first, so that Copy is not offered for a moment
        let r = await CLI.run(["list", "--json"])
        guard turn > answered else { return } // a later question was answered first
        answered = turn
        guard (0...3).contains(r.code), !r.stdout.isEmpty else {
            loadState = CLI.binaryPath == nil ? .cliMissing : .failed(r.message)
            return
        }
        do {
            let resp = try Fmt.decoder().decode(ListResponse.self, from: Data(r.stdout.utf8))
            tokens = resp.tokens // also when nothing changed: "5 min ago" moves on
            if removedKeys != resp.removed_keys ?? 0 { removedKeys = resp.removed_keys ?? 0 }
            if let b = resp.backend { // an older CLI doesn't say
                let usual = b == "1password" ? "1password" : "keychain", at = resp.keep_at?.isEmpty == false ? resp.keep_at : nil
                if defaultStore != usual { defaultStore = usual }
                if keepAt != at { keepAt = at }
            }
            if loadState != .loaded { loadState = .loaded }
            notifyTransitions()
        } catch {
            loadState = .failed("The ocluso command gave an answer this app can't read. One of them may be out of date. Update it with: brew upgrade ocluso")
        }
        await loadDay()
        FirstSteps.shared.look(self)
    }

    /// What was read of the last 24 hours, so that a refresh only reads what is new.
    private var day: LogDay?
    private var logPath: String?
    private var dayAsked = 0, dayAnswered = 0 // like `asked` and `answered`

    private func loadDay() async {
        dayAsked += 1
        let turn = dayAsked
        // Where the log is, from the CLI: the app doesn't guess at its files.
        if logPath == nil { logPath = await CLI.run(["log", "--json", "-n", "1"], timeout: 20).json(LogResponse.self)?.path }
        let now = Date(), from = now.addingTimeInterval(-86400), roots = roots
        let file = logPath.flatMap { LogDay.File($0) } // before reading: what is written meanwhile is for the next time
        let before = day.flatMap { $0.continues(to: file, at: now) ? $0 : nil }
        let raw: [AuditEntry]
        if let before, before.file == file {
            guard let first = before.raw.first, first.time < from else { // nothing new, and nothing is a day old yet
                if dayState != .read { dayState = .read }
                return
            }
            raw = before.raw
        } else {
            let since = before.map { $0.read.addingTimeInterval(-LogDay.overlap) } ?? from
            // The CLI counts back from when it starts, which is a little later than now.
            let args = before == nil ? ["--since", "24h"] : ["--since", "\(Int(now.timeIntervalSince(since)) + 60)s"]
            let r = await CLI.run(["log", "--json", "-n", "0"] + args)
            guard r.ok, let new = await Task.detached(operation: { r.json(LogResponse.self) }).value else {
                if turn > dayAnswered { dayState = .unreadable(r.message) }
                return
            }
            raw = before.map { LogDay.join($0.raw, new.entries, at: since) } ?? new.entries
        }
        let (kept, entries, grouped) = await Task.detached {
            let kept = raw.filter { $0.time >= from }
            let entries = AuditEntry.joined(kept)
            return (kept, entries, ActivityTask.group(entries, roots: roots))
        }.value
        guard turn > dayAnswered else { return } // a later question was answered first
        dayAnswered = turn
        if dayState != .read { dayState = .read }
        day = LogDay(file: file, raw: kept, read: now, full: before?.full ?? now)
        guard entries != activity else { return }
        activity = entries
        tasks = grouped
        activityRevision += 1
    }

    var roots: [String] { knownFolders.map(\.folder).filter { $0 != "~" && $0 != "/" } }

    /// What was known before stays if the CLI takes too long.
    private static func report<T: Decodable>(_ args: [String], in folder: String? = nil, before: T? = nil) async -> T? {
        let r = await CLI.run(args, cwd: folder, timeout: 20)
        return r.timedOut ? before : r.json(T.self)
    }

    /// Where activity is sent, if anywhere. The Activity page always says so.
    @Published private(set) var logTo: LogToResponse?
    /// What `trust --list` says: the project files you approved. nil if this CLI can't tell.
    @Published private(set) var trusted: [TrustRow]?
    private var reporting = false
    private var reportedAt = Date.distantPast
    /// Loads what newer CLIs can tell: where keys are used, what is connected,
    /// and whether the setup works. A missing command leaves its part out.
    func refreshReports(ifOlderThan age: TimeInterval = 0) async {
        guard Date().timeIntervalSince(reportedAt) >= age else { return }
        while reporting { try? await Task.sleep(for: .milliseconds(100)) }
        reporting = true
        defer { reporting = false; reportsLoaded = true; reportedAt = Date() }
        async let w: WhereResponse? = Self.report(["where", "--json"], before: places)
        async let i: IntegrationsResponse? = Self.report(["integrations", "--json"], before: integrations)
        async let d: DoctorResponse? = Self.report(["doctor", "--json"], before: doctor)
        async let s: SourcesResponse? = Self.report(["sources", "--json"])
        async let l: LogToResponse? = Self.report(["log", "--to", "--json"], before: logTo)
        async let tr: [TrustRow]? = Self.report(["trust", "--list", "--json"], before: trusted)
        async let h = CLI.run(["help"], timeout: 20)
        let help = await h
        let convert = help.timedOut ? canConvert : help.stdout.range(of: #"(?m)^ *(ocluso )?convert\b"#, options: .regularExpression) != nil
        if convert != canConvert { canConvert = convert }
        let (newPlaces, newIntegrations, newDoctor, newSources) = await (w, i, d, s)
        if newPlaces != places {
            ActivityTask.moved = Dictionary((newPlaces?.projects ?? [:]).map { (Folder.short($0.key), Folder.short($0.value)) }, uniquingKeysWith: { a, _ in a })
            places = newPlaces; tasks = ActivityTask.group(activity, roots: roots)
        }
        if newIntegrations != integrations { integrations = newIntegrations }
        if newDoctor != doctor { doctor = newDoctor }
        sources = newSources?.sources ?? []
        await refreshKeyFiles()
        await Logins.shared.refresh()
        let newLogTo = await l
        if newLogTo != logTo { logTo = newLogTo }
        let newTrusted = await tr
        if newTrusted != trusted { LogWatch.shared.compare(trusted, newTrusted); trusted = newTrusted }
        await CLI.loadVersions()
        // Look for plain keys in the folders used most recently.
        PlainWatch.shared.known(roots)
        let here = knownFolders.filter { f in f.keys.contains { $0.place.exists != false } }.map(\.folder)
        envFiles = envFiles.filter { here.contains($0.key) }
        for f in here.filter({ !Folder.isPrivate($0) }).prefix(12) { guard await lookForEnvFiles(in: f) else { break } }
    }

    /// False if this CLI can't do it.
    @discardableResult func lookForEnvFiles(in folder: String) async -> Bool {
        guard FileManager.default.fileExists(atPath: Folder.full(folder)) else { return true }
        guard let r: DotenvResponse = await Self.report(["_dotenv", "--json"], in: Folder.full(folder)) else { return false }
        if envFiles[folder] != r.files { envFiles[folder] = r.files }
        return true
    }

    /// What doctor found, without what the app already shows: the state of each
    /// key, and a terminal that was never connected.
    var problems: [DoctorResponse.Check] {
        (doctor?.checks ?? []).filter { c in c.status != "ok" && c.id != "keys" && !Self.noteIDs.contains(c.id) && !(c.id == "setup" && setupStatus["shell"] == "not set up") }
    }
    /// Things only somebody else can change, like a company's settings: listed with what to ask them.
    var notes: [DoctorResponse.Check] { (doctor?.checks ?? []).filter { $0.status != "ok" && Self.noteIDs.contains($0.id) } }
    private static let noteIDs: Set<String> = ["claude-hooks"]

    /// The approved project files alone: cheap, so it runs every minute and a file edited in place is noticed.
    func refreshTrusted() async {
        guard trusted != nil, let new: [TrustRow] = await Self.report(["trust", "--list", "--json"], before: trusted), new != trusted else { return }
        LogWatch.shared.compare(trusted, new)
        trusted = new
    }

    /// Reads the audit log, newest first. `nil` if it could not be read.
    func log(_ args: [String]) async -> [AuditEntry]? {
        let r = await CLI.run(["log", "--json"] + args)
        guard r.ok else { return nil }
        // A month of entries takes a while to decode, so keep it off the main thread.
        return await Task.detached {
            (r.json(LogResponse.self)).map { AuditEntry.joined($0.entries) }
        }.value
    }

    /// Reloads what only changes outside the app: integration, shell files, default store.
    func refreshSetup() async {
        let s = await CLI.run(["setup", "--status", "--json"])
        if let d = s.json([String: String].self) { setupStatus = d }
        let rc = await CLI.run(["_scan-rc", "--json", "--no-compare"])
        if let d = rc.json(RCResponse.self) { rcFindings = d.findings }
        if providers.isEmpty {
            let p = await CLI.run(["providers", "--json"])
            if let d = p.json(ProvidersResponse.self) {
                ProviderInfo.all = d.providers
                providers = d.providers
            }
        }
        let aws = await CLI.run(["aws-profiles", "--json"])
        if let d = aws.json(AWSProfilesResponse.self) { awsProfiles = d.profiles }
        let b = await CLI.run(["backend", "--json"])
        if let d = b.json(BackendResponse.self) {
            defaultStore = d.default == "1password" ? "1password" : "keychain"
            keepAt = d.keep_at?.isEmpty == false ? d.keep_at : nil
        }
    }

    /// Notify once per change. Several at once become a single notification.
    private func notifyTransitions() {
        var seen = notified
        var changed: [Token] = []
        for t in tokens {
            let before = (seen[t.name] ?? "").split(separator: "+").map(String.init)
            let now = t.alerts(seen: before)
            if now.contains(where: { !before.contains($0) }) { changed.append(t) }
            seen[t.name] = now.joined(separator: "+")
        }
        for t in changed {
            Notifier.tell(.init(id: "health-\(t.name)", title: t.isInvalid ? "\(t.name) stopped working" : "\(t.name): \(KeyWords.short(t).lowercased())", body: KeyWords.advice(t), act: t.canReplace ? "token" : "", info: ["token": t.name]))
        }
        for name in seen.keys where !tokens.contains(where: { $0.name == name }) { seen.removeValue(forKey: name) }
        notified = seen
    }

    // MARK: Notices

    /// Confirms a success; disappears by itself.
    func succeeded(_ text: String) {
        let n = Notice(text: text, isError: false)
        notice = n
        announce(text)
        Task {
            try? await Task.sleep(for: .seconds(6))
            if notice?.id == n.id { notice = nil }
        }
    }

    /// Reports a failure; stays until dismissed or the next action.
    func failed(_ text: String) {
        notice = Notice(text: text, isError: true)
        announce(text)
    }

    /// For VoiceOver, which would not notice a line changing at the bottom.
    private func announce(_ text: String) {
        guard let w = NSApp.mainWindow else { return }
        NSAccessibility.post(element: w, notification: .announcementRequested, userInfo: [.announcement: text, .priority: NSAccessibilityPriorityLevel.medium.rawValue])
    }

    func dismissNotice() { notice = nil }

    // MARK: Actions

    /// How far a check of the setup is.
    struct CheckProgress: Decodable, Equatable { var done: Int; var of: Int; var title: String }

    /// Your setup looked at again, telling how far it is. An older command has no progress to tell.
    func recheck(_ progress: @escaping @MainActor (CheckProgress) -> Void) async {
        running += 1
        defer { running -= 1 }
        var last: DoctorResponse?
        await CLI.stream(["doctor", "--json", "--progress"]) { line in
            if let p = CLI.decode(CheckProgress.self, line) { progress(p) } else if let d = CLI.decode(DoctorResponse.self, line) { last = d }
        }
        if let d = last { doctor = d } else { await refreshReports() }
    }

    func retry() async {
        running += 1
        defer { running -= 1 }
        await refresh()
        await refreshSetup()
        await refreshReports()
    }

    /// Runs a CLI command and reloads. The caller reports the outcome, either
    /// in its own sheet or with `succeeded` / `failed`.
    /// When this app changed something itself, so the log watcher doesn't tell you about your own clicks.
    private(set) var ownWrites: [ClosedRange<Date>] = []
    func isOwn(_ at: Date) -> Bool { writing > 0 || ownWrites.contains { $0.lowerBound.addingTimeInterval(-1) <= at && at <= $0.upperBound.addingTimeInterval(2) } }

    func perform(_ args: [String], stdin: String? = nil, cwd: String? = nil, shell: String? = nil) async -> CLI.Result {
        running += 1
        let writes = !["check", "login"].contains(args.first ?? "") && !args.contains("--dry-run")
        if writes { writing += 1 }
        let began = Date()
        defer { running -= 1; if writes { writing -= 1; ownWrites = (ownWrites + [began...Date()]).suffix(20) } }
        await CLI.loadPath()
        notice = nil
        let r = await CLI.run(args, stdin: stdin, cwd: cwd, shell: shell)
        await refresh()
        return r
    }

    /// Checks one token, or all of them. `check` exits 1-3 both for health
    /// levels and for real failures, so only its JSON says which one it was.
    func runCheck(_ name: String? = nil) async -> (response: CheckResponse?, error: String) {
        // All of them by name: without names, keys that make 1Password ask are skipped.
        let r = await perform(["check"] + (name.map { [$0] } ?? tokens.map(\.name)) + ["--json"])
        if let resp = r.json(CheckResponse.self) { return (resp, "") }
        return (nil, r.message)
    }

    /// Checks and reports the result. `prefix` says what just happened, e.g. "Rotated. ".
    func check(_ name: String? = nil, prefix: String = "") async {
        let (response, error) = await runCheck(name)
        guard let response else { return failed("\(prefix)The check failed: \(error)") }
        if response.passed { succeeded(prefix + response.summary) } else { failed(prefix + response.summary) }
    }

    func canSignIn(_ t: Token) -> Bool { awsProfiles.first { $0.name == t.aws_profile }?.login != nil }

    /// Signs in to the AWS profile behind `t`, in the browser.
    func signIn(_ t: Token) async {
        let r = await perform(["login", t.name])
        if r.ok { succeeded("Signed in to \(t.aws_profile ?? t.name).") } else { failed("Could not sign in: \(r.message)") }
    }

    /// Turns the question before every use on or off. macOS asks once here, to
    /// prove that the key can be opened before the copy that doesn't ask goes.
    func setTouchID(_ t: Token, _ on: Bool) async {
        let r = await perform(["edit", t.name, on ? "--touch-id" : "--no-touch-id"])
        if r.ok { succeeded(on ? "\(t.name) now asks every time it is used." : "\(t.name) no longer asks.") } else { failed(r.message) }
    }

    // MARK: Clipboard

    /// Touch ID, Apple Watch or the login password. False if the user cancels.
    static func authenticate(_ reason: String) async -> Bool {
        let c = LAContext()
        var why: NSError?
        // Only without a login password is there nothing to ask for.
        guard c.canEvaluatePolicy(.deviceOwnerAuthentication, error: &why) else { return why?.code == LAError.passcodeNotSet.rawValue }
        return (try? await c.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)) ?? false
    }

    /// Keys the company's policy keeps off the clipboard.
    @Published private(set) var noCopy: Set<String> = []
    func canCopy(_ t: Token) -> Bool { t.canCopy && !noCopy.contains(t.name) }

    /// False if it can't be told what the policy says.
    @discardableResult func loadPolicy() async -> Bool {
        let r = await CLI.run(["policy", "--json"], timeout: 20)
        if let p = r.json(PolicyResponse.self) {
            let names = Set(p.no_copy)
            if names != noCopy { noCopy = names }
            return true
        }
        // A CLI from before there were policies.
        return r.code == 64 && r.stderr.contains("unknown command")
    }

    func copy(_ t: Token) async {
        notice = nil
        guard await loadPolicy() else { return failed("Not copied, because Ocluso could not say whether your company allows it. Try again.") }
        guard !noCopy.contains(t.name) else { return failed("Your company's policy doesn't allow copying \(t.name). Programs can still use it. For details, type: ocluso policy") }
        // 1Password asks by itself.
        if authBeforeCopy, !t.inOnePassword, await !Self.authenticate("copy \(t.name) to the clipboard") { return }
        switch await Clipboard.copyToken(t.name, onePassword: t.inOnePassword) {
        case .failure(let e): failed(e.message)
        case .success(let hold):
            clipboard = hold
            Task { await watchClipboard(hold) }
            _ = await CLI.run(["_audit-copy", t.name]) // record the copy in the audit log
        }
    }

    /// Clears the clipboard if it still holds the token we put there.
    func clearClipboard() {
        guard let hold = clipboard else { return }
        Clipboard.clear(hold)
        clipboard = nil
    }

    /// Clears the clipboard on time, or stops early once something else is copied.
    private func watchClipboard(_ hold: ClipboardHold) async {
        // Keep App Nap from delaying the clear while the app is in the background.
        let activity = ProcessInfo.processInfo.beginActivity(options: .userInitiatedAllowingIdleSystemSleep, reason: "Clearing a key from the clipboard")
        defer { ProcessInfo.processInfo.endActivity(activity) }
        while clipboard == hold {
            if hold.until <= Date() { return clearClipboard() }
            if !Clipboard.holds(hold) { clipboard = nil; return }
            try? await Task.sleep(for: .seconds(min(0.5, max(0.05, hold.until.timeIntervalSinceNow))))
        }
    }
}

enum Notifier {
    static var available: Bool { Bundle.main.bundleIdentifier != nil }

    static func requestAuthorization() {
        guard available else { return }
        UNUserNotificationCenter.current().setNotificationCategories(Set([
            UNNotificationCategory(identifier: "token", actions: [UNNotificationAction(identifier: "rotate", title: "Replace…", options: .foreground)], intentIdentifiers: []),
            UNNotificationCategory(identifier: "project", actions: [UNNotificationAction(identifier: "review", title: "Review…", options: .foreground)], intentIdentifiers: []),
            UNNotificationCategory(identifier: "plain", actions: [UNNotificationAction(identifier: "move", title: "Move in…", options: .foreground)], intentIdentifiers: []),
            UNNotificationCategory(identifier: "alert", actions: [UNNotificationAction(identifier: "fine", title: "That's Fine"), UNNotificationAction(identifier: "revoke", title: "Not Me\u{2026}", options: .foreground)], intentIdentifiers: []),
            UNNotificationCategory(identifier: "file", actions: [UNNotificationAction(identifier: "keep", title: "Store and Clean Up"), UNNotificationAction(identifier: "review", title: "Review…", options: .foreground)], intentIdentifiers: []),
        ] + Moments.categories))
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
    }

    /// A notice about keys and projects: a title of at most six words, one line, at most one button.
    struct Notice {
        let id, title, body: String
        var act = "" // the category with its button: token, project or plain
        var info: [String: String] = [:] // what a click opens
    }
    @MainActor private static var waiting: [Notice] = []

    /// Told a moment later with whatever else happened: more than three at once become one.
    @MainActor static func tell(_ n: Notice) {
        if waiting.isEmpty {
            Task { @MainActor in
                try? await Task.sleep(for: .seconds(2))
                let now = waiting
                waiting = []
                for m in merged(now) { send(m) }
            }
        }
        waiting.removeAll { $0.id == n.id }
        waiting.append(n)
    }

    static func merged(_ all: [Notice]) -> [Notice] {
        guard all.count > 3 else { return all }
        return [Notice(id: "several", title: "\(all.count) new things with your keys", body: all.prefix(3).map(\.title).joined(separator: ", ") + " and \(all.count - 3) more.", info: ["page": "home"])]
    }

    private static func send(_ n: Notice) {
        guard available else { return }
        let c = UNMutableNotificationContent()
        (c.title, c.body, c.categoryIdentifier, c.userInfo) = (n.title, n.body, n.act, n.info)
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: n.id, content: c, trigger: nil))
    }

    /// The same `id` replaces an earlier notification. `token` is a name, never a value.
    static func post(id: String, title: String, body: String, token: String? = nil, ask: String? = nil, file: String? = nil, alert: String? = nil) {
        guard available else { return }
        let c = UNMutableNotificationContent()
        c.title = title
        c.body = body
        if let token {
            c.categoryIdentifier = "token"
            c.userInfo = ["token": token]
        }
        if let ask { c.userInfo = ["ask": ask] }
        if let alert {
            c.categoryIdentifier = id.hasPrefix("alert-") ? "alert" : ""
            c.userInfo = ["alert": alert]
        }
        if let file {
            c.categoryIdentifier = "file"
            c.userInfo = ["file": file]
        }
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: id, content: c, trigger: nil))
    }
}

/// A token this app put on the clipboard (name only, never the value).
struct ClipboardHold: Equatable {
    let name: String
    let until: Date
    let changeCount: Int
}

/// Copies a value to the clipboard. `TokenStore` clears it when the hold ends
/// or the app quits; a detached CLI helper does so if the app is killed. The value is read from the keychain directly and never displayed.
@MainActor
enum Clipboard {
    static let seconds = 30
    static let board = NSPasteboard.general
    private(set) static var helper: Process?
    struct Failure: Error { let message: String }

    static var opPath: String? {
        ["/opt/homebrew/bin/op", "/usr/local/bin/op"].first { FileManager.default.isExecutableFile(atPath: $0) }
    }

    static func copyToken(_ name: String, onePassword: Bool) async -> Result<ClipboardHold, Failure> {
        var value: String
        if onePassword {
            guard let op = opPath else { return .failure(Failure(message: "1Password CLI (op) not found.")) }
            // 1Password asks for Touch ID / your password if needed.
            let r = await CLI.run(["item", "get", "ocluso.\(name)", "--format", "json", "--reveal"], executable: op)
            guard r.ok, let obj = try? JSONSerialization.jsonObject(with: Data(r.stdout.utf8)) as? [String: Any],
                  let fields = obj["fields"] as? [[String: Any]],
                  let v = fields.first(where: { ($0["id"] as? String) == "credential" })?["value"] as? String
            else { return .failure(Failure(message: "Could not read \(name) from 1Password.")) }
            value = v
        } else {
            let r = await CLI.run(["find-generic-password", "-s", "ocluso", "-a", name, "-w"], executable: "/usr/bin/security")
            guard r.ok else { return .failure(Failure(message: "Could not read \(name) from the Keychain.")) }
            value = r.stdout
            if value.hasSuffix("\n") { value.removeLast() }
            // Encrypted with ocluso's helper: only the CLI opens it. Never copy the encrypted bytes.
            if value.hasPrefix("ocluso-enc-") {
                let c = await CLI.run(["_value", name])
                guard c.ok, !c.stdout.isEmpty, !c.stdout.hasPrefix("ocluso-enc-") else {
                    let why = c.stderr.trimmingCharacters(in: .whitespacesAndNewlines).replacingOccurrences(of: "ocluso: ", with: "")
                    return .failure(Failure(message: why.isEmpty ? "Could not open \(name), which is encrypted." : why))
                }
                value = c.stdout
            }
        }
        // Mark first, so the agent guard is never behind the clipboard.
        let until = Date().addingTimeInterval(Double(seconds))
        writeMarker(name: name, until: until)
        guard write(value) else { return .failure(Failure(message: "The clipboard could not be written.")) }
        let count = board.changeCount
        value = ""
        return .success(ClipboardHold(name: name, until: until, changeCount: count))
    }

    static func write(_ value: String) -> Bool {
        // In one go, so that nobody sees the value without the marks that ask
        // clipboard managers not to record it. And only on this Mac: Universal
        // Clipboard would send it to every device nearby.
        let item = NSPasteboardItem()
        item.setString(value, forType: .string)
        item.setString("", forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
        item.setString("", forType: NSPasteboard.PasteboardType("org.nspasteboard.TransientType"))
        board.prepareForNewContents(with: .currentHostOnly)
        guard board.writeObjects([item]) else { return false }
        helper?.terminate() // of an earlier copy: it would clear the same key too early
        // The helper gets only a digest, to recognise the value by.
        let digest = SHA256.hash(data: Data(value.utf8)).map { String(format: "%02x", $0) }.joined()
        helper = CLI.spawn(["_clipclear", "\(seconds)s"], stdin: digest + "\n")
        return true
    }

    /// Whether nothing else has been copied since.
    static func holds(_ hold: ClipboardHold) -> Bool { board.changeCount == hold.changeCount }

    static func clear(_ hold: ClipboardHold) {
        guard holds(hold) else { return }
        board.clearContents()
        try? FileManager.default.removeItem(atPath: markerPath)
    }

    /// Same lookup as config.Dir() in the CLI, which the guard uses.
    private static var markerPath: String {
        let env = ProcessInfo.processInfo.environment.filter { !$0.value.isEmpty }
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        return (env["OCLUSO_HOME"] ?? (env["XDG_CONFIG_HOME"] ?? "\(home)/.config") + "/ocluso") + "/clipboard.json"
    }

    /// Tells the agent guard that a token is on the clipboard (no value stored).
    private static func writeMarker(name: String, until: Date) {
        // Whole seconds in the file, so round up: never end before the clear.
        let end = ISO8601DateFormatter().string(from: until.addingTimeInterval(1))
        let json = "{\"name\":\"\(name)\",\"until\":\"\(end)\"}"
        try? json.write(toFile: markerPath, atomically: true, encoding: .utf8)
    }
}
