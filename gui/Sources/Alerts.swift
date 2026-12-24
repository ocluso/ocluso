import SwiftUI

/// Mirrors `ocluso alerts --json`.
struct AlertsResponse: Codable {
    struct Item: Codable, Hashable, Identifiable {
        var id: String
        var kind: String // new | refused | host (a command that had the key connected to a new host) | touch-id | protection | decoy | remote | keychain
        var host: String?
        /// Where a Kubernetes login went. The CLI compared it with the clusters the login was saved for.
        struct Cluster: Codable, Hashable {
            var contexts: [String]
            var server: String
            var unchecked: Bool? // the client doesn't look at the cluster's certificate

            var name: String? { contexts.isEmpty ? nil : Outside.name(contexts.joined(separator: ", "), max: 80) }
            /// Without what nearly every cluster has in common.
            var address: String {
                var s = Outside.text(server, max: 200)
                if s.hasPrefix("https://") { s.removeFirst(8) }
                if s.hasSuffix(":443") { s.removeLast(4) }
                return s
            }
            var check: String {
                unchecked == true
                    ? "The address this login was saved for, but the cluster\u{2019}s certificate is not checked"
                    : "\u{2713} The cluster this login was saved for"
            }
        }
        var cluster: Cluster?
        var cloud: String? // "Azure", "AWS" or "Google Cloud": the CLI can look for the cluster in the user's account there
        /// For kind host: how it compares with where the key belongs. The CLI says it, and looks nothing up.
        struct Place: Codable, Hashable {
            var ok: Bool
            var odd: Bool // it belongs elsewhere, as far as the CLI knows
            var text: String
            var says: String { Outside.text(text, max: 120).replacingOccurrences(of: "'", with: "\u{2019}") }
        }
        var place: Place?
        /// For kind host: alerts of one program with one key at one company share it, and one answer takes them all.
        var group: String?
        var proposal: String? // kind proposal: a rule an agent wrote (#96)
        /// For kind host: who runs the host.
        struct Owner: Codable, Hashable {
            var label: String // "AWS", or "tailscale.com"
            var covers: Bool // a company the CLI knows: an answer for the group also covers its own services from now on
            var picked: Bool? // a name a customer of it picked, such as a bucket: never covered
        }
        var owner: Owner?
        var at: Date
        var last: Date
        var tokens: [String]?
        var who: String? // "human" or an agent
        var client: String?
        var from: String? // "terragrunt", "npm install in ~/shop"
        var why: String?
        var chain: [String]?
        var command: String?
        var folder: String? // the project
        var path: String? // where in it the command ran
        var session: String? // an agent's conversation
        var use: String? // its id in the log
        /// "shop" for ~/code/shop. nil in the home folder, which is no project.
        var project: String? { folder.flatMap { $0.hasPrefix("~/") || $0.hasPrefix("/") && $0 != "/" ? Outside.name(($0 as NSString).lastPathComponent, max: 60) : nil } }
        var count: Int
        var file: String? // for kind protection: the file it was in
        var happened: Date? // when it happened, when that is earlier than `at`, when ocluso noticed
        var open: Bool? // false once answered; with `alerts --all`
        /// For kind decoy: which of ocluso's decoys was touched, and how.
        struct Decoy: Codable, Hashable {
            var signal: Int // 1 opened its file, then searched for keys; 2 command; 3 AI request; 4 commit; 5 output; 0 a test
            var what: String
            var place: String
            var file: String
            var names: [String]?
            var paused: Bool?
            var test: Bool?
        }
        var decoy: Decoy?
        var isDecoy: Bool { kind == "decoy" }
        /// For kind remote: a key used, or refused, in a session that came in over SSH. How it came in, and from where.
        var remote: String?
        var addr: String?
        var refused: Bool?
        var wasRefused: Bool { refused == true }
        /// Kind keychain: a program read a secret with security, op or secret-tool without ocluso, as the keychain watch saw it.
        /// One with nobody behind it says the watch itself may miss reads.
        var isKeychainRead: Bool { kind == "keychain" && !watchWarning }
        var watchWarning: Bool { kind == "keychain" && (who ?? "").isEmpty && (from ?? "").isEmpty && command == nil }
        /// For a keychain read: what the watch saw, as a sentence.
        var readWhy: String {
            let w = Prose.named(Outside.text(why ?? "", max: 200))
            return w.isEmpty ? title + "." : w.prefix(1).uppercased() + w.dropFirst() + "."
        }
        /// What came in over SSH, in words: "from 192.0.2.7", "tmux attached over ssh".
        var cameIn: String {
            let how = Outside.text(remote ?? "ssh", max: 40)
            return (how == "ssh" ? "an SSH session" : how) + (addr.map { " from \(Outside.text($0, max: 60))" } ?? "")
        }

        /// A program that isn't ocluso asked the Touch ID helper, or a guard went or changed. Never answered by "Was that you?" alone.
        var isTamper: Bool { kind == "touch-id" || kind == "protection" || isKeychainRead }
        var isAgent: Bool { !["", "human"].contains(who ?? "") }
        var name: String {
            if isAgent, client == nil, let w = who, Agents.known.contains(w) { return Agents.label(w) } // our own words: no quotes
            if isAgent { return client.map { Outside.name($0, max: 30) } ?? Outside.name(Agents.label(who ?? ""), max: 30) }
            let f = from ?? ""
            return f.isEmpty || f == "the background" ? "A background program" : Outside.name(f, max: 60)
        }
        var keys: String {
            let t = tokens ?? []
            return t.isEmpty ? "a key" : (t.count > 2 ? "\(t.count) keys" : t.map { Outside.name($0, max: 40) }.joined(separator: " and "))
        }
        var serious: Bool { kind == "new" && why?.isEmpty == false || isTamper }
        var title: String {
            switch kind {
            case "refused": return "\(name) was stopped"
            case "touch-id": return "A program that isn\u{2019}t Ocluso tried to open a Touch ID key"
            case "protection": return whyParts.head
            case "host": return "\(program) with \(keys) reached a new host"
            case "proposal": return "\(name) wrote a rule for you"
            case "remote": return "\(keys) was \(wasRefused ? "refused" : "used") over SSH"
            case "keychain" where watchWarning: return "The keychain watch may miss reads"
            case "keychain": return "\(isAgent || from?.isEmpty == false ? name : "A program") read your keychain without Ocluso"
            case "decoy":
                if decoy?.test == true { return "Test: this is what a decoy alert looks like" }
                let who = isAgent ? name : (from?.isEmpty == false ? name : "A program")
                return decoy?.signal == 1 ? "\(who) opened a decoy file, then searched for keys" : "\(who) used a decoy key"
            default: return "\(name) used \(keys) for the first time"
            }
        }
        /// A protection alert's reason in two parts: what happened, short enough to be a title, and the rest
        /// of what the CLI said. The title used to be the first 100 characters, cut wherever they ended, and
        /// the body the same words again.
        var whyParts: (head: String, rest: String) {
            let all = Prose.named(Outside.text(why ?? "", max: 600)).replacingOccurrences(of: "'", with: "\u{2019}").trimmingCharacters(in: .whitespaces)
            guard !all.isEmpty else { return ("Ocluso\u{2019}s protection changed", "") }
            // The first ": " or ". " ends what happened; a colon inside a path or a time doesn't.
            let cut = [": ", ". "].compactMap { all.range(of: $0) }.min { $0.lowerBound < $1.lowerBound }
            var head = cut.map { String(all[..<$0.lowerBound]) } ?? all
            var rest = cut.map { String(all[$0.upperBound...]) } ?? ""
            if head.hasSuffix(".") { head.removeLast() }
            if head.count > 90 { // one long clause: the title stops at a word, and the body says all of it
                let short = head.prefix(88)
                head = String(short[..<(short.lastIndex(of: " ") ?? short.endIndex)]) + "\u{2026}"
                rest = all
            }
            rest = rest.trimmingCharacters(in: .whitespaces)
            if !rest.isEmpty { rest = rest.prefix(1).uppercased() + rest.dropFirst() + (rest.hasSuffix(".") ? "" : ".") }
            return (head, rest)
        }
        /// The title of its notification: at most six words; the text names who and where.
        var notice: String {
            switch kind {
            case "touch-id": return "Something tried a Touch ID key"
            case "remote": return "\(keys) \(wasRefused ? "refused" : "used") over SSH"
            case "keychain" where !watchWarning: return "Keychain read without Ocluso"
            case "host": return "\(keys) reached a new host"
            case "new": return "\(keys): first use by \(name)"
            case "decoy" where decoy?.test != true: return "\(name) used a decoy key"
            default: return title
            }
        }
        /// For kind host: the command's program.
        var program: String { from.map { $0.isEmpty ? "A command" : Outside.name($0, max: 40) } ?? "A command" }
        /// For kind host: what connected where. Whether it sent the key there isn't known.
        var reached: String {
            let by = isAgent ? "\(name)\u{2019}s \(from?.isEmpty == false ? program : "command")" : program
            return "\(by) connected to \(Outside.name(host ?? "", max: 80)) while it had \(keys)."
        }
        var text: String {
            let when = (happened ?? at).formatted(date: .abbreviated, time: .shortened)
            if kind == "touch-id" { return "\(Outside.name(from ?? "", max: 120)), \(when). Ocluso didn\u{2019}t ask." }
            if kind == "protection" { return "In \(Outside.name(file ?? "", max: 120)), \(when). Ocluso didn\u{2019}t make this change. Was it you?" }
            if kind == "host" { return reached + (place.map { " \($0.says)." } ?? "") + (folder.map { " In \(Outside.name($0, max: 60))." } ?? "") }
            if kind == "remote" { return (wasRefused ? "Refused in " : "Handed out in ") + cameIn + "." + (wasRefused && why?.isEmpty == false ? " " + Outside.text(why ?? "", max: 120).prefix(1).uppercased() + Outside.text(why ?? "", max: 120).dropFirst() + "." : "") }
            if watchWarning { return Outside.text(why ?? "", max: 200).replacingOccurrences(of: "The keychain watch may miss reads: ", with: "").prefix(1).uppercased() + Outside.text(why ?? "", max: 200).replacingOccurrences(of: "The keychain watch may miss reads: ", with: "").dropFirst() + "." }
            if kind == "refused" { return (tokens?.isEmpty == false ? "\(keys): " : "") + Prose.named(Outside.text(why ?? "", max: 120)) }
            if kind == "decoy", let d = decoy {
                if d.test == true { return "Nothing was touched. A real one names who, which decoy, where, and what it tried." }
                let file = d.file.isEmpty ? "" : " in \(Outside.name(d.file, max: 80))"
                return Outside.text(d.what, max: 120).prefix(1).uppercased() + Outside.text(d.what, max: 120).dropFirst() + file + "." + (d.paused == true ? " Its conversation is paused." : "")
            }
            if serious { return "Check this: \(Prose.named(Outside.text(why ?? "", max: 120)))." }
            return (cluster?.name.map { "For the cluster \($0). " } ?? "") + (folder.map { "In \(Outside.name($0, max: 60)). " } ?? "")
        }
    }
    var alerts: [Item]
    /// What the user allowed for a whole company: a program with a key may reach that company's own services
    /// without an alert. With `alerts --all`.
    struct Allow: Codable, Hashable, Identifiable {
        var id: String
        var token: String
        var program: String
        var label: String
        var at: Date
    }
    var allowed: [Allow]?
}

/// Tells the user when something new uses a key, or is refused one.
@MainActor final class AlertWatch: ObservableObject {
    static let shared = AlertWatch()
    @Published private(set) var items: [AlertsResponse.Item] = []
    private var stamp: Date?
    private var timer: Timer?

    /// The user's choice, kept by ocluso where agents can't change it (`ocluso notify alerts`).
    var on: Bool { SafetySwitches.shared.on("alerts") }
    /// Everything up to here was announced. The first start announces nothing old.
    private var told: Date {
        // Never later than now: a date in the future would keep every new alert quiet.
        get { min(UserDefaults.standard.object(forKey: "alertsTold") as? Date ?? .distantPast, Date()) }
        set { UserDefaults.standard.set(newValue, forKey: "alertsTold") }
    }

    /// Same lookup as config.Dir() in the CLI.
    private static var file: String {
        let env = ProcessInfo.processInfo.environment.filter { !$0.value.isEmpty }
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        return (env["OCLUSO_HOME"] ?? (env["XDG_CONFIG_HOME"] ?? "\(home)/.config") + "/ocluso") + "/alerts.json"
    }

    /// The file changes only when there is something to learn or to tell, so looking at its date is enough.
    func start() {
        guard timer == nil else { return }
        if told == .distantPast { told = Date() }
        let t = Timer(timeInterval: 2, repeats: true) { _ in MainActor.assumeIsolated { AlertWatch.shared.look() } }
        t.tolerance = 0.5
        RunLoop.main.add(t, forMode: .common)
        timer = t
    }
    private func look() {
        let now = try? FileManager.default.attributesOfItem(atPath: Self.file)[.modificationDate] as? Date
        guard now != stamp else { return }
        stamp = now
        Task { await refresh() }
    }

    func refresh() async {
        guard let r = await CLI.run(["alerts", "--json"], timeout: 20).json(AlertsResponse.self) else { return }
        let fresh = r.alerts.filter { $0.at > told }
        if let newest = fresh.map(\.at).max() { told = newest }
        if r.alerts != items { items = r.alerts; TokenStore.shared.objectWillChange.send() }
        guard on else { return }
        for p in fresh where p.kind == "proposal" { Task { await Moments.shared.proposal(p) } }
        let tell = fresh.filter { $0.kind != "rule" && $0.kind != "proposal" } // Moments tells these
        if tell.isEmpty { return }
        if tell.count > 3 { // a burst is one notification, with the worst on top
            let worst = tell.first(where: \.serious) ?? tell[0]
            Notifier.post(id: "alerts", title: "\(tell.count) new alerts", body: worst.title, alert: worst.id)
        } else {
            for a in tell { Notifier.post(id: "alert-\(a.id)", title: a.notice, body: a.text, alert: a.id) }
        }
    }

    /// What Claude said about an alert. Kept while the app runs.
    struct Asked: Decodable {
        struct Cloud: Decodable { var ok: Bool; var text: String }
        var answer: String
        var cloud: Cloud? // the CLI looked in the user's own cloud account
        var sent: String
        var by: String? // Claude, or Gemini where Claude Code is missing
    }
    enum Asking { case waiting, said(Asked), failed(String) }
    @Published private(set) var asking: [String: Asking] = [:]
    /// Claude's app alone can't answer here: this takes Claude Code's command, or Gemini CLI's where there is none.
    /// Not Codex: flags can't keep it to a web search.
    static var asker: String? { CLI.finds("claude") ? "Claude" : CLI.finds("gemini") ? "Gemini" : nil }
    static func program(_ name: String) -> String { name == "Gemini" ? "Gemini CLI" : "Claude Code" }

    func ask(_ id: String) async {
        if case .waiting = asking[id] { return }
        asking[id] = .waiting
        let r = await CLI.run(["alerts", "ask", id, "--json"], timeout: 150) // the CLI gives up after two minutes
        if let a = r.json(Asked.self) { asking[id] = .said(a) } else { asking[id] = .failed(r.timedOut ? "\(AlertWatch.asker ?? "Claude") did not answer in time" : r.message) }
    }

    /// What the user's own cloud account says about an alert's cluster. Kept while the app runs.
    enum Looking { case waiting, said(AlertsResponse.Item.Place), failed(String) }
    @Published private(set) var looking: [String: Looking] = [:]

    func look(_ id: String) async {
        if case .waiting = looking[id] { return }
        looking[id] = .waiting
        let r = await CLI.run(["alerts", "cloud", id, "--json"], timeout: 40) // the CLI gives up after 30 seconds
        if let p = r.json(AlertsResponse.Item.Place.self) { looking[id] = .said(p) } else { looking[id] = .failed(r.timedOut ? "The cloud did not answer in time" : r.message) }
    }

    /// Every open host alert of that program with that key at that company. For a company the CLI knows, its own services from now on.
    func okGroup(_ id: String) async {
        let r = await CLI.run(["alerts", "ok", "--group", id])
        if !r.ok { TokenStore.shared.failed(r.message) }
        await refresh()
    }

    /// What Claude said about each host of a group. Kept while the app runs, by group.
    struct GroupAsked: Decodable {
        struct Host: Decodable { var id: String; var address: String; var verdict: String; var why: String }
        var summary: String
        var hosts: [Host]
        var sent: String
        var by: String?
    }
    enum GroupAsking { case waiting, said(GroupAsked), failed(String) }
    @Published private(set) var groupAsking: [String: GroupAsking] = [:]

    func askGroup(_ a: AlertsResponse.Item) async -> GroupAsked? {
        let g = a.group ?? a.id
        if case .waiting = groupAsking[g] { return nil }
        groupAsking[g] = .waiting
        let r = await CLI.run(["alerts", "ask", a.id, "--group", "--json"], timeout: 150) // the CLI gives up after two minutes
        guard let x = r.json(GroupAsked.self) else { groupAsking[g] = .failed(r.timedOut ? "\(AlertWatch.asker ?? "Claude") did not answer in time" : r.message); return nil }
        groupAsking[g] = .said(x)
        return x
    }

    func ok(_ ids: [String]) async {
        guard !ids.isEmpty else { return }
        let r = await CLI.run(["alerts", "ok"] + ids)
        if !r.ok { TokenStore.shared.failed(r.message) }
        await refresh()
    }

    /// The open host alerts of a's program with its key at its company, newest first. Just a, for any other.
    func members(_ a: AlertsResponse.Item) -> [AlertsResponse.Item] {
        guard let g = a.group else { return [a] }
        let l = items.filter { $0.group == g }
        return l.isEmpty ? [a] : l
    }
    /// The alert that stands for its group on Needs you: the newest.
    private func leader(_ id: String) -> String {
        guard let g = items.first(where: { $0.id == id })?.group else { return id }
        return items.first { $0.group == g }?.id ?? id
    }

    /// Home shows what was new until it is answered, one row for each group. What was refused is in Activity.
    var tips: [Tip] {
        var seen = Set<String>()
        let decoys = items.filter(\.isDecoy).prefix(1).map { a in // first: nothing real uses a decoy
            Tip(id: "alert-\(a.id)", symbol: "scope", title: a.title, short: "decoy", text: a.text, button: "Review", command: "ocluso alerts", hideable: false) { AlertWatch.shared.review(a.id) }
        }
        return decoys + items.filter { ($0.kind == "new" || $0.kind == "host" || $0.kind == "remote" || $0.isTamper) && ($0.group.map { seen.insert($0).inserted } ?? true) }.prefix(3 - decoys.count).map { a in
            let n = members(a).count
            return a.kind == "remote"
                ? Tip(id: "alert-\(a.id)", symbol: "network", title: a.title, short: "over SSH", text: a.text, button: "Review", command: "ocluso alerts", hideable: false) { AlertWatch.shared.review(a.id) }
                : a.isTamper
                ? Tip(id: "alert-\(a.id)", symbol: a.kind == "touch-id" ? "touchid" : a.isKeychainRead ? "key" : "shield.slash", title: a.title, short: a.kind == "touch-id" ? "Touch ID" : a.isKeychainRead ? "keychain" : "protection",
                      text: a.text, button: "Review", command: "ocluso alerts", hideable: false) { AlertWatch.shared.review(a.id) }
                : a.kind == "host" && n > 1
                ? Tip(id: "alert-\(a.id)", symbol: "arrow.up.forward", title: "\(a.program) with \(a.keys) reached \(n) \(Outside.name(a.owner?.label ?? "", max: 40)) addresses", short: "new hosts",
                      text: "\(a.program) connected to \(n) new hosts at \(Outside.name(a.owner?.label ?? "", max: 40)) while it had \(a.keys). Was that you?", button: "Review", command: "ocluso alerts", hideable: false) { AlertWatch.shared.review(a.id) }
                : a.kind == "host"
                ? Tip(id: "alert-\(a.id)", symbol: "arrow.up.forward", title: "\(a.program) with \(a.keys) reached \(Outside.name(a.host ?? "", max: 50))", short: "new host",
                      text: "\(a.text) Was that you?", button: "Review", command: "ocluso alerts", hideable: false) { AlertWatch.shared.review(a.id) }
                : Tip(id: "alert-\(a.id)", symbol: a.serious ? "eye" : "sparkles", title: "\(a.name) used \(a.keys) for the first time", short: "",
                      text: "For the first time, \(Fmt.ago(a.at)). \(a.serious ? a.text : "Was that you?")", button: "Review", command: "ocluso alerts", hideable: false) { AlertWatch.shared.review(a.id) }
        }
    }

    /// The alert open in its row on Needs you, if any.
    @Published var opened: String?

    /// Opens the alert in its row on Needs you, with what happened and the two answers. Closing it answers nothing.
    func review(_ id: String) {
        let id = leader(id) // a group opens in its one row
        TokenStore.shared.show()
        guard let a = items.first(where: { $0.id == id }) else { return Nav.shared.go(.activity) } // answered already
        if a.kind == "refused" { Task { await ok([id]) }; return Nav.shared.go(.activity) }
        // Its own page (APP_DESIGN.md §6, New place), over the page you are on, so Back returns there.
        Nav.shared.open(.alert(id))
    }

    struct Line {
        let label, text: String
        let mono, odd: Bool // odd: worth a second look
        init(_ label: String, _ text: String, mono: Bool = false, odd: Bool = false) { (self.label, self.text, self.mono, self.odd) = (label, text, mono, odd) }
    }

    /// What there is to know about it, a line each.
    static func lines(_ a: AlertsResponse.Item) -> [Line] {
        var l = [Line("", a.kind == "host" ? a.reached : a.isKeychainRead ? a.readWhy : a.kind == "protection" ? (a.whyParts.rest.isEmpty ? "Ocluso didn\u{2019}t make this change. Was it you?" : a.whyParts.rest) : a.isTamper ? a.title + "." : a.kind == "remote" || a.watchWarning ? a.text : (a.serious ? a.text : "Was that you?"), odd: a.isKeychainRead)]
        if a.kind == "remote", a.count > 1 { l.append(Line("Today", "\(a.count) times")) }
        if a.kind == "touch-id" { l.append(Line("Program", Outside.name(a.from ?? "", max: 200), mono: true, odd: true)) }
        if a.kind == "protection", let f = a.file { l.append(Line("File", Outside.name(f, max: 200), mono: true)) }
        if a.kind == "host" {
            l.append(Line("Address", Outside.text(a.host ?? "", max: 200), mono: true))
            if let p = a.place { l.append(Line("", (p.ok ? "\u{2713} " : "") + p.says, odd: p.odd)) }
        }
        if let c = a.cluster { // the command would only say the address again
            if let n = c.name { l.append(Line("Cluster", "\(n), from your kubeconfig")) }
            l.append(Line(c.name == nil ? "Cluster" : "", c.check, odd: c.unchecked == true))
            l.append(Line("Address", c.address, mono: true))
        } else if let c = a.command, !c.isEmpty { l.append(Line("Command", Outside.text(c, max: 200), mono: true)) }
        if let p = a.project, a.path != nil { l.append(Line("Project", p)) }
        if let f = a.path ?? a.folder, !f.isEmpty { l.append(Line("Folder", Outside.name(f, max: 200))) }
        if let n = SessionNames.shared.name(a.session) { l.append(Line("Conversation", "\u{201C}\(n)\u{201D}")) }
        if let c = a.chain, !c.isEmpty { l.append(Line("Started by", c.map { Outside.name($0, max: 40) }.joined(separator: " \u{2190} "))) }
        l.append(Line("When", (a.happened ?? a.at).formatted(date: .abbreviated, time: .shortened)))
        return l
    }
}

/// An alert opened in its row: what happened, then That's Fine or Not Me.
struct AlertDetail: View {
    let item: AlertsResponse.Item
    @State private var tracing = false
    @ObservedObject private var watch = AlertWatch.shared
    @ObservedObject private var names = SessionNames.shared // a conversation's title comes a moment later
    /// Not while it thinks or once it has answered; again after a failure.
    private var looked: Bool { if case .said = watch.looking[item.id] { return true } else { return false } }
    private var canAsk: Bool { switch watch.asking[item.id] { case nil, .failed: return true; default: return false } }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 4) {
                ForEach(Array(AlertWatch.lines(item).enumerated()), id: \.offset) { _, l in
                    GridRow(alignment: .firstTextBaseline) { // a long folder takes two lines
                        Text(l.label).font(.ui(size: 11.5)).foregroundStyle(Theme.faint)
                        Text(l.text).font(.ui(size: 13, design: l.mono ? .monospaced : .default)).foregroundStyle(l.odd ? Theme.warn : l.label.isEmpty ? Theme.ink : Theme.soft)
                            .textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                    }
                    if l.label == "Address", item.cluster != nil, let c = item.cloud {
                        GridRow(alignment: .firstTextBaseline) { Text(""); InCloud(cloud: c, state: watch.looking[item.id]) { Task { await watch.look(item.id) } } }
                    }
                }
            }
            if let a = watch.asking[item.id] { ClaudeSays(state: a, looked: looked) }
            if item.kind == "remote" { RemoteAnswers(item: item) } else if item.watchWarning { WarningAnswer(item: item) } else {
            HStack(spacing: 8) {
                Button("That\u{2019}s fine") { Task { await watch.ok([item.id]); watch.opened = nil } }.buttonStyle(HomeButton())
                    .help("It was you or something you expect: don't mention it again")
                Button { watch.opened = nil; Nav.shared.go(.breakIn) } label: { Text("Not me: revoke keys\u{2026}").foregroundStyle(Palette.red) }.buttonStyle(HomeButton())
                    .help("Revoke the keys it could have used, and replace them")
                if let who = AlertWatch.asker, canAsk {
                    Button("Ask \(who)") { Task { await watch.ask(item.id) } }.buttonStyle(HomeButton())
                        .help("\(AlertWatch.program(who)) gives its opinion. It gets the address, the command, the folder and what else used keys around then, never a key")
                }
                Spacer(minLength: 8)
                if let u = item.use, !u.isEmpty {
                    Button(tracing ? "Hide trace" : "Trace") { tracing.toggle() }.buttonStyle(LinkButton())
                        .help("What happened around it: the rest of the conversation, and why Ocluso let it through")
                }
                Button("Decide later") { watch.opened = nil; if case .alert = Nav.shared.opened { Nav.shared.close() } }.buttonStyle(LinkButton()).keyboardShortcut(.cancelAction)
            }
            }
            if tracing, let u = item.use { InlineTrace(ref: u) }
        }
        .padding(.leading, 40).padding(.trailing, 14).padding(.top, 2).padding(.bottom, 12)
    }
}

/// A key used, or refused, over SSH: let it out quietly from now on, refuse it there, or neither. Letting it out is for
/// a person at the Mac: the CLI refuses it from an SSH session, and asks for Touch ID where the Mac has it.
struct RemoteAnswers: View {
    let item: AlertsResponse.Item
    @ObservedObject private var watch = AlertWatch.shared
    @State private var working = false
    @State private var error: String?
    private var key: String? { item.tokens?.count == 1 ? item.tokens?.first : nil }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                if let k = key {
                    Button("Allow over SSH") { Task { await edit(k, "--remote") } }.buttonStyle(HomeButton()).disabled(working)
                        .help("\(k) is handed out in SSH sessions without an alert from now on. Asks for Touch ID")
                    if !item.wasRefused {
                        Button("Refuse over SSH") { Task { await edit(k, "--no-remote") } }.buttonStyle(HomeButton()).disabled(working)
                            .help("\(k) is refused in SSH sessions from now on")
                    }
                }
                Button(item.wasRefused ? "Keep refusing" : "Fine for today") { Task { await watch.ok([item.id]); watch.opened = nil } }.buttonStyle(HomeButton()).disabled(working)
                    .help(item.wasRefused ? "Nothing changes" : "Nothing changes; the next use over SSH tomorrow alerts again")
                if !item.wasRefused {
                    Button { watch.opened = nil; Nav.shared.go(.breakIn) } label: { Text("Not me: revoke keys\u{2026}").foregroundStyle(Palette.red) }.buttonStyle(HomeButton())
                }
                Spacer(minLength: 8)
                Button("Decide later") { watch.opened = nil; if case .alert = Nav.shared.opened { Nav.shared.close() } }.buttonStyle(LinkButton()).keyboardShortcut(.cancelAction)
            }
            if let error { InlineError(text: error) }
        }
    }

    private func edit(_ key: String, _ flag: String) async {
        working = true
        defer { working = false }
        let r = await TokenStore.shared.perform(["edit", key, flag])
        guard r.ok else { error = Outside.text(r.message, max: 300); return }
        await watch.ok([item.id])
        watch.opened = nil
    }
}

/// The keychain watch's own warning: there is nothing to allow or revoke.
struct WarningAnswer: View {
    let item: AlertsResponse.Item
    @ObservedObject private var watch = AlertWatch.shared
    var body: some View {
        HStack(spacing: 8) {
            Button("Got it") { Task { await watch.ok([item.id]); watch.opened = nil } }.buttonStyle(HomeButton())
            Spacer(minLength: 8)
            Button("Decide later") { watch.opened = nil; if case .alert = Nav.shared.opened { Nav.shared.close() } }.buttonStyle(LinkButton()).keyboardShortcut(.cancelAction)
        }
    }
}

/// Whether the user's own cloud account has the cluster: the button, then the answer in its place.
struct InCloud: View {
    let cloud: String
    let state: AlertWatch.Looking?
    let look: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            switch state {
            case .waiting: HStack(spacing: 7) { ProgressView().controlSize(.small); Text("Looking in your account\u{2026}").foregroundStyle(Theme.soft) }
            case .said(let p): Text((p.ok ? "\u{2713} " : "") + Outside.text(p.text, max: 300)).foregroundStyle(Theme.ink)
            case .failed(let why): Text(Outside.text(why, lines: true, max: 400)).foregroundStyle(Theme.warn); button
            case nil: button
            }
        }
        .font(.ui(size: 13)).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
    }
    private var button: some View {
        Button("Look in my \(Outside.text(cloud, max: 20)) account", action: look).buttonStyle(LinkButton())
            .help("Looks whether your own account has this cluster, as you are signed in to it in the terminal. It only lists your clusters")
    }
}

/// Claude's opinion on an alert. It only reads like one: the two answers stay the user's.
struct ClaudeSays: View {
    let state: AlertWatch.Asking
    var looked = false // the account's answer is on the card already
    @State private var shows = false

    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            switch state {
            case .waiting:
                HStack(spacing: 7) { ProgressView().controlSize(.small); Text("Asking \(AlertWatch.asker ?? "Claude")\u{2026}").foregroundStyle(Theme.soft) }
            case .failed(let why):
                Text(Outside.text(why, lines: true, max: 400)).foregroundStyle(Theme.warn)
            case .said(let a):
                if let c = a.cloud, !looked { Text((c.ok ? "\u{2713} " : "") + Outside.text(c.text, max: 300)).foregroundStyle(Theme.ink) }
                Text(Outside.text(a.answer, lines: true, max: 1600)).foregroundStyle(Theme.ink).textSelection(.enabled)
                HStack(spacing: 10) {
                    Text("\(a.by ?? "Claude")\u{2019}s opinion, which can be wrong").foregroundStyle(Theme.faint)
                    Button(shows ? "Hide what it got" : "Show what it got") { shows.toggle() }.buttonStyle(LinkButton())
                }
                if shows {
                    ScrollView { Text(Outside.text(a.sent, lines: true, max: 20000)).font(.ui(size: 11.5, design: .monospaced)).foregroundStyle(Theme.soft).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading) }
                        .frame(maxHeight: 180)
                }
            }
        }
        .font(.ui(size: 13)).fixedSize(horizontal: false, vertical: true)
        .padding(10).frame(maxWidth: 620, alignment: .leading)
        .background(Theme.field, in: Theme.shape).overlay(Theme.shape.strokeBorder(Theme.edge, lineWidth: 1))
    }
}

/// Several new hosts of one program with one key at one company, opened in their row:
/// one answer for all of them, or tick some. Claude can tick the ones it expects; the user still answers.
struct AlertGroupDetail: View {
    let items: [AlertsResponse.Item] // newest first
    @State private var tracing = false
    @ObservedObject private var watch = AlertWatch.shared
    @ObservedObject private var names = SessionNames.shared
    @State private var picked: Set<String> = []

    private var lead: AlertsResponse.Item { items[0] }
    private var label: String { Outside.name(lead.owner?.label ?? "", max: 40) }
    private var covers: Bool { lead.owner?.covers == true }
    private var key: String { lead.group ?? lead.id }
    private var asked: AlertWatch.GroupAsked? { if case .said(let a) = watch.groupAsking[key] { return a } else { return nil } }
    private var canAsk: Bool { switch watch.groupAsking[key] { case nil, .failed: return true; default: return false } }
    private var by: String { lead.isAgent ? "\(lead.name)\u{2019}s \(lead.program)" : lead.program }
    /// What is the same for all of them: command, project, folder, conversation, what started it.
    private var shared: [AlertWatch.Line] { AlertWatch.lines(lead).filter { !$0.label.isEmpty && $0.label != "Address" && $0.label != "When" } }
    private var when: String {
        let first = items.map(\.at).min() ?? lead.at
        let f = first.formatted(date: .abbreviated, time: .shortened)
        return first == lead.at ? f : "\(f) to \(lead.at.formatted(date: .omitted, time: .shortened))"
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("\(by) connected to \(items.count) new \(label) addresses while it had \(lead.keys).").font(.ui(size: 13)).foregroundStyle(Theme.ink).fixedSize(horizontal: false, vertical: true)
            if let p = items.first(where: { $0.owner?.picked != true })?.place {
                Text((p.ok ? "\u{2713} " : "") + p.says).font(.ui(size: 13)).foregroundStyle(p.odd ? Theme.warn : Theme.soft)
            }
            VStack(alignment: .leading, spacing: 4) {
                ForEach(items) { a in host(a) }
            }
            .padding(.vertical, 2)
            Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 4) {
                ForEach(Array((shared + [AlertWatch.Line("When", when)]).enumerated()), id: \.offset) { _, l in
                    GridRow(alignment: .firstTextBaseline) {
                        Text(l.label).font(.ui(size: 11.5)).foregroundStyle(Theme.faint)
                        Text(l.text).font(.ui(size: 13, design: l.mono ? .monospaced : .default)).foregroundStyle(Theme.soft)
                            .textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
            if let s = watch.groupAsking[key] { ClaudeGroupSays(state: s) }
            HStack(spacing: 8) {
                Button(covers ? "Fine: all \(label) for \(lead.program)" : "That\u{2019}s fine: all \(items.count)") {
                    Task { await watch.okGroup(lead.id); watch.opened = nil }
                }
                .buttonStyle(HomeButton())
                .help(covers
                    ? "These \(items.count), and from now on \(lead.program) with \(lead.keys) may reach \(label)\u{2019}s own services without an alert. Names its customers pick, such as buckets, still get one. Undo: ocluso alerts allowed"
                    : "These \(items.count). A new host there still gets an alert")
                if !picked.isEmpty { // also all of them: answered, without allowing the company from now on
                    Button("That\u{2019}s fine (\(picked.count))") {
                        let ids = Array(picked)
                        Task {
                            await watch.ok(ids)
                            picked = []
                            watch.opened = watch.items.first { $0.group == lead.group }?.id // the rest stay open in their row
                        }
                    }
                    .buttonStyle(HomeButton()).help("Only the ticked ones. A new host there still gets an alert")
                }
                Button { watch.opened = nil; Nav.shared.go(.breakIn) } label: { Text("Not me: revoke keys\u{2026}").foregroundStyle(Palette.red) }.buttonStyle(HomeButton())
                    .help("Revoke the keys it could have used, and replace them")
                if let who = AlertWatch.asker, canAsk {
                    Button("Ask \(who)") {
                        Task { if let x = await watch.askGroup(lead) { picked = Set(x.hosts.filter { $0.verdict == "expected" }.map(\.id)) } }
                    }
                    .buttonStyle(HomeButton())
                    .help("\(AlertWatch.program(who)) gives its opinion on each host and ticks the ones it expects. Nothing is answered until you click. It gets the addresses, the command, the folder and what else used keys around then, never a key")
                }
                Spacer(minLength: 8)
                if let u = lead.use, !u.isEmpty {
                    Button(tracing ? "Hide trace" : "Trace") { tracing.toggle() }.buttonStyle(LinkButton())
                        .help("What happened around the newest one: the rest of the conversation, and why Ocluso let it through")
                }
                Button("Decide later") { watch.opened = nil; if case .alert = Nav.shared.opened { Nav.shared.close() } }.buttonStyle(LinkButton()).keyboardShortcut(.cancelAction)
            }
            if tracing, let u = lead.use { InlineTrace(ref: u) }
        }
        .padding(.leading, 40).padding(.trailing, 14).padding(.top, 2).padding(.bottom, 12)
    }

    /// One host: a tick, its name, and what Claude said about it.
    private func host(_ a: AlertsResponse.Item) -> some View {
        let v = asked?.hosts.first { $0.id == a.id }
        return HStack(alignment: .firstTextBaseline, spacing: 8) {
            Toggle(isOn: Binding(get: { picked.contains(a.id) }, set: { if $0 { picked.insert(a.id) } else { picked.remove(a.id) } })) { EmptyView() }
                .toggleStyle(.checkbox).labelsHidden().accessibilityLabel(Outside.name(a.host ?? "", max: 120))
            Text(Outside.name(a.host ?? "", max: 120)).font(.ui(size: 13, design: .monospaced)).foregroundStyle(Theme.ink).lineLimit(1).truncationMode(.middle).textSelection(.enabled)
            if a.owner?.picked == true {
                Badge(text: "a customer\u{2019}s name", tint: Theme.warn, help: "Anybody can get a name like this at \(label), so an answer for \(label) never covers it")
            }
            if let v {
                Text(Self.word(v.verdict)).font(.ui(size: 11.5, weight: .medium)).foregroundStyle(Self.tint(v.verdict)).fixedSize()
                Text(Outside.text(v.why, max: 200)).font(.ui(size: 11.5)).foregroundStyle(Theme.soft).lineLimit(1).truncationMode(.tail).help(Outside.text(v.why, max: 400))
            }
        }
    }
    static func word(_ v: String) -> String { v == "expected" ? "Looks expected" : v == "wrong" ? "Looks wrong" : "Can\u{2019}t tell" }
    static func tint(_ v: String) -> Color { v == "expected" ? Theme.good : v == "wrong" ? Theme.bad : Theme.faint }
}

/// Claude's word on a group. It only ticks boxes: the answer stays the user's.
struct ClaudeGroupSays: View {
    let state: AlertWatch.GroupAsking
    @State private var shows = false

    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            switch state {
            case .waiting:
                HStack(spacing: 7) { ProgressView().controlSize(.small); Text("Asking \(AlertWatch.asker ?? "Claude")\u{2026}").foregroundStyle(Theme.soft) }
            case .failed(let why):
                Text(Outside.text(why, lines: true, max: 400)).foregroundStyle(Theme.warn)
            case .said(let a):
                Text(Outside.text(a.summary, lines: true, max: 800)).foregroundStyle(Theme.ink).textSelection(.enabled)
                HStack(spacing: 10) {
                    Text("\(a.by ?? "Claude")\u{2019}s opinion, which can be wrong. It ticked what it expects; nothing is answered until you click").foregroundStyle(Theme.faint)
                    Button(shows ? "Hide what it got" : "Show what it got") { shows.toggle() }.buttonStyle(LinkButton())
                }
                if shows {
                    ScrollView { Text(Outside.text(a.sent, lines: true, max: 20000)).font(.ui(size: 11.5, design: .monospaced)).foregroundStyle(Theme.soft).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading) }
                        .frame(maxHeight: 180)
                }
            }
        }
        .font(.ui(size: 13)).fixedSize(horizontal: false, vertical: true)
        .padding(10).frame(maxWidth: 620, alignment: .leading)
        .background(Theme.field, in: Theme.shape).overlay(Theme.shape.strokeBorder(Theme.edge, lineWidth: 1))
    }
}

/// Text the CLI wrote, where it names the product in lower case ("was changed outside ocluso").
enum Prose {
    private static let name = try! NSRegularExpression(pattern:
        "(?<!: )(?<![\\w/.`~-])ocluso(?![\\w/-]|\\.\\w)(?! (?:setup|changes|alerts|hacked|report|doctor|trust|add|rotate|run|list|check|edit|lock|unlock|pause|log|where|impact|project|start|programs|status|notify|guard|import|convert|seal|vault|broker|copy|rules|lockdown|agents|init|keep|fix|scan)\\b)")
    /// A sentence's first letter in lower case, to go on after a colon. A key's name ("GITHUB_TOKEN may not
    /// push") or an acronym keeps its capitals.
    static func lower(_ s: String) -> String {
        guard let a = s.first, a.isUppercase, let b = s.dropFirst().first, b.isLowercase || b == " " else { return s }
        return a.lowercased() + s.dropFirst()
    }

    /// "Ocluso" where a sentence means the product; a command ("ocluso changes"), a path or a file name stays as typed.
    static func named(_ s: String) -> String {
        name.stringByReplacingMatches(in: s, range: NSRange(s.startIndex..., in: s), withTemplate: "Ocluso")
    }
}
