import SwiftUI

/// Mirrors `ocluso alerts --json`.
struct AlertsResponse: Codable {
    struct Item: Codable, Hashable, Identifiable {
        var id: String
        var kind: String // new | refused | host (a command that had the key connected to a new host)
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
        var serious: Bool { kind == "new" && why?.isEmpty == false }
        var title: String {
            switch kind {
            case "refused": return "\(name) was stopped"
            case "host": return "\(program) with \(keys) reached a new host"
            default: return "\(name) used \(keys) for the first time"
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
            if kind == "host" { return reached + (place.map { " \($0.says)." } ?? "") + (folder.map { " In \(Outside.name($0, max: 60))." } ?? "") }
            if kind == "refused" { return (tokens?.isEmpty == false ? "\(keys): " : "") + Outside.text(why ?? "", max: 120) }
            if serious { return "Check this: \(Outside.text(why ?? "", max: 120))." }
            return (cluster?.name.map { "For the cluster \($0). " } ?? "") + (folder.map { "In \(Outside.name($0, max: 60)). " } ?? "")
        }
    }
    var alerts: [Item]
}

/// Tells the user when something new uses a key, or is refused one.
@MainActor final class AlertWatch: ObservableObject {
    static let shared = AlertWatch()
    @Published private(set) var items: [AlertsResponse.Item] = []
    private var stamp: Date?
    private var timer: Timer?

    /// The user's choice, in Settings.
    @Published var on = UserDefaults.standard.object(forKey: "alerts") as? Bool ?? true { didSet { UserDefaults.standard.set(on, forKey: "alerts") } }
    /// Everything up to here was announced. The first start announces nothing old.
    private var told: Date {
        get { UserDefaults.standard.object(forKey: "alertsTold") as? Date ?? .distantPast }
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
        if fresh.count > 3 { // a burst is one notification, with the worst on top
            let worst = fresh.first(where: \.serious) ?? fresh[0]
            Notifier.post(id: "alerts", title: "\(fresh.count) new things happened with your keys", body: worst.title + ". " + worst.text, alert: worst.id)
        } else {
            for a in fresh { Notifier.post(id: "alert-\(a.id)", title: a.title, body: a.text, alert: a.id) }
        }
    }

    /// What Claude said about an alert. Kept while the app runs.
    struct Asked: Decodable {
        struct Cloud: Decodable { var ok: Bool; var text: String }
        var answer: String
        var cloud: Cloud? // the CLI looked in the user's own cloud account
        var sent: String
    }
    enum Asking { case waiting, said(Asked), failed(String) }
    @Published private(set) var asking: [String: Asking] = [:]
    /// Claude's app alone can't answer here: this takes Claude Code's command.
    static var hasClaude: Bool { CLI.finds("claude") }

    func ask(_ id: String) async {
        if case .waiting = asking[id] { return }
        asking[id] = .waiting
        let r = await CLI.run(["alerts", "ask", id, "--json"], timeout: 150) // the CLI gives up after two minutes
        if let a = r.json(Asked.self) { asking[id] = .said(a) } else { asking[id] = .failed(r.timedOut ? "Claude did not answer in time" : r.message) }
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

    func ok(_ ids: [String]) async {
        guard !ids.isEmpty else { return }
        let r = await CLI.run(["alerts", "ok"] + ids)
        if !r.ok { TokenStore.shared.failed(r.message) }
        await refresh()
    }

    /// Home shows what was new until it is answered. What was refused is in Activity.
    var tips: [Tip] {
        items.filter { $0.kind == "new" || $0.kind == "host" }.prefix(3).map { a in
            a.kind == "host"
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
        TokenStore.shared.show()
        guard let a = items.first(where: { $0.id == id }) else { return Nav.shared.go(.activity) } // answered already
        if a.kind == "refused" { Task { await ok([id]) }; return Nav.shared.go(.activity) }
        Nav.shared.go(.keys)
        Nav.shared.select(.tip("alert-\(id)"))
        opened = id
    }

    struct Line {
        let label, text: String
        let mono, odd: Bool // odd: worth a second look
        init(_ label: String, _ text: String, mono: Bool = false, odd: Bool = false) { (self.label, self.text, self.mono, self.odd) = (label, text, mono, odd) }
    }

    /// What there is to know about it, a line each.
    static func lines(_ a: AlertsResponse.Item) -> [Line] {
        var l = [Line("", a.kind == "host" ? a.reached : (a.serious ? a.text : "Was that you?"))]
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
        l.append(Line("When", a.at.formatted(date: .abbreviated, time: .shortened)))
        return l
    }
}

/// An alert opened in its row: what happened, then That's Fine or Not Me.
struct AlertDetail: View {
    let item: AlertsResponse.Item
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
                        Text(l.label).font(.ui(size: 12)).foregroundStyle(Theme.faint)
                        Text(l.text).font(.ui(size: l.mono ? 12 : 12.5, design: l.mono ? .monospaced : .default)).foregroundStyle(l.odd ? Theme.warn : l.label.isEmpty ? Theme.ink : Theme.soft)
                            .textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                    }
                    if l.label == "Address", item.cluster != nil, let c = item.cloud {
                        GridRow(alignment: .firstTextBaseline) { Text(""); InCloud(cloud: c, state: watch.looking[item.id]) { Task { await watch.look(item.id) } } }
                    }
                }
            }
            if let a = watch.asking[item.id] { ClaudeSays(state: a, looked: looked) }
            HStack(spacing: 8) {
                Button("That's Fine") { Task { await watch.ok([item.id]); watch.opened = nil } }.buttonStyle(MainButton(strong: false))
                    .help("It was you or something you expect: don't mention it again")
                Button("Not Me: Revoke Keys\u{2026}") { watch.opened = nil; Nav.shared.go(.breakIn) }.buttonStyle(MainButton(strong: false)).foregroundStyle(Theme.bad)
                    .help("Revoke the keys it could have used, and replace them")
                if AlertWatch.hasClaude, canAsk {
                    Button("Ask Claude") { Task { await watch.ask(item.id) } }.buttonStyle(MainButton(strong: false))
                        .help("Claude Code gives its opinion. It gets the address, the command, the folder and what else used keys around then, never a key")
                }
                Spacer(minLength: 8)
                if let u = item.use, !u.isEmpty {
                    Button("Trace") { Nav.shared.open(.trace(u)) }.buttonStyle(LinkButton())
                        .help("What happened around it: the rest of the conversation, and why Ocluso let it through")
                }
                Button("Decide Later") { watch.opened = nil }.buttonStyle(LinkButton()).keyboardShortcut(.cancelAction)
            }
        }
        .padding(.leading, 40).padding(.trailing, 14).padding(.top, 2).padding(.bottom, 12)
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
        .font(.ui(size: 12.5)).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
    }
    private var button: some View {
        Button("Look in My \(Outside.text(cloud, max: 20)) Account", action: look).buttonStyle(LinkButton())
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
                HStack(spacing: 7) { ProgressView().controlSize(.small); Text("Asking Claude\u{2026}").foregroundStyle(Theme.soft) }
            case .failed(let why):
                Text(Outside.text(why, lines: true, max: 400)).foregroundStyle(Theme.warn)
            case .said(let a):
                if let c = a.cloud, !looked { Text((c.ok ? "\u{2713} " : "") + Outside.text(c.text, max: 300)).foregroundStyle(Theme.ink) }
                Text(Outside.text(a.answer, lines: true, max: 1600)).foregroundStyle(Theme.ink).textSelection(.enabled)
                HStack(spacing: 10) {
                    Text("Claude\u{2019}s opinion, which can be wrong").foregroundStyle(Theme.faint)
                    Button(shows ? "Hide What It Got" : "Show What It Got") { shows.toggle() }.buttonStyle(LinkButton())
                }
                if shows {
                    ScrollView { Text(Outside.text(a.sent, lines: true, max: 20000)).font(.ui(size: 11, design: .monospaced)).foregroundStyle(Theme.soft).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading) }
                        .frame(maxHeight: 180)
                }
            }
        }
        .font(.ui(size: 12.5)).fixedSize(horizontal: false, vertical: true)
        .padding(10).frame(maxWidth: 620, alignment: .leading)
        .background(Theme.field, in: Theme.shape).overlay(Theme.shape.strokeBorder(Theme.edge, lineWidth: 1))
    }
}
