import SwiftUI

/// Mirrors `ocluso alerts --json`.
struct AlertsResponse: Codable {
    struct Item: Codable, Hashable, Identifiable {
        var id: String
        var kind: String // new | refused | host (a key went somewhere it never went)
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
        var folder: String?
        var count: Int

        var isAgent: Bool { !["", "human"].contains(who ?? "") }
        var name: String {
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
            case "host": return "\(keys) went somewhere new"
            default: return "\(name) used \(keys) for the first time"
            }
        }
        /// For kind host: who sent it where.
        var sentBy: String {
            let program = Outside.name(from ?? "", max: 40)
            let by = isAgent ? "\(name)\u{2019}s \(program.isEmpty ? "command" : program)" : (program.isEmpty ? "A command" : program)
            return "\(by) sent it to \(Outside.name(host ?? "", max: 80))."
        }
        var text: String {
            if kind == "host" { return sentBy + (place.map { " \($0.says)." } ?? "") + (folder.map { " In \(Outside.name($0, max: 60))." } ?? "") }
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
                ? Tip(id: "alert-\(a.id)", symbol: "arrow.up.forward", title: "\(a.keys) went to \(Outside.name(a.host ?? "", max: 50))", short: "somewhere new",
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
        var l = [Line("", a.kind == "host" ? a.sentBy : (a.serious ? a.text : "Was that you?"))]
        if a.kind == "host" {
            l.append(Line("Address", Outside.text(a.host ?? "", max: 200), mono: true))
            if let p = a.place { l.append(Line("", (p.ok ? "\u{2713} " : "") + p.says, odd: p.odd)) }
        }
        if let c = a.cluster { // the command would only say the address again
            if let n = c.name { l.append(Line("Cluster", "\(n), from your kubeconfig")) }
            l.append(Line(c.name == nil ? "Cluster" : "", c.check, odd: c.unchecked == true))
            l.append(Line("Address", c.address, mono: true))
        } else if let c = a.command, !c.isEmpty { l.append(Line("Command", Outside.text(c, max: 200), mono: true)) }
        if let f = a.folder, !f.isEmpty { l.append(Line("Folder", Outside.name(f, max: 100))) }
        if let c = a.chain, !c.isEmpty { l.append(Line("Started by", c.map { Outside.name($0, max: 40) }.joined(separator: " \u{2190} "))) }
        l.append(Line("When", a.at.formatted(date: .abbreviated, time: .shortened)))
        return l
    }
}

/// An alert opened in its row: what happened, then That's Fine or Not Me.
struct AlertDetail: View {
    let item: AlertsResponse.Item
    @ObservedObject private var watch = AlertWatch.shared

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 4) {
                ForEach(Array(AlertWatch.lines(item).enumerated()), id: \.offset) { _, l in
                    GridRow {
                        Text(l.label).font(.ui(size: 12)).foregroundStyle(Theme.faint)
                        Text(l.text).font(.ui(size: l.mono ? 12 : 12.5, design: l.mono ? .monospaced : .default)).foregroundStyle(l.odd ? Theme.warn : l.label.isEmpty ? Theme.ink : Theme.soft)
                            .textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
            HStack(spacing: 8) {
                Button("That's Fine") { Task { await watch.ok([item.id]); watch.opened = nil } }.buttonStyle(MainButton(strong: false))
                    .help("It was you or something you expect: don't mention it again")
                Button("Not Me: Revoke Keys\u{2026}") { watch.opened = nil; Nav.shared.go(.breakIn) }.buttonStyle(MainButton(strong: false)).foregroundStyle(Theme.bad)
                    .help("Revoke the keys it could have used, and replace them")
                Spacer(minLength: 8)
                Button("Decide Later") { watch.opened = nil }.buttonStyle(LinkButton()).keyboardShortcut(.cancelAction)
            }
        }
        .padding(.leading, 40).padding(.trailing, 14).padding(.top, 2).padding(.bottom, 12)
    }
}