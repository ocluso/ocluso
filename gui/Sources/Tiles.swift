import SwiftUI

/// A number worth seeing at a glance: a small label, the number, a line about it. Click to see what it counts.
struct StatTile: View {
    let label: String
    let value: String
    var sub = ""
    var tint: Color? = nil
    var help = ""
    var action: (() -> Void)? = nil
    @State private var over = false

    var body: some View {
        Button { action?() } label: {
            VStack(alignment: .leading, spacing: 3) {
                Text(label).font(.ui(size: 12)).foregroundStyle(Theme.soft).lineLimit(1)
                Text(value).font(.ui(size: 22, weight: .semibold)).monospacedDigit().foregroundStyle(tint ?? Theme.ink).lineLimit(1).minimumScaleFactor(0.7)
                Text(sub.isEmpty ? " " : sub).font(.ui(size: 12)).foregroundStyle(Theme.soft).lineLimit(1).truncationMode(.tail)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 14).padding(.vertical, 11)
            .background(over && action != nil ? Theme.hover : Theme.raised, in: Theme.shape)
            .overlay(Theme.shape.strokeBorder(Theme.line))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain).disabled(action == nil)
        .onHover { over = $0 }
        .help(help)
        .accessibilityElement(children: .combine)
    }
}

/// Four tiles in a row, or two by two when it is narrow.
struct StatRow<Content: View>: View {
    let width: CGFloat
    @ViewBuilder var content: Content
    var body: some View {
        let n = width > S(620) ? 4 : 2
        LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 10), count: n), spacing: 10) { content }
    }
}

/// Needs you: keys, uses and blocks in the last day, and hosts that commands with a key connected to for the first time.
struct HomeTiles: View {
    let width: CGFloat
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var alerts = AlertWatch.shared
    @ObservedObject private var nav = Nav.shared

    var body: some View {
        let keys = store.tokens
        let soon = keys.filter { $0.ends.map { $0.timeIntervalSinceNow < 14 * 86400 } ?? false }.sorted { $0.ends! < $1.ends! }
        let uses = store.activity.filter { $0.event == "access" }
        let blocked = store.activity.filter { $0.event == "denied" }
        let hosts = alerts.items.filter { $0.kind == "host" }
        let recording = keys.contains { $0.record_hosts == true }
        StatRow(width: width) {
            StatTile(label: "Keys", value: "\(keys.count)", sub: soon.first.map { "\($0.name) ends \(Fmt.ago($0.ends))" } ?? "none run out soon",
                     tint: nil, help: "Every key Ocluso keeps") { nav.go(.vault) }
            StatTile(label: "Uses today", value: uses.count.formatted(.number), sub: Self.most(uses).map { "most by \($0)" } ?? "none in the last 24 hours",
                     help: "Commands that got a key in the last 24 hours") { nav.kind = "all"; nav.pick(range: "24h"); nav.go(.activity) }
            StatTile(label: "Blocked today", value: "\(blocked.count)", sub: Self.most(blocked).map { "most by \($0)" } ?? "nothing was refused",
                     tint: blocked.isEmpty ? nil : Theme.warn, help: "Attempts Ocluso refused in the last 24 hours") { nav.pick(range: "24h"); nav.kind = "denied"; nav.go(.activity) }
            StatTile(label: "New hosts", value: recording || !hosts.isEmpty ? "\(hosts.count)" : "–",
                     sub: hosts.first.map { Outside.name($0.host ?? "", max: 40) } ?? (recording ? "none" : "off for every key"),
                     tint: hosts.isEmpty ? nil : Theme.warn,
                     help: recording ? "Hosts a command connected to for the first time while it had a key, not answered yet" : "Turn on “Note which hosts it reaches” on a key's page to hear when a command that has it connects to a new host") {
                if let a = hosts.first { alerts.review(a.id) } else { nav.go(.vault) }
            }
        }
    }

    /// Who did most of it: "Claude Code", "you".
    static func most(_ es: [AuditEntry]) -> String? {
        let counts = Dictionary(grouping: es, by: \.actor).mapValues(\.count)
        guard let top = counts.max(by: { $0.value < $1.value })?.key else { return nil }
        return top == "human" ? "you" : Agents.label(top)
    }
}

/// One key's numbers: every use, the folders, where it went, and what was blocked today.
struct KeyTiles: View {
    let token: Token
    let width: CGFloat
    let blockedToday: Int
    @EnvironmentObject var store: TokenStore

    var body: some View {
        let e = store.places?.tokens.first { $0.name == token.name }
        let places = store.folders(of: token.name)
        let uses = e?.uses ?? places.reduce(0) { $0 + ($1.uses ?? 0) }
        let folders = e?.folders ?? places.filter { !$0.isUnknown }.count
        let hosts = e?.sent_to ?? []
        let last = store.lastUse(of: token.name)
        StatRow(width: width) {
            StatTile(label: "Uses", value: uses.formatted(.number), sub: last.map { "last \(Fmt.ago($0.when))" } ?? "never used",
                     help: store.places?.since.map { "Since \(Fmt.long($0)), as far as the log goes back" } ?? "")
            StatTile(label: "Folders", value: "\(folders)", sub: places.first.map { Folder.name($0.folder) } ?? "none yet")
            StatTile(label: "Hosts", value: token.record_hosts == true || !hosts.isEmpty ? "\(hosts.count)" : "–",
                     sub: hosts.first.map { Outside.name($0.host, max: 40) } ?? (token.record_hosts == true ? "none yet" : "not noted"),
                     help: "Turn on “Note which hosts it reaches” to see what commands with this key connect to")
            StatTile(label: "Blocked today", value: "\(blockedToday)", sub: blockedToday == 0 ? "nothing was refused" : "see below",
                     tint: blockedToday > 0 ? Theme.warn : nil)
        }
    }
}
