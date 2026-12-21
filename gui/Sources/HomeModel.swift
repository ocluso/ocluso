import SwiftUI

// What Home shows of the last hour (APP_DESIGN.md §6, Home): conversations grouped by project, what each
// reached, and which are far above their usual rate.

/// A bar picked: its row and minute.
struct PickedSlot: Equatable {
    let row: String
    let slot: Int
}

/// What is open on Home. Kept outside the page so Escape and the menu bar panel reach it.
@MainActor final class HomeState: ObservableObject {
    static let shared = HomeState()
    /// Every need is listed, not the first three.
    @Published var all = false
    /// The conversation opened in place.
    @Published var row: String?
    /// The key whose lines are lit.
    @Published var key: String?
    /// The bar whose minute is shown.
    @Published var minute: PickedSlot?
    /// "Go back in time" is open, and the minute it is at (0–59); nil is now.
    @Published var back = false
    @Published var at: Int?

    /// Lets go of a row or key that is no longer on the map, which would leave everything else grey.
    func keep(rows: Set<String>, keys: Set<String>) {
        if let r = row, !rows.contains(r) { row = nil }
        if let k = key, !keys.contains(k) { key = nil }
        if let m = minute, !rows.contains(m.row) { minute = nil }
    }

    /// Closes the innermost thing. False if nothing was open.
    func close() -> Bool {
        if minute != nil { minute = nil } else if back { back = false; at = nil } else if row != nil { row = nil } else if key != nil { key = nil } else { return false }
        return true
    }
}

/// A conversation that uses a key far above its usual rate.
struct HotTalk {
    let lane: String, session: String?, title: String
    let key: String, uses: Int, times: Double

    @MainActor private static var last: (revision: Int, at: Date, usual: Bool, list: [HotTalk])?

    /// Those of the last hour. Asked for often, so it is worked out again only when the log or the minute changed.
    @MainActor static func now(_ store: TokenStore, now: Date = Date()) -> [HotTalk] {
        if let l = last, l.revision == store.activityRevision, l.usual == Usual.shared.loaded, abs(now.timeIntervalSince(l.at)) < 60 { return l.list }
        let lanes = Lanes.conversations(store.activity, span: .hour, now: now).filter { $0.actor != "human" }
        let list = lanes.compactMap { of($0, now: now) }.sorted { $0.times > $1.times }
        last = (store.activityRevision, now, Usual.shared.loaded, list)
        return list
    }

    @MainActor static func of(_ l: LaneData, now: Date) -> HotTalk? {
        l.reach.compactMap { k, r in Usual.shared.farAbove(k, uses: r.uses, at: now).map { HotTalk(lane: l.id, session: l.session, title: SessionNames.shared.name(l.session) == nil && !l.folder.isEmpty ? "\(Agents.label(l.actor)) in \(Outside.text(Folder.name(l.folder), max: 60))" : HomeRow.title(l), key: k, uses: r.uses, times: $0) } }
            .max { $0.times < $1.times }
    }

    @MainActor var tip: Tip {
        let paused = session.map { PauseState.shared.sessions.contains($0) } ?? false
        let says = paused ? "is paused" : "used \(key) \(uses) times, \(Int(times.rounded()))× its usual"
        return Tip(id: "hot-\(lane)", symbol: "gauge.with.dots.needle.67percent", title: title, short: says, text: says,
                   button: session == nil ? "Show" : paused ? "Resume its keys" : "Pause its keys", hideable: false, line: (title, says)) {
            if let s = session { Task { await PauseState.shared.toggle(s) } } else { Nav.shared.open(.conversation(lane)) }
        }
    }
}

/// One conversation of the last hour, or your terminal in one folder.
struct HomeRow: Identifiable {
    var id: String { lane.id }
    var lane: LaneData
    var title: String
    var entries: [AuditEntry] // the last hour's, newest first
    var hot: HotTalk?
    var isYou: Bool { lane.actor == "human" }
    var last: Date { entries.first?.time ?? .distantPast }

    /// The conversation's own title, whole; without one, the folder it works in.
    @MainActor static func title(_ l: LaneData, in group: String? = nil) -> String {
        if let n = SessionNames.shared.name(l.session) { return Outside.text(n, max: 200) }
        if l.folder.isEmpty { return Agents.label(l.actor) }
        let f = Lanes.isScratch(l.folder) ? Agents.label(l.actor) : Outside.text(Folder.name(l.folder), max: 80)
        return f == group && l.actor != "human" ? Agents.label(l.actor) : f
    }

    /// What it reached in a stretch of time.
    func reach(from: Date, to: Date, hosts: Set<String>) -> [String: Reach] {
        var out: [String: Reach] = [:]
        for e in entries where e.time >= from && e.time < to {
            for k in e.tokens ?? [] {
                switch e.event {
                case "access": out[k, default: Reach()].uses += 1
                case "denied": out[k, default: Reach()].stopped += 1
                case "request": out[k, default: Reach()].asking += 1
                default: break
                }
                if Lanes.mark(e, hosts) == .newPlace { out[k, default: Reach()].newPlace += 1 }
            }
        }
        return out
    }
}

/// A project with its conversations. A worktree belongs to its main repository.
struct HomeGroup: Identifiable {
    enum Kind { case project, scratch, nowhere, you }
    let id: String
    let kind: Kind
    var rows: [HomeRow]
    var name: String {
        switch kind {
        case .you: return "You, in Terminal"
        case .nowhere: return "No folder"
        case .scratch: return Outside.shorten(Outside.text(id, max: 400), 44)
        case .project: return Outside.text(Folder.name(id), max: 60)
        }
    }
    var sub: String {
        if kind == .scratch { return "Not a project" }
        return kind != .you && rows.count > 1 ? "\(rows.count) conversations" : ""
    }

    /// The last hour's conversations by project: what is asking or unusual first, then the latest; you last.
    /// `asked` are the keys agents wait for now: a request that was answered isn't shown.
    @MainActor static func list(_ log: [AuditEntry], now: Date, hosts: Set<String>, roots: [String], asked: Set<String>) -> [HomeGroup] {
        let from = now.addingTimeInterval(-3600)
        let hour = log.filter { e in e.time >= from && e.time < now && Lanes.onLane(e) && (e.event != "request" || (e.tokens ?? []).contains(where: asked.contains)) }
        let entries = Dictionary(grouping: hour, by: Lanes.conversationID)
        var groups: [String: HomeGroup] = [:]
        for l in Lanes.conversations(hour, span: .hour, now: now, newHosts: hosts) {
            let mine = (entries[l.id] ?? []).sorted { $0.time > $1.time }
            let (id, kind) = l.actor == "human" ? ("you", Kind.you) : place(mine, roots: roots)
            var g = groups[id] ?? HomeGroup(id: id, kind: kind, rows: [])
            g.rows.append(HomeRow(lane: l, title: "", entries: mine, hot: l.actor == "human" ? nil : HotTalk.of(l, now: now)))
            groups[id] = g
        }
        func weight(_ r: HomeRow) -> Int { r.lane.marks.contains { $0.kind == .asking } ? 2 : r.hot != nil ? 1 : 0 }
        return groups.values.map { g in
            var g = g
            g.rows = g.rows.map { r in var r = r; r.title = HomeRow.title(r.lane, in: g.name); return r }
                .sorted { (weight($0), $0.last, $1.id) > (weight($1), $1.last, $0.id) }
            return g
        }
        .sorted { a, b in
            if (a.kind == .you) != (b.kind == .you) { return b.kind == .you }
            return (a.rows.map(weight).max() ?? 0, a.rows.map(\.last).max() ?? .distantPast, b.id) > (b.rows.map(weight).max() ?? 0, b.rows.map(\.last).max() ?? .distantPast, a.id)
        }
    }

    /// The project a conversation started in, if the log says; else the one its latest folder belongs to.
    private static func place(_ entries: [AuditEntry], roots: [String]) -> (String, Kind) {
        let started = entries.lazy.compactMap(\.project).first { !$0.isEmpty && $0 != "none" }
        guard let path = (started ?? entries.lazy.compactMap(\.cwd).first { !$0.isEmpty }).map(Folder.short) else { return ("nowhere", .nowhere) }
        let f = Lanes.folder(of: path, roots: roots)
        return f == Lanes.scratch ? (path, .scratch) : (f, .project)
    }
}

extension Lanes {
    /// "The same call every 25 seconds since 12:38." nil unless one command kept a steady pace for ten minutes or more.
    static func loop(_ entries: [AuditEntry]) -> String? {
        let uses = entries.filter { $0.event == "access" }
        guard let top = Dictionary(grouping: uses, by: MinutePopover.command).max(by: { ($0.value.count, $1.key) < ($1.value.count, $0.key) }),
              let l = MinutePopover.pace(top.value) else { return nil }
        let s = Int(l.seconds.rounded())
        return "The same call every \(s < 90 ? Fmt.count(max(s, 1), "second") : Fmt.count(Int((l.seconds / 60).rounded()), "minute")) since \(clock(l.since))."
    }

    /// "12:38"
    static func clock(_ d: Date) -> String {
        let f = DateFormatter()
        f.dateFormat = "HH:mm"
        return f.string(from: d)
    }
}
