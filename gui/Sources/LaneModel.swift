import SwiftUI

// What the A + C screens compute from the activity log (APP_DESIGN.md §7): lanes per key and per folder,
// and each key's usual rate.

extension Lanes {
    /// One lane per key over the span, flowing into who used it (an agent, or you in a terminal).
    /// `UseSlot.byKey` and `reach` are keyed by who.
    static func keys(_ entries: [AuditEntry], span: LaneSpan, now: Date, newHosts: Set<String> = []) -> [String: LaneData] {
        let start = now.addingTimeInterval(-span.length)
        var lanes: [String: LaneData] = [:]
        for e in entries where e.time >= start && e.time < now {
            guard Self.onLane(e) else { continue }
            let kind = Self.mark(e, newHosts)
            let slot = min(span.slots - 1, max(0, Int(e.time.timeIntervalSince(start) / span.slotLength)))
            let who = Self.who(e)
            for k in e.tokens ?? [] {
                var lane = lanes[k] ?? LaneData(id: k, title: k, folder: "", actor: "key", span: span,
                                                slots: Array(repeating: UseSlot(), count: span.slots), marks: [], reach: [:])
                lane.add(e, kind: kind, slot: slot, to: who)
                lanes[k] = lane
            }
        }
        return lanes
    }

    /// One lane per folder over the span, flowing into the keys it used. Work in a folder under a known
    /// project counts for the project; temporary folders are one lane, "Scratch folders".
    static func folders(_ entries: [AuditEntry], span: LaneSpan, now: Date, roots: [String], newHosts: Set<String> = []) -> [String: LaneData] {
        let start = now.addingTimeInterval(-span.length)
        var lanes: [String: LaneData] = [:]
        for e in entries where e.time >= start && e.time < now {
            guard Self.onLane(e), let cwd = e.cwd, !cwd.isEmpty else { continue }
            let kind = Self.mark(e, newHosts)
            let folder = Self.folder(of: Folder.short(cwd), roots: roots)
            let slot = min(span.slots - 1, max(0, Int(e.time.timeIntervalSince(start) / span.slotLength)))
            var lane = lanes[folder] ?? LaneData(id: folder, title: folder == scratch ? "Scratch folders" : folder, folder: folder, actor: "folder", span: span,
                                                 slots: Array(repeating: UseSlot(), count: span.slots), marks: [], reach: [:])
            for k in e.tokens ?? [] { lane.add(e, kind: kind, slot: slot, to: k) }
            lanes[folder] = lane
        }
        return lanes
    }

    /// The id of the lane every temporary folder goes to.
    static let scratch = "scratch:"

    /// The project a folder belongs to, or the folder itself.
    static func folder(of f: String, roots: [String]) -> String {
        // A worktree counts as its repository, also where agents keep theirs (~/.codex/worktrees, REPO/.claude/worktrees).
        if let m = ActivityTask.moved.first(where: { f == $0.key || f.hasPrefix($0.key + "/") }) { return m.value }
        if let r = f.range(of: #"/\.(claude|codex)/worktrees/"#, options: .regularExpression), f[..<r.lowerBound] != "~", !isScratch(String(f[..<r.lowerBound])) { return folder(of: String(f[..<r.lowerBound]), roots: roots) }
        if isScratch(f) { return scratch }
        return roots.filter { f == $0 || f.hasPrefix($0 + "/") }.max { $0.count < $1.count } ?? f
    }

    /// /tmp, the system's temporary folders, and agents' own scratch space.
    static func isScratch(_ f: String) -> Bool {
        ["/tmp", "/private/tmp", "/var/folders", "/private/var/folders"].contains { f == $0 || f.hasPrefix($0 + "/") }
            || f.contains("/.codex/") || f.contains("/.claude/") || f.contains("/.gemini/tmp")
    }

    /// "Claude Code", "Codex", "You · Terminal".
    static func who(_ e: AuditEntry) -> String {
        e.actor == "human" ? "You · Terminal" : Agents.label(e.client?.lowercased() ?? e.actor)
    }

    /// Uses, stops and asks are drawn on a lane; changes and checks are not.
    static func onLane(_ e: AuditEntry) -> Bool { ["access", "denied", "request", "decoy"].contains(e.event) && !e.peopleOnly }

    /// The mark an entry puts above the bars, if any. A use that went somewhere new is also a use.
    static func mark(_ e: AuditEntry, _ newHosts: Set<String>) -> MarkKind? {
        switch e.event {
        case "access": return (e.hosts ?? []).contains(where: newHosts.contains) || newHosts.contains(e.entryID ?? "\u{0}") ? .newPlace : nil
        case "denied": return .stopped
        case "request": return .asking
        case "decoy": return e.result?.hasPrefix("test") == true ? nil : Decoys.quiet(e) ? .decoyQuiet : .decoy
        default: return nil
        }
    }
}

extension LaneData {
    /// Counts one entry: a use goes into its slot; a mark goes above it. `to` is what the lane's line reaches.
    mutating func add(_ e: AuditEntry, kind: MarkKind?, slot: Int, to target: String) {
        if e.event == "access" {
            slots[slot].uses += 1
            slots[slot].byKey[target, default: 0] += 1
            reach[target, default: Reach()].uses += 1
        }
        guard let kind else { return }
        if !target.isEmpty { switch kind {
        case .stopped: reach[target, default: Reach()].stopped += 1
        case .asking: reach[target, default: Reach()].asking += 1
        case .newPlace: reach[target, default: Reach()].newPlace += 1
        case .decoy, .decoyQuiet: break // a decoy is no key: no line
        } }
        if !marks.contains(where: { $0.id == e.id }) {
            let key = (e.tokens ?? []).first ?? "a key"
            let text: String
            switch kind {
            case .stopped: text = "Stopped: " + (e.command.map { Outside.name($0, max: 60) } ?? key)
            case .newPlace: text = "\(key) → \((e.hosts ?? []).first ?? "a new place") (new)"
            case .asking: text = "Asked for \(key)"
            case .decoy, .decoyQuiet: text = Decoys.says(e)
            }
            marks.append(LaneMark(id: e.id, slot: slot, kind: kind, key: target, text: text))
        }
    }

    var lastUse: Int? { slots.lastIndex { $0.uses > 0 } }
}

// MARK: - Usual rate

/// How often each key is usually used: its median uses in the same hour of the day over the last
/// 14 days (APP_DESIGN.md question 5); and when each key was last used in the last 30 days.
/// Read from the log in the background, once an hour.
@MainActor final class Usual: ObservableObject {
    static let shared = Usual()
    /// Key -> hour of the day (0–23) -> median uses.
    @Published private(set) var medians: [String: [Double]] = [:]
    /// Key -> its last use in the last 30 days. A key that isn't here wasn't used in that time.
    @Published private(set) var lastUse: [String: Date] = [:]
    @Published private(set) var loaded = false
    private var read: Date?

    /// Far above usual: more than 20 in an hour, and more than 3 times the usual.
    static let least = 20, times = 3.0

    func refresh() async {
        if let r = read, Date().timeIntervalSince(r) < 3600 { return }
        read = Date()
        guard let log = await TokenStore.shared.log(["--since", "30d", "-n", "0"]) else { read = nil; return }
        let (m, last) = await Task.detached { (Self.medians(log, now: Date()), Self.lastUses(log)) }.value
        medians = m
        lastUse = last
        loaded = true
    }

    nonisolated static func lastUses(_ log: [AuditEntry]) -> [String: Date] {
        var out: [String: Date] = [:]
        for e in log where e.event == "access" { for k in e.tokens ?? [] where (out[k] ?? .distantPast) < e.time { out[k] = e.time } }
        return out
    }

    nonisolated static func medians(_ log: [AuditEntry], now: Date) -> [String: [Double]] {
        let cal = Calendar.current
        let today = cal.startOfDay(for: now)
        let from = cal.date(byAdding: .day, value: -14, to: today)!
        // key -> day -> hour -> uses, for whole days before today
        var counts: [String: [Date: [Int]]] = [:]
        for e in log where e.event == "access" && e.time < today && e.time >= from {
            let day = cal.startOfDay(for: e.time), h = cal.component(.hour, from: e.time)
            for k in e.tokens ?? [] {
                var days = counts[k] ?? [:]
                var hours = days[day] ?? Array(repeating: 0, count: 24)
                hours[h] += 1
                days[day] = hours
                counts[k] = days
            }
        }
        var out: [String: [Double]] = [:]
        for (k, days) in counts {
            out[k] = (0..<24).map { h in
                // Days the key wasn't used count as 0, up to 14.
                var v = days.values.map { Double($0[h]) }
                v += Array(repeating: 0, count: max(0, 14 - v.count))
                v.sort()
                return v.count % 2 == 1 ? v[v.count / 2] : (v[v.count / 2 - 1] + v[v.count / 2]) / 2
            }
        }
        return out
    }

    /// "~4", or "under 1" for a key hardly used at this hour.
    static func said(_ n: Double) -> String { n < 0.5 ? "under 1" : "~\(Int(n.rounded()))" }
    /// The usual uses of `key` in the hour of `date`; nil until the log is read.
    func usual(_ key: String, at date: Date) -> Double? {
        guard loaded else { return nil }
        return medians[key]?[Calendar.current.component(.hour, from: date)] ?? 0
    }

    /// How many times its usual rate, when `uses` in the last hour is far above it.
    func farAbove(_ key: String, uses: Int, at date: Date) -> Double? {
        guard uses > Self.least, let u = usual(key, at: date) else { return nil }
        let ratio = Double(uses) / max(u, 1)
        return ratio > Self.times ? ratio : nil
    }
}
