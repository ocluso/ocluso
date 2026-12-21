import SwiftUI
import UserNotifications

/// Two notifications from the canvas's Moments board, each one per conversation, with later ones joining it
/// (the same notification id replaces the earlier one):
/// - far above usual: a conversation uses a key far more than usual for this hour;
/// - a ready-made rule tripped: a rule refused, paused or noted something an agent did.
@MainActor final class Moments {
    static let shared = Moments()
    private var posted: [String: String] = [:] // notification id -> what it said, so the same is never posted twice
    private let started = Date()

    /// What would be told: id, title, body. Separate from posting, so it can be looked at without a notification.
    struct Note { var id: String; var title: String; var body: String; var lane: LaneData?; var pause = false; var resume = false; var session: String?; var rules = false }

    func look(_ store: TokenStore) {
        guard Notifier.available, UserDefaults.standard.object(forKey: "alerts") as? Bool ?? true else { return }
        for n in plan(store.activity, since: max(started.addingTimeInterval(-900), Date().addingTimeInterval(-3600))) { post(n) }
    }

    func plan(_ activity: [AuditEntry], since: Date, now: Date = Date()) -> [Note] {
        let recent = activity.filter { $0.time >= since }
        return usual(recent, now: now) + rules(recent)
    }

    /// One per conversation: each key it uses far above usual this hour.
    private func usual(_ recent: [AuditEntry], now: Date) -> [Note] {
        var out: [Note] = []
        for l in Lanes.conversations(recent, span: .hour, now: now) where l.actor != "human" {
            let hot = l.reach.compactMap { k, r in Usual.shared.farAbove(k, uses: r.uses, at: now).map { (key: k, uses: r.uses, times: $0) } }
                .sorted { $0.times > $1.times }
            guard let top = hot.first else { continue }
            let who = Self.who(l)
            let title = "\(top.key): \(Int(top.times.rounded()))× more than usual" + (hot.count > 1 ? ", and \(hot.dropFirst().map { "\($0.key) \(Int($0.times.rounded()))×" }.joined(separator: ", "))" : "")
            let usual = Int((Usual.shared.usual(top.key, at: now) ?? 0).rounded())
            let body = "\(who) used it \(top.uses) times in the last hour\(l.folder.isEmpty ? "" : ", in \(l.folder)"). Usual for this hour: \(usual)."
            out.append(Note(id: "usual-\(l.id)", title: title, body: body, lane: l, pause: true))
        }
        return out
    }

    /// One per conversation and rule: what the rule did, the latest first, with how many times.
    private func rules(_ recent: [AuditEntry]) -> [Note] {
        var out: [Note] = []
        let hits = recent.filter { e in
            (e.event == "denied" && ((e.result ?? "").hasPrefix("rules: ") || (e.result ?? "").hasPrefix("project: ")))
                || (e.event == "rules" && (e.result ?? "").hasPrefix("notify: "))
                || (e.event == "pause" && e.via == "rules")
        }
        let groups = Dictionary(grouping: hits) { e in Lanes.conversationID(e) + "|" + Self.rule(e) }
        for (key, list) in groups {
            let list = list.sorted { $0.time < $1.time }
            guard let last = list.last, let first = list.first else { continue }
            let lane = Lanes.conversations(list, span: .hour, now: Date()).first
            let who = Lanes.who(first)
            let blocked = list.contains { $0.event == "denied" }
            let paused = list.contains { $0.event == "pause" }
            let acts = list.filter { $0.event != "pause" }
            let what = (acts.last ?? last).command.map { ConversationPage.short($0, max: 50) } ?? "a command"
            let opens = (last.result ?? "").range(of: "It opens again").map { String((last.result ?? "")[$0.lowerBound...]) }
            if blocked, let opens {
                out.append(Note(id: "rule-\(Self.stable(key))", title: "\((last.tokens ?? ["A key"]).joined(separator: ", ")) is closed by your rule", body: opens.trimmingCharacters(in: .whitespaces), lane: lane, session: last.session, rules: true))
                continue
            }
            let title = (blocked ? "Blocked: " : "Noted: ") + "\(who) ran \(what)" + (acts.count > 1 ? " (\(acts.count) times)" : "")
            let body = (paused ? "Its keys are paused. " : "") + "Your rule: \(Self.rule(acts.last ?? last))."
            out.append(Note(id: "rule-\(Self.stable(key))", title: title, body: body, lane: lane, pause: !paused, resume: paused, session: last.session))
        }
        return out
    }

    /// The same id across launches (hashValue isn't).
    private static func stable(_ s: String) -> String { String(s.utf8.reduce(UInt64(5381)) { ($0 &<< 5) &+ $0 &+ UInt64($1) }, radix: 36) }

    /// The rule's own words: what's in brackets ("more than 5 repos in 10 minutes"), else the message.
    static func rule(_ e: AuditEntry) -> String {
        let r = e.result ?? ""
        if e.event == "pause", let by = r.range(of: " by ") { return String(r[by.upperBound...]) }
        if let open = r.lastIndex(of: "("), let close = r.lastIndex(of: ")"), open < close { return String(r[r.index(after: open)..<close]) }
        let text = r.replacingOccurrences(of: "rules: ", with: "").replacingOccurrences(of: "notify: ", with: "").replacingOccurrences(of: "project: ", with: "")
        return String(text.prefix { $0 != "." }).trimmingCharacters(in: .whitespaces)
    }

    private static func who(_ l: LaneData) -> String {
        if let s = l.session, let n = SessionNames.shared.name(s) { return "\(Agents.label(l.actor)) · \(Outside.name(n, max: 40))" }
        return l.title
    }

    private func post(_ n: Note) {
        let (id, title, body, lane, pauseAction, resumeAction, session) = (n.id, n.title, n.body, n.lane, n.pause, n.resume, n.session)
        let said = title + "\n" + body
        guard posted[id] != said else { return }
        posted[id] = said
        let c = UNMutableNotificationContent()
        c.title = title
        c.body = body
        c.threadIdentifier = id
        var info: [String: String] = [:]
        if let lane { info["conversation"] = lane.id }
        if let s = session ?? lane?.session { info["session"] = s; c.categoryIdentifier = resumeAction ? "moment-resume" : pauseAction ? "moment-pause" : "" }
        if n.rules { info["settings"] = "rules"; c.categoryIdentifier = "moment-rule" }
        c.userInfo = info
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: id, content: c, trigger: nil))
    }

    /// "Claude Code added a rule for you" (applied, Undo) or "Claude Code suggests a rule" (waiting, Review).
    func proposal(_ a: AlertsResponse.Item) async {
        guard Notifier.available, let id = a.proposal else { return }
        struct List: Decodable { struct P: Decodable { var id: String; var sentence: String; var state: String; var agent: String?; var less: Bool? }; var proposals: [P] }
        guard let p = (await CLI.run(["rules", "proposals", "--json"], timeout: 15).json(List.self))?.proposals.first(where: { $0.id == id }) else { return }
        let who = Agents.label(p.agent ?? "An agent")
        let c = UNMutableNotificationContent()
        c.title = p.state == "applied" ? "\(who) added a rule for you" : p.less == true ? "\(who) asks to loosen a rule" : "\(who) suggests a rule"
        c.body = p.sentence
        c.categoryIdentifier = p.state == "applied" ? "proposal-applied" : "proposal-waiting"
        c.userInfo = ["proposal": id]
        try? await UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: "proposal-\(id)", content: c, trigger: nil))
    }

    nonisolated static var categories: [UNNotificationCategory] {
        [UNNotificationCategory(identifier: "proposal-applied", actions: [UNNotificationAction(identifier: "undo", title: "Undo"), UNNotificationAction(identifier: "show", title: "Show in Rules", options: .foreground)], intentIdentifiers: []),
         UNNotificationCategory(identifier: "proposal-waiting", actions: [UNNotificationAction(identifier: "show", title: "Review", options: .foreground)], intentIdentifiers: []),
         UNNotificationCategory(identifier: "moment-rule", actions: [UNNotificationAction(identifier: "rule", title: "Change the Rule…", options: .foreground)], intentIdentifiers: []),
         UNNotificationCategory(identifier: "moment-pause", actions: [UNNotificationAction(identifier: "pause", title: "Pause Its Keys")], intentIdentifiers: []),
         UNNotificationCategory(identifier: "moment-resume", actions: [UNNotificationAction(identifier: "resume", title: "Resume Its Keys")], intentIdentifiers: [])]
    }

    /// A click: Pause or Resume does that; otherwise the conversation opens.
    nonisolated static func answer(_ info: [AnyHashable: Any], action: String) async -> Bool {
        if let id = info["proposal"] as? String {
            if action == "undo" { _ = await CLI.run(["rules", "undo", id]); return true }
            await MainActor.run { UserDefaults.standard.set("rules", forKey: "settingsTab"); TokenStore.shared.show(); NSApp.sendAction(Selector(("showSettingsWindow:")), to: nil, from: nil) }
            return true
        }
        if action == "rule" || info["settings"] as? String == "rules" && action != "pause" && action != "resume" {
            await MainActor.run { UserDefaults.standard.set("rules", forKey: "settingsTab"); TokenStore.shared.show(); NSApp.sendAction(Selector(("showSettingsWindow:")), to: nil, from: nil) }
            return true
        }
        guard let conv = info["conversation"] as? String else { return false }
        let session = info["session"] as? String
        await MainActor.run {
            let pause = PauseState.shared
            if let s = session, action == "pause" || action == "resume" {
                Task { await pause.refresh(force: true); if pause.sessions.contains(s) == (action == "resume") { await pause.toggle(s) } }
            } else {
                TokenStore.shared.show(.conversation(conv))
            }
        }
        return true
    }
}
