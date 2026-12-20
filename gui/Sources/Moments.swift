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

    func look(_ store: TokenStore) {
        guard Notifier.available, UserDefaults.standard.object(forKey: "alerts") as? Bool ?? true else { return }
        let now = Date()
        let since = max(started.addingTimeInterval(-900), now.addingTimeInterval(-3600))
        let recent = store.activity.filter { $0.time >= since }
        usual(recent, now: now)
        rules(recent)
    }

    /// One per conversation: each key it uses far above usual this hour.
    private func usual(_ recent: [AuditEntry], now: Date) {
        for l in Lanes.conversations(recent, span: .hour, now: now) where l.actor != "human" {
            let hot = l.reach.compactMap { k, r in Usual.shared.farAbove(k, uses: r.uses, at: now).map { (key: k, uses: r.uses, times: $0) } }
                .sorted { $0.times > $1.times }
            guard let top = hot.first else { continue }
            let who = Self.who(l)
            let title = "\(top.key): \(Int(top.times.rounded()))× more than usual" + (hot.count > 1 ? ", and \(hot.dropFirst().map { "\($0.key) \(Int($0.times.rounded()))×" }.joined(separator: ", "))" : "")
            let usual = Int((Usual.shared.usual(top.key, at: now) ?? 0).rounded())
            let body = "\(who) used it \(top.uses) times in the last hour\(l.folder.isEmpty ? "" : ", in \(l.folder)"). Usual for this hour: \(usual)."
            post(id: "usual-\(l.id)", title: title, body: body, lane: l, pauseAction: true)
        }
    }

    /// One per conversation and rule: what the rule did, the latest first, with how many times.
    private func rules(_ recent: [AuditEntry]) {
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
            let what = last.command.map { ConversationPage.short($0, max: 50) } ?? "a command"
            let title = (blocked ? "Blocked: " : "Noted: ") + "\(who) ran \(what)" + (list.count > 1 ? " (\(list.count) times)" : "")
            let body = (paused ? "Its keys are paused. " : "") + "Your rule: \(Self.rule(last))."
            post(id: "rule-\(key.hashValue)", title: title, body: body, lane: lane, pauseAction: !paused, resumeAction: paused, session: last.session)
        }
    }

    /// The rule's own words: what's in brackets ("more than 5 repos in 10 minutes"), else the message.
    static func rule(_ e: AuditEntry) -> String {
        let r = e.result ?? ""
        if let open = r.lastIndex(of: "("), let close = r.lastIndex(of: ")"), open < close { return String(r[r.index(after: open)..<close]) }
        let text = r.replacingOccurrences(of: "rules: ", with: "").replacingOccurrences(of: "notify: ", with: "").replacingOccurrences(of: "project: ", with: "")
        return String(text.prefix { $0 != "." }).trimmingCharacters(in: .whitespaces)
    }

    private static func who(_ l: LaneData) -> String {
        if let s = l.session, let n = SessionNames.shared.name(s) { return "\(Agents.label(l.actor)) · \(Outside.name(n, max: 40))" }
        return l.title
    }

    private func post(id: String, title: String, body: String, lane: LaneData?, pauseAction: Bool = false, resumeAction: Bool = false, session: String? = nil) {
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
        c.userInfo = info
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: id, content: c, trigger: nil))
    }

    nonisolated static var categories: [UNNotificationCategory] {
        [UNNotificationCategory(identifier: "moment-pause", actions: [UNNotificationAction(identifier: "pause", title: "Pause Its Keys")], intentIdentifiers: []),
         UNNotificationCategory(identifier: "moment-resume", actions: [UNNotificationAction(identifier: "resume", title: "Resume Its Keys")], intentIdentifiers: [])]
    }

    /// A click: Pause or Resume does that; otherwise the conversation opens.
    nonisolated static func answer(_ info: [AnyHashable: Any], action: String) async -> Bool {
        guard let conv = info["conversation"] as? String else { return false }
        await MainActor.run {
            let pause = PauseState.shared
            if let s = info["session"] as? String, action == "pause" || action == "resume" {
                Task { await pause.refresh(force: true); if pause.sessions.contains(s) == (action == "resume") { await pause.toggle(s) } }
            } else {
                TokenStore.shared.show(.conversation(conv))
            }
        }
        return true
    }
}
