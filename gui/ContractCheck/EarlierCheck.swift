import Foundation

/// The log's "earlier" (a use nobody was asked about, on a yes from before), as `ocluso log --json` gives it:
/// what History's filter keeps and what Home's one line counts.
@MainActor func checkEarlier() {
    func check(_ ok: Bool, _ what: String) { guard ok else { print("EARLIER FAILED: \(what)"); exit(1) } }
    func entries(_ l: [[String: Any]]) -> [AuditEntry] {
        AuditEntry.joined(try! Fmt.decoder().decode(LogResponse.self, from: JSONSerialization.data(withJSONObject: ["entries": l])).entries)
    }
    func use(_ id: String, at: String, _ more: [String: Any] = [:]) -> [String: Any] {
        ["time": at, "id": id, "event": "access", "actor": "claude-code", "via": "shim", "tokens": ["AWS_PROD"], "command": "tofu plan"].merging(more) { $1 }
    }
    let log = entries([
        use("a1", at: "2026-12-24T14:00:00Z"), // asked about: no "earlier"
        use("a2", at: "2026-12-24T14:02:00Z", ["earlier": "yes for ~/infra, open until 15:04"]),
        use("a3", at: "2026-12-24T14:31:00Z"),
        ["time": "2026-12-24T14:31:09Z", "id": "a3", "event": "end", "actor": "claude-code", "via": "shim", "tokens": ["AWS_PROD"], "command": "tofu plan", "result": "exit 0",
         "hosts": ["sts.eu-west-2.amazonaws.com"], "earlier": "yes for AWS's own services, which covers the new host sts.eu-west-2.amazonaws.com"],
        ["time": "2026-12-24T14:40:00Z", "event": "denied", "actor": "claude-code", "via": "hook", "command": "cat .env", "result": "guard: read-env", "earlier": "never on a refusal"],
    ])
    let yes = log.filter(HistoryPage.onEarlierYes)
    check(yes.count == 2 && Set(yes.compactMap(\.entryID)) == ["a2", "a3"], "which uses were on an earlier yes: \(yes.map { $0.entryID ?? $0.event })")
    check(log.first { $0.entryID == "a3" }?.earlier?.hasPrefix("yes for AWS") == true, "a new host's yes is on its use")
    check(HistoryPage.earlierWords(yes.first { $0.entryID == "a2" }!) == "Your yes for ~/infra, open until 15:04", "the words: \(yes.map(HistoryPage.earlierWords))")
    check(HistoryPage.earlierWords(log.first { $0.entryID == "a1" }!).isEmpty, "words for a use that was asked about")

    // Home's line: everything since you last looked, and since when.
    let all = EarlierLine.unseen(log, since: .distantPast)
    let at = ISO8601DateFormatter().date(from: "2026-12-24T14:02:00Z")!, now = ISO8601DateFormatter().date(from: "2026-12-24T15:00:00Z")!
    check(all.count == 2, "unseen, never looked: \(all.count)")
    check(EarlierLine.says(all, now: now) == "2 uses went through on an earlier yes since \(Lanes.clock(at))", "the line: \(EarlierLine.says(all, now: now))")
    let later = EarlierLine.unseen(log, since: at.addingTimeInterval(60))
    check(later.count == 1 && EarlierLine.says(later, now: now).hasPrefix("1 use went through"), "after a look: \(EarlierLine.says(later, now: now))")
    check(EarlierLine.unseen(log, since: now).isEmpty && EarlierLine.says([], now: now).isEmpty, "nothing new, yet a line")
    check(EarlierLine.says(all, now: now.addingTimeInterval(20 * 3600)).contains("since yesterday, "), "the day before: \(EarlierLine.says(all, now: now.addingTimeInterval(20 * 3600)))")
    print("earlier yes: ok")
}
