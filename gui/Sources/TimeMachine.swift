import SwiftUI

// Home's Time Machine and minute popover (APP_DESIGN.md §5–6, build step 6).

extension Lanes {
    /// The entries of one lane in one slot, oldest first.
    static func entries(_ all: [AuditEntry], lane: String, slot: Int, span: LaneSpan, now: Date) -> [AuditEntry] {
        let from = time(of: slot, span: span, now: now), to = from.addingTimeInterval(span.slotLength)
        return all.filter { $0.time >= from && $0.time < to && onLane($0) && conversationID($0) == lane }.sorted { $0.time < $1.time }
    }
}

/// What the Time Machine shows: the minute picked and the nine before it.
struct TimeWindow {
    static let minutes = 10
    let at: Int // the slot picked, 0–59
    var slots: ClosedRange<Int> { max(0, at - Self.minutes + 1)...at }

    func range(now: Date) -> (Date, Date) {
        (Lanes.time(of: slots.lowerBound, span: .hour, now: now), Lanes.time(of: at, span: .hour, now: now).addingTimeInterval(60))
    }

    /// "12:31–12:40: 14 uses · OpenAI refused … · GITHUB_TOKEN went to uploads.github.com, a new place".
    func sentence(_ entries: [AuditEntry], lanes: [LaneData], now: Date, newHosts: Set<String>) -> String {
        let (from, to) = range(now: now)
        let f = DateFormatter()
        f.dateFormat = "HH:mm"
        let here = entries.filter { $0.time >= from && $0.time < to && Lanes.onLane($0) }
        let uses = here.filter { $0.event == "access" }.count
        let names = Dictionary(uniqueKeysWithValues: lanes.map { ($0.id, $0.title) })
        var said: [String] = []
        for e in here.reversed() {
            let who = names[Lanes.conversationID(e)] ?? Lanes.who(e)
            let key = (e.tokens ?? []).first ?? "a key"
            switch e.event {
            case "denied": said.append("\(who) was stopped: \(e.command.map { Outside.name($0, max: 40) } ?? key)")
            case "access" where (e.hosts ?? []).contains(where: newHosts.contains): said.append("\(key) went to \((e.hosts ?? []).first { newHosts.contains($0) } ?? "a new place"), a new place")
            default: break
            }
        }
        var seen = Set<String>()
        said = said.filter { seen.insert($0).inserted }
        let head = "\(f.string(from: from))–\(f.string(from: to.addingTimeInterval(-60))): \(Fmt.count(uses, "use"))"
        return ([head] + said.prefix(3)).joined(separator: " · ")
    }
}

/// Blue fill, white text: "Back to now".
struct BlueButton: ButtonStyle {
    func makeBody(configuration c: Configuration) -> some View {
        c.label.font(.ui(size: 11.5, weight: .semibold)).foregroundStyle(.white)
            .padding(.horizontal, 10).frame(height: S(24))
            .background(Palette.blue.opacity(c.isPressed ? 0.8 : 1), in: RoundedRectangle(cornerRadius: 6, style: .continuous))
    }
}

// MARK: - Minute popover

/// What ran in one bar: calls grouped by command, and a note when the same call keeps repeating.
struct MinutePopover: View {
    let title: String
    let entries: [AuditEntry] // this minute's
    let hour: [AuditEntry] // the lane's last hour, to tell a loop
    var openKey: ((String) -> Void)?
    var session: String? // an agent conversation's, for Pause

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text(title).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).padding(.bottom, 8)
            ForEach(groups, id: \.command) { g in
                HStack(alignment: .firstTextBaseline, spacing: 10) {
                    Text("\(g.count)×").font(.ui(size: 11.5, weight: .semibold)).monospacedDigit().foregroundStyle(Palette.soft).frame(width: 30, alignment: .leading)
                    Text(g.command).font(.mono(size: 11.5)).foregroundStyle(g.stopped ? Palette.red : Palette.ink).lineLimit(1).truncationMode(.middle)
                }
                .padding(.vertical, 5)
                Divider()
            }
            if let loop = Self.loop(groups.first?.command, in: hour) {
                Text(loop).font(.ui(size: 11.5)).foregroundStyle(Palette.amber).fixedSize(horizontal: false, vertical: true).padding(.top, 10)
            }
            HStack {
                if let k = keys.first, let openKey {
                    Button("Open \(k) →") { openKey(k) }.buttonStyle(.plain).font(.ui(size: 11.5, weight: .medium)).foregroundStyle(Palette.mint)
                }
                Spacer()
                if let s = session { PauseButton(session: s, compact: true) }
            }
            .padding(.top, 10)
        }
        .padding(16)
        .frame(width: 360, alignment: .leading)
    }

    private var keys: [String] { Array(Set(entries.flatMap { $0.tokens ?? [] })).sorted() }

    private struct Group { let command: String; let count: Int; let stopped: Bool }
    private var groups: [Group] {
        var count: [String: (Int, Bool)] = [:]
        for e in entries {
            let c = Self.command(e)
            let prev = count[c] ?? (0, false)
            count[c] = (prev.0 + 1, prev.1 || e.event == "denied")
        }
        return count.map { Group(command: $0.key, count: $0.value.0, stopped: $0.value.1) }.sorted { ($0.count, $1.command) > ($1.count, $0.command) }
    }

    static func command(_ e: AuditEntry) -> String {
        let c = e.command.map { Outside.text($0, max: 80) } ?? ""
        return c.isEmpty ? ((e.tokens ?? []).first ?? e.event) : c
    }

    /// How often a call repeats, and since when; nil unless it kept a steady pace for 10 minutes or more.
    static func pace(_ uses: [AuditEntry]) -> (seconds: TimeInterval, since: Date)? {
        let times = uses.map(\.time).sorted()
        guard times.count >= 10, let first = times.first, let last = times.last, last.timeIntervalSince(first) >= 600 else { return nil }
        let gaps = zip(times.dropFirst(), times).map { $0.timeIntervalSince($1) }.sorted()
        let median = gaps[gaps.count / 2]
        let steady = gaps.filter { abs($0 - median) <= max(median * 0.5, 5) }.count >= gaps.count * 3 / 4
        return steady && median > 0 ? (median, first) : nil
    }

    /// "The same call every ~25 s since 12:38, in ~/Projects/api. Looks like a script waiting in a loop."
    /// Said when one command ran at a steady pace for 10 minutes or more.
    static func loop(_ command: String?, in hour: [AuditEntry]) -> String? {
        guard let command, let l = pace(hour.filter { $0.event == "access" && Self.command($0) == command }) else { return nil }
        let median = l.seconds, first = l.since
        let f = DateFormatter()
        f.dateFormat = "HH:mm"
        let pace = median < 90 ? "~\(Int(median.rounded())) s" : "~\(Int((median / 60).rounded())) min"
        let folder = hour.first { Self.command($0) == command }?.cwd.map(Folder.short).map { ", in \($0)" } ?? ""
        return "The same call every \(pace) since \(f.string(from: first))\(folder). Looks like a script waiting in a loop."
    }
}
