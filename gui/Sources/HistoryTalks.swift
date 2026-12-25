import SwiftUI

// History, words first (decided 21 Dec 2026): one line per conversation. The one you open lists its commands,
// and a stopped command says why it was stopped and what came of it.

/// One conversation's lines on one day; all of your terminal's; or Ocluso's own commands.
struct HistoryTalk: Identifiable {
    enum Kind { case agent, you, own }
    let id: String
    let kind: Kind
    var who: String
    /// Newest first.
    var entries: [AuditEntry]
    /// The conversation's own page, for an agent's.
    var lane: String?

    /// The commands that used a key, or were stopped or refused one.
    var commands: [AuditEntry] { entries.filter { $0.event == "access" || $0.event == "denied" } }

    /// The day's lines by conversation, the latest first, Ocluso's own last.
    @MainActor static func list(_ rows: [AuditEntry], day: String, hosts: Set<String>) -> [HistoryTalk] {
        var order: [String] = [], by: [String: HistoryTalk] = [:]
        for e in rows {
            let own = e.actor == "human" && (e.parent?.hasPrefix("Ocluso[") == true || HistoryPage.kind(e, newHosts: hosts) == .change)
            let lane = Lanes.conversationID(e)
            let key = own ? "own" : e.actor == "human" ? "you" : lane
            if by[key] == nil {
                order.append(key)
                by[key] = HistoryTalk(id: day + "|" + key, kind: own ? .own : e.actor == "human" ? .you : .agent,
                                      who: own ? "Ocluso itself" : HistoryPage.who(e), entries: [], lane: own || e.actor == "human" ? nil : lane)
            }
            by[key]!.entries.append(e)
        }
        return order.filter { $0 != "own" }.compactMap { by[$0] } + (by["own"].map { [$0] } ?? [])
    }

    /// "22:08 – 22:53", or one time.
    func times(wide: Bool) -> String {
        guard let last = entries.first?.time, let first = entries.last?.time else { return "" }
        let (a, b) = (Lanes.clock(first), Lanes.clock(last))
        let cal = Calendar.current
        // Started on another day: say which, or "22:42 – 20:46" reads backwards.
        let lead = cal.isDate(first, inSameDayAs: last) ? "" : !wide ? "" : cal.isDateInYesterday(first) && cal.isDateInToday(last) ? "yesterday " : first.formatted(.dateTime.weekday(.abbreviated)) + " "
        return a == b && lead.isEmpty ? a : "\(lead)\(a) \u{2013} \(b)"
    }

    // MARK: Its one line

    private static func mono(_ s: String) -> Text { Text(s).font(.mono(size: 13)) }

    /// "46× gh run list --limit 5 a loop, every 60 s", "8 commands with GITHUB_TOKEN and STRIPE_KEY 1 stopped".
    /// `yes`: under the "Earlier yes" filter, where it also says which yes covered them.
    func says(yes: Bool = false) -> Text {
        if kind == .own { return Text(ownWords) }
        // Only stopped lines, as under the Stopped filter: what was stopped and why, not a count of lines.
        if !entries.isEmpty, entries.allSatisfy({ $0.event == "denied" }) { return stoppedSays }
        let cmds = commands
        guard !cmds.isEmpty else { return Text(Fmt.count(entries.count, "line") + ": " + Set(entries.map(\.event)).sorted().prefix(3).joined(separator: ", ")) }
        let top = Dictionary(grouping: cmds, by: MinutePopover.command).sorted { ($0.value.count, $1.key) > ($1.value.count, $0.key) }
        var out: Text
        if let t = top.first, let p = MinutePopover.pace(t.value.filter { $0.event == "access" }) {
            let s = Int(p.seconds.rounded())
            out = Self.mono("\(t.value.count)\u{00D7} \(t.key)") + Text(" a loop, every \(s < 90 ? "\(max(s, 1)) s" : "\(Int((p.seconds / 60).rounded())) min")").fontWeight(.semibold).foregroundColor(Palette.amber)
            if top.count > 1 { out = out + Text(" and \(Fmt.count(cmds.count - t.value.count, "other command"))") }
        } else if kind == .you, !folders.isEmpty {
            out = Text(Fmt.count(cmds.count, "command") + " in ") + Self.list(folders)
        } else if top.count <= 2 {
            out = top.enumerated().reduce(Text("")) { acc, x in
                acc + Text(x.offset > 0 ? " \u{00B7} " : "") + Self.mono(x.element.value.count > 1 ? "\(x.element.value.count)\u{00D7} \(x.element.key)" : x.element.key)
            }
        } else if let t = top.first, t.value.count * 5 >= cmds.count * 4 {
            out = Self.mono("\(t.value.count)\u{00D7} \(t.key)") + Text(" and \(Fmt.count(cmds.count - t.value.count, "other command"))")
        } else {
            let keys = Array(Set(cmds.flatMap { $0.tokens ?? [] })).sorted()
            out = Text(Fmt.count(cmds.count, "command")) + (keys.isEmpty ? Text("") : Text(" with ") + Self.list(keys))
        }
        // Every line there is one nobody was asked about: which yes covered them is what the line is for.
        if yes, cmds.allSatisfy(HistoryPage.onEarlierYes) {
            let yeses = Set(cmds.map(HistoryPage.earlierWords))
            out = Text(Fmt.count(cmds.count, "command")) + Text(yeses.count == 1 ? " on " + Prose.lower(yeses.first!) : " on \(yeses.count) approvals you gave before").foregroundColor(Palette.soft)
        }
        let (stopped, refused) = HomeTiles.refusals(entries.filter { $0.event == "denied" })
        if stopped + refused > 0 {
            let word = refused == 0 ? "stopped" : stopped == 0 ? "refused" : "stopped or refused"
            out = out + Text(" \(stopped + refused) \(word)").fontWeight(.semibold).foregroundColor(Palette.red)
        }
        let asked = entries.filter { $0.event == "request" }.count
        if asked > 0 { out = out + Text(" \(asked) asked").fontWeight(.semibold).foregroundColor(Palette.amber) }
        return out
    }

    /// "cat .env stopped by the guard: prints a key · and 2 more"
    private var stoppedSays: Text {
        let e = entries[0] // the newest
        let (label, tone) = HistoryPage.result(e, kind: .stopped)
        let why = HistoryPage.reason(e), cmd = HistoryPage.command(e)
        var out = (cmd == e.event ? Text("A request") : Self.mono(cmd))
            + Text(" " + label.prefix(1).lowercased() + label.dropFirst()).fontWeight(.semibold).foregroundColor(tone == Palette.faint ? Palette.soft : tone)
        if !why.isEmpty, !e.peopleOnly { out = out + Text(": " + Prose.lower(why)) }
        if entries.count > 1 { out = out + Text(" \u{00B7} and \(entries.count - 1) more").foregroundColor(Palette.soft) }
        return out
    }

    private var folders: [String] {
        Array(Set(commands.compactMap(\.cwd).map { Outside.text(Folder.name(Folder.short($0)), max: 30) })).sorted()
    }

    /// "A and B", "A, B and 2 more", in the code font.
    private static func list(_ all: [String]) -> Text {
        let shown = all.count > 3 ? Array(all.prefix(2)) : all
        var out = Text("")
        for (i, s) in shown.enumerated() {
            out = out + Text(i == 0 ? "" : i == shown.count - 1 && all.count <= 3 ? " and " : ", ") + mono(s)
        }
        return all.count > 3 ? out + Text(" and \(all.count - 2) more") : out
    }

    /// "8 of its own commands: 6 keys replaced, setup, a project approved"
    private var ownWords: String {
        var n: [String: Int] = [:], order: [String] = []
        for e in entries { if n[e.event] == nil { order.append(e.event) }; n[e.event, default: 0] += 1 }
        let parts = order.sorted { (n[$0]!, $1) > (n[$1]!, $0) }.prefix(3).map { ev -> String in
            let c = n[ev]!
            switch ev {
            case "rotate": return c == 1 ? "1 key replaced" : "\(c) keys replaced"
            case "add": return c == 1 ? "1 key added" : "\(c) keys added"
            case "remove": return c == 1 ? "1 key removed" : "\(c) keys removed"
            case "trust": return c == 1 ? "a project approved" : "\(c) projects approved"
            case "access": return Fmt.count(c, "command") + " from the app"
            default: return c == 1 ? ev : "\(c)\u{00D7} \(ev)"
            }
        }
        return "\(entries.count) of its own \(entries.count == 1 ? "command" : "commands"): " + parts.joined(separator: ", ") + (order.count > 3 ? " and more" : "")
    }
}

/// One day's conversations in a box: a line each, the open one with its commands under it.
struct HistoryTalks: View {
    let talks: [HistoryTalk]
    /// Said once, on the first day's box.
    var lead: String?
    @ObservedObject private var nav = Nav.shared
    @ObservedObject private var alerts = AlertWatch.shared
    @State private var open: Set<String> = []
    /// How many commands an open one lists.
    @State private var count: [String: Int] = [:]
    @Environment(\.accessibilityReduceMotion) private var still
    /// For pictures: a conversation that starts open, by a part of its id.
    nonisolated(unsafe) static var previewOpen: String?

    private static let first = 4

    var body: some View {
        VStack(spacing: 0) {
            if let lead {
                Text(lead).font(.ui(size: 11.5)).foregroundStyle(Palette.faint).frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 14).padding(.vertical, 9)
            }
            ForEach(Array(talks.enumerated()), id: \.element.id) { i, t in
                if i > 0 || lead != nil { Hairline() }
                line(t)
                if open.contains(t.id) { opened(t).transition(.opacity) }
            }
        }
        .background(Palette.box, in: Palette.card).overlay(Palette.card.strokeBorder(Palette.separator))
        .onAppear {
            // A line someone sent you to opens its conversation, and shows.
            for t in talks {
                if let at = t.entries.firstIndex(where: { nav.historyOpen.contains($0.id) }) {
                    open.insert(t.id)
                    count[t.id] = max(Self.first, at + 1)
                } else if let p = Self.previewOpen, t.id.contains(p) {
                    toggle(t)
                }
            }
        }
    }

    private func toggle(_ t: HistoryTalk) {
        if open.contains(t.id) { open.remove(t.id); return }
        open.insert(t.id)
        // What was stopped is why you opened it: its reason shows at once.
        if let e = t.entries.prefix(count[t.id] ?? Self.first).first(where: { $0.event == "denied" && !$0.peopleOnly && $0.ref != nil }) { nav.historyOpen.insert(e.id) }
    }

    // MARK: A conversation's line

    private func line(_ t: HistoryTalk) -> some View {
        let isOpen = open.contains(t.id), wide = nav.width >= 900
        return Button { withAnimation(still ? nil : .easeOut(duration: 0.18)) { toggle(t) } } label: {
            HStack(spacing: 12) {
                Text(t.who).font(.ui(size: 13, weight: t.kind == .own ? .regular : .semibold)).foregroundStyle(t.kind == .own ? Palette.faint : Palette.ink)
                    .lineLimit(1).truncationMode(.tail).frame(width: HistoryPage.whoWidth(nav.width, lines: false), alignment: .leading)
                t.says(yes: nav.history.event == HistoryPage.earlierYes).font(.ui(size: 13)).foregroundStyle(t.kind == .own ? Palette.faint : Palette.ink).lineLimit(1).truncationMode(.tail)
                    .frame(maxWidth: .infinity, alignment: .leading)
                Text(t.times(wide: wide)).font(.ui(size: 11.5)).monospacedDigit().foregroundStyle(Palette.faint).fixedSize()
                Image(systemName: isOpen ? "chevron.down" : "chevron.right").font(.ui(size: 10, weight: .semibold)).foregroundStyle(Palette.faint).frame(width: 12).accessibilityHidden(true)
            }
            .padding(.horizontal, 14).frame(minHeight: S(38)).contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityElement(children: .combine)
        .accessibilityHint(isOpen ? "Hides its commands" : "Shows its commands")
        .accessibilityAddTraits(isOpen ? [.isButton, .isSelected] : .isButton)
    }

    // MARK: Open

    @ViewBuilder private func opened(_ t: HistoryTalk) -> some View {
        let shown = count[t.id] ?? Self.first
        let cmds = t.commands
        let same = t.kind == .agent && cmds.count > Self.first && cmds.count == t.entries.count && Set(cmds.map(MinutePopover.command)).count == 1 && count[t.id] == nil
        VStack(alignment: .leading, spacing: 0) {
            if same {
                Text(Self.allSaid(cmds)).font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
                    .padding(.leading, 46).padding(.trailing, 14).padding(.vertical, 8)
            } else {
                ForEach(t.entries.prefix(shown)) { e in
                    Hairline().padding(.leading, 46)
                    command(e)
                }
            }
            HStack(spacing: 8) {
                if same {
                    Button("Show all \(cmds.count)") { count[t.id] = min(cmds.count, 50) }.buttonStyle(HomeButton())
                } else if t.entries.count > shown {
                    Button("\(Fmt.count(t.entries.count - shown, "earlier line"))") { count[t.id] = shown + 20 }.buttonStyle(.plain)
                        .font(.ui(size: 13)).foregroundStyle(Palette.mint)
                }
                if let l = t.lane { Button("Open conversation") { nav.open(.conversation(l)) }.buttonStyle(HomeButton()) }
            }
            .padding(.leading, 46).padding(.trailing, 14).padding(.top, same ? 0 : 8).padding(.bottom, 12)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Palette.window.opacity(0.35))
    }

    /// "All 46 used GITHUB_TOKEN and reached api.github.com. Each took about 0.9 s."
    static func allSaid(_ cmds: [AuditEntry]) -> String {
        let keys = Array(Set(cmds.flatMap { $0.tokens ?? [] })).sorted(), hosts = Array(Set(cmds.flatMap { $0.hosts ?? [] })).sorted()
        let took = cmds.compactMap(\.took).sorted()
        var s = "All \(cmds.count) " + (keys.isEmpty ? "ran the same command" : "used " + keys.prefix(3).formatted(.list(type: .and)))
        if !hosts.isEmpty, hosts.count <= 2 { s += " and reached " + hosts.map { Outside.name($0, max: 60) }.formatted(.list(type: .and)) }
        s += "."
        if !took.isEmpty { s += " Each took about " + String(format: "%.1f s", Double(took[took.count / 2]) / 1000) + "." }
        return s
    }

    /// One command: when, what, with which key, how it ended. Clicking it shows why and what came of it.
    private func command(_ e: AuditEntry) -> some View {
        let k = HistoryPage.kind(e, newHosts: HomeMap.newHosts(alerts.items))
        let (result, tone) = HistoryPage.result(e, kind: k)
        let ref = e.ref ?? "", isOpen = nav.historyOpen.contains(e.id)
        let row = HStack(spacing: 12) {
            Text(Lanes.clock(e.time)).font(.ui(size: 11.5)).monospacedDigit().foregroundStyle(Palette.faint).fixedSize().frame(width: S(38), alignment: .leading)
            HistoryWhat(e: e, stopped: k == .stopped, why: !isOpen || ref.isEmpty)
            if let key = (e.tokens ?? []).first {
                Text(key).font(.mono(size: 11.5)).foregroundStyle(Palette.faint).lineLimit(1).truncationMode(.middle).frame(maxWidth: 200, alignment: .trailing)
            }
            Text(result.prefix(1).lowercased() + result.dropFirst()).font(.ui(size: 11.5)).foregroundStyle(tone == Palette.faint ? Palette.soft : tone).lineLimit(1).fixedSize()
                .frame(minWidth: S(70), alignment: .trailing)
        }
        .padding(.leading, 46).padding(.trailing, 14).padding(.vertical, 4).frame(minHeight: S(32)).contentShape(Rectangle())
        return VStack(alignment: .leading, spacing: 0) {
            if ref.isEmpty {
                row.accessibilityElement(children: .combine)
            } else {
                Button { if isOpen { nav.historyOpen.remove(e.id) } else { nav.historyOpen.insert(e.id) } } label: { row }.buttonStyle(.plain)
                    .accessibilityElement(children: .combine).accessibilityHint(isOpen ? "Hides what happened" : "Shows what happened and why")
                    .help(isOpen ? "Hide" : "What happened, and why")
            }
            if isOpen, !ref.isEmpty { TraceWords(ref: ref, stopped: k == .stopped).padding(.leading, 96).padding(.trailing, 14).padding(.bottom, 10) }
        }
    }
}

/// A command's trace in two sentences: why, and what came of it. Then the command that shows all of it.
struct TraceWords: View {
    let ref: String
    var stopped = false
    @State private var trace: TraceResponse?
    @State private var failed: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            if let t = trace {
                said(stopped ? "Why it was stopped." : "What happened.", stopped ? t.why : t.summary)
                said(stopped ? "What came of it." : "Why.", stopped ? t.summary : t.why)
                if let then = t.then, !then.isEmpty { Text(Outside.text(then, max: 240)).font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true) }
                Text("ocluso log --trace \(ref)").font(.mono(size: 11.5)).foregroundStyle(Palette.faint).textSelection(.enabled)
                if let s = t.started_by, !s.isEmpty { StartedBy(programs: s, unknown: t.unknown) }
            } else if let failed {
                Text(failed).font(.ui(size: 11.5)).foregroundStyle(Palette.red)
            } else {
                ProgressView().controlSize(.small)
            }
        }
        .padding(.horizontal, 14).padding(.vertical, 12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Palette.window, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(Palette.separator))
        .task {
            let r = await CLI.run(["log", "--trace", ref, "--json"], timeout: 20)
            if let t = r.json(TraceResponse.self) { trace = t } else { failed = r.message.isEmpty ? "Couldn\u{2019}t read the trace." : r.message }
        }
    }

    @ViewBuilder private func said(_ lead: String, _ text: String) -> some View {
        let words = Prose.named(Outside.text(text, max: 240))
        if !words.isEmpty {
            (Text(lead + " ").fontWeight(.semibold).foregroundColor(Palette.ink) + Text(words.hasSuffix(".") ? words : words + ".").foregroundColor(Palette.soft))
                .font(.ui(size: 13)).fixedSize(horizontal: false, vertical: true)
        }
    }
}
