import SwiftUI

/// History, words first: one line per conversation, day by day, filtered by who, event and time, searchable.
/// A conversation opens into its commands, and a command into why and what came of it. "Show every line" is
/// the log as it is: one line per command, Touch ID pop-up answers included.
struct HistoryPage: View {
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @ObservedObject private var names = SessionNames.shared
    @ObservedObject private var alerts = AlertWatch.shared
    @State private var older: [AuditEntry]?
    @State private var loading = false
    @State private var shown = 200
    /// Every line of the log, not one per conversation.
    @State private var flat = HistoryPage.previewFlat
    /// For pictures.
    nonisolated(unsafe) static var previewFlat = false

    private var who: String { nav.history.who }
    private var event: String { nav.history.event }
    private var range: String { nav.history.range }
    private var search: String { nav.history.search }

    enum Kind { case use, stopped, newPlace, asked, touch, change }

    /// The filter for what went through with no question, on a yes you gave before. Home's line opens it.
    static let earlierYes = "Earlier yes"
    /// A use nobody was asked about, though its key asks: a timed approval was still open, or a kept yes covered a new host.
    static func onEarlierYes(_ e: AuditEntry) -> Bool { e.event == "access" && !(e.earlier ?? "").isEmpty }
    /// "Your yes for ~/infra, open until 15:04"
    static func earlierWords(_ e: AuditEntry) -> String { (e.earlier ?? "").isEmpty ? "" : "Your " + Outside.text(e.earlier ?? "", max: 160) }

    var body: some View {
        let all = entries
        let rows = filtered(all)
        Scroll {
            VStack(alignment: .leading, spacing: 0) {
                MapHeadline(text: Self.headline(all, range: range)) // the time as a whole, whatever is filtered
                controls(all)
                    .padding(.top, 14)
                if loading { ProgressView().controlSize(.small).padding(.top, 20) }
                let hosts = HomeMap.newHosts(alerts.items)
                // A day or less is one list: a conversation that ran past midnight stays one line.
                let split = flat || range == "7d" || range == "30d"
                ForEach(Array((split ? days(rows) : rows.isEmpty ? [] : [("", Array(rows.prefix(shown)))]).enumerated()), id: \.element.0) { n, d in
                    let (day, list) = d
                    if day.isEmpty { Color.clear.frame(height: 16) }
                    else { Text(day).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.soft).padding(.top, 18).padding(.bottom, 8).padding(.leading, 4) }
                    if flat {
                        VStack(spacing: 0) {
                            ForEach(Array(list.enumerated()), id: \.element.id) { i, e in
                                if i > 0 { Rectangle().fill(Palette.separator).frame(height: 1) }
                                row(e, yes: event == Self.earlierYes && (i == 0 || Self.earlierWords(list[i - 1]) != Self.earlierWords(e)))
                            }
                        }
                        .background(Palette.box, in: Palette.card).overlay(Palette.card.strokeBorder(Palette.separator))
                    } else {
                        HistoryTalks(talks: HistoryTalk.list(list, day: day, hosts: hosts), lead: n > 0 ? nil : event == Self.earlierYes ? "Nobody was asked about these: a yes you gave before still covered them." : "One line per conversation. Open one for its commands.")
                            .id(day + who + event + range + search) // what is open belongs to one set of lines
                    }
                }
                if rows.count > shown { MapLink(title: "\(rows.count - shown) more") { shown += 200 }.padding(.top, 12) }
                if rows.isEmpty, !loading {
                    Text(!search.isEmpty ? "Nothing matches \u{201C}\(search)\u{201D}." : event == Self.earlierYes ? "Nothing went through on an earlier yes in this time. Every use of a key that asks was asked about." : "Nothing happened with a key in this time.")
                        .font(.ui(size: 13)).foregroundStyle(Palette.faint).padding(.top, 24)
                }
                HStack(spacing: 4) {
                    Text(flat ? "Every line is one command, never a key itself." : "Only what went through Ocluso is here, never a key itself.").foregroundStyle(Palette.faint)
                    Button(flat ? "Group by conversation" : "Show every line") { flat.toggle() }.buttonStyle(.plain).foregroundStyle(Palette.mint)
                        .help(flat ? "One line per conversation" : "The log as it is: one line per command")
                    // Only while something went through unasked, and not while those lines are all that is shown.
                    let unasked = all.filter(Self.onEarlierYes).count
                    if unasked > 0, event != Self.earlierYes {
                        Text("\u{00B7}").foregroundStyle(Palette.faint)
                        Button("\(unasked) on an earlier yes") { nav.history.event = Self.earlierYes }.buttonStyle(.plain).foregroundStyle(Palette.mint)
                            .help("Only the uses nobody was asked about, because a yes you gave before still covered them")
                    }
                    Spacer()
                }
                .font(.ui(size: 11.5)).padding(.top, 14)
                if !rows.isEmpty, !flat, event != Self.earlierYes {
                    PageHint("history", "Open a stopped command to see why it was stopped, and whether the agent got the key another way later.").padding(.top, 14)
                }
            }
            .page()
        }
        .task(id: range) { await load() }
    }

    // MARK: Data

    private var entries: [AuditEntry] {
        let source = range == "24h" || range == "1h" ? store.activity : (older ?? store.activity)
        let since = Date().addingTimeInterval(range == "1h" ? -3600 : range == "24h" ? -86400 : range == "7d" ? -7 * 86400 : -30 * 86400)
        return source.filter { $0.time >= since && $0.event != "end" && $0.event != "check" }
    }

    private func load() async {
        guard range == "7d" || range == "30d" else { older = nil; return }
        loading = true
        defer { loading = false }
        let want = range
        let log = await store.log(["--since", want, "-n", "0"])
        if want == range { older = log }
    }

    /// "Today: 108 commands used a key. 1 was stopped."
    static func headline(_ rows: [AuditEntry], range: String) -> String {
        let lead = ["1h": "In the last hour", "24h": "Today", "7d": "This week", "30d": "This month"][range] ?? "Today"
        let uses = rows.filter { $0.event == "access" }.count
        let (stopped, refused) = HomeTiles.refusals(rows.filter { $0.event == "denied" })
        var s = lead + ": " + (uses == 0 ? "no command used a key." : uses == 1 ? "1 command used a key." : "\(uses) commands used a key.")
        let n = stopped + refused
        if n > 0 { s += " \(n) \(n == 1 ? "was" : "were") \(refused == 0 ? "stopped" : stopped == 0 ? "refused" : "stopped or refused")." }
        return s
    }

    static func kind(_ e: AuditEntry, newHosts: Set<String>) -> Kind {
        if e.via == "touch-id", e.event == "unlock" || e.event == "denied" { return .touch }
        if e.via == "holder", e.event == "unlock" { return .touch }
        switch e.event {
        case "access": return (e.hosts ?? []).contains(where: newHosts.contains) || newHosts.contains(e.entryID ?? "\u{0}") ? .newPlace : .use
        case "denied": return .stopped
        case "request": return .asked
        default: return .change
        }
    }

    @MainActor static func who(_ e: AuditEntry) -> String {
        if e.actor == "human" { return e.parent?.hasPrefix("Ocluso[") == true ? "You · Ocluso app" : "You · Terminal" }
        let agent = Agents.label(e.client?.lowercased() ?? e.actor)
        if let s = e.session, let n = SessionNames.shared.name(s) { return "\(agent) · \(Outside.name(n, max: 60))" }
        return e.cwd.map { "\(agent) · \(Folder.name(Folder.short($0)))" } ?? agent
    }

    /// How wide the "who" column is: it grows with the window, so a conversation's name isn't cut while the row
    /// has room. Less in the list of every line, where the command, its key and its result need the width.
    @MainActor static func whoWidth(_ window: CGFloat, lines: Bool) -> CGFloat {
        if window < 900 { return S(lines ? 150 : max(150, (window - 80) * 0.28)) }
        return lines ? S(min(max(190, (window - 80) * 0.2), 250)) : S(min(max(196, (window - 80) * 0.28), 320))
    }

    private func filtered(_ all: [AuditEntry]) -> [AuditEntry] {
        let hosts = HomeMap.newHosts(alerts.items)
        let want: Kind? = ["Used": .use, "Touch ID": .touch, "Stopped": .stopped, "New place": .newPlace, "Asked": .asked][event]
        let q = search.trimmingCharacters(in: .whitespaces)
        return all.filter { e in
            if event == Self.earlierYes, !Self.onEarlierYes(e) { return false }
            if who == "Agents" {
                if e.actor == "human" { return false }
            } else if who != "All" {
                let w = e.actor == "human" ? "You" : Agents.label(e.client?.lowercased() ?? e.actor)
                if w != who { return false }
            }
            if let want, Self.kind(e, newHosts: hosts) != want { return false }
            if !q.isEmpty {
                let hay = [e.command, e.cwd, e.session, (e.tokens ?? []).joined(separator: " "), e.result, Agents.label(e.client?.lowercased() ?? e.actor)].compactMap { $0 }.joined(separator: " ")
                if !hay.localizedCaseInsensitiveContains(q) { return false }
            }
            return true
        }
        .sorted { $0.time > $1.time }
    }

    private func days(_ rows: [AuditEntry]) -> [(String, [AuditEntry])] {
        let cal = Calendar.current
        var out: [(String, [AuditEntry])] = []
        for e in rows.prefix(shown) {
            let d = cal.isDateInToday(e.time) ? "Today" : cal.isDateInYesterday(e.time) ? "Yesterday" : e.time.formatted(.dateTime.weekday(.wide).day().month(.wide))
            if out.last?.0 == d { out[out.count - 1].1.append(e) } else { out.append((d, [e])) }
        }
        return out
    }

    // MARK: Parts

    /// The AI tools to filter by: the four with the most commands, the one that is chosen, and the rest for the menu.
    static func tools(_ all: [AuditEntry], chosen: String) -> (shown: [String], more: [(String, Int)]) {
        var n: [String: Int] = [:]
        for e in all where e.actor != "human" { n[Agents.label(e.client?.lowercased() ?? e.actor), default: 0] += 1 }
        let list = n.sorted { $0.value != $1.value ? $0.value > $1.value : $0.key.localizedStandardCompare($1.key) == .orderedAscending }
        var shown = list.prefix(4).map(\.key)
        if chosen != "All", chosen != "You", !shown.contains(chosen) { shown.append(chosen) }
        return (shown, list.filter { !shown.contains($0.key) }.map { ($0.key, $0.value) })
    }

    /// Search, who, what and when. Who is everyone, agents or you, and a menu names every AI tool in this time, so
    /// none is hidden. The one that is chosen, there or on another page, shows as a choice of its own.
    private func controls(_ all: [AuditEntry]) -> some View {
        let whos = [("All", "Everyone"), ("Agents", "Agents"), ("You", "You")] + (["All", "Agents", "You"].contains(who) ? [] : [(who, who)])
        let (top, rest) = Self.tools(all, chosen: "All")
        var n: [String: Int] = [:]
        for e in all where e.actor != "human" { n[Agents.label(e.client?.lowercased() ?? e.actor), default: 0] += 1 }
        let agents: [(String, Int)] = top.map { ($0, n[$0] ?? 0) } + rest
        // "Earlier yes" is a choice only while it is chosen: Home's line and the link under the list lead to it.
        let events = ["All", "Stopped", "Touch ID", "New place"] + (["All", "Stopped", "Touch ID", "New place"].contains(event) ? [] : [event])
        return FlowRow(spacing: 12) {
            HStack(spacing: 6) {
                Image(systemName: "magnifyingglass").font(.ui(size: 11, weight: .semibold)).foregroundStyle(Palette.faint)
                TextField("Search commands, keys, folders", text: $nav.history.search).textFieldStyle(.plain).font(.ui(size: 13))
            }
            .padding(.horizontal, 8).frame(width: 280, height: 28)
            .background(Palette.field, in: RoundedRectangle(cornerRadius: 7, style: .continuous))
            SettingsChoice(options: whos, value: $nav.history.who)
            if agents.count > 1 {
                Menu {
                    ForEach(agents, id: \.0) { t in Button("\(t.0) \u{00B7} \(Fmt.count(t.1, "line"))") { nav.history.who = t.0 } }
                } label: { Text("One agent").font(.ui(size: 11.5)).foregroundColor(Palette.soft) }
                    .menuStyle(.borderlessButton).fixedSize().frame(height: 28).help("Only one AI tool\u{2019}s lines")
            }
            SettingsChoice(options: events.map { ($0, $0) }, value: $nav.history.event)
            SettingsChoice(options: ["1h", "24h", "7d", "30d"].map { ($0, $0) }, value: $nav.history.range)
            if let l = store.logTo, l.on {
                HStack(spacing: 4) {
                    Text("Sent to \(Outside.name(LogProduct.address(of: l.to), max: 30)) ·").foregroundStyle(Palette.faint)
                    SettingsLink { Text("Logs settings").foregroundStyle(Palette.mint) }.buttonStyle(.plain)
                        .simultaneousGesture(TapGesture().onEnded { UserDefaults.standard.set("logs", forKey: "settingsTab") })
                }
                .font(.ui(size: 11.5)).frame(height: 28)
            }
        }
    }

    /// `yes`: say which earlier yes let it through (under that filter, where the yes changes).
    private func row(_ e: AuditEntry, yes: Bool = false) -> some View {
        let k = Self.kind(e, newHosts: HomeMap.newHosts(alerts.items))
        let (result, tone) = Self.result(e, kind: k)
        let ref = e.ref ?? ""
        let isOpen = nav.historyOpen.contains(e.id)
        let f = DateFormatter()
        f.dateFormat = "HH:mm"
        return VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 12) {
                Text(f.string(from: e.time)).font(.ui(size: 11.5)).monospacedDigit().foregroundStyle(Palette.faint).fixedSize().frame(width: S(38), alignment: .leading)
                HistoryMark(kind: k)
                Text(Self.who(e)).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(1).frame(width: Self.whoWidth(nav.width, lines: true), alignment: .leading)
                HistoryWhat(e: e, stopped: k == .stopped, why: !isOpen, yes: yes)
                if let key = (e.tokens ?? []).first {
                    Text(key).font(.mono(size: 11.5, weight: .medium)).foregroundStyle(Palette.soft).lineLimit(1)
                        .padding(.horizontal, 7).padding(.vertical, 2).background(Palette.field, in: RoundedRectangle(cornerRadius: 6))
                        .frame(maxWidth: 200, alignment: .trailing)
                }
                Text(result).font(.ui(size: 11.5)).foregroundStyle(tone).lineLimit(1).fixedSize().frame(minWidth: 120, alignment: .trailing)
                if !ref.isEmpty {
                    Button(isOpen ? "Close" : "Trace") { if isOpen { nav.historyOpen.remove(e.id) } else { nav.historyOpen.insert(e.id) } }.buttonStyle(PillButton())
                }
            }
            .padding(.horizontal, 14).padding(.vertical, 9)
            if isOpen, !ref.isEmpty { InlineTrace(ref: ref).padding(.leading, 66).padding(.trailing, 14).padding(.bottom, 12) }
        }
        .accessibilityElement(children: .combine)
    }

    static func command(_ e: AuditEntry) -> String {
        if e.via == "holder", ["gateway", "sign"].contains(e.event) { return TraceLine.holder(e) } // its command is only what the holder was asked
        if let c = e.command, !c.isEmpty { return Outside.text(c, max: 160) }
        switch e.event {
        case "request": return "asked for \((e.tokens ?? []).first ?? "a key")"
        default: return e.event
        }
    }

    /// Why a stopped line was stopped, in a sentence: "Prints a key". Empty where the word at the end of the
    /// line already says all of it ("Paused", "Refused by the provider").
    static func reason(_ e: AuditEntry) -> String {
        if e.peopleOnly { return "An agent ran an Ocluso command that is for people. Nothing was at risk" }
        var r = e.result ?? ""
        if r.contains("401") || r.contains("refused by") || r.hasPrefix("paused") || r.hasSuffix(" needs the key itself") { return "" }
        if r.hasPrefix("guard: ") { r = String(r.dropFirst(7)) }
        r = Prose.named(Outside.text(r, max: 160))
        return r.prefix(1).uppercased() + r.dropFirst()
    }

    static func result(_ e: AuditEntry, kind: Kind) -> (String, Color) {
        switch kind {
        case .touch:
            if e.via == "holder" { return ("Got the key itself", Palette.amber) }
            if e.event == "unlock" {
                let r = e.result ?? ""
                return (r.contains("only") ? "Allowed in the pop-up · once" : "Allowed in the pop-up" + (r.isEmpty ? "" : " · " + Outside.text(r, max: 30)), Palette.mint)
            }
            let r = (e.result ?? "").lowercased()
            return (r.contains("time") || r.contains("answer") ? "Nobody answered · no" : "Declined in the pop-up", r.contains("time") || r.contains("answer") ? Palette.faint : Palette.red)
        case .stopped:
            let r = e.result ?? ""
            if r.contains("401") || r.contains("refused by") { return ("Refused by the provider", Palette.red) }
            if r.hasPrefix("paused") { return ("Paused", Palette.red) }
            if (e.result ?? "").hasSuffix(" needs the key itself") { return ("Needs the key itself", Palette.red) }
            // An agent that ran a people-only command was told no; nothing was at risk, so it isn't red.
            if e.peopleOnly { return ("For people only", Palette.faint) }
            // The reason has its own line (`reason`): 24 characters of it here was a sentence cut short.
            return ("Stopped" + (r.hasPrefix("guard") ? " by the guard" : ""), Palette.red)
        case .newPlace: return ("New place", Palette.blue)
        case .asked: return ("Asked", Palette.amber)
        case .use:
            if e.gotKeyItself { return ("got the key itself", Palette.amber) }
            if let x = e.exit, x != "exit 0" { return (Outside.text(x, max: 20), Palette.faint) }
            return ("✓" + (e.took.map { " " + String(format: "%.1f s", Double($0) / 1000) } ?? ""), Palette.faint)
        case .change where e.via == "holder" && ["gateway", "sign"].contains(e.event): return ("No command seen", Palette.amber)
        case .change: return (Outside.text(e.result ?? e.event, max: 30), Palette.faint)
        }
    }
}

/// A line's command and, under it, why it was stopped. A stopped line the log has no command for says the
/// reason in the command's place.
struct HistoryWhat: View {
    let e: AuditEntry
    let stopped: Bool
    /// False while the line is open: its trace says why.
    var why = true
    /// Under the "Earlier yes" filter: which yes let it through.
    var yes = false
    var body: some View {
        let cmd = HistoryPage.command(e), reason = stopped ? HistoryPage.reason(e) : yes ? HistoryPage.earlierWords(e) : ""
        VStack(alignment: .leading, spacing: 1) {
            if cmd == e.event, !reason.isEmpty {
                Text(reason + ".").font(.ui(size: 13)).foregroundStyle(Palette.ink).lineLimit(2).fixedSize(horizontal: false, vertical: true)
            } else {
                Text(cmd).font(.mono(size: 13)).foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.middle)
                if why, !reason.isEmpty {
                    Text(reason + ".").font(.ui(size: 11.5)).foregroundStyle(Palette.soft).lineLimit(2).fixedSize(horizontal: false, vertical: true)
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

/// The small mark at the start of a line: dot used, square stopped, diamond new place, ring asked, rounded box Touch ID.
struct HistoryMark: View {
    let kind: HistoryPage.Kind
    var body: some View {
        Group {
            switch kind {
            case .use, .change: Circle().fill(Palette.bar).frame(width: 7, height: 7)
            case .stopped: RoundedRectangle(cornerRadius: 2).fill(Palette.red).frame(width: 8, height: 8)
            case .newPlace: Rectangle().fill(Palette.blue).frame(width: 7, height: 7).rotationEffect(.degrees(45))
            case .asked: Circle().strokeBorder(Palette.amberFill, lineWidth: 2).frame(width: 9, height: 9)
            case .touch: RoundedRectangle(cornerRadius: 3).strokeBorder(Palette.mint, lineWidth: 2).frame(width: 10, height: 10)
            }
        }
        .frame(width: 10)
        .accessibilityHidden(true)
    }
}

/// A line's trace, open under it: what happened, why, what came of it, and the command that shows it all.
struct InlineTrace: View {
    let ref: String
    @State private var trace: TraceResponse?
    @State private var failed: String?

    /// The command itself and the few steps of its conversation just before it.
    private func steps(_ t: TraceResponse) -> [AuditEntry] {
        let list = t.entries.filter { $0.event != "end" }
        guard let i = list.lastIndex(where: { $0.role == "focus" }) else { return Array(list.suffix(4)) }
        return Array(list[max(0, i - 3)...i])
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            if let t = trace {
                ForEach(Array(steps(t).enumerated()), id: \.offset) { _, e in
                    HStack(alignment: .firstTextBaseline, spacing: 12) {
                        Text(e.time.formatted(.dateTime.hour().minute().second())).font(.ui(size: 11.5)).monospacedDigit().foregroundStyle(Palette.faint).frame(width: 64, alignment: .leading)
                        HistoryMark(kind: HistoryPage.kind(e, newHosts: []))
                        Text(TraceLine.say(e)).font(.ui(size: 13)).foregroundStyle(Palette.ink).fixedSize(horizontal: false, vertical: true)
                    }
                }
                Text(t.summary).font(.ui(size: 13)).foregroundStyle(Palette.ink).fixedSize(horizontal: false, vertical: true).padding(.top, 4)
                HStack(alignment: .firstTextBaseline) {
                    Text(t.why).font(.ui(size: 11.5)).foregroundStyle(Palette.blue).fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 12)
                    Text("ocluso log --trace \(ref)").font(.mono(size: 11.5)).foregroundStyle(Palette.faint).textSelection(.enabled)
                }
                if let s = t.started_by, !s.isEmpty { StartedBy(programs: s, unknown: t.unknown) }
                if let then = t.then { Text(then).font(.ui(size: 11.5)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true) }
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
}

/// One step of a trace in words.
enum TraceLine {
    /// The key holder's own lines, in words.
    static func holder(_ e: AuditEntry) -> String {
        let key = (e.tokens ?? []).first ?? "a key"
        return e.event == "sign" ? "The key holder signed with \(key)" : "The key holder sent requests with \(key)"
    }
    static func say(_ e: AuditEntry) -> String {
        let who = e.actor == "human" ? "You" : Agents.label(e.client?.lowercased() ?? e.actor)
        let key = (e.tokens ?? []).first ?? "a key"
        let cmd = e.command.map { Outside.text($0, max: 80) } ?? ""
        switch e.event {
        case "access": return "\(who) ran \(cmd.isEmpty ? "a command" : cmd) with \(key)" + (e.cwd.map { " in \(Folder.short($0))" } ?? "")
        case "denied": return "\(who) was stopped: \(e.result.map { Outside.text($0, max: 80) } ?? key)"
        case "unlock": return "\(key) approved in the Touch ID pop-up" + (e.result.map { ": \(Outside.text($0, max: 60))" } ?? "")
        case "request": return "\(who) asked for \(key)"
        case "gateway", "sign": return holder(e)
        default: return "\(who): \(e.event)" + (e.result.map { ", \(Outside.text($0, max: 60))" } ?? "")
        }
    }
}
