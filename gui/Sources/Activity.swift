import SwiftUI

/// Who, where and what, in one row of menus. Each choice says how much it leaves.
private struct ActivityBar: View {
    @ObservedObject private var nav = Nav.shared

    var body: some View {
        let tasks = nav.loadedTasks ?? []
        let named = Array(Set(nav.actors + [nav.who]).subtracting(["all", "agents"])).sorted { ($0 != "human" ? 1 : 0, $0) < ($1 != "human" ? 1 : 0, $1) }
        let blocked = nav.count(kind: "denied")
        FlowLayout(spacing: 6) {
            FilterMenu(title: "Who", options: [("agents", "All AI agents", nav.count(who: "agents"))] + named.map { a in (a, a == "human" ? "You" : Agents.label(a), nav.count(who: a)) },
                       selection: Binding(get: { nav.who == "all" ? "" : nav.who }, set: { nav.who = $0.isEmpty ? "all" : $0 }))
            // Temporary folders are one entry; two projects with the same name say where they are.
            let folders = Dictionary(grouping: tasks.filter { $0.folder.map { !Folder.isScratch($0) } ?? false }, by: { $0.folder! }).sorted { $0.value[0].last > $1.value[0].last }
            let names = Dictionary(grouping: folders.map(\.key), by: { Folder.name($0) })
            let scratch = nav.count(project: Nav.scratch)
            FilterMenu(title: "Project", options: folders.map { f in
                let name = Folder.name(f.key)
                return (f.key, Outside.name(name, max: 40) + ((names[name]?.count ?? 0) > 1 ? " · " + Outside.name(Folder.short((f.key as NSString).deletingLastPathComponent), max: 40) : ""), nav.count(project: f.key))
            } + (scratch > 0 ? [(Nav.scratch, "Temporary folders", scratch)] : []), selection: $nav.project)
            let sessions = Dictionary(grouping: tasks.filter { $0.session != nil }, by: { $0.session! }).sorted { $0.value[0].last > $1.value[0].last }.prefix(40)
            if !sessions.isEmpty || !nav.session.isEmpty {
                FilterMenu(title: "Session", options: sessions.map { s in (s.key, sessionName(s.key, s.value), nav.count(session: s.key)) }, selection: $nav.session,
                           note: "Claude Code and Codex say which session a command came from")
            }
            let keys = Set(tasks.flatMap(\.tokens)).sorted()
            FilterMenu(title: "Key", options: keys.map { k in (k, k, nav.count(key: k)) }, selection: $nav.keyName)
            if blocked > 0 || nav.kind == "denied" {
                chip("Blocked", n: blocked, on: nav.kind == "denied", tint: Theme.blocked) { nav.kind = nav.kind == "denied" ? "all" : "denied" }
            }
            let other = nav.count(kind: "other")
            if other > 0 || nav.kind == "other" { chip("Changes and checks", n: other, on: nav.kind == "other", tint: Theme.accent) { nav.kind = nav.kind == "other" ? "all" : "other" } }
            if nav.filtering { Button("Clear") { nav.clearFilters() }.buttonStyle(LinkButton()).frame(minHeight: S(28)) }
        }
    }


    /// "“Fix the login page” · Claude Code · 14:02–14:28", or its id when it has no title.
    private func sessionName(_ id: String, _ tasks: [ActivityTask]) -> String {
        let first = tasks.map { $0.entries.last!.time }.min() ?? Date(), last = tasks.map(\.last).max() ?? Date()
        let day = Calendar.current.isDateInToday(first) ? "" : first.formatted(.dateTime.day().month(.abbreviated)) + " "
        let span = day + first.formatted(date: .omitted, time: .shortened) + "–" + last.formatted(date: .omitted, time: .shortened)
        let name = SessionNames.shared.name(id).map { "“\(Outside.shorten($0, 40))”" } ?? String(id.prefix(8))
        return "\(name) · \(tasks[0].who) · \(span)"
    }

    private func chip(_ title: String, actor: String? = nil, n: Int, on: Bool, tint: Color = Theme.accent, pick: @escaping () -> Void) -> some View {
        Button { pick(); nav.slot = nil; nav.focusSearch += 1 } label: {
            HStack(spacing: 6) {
                if let actor { ActorMark(actor: actor, size: 18) }
                Text(title).font(.ui(size: 12.5, weight: on ? .semibold : .medium)).foregroundStyle(on ? Theme.ink : Theme.soft).lineLimit(1)
                Text("\(n)").font(.ui(size: 11.5)).monospacedDigit().foregroundStyle(on ? tint : Theme.faint)
            }
            .padding(.leading, actor == nil ? 11 : 5).padding(.trailing, 11).frame(minHeight: S(28))
            .background(on ? Theme.selection : Theme.raised, in: Theme.shape)
            .overlay(Theme.shape.strokeBorder(on ? tint : Theme.line))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain).opacity(n == 0 && !on ? 0.5 : 1)
        .accessibilityLabel("\(title), \(n)").accessibilityAddTraits(on ? .isSelected : [])
    }
}

/// 24 hours, 7 days or 30: one control, three choices.
private struct RangePicker: View {
    @ObservedObject private var nav = Nav.shared
    var body: some View {
        HStack(spacing: 2) {
            ForEach([("24h", "24 hours"), ("7d", "7 days"), ("30d", "30 days")], id: \.0) { r in
                let on = nav.range == r.0
                Button { nav.pick(range: r.0); nav.focusSearch += 1 } label: {
                    Text(r.1).font(.ui(size: 12.5, weight: on ? .semibold : .medium)).foregroundStyle(on ? Theme.ink : Theme.soft)
                        .padding(.horizontal, 12).frame(minHeight: S(26))
                        .background { if on { RoundedRectangle(cornerRadius: 4, style: .continuous).fill(Theme.raised).strokeBorder(Theme.edge) } }
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain).accessibilityAddTraits(on ? .isSelected : [])
            }
        }
        .padding(2).background(Theme.field, in: Theme.shape).overlay(Theme.shape.strokeBorder(Theme.line))
        .fixedSize()
    }
}

/// Who used which key, by task. Each opens to show its commands.
struct ActivityView: View {
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared

    var body: some View {
        let tasks = nav.shownTasks
        let charted = nav.chartTasks
        let selected = nav.selected
        let days = Dictionary(grouping: tasks) { Calendar.current.startOfDay(for: $0.last) }
        ScrollViewReader { proxy in
            Scroll {
                LazyVStack(alignment: .leading, spacing: 2) {
                    PageTop(title: "Activity", text: "") { SendLogButton(); RangePicker() }.padding(.bottom, 14)
                        .help("Each session an agent or you worked in, and the keys it used. Keys themselves are never logged")
                    if let l = store.logTo, !l.places.isEmpty { LogCard(log: l).padding(.bottom, 16) }
                    if nav.loadedTasks != nil, !nav.olderFailed { ActivityBar().padding(.bottom, 16) }
                    if nav.olderFailed {
                        Blank(title: "The log could not be read", text: "Try it in a terminal: ocluso log --since \(nav.range)", failed: true) {
                            Button("Try again") { let r = nav.range; nav.pick(range: "24h"); nav.pick(range: r) }.buttonStyle(MainButton())
                        }
                        .frame(minHeight: 300)
                    } else if nav.loadedTasks == nil {
                        ProgressView().frame(maxWidth: .infinity, minHeight: 240).accessibilityLabel("Loading activity")
                    } else if charted.isEmpty, nav.filtering {
                        Blank(title: "Nothing matches") { Button("Show everything") { nav.clearFilters() }.buttonStyle(MainButton(strong: false)) }.frame(minHeight: 300)
                    } else if charted.isEmpty {
                        Blank(title: "All quiet", text: "Every time you or an AI agent uses a key through Ocluso, it shows up here. So do blocked attempts. Keys themselves are never logged.").frame(minHeight: 300)
                    } else {
                        if charted.contains(where: \.isUse) { ActivityChart(tasks: charted, range: nav.range).padding(.bottom, 6) }
                        if let from = nav.slot {
                            HStack(spacing: 10) {
                                Text("Only \(Self.span(from, nav.slotEnd, nav.range))").font(.ui(size: 13, weight: .medium)).foregroundStyle(Theme.ink)
                                Text("\(tasks.count) of \(charted.count)").font(.ui(size: 12)).monospacedDigit().foregroundStyle(Theme.soft)
                                Button("Show all") { nav.slot = nil }.buttonStyle(PillButton())
                                Spacer(minLength: 0)
                            }
                            .padding(.top, 4)
                        }
                        ForEach(days.keys.sorted(by: >), id: \.self) { day in
                            Heading(text: dayTitle(day), detail: Fmt.count((days[day] ?? []).reduce(0) { $0 + $1.used.count }, "command")).padding(.top, 14).padding(.bottom, 6)
                            ForEach(days[day] ?? []) { t in SessionRow(task: t, selected: selected == .task(t.id)).id(t.id) }
                        }
                        footnotes
                    }
                }
                .page()
            }
            .onChange(of: nav.selected) { _, s in if case .task(let id) = s { proxy.scrollTo(id) } }
        }
        .task(id: "\(nav.range) \(store.activityRevision)") {
            store.markBlockedSeen()
            await nav.loadOlder()
        }
    }

    /// What else is worth knowing about the log, said quietly at the end.
    @ViewBuilder private var footnotes: some View {
        VStack(alignment: .leading, spacing: 6) {
            if store.removedKeys > 0 {
                Text("\(store.removedKeys) \(store.removedKeys == 1 ? "key" : "keys") taken out of plain-text files so far. This number stays on your Mac. To tell others, without names: ocluso report --share")
            }
            if let l = store.logTo, l.places.isEmpty { Text("This log stays on your Mac.") }
        }
        .font(.ui(size: 12)).foregroundStyle(Theme.faint).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
        .padding(.top, 22)
    }

    /// "16:00 to 17:00", or the day.
    static func span(_ from: Date, _ to: Date?, _ range: String) -> String {
        guard range == "24h", let to else { return from.formatted(.dateTime.weekday(.wide).day().month(.wide)) }
        return "\(from.formatted(date: .omitted, time: .shortened)) to \(to.formatted(date: .omitted, time: .shortened))"
    }

    private func dayTitle(_ d: Date) -> String {
        if Calendar.current.isDateInToday(d) { return "Today" }
        if Calendar.current.isDateInYesterday(d) { return "Yesterday" }
        return d.formatted(.dateTime.weekday(.wide).day().month(.wide))
    }
}

/// Commands with a key over the period, as slim bars split by who, session, key or project.
/// Hover a part of a bar for what it was; click a bar to list only that hour or day; click a name to filter by it.
struct ActivityChart: View {
    let tasks: [ActivityTask]
    let range: String
    @ObservedObject private var nav = Nav.shared
    @ObservedObject private var names = SessionNames.shared
    @State private var over: Over?

    /// `hovering` is for previews: a part shown as if the pointer were on it.
    init(tasks: [ActivityTask], range: String, hovering: Over? = nil) {
        self.tasks = tasks
        self.range = range
        _over = State(initialValue: hovering)
    }

    /// What the pointer is on: a part of a bar, or (group nil) the blocked mark above it.
    struct Over: Equatable { let slot: Int; let group: String? }
    private struct Part { var commands = 0; var blocked = 0; var keys: [String: Int] = [:] }
    private struct Slot: Identifiable {
        let id: Int
        let start: Date
        var parts: [String: Part] = [:]
        var total: Int { parts.values.reduce(0) { $0 + $1.commands } }
        var blocked: Int { parts.values.reduce(0) { $0 + $1.blocked } }
    }
    static let splits = [("who", "Who"), ("session", "Session"), ("key", "Key"), ("project", "Project")]
    private static let palette: [Color] = [Theme.hex(0x2CC4AE), Theme.hex(0xE8825F), Theme.hex(0x4F8EEA), Theme.hex(0xD9A23A)]
    private static let other = "\u{1}other"

    /// Each command counts once per group; split by key, once per key it used.
    private func groups(_ e: AuditEntry, _ t: ActivityTask) -> [(id: String, label: String)] {
        switch nav.split {
        case "session":
            guard let s = t.session else { return [("", "No session")] }
            return [(s, (names.name(s).map { "“\(Outside.shorten($0, 36))”" } ?? String(s.prefix(8))) + " · " + t.who)]
        case "key": return (e.tokens ?? []).isEmpty ? [("", "No key")] : (e.tokens ?? []).map { ($0, $0) }
        case "project": return [(t.folder ?? "", t.folder.map { Outside.name(Folder.name($0), max: 40) } ?? "No folder")]
        default: return [(t.actor, t.who)]
        }
    }

    private var data: (slots: [Slot], order: [String], labels: [String: String]) {
        let cal = Calendar.current
        let (unit, n): (Calendar.Component, Int) = range == "24h" ? (.hour, 25) : (.day, range == "7d" ? 7 : 30)
        let now = cal.dateInterval(of: unit, for: Date())?.start ?? Date()
        var slots = (0..<n).map { i in Slot(id: i, start: cal.date(byAdding: unit, value: i - n + 1, to: now) ?? now) }
        var labels: [String: String] = [:]
        var totals: [String: Int] = [:]
        for t in tasks where t.isUse {
            for e in t.entries where e.event == "access" || e.event == "denied" {
                guard let i = slots.lastIndex(where: { $0.start <= e.time }) else { continue }
                for g in groups(e, t) {
                    labels[g.id] = g.label
                    var p = slots[i].parts[g.id] ?? Part()
                    if e.event == "denied" { p.blocked += 1 } else {
                        p.commands += 1
                        totals[g.id, default: 0] += 1
                        for k in e.tokens ?? [] { p.keys[k, default: 0] += 1 }
                    }
                    slots[i].parts[g.id] = p
                }
            }
        }
        // The four with most commands get a colour; the rest are Other.
        let ranked = labels.keys.sorted { (totals[$0] ?? 0, labels[$1] ?? "") > (totals[$1] ?? 0, labels[$0] ?? "") }
        let shown = Array(ranked.prefix(ranked.count > 5 ? 4 : 5))
        if ranked.count > shown.count {
            labels[Self.other] = "Other"
            for i in slots.indices {
                var o = Part()
                for (g, p) in slots[i].parts where !shown.contains(g) {
                    o.commands += p.commands; o.blocked += p.blocked
                    for (k, c) in p.keys { o.keys[k, default: 0] += c }
                    slots[i].parts[g] = nil
                }
                if o.commands + o.blocked > 0 { slots[i].parts[Self.other] = o }
            }
            return (slots, shown + [Self.other], labels)
        }
        return (slots, shown, labels)
    }

    /// Split by who, Claude Code keeps the orange of its mark and you the blue used for you elsewhere;
    /// the others take the next colours in turn.
    private func color(_ g: String, _ order: [String]) -> Color {
        if g == Self.other { return Theme.faint }
        let own: [String: Color] = nav.split == "who" ? ["claude-code": Self.palette[1], "human": Self.palette[2]] : [:]
        if let c = own[g] { return c }
        let free = Self.palette.filter { c in !own.values.contains(c) }
        let rest = order.filter { $0 != Self.other && own[$0] == nil }
        return free[(rest.firstIndex(of: g) ?? 0) % free.count]
    }

    var body: some View {
        let d = data
        let top = CGFloat(max(d.slots.map(\.total).max() ?? 0, 4))
        let sums = Dictionary(uniqueKeysWithValues: d.order.map { g in (g, d.slots.reduce(0) { $0 + ($1.parts[g]?.commands ?? 0) }) })
        let blocked = d.slots.reduce(0) { $0 + $1.blocked }
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .firstTextBaseline, spacing: 14) {
                FlowLayout(spacing: 12) {
                    ForEach(d.order, id: \.self) { g in legend(d.labels[g] ?? g, sums[g] ?? 0, color(g, d.order), id: g) }
                    if blocked > 0 {
                        HStack(spacing: 4) { Diamond(); Text("\(blocked) blocked") }
                            .font(.ui(size: 12, weight: .medium)).foregroundStyle(Theme.soft).fixedSize()
                    }
                }
                Spacer(minLength: 8)
                Picker("Split by", selection: $nav.split) { ForEach(Self.splits, id: \.0) { Text($0.1).tag($0.0) } }
                    .pickerStyle(.menu).labelsHidden().fixedSize().help("What the bars are split by")
            }
            VStack(spacing: 5) {
                HStack(alignment: .bottom, spacing: range == "30d" ? 3 : (range == "7d" ? 10 : 4)) {
                    ForEach(d.slots) { x in column(x, d, top: top) }
                }
                .frame(height: plotHeight)
                HStack {
                    Text(label(d.slots.first!.start))
                    Spacer()
                    Text(label(d.slots[d.slots.count / 2].start))
                    Spacer()
                    Text(range == "24h" ? "now" : "today")
                }
                .font(.ui(size: 11)).monospacedDigit().foregroundStyle(Theme.faint).accessibilityHidden(true)
            }
        }
        .padding(16)
        .card()
    }

    /// A day is a thin strip; a week or a month gets room for its shape.
    private var plotHeight: CGFloat { range == "24h" ? 52 : 104 }

    private func legend(_ name: String, _ n: Int, _ c: Color, id: String) -> some View {
        Button {
            guard id != Self.other else { return }
            switch nav.split {
            case "session": nav.session = nav.session == id ? "" : id
            case "key": nav.keyName = nav.keyName == id ? "" : id
            case "project": nav.project = nav.project == id ? "" : id
            default: nav.who = nav.who == id ? "all" : id
            }
        } label: {
            HStack(spacing: 6) {
                RoundedRectangle(cornerRadius: 2).fill(c).frame(width: 9, height: 9)
                Text(name).foregroundStyle(Theme.ink).lineLimit(1).truncationMode(.middle)
                Text("\(n)").foregroundStyle(Theme.soft).monospacedDigit()
            }
            .font(.ui(size: 12, weight: .medium)).frame(maxWidth: S(260), alignment: .leading).fixedSize(horizontal: false, vertical: true).contentShape(Rectangle())
        }
        .buttonStyle(.plain).help(id == Self.other ? "The rest, together" : "Show only \(name). Click again for everything")
    }

    @ViewBuilder private func column(_ x: Slot, _ d: (slots: [Slot], order: [String], labels: [String: String]), top: CGFloat) -> some View {
        let picked = nav.slot == x.start
        let i = x.id, n = d.slots.count
        VStack(spacing: 2) {
            Spacer(minLength: 0)
            if x.blocked > 0 {
                Diamond().padding(.bottom, 1)
                    .onHover { over = $0 ? Over(slot: i, group: nil) : (over == Over(slot: i, group: nil) ? nil : over) }
            }
            ForEach(d.order.reversed(), id: \.self) { g in
                if let p = x.parts[g], p.commands > 0 {
                    let on = over == Over(slot: i, group: g)
                    RoundedRectangle(cornerRadius: 3, style: .continuous).fill(color(g, d.order))
                        .frame(width: barWidth, height: max(3, (plotHeight - 20) * CGFloat(p.commands) / top - 2))
                        .opacity(over == nil || on ? 1 : 0.45)
                        .onHover { over = $0 ? Over(slot: i, group: g) : (on ? nil : over) }
                }
            }
            if x.total == 0 { Rectangle().fill(Theme.line).frame(width: barWidth, height: 1) }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .bottom)
        .background(picked ? Theme.selection : .clear, in: RoundedRectangle(cornerRadius: 5, style: .continuous))
        .opacity(nav.slot == nil || picked ? 1 : 0.35)
        .contentShape(Rectangle())
        .onTapGesture { if x.total + x.blocked > 0 { nav.pick(slot: x.start) } }
        .overlay(alignment: i < n / 3 ? .topLeading : (i > n * 2 / 3 ? .topTrailing : .top)) {
            if let o = over, o.slot == i { tip(x, o.group, d.labels, d.order).fixedSize().allowsHitTesting(false) }
        }
        .zIndex(over?.slot == i ? 1 : 0)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("\(span(x.start)): \(Fmt.count(x.total, "command"))" + (x.blocked > 0 ? ", \(x.blocked) blocked" : ""))
        .accessibilityAddTraits(picked ? [.isButton, .isSelected] : .isButton)
        .accessibilityAction { nav.pick(slot: x.start) }
    }

    private var barWidth: CGFloat { range == "30d" ? 8 : (range == "7d" ? 22 : 10) }

    /// What a part of a bar stands for: who or what, when, how many, with which keys.
    private func tip(_ x: Slot, _ group: String?, _ labels: [String: String], _ order: [String]) -> some View {
        let ids: [String] = group.map { [$0] } ?? order.filter { (x.parts[$0]?.blocked ?? 0) > 0 }
        return VStack(alignment: .leading, spacing: 3) {
            Text(span(x.start)).font(.ui(size: 11)).foregroundStyle(Theme.soft).monospacedDigit()
            ForEach(ids, id: \.self) { g in
                let p = x.parts[g] ?? Part()
                HStack(spacing: 6) {
                    if group == nil { Diamond() } else { RoundedRectangle(cornerRadius: 2).fill(color(g, order)).frame(width: 8, height: 8) }
                    Text(labels[g] ?? g).font(.ui(size: 12, weight: .semibold)).foregroundStyle(Theme.ink).lineLimit(1)
                }
                if group != nil {
                    Text(Fmt.count(p.commands, "command") + keys(p)).font(.ui(size: 12)).foregroundStyle(Theme.ink)
                }
                if p.blocked > 0 { Text("\(p.blocked) blocked").font(.ui(size: 12, weight: .medium)).foregroundStyle(Theme.blocked) }
            }
            if group != nil { Text("Click for only these commands").font(.ui(size: 11)).foregroundStyle(Theme.faint) }
        }
        .padding(.horizontal, 10).padding(.vertical, 8)
        .background(Theme.raised, in: RoundedRectangle(cornerRadius: 7, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 7, style: .continuous).strokeBorder(Theme.edge))
        .offset(y: -8)
    }

    private func keys(_ p: Part) -> String {
        guard nav.split != "key", !p.keys.isEmpty else { return "" }
        let k = p.keys.sorted { ($0.value, $1.key) > ($1.value, $0.key) }.map(\.key)
        return " with " + k.prefix(3).joined(separator: ", ") + (k.count > 3 ? " and \(k.count - 3) more" : "")
    }

    private func label(_ d: Date) -> String { range == "24h" ? d.formatted(date: .omitted, time: .shortened) : Fmt.short(d) }
    private func span(_ d: Date) -> String {
        guard range == "24h", let end = Calendar.current.date(byAdding: .hour, value: 1, to: d) else { return d.formatted(.dateTime.weekday(.wide).day().month(.wide)) }
        return d.formatted(date: .omitted, time: .shortened) + "–" + end.formatted(date: .omitted, time: .shortened)
    }
}

/// "Claude Code in ~/api   3 commands, 1 blocked", opening to its commands.
struct TaskRow: View {
    let task: ActivityTask
    let selected: Bool
    @ObservedObject private var nav = Nav.shared
    @ObservedObject private var names = SessionNames.shared
    @State private var over = false

    var body: some View {
        let open = nav.expanded.contains(task.id)
        VStack(alignment: .leading, spacing: 0) {
            Button { nav.select(.task(task.id)); nav.toggle(task.id); nav.focusSearch += 1 } label: {
                HStack(spacing: 11) {
                    ActorMark(actor: task.mark)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(task.title).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Theme.ink).lineLimit(1).truncationMode(.middle)
                        HStack(spacing: 0) {
                            if let n = names.name(task.session) { Text("“\(n)”  ").foregroundStyle(Theme.ink) }
                            Text(task.summary).foregroundStyle(task.blocked.isEmpty ? Theme.soft : Theme.warn)
                            if task.isUse, !task.tokens.isEmpty { Text("  with " + task.tokens.prefix(2).joined(separator: ", ") + (task.tokens.count > 2 ? " and \(task.tokens.count - 2) more" : "")).foregroundStyle(Theme.soft) }
                        }
                        .font(.ui(size: 12)).lineLimit(1).frame(height: task.summary.isEmpty && names.name(task.session) == nil ? 0 : nil)
                    }
                    Spacer(minLength: 8)
                    Text(task.last.formatted(date: .omitted, time: .shortened)).font(.ui(size: 12)).monospacedDigit().foregroundStyle(Theme.soft).fixedSize()
                    Image(systemName: "chevron.right").font(.ui(size: 10, weight: .bold)).foregroundStyle(Theme.soft).rotationEffect(.degrees(open ? 90 : 0)).frame(width: 12)
                }
                .padding(.horizontal, 8).frame(minHeight: S(46)).contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityElement(children: .ignore)
            .accessibilityLabel("\(task.title), \(task.summary), \(Fmt.ago(task.last))").accessibilityAddTraits(selected ? [.isButton, .isSelected] : .isButton)
            .accessibilityValue(open ? "open" : "closed")
            .accessibilityAction { nav.toggle(task.id) }
            if open {
                TaskEntries(task: task).padding(.leading, 43).padding(.trailing, 14).padding(.bottom, 10)
            }
        }
        .background(selected ? Theme.selection : (over ? Theme.hover : .clear), in: Theme.shape)
        .onHover { over = $0 }.padding(.horizontal, -8)
    }
}

struct TaskEntries: View {
    let task: ActivityTask
    @State private var all = false
    var body: some View {
        VStack(alignment: .leading, spacing: 7) {
            ForEach(all ? task.entries : Array(task.entries.prefix(12))) { EntryRow(e: $0) }
            HStack(spacing: 14) {
                if task.entries.count > 12, !all { Button("\(task.entries.count - 12) more") { all = true }.buttonStyle(LinkButton()) }
                if task.isUse, let r = task.entries.first?.ref {
                    Button { Nav.shared.open(.trace(r)) } label: { MoreLabel("Trace this session") }.buttonStyle(LinkButton())
                        .help("Every command of the session on a line of time, with what was blocked and what got through")
                }
            }
            .padding(.top, 2)
        }
    }
}

struct EntryRow: View {
    let e: AuditEntry
    var body: some View {
        let blocked = e.event == "denied"
        let failed = e.exit != nil && e.exit != "exit 0"
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Image(systemName: blocked ? "hand.raised" : (failed ? "xmark" : "checkmark")).font(.ui(size: 9.5, weight: .bold))
                .foregroundStyle(blocked || failed ? Theme.warn : Theme.good).frame(width: 14)
                .accessibilityLabel(blocked ? "Blocked" : (failed ? "Failed" : "Done")).opacity(blocked || e.exit != nil || e.event != "access" ? 1 : 0)
            VStack(alignment: .leading, spacing: 2) {
                if let c = e.command, !c.isEmpty {
                    Text(c).font(.ui(size: 12, design: .monospaced)).foregroundStyle(Theme.ink).lineLimit(3).textSelection(.enabled)
                } else if let t = e.tokens, !t.isEmpty {
                    Text(t.joined(separator: ", ")).font(.ui(size: 12.5)).foregroundStyle(Theme.ink).lineLimit(2)
                }
                let d = detail(blocked)
                if !d.isEmpty { Text(d).font(.ui(size: 12)).foregroundStyle(blocked ? Theme.warn : Theme.soft).lineLimit(3) }
            }
            .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 8)
            Text([failed ? e.exit : nil, (e.took ?? e.duration_ms).flatMap { $0 > 0 ? Fmt.took($0) : nil }, e.time.formatted(date: .omitted, time: .shortened)].compactMap { $0 }.joined(separator: "  "))
                .font(.ui(size: 12)).monospacedDigit().foregroundStyle(Theme.soft).fixedSize().help(e.time.formatted(date: .abbreviated, time: .standard) + (e.parent.map { ", started by \($0)" } ?? ""))
            if let r = e.ref {
                Button(blocked ? "Why?" : "Trace") { Nav.shared.open(.trace(r)) }.buttonStyle(LinkButton()).fixedSize()
                    .help(blocked ? "Why it was blocked, and whether it got through later" : "Why it got the key, how it ended, and what came after")
            }
        }
        .accessibilityElement(children: .combine)
    }

    private func detail(_ blocked: Bool) -> String {
        if blocked { return "Blocked: \(e.reason)" }
        var parts: [String] = []
        if let h = e.hosts, !h.isEmpty { parts.append(Fmt.wentTo(h)) }
        if e.event != "access", let r = e.result, !r.isEmpty { parts.append(r.replacingOccurrences(of: "valid: ", with: "Works: ").replacingOccurrences(of: "inWorks: ", with: "Doesn't work: ")) }
        if let h = e.hidden, h > 0 { parts.append("The key showed up in the output \(h == 1 ? "once" : "\(h) times") and was hidden") }
        if let cwd = e.cwd, let f = Optional(Folder.short(cwd)), e.event == "access" || e.event == "denied", f.split(separator: "/").count > 3 { parts.append(f) }
        return parts.joined(separator: ". ")
    }
}

/// A session on the timeline: when it ended on the left, then who worked where, with which keys. Opens to its commands.
struct SessionRow: View {
    let task: ActivityTask
    let selected: Bool
    @ObservedObject private var nav = Nav.shared
    @ObservedObject private var names = SessionNames.shared
    @State private var over = false

    var body: some View {
        let open = nav.expanded.contains(task.id)
        let live = task.isUse && Date().timeIntervalSince(task.last) < 150
        let stopped = task.isUse && task.used.isEmpty && !task.blocked.isEmpty
        HStack(alignment: .top, spacing: 12) {
            Text(task.last.formatted(date: .omitted, time: .shortened)).font(.ui(size: 12)).monospacedDigit().foregroundStyle(Theme.soft)
                .frame(width: S(52), alignment: .trailing).padding(.top, 12)
            VStack(alignment: .leading, spacing: 0) {
                Button { nav.select(.task(task.id)); nav.toggle(task.id); nav.focusSearch += 1 } label: {
                    HStack(spacing: 10) {
                        ActorMark(actor: task.mark, size: 22)
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                if live { Text("now").font(.ui(size: 11, weight: .semibold)).foregroundStyle(Theme.accent).padding(.horizontal, 6).frame(minHeight: S(18)).overlay(Theme.shape.strokeBorder(Theme.accent.opacity(0.6))) }
                                if let n = names.name(task.session) { Text("“\(n)”").foregroundStyle(Theme.ink).lineLimit(1).layoutPriority(1) }
                                Text(names.name(task.session) == nil ? task.title : "\(task.who)" + (task.place.map { " · \(Folder.name($0))" } ?? "")).foregroundStyle(names.name(task.session) == nil ? Theme.ink : Theme.soft).lineLimit(1).truncationMode(.middle)
                            }
                            .font(.ui(size: 13, weight: .semibold))
                            summary.font(.ui(size: 12)).lineLimit(1)
                        }
                        Spacer(minLength: 8)
                        Image(systemName: "chevron.right").font(.ui(size: 10, weight: .bold)).foregroundStyle(Theme.soft).rotationEffect(.degrees(open ? 90 : 0)).frame(width: 12)
                    }
                    .padding(.horizontal, 12).frame(minHeight: S(50)).contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityElement(children: .ignore)
                .accessibilityLabel("\(task.title), \(line), \(Fmt.ago(task.last))").accessibilityAddTraits(selected ? [.isButton, .isSelected] : .isButton)
                .accessibilityValue(open ? "open" : "closed")
                .accessibilityAction { nav.toggle(task.id) }
                if open {
                    Hairline()
                    TaskEntries(task: task).padding(.horizontal, 14).padding(.vertical, 10)
                }
            }
            .background(selected ? Theme.selection : (over ? Theme.hover : Theme.bg))
            .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(stopped ? Theme.blocked.opacity(0.7) : (selected ? Theme.accent : Theme.line), lineWidth: 1))
            .onHover { over = $0 }
        }
        .padding(.bottom, 8)
    }

    /// The line, with only what was blocked in red.
    private var summary: Text {
        let parts = line.components(separatedBy: " · ")
        return parts.enumerated().reduce(Text("")) { t, p in
            let red = p.element.hasSuffix("blocked") || p.element.hasPrefix("Blocked")
            return t + Text(p.offset > 0 ? " · " : "").foregroundColor(Theme.soft) + Text(p.element).foregroundColor(red ? Theme.blocked : Theme.soft)
        }
    }

    /// "23 commands with GITHUB_TOKEN, STRIPE_KEY · 1 blocked", or what a check or change found.
    private var line: String {
        guard task.isUse else { return task.summary.isEmpty ? Fmt.ago(task.last) : KeyWords.sentence(task.summary) }
        var parts: [String] = []
        if !task.used.isEmpty {
            let keys = task.tokens
            parts.append(Fmt.count(task.used.count, "command") + (keys.isEmpty ? "" : " with " + keys.prefix(2).joined(separator: ", ") + (keys.count > 2 ? " and \(keys.count - 2) more" : "")))
        }
        if !task.blocked.isEmpty {
            let what = task.blocked.first.flatMap { $0.tokens?.first }.map { " from \($0)" } ?? ""
            parts.append(task.used.isEmpty ? "Blocked\(what)" + (task.blocked.count > 1 ? ", \(task.blocked.count) times" : "") : "\(task.blocked.count) blocked")
        }
        if task.failed > 0 { parts.append("\(task.failed) failed") }
        return parts.joined(separator: " · ")
    }
}
