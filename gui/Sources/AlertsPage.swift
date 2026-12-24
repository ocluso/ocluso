import SwiftUI

/// Alerts, words first: what there is to answer, grouped as before (one program, key and company make one alert
/// with one answer); with nothing to answer, what an alert is. Then what was stopped today, which needs no
/// answer, and what you answered this week.
struct AlertsPage: View {
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var watch = AlertWatch.shared
    @ObservedObject private var nav = Nav.shared
    @State private var answered: [AlertsResponse.Item]?
    @State private var allowed: [AlertsResponse.Allow] = []
    @State private var older = false
    @State private var working = false
    /// Every alert to answer is listed, not only the newest ten.
    @State private var all = false
    /// How many rows show before "Show all".
    static let first = 10

    var body: some View {
        let open = Self.groups(watch.items.filter { $0.open != false })
        TimelineView(.periodic(from: .now, by: 60)) { t in
            Scroll {
                VStack(alignment: .leading, spacing: 16) {
                    MapHeadline(text: open.isEmpty ? "Nothing to answer." : "", warn: open.isEmpty ? nil : open.count == 1 ? "1 alert to answer." : "\(open.count) alerts to answer.")
                    if open.isEmpty { what } else { list(open) }
                    stopped(now: t.date)
                    done(now: t.date)
                    foot
                    if !open.isEmpty || !(answered ?? []).isEmpty {
                        PageHint("alerts", "Answer once for a whole company: \u{201C}Fine: all AWS for tofu\u{201D} covers its other services from then on.")
                    }
                }
                .page()
            }
        }
        .task(id: watch.items.count) {
            // One alert is open from the start: there is nothing else to look at.
            if open.count == 1, watch.opened == nil { watch.opened = open[0][0].id }
            await load()
        }
    }

    private func load() async {
        let r = await CLI.run(["alerts", "--all", "--json"], timeout: 20).json(AlertsResponse.self)
        answered = r?.alerts ?? []
        allowed = r?.allowed ?? []
    }

    /// Alerts of one group together, newest first; an alert without a group alone. The Alerts tab counts these
    /// too, so it and the headline say one number.
    static func groups(_ items: [AlertsResponse.Item]) -> [[AlertsResponse.Item]] {
        var out: [[AlertsResponse.Item]] = []
        var at: [String: Int] = [:]
        for a in items.sorted(by: { $0.at > $1.at }) {
            if let g = a.group, let i = at[g] { out[i].append(a) } else { at[a.group ?? a.id] = out.count; out.append([a]) }
        }
        return out
    }

    // MARK: What an alert is

    /// An agent, a key, and a place the key never went: the question Ocluso asks.
    private var what: some View {
        let words = VStack(alignment: .leading, spacing: 2) {
            Text("An alert is a question.").font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink)
            Text("When a program uses a key for the first time, or a command that has a key reaches an address it never reached, Ocluso asks whether that was you.")
                .font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
        }
        return Group {
            if nav.width >= 900 { HStack(spacing: 18) { AlertPicture(); words } } else { VStack(alignment: .leading, spacing: 12) { AlertPicture(); words } }
        }
        .padding(.horizontal, 18).padding(.vertical, 16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Palette.box, in: HomeTiles.shape)
        .overlay(HomeTiles.shape.strokeBorder(Palette.separator))
    }

    // MARK: Stopped today

    /// What Home counts as stopped or refused in the last 24 hours, a line each. They need no answer.
    @ViewBuilder private func stopped(now: Date) -> some View {
        let from = now.addingTimeInterval(-86400)
        let all = store.activity.filter { $0.event == "denied" && !$0.peopleOnly && $0.time >= from && $0.time < now }.sorted { $0.time > $1.time }
        if !all.isEmpty {
            let onlyGuard = all.allSatisfy { ($0.result ?? "").hasPrefix("guard: ") }
            VStack(alignment: .leading, spacing: 8) {
                Text(onlyGuard ? "Stopped today" : "Stopped or refused today").font(.ui(size: 17, weight: .semibold)).foregroundStyle(Palette.ink).accessibilityAddTraits(.isHeader)
                VStack(spacing: 0) {
                    ForEach(Array(all.prefix(5).enumerated()), id: \.element.id) { i, e in
                        if i > 0 { Hairline() }
                        HStack(spacing: 12) {
                            Text(HistoryPage.who(e)).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(1).frame(width: S(nav.width >= 900 ? 220 : 150), alignment: .leading)
                            // A refusal the log has no command for is "A request", not the log's word "denied".
                            ((HistoryPage.command(e) == e.event ? Text("A request") : Text(HistoryPage.command(e)).font(.mono(size: 13))).foregroundColor(Palette.ink) + Text(" \u{00B7} " + Self.why(e)).foregroundColor(Palette.soft))
                                .font(.ui(size: 13)).lineLimit(1).truncationMode(.tail).frame(maxWidth: .infinity, alignment: .leading)
                            Text(Lanes.clock(e.time)).font(.ui(size: 11.5)).monospacedDigit().foregroundStyle(Palette.faint).fixedSize()
                            Button("Why?") { nav.showHistory(event: "Stopped", open: e.id) }.buttonStyle(HomeButton())
                                .accessibilityLabel("Why \(HistoryPage.command(e)) was stopped").help("Opens it in History")
                        }
                        .padding(.horizontal, 16).frame(minHeight: S(44))
                    }
                }
                .background(Palette.box, in: HomeTiles.shape)
                .overlay(HomeTiles.shape.strokeBorder(Palette.separator))
                HStack(spacing: 4) {
                    Text("These need no answer.").foregroundStyle(Palette.faint)
                    if all.count > 5 { Button("All \(all.count) in History") { nav.showHistory(event: "Stopped") }.buttonStyle(.plain).foregroundStyle(Palette.mint) }
                }
                .font(.ui(size: 11.5))
            }
        }
    }

    /// "stopped: prints a key", "refused by the provider".
    static func why(_ e: AuditEntry) -> String {
        let r = e.result ?? ""
        if r.hasPrefix("guard: ") { return "stopped: " + Outside.text(String(r.dropFirst(7)), max: 60) }
        let (words, _) = HistoryPage.result(e, kind: .stopped)
        let more = words == "Stopped" ? HistoryPage.reason(e) : ""
        return words.prefix(1).lowercased() + words.dropFirst() + (more.isEmpty ? "" : ": " + Prose.lower(more))
    }

    // MARK: Answered

    /// What you answered in the last seven days, and what you allowed for a whole company, which can be taken back.
    @ViewBuilder private func done(now: Date) -> some View {
        let all = Self.groups((answered ?? []).filter { $0.open == false })
        let week = all.filter { $0[0].last >= now.addingTimeInterval(-7 * 86400) }
        let list = older ? all : week
        if !list.isEmpty || !allowed.isEmpty {
            VStack(alignment: .leading, spacing: 8) {
                Text(older ? "Answered" : "Answered this week").font(.ui(size: 17, weight: .semibold)).foregroundStyle(Palette.ink).accessibilityAddTraits(.isHeader)
                VStack(spacing: 0) {
                    ForEach(Array(allowed.enumerated()), id: \.element.id) { i, a in
                        if i > 0 { Hairline() }
                        row(name: Outside.name(a.program, max: 40), says: Text("may reach \(Outside.name(a.label, max: 30))\u{2019}s own services with ") + Text(a.token).font(.mono(size: 13)),
                            verdict: "Fine from now on", when: a.at) {
                            Button("Undo") { Task { await undo(a) } }.buttonStyle(.plain).foregroundStyle(Palette.mint).disabled(working)
                                .help("A new address there gets an alert again").accessibilityLabel("Undo: \(a.program) with \(a.token) at \(a.label)")
                        }
                    }
                    ForEach(Array(list.enumerated()), id: \.element.first!.id) { i, g in
                        if i > 0 || !allowed.isEmpty { Hairline() }
                        let a = g[0]
                        row(name: a.name + (a.project.map { " \u{00B7} " + $0 } ?? ""), says: Text(Self.did(g)), verdict: "Answered", when: a.last) { EmptyView() }
                    }
                }
                .background(Palette.box, in: HomeTiles.shape)
                .overlay(HomeTiles.shape.strokeBorder(Palette.separator))
                if all.count > week.count {
                    Button(older ? "Only this week" : "\(all.count - week.count) older") { older.toggle() }.buttonStyle(.plain)
                        .font(.ui(size: 11.5)).foregroundStyle(Palette.mint)
                }
            }
        }
    }

    /// "used GITHUB_TOKEN for the first time", "reached 13 new AWS addresses with GITHUB_TOKEN".
    static func did(_ g: [AlertsResponse.Item]) -> String {
        let a = g[0]
        if g.count > 1 { return "reached \(g.count) new \(Outside.name(a.owner?.label ?? "", max: 30)) addresses with \(a.keys)" }
        switch a.kind {
        case "new": return "used \(a.keys) for the first time"
        case "host": return "reached \(Outside.name(a.host ?? "a new host", max: 60)) with \(a.keys)"
        case "refused": return "was stopped"
        default: return a.title
        }
    }

    private func row<Trailing: View>(name: String, says: Text, verdict: String, when: Date, @ViewBuilder trailing: () -> Trailing) -> some View {
        HStack(spacing: 12) {
            Text(name).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(1).frame(width: S(nav.width >= 900 ? 170 : 100), alignment: .leading)
            says.font(.ui(size: 13)).foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.tail).frame(maxWidth: .infinity, alignment: .leading)
            Text(verdict).font(.ui(size: 13)).foregroundStyle(Palette.soft).lineLimit(1).fixedSize()
            Text(Self.day(when)).font(.ui(size: 11.5)).foregroundStyle(Palette.faint).frame(width: S(64), alignment: .trailing)
            trailing().font(.ui(size: 13)).frame(width: S(44), alignment: .trailing)
        }
        .padding(.horizontal, 16).frame(minHeight: S(42))
        .accessibilityElement(children: .contain)
    }

    /// "Today", "Mon", "3 Dec".
    static func day(_ d: Date) -> String {
        if Calendar.current.isDateInToday(d) { return "Today" }
        return d.timeIntervalSinceNow > -6 * 86400 ? d.formatted(.dateTime.weekday(.abbreviated)) : d.formatted(.dateTime.day().month(.abbreviated))
    }

    private func undo(_ a: AlertsResponse.Allow) async {
        working = true
        defer { working = false }
        let r = await store.perform(["alerts", "allowed", "--remove", a.id])
        if r.ok { await load() }
    }

    private var foot: some View {
        FlowRow(spacing: 18) {
            HStack(spacing: 4) {
                Text("Ocluso learns for three days before something new is news.").foregroundStyle(Palette.faint)
                InfoDot("Hosts of one program, one key and one company make one alert, so one answer covers them all. Ocluso only sees what goes through it.")
            }
            .fixedSize()
            SettingsLink { Text("What it tells you about\u{2026}").foregroundStyle(Palette.mint) }.buttonStyle(.plain)
                .simultaneousGesture(TapGesture().onEnded { UserDefaults.standard.set("alerts", forKey: "settingsTab") })
                .fixedSize()
        }
        .font(.ui(size: 11.5))
    }

    // MARK: Open

    /// The alerts to answer, a row each, the newest first. A row opens in place with what happened and its
    /// answers: sixty alerts are sixty rows, of which ten show until you ask for the rest.
    @ViewBuilder private func list(_ open: [[AlertsResponse.Item]]) -> some View {
        let shown = all ? open : Array(open.prefix(Self.first))
        VStack(spacing: 0) {
            ForEach(Array(shown.enumerated()), id: \.element.first!.id) { i, g in
                if i > 0 { Hairline() }
                row(g)
            }
        }
        .background(Palette.box, in: HomeTiles.shape)
        .overlay(HomeTiles.shape.strokeBorder(Palette.separator))
        if open.count > Self.first {
            Button(all ? "Show the newest \(Self.first)" : "Show all \(open.count)") { withMotion { all.toggle() } }.buttonStyle(.plain)
                .font(.ui(size: 11.5)).foregroundStyle(Palette.mint)
        }
    }

    static func mark(_ a: AlertsResponse.Item) -> HistoryPage.Kind {
        ["refused", "touch-id", "protection"].contains(a.kind) || a.isKeychainRead || a.wasRefused ? .stopped : a.kind == "host" ? .newPlace : .asked
    }

    /// "Tofu reached 13 new AWS addresses" for a group, else the alert's own title.
    static func title(_ g: [AlertsResponse.Item]) -> String {
        let a = g[0]
        return g.count > 1 ? "\(a.program) reached \(g.count) new \(Outside.name(a.owner?.label ?? "", max: 30)) addresses" : a.title
    }

    private func row(_ g: [AlertsResponse.Item]) -> some View {
        let a = g[0]
        let isOpen = g.contains { $0.id == watch.opened }
        return VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 12) {
                HistoryMark(kind: Self.mark(a)).frame(width: 12)
                Text(Self.title(g)).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink)
                    .lineLimit(isOpen ? nil : 2).fixedSize(horizontal: false, vertical: true).frame(maxWidth: .infinity, alignment: .leading)
                Text(Calendar.current.isDateInToday(a.at) ? Lanes.clock(a.at) : Self.day(a.at)).font(.ui(size: 11.5)).monospacedDigit().foregroundStyle(Palette.faint).fixedSize()
                if isOpen, a.kind == "host" || a.kind == "new" || a.kind == "remote" { MapLink(title: "Its page") { nav.open(.alert(a.id)) } }
                Button(isOpen ? "Close" : "Answer") { withMotion(.easeOut(duration: 0.2)) { watch.opened = isOpen ? nil : a.id } }.buttonStyle(HomeButton())
                    .accessibilityLabel("\(isOpen ? "Close" : "Answer"): \(Self.title(g))")
            }
            .padding(.horizontal, 16).padding(.vertical, 6).frame(minHeight: S(44))
            if isOpen {
                Group {
                    if g.count > 1 { AlertGroupDetail(items: g) } else { AlertDetail(item: a) }
                }
                .transition(.opacity)
            }
        }
        .accessibilityElement(children: .contain)
    }
}

/// An agent → a key ⇢ a new place: the picture of an alert.
struct AlertPicture: View {
    var body: some View {
        HStack(spacing: 0) {
            box("An agent", fill: Palette.window, edge: Palette.separator)
            Rectangle().fill(Palette.mintFill).frame(width: S(40), height: 3)
            box("A key", fill: Palette.mintBg, edge: Palette.mintFill)
            Line().stroke(Palette.blue, style: StrokeStyle(lineWidth: 3, dash: [5, 5])).frame(width: S(34), height: 3)
            box("New place ?", fill: Palette.window, edge: Palette.blue, dashed: true)
        }
        .fixedSize()
        .accessibilityElement().accessibilityLabel("An agent uses a key, which reaches a place Ocluso has not seen before")
    }

    private func box(_ text: String, fill: Color, edge: Color, dashed: Bool = false) -> some View {
        Text(text).font(.ui(size: 13)).foregroundStyle(Palette.ink).padding(.horizontal, 14).frame(height: S(40))
            .background(fill, in: RoundedRectangle(cornerRadius: 9, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 9, style: .continuous).strokeBorder(edge, style: StrokeStyle(lineWidth: 1, dash: dashed ? [5, 4] : [])))
    }

    private struct Line: Shape {
        func path(in r: CGRect) -> Path { var p = Path(); p.move(to: CGPoint(x: 0, y: r.midY)); p.addLine(to: CGPoint(x: r.maxX, y: r.midY)); return p }
    }
}
