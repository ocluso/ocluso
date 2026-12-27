import SwiftUI

// The top of Home, the same in Simple and Detailed (APP_DESIGN.md §6): what needs you, one line and one
// button each, and four tiles that each open their page. On a new Mac, the first steps (FirstSteps.swift) come instead.

/// "6 things need you." or "Everything is in order.", the three most urgent and the tiles.
struct HomeOverview: View {
    let width: CGFloat
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @ObservedObject private var home = HomeState.shared
    @ObservedObject private var alerts = AlertWatch.shared
    @ObservedObject private var pause = PauseState.shared
    @ObservedObject private var logins = Logins.shared
    @ObservedObject private var first = FirstSteps.shared

    var body: some View {
        // An agent's question has its own card, with the field that answers it.
        let needs = nav.needs.filter { if case .ask = $0 { return false }; return true }
        if first.stage == .open, store.loadState == .loaded, !store.hiddenTips.contains(FirstSteps.tip) { steps(needs) } else { overview(needs) }
    }

    /// A new Mac: the first steps, then what needs you besides them.
    private func steps(_ needs: [Need]) -> some View {
        let other = needs.filter { if case .tip(let t) = $0 { return !FirstStepsPlan.covers(t.id) }; return true }
        return VStack(alignment: .leading, spacing: 14) {
            FirstStepsCard()
            if !other.isEmpty {
                Text("Also needs you").font(.ui(size: 17, weight: .bold)).foregroundStyle(Palette.ink).padding(.top, 10).accessibilityAddTraits(.isHeader)
                list(other)
            }
            EarlierLine()
        }
    }

    private func overview(_ needs: [Need]) -> some View {
        let wide = width >= S(900)
        return VStack(alignment: .leading, spacing: 14) {
            Text(Self.headline(needs: needs.count, checked: store.loadState == .loaded && store.reportsLoaded, day: store.dayState))
                .font(.ui(size: 24, weight: .bold)).tracking(-0.26).foregroundStyle(Palette.ink)
                .accessibilityAddTraits(.isHeader)
            if needs.isEmpty {
                HomeTiles(columns: wide ? 4 : 2)
            } else {
                let layout = wide ? AnyLayout(HStackLayout(alignment: .top, spacing: 14)) : AnyLayout(VStackLayout(spacing: 14))
                layout {
                    list(needs).frame(maxWidth: .infinity)
                    HomeTiles(columns: 2).frame(width: wide ? ((width - 14) * 0.46).rounded() : nil)
                }
            }
            EarlierLine()
        }
    }

    /// All clear is said only once the keys, the setup and the log have been read.
    static func headline(needs n: Int, checked: Bool, day: TokenStore.DayState) -> String {
        if n > 0 { return n == 1 ? "1 thing needs you." : "\(n) things need you." }
        return day.failed ? "Your log couldn\u{2019}t be read." : checked && day == .read ? "Everything is in order." : "Checking\u{2026}"
    }

    private func list(_ needs: [Need]) -> some View {
        let shown = home.all ? needs : Array(needs.prefix(3))
        return VStack(spacing: 0) {
            ForEach(Array(shown.enumerated()), id: \.element.id) { i, n in
                if i > 0 { Hairline() }
                NeedRow(need: n)
            }
            if needs.count > 3 {
                Hairline()
                Button { home.all.toggle() } label: {
                    Text(home.all ? "Show fewer" : "Show all \(needs.count) →").font(.ui(size: 13)).foregroundStyle(Palette.mint)
                        .frame(maxWidth: .infinity, minHeight: S(42), alignment: .leading).padding(.horizontal, 16).contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }
        }
        .background(Palette.box, in: HomeTiles.shape)
        .overlay(HomeTiles.shape.strokeBorder(Palette.separator))
    }
}

/// One line of what needs you: a red or amber dot, its name, a few words, one button, and a quieter way to put it off.
struct NeedRow: View {
    let need: Need
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @State private var over = false

    var body: some View {
        switch need {
        case .ask: EmptyView()
        case .key(let t):
            let a = nav.mainAction(t)
            let opens = a.title == "Open"
            row(bad: t.rank == 0, name: t.name, says: Self.says(t), button: a.title == "Replace" ? "Replace…" : a.title, enabled: a.enabled) { if opens { nav.open(.key(t.name)) } else { a.run() } }
                .contextMenu { MenuItems(entries: nav.actions(t)) }
        case .tip(let t):
            let line = t.line ?? (t.title, t.short.isEmpty ? "" : "· " + t.short.prefix(1).lowercased() + t.short.dropFirst())
            row(bad: t.bad, name: line.name, says: line.says, button: t.button, enabled: true) { t.run() }
                .contextMenu { if t.hideable { Button("Don\u{2019}t Remind Me") { hide(t) } } }
        }
    }

    private func row(bad: Bool, name: String, says: String, button: String, enabled: Bool, act: @escaping () -> Void) -> some View {
        HStack(spacing: 12) {
            Circle().fill(bad ? Palette.red : Palette.amberFill).frame(width: 9, height: 9).accessibilityHidden(true)
            (Text(name).fontWeight(.semibold).foregroundColor(Palette.ink) + Text(" " + says).foregroundColor(Palette.soft))
                .font(.ui(size: 13)).lineLimit(3).fixedSize(horizontal: false, vertical: true) // a sentence ends; it isn't cut
                .frame(maxWidth: .infinity, alignment: .leading).help("\(name) \(says)")
            later.opacity(over ? 1 : 0.75) // always in sight: nobody finds a button that shows only under the pointer
            Button(button, action: act).buttonStyle(HomeButton()).disabled(!enabled).accessibilityLabel("\(button), \(name.hasSuffix(":") ? String(name.dropLast()) : name)")
        }
        .padding(.horizontal, 16).padding(.vertical, 6).frame(minHeight: S(48))
        .contentShape(Rectangle()).onHover { over = $0 }
        .accessibilityElement(children: .contain)
    }

    @ViewBuilder private var later: some View {
        switch need {
        case .key(let t) where t.rank != 0: LaterMenu(token: t)
        case .tip(let t) where t.hideable:
            Button { hide(t) } label: { Text("Hide").font(.ui(size: 13, weight: .medium)).foregroundStyle(Palette.soft) }
                .buttonStyle(.plain).accessibilityLabel("Hide \(t.title)").help("Don\u{2019}t suggest this again. Settings › General shows it again")
        default: EmptyView()
        }
    }

    private func hide(_ t: Tip) { store.hiddenTips.formUnion(t.covers.isEmpty ? [t.id] : t.covers) }

    /// "was refused by OpenAI", "has expired", "ends on Saturday".
    static func says(_ t: Token) -> String {
        if t.isInvalid { return "was refused by \(KeyWords.providerName(t) ?? "its service")" }
        if let e = t.ends {
            if t.endIsReminder { return e <= Date() ? "was due to be replaced on \(day(e))" : "should be replaced by \(day(e))" }
            return e <= Date() ? "has expired" : "ends \(when(e))"
        }
        let r = KeyWords.short(t)
        return r.prefix(1).lowercased() + r.dropFirst()
    }

    /// "today", "tomorrow", "on Saturday", "on 24 December".
    static func when(_ d: Date) -> String {
        let cal = Calendar.current
        if cal.isDateInToday(d) { return "today" }
        if cal.isDateInTomorrow(d) { return "tomorrow" }
        return "on " + (d.timeIntervalSinceNow < 6 * 86400 && d > Date() ? d.formatted(.dateTime.weekday(.wide)) : day(d))
    }
    private static func day(_ d: Date) -> String { d.formatted(.dateTime.day().month(.wide)) }
}

/// "14 uses went through on an earlier yes since 14:02", with one button. It is there only while something went
/// through that you haven't looked at, is no need (it isn't counted anywhere), and goes when you look.
struct EarlierLine: View {
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    /// When you last looked: what went through before that is no news.
    @AppStorage(EarlierLine.seenKey) private var seen = 0.0
    static let seenKey = "earlierYesSeen", tip = "earlier-yes"

    /// Uses of the last 24 hours nobody was asked about, newest first, since `seen`.
    static func unseen(_ log: [AuditEntry], since seen: Date) -> [AuditEntry] {
        log.filter { HistoryPage.onEarlierYes($0) && $0.time > seen }
    }

    /// "1 use went through on an earlier yes since 14:02": the oldest of them says since when.
    static func says(_ uses: [AuditEntry], now: Date = Date()) -> String {
        guard let first = uses.map(\.time).min() else { return "" }
        let day = Calendar.current.isDate(first, inSameDayAs: now) ? "" : "yesterday, "
        return "\(Fmt.count(uses.count, "use")) went through on an earlier yes since \(day)\(Lanes.clock(first))"
    }

    var body: some View {
        let uses = Self.unseen(store.activity, since: Date(timeIntervalSince1970: seen))
        if !uses.isEmpty, !store.hiddenTips.contains(Self.tip) {
            let says = Self.says(uses)
            HStack(spacing: 12) {
                Image(systemName: "checkmark.circle").font(.ui(size: 13)).foregroundStyle(Palette.faint).accessibilityHidden(true)
                Text(says).font(.ui(size: 13)).foregroundStyle(Palette.soft).lineLimit(2).fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
                Button("Review") {
                    seen = Date().timeIntervalSince1970
                    nav.showHistory(event: HistoryPage.earlierYes)
                }
                .buttonStyle(HomeButton()).accessibilityLabel("Review, \(says)")
            }
            .padding(.horizontal, 16).frame(minHeight: S(42))
            .background(Palette.box, in: HomeTiles.shape).overlay(HomeTiles.shape.strokeBorder(Palette.separator))
            .help("Nobody was asked about these: a yes you gave before still covered them. Review lists them in History.")
            .contextMenu { Button("Don\u{2019}t Show This") { store.hiddenTips.insert(Self.tip) } }
            .accessibilityElement(children: .contain)
        }
    }
}

/// The quiet button on Home: 28 high, no edge.
struct HomeButton: ButtonStyle {
    var strong = false
    func makeBody(configuration c: Configuration) -> some View { Face(c: c, strong: strong) }
    private struct Face: View {
        let c: ButtonStyleConfiguration
        let strong: Bool
        @Environment(\.isEnabled) private var enabled
        @State private var over = false
        var body: some View {
            c.label.font(.ui(size: 13, weight: strong ? .semibold : .regular)).lineLimit(1).fixedSize()
                .foregroundStyle(strong ? Palette.onMint : Palette.ink)
                .padding(.horizontal, 12).frame(height: S(28))
                .background(strong ? Palette.mintFill : Palette.field, in: RoundedRectangle(cornerRadius: 7, style: .continuous))
                .overlay { if over || c.isPressed { RoundedRectangle(cornerRadius: 7, style: .continuous).fill(Color.primary.opacity(c.isPressed ? 0.12 : 0.06)) } }
                .opacity(enabled ? 1 : 0.5)
                .contentShape(Rectangle()).onHover { over = $0 }
        }
    }
}

// MARK: - Tiles

/// Keys, Kept from agents, Agents, Last 24 hours. Each says one thing and opens its page.
struct HomeTiles: View {
    let columns: Int
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @ObservedObject private var sealed = SealedState.shared
    @ObservedObject private var logins = Logins.shared
    static let shape = RoundedRectangle(cornerRadius: 12, style: .continuous)

    var body: some View {
        LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 12), count: columns), spacing: 12) {
            keys
            kept
            agents
            day
        }
    }

    private var keys: some View {
        let all = store.tokens
        let bad = all.filter { $0.rank == 0 }, warn = all.filter { $0.rank == 1 }
        let refused = bad.filter(\.isInvalid).count, expired = bad.count - refused
        let soon = warn.filter { $0.ends.map { $0.timeIntervalSinceNow < 7 * 86400 } ?? false }
        var said: [String] = []
        if refused > 0 { said.append("\(refused) refused") }
        if expired > 0 { said.append("\(expired) expired") }
        if soon.count == 1, let e = soon[0].ends { said.append("1 ends \(NeedRow.when(e).replacingOccurrences(of: "on ", with: ""))") } else if soon.count > 1 { said.append("\(soon.count) end soon") }
        let other = warn.count - soon.count
        if other > 0 { said.append("\(other) to look at") }
        return OverviewTile(title: "Keys", number: "\(all.count)", says: said.isEmpty ? "None refused or ending soon" : said.joined(separator: " · "), warn: !said.isEmpty) {
            ShareBar(parts: [(all.count - bad.count - warn.count, Palette.bar), (warn.count, Palette.amberFill), (bad.count, Palette.red)])
        } open: { nav.go(section: .keys) }
    }

    /// Never handed out, Sealed or in Vault, as enforced now.
    private var kept: some View {
        let n = sealed.levels.filter { ["never-handed-out", "sealed", "vault"].contains($0.enforced ?? $0.level) }.count
        let total = store.tokens.count, open = logins.unprotected.count
        return OverviewTile(title: "Kept from agents", number: sealed.levelsKnown ? "\(n) of \(total)" : "", says: !logins.known ? "Never handed out, Sealed or in Vault" : open == 1 ? "1 sensitive key isn\u{2019}t protected" : open > 1 ? "\(open) sensitive keys aren\u{2019}t protected" : n == 0 ? "None is Sealed or in the Vault" : "Every sensitive key is protected", warn: open > 0) {
            ShareBar(parts: [(n, Palette.mintFill), (total - n, Palette.track)])
        } open: { nav.go(.sealed) }
    }

    private struct Seen { let id: String, name: String, problem: String? }

    /// Set up here, or seen using a key in the last day.
    private var seen: [Seen] {
        var out: [Seen] = []
        for t in store.tools where t.id != "shell" && ["connected", "partial"].contains(t.status) {
            let off = (t.id == "claude" && store.notes.contains { $0.id == "claude-hooks" }) || (t.parts != nil && !t.guarded)
            out.append(Seen(id: Agents.actor(tool: t.id), name: t.name, problem: off ? "guard is off" : t.status == "partial" ? "partly set up" : nil))
        }
        let known = Set(out.map(\.id))
        let others = Set(store.activity.filter { $0.isAgent && $0.event == "access" }.map { $0.client?.lowercased() ?? $0.actor }).subtracting(known)
        let tools = Set(store.tools.map { Agents.actor(tool: $0.id) })
        out += others.sorted().map { Seen(id: $0, name: Agents.label($0), problem: tools.contains($0) ? "isn\u{2019}t set up" : nil) }
        return out
    }

    private var agents: some View {
        let all = seen, bad = all.filter { $0.problem != nil }
        let says = bad.count > 1 ? "\(bad.count) need a look" : bad.first.map { "\($0.name) · \($0.problem!)" } ?? (all.isEmpty ? "None set up yet" : all.map(\.name).formatted(.list(type: .and)))
        let known = store.integrations != nil || store.reportsLoaded
        return OverviewTile(title: "Agents", number: known ? "\(all.count)" : "", says: known ? says : "Checking\u{2026}", warn: known && !bad.isEmpty,
                            tip: all.map { a in a.problem.map { "\(a.name): \($0)" } ?? a.name }.joined(separator: "\n")) {
            HStack(spacing: 4) {
                ForEach(all.prefix(8), id: \.id) { a in
                    ActorMark(actor: a.id, size: S(17)).frame(width: S(24), height: S(20))
                        .background(a.problem == nil ? Palette.field : Palette.amberBg, in: RoundedRectangle(cornerRadius: 5, style: .continuous))
                        .overlay { if a.problem != nil { RoundedRectangle(cornerRadius: 5, style: .continuous).strokeBorder(Palette.amberEdge) } }
                }
                if all.count > 8 { Text("+\(all.count - 8)").font(.ui(size: 11.5)).foregroundStyle(Palette.faint).padding(.leading, 4) }
            }
        } open: { nav.go(section: .agents) }
    }

    /// Uses by the hour, and what was refused by a rule or stopped by the guard. An agent trying a command
    /// that is for people only isn't counted.
    private var day: some View {
        let now = Date(), from = now.addingTimeInterval(-86400)
        let log = store.activity.filter { $0.time >= from && $0.time < now }
        var hours = Array(repeating: 0, count: 24)
        for e in log where e.event == "access" { hours[min(23, Int(e.time.timeIntervalSince(from) / 3600))] += 1 }
        let uses = hours.reduce(0, +)
        let (stopped, refused) = Self.refusals(log)
        let (says, warn) = Self.dayWords(store.dayState, stopped: stopped, refused: refused)
        return OverviewTile(title: "Last 24 hours", number: store.dayState != .read && log.isEmpty ? "" : Fmt.count(uses, "use"), says: says, warn: warn) {
            Canvas { ctx, size in
                let w = size.width / 24, top = CGFloat(max(hours.max() ?? 0, 1))
                for (i, n) in hours.enumerated() {
                    let h = n == 0 ? 1 : max(2, CGFloat(n) / top * size.height)
                    ctx.fill(Path(roundedRect: CGRect(x: CGFloat(i) * w, y: size.height - h, width: max(1, w - 2), height: h), cornerRadius: n == 0 ? 0 : 1), with: .color(n == 0 ? Palette.track : Palette.bar))
                }
            }
            .frame(height: 16)
        } open: { log.allSatisfy { $0.event != "denied" || $0.peopleOnly } ? nav.go(.activity) : nav.showHistory(event: "Stopped") }
    }

    static func dayWords(_ day: TokenStore.DayState, stopped: Int, refused: Int) -> (String, Bool) {
        if let s = day.says { return (s, day.failed) }
        let said = [stopped > 0 ? "\(Fmt.count(stopped, "command")) stopped" : nil, refused > 0 ? "\(refused) refused" : nil].compactMap { $0 }
        return said.isEmpty ? ("No key was refused", false) : (said.joined(separator: " · "), true)
    }

    /// Commands the guard stopped, and keys refused by a rule or by their service.
    static func refusals(_ log: [AuditEntry]) -> (stopped: Int, refused: Int) {
        var out = (stopped: 0, refused: 0), dead = Set<String>()
        for e in log {
            if e.event == "denied", !e.peopleOnly { if (e.result ?? "").hasPrefix("guard: ") { out.stopped += 1 } else { out.refused += 1 } }
            if e.event == "check", (e.result ?? "").hasPrefix("invalid") { dead.formUnion(e.tokens ?? []) } // once a key, however often it is checked
        }
        out.refused += dead.count
        return out
    }
}

/// A tile: its title and number, a small picture, one sentence. The whole of it is one button.
struct OverviewTile<Picture: View>: View {
    let title: String, number: String, says: String
    var warn = false
    var tip = "" // on hover, instead of `says`
    @ViewBuilder let picture: Picture
    let open: () -> Void
    @State private var over = false

    var body: some View {
        Button(action: open) {
            VStack(alignment: .leading, spacing: 0) {
                HStack(alignment: .firstTextBaseline, spacing: 10) {
                    Text(title).font(.ui(size: 13)).foregroundStyle(Palette.faint)
                    Spacer(minLength: 0)
                    Text(number).font(.ui(size: 17, weight: .bold)).monospacedDigit().foregroundStyle(Palette.ink)
                }
                .lineLimit(1)
                Spacer(minLength: 2)
                picture.frame(maxWidth: .infinity, minHeight: 16, maxHeight: S(20), alignment: .leading)
                Spacer(minLength: 2)
                Text(says).font(.ui(size: 13)).foregroundStyle(warn ? Palette.amber : Palette.faint).lineLimit(1).truncationMode(.tail)
            }
            .padding(.horizontal, 14).padding(.vertical, 11).frame(height: S(87))
            .background(Palette.box, in: HomeTiles.shape)
            .overlay(HomeTiles.shape.strokeBorder(over ? Palette.faint.opacity(0.6) : Palette.separator))
            .contentShape(HomeTiles.shape)
        }
        .buttonStyle(.plain).onHover { over = $0 }.help(tip.isEmpty ? says : tip)
        .accessibilityElement(children: .ignore).accessibilityLabel("\(title), \(number). \(says)").accessibilityAddTraits(.isButton)
        .accessibilityAction(.default, open)
    }
}

/// A bar in parts, each as wide as its count; a small part stays visible.
private struct ShareBar: View {
    let parts: [(Int, Color)]
    var body: some View {
        GeometryReader { g in
            let shown = parts.filter { $0.0 > 0 }
            let total = CGFloat(max(shown.reduce(0) { $0 + $1.0 }, 1)), gaps = CGFloat(max(shown.count - 1, 0)) * 2
            let least: CGFloat = 6, room = g.size.width - gaps
            let raw = shown.map { max(least, room * CGFloat($0.0) / total) }, over = raw.reduce(0, +) - room, top = raw.max() ?? 0
            HStack(spacing: 2) {
                ForEach(Array(shown.enumerated()), id: \.offset) { i, p in
                    RoundedRectangle(cornerRadius: 3).fill(p.1).frame(width: max(least, raw[i] == top && raw.firstIndex(of: top) == i ? raw[i] - over : raw[i]))
                }
            }
            .frame(height: 6).frame(maxHeight: .infinity)
        }
        .frame(height: 16)
    }
}
