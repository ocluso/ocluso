import SwiftUI

// Keys, words first (decided 21 Dec 2026): one card per key. The one you click opens in place across the page
// and draws the only line on it: its day as bars, flowing into who used it.

/// The cards, as many to a row as fit. The open one takes a row of its own, where its row was.
struct KeyCards: View {
    let keys: [Token]
    /// By key: the last 24 hours, and the last hour, each flowing into who used it.
    let day: [String: LaneData]
    let hour: [String: LaneData]
    let now: Date
    @Binding var open: String?
    @ObservedObject private var nav = Nav.shared
    @ObservedObject private var usual = Usual.shared
    @Environment(\.accessibilityReduceMotion) private var still

    var body: some View {
        let width = min(nav.width, S(1120)) - 56
        let cols = max(1, min(3, Int((width + 12) / (S(290) + 12))))
        let opened = keys.first { $0.name == open }
        let rest = keys.filter { $0.name != open }
        let rows = stride(from: 0, to: rest.count, by: cols).map { Array(rest[$0..<min($0 + cols, rest.count)]) }
        // Where its row was, so the page doesn't jump away from the click.
        let at = keys.firstIndex { $0.name == open }.map { min($0 / cols, rows.count) }
        VStack(spacing: 12) {
            ForEach(Array(rows.enumerated()), id: \.offset) { i, row in
                if i == at, let o = opened { card(o, open: true) }
                HStack(alignment: .top, spacing: 12) {
                    ForEach(row) { card($0, open: false) }
                    ForEach(0..<(cols - row.count), id: \.self) { _ in Color.clear.frame(maxWidth: .infinity).frame(height: 1) }
                }
                .fixedSize(horizontal: false, vertical: true)
            }
            if at == rows.count, let o = opened { card(o, open: true) }
        }
        .task { await SealedState.shared.refresh() } // an open card says the key's level
    }

    private func card(_ t: Token, open isOpen: Bool) -> some View {
        let lane = day[t.name] ?? LaneData(id: t.name, title: t.name, folder: "", actor: "key", span: .day, slots: Array(repeating: UseSlot(), count: 24), marks: [], reach: [:])
        return KeyCard(token: t, lane: lane, hour: hour[t.name], state: KeysMap.state(t, uses: lane.total, usual: usual), isOpen: isOpen, now: now) {
            withAnimation(still ? nil : .easeOut(duration: 0.18)) { open = isOpen ? nil : t.name }
        }
    }
}

/// One key: its state, how often it was used today, a cell per hour, and who used it. Open, it also draws its
/// day flowing into who used it, says what it is in one sentence, and leads to its page.
struct KeyCard: View {
    let token: Token
    let lane: LaneData
    let hour: LaneData?
    let state: (String, Node.Tone)
    let isOpen: Bool
    let now: Date
    let toggle: () -> Void
    @EnvironmentObject private var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @ObservedObject private var usual = Usual.shared
    @ObservedObject private var sealed = SealedState.shared

    private static let shape = RoundedRectangle(cornerRadius: 12, style: .continuous)

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Button(action: toggle) { closed }
                .buttonStyle(.plain)
                .accessibilityElement(children: .combine)
                .accessibilityLabel("\(token.name), \(state.0), \(Fmt.count(lane.total, "use")) today")
                .accessibilityHint(isOpen ? "Closes it" : "Shows who used it")
                .accessibilityAddTraits(isOpen ? [.isButton, .isSelected] : .isButton)
            if isOpen { opened.padding(.horizontal, 16).padding(.bottom, 16).transition(.opacity) }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .background(Palette.box, in: Self.shape)
        .overlay(Self.shape.strokeBorder(isOpen ? Palette.mintEdge : edge))
        .modifier(Lift(on: !isOpen))
    }

    private var edge: Color {
        switch state.1 { case .warn: Palette.amberEdge; case .bad: Palette.red.opacity(0.5); default: Palette.separator }
    }

    // MARK: Closed

    private var closed: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .top, spacing: 12) {
                VStack(alignment: .leading, spacing: 5) {
                    Text(token.name).font(.mono(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.middle)
                    HStack(spacing: 8) {
                        StateChip(text: state.0, tone: state.1)
                        Text(KeyWords.providerName(token) ?? token.storeLabel).font(.ui(size: 11.5)).foregroundStyle(Palette.faint).lineLimit(1)
                    }
                }
                Spacer(minLength: 0)
                VStack(alignment: .trailing, spacing: 0) {
                    Text("\(lane.total)").font(.ui(size: 24, weight: .semibold)).monospacedDigit().foregroundStyle(times == nil ? Palette.ink : Palette.amber)
                    Text("uses today").font(.ui(size: 10)).foregroundStyle(Palette.faint)
                }
            }
            HealthStrip(lane: lane, now: now)
            FlowRow(spacing: 6) {
                ForEach(chips, id: \.0) { CardChip(text: $0.0, look: $0.1, mono: false, pulse: $0.1 == .ask) }
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .topLeading)
        .contentShape(Rectangle())
    }

    /// How many times its usual rate this hour, when far above it.
    private var times: Double? { usual.farAbove(token.name, uses: store.usesThisHour(token.name, now: now), at: now) }

    private var people: [(who: String, reach: Reach)] {
        lane.reach.map { (who: $0.key, reach: $0.value) }
            .sorted { a, b in (a.who == "You · Terminal" ? 1 : 0, -a.reach.uses, a.who) < (b.who == "You · Terminal" ? 1 : 0, -b.reach.uses, b.who) }
    }

    /// An agent waits for your answer about this key now. A request you answered stays in the day's log.
    private var waiting: Bool { Pulse.waiting(token.name, store) }

    private var chips: [(String, CardChip.Look)] {
        let waiting = waiting
        let all = people.map { p -> (String, CardChip.Look) in
            if p.reach.asking > 0, waiting { return ("\(p.who) · asks", .ask) }
            if p.reach.uses == 0 { return p.reach.stopped > 0 ? ("\(p.who) · refused", .refused) : ("\(p.who) · asked", .plain) }
            return ("\(p.who) \(p.reach.uses)", .plain)
        }
        return all.isEmpty ? [(idle, .quiet)] : all
    }

    private var idle: String {
        guard usual.loaded else { return "Not used today" }
        if let d = usual.lastUse[token.name] { return "Last used \(Fmt.ago(d))" }
        return "Not used in 30 days"
    }

    // MARK: Open

    private var opened: some View {
        let main = nav.mainAction(token)
        return VStack(alignment: .leading, spacing: 12) {
            if !people.isEmpty { line }
            facts.font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 8) {
                if main.title != "Open" {
                    Button(main.title == "Replace" ? "Replace\u{2026}" : main.title) { main.run() }.buttonStyle(HomeButton(strong: true)).disabled(!main.enabled)
                }
                if token.hasValue || token.isElsewhere {
                    Button("Who may use it\u{2026}") { nav.keyRow = "who"; nav.open(.key(token.name)) }.buttonStyle(HomeButton())
                }
                Button("Open this key") { nav.open(.key(token.name)) }.buttonStyle(HomeButton())
            }
        }
    }

    /// Its 24 hours as bars, and a line to each who used it. The one far above the usual rate is amber.
    private var line: some View {
        let top = Array(people.prefix(4)), more = people.dropFirst(4)
        let hot = times == nil ? nil : hour?.reach.max { ($0.value.uses, $1.key) < ($1.value.uses, $0.key) }
        let boxH = S(40), gap: CGFloat = 6, n = top.count + (more.isEmpty ? 0 : 1)
        let height = max(CGFloat(n) * boxH + CGFloat(max(n - 1, 0)) * gap, S(34))
        let most = max(top.map(\.reach.uses).max() ?? 1, 1), waiting = waiting
        return DrawnIn { t in HStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 3) {
                UseBars(slots: lane.slots, span: .day, now: now).frame(height: S(28)).scaleEffect(x: 1, y: t, anchor: .bottom)
                HStack { Text("yesterday \(HealthCard.hour(now))"); Spacer(); Text("now") }.font(.ui(size: 10)).monospacedDigit().foregroundStyle(Palette.dim)
            }
            .frame(minWidth: 90, maxWidth: S(420)).accessibilityHidden(true)
            Canvas { ctx, size in
                for i in 0..<n {
                    let y = CGFloat(i) * (boxH + gap) + boxH / 2
                    let r = i < top.count ? top[i].reach : Reach(uses: more.reduce(0) { $0 + $1.reach.uses })
                    let isHot = i < top.count && hot?.key == top[i].who, none = r.uses == 0
                    let asks = none && r.asking > 0 && waiting, quiet = none && r.stopped == 0 && !asks
                    var p = Path()
                    p.move(to: CGPoint(x: 2, y: size.height / 2))
                    p.addCurve(to: CGPoint(x: size.width, y: y), control1: CGPoint(x: size.width * 0.55, y: size.height / 2), control2: CGPoint(x: size.width * 0.45, y: y))
                    ctx.stroke(p.trimmedPath(from: 0, to: t), with: .color(isHot || asks ? Palette.amberFill : quiet ? Palette.line : none ? Palette.red : Palette.mintFill),
                               style: StrokeStyle(lineWidth: none ? 1.5 : 1.5 + 2.5 * CGFloat(r.uses) / CGFloat(most), lineCap: .round, dash: none ? [3, 4] : []))
                }
            }
            .frame(width: S(64), height: height).accessibilityHidden(true)
            VStack(spacing: gap) {
                ForEach(top, id: \.who) { p in
                    let isHot = hot?.key == p.who, asks = p.reach.uses == 0 && p.reach.asking > 0 && waiting
                    let quiet = p.reach.uses == 0 && p.reach.stopped == 0 && !asks // asked earlier, and you answered
                    box(p.who, said(p.reach, hot: isHot ? hot?.value.uses : nil, asks: asks), tone: isHot || asks ? Palette.amber : p.reach.uses == 0 && !quiet ? Palette.red : Palette.faint,
                        edge: isHot || asks ? Palette.amberFill : Palette.separator, height: boxH)
                        .modifier(Pulse(on: asks))
                }
                if !more.isEmpty { box("\(more.count) more", Fmt.count(more.reduce(0) { $0 + $1.reach.uses }, "use") + " today", tone: Palette.faint, edge: Palette.separator, height: boxH) }
            }
            .frame(width: S(230))
            Spacer(minLength: 0)
        } }
    }

    private func box(_ name: String, _ says: String, tone: Color, edge: Color, height: CGFloat) -> some View {
        VStack(alignment: .leading, spacing: 1) {
            Text(name).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.tail)
            Text(says).font(.ui(size: 11.5)).foregroundStyle(tone).lineLimit(1)
        }
        .padding(.horizontal, 10).frame(maxWidth: .infinity, minHeight: height, maxHeight: height, alignment: .leading)
        .background(Palette.window, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(edge))
        .accessibilityElement(children: .combine)
    }

    /// "103 uses today", "46 uses today · 46 this hour", "asking now", "stopped or refused".
    private func said(_ r: Reach, hot: Int?, asks: Bool) -> String {
        if r.uses == 0 { return asks ? "asking now" : r.stopped > 0 ? "stopped or refused" : "asked for it today" }
        return Fmt.count(r.uses, "use") + " today" + (hot.map { " \u{00B7} \($0) this hour" } ?? "") + (r.stopped > 0 ? " \u{00B7} \(r.stopped) stopped" : "")
    }

    /// "Standard · every project · never ends. Given to gh and git."
    private var facts: Text {
        var parts: [String] = []
        if let l = sealed.levels.first(where: { $0.name == token.name }) { parts.append(LevelPicker.title(l.level)) }
        let only = token.only ?? []
        parts.append(only.isEmpty ? "every project" : "only in " + only.map(Folder.name).formatted(.list(type: .and)))
        if let e = token.ends {
            parts.append(token.endIsReminder ? (e <= now ? "due to be replaced" : "replace it \(NeedRow.when(e).replacingOccurrences(of: "on ", with: "by "))") : e <= now ? "has expired" : "ends \(NeedRow.when(e))")
        } else if token.hasValue {
            parts.append("never ends")
        }
        var first = parts.joined(separator: " \u{00B7} ")
        first = first.prefix(1).uppercased() + first.dropFirst() + ". "
        return Text(first) + KeySettings.given(token)
    }
}

/// What a card's cells mean, and decoys while they are off: one quiet line each.
struct KeysLegend: View {
    @ObservedObject private var decoys = DecoyWatch.shared
    @State private var planting = false

    var body: some View {
        FlowRow(spacing: 18) {
            item(Palette.green, "used, all fine")
            item(Palette.amberFill, "far above usual, or asked")
            item(Palette.red, "refused or stopped")
            Text("One cell is an hour; the last is now.").fixedSize()
            if let l = decoys.list, l.planted == 0 {
                HStack(spacing: 4) {
                    Text("Decoys are off.")
                    Button("Plant decoys\u{2026}") { planting = true }.buttonStyle(.plain).foregroundStyle(Palette.mint)
                        .help("Fake keys that catch whatever uses them")
                }
                .fixedSize()
            }
        }
        .font(.ui(size: 11.5)).foregroundStyle(Palette.faint)
        .task { await decoys.refresh() }
        .sheet(isPresented: $planting) { DecoySetupSheet { planting = false } }
    }

    private func item(_ c: Color, _ t: String) -> some View {
        HStack(spacing: 6) { RoundedRectangle(cornerRadius: 2).fill(c).frame(width: 14, height: 8).accessibilityHidden(true); Text(t) }.fixedSize()
    }
}
