import SwiftUI

// The Simple view (APP_DESIGN.md §5–6, build step 4): the same facts as the lanes, as cards and sentences.

/// 24 hourly cells: green fine, amber needs a look, red refused or stopped, grey quiet. Each says its hour.
/// When its card appears the cells grow from the bottom, left to right, once.
struct HealthStrip: View {
    let lane: LaneData
    var now = Date()
    /// Whether this strip is new on screen. A card that only moves, because one beside it was opened, is not:
    /// its cells stay as they are.
    @State private var fresh: Bool

    init(lane: LaneData, now: Date = Date()) {
        self.lane = lane
        self.now = now
        _fresh = State(initialValue: Shown.isNew(Self.key(lane)))
    }

    var body: some View {
        Group {
            if fresh { DrawnIn(duration: 0.4) { t in cells(t) } } else { cells(1) }
        }
        .frame(height: 12)
        .accessibilityElement().accessibilityLabel(summary)
        .onAppear { Shown.live[Self.key(lane), default: 0] += 1 }
        .onDisappear { Shown.live[Self.key(lane), default: 1] -= 1; Shown.left[Self.key(lane)] = Date() }
    }

    private func cells(_ t: CGFloat) -> some View {
        HStack(spacing: 2) {
            ForEach(lane.slots.indices, id: \.self) { h in
                let (colour, words) = cell(h)
                RoundedRectangle(cornerRadius: 2).fill(colour).frame(maxWidth: .infinity)
                    .scaleEffect(x: 1, y: Self.grown(h, of: lane.slots.count, at: t), anchor: .bottom).help(words)
            }
        }
    }

    /// How tall cell `i` is when the strip is `t` drawn: each takes 0.4 of the time, the last starts at 0.6.
    static func grown(_ i: Int, of n: Int, at t: CGFloat) -> CGFloat {
        let start = n > 1 ? 0.6 * CGFloat(i) / CGFloat(n - 1) : 0
        return min(1, max(0, (t - start) / 0.4))
    }

    private static func key(_ l: LaneData) -> String { "\(l.actor)/\(l.span)/\(l.id)" }

    /// The strips on screen, and when each last left it.
    private enum Shown {
        nonisolated(unsafe) static var live: [String: Int] = [:]
        nonisolated(unsafe) static var left: [String: Date] = [:]
        /// Not on screen now, and not a moment ago either.
        static func isNew(_ key: String) -> Bool { (live[key] ?? 0) <= 0 && (left[key].map { Date().timeIntervalSince($0) > 1 } ?? true) }
    }

    private func cell(_ h: Int) -> (Color, String) {
        let marks = lane.marks.filter { $0.slot == h }
        let n = lane.slots[h].uses
        let f = DateFormatter()
        f.dateFormat = "HH:00"
        let at = f.string(from: Lanes.time(of: h, span: lane.span, now: now))
        if marks.contains(where: { $0.kind == .stopped }) { return (Palette.red, "\(at) · \(Fmt.count(n, "use")) · refused or stopped") }
        if n > UseBars.busy || marks.contains(where: { $0.kind != .stopped }) { return (Palette.amberFill, "\(at) · \(Fmt.count(n, "use")) · needs a look") }
        if n > 0 { return (Palette.green, "\(at) · \(Fmt.count(n, "use"))") }
        return (Palette.track, "\(at) · quiet")
    }

    private var summary: String {
        let used = lane.slots.filter { $0.uses > 0 }.count
        let bad = Set(lane.marks.filter { $0.kind == .stopped }.map(\.slot)).count
        return "Used in \(Fmt.count(used, "hour")) of the last 24" + (bad > 0 ? ", refused or stopped in \(bad)" : "")
    }
}

/// A small label on a card: "GITHUB_TOKEN 74", "OPENAI_API_KEY · refused", "SENTRY_DSN · missing" (dashed).
struct CardChip: View {
    enum Look { case plain, ask, refused, missing, quiet }
    let text: String
    var look: Look = .plain
    /// False where the chip names an agent or a person, not a key or a host.
    var mono = true
    /// True only while what it names waits for your answer.
    var pulse = false
    var body: some View {
        Text(text).font(mono ? .mono(size: 10, weight: .medium) : .ui(size: 10, weight: .medium)).monospacedDigit().lineLimit(1)
            .foregroundStyle(tone)
            .padding(.horizontal, 7).padding(.vertical, 3)
            .background(fill, in: RoundedRectangle(cornerRadius: 6, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous)
                .strokeBorder(edge, style: StrokeStyle(lineWidth: 1, dash: look == .missing || look == .quiet ? [3, 2] : [])))
            .modifier(Pulse(on: pulse, radius: 6))
    }
    private var tone: Color {
        switch look { case .plain: Palette.soft; case .ask: Palette.amber; case .refused, .missing: Palette.red; case .quiet: Palette.faint }
    }
    private var fill: Color {
        switch look { case .plain: Palette.field; case .ask: Palette.amberBg; case .refused: Palette.red.opacity(0.1); case .missing, .quiet: .clear }
    }
    private var edge: Color {
        switch look { case .plain: Palette.separator; case .ask: Palette.amberEdge; case .refused, .missing: Palette.red.opacity(0.5); case .quiet: Palette.separator }
    }
}

/// The Simple view's card for a folder, a key or an agent. The whole card is one button: it opens Detailed
/// focused on it.
struct HealthCard: View {
    let name: String
    var mono = true
    let state: String
    var tone: Node.Tone = .plain
    var who: String
    let total: Int
    var unit = "uses today"
    let lane: LaneData
    var chips: [(String, CardChip.Look)] = []
    /// False where the chips name agents (a key's card), true where they name keys.
    var chipsMono = true
    var now = Date()
    let open: () -> Void

    var body: some View {
        Button(action: open) {
            VStack(alignment: .leading, spacing: 10) {
                HStack(alignment: .top, spacing: 12) {
                    VStack(alignment: .leading, spacing: 5) {
                        Text(name).font(mono ? .mono(size: 13, weight: .semibold) : .ui(size: 13, weight: .semibold))
                            .foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.middle)
                        HStack(spacing: 8) {
                            StateChip(text: state, tone: tone)
                            Text(who).font(.ui(size: 11.5)).foregroundStyle(Palette.faint).lineLimit(1)
                        }
                    }
                    Spacer(minLength: 0)
                    VStack(alignment: .trailing, spacing: 0) {
                        Text("\(total)").font(.ui(size: 24, weight: .semibold)).monospacedDigit().foregroundStyle(tone == .warn && total > UseBars.busy ? Palette.amber : Palette.ink)
                        Text(unit).font(.ui(size: 10)).foregroundStyle(Palette.faint)
                    }
                }
                HealthStrip(lane: lane, now: now)
                HStack {
                    Text("yesterday \(Self.hour(now))"); Spacer(); Text("now")
                }
                .font(.ui(size: 10)).monospacedDigit().foregroundStyle(Palette.dim)
                if !chips.isEmpty {
                    FlowRow(spacing: 6) { ForEach(chips.indices, id: \.self) { CardChip(text: chips[$0].0, look: chips[$0].1, mono: chipsMono) } }
                }
            }
            .padding(16)
            .frame(maxWidth: .infinity, alignment: .topLeading)
            .background(Palette.box, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(edge))
            .contentShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
        }
        .buttonStyle(.plain)
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(name), \(state), \(Fmt.count(total, "use")) \(unit == "uses today" ? "today" : "")")
        .accessibilityHint("Opens the detailed view on it")
    }

    private var edge: Color {
        switch tone { case .warn: Palette.amberEdge; case .bad: Palette.red.opacity(0.5); default: Palette.separator }
    }
    /// Where the strip starts: 24 hours ago.
    static func hour(_ d: Date) -> String {
        let f = DateFormatter()
        f.dateFormat = "HH:mm"
        return f.string(from: d.addingTimeInterval(-86400))
    }
}

/// "Working", "Not approved": a coloured capsule.
struct StateChip: View {
    let text: String
    var tone: Node.Tone = .plain
    var body: some View {
        Text(text).font(.ui(size: 10, weight: .semibold)).foregroundStyle(colour)
            .padding(.horizontal, 7).padding(.vertical, 1)
            .background(tone == .quiet ? Palette.field : colour.opacity(0.14), in: Capsule())
            .lineLimit(1).fixedSize()
    }
    private var colour: Color {
        switch tone { case .good, .plain: Palette.green; case .warn: Palette.amber; case .bad: Palette.red; case .new: Palette.blue; case .quiet: Palette.faint }
    }
}

/// Cards, as many to a row as fit, each at least 340 wide.
struct CardGrid<Content: View>: View {
    @ViewBuilder var content: Content
    var body: some View {
        LazyVGrid(columns: [GridItem(.adaptive(minimum: 340), spacing: 12, alignment: .top)], spacing: 12) { content }
    }
}

/// What the strip's colours mean, and the way back to the lanes.
struct StripLegend: View {
    var body: some View {
        HStack(spacing: 18) {
            item(Palette.green, "keys used, all fine")
            item(Palette.amberFill, "asked, new place or far above usual")
            item(Palette.red, "refused or stopped")
            item(Palette.track, "quiet")
            Text("Click a card to see its lanes.")
        }
        .font(.ui(size: 11.5)).foregroundStyle(Palette.faint)
    }
    private func item(_ c: Color, _ t: String) -> some View {
        HStack(spacing: 6) { RoundedRectangle(cornerRadius: 2).fill(c).frame(width: 14, height: 8); Text(t) }.fixedSize()
    }
}

/// The way to the timeline and lines, and the way back, at the foot of a section's page. The toolbar has no
/// switch any more, so each direction has to be on the page.
struct BackToDetailed: View {
    @AppStorage(ViewMode.key) private var mode = ViewMode.standard
    var body: some View {
        HStack(spacing: 4) {
            Text(mode == .simple ? "The timeline and lines are hidden." : "Showing the timeline and lines.").foregroundStyle(Palette.faint)
            Button(mode == .simple ? "Show them" : "Hide them") { withMotion(.easeOut(duration: 0.2)) { mode = mode == .simple ? .detailed : .simple } }
                .buttonStyle(.plain).foregroundStyle(Palette.mint)
                .help("Also in the View menu (⌘⇧S)")
        }
        .font(.ui(size: 11.5))
    }
}

/// Lays its children out left to right, wrapping onto new lines.
struct FlowRow: Layout {
    var spacing: CGFloat = 6
    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let width = proposal.width ?? .infinity
        var x: CGFloat = 0, y: CGFloat = 0, line: CGFloat = 0, widest: CGFloat = 0
        for s in subviews {
            let size = s.sizeThatFits(.unspecified)
            if x > 0, x + size.width > width { x = 0; y += line + spacing; line = 0 }
            x += size.width + spacing
            widest = max(widest, x - spacing)
            line = max(line, size.height)
        }
        return CGSize(width: min(widest, width), height: y + line)
    }
    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        var x = bounds.minX, y = bounds.minY, line: CGFloat = 0
        for s in subviews {
            let size = s.sizeThatFits(.unspecified)
            if x > bounds.minX, x + size.width > bounds.maxX { x = bounds.minX; y += line + spacing; line = 0 }
            s.place(at: CGPoint(x: x, y: y), proposal: ProposedViewSize(size))
            x += size.width + spacing
            line = max(line, size.height)
        }
    }
}
