import SwiftUI

// The Simple view (APP_DESIGN.md §5–6, build step 4): the same facts as the lanes, as cards and sentences.

/// 24 hourly cells: green fine, amber needs a look, red refused or stopped, grey quiet. Each says its hour.
struct HealthStrip: View {
    let lane: LaneData
    var now = Date()

    var body: some View {
        HStack(spacing: 2) {
            ForEach(lane.slots.indices, id: \.self) { h in
                let (colour, words) = cell(h)
                RoundedRectangle(cornerRadius: 2).fill(colour).frame(maxWidth: .infinity).help(words)
            }
        }
        .frame(height: 12)
        .accessibilityElement().accessibilityLabel(summary)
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
    var body: some View {
        Text(text).font(.mono(size: 10.5, weight: .medium)).lineLimit(1)
            .foregroundStyle(tone)
            .padding(.horizontal, 7).padding(.vertical, 3)
            .background(fill, in: RoundedRectangle(cornerRadius: 6, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous)
                .strokeBorder(edge, style: StrokeStyle(lineWidth: 1, dash: look == .missing || look == .quiet ? [3, 2] : [])))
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
    var now = Date()
    let open: () -> Void

    var body: some View {
        Button(action: open) {
            VStack(alignment: .leading, spacing: 10) {
                HStack(alignment: .top, spacing: 12) {
                    VStack(alignment: .leading, spacing: 5) {
                        Text(name).font(mono ? .mono(size: 12, weight: .semibold) : .ui(size: 13, weight: .semibold))
                            .foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.middle)
                        HStack(spacing: 8) {
                            StateChip(text: state, tone: tone)
                            Text(who).font(.ui(size: 11)).foregroundStyle(Palette.faint).lineLimit(1)
                        }
                    }
                    Spacer(minLength: 0)
                    VStack(alignment: .trailing, spacing: 0) {
                        Text("\(total)").font(.ui(size: 20, weight: .semibold)).monospacedDigit().foregroundStyle(tone == .warn && total > UseBars.busy ? Palette.amber : Palette.ink)
                        Text(unit).font(.ui(size: 10)).foregroundStyle(Palette.faint)
                    }
                }
                HealthStrip(lane: lane, now: now)
                HStack {
                    Text("yesterday \(Self.hour(now))"); Spacer(); Text("now")
                }
                .font(.mono(size: 9.5)).foregroundStyle(Palette.dim)
                if !chips.isEmpty {
                    FlowRow(spacing: 6) { ForEach(chips.indices, id: \.self) { CardChip(text: chips[$0].0, look: chips[$0].1) } }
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
        Text(text).font(.ui(size: 10.5, weight: .semibold)).foregroundStyle(colour)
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
        .font(.ui(size: 11)).foregroundStyle(Palette.faint)
    }
    private func item(_ c: Color, _ t: String) -> some View {
        HStack(spacing: 6) { RoundedRectangle(cornerRadius: 2).fill(c).frame(width: 14, height: 8); Text(t) }.fixedSize()
    }
}

/// "Simple view leaves out the timeline and lines. Show the detailed view"
struct BackToDetailed: View {
    @AppStorage(ViewMode.key) private var mode = ViewMode.standard
    var body: some View {
        HStack(spacing: 4) {
            Text("Simple view leaves out the timeline and lines.").foregroundStyle(Palette.faint)
            Button("Show the detailed view") { mode = .detailed }.buttonStyle(.plain).foregroundStyle(Palette.mint)
        }
        .font(.ui(size: 12))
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

// MARK: - Home rows

/// One conversation in a sentence: "Used GITHUB_TOKEN 60×. Stopped once: gh secret set." and its count this hour.
struct SimpleRow: View {
    let lane: LaneData
    var note: String?
    var session: String? // an agent conversation's, for Pause
    let open: () -> Void

    var body: some View {
        Button(action: open) {
            // Side by side down to the smallest window (760): the sentence wraps.
            HStack(alignment: .center, spacing: 20) {
                name.frame(width: 240, alignment: .leading)
                words.frame(maxWidth: .infinity, alignment: .leading)
                if let s = session { PauseButton(session: s, compact: true) }
                count
            }
            .padding(.vertical, 14)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityElement(children: .combine)
        .accessibilityHint("Opens the detailed view on it")
    }

    private var name: some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(lane.title).font(.ui(size: 13.5, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(1)
            Text(lane.folder).font(.mono(size: 11)).foregroundStyle(Palette.faint).lineLimit(1).truncationMode(.middle)
        }
    }
    private var words: some View {
        (Text(Self.sentence(lane)) + Text(note.map { " " + $0 } ?? "").foregroundColor(Palette.amber).fontWeight(.semibold))
            .font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
    }
    private var count: some View {
        VStack(alignment: .trailing, spacing: 0) {
            Text("\(lane.total)").font(.ui(size: 21, weight: .semibold)).monospacedDigit().foregroundStyle(note == nil ? Palette.ink : Palette.amber)
            Text("this hour").font(.ui(size: 10.5)).foregroundStyle(Palette.faint)
        }
        .frame(width: 80, alignment: .trailing)
    }

    /// "Used GITHUB_TOKEN 60×, ANTHROPIC_API_KEY 8×. Stopped once: gh secret set. Asked for CLOUDFLARE_API_TOKEN."
    static func sentence(_ l: LaneData) -> String {
        var parts: [String] = []
        let used = l.reach.filter { $0.value.uses > 0 }.sorted { ($0.value.uses, $1.key) > ($1.value.uses, $0.key) }.map { "\($0.key) \($0.value.uses)×" }
        if !used.isEmpty { parts.append("Used " + used.joined(separator: ", ")) }
        let stops = l.marks.filter { $0.kind == .stopped }
        if let first = stops.first {
            let what = first.text.replacingOccurrences(of: "Stopped: ", with: "")
            parts.append(stops.count == 1 ? "Stopped once: \(what)" : "Stopped \(stops.count) times, first: \(what)")
        }
        for m in l.marks where m.kind == .newPlace { parts.append(m.text.replacingOccurrences(of: " (new)", with: ", a new place")) }
        for k in Set(l.marks.filter { $0.kind == .asking }.compactMap(\.key)).sorted() { parts.append("Asked for \(k)") }
        return parts.isEmpty ? "Nothing yet." : parts.joined(separator: ". ") + "."
    }
}
