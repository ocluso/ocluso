import SwiftUI

// The parts every A + C screen is drawn with (APP_DESIGN.md §5): a lane per conversation, folder, key or
// agent on a time axis; one bar per minute or hour; marks above the bars; lines from the lanes' ends into
// the keys, hosts or agents they reached. Bars and lines are drawn with Canvas, one layer each; lanes,
// marks and nodes are views, so they stay accessible and clickable.

// MARK: - Data

/// One minute (of an hour) or one hour (of a day) on a lane's time axis.
struct UseSlot: Hashable {
    var uses = 0
    var byKey: [String: Int] = [:]
}

/// What a mark above the bars says. Always drawn on top, never merged into a bar.
enum MarkKind: String, Hashable {
    case stopped, newPlace, asking
    /// Something touched one of ocluso's decoys: a red target. Only opening its file is quiet: a grey one.
    case decoy, decoyQuiet
}

struct LaneMark: Identifiable, Hashable {
    var id: String
    var slot: Int
    var kind: MarkKind
    var key: String?
    var text: String
}

/// The time axis a lane is drawn on: the last hour by minute, or the last day by hour.
enum LaneSpan: Hashable {
    case hour, day
    var slots: Int { self == .hour ? 60 : 24 }
    var slotLength: TimeInterval { self == .hour ? 60 : 3600 }
    var length: TimeInterval { Double(slots) * slotLength }
}

/// How one lane reached one key: what the line into it says.
struct Reach: Hashable {
    var uses = 0
    var stopped = 0
    var asking = 0
    var newPlace = 0
}

/// One lane: a conversation, folder, key or agent, with what it did in the span.
struct LaneData: Identifiable, Hashable {
    var id: String
    var title: String
    var folder: String
    var actor: String
    var span: LaneSpan
    var slots: [UseSlot]
    var marks: [LaneMark]
    var reach: [String: Reach] // by what the line reaches: a key, or who used one
    /// The agent's own id for the conversation, when it gave one.
    var session: String?
    var total: Int { slots.reduce(0) { $0 + $1.uses } }
    var stopped: Int { marks.filter { $0.kind == .stopped }.count }
    /// Two letters for the lane's badge.
    var badge: String { Self.badge(actor) }
    static func badge(_ actor: String) -> String {
        switch actor {
        case "human": return "›_"
        case "claude-code": return "CC"
        case "codex": return "CX"
        case "gemini-cli": return "GE"
        case "cursor": return "CU"
        default: return String(Agents.label(actor).prefix(2)).uppercased()
        }
    }
}

enum Lanes {
    /// One lane per agent conversation: its own session id, or else who and in which folder, as
    /// `ActivityTask.group` tells them apart. Newest activity first; "You" last.
    /// `newHosts` are places a key went for the first time, or the log ids of those uses (from `alerts --json`).
    static func conversations(_ entries: [AuditEntry], span: LaneSpan, now: Date, newHosts: Set<String> = []) -> [LaneData] {
        let start = now.addingTimeInterval(-span.length)
        var lanes: [String: LaneData] = [:]
        var last: [String: Date] = [:]
        for e in entries where e.time >= start && e.time < now && onLane(e) {
            let folder = e.cwd.map(Folder.short) ?? ""
            let id = conversationID(e)
            let slot = min(span.slots - 1, max(0, Int(e.time.timeIntervalSince(start) / span.slotLength)))
            var lane = lanes[id] ?? LaneData(id: id, title: title(e, folder: folder), folder: folder, actor: e.actor, span: span,
                                             slots: Array(repeating: UseSlot(), count: span.slots), marks: [], reach: [:])
            for k in e.tokens ?? [] { lane.add(e, kind: mark(e, newHosts), slot: slot, to: k) }
            if (e.tokens ?? []).isEmpty, let m = mark(e, newHosts) { lane.add(e, kind: m, slot: slot, to: "") } // no key: a mark, no line
            lane.session = lane.session ?? e.session ?? e.talk
            lanes[id] = lane
            last[id] = max(last[id] ?? .distantPast, e.time)
        }
        return lanes.values.sorted { a, b in
            if (a.actor == "human") != (b.actor == "human") { return b.actor == "human" }
            return (last[a.id] ?? .distantPast, b.id) > (last[b.id] ?? .distantPast, a.id)
        }
    }

    /// One conversation: the agent's own session id, else the one it was joined to, else who worked in which folder.
    static func conversationID(_ e: AuditEntry) -> String {
        (e.session ?? e.talk).map { "s:" + $0 } ?? "\(e.actor)|\(e.client ?? "")|\(e.cwd.map(Folder.short) ?? "")"
    }

    /// Some uses are logged without a session id (seen with gh). Such a use joins the one identified conversation of the
    /// same agent in the same folder; with none, or more than one, it keeps its own row.
    static func joinTalks(_ entries: [AuditEntry]) -> [AuditEntry] {
        func place(_ e: AuditEntry) -> String? { e.isAgent ? e.cwd.map { (e.client?.lowercased() ?? e.actor) + "|" + $0 } : nil }
        var known: [String: Set<String>] = [:]
        for e in entries { if let s = e.session, let p = place(e) { known[p, default: []].insert(s) } }
        return entries.map { e in
            guard e.session == nil, let p = place(e), let here = known[p], here.count == 1 else { return e }
            var e = e
            e.talk = here.first
            return e
        }
    }

    /// "Codex · api": who, and the folder's own name.
    private static func title(_ e: AuditEntry, folder: String) -> String {
        let who = e.actor == "human" ? "You · Terminal" : Agents.label(e.client?.lowercased() ?? e.actor)
        guard e.actor != "human" else { return who }
        return folder.isEmpty ? who : "\(who) · \(Folder.name(folder))"
    }

    /// Where a slot starts, for a label.
    static func time(of slot: Int, span: LaneSpan, now: Date) -> Date {
        now.addingTimeInterval(-span.length + Double(slot) * span.slotLength)
    }
}

// MARK: - UseBars

/// One bar per minute or hour. Height grows with the square root of the count, capped; a slot with
/// more than 20 uses turns amber. Never one mark per use.
struct UseBars: View {
    let slots: [UseSlot]
    var span: LaneSpan = .hour
    var now = Date()
    /// A key lit from its node: only its uses stay bright.
    var focus: String?
    /// The slot whose minute popover is open.
    var picked: Int?
    var onPick: ((Int) -> Void)?
    /// 28 on a lane; less on a session's thin lane.
    var maxHeight: CGFloat = 28

    static let busy = 20
    static func height(_ n: Int, max: CGFloat = 28) -> CGFloat { n == 0 ? 0 : min(max, (4 + 7 * CGFloat(Double(n).squareRoot())) * max / 28) }

    var body: some View {
        GeometryReader { g in
            Canvas { ctx, size in
                let w = size.width / CGFloat(max(slots.count, 1))
                // The empty track.
                ctx.fill(Path(CGRect(x: 0, y: size.height - 1, width: size.width, height: 1)), with: .color(Palette.track))
                for (i, s) in slots.enumerated() where s.uses > 0 {
                    let lit = focus.map { s.byKey[$0] ?? 0 } // nil: no key is lit
                    let h = Self.height(lit.flatMap { $0 > 0 ? $0 : nil } ?? s.uses, max: maxHeight)
                    let colour: Color = i == picked || (lit ?? 0) > 0 ? Palette.mintFill : s.uses > Self.busy ? Palette.amberFill : Palette.bar
                    let rect = CGRect(x: CGFloat(i) * w, y: size.height - 1 - h, width: max(w - 1, 1), height: h)
                    var c = ctx
                    if lit == 0 { c.opacity = 0.2 }
                    c.fill(Path(roundedRect: rect, cornerRadius: 1), with: .color(colour))
                }
            }
            .contentShape(Rectangle())
            .gesture(SpatialTapGesture().onEnded { t in
                let i = Int(t.location.x / g.size.width * CGFloat(slots.count))
                if slots.indices.contains(i), slots[i].uses > 0 { onPick?(i) }
            }, including: onPick == nil ? .none : .all)
        }
        .frame(height: maxHeight + 1)
        .accessibilityElement()
        .accessibilityLabel(summary)
        .accessibilityChartDescriptor(self)
    }

    private var summary: String {
        let total = slots.reduce(0) { $0 + $1.uses }
        let peak = slots.map(\.uses).max() ?? 0
        return "\(Fmt.count(total, "use")) \(span == .hour ? "this hour" : "today"), at most \(peak) in one \(span == .hour ? "minute" : "hour")"
    }
}

extension UseBars: AXChartDescriptorRepresentable {
    func makeChartDescriptor() -> AXChartDescriptor {
        let f = DateFormatter()
        f.dateFormat = "HH:mm"
        let x = AXCategoricalDataAxisDescriptor(title: span == .hour ? "Minute" : "Hour",
                                                 categoryOrder: slots.indices.map { f.string(from: Lanes.time(of: $0, span: span, now: now)) })
        let peak = Double(max(slots.map(\.uses).max() ?? 0, 1))
        let y = AXNumericDataAxisDescriptor(title: "Uses", range: 0...peak, gridlinePositions: []) { "\(Int($0)) uses" }
        let points = slots.indices.map { AXDataPoint(x: x.categoryOrder[$0], y: Double(slots[$0].uses)) }
        return AXChartDescriptor(title: "Uses", summary: summary, xAxis: x, yAxis: y, additionalAxes: [],
                                 series: [AXDataSeriesDescriptor(name: "Uses", isContinuous: false, dataPoints: points)])
    }
}

// MARK: - EventMarks

/// Stopped (red square), new place (blue diamond), asking (amber ring), above the bars. Each says what it is.
struct EventMarks: View {
    let marks: [LaneMark]
    var slots = 60
    var focus: String?
    /// With the Time Machine: marks after this slot fade, and a request not yet made isn't there.
    var after: Int?

    var body: some View {
        GeometryReader { g in
            ForEach(shown.filter { !($0.mark.kind == .asking && $0.mark.slot > (after ?? .max)) }, id: \.mark.id) { m, offset in
                Glyph(kind: m.kind)
                    .opacity((focus == nil || focus == m.key ? 1 : 0.2) * (m.slot > (after ?? .max) ? 0.12 : 1))
                    .help(m.text)
                    .accessibilityLabel(m.text)
                    .position(x: g.size.width * (CGFloat(m.slot) + 0.5) / CGFloat(max(slots, 1)) + offset, y: m.kind == .asking ? 8 : 7)
            }
        }
        .frame(height: 16)
    }

    /// One mark of each kind per slot, side by side when a slot has more than one kind.
    private var shown: [(mark: LaneMark, offset: CGFloat)] {
        var seen = Set<String>()
        let one = marks.filter { seen.insert("\($0.slot)|\($0.kind)").inserted }
        let bySlot = Dictionary(grouping: one, by: \.slot)
        return one.map { m in
            let here = bySlot[m.slot] ?? [m]
            let i = CGFloat(here.firstIndex(of: m) ?? 0), n = CGFloat(here.count)
            return (m, (i - (n - 1) / 2) * 11)
        }
    }

    struct Glyph: View {
        let kind: MarkKind
        var body: some View {
            switch kind {
            case .stopped: RoundedRectangle(cornerRadius: 2).fill(Palette.red).frame(width: 8, height: 8)
            case .newPlace: Rectangle().fill(Palette.blue).frame(width: 7, height: 7).rotationEffect(.degrees(45))
            case .asking:
                Circle().strokeBorder(Palette.amberFill, lineWidth: 2).frame(width: 16, height: 16)
                    .background(Circle().stroke(Palette.amberBg, lineWidth: 4))
            case .decoy, .decoyQuiet:
                let tint = kind == .decoy ? Palette.red : Palette.faint
                ZStack { Circle().strokeBorder(tint, lineWidth: 1.5).frame(width: 13, height: 13); Circle().fill(tint).frame(width: 4, height: 4) }
            }
        }
    }
}

// MARK: - Lane

/// A lane: its label (name, folder, one note line) and its time track. The label is a button that focuses it.
struct Lane: View {
    let lane: LaneData
    var note: String?
    var noteTone: Color = Palette.faint
    var tint: Color = Palette.soft
    /// 64 for conversations; 76 for folders, keys and agents.
    var height: CGFloat = 64
    var focus: String?
    var picked: Int?
    var now = Date()
    var dimmed = false
    var onFocus: (() -> Void)?
    var onPick: ((Int) -> Void)?

    static let labelWidth: CGFloat = 232

    var body: some View {
        HStack(spacing: 0) {
            Button { onFocus?() } label: { LaneLabel(lane: lane, note: note, noteTone: noteTone, tint: tint) }.buttonStyle(.plain)
                .frame(width: Self.labelWidth, alignment: .leading)
            LaneTrack(lane: lane, focus: focus, picked: picked, now: now, onPick: onPick)
        }
        .frame(height: height)
        .opacity(dimmed ? 0.35 : 1)
        .accessibilityElement(children: .combine)
        .accessibilityLabel(LaneLabel.spoken(lane, note: note))
    }
}

/// The marks and bars of a lane, without its label.
struct LaneTrack: View {
    let lane: LaneData
    var focus: String?
    var picked: Int?
    var now = Date()
    var maxHeight: CGFloat = 28
    var onPick: ((Int) -> Void)?
    var body: some View {
        VStack(spacing: 0) {
            if maxHeight >= 28 { EventMarks(marks: lane.marks, slots: lane.span.slots, focus: focus) }
            UseBars(slots: lane.slots, span: lane.span, now: now, focus: focus, picked: picked, onPick: onPick, maxHeight: maxHeight)
        }
        .padding(.bottom, 4)
    }
}

/// A conversation's label: a badge, its name, its folder, one note.
struct LaneLabel: View {
    let lane: LaneData
    var note: String?
    var noteTone: Color = Palette.faint
    var tint: Color = Palette.soft
    var body: some View {
        HStack(spacing: 12) {
            Text(lane.badge).font(.ui(size: 11, weight: .semibold)).foregroundStyle(tint)
                .frame(width: 34, height: 34)
                .background(Palette.field, in: RoundedRectangle(cornerRadius: 9, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 9, style: .continuous).strokeBorder(Palette.separator))
            VStack(alignment: .leading, spacing: 1) {
                Text(lane.title).font(.ui(size: 12.5, weight: .semibold)).foregroundStyle(Palette.ink).truncationMode(.tail)
                if !lane.folder.isEmpty { Text(lane.folder).font(.mono(size: 10.5)).foregroundStyle(Palette.faint).truncationMode(.middle) }
                Text(note ?? Self.uses(lane)).font(.ui(size: 10.5, weight: .semibold)).foregroundStyle(note == nil ? Palette.faint : noteTone)
            }
            .lineLimit(1)
        }
        .contentShape(Rectangle())
    }

    static func uses(_ lane: LaneData) -> String { "\(Fmt.count(lane.total, "use")) \(lane.span == .hour ? "this hour" : "today")" }

    /// "Codex · release 1.4, 60 uses this hour, 6 times usual, stopped once".
    static func spoken(_ lane: LaneData, note: String?, titled: Bool = true) -> String {
        var parts = (titled ? [lane.title] : []) + [uses(lane)]
        if let note { parts.append(note) }
        let s = lane.stopped
        if s > 0 { parts.append(s == 1 ? "stopped once" : "stopped \(s) times") }
        if lane.marks.contains(where: { $0.kind == .newPlace }) { parts.append("went somewhere new") }
        if lane.marks.contains(where: { $0.kind == .asking }) { parts.append("asking now") }
        return parts.joined(separator: ", ")
    }
}

private struct MapLaneKey: EnvironmentKey { static let defaultValue: LaneData? = nil }
extension EnvironmentValues {
    /// The lane beside a map's label, so the label can speak for both.
    var mapLane: LaneData? { get { self[MapLaneKey.self] } set { self[MapLaneKey.self] = newValue } }
}

/// VoiceOver: a lane is one element, its label with its uses and marks, and its bars as a chart.
struct SpeaksLane: ViewModifier {
    @Environment(\.mapLane) private var lane
    /// "GITHUB_TOKEN, Working", when the label says more than the lane's title.
    var lead: String?
    var note: String?
    func body(content: Content) -> some View {
        if let lane {
            content // a button already: one element, which keeps its press
                .accessibilityLabel((lead.map { $0 + ", " } ?? "") + LaneLabel.spoken(lane, note: note, titled: lead == nil))
                .accessibilityChartDescriptor(UseBars(slots: lane.slots, span: lane.span))
        } else { content }
    }
}

// MARK: - FlowLines

/// How a line is drawn. Dashed amber: asking. Dashed red: only refused. Dashed blue: new place.
/// Dotted: listed, unused. Amber: far above its usual rate.
enum FlowStyle: Hashable {
    case used, hot, asking, refused, newPlace, unused
}

/// A line from a lane's end (left edge) into a node (right edge), in the lines layer's own coordinates.
struct FlowLink: Identifiable, Hashable {
    var id: String
    var lane = ""
    var fromY: CGFloat
    var toY: CGFloat
    var key: String
    var count: Int
    var style: FlowStyle

    /// Width 1 + 1.3·log2(n+1), at most 8; asking lines a steady 2.5.
    static func width(_ n: Int, _ style: FlowStyle) -> CGFloat {
        style == .asking ? 2.5 : style == .unused ? 1 : min(8, 1 + 1.3 * CGFloat(log2(Double(max(n, 1)) + 1)))
    }

    /// The line from one lane's reach into a key.
    static func style(_ r: Reach, hot: Bool) -> FlowStyle {
        if r.asking > 0 { return .asking }
        if r.uses == 0 && r.stopped > 0 { return .refused }
        if hot { return .hot }
        if r.newPlace > 0 { return .newPlace }
        return r.uses == 0 ? .unused : .used
    }
}

/// Curves from lane ends to nodes, one Canvas. The count is written at ¾ of the curve, with a halo in the window's colour.
struct FlowLines: View {
    let links: [FlowLink]
    var focus: String?
    /// A lane picked from its label: only its lines stay bright.
    var focusLane: String?
    /// Counts below this are left unwritten: the width says enough.
    var labelFrom = 5

    var body: some View {
        Canvas { ctx, size in
            var labels: [(CGPoint, String, Color, Double)] = []
            for l in links {
                let from = CGPoint(x: 0, y: l.fromY), to = CGPoint(x: size.width, y: l.toY)
                let mid = size.width / 2
                var p = Path()
                p.move(to: from)
                p.addCurve(to: to, control1: CGPoint(x: mid, y: from.y), control2: CGPoint(x: mid, y: to.y))
                let (colour, dash) = look(l)
                let quiet = l.style == .used || l.style == .unused ? 0.45 : 1
                let opacity = focusLane.map { $0 == l.lane ? 1 : 0.07 } ?? (focus == nil ? quiet : focus == l.key ? 1 : 0.07)
                var c = ctx
                c.opacity = opacity
                let lit = focus == l.key
                c.stroke(p, with: .color(lit && l.style == .used ? Palette.mintFill : colour),
                         style: StrokeStyle(lineWidth: FlowLink.width(l.count, l.style), lineCap: .round, dash: dash))
                if l.count >= labelFrom, l.style != .unused {
                    labels.append((Self.point(at: 0.75, from: from, to: to, mid: mid), "\(l.count)", l.style == .hot ? Palette.amber : Palette.soft, opacity < 0.1 ? 0.1 : 1))
                }
            }
            // Labels never sit on top of each other.
            labels.sort { $0.0.y < $1.0.y }
            for i in labels.indices.dropFirst() where labels[i].0.y - labels[i - 1].0.y < 14 { labels[i].0.y = labels[i - 1].0.y + 14 }
            for (pt, text, colour, opacity) in labels {
                var c = ctx
                c.opacity = opacity
                let t = c.resolve(Text(text).font(.mono(size: 10, weight: .medium)).foregroundColor(colour))
                let s = t.measure(in: size)
                let box = CGRect(x: pt.x - s.width / 2 - 3, y: pt.y - s.height / 2 - 1, width: s.width + 6, height: s.height + 2)
                c.fill(Path(roundedRect: box, cornerRadius: 4), with: .color(Palette.window))
                c.draw(t, at: pt)
            }
        }
        .accessibilityHidden(true) // the lanes and nodes say what the lines show
    }

    private func look(_ l: FlowLink) -> (Color, [CGFloat]) {
        switch l.style {
        case .used: return (Palette.line, [])
        case .hot: return (Palette.amberFill, [])
        case .asking: return (Palette.amberFill, [6, 5])
        case .refused: return (Palette.red, [6, 5])
        case .newPlace: return (Palette.blue, [6, 5])
        case .unused: return (Palette.line, [1, 4])
        }
    }

    /// A point on the cubic curve at t.
    static func point(at t: CGFloat, from a: CGPoint, to d: CGPoint, mid: CGFloat) -> CGPoint {
        let b = CGPoint(x: mid, y: a.y), c = CGPoint(x: mid, y: d.y), u = 1 - t
        let x = u * u * u * a.x + 3 * u * u * t * b.x + 3 * u * t * t * c.x + t * t * t * d.x
        let y = u * u * u * a.y + 3 * u * u * t * b.y + 3 * u * t * t * c.y + t * t * t * d.y
        return CGPoint(x: x, y: y)
    }
}

// MARK: - Node

/// A key, a host, or who used it: a dot, the name, one state line. Focused: a mint edge.
struct Node: View {
    enum Tone: Hashable { case plain, good, warn, bad, quiet, new }
    let name: String
    var state: String
    var tone: Tone = .plain
    var mono = true
    var focused = false
    var action: (() -> Void)?

    static let size = CGSize(width: 224, height: 48)

    var body: some View {
        Button { action?() } label: {
            HStack(spacing: 10) {
                dot
                VStack(alignment: .leading, spacing: 2) {
                    Text(name).font(mono ? .mono(size: 11, weight: .medium) : .ui(size: 11.5, weight: .semibold)).foregroundStyle(Palette.ink)
                        .lineLimit(1).truncationMode(.middle)
                    Text(state).font(.ui(size: 10.5)).foregroundStyle(stateColour).lineLimit(1)
                }
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 12)
            .frame(width: Self.size.width, height: Self.size.height)
            .background(focused ? Palette.mintBg : Palette.box, in: Palette.card)
            .overlay(Palette.card.strokeBorder(edge, lineWidth: focused ? 1.5 : 1))
            .contentShape(Palette.card)
        }
        .buttonStyle(.plain)
        .accessibilityLabel("\(name), \(state)")
        .accessibilityAddTraits(focused ? [.isButton, .isSelected] : .isButton)
    }

    @ViewBuilder private var dot: some View {
        if tone == .new {
            Rectangle().fill(Palette.blue).frame(width: 7, height: 7).rotationEffect(.degrees(45)).frame(width: 8)
        } else {
            RoundedRectangle(cornerRadius: 2).fill(dotColour).frame(width: 8, height: 8)
        }
    }
    private var dotColour: Color {
        switch tone {
        case .plain, .good: return Palette.green
        case .warn: return Palette.amberFill
        case .bad: return Palette.red
        case .quiet: return Palette.quiet
        case .new: return Palette.blue
        }
    }
    private var stateColour: Color {
        switch tone {
        case .warn: return Palette.amber
        case .bad: return Palette.red
        case .new: return Palette.blue
        default: return Palette.faint
        }
    }
    private var edge: Color {
        if focused { return Palette.mint }
        switch tone {
        case .warn: return Palette.amberEdge
        case .bad: return Palette.red.opacity(0.5)
        default: return Palette.separator
        }
    }
}
