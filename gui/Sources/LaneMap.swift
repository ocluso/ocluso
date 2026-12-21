import SwiftUI

// The picture Home, Projects and Keys share in Detailed: lanes on a time axis on the left, lines from their
// ends into nodes on the right (APP_DESIGN.md §2, §6). Lines and bars are one Canvas each; lanes and
// nodes are views on top.

/// A node on the right: a key, or who used one.
struct MapNode: Identifiable, Hashable {
    var id: String
    var name: String
    var state: String
    var tone: Node.Tone = .plain
    var mono = true
    /// "Open GITHUB_TOKEN →" under the nodes while it is lit.
    var openTitle: String?
}

/// A bar picked for its minute popover.
struct PickedSlot: Equatable {
    let row: String
    let slot: Int
}

/// A row on the left: a lane with its label, or a session's thin lane under it.
struct MapRow: Identifiable {
    var id: String { lane.id }
    let lane: LaneData
    var height: CGFloat = 64
    var sub = false
    /// Lines that stand out: far above usual, by target.
    var hot: Set<String> = []
    /// Lines for targets the lane lists but didn't use (dotted), or lists but ocluso lacks (dashed red).
    var listed: [String: FlowStyle] = [:]
    /// With the Time Machine: what the lane reached in its window, which the lines then show instead.
    var windowReach: [String: Reach]?
    var label: AnyView
}

struct LaneMap: View {
    let rows: [MapRow]
    let nodes: [MapNode]
    var axis: [String]
    var nodesTitle: String
    var labelWidth: CGFloat = Lane.labelWidth
    var now = Date()
    @Binding var focus: String?
    @Binding var focusLane: String?
    var open: ((MapNode) -> Void)?
    var openLane: ((String) -> Void)? // a focused lane's own page
    /// The Time Machine's ten minutes, as slots.
    var window: ClosedRange<Int>?
    /// The bar whose minute popover is open, and what it says.
    var picked: Binding<PickedSlot?>?
    var popover: ((PickedSlot) -> AnyView)?

    private let top: CGFloat = 28, nodeGap: CGFloat = 16
    static let lines: CGFloat = 180
    private var lines: CGFloat { Self.lines }

    /// The widths of the columns at a given width: the track, whether lines and nodes fit, the nodes' width.
    static func columns(_ width: CGFloat, label: CGFloat) -> (track: CGFloat, wide: Bool, nodeW: CGFloat) {
        let wide = width >= 860
        let nodeW: CGFloat = width >= 1060 ? Node.size.width : 180
        return (max(160, width - label - (wide ? lines + nodeW : 150)), wide, nodeW)
    }

    var body: some View {
        GeometryReader { g in
            let (track, wide, nodeW) = Self.columns(g.size.width, label: labelWidth)
            ZStack(alignment: .topLeading) {
                header(track: track, wide: wide)
                if let w = window, let n = rows.first?.lane.span.slots {
                    timeShade(w, slots: n, track: track)
                }
                if wide {
                    FlowLines(links: links, focus: focus, focusLane: focusLane)
                        .frame(width: lines, height: height).offset(x: labelWidth + track)
                        .allowsHitTesting(false)
                }
                ForEach(Array(rows.enumerated()), id: \.element.id) { i, r in
                    row(r, track: track, wide: wide).offset(y: rowY[i])
                        .accessibilitySortPriority(1) // the lanes first, then what they reached
                }
                if wide {
                    ForEach(Array(nodes.enumerated()), id: \.element.id) { j, n in
                        Node(name: n.name, state: n.state, tone: n.tone, mono: n.mono, focused: focus == n.id) {
                            focusLane = nil
                            focus = focus == n.id ? nil : n.id
                        }
                        .frame(width: nodeW).clipped()
                        .opacity(focus == nil || focus == n.id ? 1 : 0.45)
                        .offset(x: labelWidth + track + lines, y: nodeY(j))
                    }
                    if let f = focus, let n = nodes.first(where: { $0.id == f }), let t = n.openTitle, let open {
                        Button { open(n) } label: { Text(t).font(.ui(size: 12, weight: .medium)).foregroundStyle(Palette.mint) }
                            .buttonStyle(.plain)
                            .offset(x: labelWidth + track + lines, y: nodeY(nodes.count) + 4)
                    } else if focus == nil, let l = focusLane, let openLane {
                        Button { openLane(l) } label: { Text("Open this conversation →").font(.ui(size: 12, weight: .medium)).foregroundStyle(Palette.mint) }
                            .buttonStyle(.plain)
                            .offset(x: labelWidth + track + lines, y: nodeY(nodes.count) + 4)
                    }
                }
            }
            .frame(width: g.size.width, height: height + 30, alignment: .topLeading)
        }
        .frame(height: height + 30)
    }

    // MARK: Layout

    private var rowY: [CGFloat] {
        var y = top, out: [CGFloat] = []
        for (i, r) in rows.enumerated() {
            out.append(y)
            let next = i + 1 < rows.count ? rows[i + 1] : nil
            y += r.height + (next?.sub == true || r.sub ? 2 : 12)
        }
        return out
    }
    private var lanesHeight: CGFloat { zip(rows, rowY).map { $1 + $0.height }.max() ?? top }
    /// Nodes stack from the top; when the lanes are much taller they spread out, up to 96 apart.
    private func nodeY(_ j: Int) -> CGFloat {
        let n = CGFloat(max(nodes.count - 1, 1))
        let room = lanesHeight - top - Node.size.height
        let step = nodes.count > 1 ? min(96, max(Node.size.height + nodeGap, room / n)) : 0
        return top + CGFloat(j) * step
    }
    private var height: CGFloat { max(lanesHeight, nodes.isEmpty ? 0 : nodeY(nodes.count - 1) + Node.size.height + 28) + 8 }

    private var links: [FlowLink] {
        let ids = Set(nodes.map(\.id))
        let index = Dictionary(uniqueKeysWithValues: nodes.enumerated().map { ($1.id, $0) })
        var out: [FlowLink] = []
        for (i, r) in rows.enumerated() where !r.sub {
            let y = rowY[i] + r.height - 14
            for (target, reach) in r.windowReach ?? r.lane.reach where ids.contains(target) {
                let j = index[target]!
                out.append(FlowLink(id: r.id + "→" + target, lane: r.id, fromY: y, toY: nodeY(j) + Node.size.height / 2, key: target,
                                    count: reach.uses + (reach.uses == 0 ? reach.stopped : 0), style: FlowLink.style(reach, hot: r.hot.contains(target))))
            }
            for (target, style) in r.listed where ids.contains(target) && r.lane.reach[target] == nil {
                out.append(FlowLink(id: r.id + "→" + target, lane: r.id, fromY: y, toY: nodeY(index[target]!) + Node.size.height / 2, key: target, count: 0, style: style))
            }
        }
        return out
    }

    // MARK: Parts

    private func header(track: CGFloat, wide: Bool) -> some View {
        HStack(spacing: 0) {
            Color.clear.frame(width: labelWidth)
            HStack(spacing: 0) {
                ForEach(Array(axis.enumerated()), id: \.offset) { i, t in
                    Text(t).foregroundStyle(i == axis.count - 1 ? Palette.ink : Palette.dim)
                    if i < axis.count - 1 { Spacer(minLength: 4) }
                }
            }
            .font(.mono(size: 10)).frame(width: track)
            if wide {
                Color.clear.frame(width: lines)
                Text(nodesTitle.uppercased()).font(.mono(size: 10, weight: .medium)).tracking(0.8).foregroundStyle(Palette.dim).lineLimit(1).fixedSize()
            }
        }
        .frame(height: 16)
        .accessibilityHidden(true)
    }

    private func row(_ r: MapRow, track: CGFloat, wide: Bool) -> some View {
        let quietThen = window != nil && (r.windowReach ?? [:]).isEmpty
        let dim = (focusLane.map { $0 != r.id && !r.sub } ?? false) || (focus.map { r.lane.reach[$0] == nil && r.listed[$0] == nil } ?? false) || quietThen
        let pickedHere = picked?.wrappedValue.flatMap { $0.row == r.id ? $0.slot : nil }
        return HStack(spacing: 0) {
            r.label.environment(\.mapLane, r.lane).frame(width: labelWidth, height: r.height, alignment: .leading)
                .modifier(BusiestMinute(lane: r.lane) { s in picked?.wrappedValue = PickedSlot(row: r.id, slot: s) }.on(picked != nil && !r.sub))
            LaneTrack(lane: r.lane, focus: focus, picked: pickedHere, now: now, maxHeight: r.sub ? 16 : 28, window: window,
                      onPick: picked == nil || r.sub ? nil : { s in picked?.wrappedValue = pickedHere == s ? nil : PickedSlot(row: r.id, slot: s) })
                .accessibilityHidden(true) // the label speaks for the lane
                .frame(width: track, height: r.height, alignment: .bottom)
                .overlay(alignment: .bottomLeading) { anchor(r, slot: pickedHere, track: track) }
            if !wide { chips(r).frame(width: 150, alignment: .leading).padding(.leading, 10) }
        }
        .opacity(dim ? 0.35 : 1)
    }

    /// The Time Machine on the tracks: the ten minutes shaded, a blue line at the minute picked, its time on top.
    private func timeShade(_ w: ClosedRange<Int>, slots: Int, track: CGFloat) -> some View {
        let x0 = labelWidth + track * CGFloat(w.lowerBound) / CGFloat(slots)
        let x1 = labelWidth + track * CGFloat(w.upperBound + 1) / CGFloat(slots)
        let f = DateFormatter()
        f.dateFormat = "HH:mm"
        let at = f.string(from: Lanes.time(of: w.upperBound, span: rows.first?.lane.span ?? .hour, now: now))
        return ZStack(alignment: .topLeading) {
            Rectangle().fill(Palette.blue.opacity(0.07)).frame(width: x1 - x0, height: height - top + 6).offset(x: x0, y: top - 6)
            Rectangle().fill(Palette.blue).frame(width: 1.5, height: height - top + 10).offset(x: x1 - 1, y: top - 10)
            Text(at).font(.mono(size: 10, weight: .semibold)).foregroundStyle(.white)
                .padding(.horizontal, 7).frame(height: 18).background(Palette.blue, in: Capsule())
                .fixedSize().offset(x: x1 - 24, y: -2)
        }
        .allowsHitTesting(false).accessibilityHidden(true)
    }

    /// Where the minute popover hangs from: the picked bar.
    @ViewBuilder private func anchor(_ r: MapRow, slot: Int?, track: CGFloat) -> some View {
        if let s = slot, let popover, let binding = picked {
            // Padding, not offset: a popover hangs from the view's laid-out place.
            Color.clear.frame(width: 2, height: 2)
                .padding(.leading, track * (CGFloat(s) + 0.5) / CGFloat(max(r.lane.slots.count, 1)) - 1).padding(.bottom, 6)
                .popover(isPresented: Binding(get: { binding.wrappedValue != nil }, set: { if !$0 { binding.wrappedValue = nil } }), arrowEdge: .bottom) {
                    popover(PickedSlot(row: r.id, slot: s))
                }
        }
    }

    /// In a narrow window the lines go; each lane names what it reached instead.
    private func chips(_ r: MapRow) -> some View {
        let top = r.lane.reach.sorted { ($0.value.uses, $1.key) > ($1.value.uses, $0.key) }
        let names = Dictionary(uniqueKeysWithValues: nodes.map { ($0.id, $0.name) })
        return VStack(alignment: .leading, spacing: 3) {
            ForEach(top.prefix(2), id: \.key) { k, v in
                Text("\(names[k] ?? k) \(v.uses)").font(.mono(size: 10)).foregroundStyle(v.uses == 0 ? Palette.red : Palette.soft).lineLimit(1).truncationMode(.middle)
            }
            if top.count > 2 { Text("+ \(top.count - 2) more").font(.ui(size: 10)).foregroundStyle(Palette.faint) }
        }
    }
}

/// VoiceOver's way to the minute popover a click on a bar opens.
private struct BusiestMinute: ViewModifier {
    let lane: LaneData
    let pick: (Int) -> Void
    var enabled = false
    func on(_ e: Bool) -> Self { var c = self; c.enabled = e; return c }
    func body(content: Content) -> some View {
        if enabled, let s = lane.slots.indices.max(by: { lane.slots[$0].uses < lane.slots[$1].uses }), lane.slots[s].uses > 0 {
            content.accessibilityAction(named: "Show its busiest minute") { pick(s) }
        } else { content }
    }
}

/// The grouped box the picture sits in, with the legend along its foot.
struct MapBox<Content: View, Foot: View>: View {
    @ViewBuilder var content: Content
    @ViewBuilder var foot: Foot
    var body: some View {
        VStack(spacing: 0) {
            content.padding(.horizontal, 20).padding(.top, 8)
            Divider()
            // One line, or wrapped where the window is too narrow for it.
            ViewThatFits(in: .horizontal) { HStack(spacing: 18) { foot }; FlowRow(spacing: 12) { foot } }
                .font(.ui(size: 11)).foregroundStyle(Palette.faint)
                .padding(.horizontal, 20).padding(.vertical, 12)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .background(Palette.box, in: Palette.card)
        .overlay(Palette.card.strokeBorder(Palette.separator))
    }
}

/// One entry of a map's legend.
struct LegendItem: View {
    enum Look { case bar, stopped, newPlace, asking, used, refused, decoy }
    let look: Look
    let text: String
    var body: some View {
        HStack(spacing: 6) {
            switch look {
            case .bar: RoundedRectangle(cornerRadius: 1).fill(Palette.bar).frame(width: 4, height: 12)
            case .stopped: EventMarks.Glyph(kind: .stopped)
            case .newPlace: EventMarks.Glyph(kind: .newPlace)
            case .asking: Dashed(colour: Palette.amberFill)
            case .used: Capsule().fill(Palette.line).frame(width: 18, height: 3)
            case .refused: Dashed(colour: Palette.red)
            case .decoy: EventMarks.Glyph(kind: .decoy)
            }
            Text(text)
        }
        .fixedSize()
    }
    private struct Dashed: View {
        let colour: Color
        var body: some View {
            Path { p in p.move(to: CGPoint(x: 0, y: 1)); p.addLine(to: CGPoint(x: 18, y: 1)) }
                .stroke(colour, style: StrokeStyle(lineWidth: 2, dash: [4, 3])).frame(width: 18, height: 2)
        }
    }
}

/// A link in the legend row: "History →".
struct MapLink: View {
    let title: String
    let run: () -> Void
    var body: some View {
        Button(action: run) { Text(title + " →").font(.ui(size: 12, weight: .medium)).foregroundStyle(Palette.mint) }.buttonStyle(.plain).fixedSize()
    }
}

// MARK: - Need cards

/// One thing that needs you: a title, one detail line, its main action and "Show me".
struct NeedCard: View {
    let title: String
    var detail: String
    var button: String
    var tone: Node.Tone = .warn
    let act: () -> Void
    var show: (() -> Void)?
    /// The key it is about: adds Later, unless it has stopped working or run out.
    var later: Token?
    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.ui(size: 12.5, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(2).fixedSize(horizontal: false, vertical: true)
            Text(detail).font(.mono(size: 11)).foregroundStyle(Palette.soft).lineLimit(1).truncationMode(.tail).help(detail)
            HStack(spacing: 8) {
                Button(button, action: act).buttonStyle(MintButton())
                if let show { Button("Show me", action: show).buttonStyle(PillButton()) }
                if let later, later.rank != 0 { Spacer(minLength: 0); LaterMenu(token: later) }
            }
            .padding(.top, 4)
        }
        .padding(.horizontal, 16).padding(.vertical, 14)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .background(tone == .bad ? Palette.red.opacity(0.08) : Palette.amberBg, in: Palette.card)
        .overlay(Palette.card.strokeBorder(tone == .bad ? Palette.red.opacity(0.5) : Palette.amberEdge))
        .accessibilityElement(children: .contain)
    }
}

/// Need cards, three to a row; the rest behind "N more".
struct NeedGrid<Card: View>: View {
    let count: Int
    /// The cards; told whether all are shown or the first three.
    @ViewBuilder var cards: (Bool) -> Card
    @State private var all = false
    var body: some View {
        VStack(alignment: .trailing, spacing: 6) {
            LazyVGrid(columns: [GridItem(.adaptive(minimum: 230), spacing: 12, alignment: .top)], spacing: 12) { cards(all) }
            if count > 3 { MapLink(title: all ? "Show fewer" : "\(count - 3) more") { all.toggle() } }
        }
    }
}

/// The page's headline: "4 agent conversations at work. 1 is far above its usual rate."
struct MapHeadline: View {
    var eyebrow: String?
    let text: String
    var warn: String?
    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            if let eyebrow { Text(eyebrow).font(.ui(size: 12)).foregroundStyle(Palette.faint) }
            (Text(text + (warn == nil || text.isEmpty ? "" : " ")) + Text(warn ?? "").foregroundColor(Palette.amber))
                .font(.ui(size: 23, weight: .bold)).tracking(-0.2).foregroundStyle(Palette.ink)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityAddTraits(.isHeader)
        }
    }
}

/// Axis labels for a span ending now.
func axisLabels(_ span: LaneSpan, now: Date) -> [String] {
    let f = DateFormatter()
    f.dateFormat = "HH:mm"
    let parts = span == .hour ? 4 : 3
    return (0..<parts).map { f.string(from: now.addingTimeInterval(-span.length * Double(parts - $0) / Double(parts))) } + ["now"]
}
