import SwiftUI

// What the pages of one agent, one conversation and one project share, in the key page's look: the bar that says
// a conversation is far above its usual rate, the one line a page draws, and a row that says a thing and has one button.

/// "Codex in web has used GITHUB_TOKEN 22 times this hour, 26× its usual rate. The same call every 60 seconds
/// since 12:38." and Pause.
struct TalkHotBar: View {
    let hot: HotTalk
    /// What the sentence starts with, where the conversation's own name would repeat the page's title.
    var name: String?
    let now: Date
    @EnvironmentObject private var store: TokenStore
    @ObservedObject private var pause = PauseState.shared

    var body: some View {
        let h = hot
        let paused = h.session.map(pause.sessions.contains) ?? false
        let from = now.addingTimeInterval(-3600)
        let mine = store.activity.filter { $0.time >= from && $0.time < now && Lanes.conversationID($0) == h.lane }
        let lead = Text(name ?? h.title).fontWeight(.semibold).foregroundColor(Palette.ink)
        let key = Text(h.key).font(.mono(size: 13))
        let rate = Text(", \(Int(h.times.rounded()))\u{00D7} its usual rate.").foregroundColor(Palette.amber)
        let loop = Text(Lanes.loop(mine).map { " " + $0 } ?? "")
        let running = Text(" has used ") + key + Text(" \(h.uses) times this hour") + rate + loop
        let stopped = Text(" is paused. It used ") + key + Text(" \(h.uses) times this hour.")
        HStack(spacing: 12) {
            Circle().fill(paused ? Palette.red : Palette.amberFill).frame(width: 9, height: 9).accessibilityHidden(true)
            (lead + (paused ? stopped : running))
                .font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true).frame(maxWidth: .infinity, alignment: .leading)
            if let s = h.session {
                Button(paused ? "Resume its keys" : "Pause its keys") { Task { await pause.toggle(s) } }
                    .buttonStyle(HomeButton(strong: !paused && pause.all == nil)).disabled(pause.working || pause.all != nil)
                    .help(pause.all != nil ? "All agents are paused" : paused ? "It gets keys again" : "It gets no key until you resume it. Terminals keep working")
            }
        }
        .padding(.horizontal, 16).padding(.vertical, 10)
        .background(Palette.box, in: HomeTiles.shape)
        .overlay(HomeTiles.shape.strokeBorder(paused ? Palette.separator : Palette.amberEdge))
        .accessibilityElement(children: .contain)
        .task { await pause.refresh() }
    }
}

/// One end of a line: a name and what is said of it. A key's name is in the command font.
struct LineEnd: Identifiable {
    var id: String
    var name: String
    var says: String
    var mono = true
    /// The colour of what is said, and of the box's edge.
    var tone = Palette.faint
    var edge = Palette.separator
    /// Listed or refused, not used: the edge is dashed.
    var dashed = false
    var help = ""
    var open: (() -> Void)?
}

/// A box at one end of a line. With something to open, it is a button.
struct LineEndBox: View {
    let end: LineEnd
    let height: CGFloat
    var body: some View {
        let face = VStack(alignment: .leading, spacing: 1) {
            Text(end.name).font(end.mono ? .mono(size: 13, weight: .semibold) : .ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.middle)
            Text(end.says).font(.ui(size: 11.5)).foregroundStyle(end.tone).lineLimit(1)
        }
        .padding(.horizontal, 12).frame(maxWidth: .infinity, minHeight: height, maxHeight: height, alignment: .leading)
        .background(Palette.window, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(end.edge, style: StrokeStyle(lineWidth: 1, dash: end.dashed ? [3, 2] : [])))
        .contentShape(Rectangle())
        if let open = end.open {
            Button(action: open) { face }.buttonStyle(.plain).help(end.help).accessibilityLabel("\(end.name), \(end.says)")
        } else {
            face.accessibilityElement(children: .combine)
        }
    }
}

/// One line from a box on the left to a box on the right.
struct LineLink: Hashable {
    let from: Int, to: Int
    /// Its share of the busiest line, 0 to 1. Zero is a line that carried nothing: thin and dashed.
    var share: CGFloat
    var hot = false
    var bad = false
}

/// The page's one picture where both ends are boxes: an agent's conversations today, and the keys they used.
/// A line is as thick as its share; the conversation far above its usual rate is amber, a refusal red and dashed.
struct BoxesLine: View {
    let left: [LineEnd]
    let right: [LineEnd]
    let links: [LineLink]
    /// What is left out, said under the picture: "2 quieter conversations".
    var more: [String] = []
    let width: CGFloat

    var body: some View {
        let boxH = S(44), gap: CGFloat = 8
        let rows = max(left.count, right.count, 1)
        let height = CGFloat(rows) * (boxH + gap) - gap
        let y = { (i: Int, n: Int) -> CGFloat in (height - (CGFloat(n) * (boxH + gap) - gap)) / 2 + CGFloat(i) * (boxH + gap) + boxH / 2 }
        DrawnIn { t in VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 0) {
                VStack(spacing: gap) { ForEach(left) { LineEndBox(end: $0, height: boxH) } }
                    .frame(width: min(S(280), width * 0.4))
                Canvas { ctx, size in
                    for l in links where l.from < left.count && l.to < right.count {
                        var p = Path()
                        let a = y(l.from, left.count), b = y(l.to, right.count)
                        p.move(to: CGPoint(x: 1, y: a))
                        p.addCurve(to: CGPoint(x: size.width - 1, y: b), control1: CGPoint(x: size.width * 0.55, y: a), control2: CGPoint(x: size.width * 0.45, y: b))
                        ctx.stroke(p.trimmedPath(from: 0, to: t), with: .color(l.bad ? Palette.red : l.hot ? Palette.amberFill : Palette.mintFill),
                                   style: StrokeStyle(lineWidth: l.share == 0 ? 1.5 : 1.5 + 3 * l.share, lineCap: .round, dash: l.share == 0 ? [3, 4] : []))
                    }
                }
                .frame(minWidth: 30, maxWidth: 150).frame(height: height).accessibilityHidden(true)
                VStack(spacing: gap) { ForEach(right) { LineEndBox(end: $0, height: boxH) } }
                    .frame(width: min(S(250), width * 0.36))
                Spacer(minLength: 0)
            }
            if !more.isEmpty { Text("And " + more.formatted(.list(type: .and)) + ".").font(.ui(size: 11.5)).foregroundStyle(Palette.faint) }
        } }
    }
}

/// The page's one picture where the left end is time: a conversation's hour or day as bars, and a line to each
/// key it reached. The same drawing as a project's card.
struct BarsLine: View {
    let lane: LaneData
    let keys: [LineEnd]
    /// By key: its share of the busiest, and whether it is the one far above its usual rate or was only refused.
    let links: [LineLink]
    var more = 0
    let now: Date

    var body: some View {
        let boxH = S(40), gap: CGFloat = 6, n = keys.count + (more > 0 ? 1 : 0)
        let height = max(CGFloat(n) * boxH + CGFloat(max(n - 1, 0)) * gap, S(34))
        DrawnIn { t in HStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 3) {
                UseBars(slots: lane.slots, span: lane.span, now: now).frame(height: S(28)).scaleEffect(x: 1, y: t, anchor: .bottom)
                HStack { Text(lane.span == .hour ? Lanes.clock(now.addingTimeInterval(-3600)) : "yesterday \(HealthCard.hour(now))"); Spacer(); Text("now") }
                    .font(.ui(size: 10)).monospacedDigit().foregroundStyle(Palette.dim)
            }
            .frame(minWidth: 90, maxWidth: S(420)).accessibilityHidden(true)
            Canvas { ctx, size in
                for l in links where l.to < keys.count {
                    let y = CGFloat(l.to) * (boxH + gap) + boxH / 2
                    var p = Path()
                    p.move(to: CGPoint(x: 2, y: size.height / 2))
                    p.addCurve(to: CGPoint(x: size.width, y: y), control1: CGPoint(x: size.width * 0.55, y: size.height / 2), control2: CGPoint(x: size.width * 0.45, y: y))
                    ctx.stroke(p.trimmedPath(from: 0, to: t), with: .color(l.bad ? Palette.red : l.hot ? Palette.amberFill : Palette.mintFill),
                               style: StrokeStyle(lineWidth: l.share == 0 ? 1.5 : 1.5 + 2.5 * l.share, lineCap: .round, dash: l.share == 0 ? [3, 4] : []))
                }
            }
            .frame(width: S(64), height: height).accessibilityHidden(true)
            VStack(spacing: gap) {
                ForEach(keys) { LineEndBox(end: $0, height: boxH) }
                if more > 0 { Text("\(more) more").font(.ui(size: 11.5)).foregroundStyle(Palette.faint).frame(maxWidth: .infinity, minHeight: boxH, alignment: .leading).padding(.leading, 10) }
            }
            .frame(width: S(250))
            Spacer(minLength: 0)
        } }
    }
}

/// The box a page's one line is drawn in.
struct LineBoxed<Content: View>: View {
    @ViewBuilder var content: Content
    var body: some View {
        VStack(alignment: .leading, spacing: 12) { content }
            .padding(18).frame(maxWidth: .infinity, alignment: .leading)
            .background(Palette.box, in: HomeTiles.shape).overlay(HomeTiles.shape.strokeBorder(Palette.separator))
    }
}

/// A row of a detail page: what it is about, one sentence, and at most one button. As a key's "Who may use it".
struct DetailRow<Action: View>: View {
    let title: String
    let says: Text
    var warn = false
    @ViewBuilder var action: Action
    @ObservedObject private var nav = Nav.shared

    var body: some View {
        let narrow = nav.width < 620
        HStack(alignment: narrow ? .top : .center, spacing: 12) {
            if narrow {
                VStack(alignment: .leading, spacing: 2) { name; sentence }.frame(maxWidth: .infinity, alignment: .leading)
            } else {
                name.frame(width: S(124), alignment: .leading)
                sentence.frame(maxWidth: .infinity, alignment: .leading)
            }
            action
        }
        .padding(.horizontal, 16).padding(.vertical, 8).frame(minHeight: S(48))
        .accessibilityElement(children: .contain)
    }

    private var name: some View { Text(title).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).accessibilityAddTraits(.isHeader) }
    private var sentence: some View { says.font(.ui(size: 13)).foregroundStyle(warn ? Palette.amber : Palette.soft).lineLimit(5).fixedSize(horizontal: false, vertical: true) }
}

/// A title that opens and closes what is under it, as "More about this key" does.
struct MoreTitle: View {
    let title: String
    var detail = ""
    var warn = ""
    @Binding var open: Bool
    var body: some View {
        Button { withMotion { open.toggle() } } label: {
            HStack(spacing: 6) {
                Image(systemName: "chevron.right").font(.ui(size: 10, weight: .semibold)).rotationEffect(.degrees(open ? 90 : 0)).foregroundStyle(Palette.faint).accessibilityHidden(true)
                Text(title).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink)
                Text(detail).font(.ui(size: 11.5)).foregroundStyle(Palette.faint).lineLimit(1)
                if !warn.isEmpty { Text(warn).font(.ui(size: 11.5)).foregroundStyle(Palette.amber).lineLimit(1) }
                Spacer(minLength: 0)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain).accessibilityAddTraits(.isHeader).accessibilityValue(open ? "open" : "closed")
    }
}
