import SwiftUI

// Projects, words first (decided 21 Dec 2026): one card per folder that uses keys. The one you click opens in
// place across the page and draws the only line on it: its day as bars, flowing into the keys it used or lists.

/// The cards, as many to a row as fit. The open one takes a row of its own, where its row was.
struct ProjectCards: View {
    let folders: [ProjectsMap.Folder1]
    /// By folder: the last 24 hours, flowing into the keys used there.
    let lanes: [String: LaneData]
    /// By folder: today's conversations there.
    let talks: [String: [LaneData]]
    /// By folder: commands the guard stopped today, and those refused a key.
    let no: [String: (stopped: Int, refused: Int)]
    let now: Date
    @Binding var open: String?
    @ObservedObject private var nav = Nav.shared
    @Environment(\.accessibilityReduceMotion) private var still

    var body: some View {
        let width = min(nav.width, S(1120)) - 56
        let cols = max(1, min(3, Int((width + 12) / (S(290) + 12))))
        let opened = folders.first { $0.id == open }
        let rest = folders.filter { $0.id != open }
        let rows = stride(from: 0, to: rest.count, by: cols).map { Array(rest[$0..<min($0 + cols, rest.count)]) }
        // Where its row was, so the page doesn't jump away from the click.
        let at = folders.firstIndex { $0.id == open }.map { min($0 / cols, rows.count) }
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
    }

    private func card(_ f: ProjectsMap.Folder1, open isOpen: Bool) -> some View {
        let lane = lanes[f.id] ?? LaneData(id: f.id, title: f.id, folder: f.id, actor: "folder", span: .day, slots: Array(repeating: UseSlot(), count: 24), marks: [], reach: [:])
        return ProjectCard(folder: f, lane: lane, talks: talks[f.id] ?? [], no: no[f.id] ?? (0, 0), isOpen: isOpen, now: now) {
            withAnimation(still ? nil : .easeOut(duration: 0.18)) { open = isOpen ? nil : f.id }
        }
    }
}

/// One folder: its state, who used how many keys there today, a cell per hour, and its keys. Open, it also draws
/// its day flowing into those keys, names its conversations, and leads to its page.
struct ProjectCard: View {
    let folder: ProjectsMap.Folder1
    let lane: LaneData
    /// Today's conversations there, the busiest first.
    let talks: [LaneData]
    let no: (stopped: Int, refused: Int)
    let isOpen: Bool
    let now: Date
    /// The card, or one part of it alone for the project's own page: its line, or its sentence.
    var show = Part.card
    let toggle: () -> Void
    enum Part { case card, line, says }
    @EnvironmentObject private var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @ObservedObject private var usual = Usual.shared

    private static let shape = RoundedRectangle(cornerRadius: 12, style: .continuous)
    private var project: ProjectInfo? { folder.project }
    private var isScratch: Bool { folder.id == Lanes.scratch }
    private var name: String { isScratch ? "Scratch folders" : Outside.text(Folder.name(folder.id), max: 60) }
    private var state: (String, Node.Tone) { ProjectsMap.state(folder) }

    var body: some View {
        switch show {
        case .card: card
        case .line: line
        case .says: says
        }
    }

    private var card: some View {
        VStack(alignment: .leading, spacing: 0) {
            Button(action: toggle) { closed }
                .buttonStyle(.plain)
                .accessibilityElement(children: .combine)
                .accessibilityHint(isOpen ? "Closes it" : "Shows its keys and conversations")
                .accessibilityAddTraits(isOpen ? [.isButton, .isSelected] : .isButton)
                .help(isScratch ? "/tmp and agents\u{2019} scratch space" : folder.id)
            if isOpen { opened.padding(.horizontal, 16).padding(.bottom, 16).transition(.opacity) }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .background(Palette.box, in: Self.shape)
        .overlay(Self.shape.strokeBorder(isOpen ? Palette.mintEdge : state.1 == .warn || hot != nil ? Palette.amberEdge : Palette.separator))
        .modifier(Lift(on: !isOpen))
    }

    // MARK: Closed

    private var closed: some View {
        VStack(alignment: .leading, spacing: 10) {
            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 8) {
                    Text(name).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.middle)
                    StateChip(text: state.0, tone: state.1)
                    Spacer(minLength: 0)
                }
                says.font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true).multilineTextAlignment(.leading)
            }
            HealthStrip(lane: lane, now: now)
            FlowRow(spacing: 6) { ForEach(chips, id: \.0) { CardChip(text: $0.0, look: $0.1, pulse: $0.1 == .ask) } }
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .topLeading)
        .contentShape(Rectangle())
    }

    /// The conversation here that uses a key far above the usual rate this hour: its agent.
    private var hot: String? {
        let ids = Set(HotTalk.now(store, now: now).map(\.lane))
        return talks.first { ids.contains($0.id) }.map { Agents.label($0.actor) }
    }

    /// "Claude Code and you"
    private var who: String {
        var names = Set(talks.filter { $0.actor != "human" }.map { Agents.label($0.actor) }).sorted()
        if talks.contains(where: { $0.actor == "human" }) { names.append(names.isEmpty ? "You" : "you") }
        return names.formatted(.list(type: .and))
    }

    /// "Claude Code and you used 2 keys 107 times today. 1 command was stopped."
    private var says: Text {
        if let p = project {
            switch p.state {
            case "untrusted": return Text("Nothing here gets a key until you approve its file.")
            case "changed": return Text("Its key list changed since you approved it.")
            case "missing": return Text("The folder is gone.")
            default: break
            }
        }
        let keys = lane.reach.filter { $0.value.uses > 0 }.count
        var out = keys == 0 || who.isEmpty ? Text("No key was used here today.")
            : Text("\(who) used \(Fmt.count(keys, "key")) \(Fmt.count(lane.total, "time")) today.")
        if let h = hot { out = out + Text(" \(h) is far above its usual rate.").fontWeight(.semibold).foregroundColor(Palette.amber) }
        let n = no.stopped + no.refused
        if n > 0 {
            let what = no.refused == 0 ? "stopped" : no.stopped == 0 ? "refused" : "stopped or refused"
            out = out + Text(" \(n == 1 ? "1 command was" : "\(n) commands were") \(what)").fontWeight(.semibold).foregroundColor(Palette.red) + Text(".")
        }
        return out
    }

    /// The keys it used, then those its file lists and nothing used, then those you don't have.
    private var keys: [(name: String, reach: Reach?, missing: Bool)] {
        let missing = Set(project?.notStored ?? [])
        var out = lane.reach.sorted { ($0.value.uses, $1.key) > ($1.value.uses, $0.key) }.map { (name: $0.key, reach: Optional($0.value), missing: missing.contains($0.key)) }
        for k in project?.tokens ?? [] where lane.reach[k] == nil && !missing.contains(k) { out.append((k, nil, false)) }
        for k in project?.notStored ?? [] where lane.reach[k] == nil { out.append((k, nil, true)) }
        return out
    }

    private var chips: [(String, CardChip.Look)] {
        let waits = project?.waits == true
        let all = keys.map { k -> (String, CardChip.Look) in
            if k.missing { return ("\(k.name) \u{00B7} missing", .missing) }
            guard let r = k.reach else { return (waits ? k.name : "\(k.name) \u{00B7} not used today", waits ? .plain : .quiet) }
            if r.asking > 0, Pulse.waiting(k.name, store) { return ("\(k.name) \u{00B7} asks", .ask) } // a request you answered stays in the day's log
            if r.uses == 0 { return r.stopped > 0 ? ("\(k.name) \u{00B7} refused", .refused) : ("\(k.name) \u{00B7} asked", .plain) }
            return ("\(k.name) \(r.uses)", .plain)
        }
        if all.isEmpty { return [("Lists no keys", .quiet)] }
        return all.count > 5 ? Array(all.prefix(4)) + [("\(all.count - 4) more", .quiet)] : all
    }

    // MARK: Open

    private var opened: some View {
        VStack(alignment: .leading, spacing: 12) {
            if !lane.reach.isEmpty { line } // nothing happened there today: no line to draw
            about.font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 8) {
                if let p = project, p.waits {
                    Button("Review\u{2026}") { nav.open(.folder(p.path)) }.buttonStyle(HomeButton(strong: true))
                } else if let k = project?.notStored.first {
                    Button("Add \(k)\u{2026}") { store.show(sheet: .addNamed(k)) }.buttonStyle(HomeButton(strong: true))
                }
                if !isScratch { Button("Open this project") { nav.open(.folder(folder.id)) }.buttonStyle(HomeButton()) }
                if project == nil, !isScratch, store.canConvert {
                    Button("Set it up\u{2026}") { store.show(sheet: .setUpProject(URL(fileURLWithPath: Folder.full(folder.id)))) }.buttonStyle(HomeButton())
                        .help("Say which keys it may use, in a file a teammate gets with the project")
                }
            }
        }
    }

    /// Its 24 hours as bars, and a line to each key.
    private var line: some View {
        let top = Array(keys.prefix(5)), more = keys.count - top.count
        let boxH = S(40), gap: CGFloat = 6, n = top.count + (more > 0 ? 1 : 0)
        let height = max(CGFloat(n) * boxH + CGFloat(max(n - 1, 0)) * gap, S(34))
        let most = max(top.compactMap { $0.reach?.uses }.max() ?? 1, 1)
        let asked = Set(top.filter { asks($0) }.map(\.name))
        return DrawnIn { t in HStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 3) {
                UseBars(slots: lane.slots, span: .day, now: now).frame(height: S(28)).scaleEffect(x: 1, y: t, anchor: .bottom)
                HStack { Text("yesterday \(HealthCard.hour(now))"); Spacer(); Text("now") }.font(.ui(size: 10)).monospacedDigit().foregroundStyle(Palette.dim)
            }
            .frame(minWidth: 90, maxWidth: S(420)).accessibilityHidden(true)
            Canvas { ctx, size in
                for i in 0..<top.count {
                    let y = CGFloat(i) * (boxH + gap) + boxH / 2, k = top[i]
                    let uses = k.reach?.uses ?? 0, bad = k.missing || (uses == 0 && (k.reach?.stopped ?? 0) > 0), asks = asked.contains(k.name)
                    var p = Path()
                    p.move(to: CGPoint(x: 2, y: size.height / 2))
                    p.addCurve(to: CGPoint(x: size.width, y: y), control1: CGPoint(x: size.width * 0.55, y: size.height / 2), control2: CGPoint(x: size.width * 0.45, y: y))
                    ctx.stroke(p.trimmedPath(from: 0, to: t), with: .color(asks ? Palette.amberFill : bad ? Palette.red : uses == 0 ? Palette.line : Palette.mintFill),
                               style: StrokeStyle(lineWidth: uses == 0 ? 1.5 : 1.5 + 2.5 * CGFloat(uses) / CGFloat(most), lineCap: .round, dash: uses == 0 ? [3, 4] : []))
                }
            }
            .frame(width: S(64), height: height).accessibilityHidden(true)
            VStack(spacing: gap) {
                ForEach(top, id: \.name) { k in box(k, height: boxH) }
                if more > 0 { Text("\(more) more").font(.ui(size: 11.5)).foregroundStyle(Palette.faint).frame(maxWidth: .infinity, minHeight: boxH, alignment: .leading).padding(.leading, 10) }
            }
            .frame(width: S(250))
            Spacer(minLength: 0)
        } }
    }

    @ViewBuilder private func box(_ k: (name: String, reach: Reach?, missing: Bool), height: CGFloat) -> some View {
        let token = store.tokens.first { $0.name == k.name }
        let needs = token.map { $0.needsAttention } ?? false, asks = asks(k)
        let (says, tone) = said(k, token: token)
        let face = VStack(alignment: .leading, spacing: 1) {
            Text(k.name).font(.mono(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.middle)
            Text(says).font(.ui(size: 11.5)).foregroundStyle(tone).lineLimit(1)
        }
        .padding(.horizontal, 10).frame(maxWidth: .infinity, minHeight: height, maxHeight: height, alignment: .leading)
        .background(Palette.window, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous)
            .strokeBorder(k.missing ? Palette.red.opacity(0.5) : needs || asks ? Palette.amberFill : Palette.separator, style: StrokeStyle(lineWidth: 1, dash: k.reach == nil && !k.missing ? [3, 2] : [])))
        .modifier(Pulse(on: asks))
        .contentShape(Rectangle())
        if token != nil {
            Button { nav.open(.key(k.name)) } label: { face }.buttonStyle(.plain).help("Open \(k.name)").accessibilityLabel("\(k.name), \(says)")
        } else {
            face.accessibilityElement(children: .combine)
        }
    }

    /// An agent asked for this key here and still waits for your answer: its box says "asking now".
    private func asks(_ k: (name: String, reach: Reach?, missing: Bool)) -> Bool {
        guard let r = k.reach, !k.missing, store.tokens.contains(where: { $0.name == k.name }) else { return false }
        return r.uses == 0 && r.asking > 0 && Pulse.waiting(k.name, store)
    }

    /// "103 uses today", "3 uses · ends on Friday", "listed, not used today", "you don't have it".
    private func said(_ k: (name: String, reach: Reach?, missing: Bool), token: Token?) -> (String, Color) {
        if k.missing || token == nil { return ("you don\u{2019}t have it", Palette.red) }
        let needs = token.flatMap { $0.needsAttention ? NeedRow.says($0) : nil }
        guard let r = k.reach else { return (needs ?? "listed, not used today", needs == nil ? Palette.faint : Palette.amber) }
        if r.uses == 0 {
            if asks(k) { return ("asking now", Palette.amber) }
            return r.stopped > 0 ? ("refused \(Fmt.count(r.stopped, "time"))", Palette.red) : (needs ?? "asked for today", needs == nil ? Palette.faint : Palette.amber)
        }
        return (Fmt.count(r.uses, "use") + (needs.map { " \u{00B7} " + $0 } ?? " today"), needs == nil ? Palette.faint : Palette.amber)
    }

    /// "Codex · Review open pull requests"; only "Codex" where the conversation has no title of its own.
    @MainActor private static func talk(_ l: LaneData, in folder: String, named: Bool) -> String {
        let title = HomeRow.title(l, in: folder), agent = Agents.label(l.actor)
        return named && title != agent ? agent + " \u{00B7} " + title : title
    }

    /// "Its file lists A and B. 2 conversations today: Review open pull requests (98 uses) and …"
    private var about: Text {
        var out: Text
        if isScratch {
            out = Text("Temporary folders, where agents keep scratch work. They are no project.")
        } else if let p = project {
            let all = p.tokens + p.notStored.filter { !p.tokens.contains($0) }
            out = all.isEmpty ? Text("Its file lists no keys.") : Text("Its file lists ") + all.prefix(4).enumerated().reduce(Text("")) { acc, x in
                acc + Text(x.offset == 0 ? "" : x.offset == min(all.count, 4) - 1 && all.count <= 4 ? " and " : ", ") + Text(x.element).font(.mono(size: 13))
            } + Text(all.count > 4 ? " and \(all.count - 4) more." : ".")
        } else {
            out = Text("It has no project file, so it gets the keys you linked to its commands.")
        }
        let mine = talks.filter { $0.actor != "human" }
        guard !mine.isEmpty else { return out }
        let agents = Set(mine.map(\.actor))
        out = out + Text(" \(Fmt.count(mine.count, agents.count == 1 ? "\(Agents.label(mine[0].actor)) conversation" : "conversation")) today: ")
        for (i, l) in mine.prefix(2).enumerated() {
            let stopped = l.reach.values.reduce(0) { $0 + $1.stopped }
            out = out + Text(i == 0 ? "" : mine.count == 2 ? " and " : ", ")
                + Text(Self.talk(l, in: name, named: agents.count > 1)).fontWeight(.semibold).foregroundColor(Palette.ink)
                + Text(" (\(Fmt.count(l.total, "use"))\(stopped > 0 ? ", \(stopped) stopped" : ""))")
        }
        return out + Text(mine.count > 2 ? " and \(mine.count - 2) more." : ".")
    }
}
