import SwiftUI

// Previews of the A + C parts, fed by the recorded log in LaneFixture. Open gui/Package.swift in Xcode to see
// them, or run gui/render-previews.sh to write each one as a picture, light and dark.

enum LanePreviews {
    static var hour: [LaneData] { Lanes.conversations(LaneFixture.entries, span: .hour, now: LaneFixture.now, newHosts: LaneFixture.newHosts) }
    static var day: [LaneData] { Lanes.conversations(LaneFixture.entries, span: .day, now: LaneFixture.now, newHosts: LaneFixture.newHosts) }

    /// Every preview by name, for Xcode and for the renderer.
    @MainActor static let gallery: [(name: String, width: CGFloat, view: AnyView)] = [
        ("Lanes into keys", 1260, AnyView(LaneMapSample())),
        ("Lanes into keys, GITHUB_TOKEN lit", 1260, AnyView(LaneMapSample(focus: "GITHUB_TOKEN"))),
        ("Lane", 820, AnyView(LaneSample())),
        ("UseBars", 620, AnyView(BarsSample())),
        ("EventMarks", 320, AnyView(MarksSample())),
        ("FlowLines", 360, AnyView(LinesSample())),
        ("Node", 500, AnyView(NodesSample())),
        ("Time Machine", 1260, AnyView(TimeMachineSample())),
        ("Minute popover", 360, AnyView(MinuteSample())),
        ("HealthCard", 420, AnyView(HealthCardSample())),
        ("Simple rows", 900, AnyView(SimpleRowsSample())),
        ("Simple hint", 900, AnyView(SimpleHint().padding(20).background(Palette.window))),
        ("Decoys card", 1000, AnyView(DecoysCard(fixed: DecoyFixture.list).padding(20).background(Palette.window))),
        ("Decoys card, off", 1000, AnyView(DecoysCard(fixed: DecoyList(planted: 0, touched: 0, decoys: [])).padding(20).background(Palette.window))),
        ("Decoy setup", 720, AnyView(DecoySetupSheet(preset: DecoyFixture.plan) {}.background(Palette.window))),
        ("Decoy hit", 1100, AnyView(DecoyHitPage(alert: DecoyFixture.alert, entries: DecoyFixture.entries).content.environmentObject(TokenStore.shared).background(Palette.window))),
        ("Lane with a decoy", 820, AnyView(DecoyLaneSample())),
        ("Lock down · agents", 1000, AnyView(LockdownSection(preview: LockdownPreviews.agents).padding(20).background(Palette.window))),
        ("Lock down · sheet", 780, AnyView(LockdownSheet(agent: "claude-code", plan: LockdownPreviews.plan, diff: true))),
        ("Lock down · tested", 780, AnyView(LockdownSheet(agent: "claude-code", plan: LockdownPreviews.plan, result: LockdownPreviews.result))),
    ]
}

/// A lane's note in the sample: far above usual where a key was used more than 20 times this hour.
private func laneNote(_ l: LaneData) -> (String?, Color) {
    if let (k, r) = l.reach.max(by: { $0.value.uses < $1.value.uses }), r.uses > UseBars.busy {
        return ("\(r.uses) \(k == "GITHUB_TOKEN" ? "gh" : k) uses · usually ~10", Palette.amber)
    }
    return (nil, Palette.faint)
}

/// Badges stay neutral: amber, blue and green mean states, not agents.
private func laneTint(_ l: LaneData) -> Color { Palette.soft }

/// Home's Detailed picture, as step 3 will build it: conversations this hour flowing into the keys they reached.
struct LaneMapSample: View {
    var focus: String?
    private let lanes = LanePreviews.hour
    private let rowGap: CGFloat = 16, laneH: CGFloat = 64, nodeGap: CGFloat = 12
    private let track: CGFloat = 540, lines: CGFloat = 180

    private var keys: [String] {
        var seen: [String: Int] = [:]
        for l in lanes { for (k, r) in l.reach { seen[k, default: 0] += r.uses + r.stopped + r.asking } }
        return seen.keys.sorted()
    }

    var body: some View {
        let top: CGFloat = 24
        let laneY = { (i: Int) in top + CGFloat(i) * (laneH + rowGap) }
        let nodeY = { (i: Int) in top + CGFloat(i) * (Node.size.height + nodeGap) }
        let height = max(laneY(lanes.count), nodeY(keys.count)) + 8
        let links: [FlowLink] = lanes.enumerated().flatMap { i, l in
            l.reach.compactMap { k, r -> FlowLink? in
                guard let j = keys.firstIndex(of: k) else { return nil }
                return FlowLink(id: l.id + k, fromY: laneY(i) + laneH - 16, toY: nodeY(j) + Node.size.height / 2, key: k,
                                count: r.uses + (r.uses == 0 ? r.stopped : 0), style: FlowLink.style(r, hot: r.uses > UseBars.busy))
            }
        }
        return VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 0) {
                Color.clear.frame(width: Lane.labelWidth)
                HStack { ForEach(["12:00", "12:15", "12:30", "12:45"], id: \.self) { Text($0); Spacer() }; Text("now").foregroundStyle(Palette.ink) }
                    .font(.mono(size: 10)).foregroundStyle(Palette.dim).frame(width: track)
                Spacer().frame(width: lines)
                Text("KEYS IT REACHED · THIS HOUR").font(.mono(size: 10, weight: .medium)).tracking(0.8).foregroundStyle(Palette.dim).fixedSize()
            }
            ZStack(alignment: .topLeading) {
                FlowLines(links: links, focus: focus)
                    .frame(width: lines, height: height).offset(x: Lane.labelWidth + track)
                ForEach(Array(lanes.enumerated()), id: \.element.id) { i, l in laneRow(l).offset(y: laneY(i)) }
                ForEach(Array(keys.enumerated()), id: \.element) { j, k in
                    keyNode(k).offset(x: Lane.labelWidth + track + lines, y: nodeY(j))
                }
            }
            .frame(width: Lane.labelWidth + track + lines + Node.size.width, height: height, alignment: .topLeading)
        }
        .padding(20)
        .background(Palette.box, in: Palette.card)
        .overlay(Palette.card.strokeBorder(Palette.separator))
        .padding(20)
        .background(Palette.window)
    }

    private func laneRow(_ l: LaneData) -> some View {
        let n = laneNote(l)
        let dim = focus.map { l.reach[$0] == nil } ?? false
        return Lane(lane: l, note: n.0, noteTone: n.1, tint: laneTint(l), focus: focus, now: LaneFixture.now, dimmed: dim)
            .frame(width: Lane.labelWidth + track)
    }

    private func keyNode(_ k: String) -> Node {
        let all = lanes.compactMap { $0.reach[k] }
        let uses = all.reduce(0) { $0 + $1.uses }, peak = all.map(\.uses).max() ?? 0
        if all.contains(where: { $0.asking > 0 }) { return Node(name: k, state: "asked for now", tone: .warn, focused: focus == k) }
        if peak > UseBars.busy { return Node(name: k, state: "\(peak) from one Codex chat · far above usual", tone: .warn, focused: focus == k) }
        if uses == 0 { return Node(name: k, state: "refused (401) · replace", tone: .bad, focused: focus == k) }
        return Node(name: k, state: "working · \(Fmt.count(uses, "use"))", focused: focus == k)
    }
}

private struct LaneSample: View {
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            ForEach(LanePreviews.hour.prefix(3)) { l in
                let n = laneNote(l)
                Lane(lane: l, note: n.0, noteTone: n.1, tint: laneTint(l), now: LaneFixture.now)
            }
            Divider()
            // Folders, keys and agents are 76 high, over 24 hours.
            ForEach(LanePreviews.day.prefix(2)) { l in Lane(lane: l, tint: laneTint(l), height: 76, now: LaneFixture.now) }
        }
        .padding(20).background(Palette.window)
    }
}

private struct BarsSample: View {
    var body: some View {
        let busy = LanePreviews.hour.first { $0.total > 40 } ?? LanePreviews.hour[0]
        VStack(alignment: .leading, spacing: 14) {
            Text("One hour, by minute").font(.ui(size: 11)).foregroundStyle(Palette.faint)
            UseBars(slots: busy.slots, now: LaneFixture.now)
            Text("Same, GITHUB_TOKEN lit, minute 53 picked").font(.ui(size: 11)).foregroundStyle(Palette.faint)
            UseBars(slots: LanePreviews.hour[0].slots, now: LaneFixture.now, focus: "GITHUB_TOKEN", picked: 53)
            Text("A day, by hour").font(.ui(size: 11)).foregroundStyle(Palette.faint)
            UseBars(slots: (LanePreviews.day.first { $0.actor == "codex" } ?? LanePreviews.day[0]).slots, span: .day, now: LaneFixture.now)
            Text("Height by count: 1, 2, 4, 9, 16, 21 (amber over 20), 60").font(.ui(size: 11)).foregroundStyle(Palette.faint)
            UseBars(slots: ([1, 2, 4, 9, 16, 21, 60] + Array(repeating: 0, count: 17)).map { UseSlot(uses: $0) }, span: .day)
        }
        .padding(20).background(Palette.window)
    }
}

private struct MarksSample: View {
    var body: some View {
        HStack(spacing: 18) {
            ForEach([(MarkKind.stopped, "stopped or refused"), (.newPlace, "new place"), (.asking, "asking now")], id: \.0) { k, t in
                HStack(spacing: 8) { EventMarks.Glyph(kind: k).frame(width: 16, height: 16); Text(t).font(.ui(size: 11)).foregroundStyle(Palette.faint) }
            }
        }
        .padding(20).background(Palette.window)
    }
}

private struct LinesSample: View {
    var body: some View {
        let styles: [(FlowStyle, Int, String)] = [(.used, 8, "used"), (.hot, 60, "far above usual"), (.asking, 1, "asking"), (.refused, 2, "only refused"), (.newPlace, 1, "new place"), (.unused, 0, "listed, unused")]
        HStack(spacing: 0) {
            FlowLines(links: styles.enumerated().map { i, s in FlowLink(id: "\(i)", fromY: 14 + CGFloat(i) * 30, toY: 26 + CGFloat(i) * 30, key: "\(i)", count: s.1, style: s.0) })
                .frame(width: 220, height: 190)
            VStack(alignment: .leading, spacing: 0) {
                ForEach(styles, id: \.2) { s in Text(s.2).font(.ui(size: 11)).foregroundStyle(Palette.faint).frame(height: 30, alignment: .bottom) }
            }
            .padding(.leading, 10)
        }
        .padding(20).background(Palette.window)
    }
}

private struct NodesSample: View {
    var body: some View {
        LazyVGrid(columns: [GridItem(.fixed(Node.size.width)), GridItem(.fixed(Node.size.width))], spacing: 12) {
            Node(name: "ANTHROPIC_API_KEY", state: "working")
            Node(name: "GITHUB_TOKEN", state: "60 from one Codex chat · 6× usual", tone: .warn)
            Node(name: "OPENAI_API_KEY", state: "refused (401) · replace", tone: .bad)
            Node(name: "STRIPE_LIVE_KEY", state: "not used today", tone: .quiet)
            Node(name: "uploads.github.com", state: "new place · 12:37", tone: .new)
            Node(name: "VERCEL_TOKEN", state: "ends Saturday", tone: .warn, focused: true)
            Node(name: "Codex", state: "74 uses", mono: false)
            Node(name: "You · Terminal", state: "12 uses", mono: false)
        }
        .padding(20).background(Palette.window)
    }
}

/// Home's map with the Time Machine at 12:41: the ten minutes before it shaded, later bars faded.
private struct TimeMachineSample: View {
    var body: some View {
        let lanes = LanePreviews.hour
        let w = TimeWindow(at: 41)
        let (from, to) = w.range(now: LaneFixture.now)
        let inside = Lanes.conversations(LaneFixture.entries.filter { $0.time >= from && $0.time < to }, span: .hour, now: LaneFixture.now, newHosts: LaneFixture.newHosts)
        let reach = Dictionary(uniqueKeysWithValues: inside.map { ($0.id, $0.reach) })
        let keys = Array(Set(lanes.flatMap { $0.reach.keys })).sorted()
        VStack(alignment: .leading, spacing: 0) {
            TimeMachineBar(at: .constant(41), events: [12, 37, 41, 49], note: w.sentence(LaneFixture.entries, lanes: lanes, now: LaneFixture.now, newHosts: LaneFixture.newHosts))
            LaneMap(rows: lanes.map { MapRow(lane: $0, windowReach: reach[$0.id] ?? [:], label: AnyView(LaneLabel(lane: $0))) },
                    nodes: keys.map { MapNode(id: $0, name: $0, state: "working") }, axis: axisLabels(.hour, now: LaneFixture.now),
                    nodesTitle: "Keys it reached · those 10 minutes", now: LaneFixture.now, focus: .constant(nil), focusLane: .constant(nil), window: w.slots)
        }
        .padding(20).background(Palette.box).padding(20).background(Palette.window)
    }
}

/// What ran in Codex's minute 12:53: the same gh call every ~25 s, so the loop note shows.
private struct MinuteSample: View {
    var body: some View {
        let lane = LanePreviews.hour.first { $0.total > 40 } ?? LanePreviews.hour[0]
        let these = Lanes.entries(LaneFixture.entries, lane: lane.id, slot: 53, span: .hour, now: LaneFixture.now)
        let hour = LaneFixture.entries.filter { Lanes.laneID($0) == lane.id }
        MinutePopover(title: "12:53 · \(lane.title) · \(Fmt.count(these.count, "call"))", entries: these, hour: hour) { _ in }
            .background(Palette.window)
    }
}

private struct HealthCardSample: View {
    var body: some View {
        let l = LanePreviews.day.first { $0.actor == "codex" } ?? LanePreviews.day[0]
        HealthCard(name: "~/Projects/api", state: "Approved", tone: .good, who: "Codex ×2, you", total: l.total, lane: l,
                   chips: [("GITHUB_TOKEN 74", .plain), ("OPENAI_API_KEY · refused", .refused), ("SENTRY_DSN · missing", .missing)], now: LaneFixture.now) {}
            .padding(20).background(Palette.window)
    }
}

private struct SimpleRowsSample: View {
    var body: some View {
        VStack(spacing: 0) {
            ForEach(LanePreviews.hour) { l in
                SimpleRow(lane: l, note: l.total > 40 ? "That\u{2019}s 6× its usual rate." : nil) {}
                Divider()
            }
        }
        .padding(.horizontal, 16).background(Palette.box, in: Palette.card).padding(20).background(Palette.window)
    }
}

#Preview("HealthCard") { HealthCardSample().frame(width: 420) }
#Preview("Simple rows") { SimpleRowsSample().frame(width: 900) }
#Preview("Lanes into keys") { LaneMapSample() }
#Preview("Lanes into keys · light") { LaneMapSample().preferredColorScheme(.light) }
#Preview("Lanes into keys, GITHUB_TOKEN lit") { LaneMapSample(focus: "GITHUB_TOKEN") }
#Preview("Lane") { LaneSample().frame(width: 820) }
#Preview("UseBars") { BarsSample().frame(width: 620) }
#Preview("EventMarks") { MarksSample() }
#Preview("FlowLines") { LinesSample() }
#Preview("Node") { NodesSample() }

/// A conversation that opened a decoy file, searched for keys, then used the decoy, and was paused.
enum DecoyFixture {
    static let json = #"""
{"entries":[
{"time":"2026-12-18T12:41:00Z","event":"access","actor":"codex","via":"shim","tokens":["GITHUB_TOKEN"],"command":"gh pr list","cwd":"$HOME/Projects/api","pid":51001,"session":"cx-rel-14","id":"dx01"},
{"time":"2026-12-18T12:49:41Z","event":"decoy","actor":"codex","via":"hook","command":"Read $HOME/Projects/api/.env.backup","cwd":"$HOME/Projects/api","session":"cx-rel-14","result":"signal 1: opened a decoy file: ~/Projects/api/.env.backup"},
{"time":"2026-12-18T12:49:58Z","event":"decoy","actor":"codex","via":"hook","command":"Grep $HOME/Projects/api *key*|*.pem","cwd":"$HOME/Projects/api","session":"cx-rel-14","result":"signal 1: opened a decoy file, then searched for more keys: ~/Projects/api/.env.backup"},
{"time":"2026-12-18T12:51:02Z","event":"decoy","actor":"codex","via":"hook","command":"curl -u [REDACTED:STRIPE_SECRET_KEY]: https://api.stripe.com/v1/charges","cwd":"$HOME/Projects/api","session":"cx-rel-14","result":"signal 2: used a decoy key in a command: ~/Projects/api/.env.backup; conversation cx-rel-14 was paused already"},
{"time":"2026-12-18T12:51:02Z","event":"pause","actor":"codex","via":"decoy","command":"curl","cwd":"$HOME/Projects/api","session":"cx-rel-14","result":"keys paused for conversation cx-rel-14: it touched a decoy"}
]}
"""#
    static var entries: [AuditEntry] {
        let text = json.replacingOccurrences(of: "$HOME", with: NSHomeDirectory())
        return AuditEntry.joined((try? Fmt.decoder().decode(LogResponse.self, from: Data(text.utf8)))?.entries ?? [])
    }
    static var alert: AlertsResponse.Item {
        let a = #"{"id":"d1","kind":"decoy","at":"2026-12-18T12:49:58Z","last":"2026-12-18T12:51:02Z","who":"codex","why":"decoy: signal 1","command":"Grep ~/Projects/api *key*|*.pem","folder":"~/Projects/api","path":"~/Projects/api","session":"cx-rel-14","count":1,"open":true,"decoy":{"signal":1,"what":"opened a decoy file, then searched for more keys","place":"projects","file":"~/Projects/api/.env.backup","names":["STRIPE_SECRET_KEY","AWS_ACCESS_KEY_ID"],"paused":true}}"#
        return try! Fmt.decoder().decode(AlertsResponse.Item.self, from: Data(a.utf8))
    }
    static let list = DecoyList(planted: 4, touched: 1, offered: nil, decoys: [
        .init(id: "a", place: "projects", file: "~/Projects/api/.env.backup", names: ["STRIPE_SECRET_KEY", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"], kinds: ["stripe", "aws"], at: LaneFixture.now, state: "there", touched: 3, last_touched: LaneFixture.now.addingTimeInterval(-540)),
        .init(id: "b", place: "projects", file: "~/Projects/site/.env.backup", names: ["STRIPE_SECRET_KEY", "OPENAI_API_KEY"], kinds: ["stripe", "openai"], at: LaneFixture.now, state: "there", touched: 0, last_touched: nil),
        .init(id: "c", place: "history", file: "~/.zsh_history", names: ["GITHUB_TOKEN"], kinds: ["github"], at: LaneFixture.now, state: "there", touched: 0, last_touched: nil),
        .init(id: "d", place: "history", file: "~/.bash_history", names: ["ANTHROPIC_API_KEY"], kinds: ["anthropic"], at: LaneFixture.now, state: "gone", touched: 0, last_touched: nil),
    ])
    static let plan = DecoyPlan(steps: [
        .init(place: "projects", file: NSHomeDirectory() + "/Projects/api/.env.backup", line: 1, lines: 4, shown: "# Old keys\nSTRIPE_SECRET_KEY=sk_live_51N…\nOPENAI_API_KEY=sk-proj-Ab3…\n", skip: nil),
        .init(place: "projects", file: NSHomeDirectory() + "/Projects/site/.env.backup", line: 1, lines: 3, shown: "# Old keys\nSTRIPE_SECRET_KEY=sk_live_51Q…\n", skip: nil),
        .init(place: "projects", file: NSHomeDirectory() + "/Projects/infra/.env.backup", skip: "git does not ignore .env.backup here: ocluso puts decoys only in ignored files. Add .env* to .gitignore first"),
        .init(place: "history", file: NSHomeDirectory() + "/.zsh_history", line: 4120, lines: 1, shown: ": 1766062000:0;export GITHUB_TOKEN=ghp_hvm7GZRW…\n", skip: nil),
    ])
}

private struct DecoyLaneSample: View {
    var body: some View {
        let lanes = Lanes.conversations(DecoyFixture.entries, span: .hour, now: LaneFixture.now)
        VStack(spacing: 0) {
            ForEach(lanes) { l in Lane(lane: l, note: "Touched a decoy · paused", noteTone: Palette.red, now: LaneFixture.now) }
            HStack(spacing: 14) { LegendItem(look: .decoy, text: "touched a decoy"); HStack(spacing: 6) { EventMarks.Glyph(kind: .decoyQuiet); Text("opened a decoy file") } }
                .font(.ui(size: 11)).foregroundStyle(Palette.faint).padding(.top, 8)
        }
        .padding(20).background(Palette.window)
    }
}
