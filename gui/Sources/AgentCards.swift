import SwiftUI

// Agents, words first (decided 21 Dec 2026): the agents first, one card each with what it did today, its
// state as chips, and one action. "Not locked" is a chip that opens Lock down in place.

/// The cards, two to a row where they fit.
struct AgentCards: View {
    let agents: [AgentsMap.Agent]
    /// By agent: the last 24 hours, flowing into the keys it used.
    let day: [String: LaneData]
    /// Today's conversations of every agent.
    let talks: [LaneData]
    /// By agent: commands the guard stopped today, and those refused a key.
    let no: [String: (stopped: Int, refused: Int)]
    let now: Date
    /// The agent whose lock down is open.
    @Binding var lock: String?
    @ObservedObject private var nav = Nav.shared
    @Environment(\.accessibilityReduceMotion) private var still

    var body: some View {
        let width = min(nav.width, S(1120)) - 56
        let cols = width >= 2 * S(400) + 12 ? 2 : 1
        let rows = stride(from: 0, to: agents.count, by: cols).map { Array(agents[$0..<min($0 + cols, agents.count)]) }
        VStack(spacing: 12) {
            ForEach(Array(rows.enumerated()), id: \.offset) { _, row in
                HStack(alignment: .top, spacing: 12) {
                    ForEach(row) { a in
                        AgentCard(agent: a, lane: day[a.id] ?? Self.none(a), talks: talks.filter { $0.actor == a.id }, no: no[a.id] ?? (0, 0),
                                  now: now, lockOpen: lock == a.id, stretch: !row.contains { $0.id == lock }) {
                            withAnimation(still ? nil : .easeOut(duration: 0.18)) { lock = lock == a.id ? nil : a.id }
                        }
                    }
                    ForEach(0..<(cols - row.count), id: \.self) { _ in Color.clear.frame(maxWidth: .infinity).frame(height: 1) }
                }
                .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    static func none(_ a: AgentsMap.Agent) -> LaneData {
        LaneData(id: a.id, title: a.name, folder: "", actor: a.id, span: .day, slots: Array(repeating: UseSlot(), count: 24), marks: [], reach: [:])
    }
}

/// One agent: who it is, what it did today in a sentence, a cell per hour, the keys it used, its state, one action.
struct AgentCard: View {
    let agent: AgentsMap.Agent
    let lane: LaneData
    /// Its conversations today.
    let talks: [LaneData]
    let no: (stopped: Int, refused: Int)
    let now: Date
    let lockOpen: Bool
    /// As tall as its neighbour. Not while one of the two has lock down open.
    var stretch = true
    let toggleLock: () -> Void
    @EnvironmentObject private var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @ObservedObject private var pause = PauseState.shared
    @ObservedObject private var locks = LockdownWatch.shared
    @ObservedObject private var usual = Usual.shared

    private static let shape = RoundedRectangle(cornerRadius: 12, style: .continuous)

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .top, spacing: 12) {
                mark
                VStack(alignment: .leading, spacing: 8) {
                    head
                    // An agent that isn't connected and used nothing has no day to show: its sentence and Connect are all.
                    if !idle {
                        HealthStrip(lane: lane, now: now)
                        FlowRow(spacing: 6) { ForEach(keys, id: \.0) { CardChip(text: $0.0, look: $0.1) } }
                        FlowRow(spacing: 6) { states }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                VStack(alignment: .trailing, spacing: 10) {
                    if !idle {
                        VStack(alignment: .trailing, spacing: 0) {
                            Text("\(lane.total)").font(.ui(size: 24, weight: .semibold)).monospacedDigit().foregroundStyle(hot == nil ? Palette.ink : Palette.amber)
                            Text("uses today").font(.ui(size: 10)).foregroundStyle(Palette.faint)
                        }
                        .accessibilityElement(children: .combine)
                    }
                    action
                }
            }
            .padding(16)
            if lockOpen, let l = locked {
                Hairline()
                lockPanel(l).padding(16).transition(.opacity)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: stretch ? .infinity : nil, alignment: .topLeading)
        .background(Palette.box, in: Self.shape)
        .overlay(Self.shape.strokeBorder(lockOpen ? Palette.mintEdge : needsYou ? Palette.amberEdge : Palette.separator))
        .accessibilityElement(children: .contain)
    }

    @ViewBuilder private var mark: some View {
        if let t = agent.tool { ToolMark(id: t.id, size: 28) } else { ActorMark(actor: agent.id, size: 28) }
    }

    private var off: Bool { agent.tool.map { $0.status == "missing" || $0.status == "partial" } ?? false }
    private var idle: Bool { off && lane.total == 0 && no.stopped + no.refused == 0 }
    private var needsYou: Bool { off || (hot != nil && !hotPaused) }

    // MARK: What it did

    /// Its name and one sentence. With a page of its own, clicking them opens it.
    @ViewBuilder private var head: some View {
        let words = VStack(alignment: .leading, spacing: 2) {
            Text(agent.name).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(1)
            says.font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true).multilineTextAlignment(.leading)
        }
        .frame(maxWidth: .infinity, alignment: .leading).contentShape(Rectangle())
        if let t = agent.tool {
            Button { nav.open(.tool(t.id)) } label: { words }.buttonStyle(.plain).help("Open \(agent.name)")
                .accessibilityElement(children: .combine).accessibilityHint("Opens \(agent.name)")
        } else {
            words.accessibilityElement(children: .combine)
        }
    }

    /// The conversation of its that uses a key far above the usual rate this hour.
    private var hot: HotTalk? {
        let mine = Set(talks.map(\.id))
        return HotTalk.now(store, now: now).first { mine.contains($0.lane) }
    }
    private var hotPaused: Bool { pause.all != nil || (hot?.session.map(pause.sessions.contains) ?? false) }

    /// "1 conversation in web. 46× its usual rate: the same call every 60 seconds since 22:08."
    private var says: Text {
        if let t = agent.tool, off {
            let missing: [String] = (t.parts ?? []).filter { !$0.ok }.map { $0.name }
            let note: String = t.note.map { Prose.named(KeyWords.sentence(Outside.name($0, max: 120))) } ?? "Its guard or hooks are missing."
            // Without its commands it gets no key at all: say what connecting gives. Else name what is missing.
            let rest: String = missing.isEmpty ? note : missing.contains("commands") ? IntegrationWords.about(t) : "Missing: " + missing.formatted(.list(type: .and)) + "."
            let lead = Text(t.status == "missing" ? "Not connected." : "Partly connected.").fontWeight(.semibold).foregroundColor(Palette.amber)
            return lead + Text(" " + rest)
        }
        var out = where_
        if let h = hot {
            if hotPaused {
                out = out + Text(" Its keys are paused.").fontWeight(.semibold).foregroundColor(Palette.red)
            } else {
                let from = now.addingTimeInterval(-3600)
                let mine = store.activity.filter { $0.time >= from && $0.time < now && Lanes.conversationID($0) == h.lane }
                let loop: String? = Lanes.loop(mine).map { ": " + $0.prefix(1).lowercased() + $0.dropFirst() }
                let rate = Text(" \(Int(h.times.rounded()))\u{00D7} its usual rate").fontWeight(.semibold).foregroundColor(Palette.amber)
                out = out + rate + Text(loop ?? ".")
            }
        }
        let n = no.stopped + no.refused
        if n > 0 {
            let what = no.refused == 0 ? "stopped" : no.stopped == 0 ? "refused" : "stopped or refused"
            out = out + Text(" \(n == 1 ? "1 command was" : "\(n) commands were") \(what)").fontWeight(.semibold).foregroundColor(Palette.red) + Text(".")
        }
        return out
    }

    /// "2 conversations in shop-api."
    private var where_: Text {
        guard !talks.isEmpty else { return Text("No conversations today.") }
        let folders = Set(talks.map(\.folder).filter { !$0.isEmpty && !Lanes.isScratch($0) }.map { Outside.text(Folder.name($0), max: 40) })
        let n = Text(Fmt.count(talks.count, "conversation"))
        if folders.count == 1, let f = folders.first { return n + Text(" in ") + Text(f).font(.mono(size: 13)) + Text(".") }
        return n + Text(folders.isEmpty ? " today." : " in \(folders.count) projects.")
    }

    private var keys: [(String, CardChip.Look)] {
        let all = lane.reach.sorted { ($0.value.uses, $1.key) > ($1.value.uses, $0.key) }.map { k, r -> (String, CardChip.Look) in
            r.uses == 0 && r.stopped > 0 ? ("\(k) \u{00B7} refused", .refused) : ("\(k) \(r.uses)", .plain)
        }
        if all.isEmpty { return [("No keys used today", .quiet)] }
        return all.count > 4 ? Array(all.prefix(3)) + [("\(all.count - 3) more", .quiet)] : all
    }

    // MARK: Its state

    private var locked: LockdownStatus? { locks.agents.first { $0.agent == agent.id } }

    @ViewBuilder private var states: some View {
        if let t = agent.tool {
            switch t.status {
            case "connected": AgentState(text: "Connected", tone: Palette.green)
            case "partial": AgentState(text: "Partly connected", tone: Palette.amber)
            default: AgentState(text: "Not connected", tone: Palette.amber)
            }
            if !off, let g = t.parts?.first(where: { $0.name == "guard" })?.ok { AgentState(text: g ? "Guard on" : "Guard off", tone: g ? Palette.green : Palette.amber) }
        } else {
            AgentState(text: "Not set up", tone: Palette.faint)
        }
        if !off, let l = locked {
            if l.state == "unsupported" {
                AgentState(text: "Lock down not offered yet", tone: nil)
            } else {
                Button(action: toggleLock) { AgentState(text: l.title + " \u{203A}", tone: l.tone, on: lockOpen) }.buttonStyle(.plain)
                    .help(lockOpen ? "Close" : "What lock down is, and how to turn it on")
                    .accessibilityLabel(l.title).accessibilityHint("Shows lock down for \(agent.name)")
                    .accessibilityAddTraits(lockOpen ? [.isButton, .isSelected] : .isButton)
            }
        }
    }

    /// What lock down is, or what the test found, and the one button for it. The sheet shows every change before it is made.
    private func lockPanel(_ l: LockdownStatus) -> some View {
        let text = l.state == "off"
            ? "Its commands may reach your keychain if they try. Lock down turns on \(agent.name)\u{2019}s own sandbox, so Ocluso is its only way to a key, and tests that from inside."
            : l.sub
        return VStack(alignment: .leading, spacing: 10) {
            if !text.isEmpty { Text(text).font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true) }
            HStack(spacing: 10) {
                if let a = l.action {
                    Button(a == "Lock Down\u{2026}" ? "Lock down\u{2026}" : a) { store.show(sheet: .lockdown(l.agent)) }.buttonStyle(HomeButton())
                        .disabled(store.loadState == .cliMissing)
                }
                if l.state == "off" { Text("You see every change before it is made.").font(.ui(size: 11.5)).foregroundStyle(Palette.faint) }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    // MARK: Its one action

    @ViewBuilder private var action: some View {
        if let t = agent.tool, off {
            if let a = nav.toolAction(t) { Button(a.title) { a.run() }.buttonStyle(HomeButton()) }
            else { Button("Open") { nav.open(.tool(t.id)) }.buttonStyle(HomeButton()) }
        } else if let s = hot?.session {
            let paused = pause.sessions.contains(s)
            Button(paused ? "Resume its keys" : "Pause its keys") { Task { await pause.toggle(s) } }
                .buttonStyle(HomeButton(strong: !paused && pause.all == nil)).disabled(pause.working || pause.all != nil)
                .help(pause.all != nil ? "All agents are paused" : paused ? "It gets keys again" : "That conversation gets no key until you resume it. Terminals keep working")
        } else if let t = agent.tool {
            Button("Open") { nav.open(.tool(t.id)) }.buttonStyle(HomeButton()).accessibilityLabel("Open \(agent.name)")
        } else {
            Button("History") { nav.showHistory(actor: agent.id) }.buttonStyle(HomeButton()).accessibilityLabel("\(agent.name) in History")
        }
    }
}

/// "● Connected", "● Guard on", "● Not locked ›": a dot and a word or two. No dot where it is only a note.
struct AgentState: View {
    let text: String
    let tone: Color?
    var on = false
    var body: some View {
        HStack(spacing: 5) {
            if let tone { Circle().fill(tone).frame(width: 7, height: 7).accessibilityHidden(true) }
            Text(text).font(.ui(size: 11.5)).foregroundStyle(tone == Palette.amber || tone == Palette.red ? tone! : Palette.soft).lineLimit(1)
        }
        .padding(.horizontal, 8).padding(.vertical, 3)
        .background(on ? Palette.mintBg : Palette.field, in: RoundedRectangle(cornerRadius: 6, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).strokeBorder(on ? Palette.mintEdge : Palette.separator))
        .contentShape(Rectangle()).fixedSize()
    }
}
