import SwiftUI

/// One agent, words first: what it did today in a sentence, its state as chips, the conversation that is far
/// above its usual rate, one line from its conversations to the keys they used, how it is protected as rows,
/// and the keys it may use. The lanes stay for the timeline view.
struct AgentPage: View {
    let tool: IntegrationsResponse.Tool
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @ObservedObject private var names = SessionNames.shared
    @ObservedObject private var lock = LockdownWatch.shared
    @ObservedObject private var pause = PauseState.shared
    @ObservedObject private var usual = Usual.shared
    @AppStorage(ViewMode.key) private var mode = ViewMode.standard
    @Environment(\.openSettings) private var openSettings
    @State private var focus: String?
    @State private var focusLane: String?
    @State private var askIT = false
    @State private var keysOpen = AgentPage.previewKeys
    /// For pictures: "Keys it may use" starts open.
    nonisolated(unsafe) static var previewKeys = false

    private var actor: String { Agents.actor(tool: tool.id) }
    /// Its lock down state (`ocluso lockdown --json`, #99), nil until read.
    private var locked: LockdownStatus? { lock.agents.first { $0.agent == actor } }
    private func part(_ n: String) -> Bool? { tool.parts?.first { $0.name == n }?.ok }
    private var off: Bool { tool.status == "missing" || tool.status == "partial" }
    private var company: Bool { (tool.note ?? "").contains("company") }

    var body: some View {
        TimelineView(.periodic(from: .now, by: 60)) { t in page(now: t.date) }
            .task { await pause.refresh(); await usual.refresh(); await lock.refresh() }
    }

    @ViewBuilder private func page(now: Date) -> some View {
        let talks = Lanes.conversations(store.activity, span: .day, now: now).filter { $0.actor == actor && $0.total > 0 }
            .map { l -> LaneData in var l = l; if let s = l.session, let n = names.name(s) { l.title = Outside.name(n, max: 40) } else { l.title = Folder.name(l.folder) }; return l }
            .sorted { $0.total > $1.total }
        let keys = Set(talks.flatMap { $0.reach.keys })
        let ids = Set(talks.map(\.id))
        // The conversation of its that uses a key far above the usual rate this hour.
        let hot = HotTalk.now(store, now: now).first { ids.contains($0.lane) }
        Scroll {
            VStack(alignment: .leading, spacing: 18) {
                top(talks, keys: keys)
                if let h = hot { TalkHotBar(hot: h, now: now) }
                if mode == .detailed, !talks.isEmpty { map(talks, now: now) }
                if mode == .simple, !talks.isEmpty { line(talks, hot: hot) }
                if !talks.isEmpty { BackToDetailed() }
                protection(strong: hot == nil)
                AskEachSection(actor: actor, talks: talks)
                if !store.tokens.isEmpty { mayUse(keys) }
                // Its one hint: what to try once it is connected, then where its conversations lead.
                if !talks.isEmpty { PageHint("agent", "Click a conversation to see each command that used a key. You can pause it there.") }
                else if !off { PageHint("agent", "Ask \(tool.name) to run a command that needs a key, such as gh pr list. It gets the result, never the key.") }
            }
            .page()
        }
    }

    // MARK: Top

    /// The headline states the day. What is far above its usual rate is said once, in the bar under it; that it
    /// isn't connected, in its chip and the row that connects it.
    private func top(_ talks: [LaneData], keys: Set<String>) -> some View {
        let sessions = talks.compactMap(\.session)
        let allPaused = !sessions.isEmpty && sessions.allSatisfy(pause.sessions.contains)
        return HStack(alignment: .top, spacing: 14) {
            ToolMark(id: tool.id, size: 44)
            VStack(alignment: .leading, spacing: 10) {
                MapHeadline(text: talks.isEmpty ? "\(tool.name) used no key today." : "\(tool.name) used \(Fmt.count(keys.count, "key")) in \(Fmt.count(talks.count, "conversation")) today.")
                FlowRow(spacing: 8) { ForEach(facts(talks, allPaused: allPaused), id: \.0) { FactChip(text: $0.0, tone: $0.1) } }
                if let e = pause.error { InlineError(text: e) }
            }
            Spacer(minLength: 10)
            HStack(spacing: 8) {
                if pause.working { ProgressView().controlSize(.small) }
                if !sessions.isEmpty {
                    Button { Task { await pauseAll(sessions, resume: allPaused) } } label: {
                        Text(allPaused ? "Resume all" : "Pause all").foregroundStyle(allPaused ? Palette.ink : Palette.red)
                    }
                    .buttonStyle(HomeButton()).disabled(pause.working || pause.all != nil)
                    .help(pause.all != nil ? "All agents are paused" : allPaused ? "They get keys again" : "Each of today\u{2019}s conversations gets no key until you resume it")
                }
                Menu {
                    if let a = nav.toolAction(tool) { Button(a.title) { a.run() } }
                    if tool.status == "connected" || tool.status == "partial" { Button("Disconnect…") { store.sheet = .disconnect(tool) } }
                    Button("Show in History") { nav.showHistory(actor: actor) }
                } label: { Image(systemName: "ellipsis") }
                .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize().buttonStyle(IconButton()).help("More")
            }
            .padding(.top, 4)
        }
    }

    /// "Connected", "Guard on", "Not locked", "53 uses today", "1 stopped".
    private func facts(_ talks: [LaneData], allPaused: Bool) -> [(String, FactChip.Tone)] {
        var out: [(String, FactChip.Tone)] = [(IntegrationWords.tool(tool.status), off ? .warn : .plain)]
        if !off, let g = part("guard") { out.append((g ? "Guard on" : company ? "Guard off: your company\u{2019}s settings" : "Guard off", g ? .plain : .warn)) }
        if !off, let l = locked, l.state != "unsupported" { out.append((l.title, l.state == "not_tested" ? .warn : l.state == "not_locked" ? .bad : .plain)) }
        let uses = talks.reduce(0) { $0 + $1.total }
        if uses > 0 { out.append((Fmt.count(uses, "use") + " today", .plain)) }
        let stopped = talks.reduce(0) { $0 + $1.reach.values.reduce(0) { $0 + $1.stopped } }
        if stopped > 0 { out.append(("\(stopped) stopped", .bad)) }
        if pause.all != nil { out.append(("All agents paused", .bad)) } else if allPaused { out.append(("All conversations paused", .bad)) }
        return out
    }

    // MARK: The one line

    /// Its conversations today, each a box that opens it, and a line to each key it used.
    private func line(_ talks: [LaneData], hot: HotTalk?) -> some View {
        let shown = Array(talks.prefix(5))
        var uses: [String: Reach] = [:]
        for l in talks { for (k, r) in l.reach { uses[k, default: Reach()].uses += r.uses; uses[k, default: Reach()].stopped += r.stopped; uses[k, default: Reach()].asking += r.asking } }
        let all = uses.sorted { ($0.value.uses, $1.key) > ($1.value.uses, $0.key) }
        let keys = Array(all.prefix(5))
        let most = max(shown.flatMap { $0.reach.values.map(\.uses) }.max() ?? 1, 1)
        let left = shown.map { l -> LineEnd in
            let isHot = l.id == hot?.lane
            let stopped = l.reach.values.reduce(0) { $0 + $1.stopped }
            let name = HomeRow.title(l), folder = Lanes.isScratch(l.folder) ? "" : Outside.text(Folder.name(l.folder), max: 30)
            var says = Fmt.count(l.total, "use") + " today"
            if isHot, let h = hot { says += " \u{00B7} \(h.uses) this hour" } else if !folder.isEmpty, folder != name { says = folder + " \u{00B7} " + says }
            if stopped > 0 { says += " \u{00B7} \(stopped) stopped" }
            return LineEnd(id: l.id, name: name, says: says, mono: false, tone: isHot ? Palette.amber : Palette.faint, edge: isHot ? Palette.amberFill : Palette.separator,
                           help: "Open this conversation", open: { nav.open(.conversation(l.id)) })
        }
        let right = keys.map { k, r -> LineEnd in
            let none = r.uses == 0, asks = none && r.asking > 0
            return LineEnd(id: k, name: k, says: asks ? "asking now" : none ? "refused \(Fmt.count(r.stopped, "time"))" : Fmt.count(r.uses, "use") + " today" + (r.stopped > 0 ? " \u{00B7} \(r.stopped) stopped" : ""),
                           tone: asks ? Palette.amber : none ? Palette.red : Palette.faint, edge: asks ? Palette.amberFill : none ? Palette.red.opacity(0.5) : Palette.separator, dashed: none,
                           help: "Open \(k)", open: store.tokens.contains { $0.name == k } ? { nav.open(.key(k)) } : nil)
        }
        var links: [LineLink] = []
        for (i, l) in shown.enumerated() {
            for (j, k) in keys.enumerated() {
                guard let r = l.reach[k.key] else { continue }
                links.append(LineLink(from: i, to: j, share: CGFloat(r.uses) / CGFloat(most), hot: (l.id == hot?.lane && k.key == hot?.key) || (r.uses == 0 && r.asking > 0), bad: r.uses == 0 && r.asking == 0))
            }
        }
        var more: [String] = []
        if talks.count > shown.count { more.append(Fmt.count(talks.count - shown.count, "quieter conversation")) }
        if all.count > keys.count { more.append(Fmt.count(all.count - keys.count, "more key")) }
        return LineBoxed {
            BoxesLine(left: left, right: right, links: links, more: more, width: min(nav.width, S(1120)) - 56 - 36)
        }
        .accessibilityElement(children: .contain).accessibilityLabel(summary(talks))
    }

    // MARK: Map

    private func map(_ talks: [LaneData], now: Date) -> some View {
        let shown = Array(talks.prefix(4))
        let quieter = talks.count - shown.count
        let stopped = talks.reduce(0) { $0 + $1.reach.values.reduce(0) { $0 + $1.stopped } }
        var uses: [String: Reach] = [:]
        for l in shown { for (k, r) in l.reach { uses[k, default: Reach()].uses += r.uses; uses[k, default: Reach()].stopped += r.stopped } }
        let nodes = uses.sorted { ($0.value.uses, $1.key) > ($1.value.uses, $0.key) }.map { k, r in
            MapNode(id: k, name: k, state: r.uses == 0 ? "refused \(Fmt.count(r.stopped, "time"))" : Fmt.count(r.uses, "use") + (r.stopped > 0 ? " · \(r.stopped) stopped" : ""),
                    tone: r.uses == 0 ? .bad : .plain, openTitle: store.tokens.contains { $0.name == k } ? "Open \(k)" : nil)
        }
        let rows = shown.map { l in MapRow(lane: l, height: 46, label: AnyView(
            Button { focus = nil; focusLane = focusLane == l.id ? nil : l.id } label: { LaneLabel(lane: l) }.buttonStyle(.plain).modifier(SpeaksLane())
        )) }
        return MapBox {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Text("Last 24 hours").font(.ui(size: 11.5, weight: .semibold)).foregroundStyle(Palette.faint)
                    Spacer()
                    MapLink(title: "History") { nav.showHistory(actor: actor) }
                }
                LaneMap(rows: rows, nodes: nodes, axis: axisLabels(.day, now: now), nodesTitle: "Keys", now: now,
                        focus: $focus, focusLane: $focusLane, open: { n in nav.open(.key(n.id)) }, openLane: { nav.open(.conversation($0)) })
            }
        } foot: {
            if stopped > 0 { Text("\(stopped) stopped").font(.ui(size: 11.5)).foregroundStyle(Palette.red) }
            if quieter > 0 { Text("+ \(Fmt.count(quieter, "quieter conversation"))").font(.ui(size: 11.5)).foregroundStyle(Palette.faint) }
            Spacer()
        }
    }

    private func summary(_ talks: [LaneData]) -> String {
        var byKey: [String: Int] = [:]
        for l in talks { for (k, r) in l.reach { byKey[k, default: 0] += r.uses } }
        let total = byKey.values.reduce(0, +)
        let stopped = talks.reduce(0) { $0 + $1.reach.values.reduce(0) { $0 + $1.stopped } }
        var s = "\(Fmt.count(total, "command")) got a key in the last 24 hours"
        if let top = byKey.max(by: { $0.value < $1.value }), byKey.count > 1, Double(top.value) >= 0.8 * Double(total) { s += ", nearly all \(top.key) (\(top.value))" }
        else if byKey.count == 1, let k = byKey.keys.first { s += ", all \(k)" }
        s += "."
        if stopped > 0 { s += " \(stopped == 1 ? "1 was" : "\(stopped) were") stopped." }
        if let b = talks.first, talks.count > 1 { s += " The busiest conversation, \(b.title.hasPrefix("“") ? b.title : "“\(b.title)”"), used a key \(Fmt.count(b.total, "time"))." }
        return s
    }

    // MARK: Protection

    /// How it is connected, its guard, lock down, and that it keeps to its project: each one sentence and one button.
    /// `strong`: connecting it is the page's main action, unless a conversation is waiting to be paused.
    private func protection(strong: Bool) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Protection").font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).accessibilityAddTraits(.isHeader)
            VStack(alignment: .leading, spacing: 0) {
                DetailRow(title: "Connection", says: connection) {
                    if let a = nav.toolAction(tool) {
                        Button(["Connect", "Repair", "Review"].contains(a.title) ? a.title + "\u{2026}" : a.title) { a.run() }.buttonStyle(HomeButton(strong: off && strong))
                            .disabled(store.loadState == .cliMissing)
                    }
                }
                if let g = part("guard") {
                    Hairline()
                    DetailRow(title: "Guard", says: Text(guardSays(g)), warn: !g) {
                        if !g, company {
                            Button("What to ask IT") { askIT = true }.buttonStyle(HomeButton()).popover(isPresented: $askIT) { itText }
                        }
                    }
                }
                if let l = locked {
                    Hairline()
                    DetailRow(title: "Lock down", says: Text(lockSays(l)), warn: l.state == "not_tested" || l.state == "not_locked") {
                        if let a = l.action {
                            Button(a == "Lock Down\u{2026}" ? "Lock down\u{2026}" : a) { store.show(sheet: .lockdown(l.agent)) }.buttonStyle(HomeButton())
                                .disabled(store.loadState == .cliMissing).help(l.state == "off" ? "You see every change before it is made" : "")
                        }
                    }
                }
                Hairline()
                DetailRow(title: "Its project", says: Text(projectSays), warn: projectRule == "off") {
                    Button("Change\u{2026}") { UserDefaults.standard.set("rules", forKey: "settingsTab"); openSettings() }.buttonStyle(HomeButton())
                        .help("Settings \u{203A} Rules").accessibilityLabel("Change how agents keep to their project")
                }
            }
            .background(Palette.box, in: HomeTiles.shape)
            .overlay(HomeTiles.shape.strokeBorder(Palette.separator))
        }
    }

    /// "Its commands get keys from Ocluso. It can ask Ocluso for a key it lacks." What is missing is in amber.
    private var connection: Text {
        let c = part("commands"), m = part("MCP server")
        let bad = { (s: String) in Text(s).foregroundColor(Palette.amber) }
        var out = Text("")
        if let c { out = out + (c ? Text("Its commands get keys from Ocluso. ") : bad("Its commands don\u{2019}t get keys from Ocluso. ")) }
        if let m { out = out + (m ? Text("It can ask Ocluso for a key it lacks. ") : bad("It can\u{2019}t ask Ocluso for a key it lacks. ")) }
        if c == nil, m == nil { out = Text(IntegrationWords.tool(tool.status) + ". ") }
        // A part the rows below don't speak of, such as its instructions.
        let rest = (tool.parts ?? []).filter { !$0.ok && !["commands", "guard", "MCP server"].contains($0.name) }.map(\.name)
        if !rest.isEmpty, c != false { out = out + bad("Missing: " + rest.formatted(.list(type: .and)) + ". ") }
        if off, let a = nav.toolAction(tool), ["Connect", "Repair"].contains(a.title) { out = out + Text("\(a.title) it to fix this.") }
        return out
    }

    /// "On. It stops commands that would print a key.", and what the CLI notes about it.
    private func guardSays(_ on: Bool) -> String {
        let note = tool.note.map { n -> String in let t = KeyWords.sentence(Outside.text(n, max: 200)); return t.hasSuffix(".") ? t : t + "." }
        if on { return "On. It stops commands that would print a key." + (note.map { " " + $0 } ?? "") }
        return "Off. " + (note ?? "Commands that would print a key aren\u{2019}t stopped.")
    }

    /// The words the agent's card uses for lock down.
    private func lockSays(_ l: LockdownStatus) -> String {
        let end = { (t: String) -> String in t.isEmpty || t.hasSuffix(".") ? t : t + "." }
        switch l.state {
        case "off":
            return "Not locked. Its commands may reach your keychain if they try. Lock down turns on \(tool.name)\u{2019}s own sandbox, so Ocluso is its only way to a key, and tests that from inside."
        case "unsupported":
            return end(l.why ?? "Lock down isn\u{2019}t offered for \(tool.name) yet")
        default:
            return l.title + ". " + end(l.sub.replacingOccurrences(of: "ocluso\u{2019}s", with: "Ocluso\u{2019}s"))
        }
    }

    /// "Keeps to its project. Another project's keys ask you first."
    private var projectSays: String {
        switch projectRule {
        case "off": return "Doesn\u{2019}t keep to its project. That is switched off for every agent."
        case "refuse": return "Keeps to its project. Another project\u{2019}s keys are refused."
        default: return "Keeps to its project. Another project\u{2019}s keys ask you first."
        }
    }

    /// `project` in rules.toml: ask (the default), refuse or off.
    private var projectRule: String {
        let home = ProcessInfo.processInfo.environment["OCLUSO_HOME"] ?? (ProcessInfo.processInfo.environment["XDG_CONFIG_HOME"].map { $0 + "/ocluso" } ?? NSHomeDirectory() + "/.config/ocluso")
        guard let text = try? String(contentsOfFile: home + "/rules.toml", encoding: .utf8) else { return "ask" }
        for line in text.split(separator: "\n") {
            let l = line.trimmingCharacters(in: .whitespaces)
            if l.hasPrefix("[") { break } // only the top level
            guard l.hasPrefix("project"), let v = l.split(separator: "=", maxSplits: 1).last else { continue }
            let w = v.trimmingCharacters(in: .whitespaces).trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
            if ["ask", "refuse", "off"].contains(w) { return w }
        }
        return "ask"
    }

    private var itText: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("What to ask IT").font(.ui(size: 13, weight: .semibold))
            Text("Your company's settings for \(tool.name) switch off hooks, so ocluso's guard can't stop a command that would print a key. Ask whoever manages this Mac to allow ocluso's hooks in \(tool.name)'s managed settings.")
                .font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
        }
        .padding(14).frame(width: 320)
    }

    // MARK: Keys it may use

    private func mayUse(_ usedToday: Set<String>) -> some View {
        let may = store.tokens.filter { $0.agents.map { $0.contains(actor) } ?? true }
        let not = store.tokens.filter { !($0.agents.map { $0.contains(actor) } ?? true) }
        let offLimits = !not.isEmpty
        let groups = Dictionary(grouping: may) { t in let l = ProviderStyle.info(t.provider).label; return l == "Key" ? "Other keys" : l }
            .map { (name: $0.key, keys: $0.value.sorted { $0.name < $1.name }) }
            .sorted { a, b in
                let ua = a.keys.contains { usedToday.contains($0.name) }, ub = b.keys.contains { usedToday.contains($0.name) }
                return (ua ? 0 : 1, -a.keys.count, a.name) < (ub ? 0 : 1, -b.keys.count, b.name)
            }
        let used = may.filter { usedToday.contains($0.name) }.count
        return VStack(alignment: .leading, spacing: 8) {
            MoreTitle(title: "Keys it may use", detail: (offLimits ? "\(may.count) of \(store.tokens.count)" : "all \(may.count)") + (used > 0 ? ", \(used) used today" : ""),
                      warn: offLimits ? "\(not.count) off-limits" : "", open: $keysOpen)
            if keysOpen, !groups.isEmpty {
                VStack(spacing: 0) {
                    ForEach(Array(groups.enumerated()), id: \.element.name) { i, g in
                        let used = g.keys.contains { usedToday.contains($0.name) }
                        HStack(spacing: 12) {
                            ProviderMark(provider: g.keys.first?.provider, name: g.keys.first?.name ?? g.name, size: 24)
                            (Text(g.name).font(.ui(size: 13, weight: .semibold)).foregroundColor(Palette.ink) + Text("  \(g.keys.count)").font(.ui(size: 11.5)).foregroundColor(Palette.faint))
                                .frame(width: 170, alignment: .leading)
                            Text(Self.names(g.keys.map(\.name))).font(.ui(size: 13, design: .monospaced)).foregroundStyle(Palette.soft).lineLimit(1).truncationMode(.tail)
                            Spacer(minLength: 8)
                            Text(used ? "used today" : "not today").font(.ui(size: 11.5)).foregroundStyle(used ? Palette.mint : Palette.faint)
                        }
                        .padding(.horizontal, 14).padding(.vertical, 9)
                        .overlay(alignment: .top) { if i > 0 { Palette.separator.frame(height: 1) } }
                    }
                }
                .background(Palette.card.fill(Palette.box))
                .overlay(Palette.card.strokeBorder(Palette.separator))
            }
            if keysOpen, !not.isEmpty {
                HStack(spacing: 8) {
                    Text("Off-limits: " + Self.names(not.map(\.name), max: 3)).font(.ui(size: 13)).foregroundStyle(Palette.soft).lineLimit(2)
                    MapLink(title: "Change on each key's page") { nav.go(section: .keys) }
                }
            }
        }
    }

    /// "A, B, C and 4 more".
    static func names(_ all: [String], max: Int = 4) -> String {
        all.count <= max ? all.formatted(.list(type: .and)) : all.prefix(max).joined(separator: ", ") + " and \(all.count - max) more"
    }

    // MARK: Acting

    /// Pauses each of today's conversations, or resumes them.
    private func pauseAll(_ sessions: [String], resume: Bool) async {
        for s in sessions where pause.sessions.contains(s) == resume {
            await pause.toggle(s)
            if pause.error != nil { break }
        }
    }
}
