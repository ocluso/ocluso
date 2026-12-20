import SwiftUI

/// One agent, as the canvas's AgentPage board draws it: what it did today in one line, how it is
/// protected, its conversations over a day flowing into the keys they used, and the keys it may use.
struct AgentPage: View {
    let tool: IntegrationsResponse.Tool
    var older: () -> Void // the page it replaces
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @ObservedObject private var names = SessionNames.shared
    @ObservedObject private var lock = LockdownWatch.shared
    @AppStorage(ViewMode.key) private var mode = ViewMode.standard
    @State private var focus: String?
    @State private var focusLane: String?
    @State private var paused: Set<String> = [] // its conversations that are paused
    @State private var working = false
    @State private var error: String?
    @State private var askIT = false

    private var actor: String { Agents.actor(tool: tool.id) }
    /// Its lock down state (`ocluso lockdown --json`, #99), nil until read.
    private var locked: LockdownStatus? { lock.agents.first { $0.agent == actor } }
    private func part(_ n: String) -> Bool? { tool.parts?.first { $0.name == n }?.ok }

    var body: some View {
        TimelineView(.periodic(from: .now, by: 60)) { t in page(now: t.date) }
            .task { await load(); await lock.refresh() }
    }

    @ViewBuilder private func page(now: Date) -> some View {
        let talks = Lanes.conversations(store.activity, span: .day, now: now).filter { $0.actor == actor && $0.total > 0 }
            .map { l -> LaneData in var l = l; if let s = l.session, let n = names.name(s) { l.title = Outside.name(n, max: 40) } else { l.title = Folder.name(l.folder) }; return l }
            .sorted { $0.total > $1.total }
        let keys = Set(talks.flatMap { $0.reach.keys })
        Scroll {
            VStack(alignment: .leading, spacing: 18) {
                top(talks, keys: keys)
                if mode == .detailed, !talks.isEmpty { map(talks, now: now) }
                Text(summary(talks)).font(.ui(size: 14)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true).frame(maxWidth: 760, alignment: .leading)
                protection
                mayUse(keys)
                Text("Agents use keys without being shown them. What each key may do, and where, is set on the key's page and in Settings › Rules.")
                    .font(.ui(size: 12)).foregroundStyle(Palette.faint).fixedSize(horizontal: false, vertical: true)
            }
            .padding(.horizontal, 28).padding(.vertical, 20)
            .frame(maxWidth: S(1120), alignment: .leading).frame(maxWidth: .infinity)
        }
    }

    // MARK: Top

    private func top(_ talks: [LaneData], keys: Set<String>) -> some View {
        let sessions = talks.compactMap(\.session)
        let allPaused = !sessions.isEmpty && sessions.allSatisfy(paused.contains)
        return HStack(alignment: .top, spacing: 14) {
            ToolMark(id: tool.id, size: 44)
            VStack(alignment: .leading, spacing: 10) {
                Text(talks.isEmpty ? "\(tool.name) used no key today." : "\(tool.name) used \(Fmt.count(keys.count, "key")) in \(Fmt.count(talks.count, "conversation")) today.")
                    .font(.ui(size: 24, weight: .semibold)).foregroundStyle(Palette.ink).fixedSize(horizontal: false, vertical: true).accessibilityAddTraits(.isHeader)
                FlowLayout(spacing: 6) {
                    if part("commands") == true { AgentChip(text: "Gets keys through ocluso", tone: Palette.green) }
                    if let g = part("guard") {
                        AgentChip(text: g ? "Guard on" : (tool.note ?? "").contains("company") ? "Guard off: your company's settings" : "Guard off", tone: g ? Palette.green : Palette.amber)
                    }
                    if let l = locked, l.state != "unsupported" { AgentChip(text: l.state == "off" ? "Not locked down" : l.title, tone: l.state == "off" ? Palette.faint : l.tone) }
                    AgentChip(text: allPaused ? "All conversations paused" : Fmt.count(talks.count, "conversation") + " today", tone: allPaused ? Palette.red : Palette.soft)
                }
                if let e = error { InlineError(text: e) }
            }
            Spacer(minLength: 10)
            HStack(spacing: 8) {
                if working { ProgressView().controlSize(.small) }
                if !sessions.isEmpty {
                    Button { Task { await pause(sessions, resume: allPaused) } } label: {
                        Text(allPaused ? "Resume all" : "Pause all its conversations").foregroundStyle(allPaused ? Palette.ink : Palette.red)
                    }
                    .buttonStyle(MainButton(strong: false)).disabled(working)
                    .help(allPaused ? "They get keys again" : "Each of today's conversations gets no key until you resume it")
                }
                Menu {
                    if let a = nav.toolAction(tool) { Button(a.title) { a.run() } }
                    Button("Connect or Disconnect…") { store.sheet = .connect(tool) }
                    Button("Show in History") { nav.clearFilters(); nav.who = actor; nav.go(.activity) }
                    Divider()
                    Button("Older page") { older() }
                } label: { Image(systemName: "ellipsis") }
                .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize().buttonStyle(IconButton()).help("More")
            }
            .padding(.top, 4)
            .popover(isPresented: $askIT) { itText }
        }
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
            Button { focus = nil; focusLane = focusLane == l.id ? nil : l.id } label: { LaneLabel(lane: l) }.buttonStyle(.plain)
        )) }
        return MapBox {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Text("Its conversations, last 24 hours").font(.ui(size: 12, weight: .semibold)).foregroundStyle(Palette.faint)
                    Spacer()
                    MapLink(title: "History") { nav.clearFilters(); nav.who = actor; nav.go(.activity) }
                }
                LaneMap(rows: rows, nodes: nodes, axis: axisLabels(.day, now: now), nodesTitle: "KEYS THEY USED", now: now,
                        focus: $focus, focusLane: $focusLane, open: { n in nav.open(.key(n.id)) }, openLane: { nav.open(.conversation($0)) })
            }
        } foot: {
            if stopped > 0 { Text("\(stopped) stopped").font(.ui(size: 12)).foregroundStyle(Palette.red) }
            if quieter > 0 { Text("+ \(Fmt.count(quieter, "quieter conversation"))").font(.ui(size: 12)).foregroundStyle(Palette.faint) }
            Spacer()
            Text("Pick a lane to open its conversation").font(.ui(size: 12)).foregroundStyle(Palette.faint)
        }
    }

    private func summary(_ talks: [LaneData]) -> String {
        guard !talks.isEmpty else { return "No conversation of \(tool.name) used a key in the last 24 hours." }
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

    private var protection: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Protection").font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink)
            VStack(spacing: 0) {
                if let c = part("commands") {
                    ProtectRow(ok: c, text: c ? "Commands get their keys from ocluso" : "Commands don't get their keys from ocluso yet", sub: c ? "Output that shows a key is masked" : "Connect it to fix this")
                }
                if let g = part("guard") {
                    ProtectRow(ok: g, text: g ? "The guard is running" : "The guard isn't running",
                               sub: g ? "Commands that would print a key are stopped" : (tool.note.map(KeyWords.sentence) ?? "Commands that would print a key aren't stopped."),
                               action: !g && (tool.note ?? "").contains("company") ? ("What to ask IT", { askIT = true }) : nil)
                }
                if let m = part("MCP server") {
                    ProtectRow(ok: m, text: m ? "It asks ocluso for keys it lacks (MCP)" : "It can't ask ocluso for keys it lacks", sub: m ? "request_token, run_command" : "Connect it to add the MCP server")
                }
                if let l = locked {
                    ProtectRow(ok: l.state == "locked" ? true : l.state == "off" || l.state == "unsupported" ? nil : false,
                               text: l.state == "locked" ? "Locked down" : l.state == "off" ? "Not locked down" : l.title,
                               sub: l.sub.isEmpty ? "Its commands could read your keychain if they tried." : l.sub,
                               action: l.action.map { a in (a, { store.show(sheet: .lockdown(l.agent)) }) })
                }
                ProtectRow(ok: projectRule != "off", text: projectRule == "off" ? "Doesn't keep to its project" : "Keeps to its project",
                           sub: projectRule == "refuse" ? "Another project's keys are refused" : projectRule == "off" ? "Settings › Rules switches this off" : "Another project's keys ask with Touch ID")
            }
            .background(Palette.card.fill(Palette.box))
            .overlay(Palette.card.strokeBorder(Palette.separator))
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
                .font(.ui(size: 12.5)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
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
        return VStack(alignment: .leading, spacing: 8) {
            (Text("Keys it may use ").font(.ui(size: 13, weight: .semibold)).foregroundColor(Palette.ink)
             + Text(verbatim: offLimits ? "\(may.count) of \(store.tokens.count)" : "all \(may.count)").font(.ui(size: 12.5)).foregroundColor(Palette.faint)
             + Text(verbatim: offLimits ? " · \(not.count) off-limits" : "").font(.ui(size: 12.5)).foregroundColor(Palette.amber))
            if !groups.isEmpty {
                VStack(spacing: 0) {
                    ForEach(Array(groups.enumerated()), id: \.element.name) { i, g in
                        let used = g.keys.contains { usedToday.contains($0.name) }
                        HStack(spacing: 12) {
                            ProviderMark(provider: g.keys.first?.provider, name: g.keys.first?.name ?? g.name, size: 24)
                            (Text(g.name).font(.ui(size: 13, weight: .semibold)).foregroundColor(Palette.ink) + Text("  \(g.keys.count)").font(.ui(size: 12)).foregroundColor(Palette.faint))
                                .frame(width: 170, alignment: .leading)
                            Text(Self.names(g.keys.map(\.name))).font(.system(size: 12, design: .monospaced)).foregroundStyle(Palette.soft).lineLimit(1).truncationMode(.tail)
                            Spacer(minLength: 8)
                            Text(used ? "used today" : "not today").font(.ui(size: 12)).foregroundStyle(used ? Palette.mint : Palette.faint)
                        }
                        .padding(.horizontal, 14).padding(.vertical, 9)
                        .overlay(alignment: .top) { if i > 0 { Palette.separator.frame(height: 1) } }
                    }
                }
                .background(Palette.card.fill(Palette.box))
                .overlay(Palette.card.strokeBorder(Palette.separator))
            }
            if !not.isEmpty {
                HStack(spacing: 8) {
                    Text("Off-limits: " + Self.names(not.map(\.name), max: 3)).font(.ui(size: 12.5)).foregroundStyle(Palette.soft).lineLimit(2)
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

    private func load() async {
        struct Paused: Decodable { struct S: Decodable { var session: String }; var sessions: [S]? }
        let p: Paused? = await CLI.run(["pause", "--list", "--json"], timeout: 10).json()
        paused = Set(p?.sessions?.map(\.session) ?? [])
    }

    private func pause(_ sessions: [String], resume: Bool) async {
        working = true
        defer { working = false }
        error = nil
        for s in sessions where paused.contains(s) == resume {
            let r = await store.perform([resume ? "resume" : "pause", "--session", s])
            if !r.ok { error = r.message; break }
        }
        await load()
    }
}

private struct AgentChip: View {
    let text: String
    let tone: Color
    var body: some View {
        HStack(spacing: 6) {
            Circle().fill(tone).frame(width: 6, height: 6)
            Text(text).font(.ui(size: 12)).foregroundStyle(tone == Palette.faint || tone == Palette.soft ? Palette.soft : tone)
        }
        .padding(.horizontal, 9).frame(height: 24)
        .background(tone.opacity(0.12), in: Capsule())
    }
}

private struct ProtectRow: View {
    let ok: Bool? // nil: neither good nor bad, only so
    let text: String
    let sub: String
    var action: (String, () -> Void)?
    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(ok == true ? "✓" : ok == false ? "!" : "○").font(.ui(size: 13, weight: .bold)).foregroundStyle(ok == true ? Palette.green : ok == false ? Palette.amber : Palette.faint).frame(width: 14)
            VStack(alignment: .leading, spacing: 2) {
                Text(text).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink)
                Text(sub).font(.ui(size: 12)).foregroundStyle(ok == false ? Palette.soft : Palette.faint).fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 8)
            if let a = action { Button(a.0, action: a.1).buttonStyle(PillButton()) }
        }
        .padding(.horizontal, 14).padding(.vertical, 10)
    }
}
