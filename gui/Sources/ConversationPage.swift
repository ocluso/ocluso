import SwiftUI

/// One AI agent conversation (or one terminal's work in a folder), words first: what it is and its facts as chips,
/// the bar that says it is far above its usual rate, one sentence on what it did, one line from its hour or day
/// to the keys it used, the commands that used a key, and what happened, in order. Pause and close act on it.
/// The timeline view keeps its lane into the key it used most and where that key went.
struct ConversationPage: View {
    let id: String // Lanes.conversationID
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @ObservedObject private var watch = AlertWatch.shared
    @ObservedObject private var names = SessionNames.shared
    @AppStorage(ViewMode.key) private var mode = ViewMode.standard
    @ObservedObject private var pause = PauseState.shared
    @ObservedObject private var usual = Usual.shared
    @State private var window: Date? // its window is open until then
    @State private var working = false
    @State private var error: String?

    var body: some View {
        TimelineView(.periodic(from: .now, by: 60)) { t in page(now: t.date) }
            .task(id: id) { await pause.refresh(force: true); await usual.refresh(); await load() }
    }

    /// Its keys are paused: this conversation's, or every agent's.
    private func isPaused(_ e: AuditEntry) -> Bool { e.isAgent && (pause.all != nil || (e.session.map(pause.sessions.contains) ?? false)) }

    @ViewBuilder private func page(now: Date) -> some View {
        let all = store.activity.filter { Lanes.conversationID($0) == id }.sorted { $0.time < $1.time }
        if let first = all.first, let last = all.last {
            let span: LaneSpan = now.timeIntervalSince(first.time) <= 3600 ? .hour : .day
            let newHosts = HomeMap.newHosts(watch.items)
            let lane = Lanes.conversations(all, span: span, now: now, newHosts: newHosts).first
            let uses = all.filter { $0.event == "access" }
            let topKey = Dictionary(grouping: uses.flatMap { $0.tokens ?? [] }, by: { $0 }).max { $0.value.count < $1.value.count }?.key
            let loops = Self.loops(all)
            // Far above its usual rate this hour: the bar says so, and holds the button that pauses it.
            let hot = HotTalk.now(store, now: now).first { $0.lane == id }
            let stopped = all.filter { $0.event == "denied" }.count
            Scroll {
                VStack(alignment: .leading, spacing: 16) {
                    top(first: first, last: last, hot: hot, stopped: stopped, now: now)
                    if let h = hot { TalkHotBar(hot: h, name: "This conversation", now: now) }
                    if mode == .simple {
                        // With the bar above, the sentence leaves the loop to it.
                        Text(summary(all, uses: uses, top: topKey, loops: hot == nil ? loops : [:], newHosts: newHosts, now: now))
                            .font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true).frame(maxWidth: 760, alignment: .leading)
                    }
                    visited(all)
                    if mode == .detailed, var l = lane, let k = topKey {
                        // Only where this one went.
                        let hosts = KeyFacts.hosts(k, entries: all, since: now.addingTimeInterval(-span.length), alerts: watch.items).filter { $0.uses > 0 }
                        MapBox {
                            KeyFlow(key: k, lanes: [{ l.title = title(first); return l }()],
                                    hosts: hosts,
                                    title: "\(k) · \(span == .hour ? "this hour" : "24 h")", keyLine: "Open the key →", now: now,
                                    openKey: { nav.open(.key(k)) })
                        } foot: {
                            LegendItem(look: .bar, text: span == .hour ? "uses in that minute" : "uses in that hour")
                            LegendItem(look: .stopped, text: "stopped or refused")
                            LegendItem(look: .newPlace, text: "new place")
                        }
                        if nav.width < KeyFlow.wideFrom + 112 { HostChips(hosts: hosts) { if let a = $0.alert { nav.open(.alert(a)) } } }
                    }
                    if mode == .simple, let l = lane, !l.reach.isEmpty { line(l, all: all, hot: hot, now: now) }
                    if lane != nil, topKey != nil { BackToDetailed() }
                    commands(all, loops: loops, newHosts: newHosts)
                    story(all, loops: loops, newHosts: newHosts)
                    // The hint names a button, so it shows only where that button is: an agent's conversation
                    // that said which session it is. One that didn't can only be paused with every agent.
                    if first.isAgent, first.session != nil {
                        PageHint("conversation", "Pause this conversation and it gets no key until you resume it. Your terminals keep working.")
                    } else if first.actor != "human" {
                        PageHint("conversation-all", "This agent didn\u{2019}t say which conversation its commands belong to, so it can\u{2019}t be paused alone. The Agents page has \u{201C}Pause all agents\u{201D}.")
                    }
                }
                .page()
            }
        } else {
            Blank(title: "No key used in the last 24 hours") {
                Button("Back") { nav.close() }.buttonStyle(MainButton(strong: false))
            }
        }
    }

    // MARK: Top

    private func title(_ e: AuditEntry) -> String {
        let who = Lanes.who(e)
        if let s = e.session, let n = names.name(s) { return "\(who) · \(Outside.name(n, max: 48))" }
        guard e.isAgent else { return who }
        let f = e.cwd.map(Folder.short) ?? ""
        return f.isEmpty ? who : "\(who) · \(Folder.name(f))"
    }

    private func top(first: AuditEntry, last: AuditEntry, hot: HotTalk?, stopped: Int, now: Date) -> some View {
        let recent = now.timeIntervalSince(last.time) < 600
        let paused = isPaused(first)
        let state = paused ? ("paused", Palette.red) : recent ? ("running", Palette.green) : ("quiet since \(Self.clock(last.time))", Palette.faint)
        return HStack(alignment: .top, spacing: 16) {
            VStack(alignment: .leading, spacing: 10) {
                (Text(title(first)).foregroundColor(Palette.ink) + Text(" · " + state.0).foregroundColor(state.1))
                    .font(.ui(size: 24, weight: .semibold)).lineLimit(2).fixedSize(horizontal: false, vertical: true).accessibilityAddTraits(.isHeader)
                FlowRow(spacing: 8) {
                    FactChip(text: "Started \(Self.clock(first.time)) · \(Self.length((recent ? now : last.time).timeIntervalSince(first.time)))") // as the sentence below counts it
                    if let c = first.cwd { FactChip(text: Folder.short(c)) }
                    if let s = first.session { FactChip(text: "session \(s.prefix(8))…") }
                    if stopped > 0 { FactChip(text: "\(stopped) stopped", tone: .bad) }
                    if let w = window { FactChip(text: "window open · \(Self.length(w.timeIntervalSince(now))) left", tone: .warn) }
                }
                if let e = error ?? pause.error { InlineError(text: e) }
            }
            Spacer(minLength: 10)
            HStack(spacing: 8) {
                if working || pause.working { ProgressView().controlSize(.small) }
                Button("History") { nav.showHistory(search: first.session ?? title(first)) }.buttonStyle(HomeButton())
                if let s = first.session, first.isAgent {
                    if window != nil {
                        Button("Close window") { Task { await act(["lock", "--session", s]) } }.buttonStyle(HomeButton()).disabled(working)
                            .help("Its keys ask for Touch ID again")
                    }
                    // Far above its usual rate, the bar below has this button.
                    if hot == nil {
                        let on = pause.sessions.contains(s)
                        Button { Task { await pause.toggle(s) } } label: {
                            Text(on ? "Resume" : "Pause").foregroundStyle(on ? Palette.ink : Palette.red)
                        }
                        .buttonStyle(HomeButton()).disabled(working || pause.working || pause.all != nil)
                        .help(pause.all != nil ? "All agents are paused" : on ? "It gets keys again" : "It gets no key until you resume it. Terminals keep working")
                    }
                }
            }
        }
    }

    // MARK: The one line

    /// Its hour or day as bars, and a line to each key it used: how often, and what was stopped. Under it, where they went.
    private func line(_ l: LaneData, all: [AuditEntry], hot: HotTalk?, now: Date) -> some View {
        let reach = l.reach.filter { !$0.key.isEmpty }.sorted { ($0.value.uses, $1.key) > ($1.value.uses, $0.key) }
        let keys = Array(reach.prefix(5)), most = max(keys.map(\.value.uses).max() ?? 1, 1)
        let when = l.span == .hour ? "this hour" : "today"
        let ends = keys.map { k, r -> LineEnd in
            let none = r.uses == 0, asks = none && r.asking > 0, isHot = hot?.key == k
            var says = asks ? "asking now" : none ? "refused \(Fmt.count(r.stopped, "time"))" : Fmt.count(r.uses, "use") + " " + when
            if !none, isHot, let h = hot, l.span == .day { says += " \u{00B7} \(h.uses) this hour" }
            if !none, r.stopped > 0 { says += " \u{00B7} \(r.stopped) stopped" }
            return LineEnd(id: k, name: k, says: says, tone: asks || isHot ? Palette.amber : none ? Palette.red : Palette.faint,
                           edge: asks || isHot ? Palette.amberFill : none ? Palette.red.opacity(0.5) : Palette.separator, dashed: none && !asks,
                           help: "Open \(k)", open: store.tokens.contains { $0.name == k } ? { nav.open(.key(k)) } : nil)
        }
        let links = keys.enumerated().map { i, k in
            LineLink(from: 0, to: i, share: CGFloat(k.value.uses) / CGFloat(most), hot: hot?.key == k.key || (k.value.uses == 0 && k.value.asking > 0), bad: k.value.uses == 0 && k.value.asking == 0)
        }
        let hosts = hosts(all, keys: Set(reach.map(\.key)), since: now.addingTimeInterval(-l.span.length))
        return LineBoxed {
            BarsLine(lane: l, keys: ends, links: links, more: reach.count - keys.count, now: now)
            HostChips(hosts: hosts) { if let a = $0.alert { nav.open(.alert(a)) } }
        }
        .accessibilityElement(children: .contain)
    }

    /// Where its commands connected while they had a key, the most used first; a place no key went before is new.
    private func hosts(_ all: [AuditEntry], keys: Set<String>, since: Date) -> [KeyHost] {
        var out: [String: KeyHost] = [:]
        for e in all where e.time >= since && e.event == "access" {
            for h in e.hosts ?? [] { out[h, default: KeyHost(host: h, uses: 0)].uses += 1 }
        }
        for a in watch.items where a.kind == "host" && (a.tokens ?? []).contains(where: keys.contains) {
            guard let h = a.host, var k = out[h] else { continue }
            k.new = true
            k.alert = a.id
            out[h] = k
        }
        return out.values.sorted { ($0.new ? 0 : 1, -$0.uses, $0.host) < ($1.new ? 0 : 1, -$1.uses, $1.host) }
    }

    /// The projects its commands ran in, the one it started in first (#73: it keeps to that one).
    @ViewBuilder private func visited(_ all: [AuditEntry]) -> some View {
        // The log says where the conversation started and the project of each folder it reached (#96); older lines go by folder.
        let projects = all.compactMap { e -> String? in
            if let p = e.in_project, !p.isEmpty, p != "none" { return Folder.short(p) }
            if let p = e.project, !p.isEmpty, p != "none" { return Folder.short(p) }
            return e.cwd.map { Lanes.folder(of: Folder.short($0), roots: store.roots) }
        }
        var seen: [String] = []
        let _ = projects.forEach { if !seen.contains($0) { seen.append($0) } }
        let refused = all.filter { ($0.result ?? "").contains("keeps to its project") }.count
        if seen.count > 1 || refused > 0 {
            HStack(alignment: .firstTextBaseline, spacing: 6) {
                Text("Projects visited:").font(.ui(size: 13)).foregroundStyle(Palette.faint)
                Text(seen.enumerated().map { i, p in Folder.name(p) + (i == 0 ? " (where it started)" : "") }.joined(separator: ", "))
                    .font(.ui(size: 13)).foregroundStyle(Palette.soft)
                if refused > 0 { Text("· \(refused == 1 ? "once" : "\(refused) times") kept to its own").font(.ui(size: 13)).foregroundStyle(Palette.amber) }
            }
        }
    }

    // MARK: What it did

    struct Loop { let command: String; let since: Date; let every: Int; let count: Int }

    /// A command run again and again at a steady pace: 6 or more times, at most two minutes apart. It counts the
    /// latest such run, so a pause of hours in between is not called one loop.
    static func loops(_ all: [AuditEntry]) -> [String: Loop] {
        var out: [String: Loop] = [:]
        for (c, list) in Dictionary(grouping: all.filter { $0.event == "access" && $0.command != nil }, by: { $0.command! }) where list.count >= 6 {
            let every = list.map(\.time).sorted()
            var start = every.count - 1
            while start > 0, every[start].timeIntervalSince(every[start - 1]) <= 300 { start -= 1 } // back from the last use, while no gap is over five minutes
            let times = Array(every[start...])
            guard times.count >= 6 else { continue }
            let gaps = zip(times.dropFirst(), times).map { $0.timeIntervalSince($1) }.sorted()
            let mid = gaps[gaps.count / 2]
            guard mid <= 120 else { continue }
            out[c] = Loop(command: c, since: times[0], every: max(1, Int(mid.rounded())), count: times.count)
        }
        return out
    }

    private func summary(_ all: [AuditEntry], uses: [AuditEntry], top: String?, loops: [String: Loop], newHosts: Set<String>, now: Date) -> String {
        guard let first = all.first, let last = all.last else { return "" }
        let folder = first.cwd.map { " in \(Folder.short($0))" } ?? ""
        let running = now.timeIntervalSince(last.time) < 600
        var s = (running ? "Running for \(Self.length(now.timeIntervalSince(first.time)))" : "Ran for \(Self.length(last.time.timeIntervalSince(first.time)))") + folder + "."
        if let k = top {
            let n = uses.filter { ($0.tokens ?? []).contains(k) }.count
            s += " It used \(k) \(Fmt.count(n, "time"))"
            if let l = loops.values.max(by: { $0.count < $1.count }) {
                s += ", \(l.count) of them one \(Self.short(l.command)) repeated every ~\(l.every) s since \(Self.clock(l.since))"
            }
            s += "."
        }
        let keys = Set(uses.flatMap { $0.tokens ?? [] })
        if keys.count > 1 { s += " \(keys.count) keys in all." }
        let places = Set(all.filter { Lanes.mark($0, newHosts) == .newPlace }.flatMap { ($0.hosts ?? []).filter(newHosts.contains) })
        if !places.isEmpty { s += " It sent a key to \(Fmt.count(places.count, "new place")) (\(places.sorted().prefix(2).joined(separator: ", ")))." }
        let stopped = all.filter { $0.event == "denied" }.count
        if stopped > 0 { s += " It was stopped \(stopped == 1 ? "once" : "\(stopped) times")." }
        if let w = window { s += " Its window is open for \(Self.length(w.timeIntervalSince(now))) more." }
        if isPaused(first) { s += " Its keys are paused." }
        return s
    }

    private func commands(_ all: [AuditEntry], loops: [String: Loop], newHosts: Set<String>) -> some View {
        let used = all.filter { Lanes.onLane($0) && $0.command != nil }
        let rows = Dictionary(grouping: used, by: { $0.command! }).map { (cmd: $0.key, list: $0.value) }
            .sorted { ($0.list.count, $1.cmd) > ($1.list.count, $0.cmd) }.prefix(8)
        return VStack(alignment: .leading, spacing: 0) {
            Text("Commands that used a key").font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).padding(.horizontal, 14).padding(.top, 12).padding(.bottom, 4)
            ForEach(Array(rows.enumerated()), id: \.offset) { i, r in
                let note: (String, Color) = r.list.contains { $0.event == "denied" } ? ("stopped", Palette.red)
                    : r.list.contains { Lanes.mark($0, newHosts) == .newPlace } ? ("new place", Palette.blue)
                    : loops[r.cmd].map { ("a loop since \(Self.clock($0.since))", Palette.amber) } ?? ("", Palette.faint)
                HStack(spacing: 12) {
                    Text("\(r.list.count)×").font(.ui(size: 13)).monospacedDigit().foregroundStyle(Palette.faint).frame(width: 44, alignment: .trailing)
                    Text(Self.short(r.cmd, max: 90)).font(.ui(size: 13, design: .monospaced)).foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.middle)
                    Spacer(minLength: 8)
                    Text(note.0).font(.ui(size: 11.5)).foregroundStyle(note.1)
                }
                .padding(.vertical, 8).padding(.horizontal, 12)
                .overlay(alignment: .top) { if i > 0 { Palette.separator.frame(height: 1) } }
            }
        }
        .padding(.vertical, 4)
        .background(Palette.card.fill(Palette.box))
        .overlay(Palette.card.strokeBorder(Palette.separator))
    }

    private func story(_ all: [AuditEntry], loops: [String: Loop], newHosts: Set<String>) -> some View {
        let lines = Self.story(all, loops: loops, newHosts: newHosts)
        return VStack(alignment: .leading, spacing: 10) {
            Text("What happened").font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink)
            ForEach(Array(lines.enumerated()), id: \.offset) { _, l in
                HStack(alignment: .firstTextBaseline, spacing: 12) {
                    Text(Self.clock(l.at)).font(.ui(size: 11.5)).monospacedDigit().foregroundStyle(Palette.faint).frame(width: 44, alignment: .leading)
                    HistoryMark(kind: l.kind).alignmentGuide(.firstTextBaseline) { $0[VerticalAlignment.center] + 4 }
                    Text(l.text).font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
                }
            }
        }
    }

    struct Line { let at: Date; let kind: HistoryPage.Kind; let text: String }

    /// The moments worth telling: its start, Touch ID windows, new places, loops starting, refusals.
    static func story(_ all: [AuditEntry], loops: [String: Loop], newHosts: Set<String>) -> [Line] {
        guard let first = all.first(where: { Lanes.onLane($0) }) ?? all.first else { return [] }
        var out: [Line] = []
        let keys = { (e: AuditEntry) in (e.tokens ?? []).joined(separator: ", ") }
        var start = "Started" + (first.cwd.map { " in \(Folder.short($0))" } ?? "") + "."
        if let c = first.command, !keys(first).isEmpty { start += " Its first command, \(short(c)), got \(keys(first))." }
        out.append(Line(at: first.time, kind: .use, text: start))
        for e in all where e.time > first.time || e.id != first.id {
            if e.via == "touch-id", e.event == "unlock" {
                out.append(Line(at: e.time, kind: .touch, text: "You allowed \(keys(e).isEmpty ? "its keys" : keys(e)) in the Touch ID pop-up."))
            } else if e.via == "touch-id", e.event == "denied" {
                out.append(Line(at: e.time, kind: .touch, text: "The Touch ID pop-up for \(keys(e)) was declined."))
            } else if e.gotKeyItself {
                out.append(Line(at: e.time, kind: .touch, text: "\(e.command.map { short($0) } ?? "A command") got \(keys(e)) itself, with your Touch ID."))
            } else if e.event == "denied" {
                out.append(Line(at: e.time, kind: .stopped, text: "\(e.command.map { short($0) } ?? "A command") was refused\(e.result.map { ": \(Outside.text($0, max: 140))" } ?? ".")"))
            } else if Lanes.mark(e, newHosts) == .newPlace {
                let to = (e.hosts ?? []).filter(newHosts.contains).joined(separator: ", ")
                out.append(Line(at: e.time, kind: .newPlace, text: "\(e.command.map { short($0) } ?? "A command") sent \(keys(e)) to \(to.isEmpty ? "a new place" : to), a new place."))
            }
        }
        for l in loops.values {
            out.append(Line(at: l.since, kind: .use, text: "The same \(short(l.command)) began every ~\(l.every) s (\(l.count) times)."))
        }
        let sorted = out.sorted { $0.at < $1.at }
        return sorted.count > 12 ? Array(sorted.prefix(1) + sorted.suffix(11)) : sorted
    }

    // MARK: Acting

    /// Whether its Touch ID window is open. Whether it is paused comes from `PauseState`, as everywhere else.
    private func load() async {
        struct Locks: Decodable { struct W: Decodable { var session: String?; var until: Date }; var open: [W]? }
        guard let s = store.activity.first(where: { Lanes.conversationID($0) == id })?.session else { window = nil; return }
        let l: Locks? = await CLI.run(["lock", "--list", "--json"], timeout: 10).json()
        window = l?.open?.filter { $0.session == s && $0.until > Date() }.map(\.until).max()
    }

    private func act(_ args: [String]) async {
        working = true
        defer { working = false }
        let r = await store.perform(args)
        error = r.ok ? nil : r.message
        await load()
    }

    // MARK: Words

    static func clock(_ d: Date) -> String { d.formatted(date: .omitted, time: .shortened) }
    static func length(_ t: TimeInterval) -> String {
        let m = max(1, Int((t / 60).rounded()))
        return m < 60 ? "\(m) min" : m % 60 == 0 ? "\(m / 60) h" : "\(m / 60) h \(m % 60) min"
    }
    static func short(_ c: String, max: Int = 44) -> String { Outside.shorten(Outside.text(c, max: 400), max) }
}
