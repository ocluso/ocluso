import SwiftUI

/// One AI agent conversation (or one terminal's work in a folder), as the canvas's Conversation board
/// draws it: what it is, its lane into the key it used most and where that key went, one sentence on
/// what it did, the commands that used a key, and what happened, in order. Pause and close act on it.
struct ConversationPage: View {
    let id: String // Lanes.conversationID
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @ObservedObject private var watch = AlertWatch.shared
    @ObservedObject private var names = SessionNames.shared
    @AppStorage(ViewMode.key) private var mode = ViewMode.standard
    @State private var paused = false
    @State private var window: Date? // its window is open until then
    @State private var working = false
    @State private var error: String?

    var body: some View {
        TimelineView(.periodic(from: .now, by: 60)) { t in page(now: t.date) }
            .task(id: id) { await load() }
    }

    @ViewBuilder private func page(now: Date) -> some View {
        let all = store.activity.filter { Lanes.conversationID($0) == id }.sorted { $0.time < $1.time }
        if let first = all.first, let last = all.last {
            let span: LaneSpan = now.timeIntervalSince(first.time) <= 3600 ? .hour : .day
            let newHosts = HomeMap.newHosts(watch.items)
            let lane = Lanes.conversations(all, span: span, now: now, newHosts: newHosts).first
            let uses = all.filter { $0.event == "access" }
            let topKey = Dictionary(grouping: uses.flatMap { $0.tokens ?? [] }, by: { $0 }).max { $0.value.count < $1.value.count }?.key
            let loops = Self.loops(all)
            Scroll {
                VStack(alignment: .leading, spacing: 16) {
                    top(first: first, last: last, now: now)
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
                    if mode == .simple {
                        Text(summary(all, uses: uses, top: topKey, loops: loops, newHosts: newHosts, now: now))
                            .font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true).frame(maxWidth: 760, alignment: .leading)
                    }
                    commands(all, loops: loops, newHosts: newHosts)
                    story(all, loops: loops, newHosts: newHosts)
                    if first.actor != "human" {
                        PageHint("conversation", "Pause this conversation and it gets no key until you resume it. Your terminals keep working.")
                    }
                }
                .padding(.horizontal, 28).padding(.vertical, 20)
                .frame(maxWidth: S(1120), alignment: .leading).frame(maxWidth: .infinity)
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

    private func top(first: AuditEntry, last: AuditEntry, now: Date) -> some View {
        let recent = now.timeIntervalSince(last.time) < 600
        let state = paused ? ("paused", Palette.red) : recent ? ("running", Palette.green) : ("quiet since \(Self.clock(last.time))", Palette.faint)
        return HStack(alignment: .top, spacing: 16) {
            VStack(alignment: .leading, spacing: 8) {
                (Text(title(first)).foregroundColor(Palette.ink) + Text(" · " + state.0).foregroundColor(state.1))
                    .font(.ui(size: 24, weight: .semibold)).lineLimit(2).accessibilityAddTraits(.isHeader)
                HStack(spacing: 6) {
                    FactChip(text: "Started \(Self.clock(first.time)) · \(Self.length((recent ? now : last.time).timeIntervalSince(first.time)))") // as the sentence below counts it
                    if let c = first.cwd { FactChip(text: Folder.short(c)) }
                    if let s = first.session { FactChip(text: "session \(s.prefix(8))…") }
                    if let w = window { FactChip(text: "window open · \(Self.length(w.timeIntervalSince(now))) left", tone: .warn) }
                }
                if let e = error { InlineError(text: e) }
            }
            Spacer(minLength: 10)
            HStack(spacing: 8) {
                if working { ProgressView().controlSize(.small) }
                Button("History") { nav.showHistory(search: first.session ?? title(first)) }.buttonStyle(MainButton(strong: false))
                if let s = first.session, first.isAgent {
                    if window != nil {
                        Button("Close window") { Task { await act(["lock", "--session", s]) } }.buttonStyle(MainButton(strong: false)).disabled(working)
                            .help("Its keys ask for Touch ID again")
                    }
                    Button { Task { await act([paused ? "resume" : "pause", "--session", s]) } } label: {
                        Text(paused ? "Resume" : "Pause").foregroundStyle(paused ? Palette.ink : Palette.red)
                    }
                        .buttonStyle(MainButton(strong: false)).disabled(working)
                        .help(paused ? "It gets keys again" : "It gets no key until you resume it. Terminals keep working")
                }
            }
        }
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

    /// A command run again and again at a steady pace: 6 or more times, at most two minutes apart.
    static func loops(_ all: [AuditEntry]) -> [String: Loop] {
        var out: [String: Loop] = [:]
        for (c, list) in Dictionary(grouping: all.filter { $0.event == "access" && $0.command != nil }, by: { $0.command! }) where list.count >= 6 {
            let times = list.map(\.time).sorted()
            let gaps = zip(times.dropFirst(), times).map { $0.timeIntervalSince($1) }.sorted()
            let mid = gaps[gaps.count / 2]
            guard mid <= 120 else { continue }
            out[c] = Loop(command: c, since: times[0], every: max(1, Int(mid.rounded())), count: list.count)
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
        if paused { s += " Its keys are paused." }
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

    private func load() async {
        struct Paused: Decodable { struct S: Decodable { var session: String }; var sessions: [S]? }
        struct Locks: Decodable { struct W: Decodable { var session: String?; var until: Date }; var open: [W]? }
        guard let s = store.activity.first(where: { Lanes.conversationID($0) == id })?.session else { paused = false; window = nil; return }
        let p: Paused? = await CLI.run(["pause", "--list", "--json"], timeout: 10).json()
        paused = p?.sessions?.contains { $0.session == s } ?? false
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
