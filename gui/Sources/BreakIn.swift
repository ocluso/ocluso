import SwiftUI

/// Mirrors `ocluso hacked --json`: every key, the most dangerous first.
struct HackedResponse: Codable {
    struct Key: Codable, Hashable, Identifiable {
        var id: String { name }
        var name: String
        var provider: String?
        var risk: String
        var rank: Int
        var page: String?
        var cancel: String? // what revoking it from here does; nil = only by hand
        var touch_id: Bool?
        var other_half: String? // an AWS key is two entries
        var cancelled_at: Date?
        var rejected: Bool? // it worked before, and its provider surely rejects it now
        var replaced_at: Date?
        var renewed_at: Date? // replaced at any time
        var added_at: Date?
        var stamp: String? // changes with the value
        var since: String { renewed_at.map { "Replaced \(Fmt.ago($0))" } ?? added_at.map { "Added \(Fmt.ago($0))" } ?? "" }
    }
    /// An AI tool on this computer: its logins can be taken like keys, and Ocluso doesn't hold them.
    struct AITool: Codable, Hashable, Identifiable {
        var id: String { tool }
        var tool: String
        var name: String
        var end: String   // where and how to end its logins, as a sentence
        var file: String? // its login lay in this file, in plain text
        /// The address the sentence starts with, if it starts with one: "claude.ai/settings/account, Log out…".
        var page: URL? {
            guard let m = end.range(of: #"^[a-z0-9-]+(\.[a-z0-9-]+)+(/[A-Za-z0-9._~/-]*)?"#, options: .regularExpression) else { return nil }
            return URL(string: "https://" + end[m])
        }
    }
    var keys: [Key]
    var ai_tools: [AITool]? // absent from an older ocluso
}

/// Mirrors `ocluso hacked --cancel --yes --json`.
struct CancelResponse: Codable {
    struct Item: Codable { var name: String; var status: String; var message: String }
    var results: [Item]
}

/// The worst day: which keys a thief could still use, and the button that ends it.
@MainActor final class BreakIn: ObservableObject {
    static let shared = BreakIn()
    static let ranges: [(id: String, name: String)] = [("24h", "Today"), ("7d", "7 days"), ("30d", "30 days")]
    /// "in the last 24 hours": why a key replaced before you came here already counts as done.
    static func words(_ since: String) -> String { ["24h": "in the last 24 hours", "7d": "in the last 7 days", "30d": "in the last 30 days"][since] ?? "since then" }

    enum State: Equatable {
        case live, locked, byHand, working, dead, replaced
        case doubt // replaced, but the break-in may have been later than that
        case trouble(String, works: Bool) // why it isn't dead, and whether it surely still works
    }

    @Published private(set) var keys: [HackedResponse.Key] = []
    @Published private(set) var aiTools: [HackedResponse.AITool] = []
    @Published private(set) var loaded = false
    @Published private(set) var problem = ""
    @Published var since = "24h" { didSet { if since != oldValue { asking = false; Task { await load() } } } }
    @Published var asking = false // the button was pressed once
    @Published private var working: Set<String> = []
    @Published private var trouble: [String: (why: String, works: Bool)] = [:]
    /// Pages that were opened, and keys without a check that the user says are gone.
    @Published private(set) var visited: Set<String> = []
    @Published private var said: Set<String> = []
    private var order: [String] = [] // rows don't jump when a key dies

    var busy: Bool { !working.isEmpty }

    func load() async {
        let wanted = since
        let r = await CLI.run(["hacked", "--json", "--since", wanted])
        guard wanted == since else { return }
        loaded = true
        guard let d = r.json(HackedResponse.self) else { problem = r.message; return }
        problem = ""
        aiTools = d.ai_tools ?? []
        // One row for an AWS key: the half that is the secret.
        let rows = d.keys.filter { k in !(k.other_half != nil && k.name.hasPrefix("AWS_ACCESS_KEY_ID")) }
        for k in rows { if let was = keys.first(where: { $0.name == k.name }), was.stamp != k.stamp { trouble[k.name] = nil; said.remove(k.name); visited.remove(k.name) } } // that was about the old one
        order += rows.map(\.name).filter { !order.contains($0) }
        keys = rows.sorted { (order.firstIndex(of: $0.name) ?? 0) < (order.firstIndex(of: $1.name) ?? 0) }
    }

    /// A new visit: the order and what went wrong last time are forgotten.
    func start() async {
        if !busy { order = []; trouble = [:]; asking = false }
        await load()
    }

    func state(_ k: HackedResponse.Key) -> State {
        if working.contains(k.name) { return .working }
        if k.cancelled_at != nil || said.contains(k.name) { return .dead }
        if let t = trouble[k.name] { return .trouble(t.why, works: t.works) }
        // A longer period must not make more keys look safe: only what was replaced in the last day counts as the answer to a break-in.
        if let d = k.replaced_at { return d > Date().addingTimeInterval(-86400) ? .replaced : .doubt }
        if k.rejected == true { return .dead }
        if k.cancel == nil { return .byHand }
        return k.touch_id == true ? .locked : .live
    }
    func token(_ k: HackedResponse.Key) -> Token? { TokenStore.shared.tokens.first { $0.name == k.name } }
    func all(_ s: State...) -> [HackedResponse.Key] { keys.filter { s.contains(state($0)) } }

    /// Each key on its own, so the board shows them die one by one.
    func revoke(_ list: [HackedResponse.Key]) async {
        asking = false
        working.formUnion(list.map(\.name))
        await withTaskGroup(of: Void.self) { g in
            for k in list { g.addTask { await self.revoke(k) } }
        }
        await load()
        await TokenStore.shared.refresh()
    }
    private func revoke(_ k: HackedResponse.Key) async {
        trouble[k.name] = nil
        // Only the very key on the screen: it may have been replaced in a terminal meanwhile.
        let r = await TokenStore.shared.perform(["hacked", "--cancel", k.name] + (k.other_half.map { [$0] } ?? []) + (k.stamp.map { ["--stamp", "\(k.name)=\($0)"] } ?? []) + ["--yes", "--json"])
        let mine = r.json(CancelResponse.self)?.results.first { $0.name == k.name }
        if let m = mine, m.status == "cancelled" || m.status == "invalid" {
            if let i = keys.firstIndex(where: { $0.name == k.name }) { keys[i].cancelled_at = Date() }
        } else {
            trouble[k.name] = (KeyWords.sentence(mine?.message ?? r.message), mine?.status == "refused")
        }
        working.remove(k.name)
    }

    func visit(_ k: HackedResponse.Key) {
        guard let p = k.page, let u = URL(string: p), u.scheme == "https" else { return }
        NSWorkspace.shared.open(u)
        visited.insert(k.name)
    }
    /// After the user revoked it by hand: ask the provider, or take their word.
    func gone(_ k: HackedResponse.Key) async {
        guard let t = token(k), KeyWords.hasCheck(t), !t.isElsewhere else { said.insert(k.name); return }
        working.insert(k.name)
        let (r, error) = await TokenStore.shared.runCheck(k.name)
        working.remove(k.name)
        let first = r?.results.first
        switch first?.result.status {
        case "invalid" where first?.dead == true: trouble[k.name] = nil; said.insert(k.name)
        case "valid": trouble[k.name] = ("\(ProviderStyle.info(k.provider).label) still accepts it", true)
        default: trouble[k.name] = (first?.result.message.map(KeyWords.sentence) ?? error, false)
        }
    }
}

struct BreakInPage: View {
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var board = BreakIn.shared
    @ObservedObject private var alerts = AlertWatch.shared
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        let live = board.all(.live), hand = board.keys.filter { [.byHand, .locked, .doubt].contains(board.state($0)) || isTrouble($0) }
        let dead = board.all(.dead, .replaced).count, open = board.keys.count - dead
        GeometryReader { g in
            let width = min(g.size.width, S(1120)) - 56
            Scroll {
                VStack(alignment: .leading, spacing: 18) {
                    HStack(alignment: .top, spacing: 16) {
                        VStack(alignment: .leading, spacing: 6) {
                            Text("Think someone got in?").font(.ui(size: 26, weight: .semibold)).foregroundStyle(Palette.ink).accessibilityAddTraits(.isHeader)
                            Text("Four steps, in this order. Ocluso keeps your place if you stop. The same as ocluso hacked in a terminal.")
                                .font(.ui(size: 13.5)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
                        }
                        Spacer(minLength: 10)
                        HStack(spacing: 8) {
                            Text("Since").font(.ui(size: 12)).foregroundStyle(Palette.faint)
                            Segments(options: BreakIn.ranges.map { ($0.id, $0.name) }, selection: $board.since).disabled(board.busy).help("When it may have happened. Keys replaced since then are only revoked one by one")
                        }
                    }
                    StopEverything()
                    if !board.keys.isEmpty {
                        StepTitle(n: 2, title: "Revoke and replace each key", note: "\(dead) of \(board.keys.count) done", text: "Most dangerous first. Revoke at the provider, then paste the new one; ocluso remembers what is left.")
                        GeometryReader { g in
                            let n = CGFloat(board.keys.count)
                            HStack(spacing: 0) {
                                Theme.good.frame(width: g.size.width * CGFloat(dead) / n)
                                Theme.bad.frame(width: g.size.width * CGFloat(board.keys.count - dead - hand.count) / n)
                                Theme.warn
                            }
                        }
                        .frame(height: 4).accessibilityHidden(true)
                    }
                    if !board.problem.isEmpty { InlineError(text: board.problem) }
                    if !board.keys.isEmpty {
                        // A checklist: what Ocluso revokes, what you revoke on the provider's page, what is done, then signing out.
                        let done = board.keys.filter { [.dead, .replaced].contains(board.state($0)) }
                        let yours = board.keys.filter { k in !done.contains(k) && (hand.contains(k) || board.state(k) == .doubt) }
                        let ocluso = board.keys.filter { k in !done.contains(k) && !yours.contains(k) }
                        group(nil, "Ocluso revokes these", ocluso, width) { if !live.isEmpty || board.busy { main(live, wide: width > S(620)) } }
                        group(nil, "You revoke these on the provider's page", yours, width) { EmptyView() }
                        group(nil, "Done: revoked, or replaced \(BreakIn.words(board.since))", done, width) { EmptyView() }
                        SignOutList(step: 3, tools: board.aiTools)
                    } else if board.loaded, board.problem.isEmpty {
                        StepTitle(n: 2, title: "Revoke and replace each key", note: nil, text: "There are no keys in Ocluso yet, so there is nothing to revoke here.")
                        SignOutList(step: 3, tools: board.aiTools)
                    }
                    BreakInLookBack(alerts: alerts.items, now: Date(), history: { Nav.shared.showHistory(range: "7d") }, alertsPage: { Nav.shared.go(.alerts) })
                    Text("Ocluso can't tell you a break-in happened or didn't; it shows what went through it.")
                        .font(.ui(size: 12)).foregroundStyle(Palette.faint).fixedSize(horizontal: false, vertical: true)
                }
                .page()
                .animation(reduceMotion ? nil : .easeOut(duration: 0.25), value: dead)
            }
        }
        .task { await board.start() }
    }

    @ViewBuilder private func group(_ step: Int?, _ title: String, _ keys: [HackedResponse.Key], _ width: CGFloat, @ViewBuilder top: () -> some View) -> some View {
        if !keys.isEmpty {
            VStack(alignment: .leading, spacing: 6) {
                Text(step.map { "\($0) · \(title)" } ?? title).font(.ui(size: 12, weight: .medium)).foregroundStyle(Theme.faint).accessibilityAddTraits(.isHeader)
                top()
                VStack(spacing: 0) {
                    ForEach(Array(keys.enumerated()), id: \.element.id) { i, k in
                        if i > 0 { Hairline() }
                        BreakInRow(key: k, state: board.state(k), wide: width > S(640))
                    }
                }
                .card()
            }
        }
    }

    private func keep(_ n: Int) -> some View {
        Button { board.asking = false } label: { Text(n == 1 ? "Keep it" : "Keep them").frame(minWidth: S(84)) }.buttonStyle(MainButton(strong: false))
    }

    private func isTrouble(_ k: HackedResponse.Key) -> Bool { if case .trouble = board.state(k) { return true }; return false }

    private func title(_ open: Int, _ dead: Int) -> String {
        if board.keys.isEmpty || dead == 0 { return "Think someone got in? Revoke the most dangerous first" }
        return open == 0 ? "No key is left to steal" : "\(open) of \(board.keys.count) keys may still work"
    }

    /// The one button, and the question it asks before it does anything.
    private func main(_ live: [HackedResponse.Key], wide: Bool) -> some View {
        let n = live.count
        let aws = live.contains { $0.provider == "aws" }
        let layout = wide ? AnyLayout(HStackLayout(spacing: 20)) : AnyLayout(VStackLayout(alignment: .leading, spacing: 14))
        return layout {
            HStack(spacing: 20) {
                Text("\(board.busy ? board.all(.working).count : n)").font(.ui(size: 40, weight: .semibold)).monospacedDigit().tracking(-1.2).foregroundStyle(Theme.ink).frame(minWidth: S(44), alignment: .leading)
                VStack(alignment: .leading, spacing: 2) {
                    Text(board.busy ? "Revoking" : (n == 1 ? "Ocluso can revoke this one right now" : "Ocluso can revoke these right now")).font(.ui(size: 15, weight: .semibold)).foregroundStyle(Theme.ink)
                    Text(board.busy ? "Each one is checked with its provider afterwards." : (board.asking ? (aws ? "This can't be undone, except at AWS." : "This can't be undone.") : "Everything that uses \(n == 1 ? "it" : "them") stops.")).font(.ui(size: 13)).foregroundStyle(board.asking ? Theme.bad : Theme.soft)
                }
                .fixedSize(horizontal: false, vertical: true)
            }
            if wide { Spacer(minLength: 8) }
            HStack(spacing: 8) {
                if board.busy { ProgressView().controlSize(.small).accessibilityLabel("Revoking") }
                else if board.asking {
                    // "Keep" is where the first button was, so a double click revokes nothing.
                    if !wide { keep(n) }
                    Button("Revoke \(n) now") { Task { await board.revoke(live) } }.buttonStyle(DangerButton())
                    if wide { keep(n) }
                } else {
                    Button("Revoke \(Fmt.count(n, "key"))") { board.asking = true }.buttonStyle(MainButton()).disabled(store.loadState == .cliMissing)
                }
            }
            .fixedSize()
        }
        .padding(.horizontal, 20).padding(.vertical, 16).frame(maxWidth: .infinity, alignment: .leading)
        .card(tint: Theme.bad.opacity(0.55))
    }
}

private struct BreakInRow: View {
    let key: HackedResponse.Key
    let state: BreakIn.State
    let wide: Bool
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var board = BreakIn.shared
    @State private var asking = false

    var body: some View {
        let layout = wide ? AnyLayout(HStackLayout(spacing: 14)) : AnyLayout(VStackLayout(alignment: .leading, spacing: 2))
        HStack(spacing: 12) {
            check
            KeyMark(token: board.token(key), name: key.name, size: 22)
            layout {
                Text(key.name).font(.ui(size: 12.5, weight: .medium, design: .monospaced)).foregroundStyle(Theme.ink).lineLimit(1).truncationMode(.middle).help(key.name).frame(width: wide ? S(230) : nil, alignment: .leading)
                Text(detail).font(.ui(size: 13)).foregroundStyle(Theme.soft).lineLimit(wide ? 2 : 3).fixedSize(horizontal: false, vertical: true).help(detail).frame(maxWidth: .infinity, alignment: .leading)
            }
            word.font(.ui(size: 12.5, weight: .medium)).lineLimit(1).frame(width: S(104), alignment: .leading)
            HStack(spacing: 0) { Spacer(minLength: 0); action }.frame(width: S(100)) // also when there is nothing to do
        }
        .padding(.leading, 12).padding(.trailing, 10).padding(.vertical, 8).frame(minHeight: S(44))
        .accessibilityElement(children: .contain)
        .confirmationDialog("Revoke the new \(key.name) too?", isPresented: $asking) {
            Button("Revoke", role: .destructive) { Task { await board.revoke([key]) } }
        } message: { Text("You stored it \(Fmt.ago(key.replaced_at)). Everything that uses it stops." + (key.provider == "aws" ? "" : " This can't be undone.")) }
    }

    /// Ticked once it can't be used any more.
    @ViewBuilder private var check: some View {
        let done = state == .dead || state == .replaced
        ZStack {
            RoundedRectangle(cornerRadius: 4).strokeBorder(done ? Theme.good : Theme.line, lineWidth: 1.2).frame(width: 15, height: 15)
            if done { Image(systemName: "checkmark").font(.ui(size: 9, weight: .bold)).foregroundStyle(Theme.good) }
            if state == .working { ProgressView().controlSize(.mini) }
        }
        .accessibilityLabel(done ? "Done" : "Not done yet")
    }

    private var detail: String {
        if case .trouble(let t, _) = state { return t }
        if state == .doubt { return "Replaced \(Fmt.ago(key.replaced_at)). If someone was in after that, they may have the new one." }
        return KeyWords.sentence(key.risk) + (key.since.isEmpty ? "" : ". \(key.since)")
    }

    @ViewBuilder private var word: some View {
        switch state {
        case .live: Text(board.token(key)?.last_check?.status == "valid" ? "Still works" : "May still work").foregroundStyle(Theme.bad)
        case .locked: Text("Touch ID").foregroundStyle(Theme.soft).help("It asks every time, so it was the hardest to steal")
        case .byHand: Text("Not yet").foregroundStyle(Theme.warn).help("Only you can revoke it, where you made it")
        case .working: Text("Revoking…").foregroundStyle(Theme.soft)
        case .dead: Label("Dead", systemImage: "checkmark").foregroundStyle(Theme.good)
        case .replaced: Label("Replaced", systemImage: "checkmark").foregroundStyle(Theme.good).help("A new key was stored \(Fmt.ago(key.replaced_at))")
        case .doubt: Text("Maybe safe").foregroundStyle(Theme.warn)
        case .trouble(_, let works): Text(works ? "Still works" : "Not sure").foregroundStyle(works ? Theme.bad : Theme.warn)
        }
    }

    @ViewBuilder private var action: some View {
        switch state {
        case .locked: Button("Revoke") { Task { await board.revoke([key]) } }.buttonStyle(PillButton()).help("Asks for Touch ID, then revokes this one. This can't be undone").disabled(board.busy)
        case .replaced where key.cancel != nil: Button("Revoke") { asking = true }.buttonStyle(LinkButton(quiet: true)).disabled(board.busy)
        case .doubt where key.cancel != nil: Button("Revoke…") { asking = true }.buttonStyle(PillButton()).disabled(board.busy)
        case .doubt:
            if key.page != nil { Button { board.visit(key) } label: { Label("Open page", systemImage: "arrow.up.right").labelStyle(TrailingIcon()) }.buttonStyle(PillButton()).help(key.page ?? "") }
        case .byHand, .trouble:
            if board.visited.contains(key.name) || key.page == nil {
                Button("It's gone") { Task { await board.gone(key) } }.buttonStyle(PillButton()).help("Checks with the provider where that is possible").disabled(board.busy)
            } else {
                Button { board.visit(key) } label: { Label("Open page", systemImage: "arrow.up.right").labelStyle(TrailingIcon()) }.buttonStyle(PillButton()).help(key.page ?? "")
            }
        case .dead: if let t = board.token(key), t.canReplace { Button("Replace") { store.sheet = .rotate(t) }.buttonStyle(LinkButton()) }
        default: EmptyView()
        }
    }
}

private struct TrailingIcon: LabelStyle {
    func makeBody(configuration c: Configuration) -> some View { HStack(spacing: 4) { c.title; c.icon.font(.ui(size: 9, weight: .bold)) } }
}

/// For the second press only: what it does can't be taken back.
struct DangerButton: ButtonStyle {
    func makeBody(configuration c: Configuration) -> some View {
        c.label.font(.ui(size: 12.5, weight: .semibold)).lineLimit(1).fixedSize().padding(.horizontal, S(11)).frame(minHeight: S(28))
            .foregroundStyle(Theme.bg).background(Theme.bad, in: Theme.shape).opacity(c.isPressed ? 0.75 : 1).contentShape(Rectangle()).contentShape(.focusEffect, Theme.shape)
    }
}

/// A choice between a few short words.
struct Segments: View {
    let options: [(id: String, name: String)]
    @Binding var selection: String
    @Environment(\.isEnabled) private var enabled
    var body: some View {
        HStack(spacing: 0) {
            ForEach(Array(options.enumerated()), id: \.element.id) { i, o in
                let on = o.id == selection
                if i > 0 { Rectangle().fill(Theme.edge).frame(width: 1) }
                Button { selection = o.id } label: {
                    Text(o.name).font(.ui(size: 12.5, weight: .medium)).lineLimit(1).fixedSize().padding(.horizontal, S(11)).frame(minHeight: S(26))
                        .foregroundStyle(on ? Theme.bg : Theme.soft).background(on ? Theme.ink : .clear).contentShape(Rectangle())
                }
                .buttonStyle(.plain).accessibilityAddTraits(on ? .isSelected : [])
            }
        }
        .fixedSize().clipShape(Theme.shape).overlay(Theme.shape.strokeBorder(Theme.edge).allowsHitTesting(false)).opacity(enabled ? 1 : 0.5)
    }
}

/// The last step: sessions Ocluso doesn't hold. Ticks are for you to keep track; they aren't saved.
private struct SignOutList: View {
    let step: Int
    var tools: [HackedResponse.AITool] = []
    @State private var done: Set<String> = []
    private static let places: [(String, String?)] = [("GitHub", "https://github.com/settings/sessions"), ("Google", "https://myaccount.google.com/device-activity"), ("Your cloud consoles (AWS, Google Cloud, Azure)", nil)]
    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            StepTitle(n: step, title: "End signed-in sessions", note: nil, text: "Ocluso doesn't hold these logins. End them on each account page:")
            if !tools.isEmpty {
                Text("AI tools on this Mac. Their logins can be taken like keys.").font(.ui(size: 12, weight: .medium)).foregroundStyle(Theme.faint).padding(.top, 4)
                VStack(spacing: 0) {
                    ForEach(Array(tools.enumerated()), id: \.element.id) { i, t in
                        if i > 0 { Hairline() }
                        let id = "ai-" + t.tool
                        HStack(alignment: .top, spacing: 12) {
                            VStack(alignment: .leading, spacing: 4) {
                                Toggle(Outside.text(t.name, max: 60), isOn: Binding(get: { done.contains(id) }, set: { if $0 { done.insert(id) } else { done.remove(id) } }))
                                    .toggleStyle(.checkbox).font(.ui(size: 13)).foregroundStyle(done.contains(id) ? Theme.soft : Theme.ink)
                                // An address keeps its small letter.
                                Text(t.page == nil ? KeyWords.sentence(Outside.text(t.end, max: 400)) : Outside.text(t.end, max: 400)).font(.ui(size: 12)).foregroundStyle(Theme.soft).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
                                if let f = t.file, !f.isEmpty {
                                    Text("Its login was in plain text in \(Outside.name(f, max: 120)), the easiest to take.").font(.ui(size: 12)).foregroundStyle(Theme.warn).fixedSize(horizontal: false, vertical: true)
                                }
                            }
                            Spacer(minLength: 8)
                            if let u = t.page {
                                Button { NSWorkspace.shared.open(u) } label: { Label("Open", systemImage: "arrow.up.right").labelStyle(TrailingIcon()) }.buttonStyle(PillButton()).help(u.absoluteString)
                            }
                        }
                        .padding(.horizontal, 12).padding(.vertical, 9)
                        .accessibilityElement(children: .contain)
                    }
                }
                .card()
                Text("Accounts").font(.ui(size: 12, weight: .medium)).foregroundStyle(Theme.faint).padding(.top, 6)
            }
            VStack(spacing: 0) {
                ForEach(Array(Self.places.enumerated()), id: \.offset) { i, p in
                    if i > 0 { Hairline() }
                    HStack(spacing: 12) {
                        Toggle(p.0, isOn: Binding(get: { done.contains(p.0) }, set: { if $0 { done.insert(p.0) } else { done.remove(p.0) } }))
                            .toggleStyle(.checkbox).font(.ui(size: 13)).foregroundStyle(done.contains(p.0) ? Theme.soft : Theme.ink)
                        Spacer(minLength: 8)
                        if let u = p.1 {
                            Button { NSWorkspace.shared.open(URL(string: u)!) } label: { Label("Open", systemImage: "arrow.up.right").labelStyle(TrailingIcon()) }.buttonStyle(PillButton()).help(u)
                        }
                    }
                    .padding(.horizontal, 12).frame(minHeight: S(40))
                }
            }
            .card()
        }
    }
}

/// Step 4: what the alerts of the last 7 days say used your keys, and History at the same 7 days.
struct BreakInLookBack: View {
    let alerts: [AlertsResponse.Item]
    let now: Date
    let history: () -> Void
    let alertsPage: () -> Void

    /// "3 new programs", "2 new places", "1 use over SSH": the worst first. Empty: nothing of the kind.
    static func parts(_ all: [AlertsResponse.Item], now: Date) -> [String] {
        let week = all.filter { $0.last >= now.addingTimeInterval(-7 * 86400) }
        func of(_ k: String) -> [AlertsResponse.Item] { week.filter { $0.kind == k } }
        let decoys = of("decoy").filter { $0.decoy?.test != true }.count
        let tamper = week.filter(\.isTamper).count
        let programs = Set(of("new").map { $0.from ?? $0.who ?? $0.id }).count
        let places = Set(of("host").map { $0.host ?? $0.id }).count
        let ssh = of("remote").reduce(0) { $0 + $1.count }
        let refused = of("refused").reduce(0) { $0 + $1.count }
        return [
            decoys > 0 ? (decoys == 1 ? "a decoy key was used" : "\(decoys) decoy keys were used") : "",
            tamper > 0 ? (tamper == 1 ? "1 attempt" : "\(tamper) attempts") + " to get round ocluso" : "",
            programs > 0 ? Fmt.count(programs, "new program") : "",
            places > 0 ? Fmt.count(places, "new place") : "",
            ssh > 0 ? Fmt.count(ssh, "use") + " over SSH" : "",
            refused > 0 ? "\(refused) refused" : "",
        ].filter { !$0.isEmpty }
    }

    var body: some View {
        let parts = Self.parts(alerts, now: now)
        VStack(alignment: .leading, spacing: 10) {
            StepTitle(n: 4, title: "See what used your keys", note: nil,
                      text: parts.isEmpty ? "The last 7 days: no new program, place or SSH use." : "The last 7 days: " + parts.joined(separator: ", ") + ".")
            HStack(spacing: 12) {
                Button("Open History, Last 7 Days", action: history).buttonStyle(MainButton(strong: false))
                if !parts.isEmpty { Button("Open Alerts", action: alertsPage).buttonStyle(LinkButton()) }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

/// A numbered step of the break-in page.
private struct StepTitle: View {
    let n: Int
    let title: String
    let note: String?
    let text: String
    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text("\(n) · \(title)").font(.ui(size: 15, weight: .semibold)).foregroundStyle(Palette.ink).accessibilityAddTraits(.isHeader)
                if let note { Text(note).font(.ui(size: 12.5)).foregroundStyle(Palette.faint) }
            }
            Text(text).font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// Step 1: close every open Touch ID window and pause all AI agents, at once.
private struct StopEverything: View {
    @EnvironmentObject var store: TokenStore
    @State private var since: Date? // all agents paused since then
    @State private var working = false
    @State private var error: String?
    var body: some View {
        HStack(alignment: .center, spacing: 16) {
            StepTitle(n: 1, title: "Stop everything now", note: nil,
                      text: "Closes every open Touch ID window and pauses all AI agents: they get no key until you resume them. Your terminals keep working.")
            Spacer(minLength: 10)
            if let since {
                Text("Stopped at \(since.formatted(date: .omitted, time: .shortened)) · agents get no key").font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.red)
            } else {
                Button { Task { await stop() } } label: { Text("Stop everything").font(.ui(size: 13, weight: .semibold)).foregroundStyle(.white).padding(.horizontal, 14).frame(height: 30).background(Palette.red, in: RoundedRectangle(cornerRadius: 7)) }
                    .buttonStyle(.plain).disabled(working)
            }
        }
        .padding(16)
        .background(Palette.card.fill(Palette.box))
        .overlay(Palette.card.strokeBorder(since == nil ? Palette.red.opacity(0.45) : Palette.separator))
        .overlay(alignment: .bottomLeading) { if let e = error { InlineError(text: e).padding(8) } }
        .task { await load() }
    }
    private func load() async {
        struct Paused: Decodable { var agents: Date? }
        let p: Paused? = await CLI.run(["pause", "--list", "--json"], timeout: 10).json()
        since = p?.agents
    }
    private func stop() async {
        working = true
        defer { working = false }
        let a = await store.perform(["lock"])
        let b = await store.perform(["pause", "--agents"])
        error = !a.ok ? a.message : !b.ok ? b.message : nil
        await load()
    }
}
