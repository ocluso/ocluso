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
        var used: Int? // how often Ocluso gave it to a command since then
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
    @Published private var checked: Set<String> = [] // of those, the ones the provider itself rejects now
    private var order: [String] = [] // rows don't jump when a key dies
    /// For pictures: a made-up list in place of the CLI's, and whether the one question is open.
    nonisolated(unsafe) static var preview: (list: HackedResponse, asking: Bool)?

    var busy: Bool { !working.isEmpty }

    /// For pictures: the list never arrives, so the page stays as it is while it loads.
    nonisolated(unsafe) static var previewLoading = false

    func load() async {
        if Self.previewLoading { return }
        if let p = Self.preview { loaded = true; take(p.list); asking = p.asking; return }
        let wanted = since
        let r = await CLI.run(["hacked", "--json", "--since", wanted])
        guard wanted == since else { return }
        loaded = true
        guard let d = r.json(HackedResponse.self) else { problem = r.message; return }
        take(d)
    }

    private func take(_ d: HackedResponse) {
        problem = ""
        aiTools = d.ai_tools ?? []
        // One row for an AWS key: the half that is the secret.
        let rows = d.keys.filter { k in !(k.other_half != nil && k.name.hasPrefix("AWS_ACCESS_KEY_ID")) }
        for k in rows { if let was = keys.first(where: { $0.name == k.name }), was.stamp != k.stamp { trouble[k.name] = nil; said.remove(k.name); checked.remove(k.name); visited.remove(k.name) } } // that was about the old one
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
    /// Why a key counts as done, as a sentence: a new one is stored, it was revoked, its provider rejects it, or you said so.
    func why(_ k: HackedResponse.Key) -> String {
        if state(k) == .replaced { return "A new key was stored \(Fmt.ago(k.replaced_at))." }
        if let d = k.cancelled_at { return "Revoked \(Fmt.ago(d))." }
        if checked.contains(k.name) || (k.rejected == true && !said.contains(k.name)) {
            let who = ProviderStyle.info(k.provider).label
            return "\(who == "Key" ? "Its provider" : who) rejects it now."
        }
        return "You said it is gone."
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
        case "invalid" where first?.dead == true: trouble[k.name] = nil; said.insert(k.name); checked.insert(k.name)
        case "valid": trouble[k.name] = ("\(ProviderStyle.info(k.provider).label) still accepts it", true)
        default: trouble[k.name] = (first?.result.message.map(KeyWords.sentence) ?? error, false)
        }
    }
}

/// The break-in page, words first: where you stand, the one thing to do first, the keys Ocluso revokes, the keys
/// you revoke yourself, what is done and why, then the sign-ins Ocluso doesn't hold and the way to History.
struct BreakInPage: View {
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var board = BreakIn.shared
    @ObservedObject private var nav = Nav.shared
    @ObservedObject private var alerts = AlertWatch.shared
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    /// The row of the last box that is open in place.
    @State private var open: String? = BreakInPage.previewOpen
    /// Ticks in the list of sign-ins. They are for you to keep track; they aren't saved.
    @State private var signedOut: Set<String> = []
    /// For pictures.
    nonisolated(unsafe) static var previewOpen: String?

    var body: some View {
        let done = board.keys.filter { [.dead, .replaced].contains(board.state($0)) }
        let yours = board.keys.filter { k in !done.contains(k) && ([.byHand, .locked, .doubt].contains(board.state(k)) || isTrouble(k)) }
        let ocluso = board.keys.filter { k in !done.contains(k) && !yours.contains(k) }
        let live = board.all(.live), wide = nav.width >= 900
        Scroll {
            VStack(alignment: .leading, spacing: 16) {
                top(left: board.keys.count - done.count, done: done.count, wide: wide)
                StopEverything(wide: wide)
                if !board.problem.isEmpty { InlineError(text: board.problem) }
                if !board.loaded {
                    // The list takes a while with many keys: the box the keys land in is there from the start.
                    HStack(spacing: 10) {
                        ProgressView().controlSize(.small)
                        Text("Reading your keys and what used them. With many keys this can take 20 seconds.")
                            .font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(.horizontal, 16).frame(maxWidth: .infinity, minHeight: S(96), alignment: .leading)
                    .background(Palette.box, in: HomeTiles.shape)
                    .overlay(HomeTiles.shape.strokeBorder(Palette.separator))
                    .accessibilityElement(children: .combine)
                }
                if !ocluso.isEmpty {
                    VStack(spacing: 0) {
                        if !live.isEmpty || board.busy { main(live, wide: wide); Hairline() }
                        rows(ocluso, wide: wide)
                    }
                    .background(Palette.box, in: HomeTiles.shape)
                    .overlay(HomeTiles.shape.strokeBorder(Palette.separator))
                }
                if !yours.isEmpty {
                    VStack(spacing: 0) {
                        said("One at a time. Where Ocluso can\u{2019}t revoke a key, its button opens the page where it was made: revoke it there, make a new one, then say here that it is gone.")
                        Hairline()
                        rows(yours, wide: wide)
                    }
                    .background(Palette.box, in: HomeTiles.shape)
                    .overlay(HomeTiles.shape.strokeBorder(Palette.separator))
                }
                if !done.isEmpty {
                    VStack(spacing: 0) {
                        said("Done: revoked, or a new key was stored \(BreakIn.words("24h")).")
                        rows(done, wide: wide)
                    }
                    .overlay(HomeTiles.shape.strokeBorder(Palette.separator))
                }
                then(wide: wide)
                Text("Ocluso can\u{2019}t tell you a break-in happened or didn\u{2019}t; it shows what went through it. The same list in a terminal: ocluso hacked.")
                    .font(.ui(size: 11.5)).foregroundStyle(Palette.faint).fixedSize(horizontal: false, vertical: true)
                if !board.keys.isEmpty {
                    PageHint("breakin", "Not sure when it happened? Set Since to 7 or 30 days. A key you replaced in that time, but not in the last day, is then set apart and revoked only one by one.")
                }
            }
            .page()
            .animation(reduceMotion ? nil : .easeOut(duration: 0.25), value: done.count)
        }
        .task { await board.start() }
    }

    private func isTrouble(_ k: HackedResponse.Key) -> Bool { if case .trouble = board.state(k) { return true }; return false }

    // MARK: Where you stand

    /// "4 keys to replace. 2 done.", one sentence of what to do, and when it may have happened.
    private func top(left: Int, done: Int, wide: Bool) -> some View {
        let words = VStack(alignment: .leading, spacing: 6) {
            Self.headline(loaded: board.loaded, keys: board.keys.count, left: left, done: done)
                .font(.ui(size: 24, weight: .bold)).tracking(-0.2).fixedSize(horizontal: false, vertical: true).accessibilityAddTraits(.isHeader)
            Text(board.loaded && board.keys.isEmpty && board.problem.isEmpty
                 ? "There are no keys in Ocluso yet, so there is nothing to revoke here. Stop the agents, then end the sign-ins below."
                 : board.loaded && left == 0 && !board.keys.isEmpty ? "Each key is revoked or has a new one stored. End the sign-ins below, then see what used your keys."
                 : "Stop the agents, then revoke and replace each key, the most dangerous first. Ocluso keeps your place if you stop.")
                .font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
        }
        let since = HStack(spacing: 8) {
            Text("Since").font(.ui(size: 11.5)).foregroundStyle(Palette.faint)
            Segments(options: BreakIn.ranges.map { ($0.id, $0.name) }, selection: $board.since).disabled(board.busy).help("When it may have happened. Keys replaced since then are only revoked one by one")
        }
        return Group {
            if wide { HStack(alignment: .top, spacing: 16) { words; Spacer(minLength: 10); since } } else { VStack(alignment: .leading, spacing: 10) { words; since } }
        }
    }

    /// What is left in amber, because it needs you; what is done after it.
    static func headline(loaded: Bool, keys: Int, left: Int, done: Int) -> Text {
        if !loaded { return Text("Think someone got in?").foregroundColor(Palette.ink) }
        if keys == 0 { return Text("No keys in Ocluso to replace.").foregroundColor(Palette.ink) }
        if left == 0 { return Text("Nothing left to replace. \(done) done.").foregroundColor(Palette.ink) }
        let todo = Text(left == 1 ? "1 key to replace." : "\(left) keys to replace.").foregroundColor(Palette.amber)
        return done == 0 ? todo : todo + Text(" \(done) done.").foregroundColor(Palette.ink)
    }

    // MARK: The keys

    /// The sentence a box starts with.
    private func said(_ text: String) -> some View {
        Text(text).font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 16).padding(.vertical, 12)
    }

    private func rows(_ keys: [HackedResponse.Key], wide: Bool) -> some View {
        ForEach(Array(keys.enumerated()), id: \.element.id) { i, k in
            if i > 0 { Hairline() }
            BreakInRow(key: k, state: board.state(k), wide: wide)
        }
    }

    private func keep(_ n: Int) -> some View {
        Button(n == 1 ? "Keep it" : "Keep them") { board.asking = false }.buttonStyle(HomeButton())
    }

    /// The one button, and the question it asks before it does anything.
    private func main(_ live: [HackedResponse.Key], wide: Bool) -> some View {
        let n = live.count
        let aws = live.contains { $0.provider == "aws" }
        let layout = wide ? AnyLayout(HStackLayout(spacing: 12)) : AnyLayout(VStackLayout(alignment: .leading, spacing: 10))
        let lead = Text(board.busy ? "Revoking \(Fmt.count(board.all(.working).count, "key")). " : n == 1 ? "Ocluso can revoke this one right now. " : "Ocluso can revoke these right now. ").fontWeight(.semibold).foregroundColor(Palette.ink)
        let rest = Text(board.busy ? "Each one is checked with its provider afterwards." : board.asking ? (aws ? "This can\u{2019}t be undone, except at AWS." : "This can\u{2019}t be undone.") : "Everything that uses \(n == 1 ? "it" : "them") stops.")
            .foregroundColor(board.asking && !board.busy ? Palette.red : Palette.soft)
        return layout {
            (lead + rest).font(.ui(size: 13)).fixedSize(horizontal: false, vertical: true).frame(maxWidth: .infinity, alignment: .leading)
            HStack(spacing: 8) {
                if board.busy { ProgressView().controlSize(.small).accessibilityLabel("Revoking") }
                else if board.asking {
                    // "Keep" is where the first button was, so a double click revokes nothing.
                    if !wide { keep(n) }
                    Button("Revoke \(n) now") { Task { await board.revoke(live) } }.buttonStyle(DangerButton())
                    if wide { keep(n) }
                } else {
                    Button("Revoke \(Fmt.count(n, "key"))") { board.asking = true }.buttonStyle(HomeButton(strong: true)).disabled(store.loadState == .cliMissing)
                }
            }
            .fixedSize()
        }
        .padding(.horizontal, 16).padding(.vertical, 12).frame(maxWidth: .infinity, alignment: .leading)
    }

    // MARK: Then

    /// What is left once the keys are done: the sign-ins Ocluso doesn't hold, and what used the keys.
    private func then(wide: Bool) -> some View {
        let places = board.aiTools.map { Outside.text($0.name, max: 40) } + SignOutList.places.map(\.short)
        let plain = board.aiTools.filter { !($0.file ?? "").isEmpty }.map { Outside.text($0.name, max: 40) }
        return VStack(spacing: 0) {
            line("sessions", "End signed-in sessions", "Ocluso doesn\u{2019}t hold these: \(places.formatted(.list(type: .and)))." + (signedOut.isEmpty ? "" : " \(signedOut.count) of \(places.count) ticked."),
                 warn: plain.isEmpty ? "" : "\(plain.formatted(.list(type: .and)))\u{2019}s login was in plain text, the easiest to take.", button: "Show", wide: wide) {
                SignOutList(tools: board.aiTools, done: $signedOut)
            }
            Hairline()
            // What the last 7 days' alerts held, the worst first, and History at the same 7 days.
            let seen = BreakInLookBack.parts(alerts.items, now: Date())
            line("history", "See what used your keys", seen.isEmpty ? "The last 7 days: no new program, place or SSH use." : "The last 7 days:",
                 warn: seen.isEmpty ? "" : seen.joined(separator: ", ") + ".", button: "Open History", wide: wide, act: { Nav.shared.showHistory(range: "7d") }) { EmptyView() }
            if !seen.isEmpty {
                Hairline()
                line("alerts", "Answer them", "Each of these is an alert you can open and answer.", button: "Open Alerts", wide: wide, act: { Nav.shared.go(.alerts) }) { EmptyView() }
            }
        }
        .background(Palette.box, in: HomeTiles.shape)
        .overlay(HomeTiles.shape.strokeBorder(Palette.separator))
    }

    private func line<Inside: View>(_ id: String, _ title: String, _ says: String, warn: String = "", button: String, wide: Bool, act: (@MainActor () -> Void)? = nil, @ViewBuilder inside: () -> Inside) -> some View {
        let isOpen = open == id
        return VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: wide ? .center : .top, spacing: 12) {
                let name = Text(title).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink)
                let words = (Text(says).foregroundColor(Palette.soft) + Text(warn.isEmpty ? "" : " " + warn).foregroundColor(Palette.amber)).font(.ui(size: 13)).fixedSize(horizontal: false, vertical: true)
                if wide { name.frame(width: S(210), alignment: .leading); words.frame(maxWidth: .infinity, alignment: .leading) }
                else { VStack(alignment: .leading, spacing: 2) { name; words }.frame(maxWidth: .infinity, alignment: .leading) }
                Button(isOpen ? "Close" : button) { if let act { act() } else { withMotion { open = isOpen ? nil : id } } }
                    .buttonStyle(HomeButton()).accessibilityLabel("\(isOpen ? "Close" : button), \(title)")
            }
            .padding(.horizontal, 16).padding(.vertical, 8).frame(minHeight: S(48))
            if isOpen { inside().padding(.horizontal, 16).padding(.bottom, 16).transition(.opacity) }
        }
        .accessibilityElement(children: .contain)
    }
}

/// One key: its mark and name, one sentence about where it stands, and the one thing to do about it.
private struct BreakInRow: View {
    let key: HackedResponse.Key
    let state: BreakIn.State
    let wide: Bool
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var board = BreakIn.shared
    @State private var asking = false

    private var done: Bool { state == .dead || state == .replaced }

    var body: some View {
        HStack(alignment: wide ? .center : .top, spacing: 12) {
            mark
            let name = Text(key.name).font(.mono(size: 13, weight: .semibold)).foregroundStyle(done ? Palette.soft : Palette.ink).lineLimit(1).truncationMode(.middle).help(key.name)
            let words = says.font(.ui(size: 13)).lineLimit(3).fixedSize(horizontal: false, vertical: true).help(key.since)
            if wide { name.frame(width: S(210) - 34, alignment: .leading); words.frame(maxWidth: .infinity, alignment: .leading) } // the sentences line up with the rows that have no mark
            else { VStack(alignment: .leading, spacing: 2) { name; words }.frame(maxWidth: .infinity, alignment: .leading) }
            action
        }
        .padding(.horizontal, 16).padding(.vertical, 8).frame(minHeight: S(48))
        .accessibilityElement(children: .contain)
        .confirmationDialog("Revoke the new \(key.name) too?", isPresented: $asking) {
            Button("Revoke", role: .destructive) { Task { await board.revoke([key]) } }
        } message: { Text("You stored it \(Fmt.ago(key.replaced_at)). Everything that uses it stops." + (key.provider == "aws" ? "" : " This can\u{2019}t be undone.")) }
    }

    /// A tick once it can't be used any more; its provider's mark until then.
    @ViewBuilder private var mark: some View {
        if done {
            Image(systemName: "checkmark").font(.ui(size: 11.5, weight: .bold)).foregroundStyle(Palette.green).frame(width: 22, height: 22).accessibilityLabel("Done")
        } else if state == .working {
            ProgressView().controlSize(.small).frame(width: 22, height: 22).accessibilityLabel("Revoking")
        } else {
            KeyMark(token: board.token(key), name: key.name, size: 22).accessibilityLabel("Not done yet")
        }
    }

    /// What a thief gets with it, then where it stands, in the colour of how bad that is.
    private var says: Text {
        let risk = Text(KeyWords.sentence(key.risk) + ". ").foregroundColor(Palette.soft)
        switch state {
        case .live: return risk + Text(board.token(key)?.last_check?.status == "valid" ? "Still works." : "May still work.").foregroundColor(Palette.red)
        case .locked: return risk + Text(key.used == 0 ? "Behind Touch ID and not used since then, so it was the hardest to steal." : "Behind Touch ID.").foregroundColor(Palette.soft)
        case .byHand: return risk + Text(board.visited.contains(key.name) ? "Revoked it there? Say so here." : "Not revoked yet.").foregroundColor(Palette.amber)
        case .working: return Text("Revoking\u{2026}").foregroundColor(Palette.soft)
        case .doubt: return Text("Replaced \(Fmt.ago(key.replaced_at)). If someone was in after that, they may have the new one.").foregroundColor(Palette.amber)
        case .trouble(let why, let works):
            let w = why.hasSuffix(".") ? why : why + "."
            return Text(w + " ").foregroundColor(Palette.soft) + Text(works ? "Still works." : "Not sure it is gone.").foregroundColor(works ? Palette.red : Palette.amber)
        case .dead: return Text(board.why(key) + (board.token(key)?.canReplace == true ? " It still needs a new one." : "")).foregroundColor(Palette.soft)
        case .replaced: return Text(board.why(key)).foregroundColor(Palette.soft)
        }
    }

    @ViewBuilder private var action: some View {
        switch state {
        case .locked: Button("Revoke") { Task { await board.revoke([key]) } }.buttonStyle(HomeButton()).help("Asks for Touch ID, then revokes this one. This can\u{2019}t be undone").disabled(board.busy)
        case .replaced where key.cancel != nil:
            Button("Revoke the new one\u{2026}") { asking = true }.buttonStyle(.plain).font(.ui(size: 13)).foregroundStyle(Palette.faint).disabled(board.busy)
                .help("If someone was in after you stored it").accessibilityLabel("Revoke the new \(key.name)")
        case .doubt where key.cancel != nil: Button("Revoke\u{2026}") { asking = true }.buttonStyle(HomeButton()).disabled(board.busy)
        case .doubt:
            if key.page != nil { Button { board.visit(key) } label: { Label("Open page", systemImage: "arrow.up.right").labelStyle(TrailingIcon()) }.buttonStyle(HomeButton()).help(key.page ?? "") }
        case .byHand, .trouble:
            if board.visited.contains(key.name) || key.page == nil {
                Button("It\u{2019}s gone") { Task { await board.gone(key) } }.buttonStyle(HomeButton()).help("Checks with the provider where that is possible").disabled(board.busy)
            } else {
                Button { board.visit(key) } label: { Label("Open page", systemImage: "arrow.up.right").labelStyle(TrailingIcon()) }.buttonStyle(HomeButton()).help(key.page ?? "")
            }
        case .dead: if let t = board.token(key), t.canReplace { Button("Replace\u{2026}") { store.sheet = .rotate(t) }.buttonStyle(HomeButton()) }
        default: EmptyView()
        }
    }
}

private struct TrailingIcon: LabelStyle {
    func makeBody(configuration c: Configuration) -> some View { HStack(spacing: 4) { c.title; c.icon.font(.ui(size: 10, weight: .bold)) } }
}

/// For the second press only: what it does can't be taken back.
struct DangerButton: ButtonStyle {
    func makeBody(configuration c: Configuration) -> some View {
        c.label.font(.ui(size: 13, weight: .semibold)).lineLimit(1).fixedSize().padding(.horizontal, S(11)).frame(minHeight: S(28))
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
                    Text(o.name).font(.ui(size: 13, weight: .medium)).lineLimit(1).fixedSize().padding(.horizontal, S(11)).frame(minHeight: S(26))
                        .foregroundStyle(on ? Theme.bg : Theme.soft).background(on ? Theme.ink : .clear).contentShape(Rectangle())
                }
                .buttonStyle(.plain).accessibilityAddTraits(on ? .isSelected : [])
            }
        }
        .fixedSize().clipShape(Theme.shape).overlay(Theme.shape.strokeBorder(Theme.edge).allowsHitTesting(false)).opacity(enabled ? 1 : 0.5)
    }
}

/// Sign-ins Ocluso doesn't hold, opened from their row: AI tools on this Mac, then accounts. Ticks are for you to
/// keep track; they aren't saved.
private struct SignOutList: View {
    var tools: [HackedResponse.AITool] = []
    @Binding var done: Set<String>
    static let places: [(name: String, short: String, page: String?)] = [("GitHub", "GitHub", "https://github.com/settings/sessions"), ("Google", "Google", "https://myaccount.google.com/device-activity"),
                                                                         ("Your cloud consoles (AWS, Google Cloud, Azure)", "your cloud consoles", nil)]
    var body: some View {
        VStack(spacing: 0) {
            ForEach(Array(tools.enumerated()), id: \.element.id) { i, t in
                if i > 0 { Hairline() }
                HStack(alignment: .top, spacing: 12) {
                    VStack(alignment: .leading, spacing: 4) {
                        tick("ai-" + t.tool, Outside.text(t.name, max: 60))
                        // An address keeps its small letter.
                        Text(t.page == nil ? KeyWords.sentence(Outside.text(t.end, max: 400)) : Outside.text(t.end, max: 400)).font(.ui(size: 11.5)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
                        if let f = t.file, !f.isEmpty {
                            Text("Its login was in plain text in \(Outside.name(f, max: 120)), the easiest to take.").font(.ui(size: 11.5)).foregroundStyle(Palette.amber).fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    Spacer(minLength: 8)
                    if let u = t.page { link(u, t.name) }
                }
                .padding(.horizontal, 12).padding(.vertical, 9)
                .accessibilityElement(children: .contain)
            }
            ForEach(Array(Self.places.enumerated()), id: \.offset) { i, p in
                if i > 0 || !tools.isEmpty { Hairline() }
                HStack(spacing: 12) {
                    tick(p.name, p.name)
                    Spacer(minLength: 8)
                    if let u = p.page.flatMap({ URL(string: $0) }) { link(u, p.name) }
                }
                .padding(.horizontal, 12).frame(minHeight: S(40))
            }
        }
        .background(Palette.window, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
    }

    private func tick(_ id: String, _ name: String) -> some View {
        Toggle(name, isOn: Binding(get: { done.contains(id) }, set: { if $0 { done.insert(id) } else { done.remove(id) } }))
            .toggleStyle(.checkbox).font(.ui(size: 13)).foregroundStyle(done.contains(id) ? Palette.soft : Palette.ink)
    }

    private func link(_ u: URL, _ name: String) -> some View {
        Button { NSWorkspace.shared.open(u) } label: { Label("Open", systemImage: "arrow.up.right").labelStyle(TrailingIcon()) }
            .buttonStyle(HomeButton()).help(u.absoluteString).accessibilityLabel("Open \(name)\u{2019}s page")
    }
}

/// What the alerts of the last 7 days say used your keys, for the row that opens History at the same 7 days.
enum BreakInLookBack {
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
            tamper > 0 ? (tamper == 1 ? "1 attempt" : "\(tamper) attempts") + " to get round Ocluso" : "",
            programs > 0 ? Fmt.count(programs, "new program") : "",
            places > 0 ? Fmt.count(places, "new place") : "",
            ssh > 0 ? Fmt.count(ssh, "use") + " over SSH" : "",
            refused > 0 ? "\(refused) refused" : "",
        ].filter { !$0.isEmpty }
    }
}

/// The first thing to do: close every open Touch ID window and pause all AI agents, at once.
private struct StopEverything: View {
    let wide: Bool
    @EnvironmentObject var store: TokenStore
    @State private var since: Date? // all agents paused since then
    @State private var working = false
    @State private var error: String?
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: wide ? .center : .top, spacing: 12) {
                let name = Text("Stop everything now").font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink)
                let words = Text(since.map { "Stopped at \($0.formatted(date: .omitted, time: .shortened)). Agents get no key until you resume them on the Agents page." }
                                 ?? "Closes every open Touch ID window and pauses all AI agents: they get no key until you resume them. Your terminals keep working.")
                    .font(.ui(size: 13)).foregroundStyle(since == nil ? Palette.soft : Palette.red).fixedSize(horizontal: false, vertical: true)
                if wide { name.frame(width: S(210), alignment: .leading); words.frame(maxWidth: .infinity, alignment: .leading) }
                else { VStack(alignment: .leading, spacing: 2) { name; words }.frame(maxWidth: .infinity, alignment: .leading) }
                if since == nil {
                    Button { Task { await stop() } } label: {
                        Text("Stop everything").font(.ui(size: 13, weight: .semibold)).foregroundStyle(.white).lineLimit(1).fixedSize().padding(.horizontal, 12).frame(height: S(28))
                            .background(Palette.red, in: RoundedRectangle(cornerRadius: 7, style: .continuous))
                    }
                    .buttonStyle(.plain).disabled(working)
                }
            }
            if let e = error { InlineError(text: e) }
        }
        .padding(.horizontal, 16).padding(.vertical, 12).frame(maxWidth: .infinity, alignment: .leading)
        .background(Palette.box, in: HomeTiles.shape)
        .overlay(HomeTiles.shape.strokeBorder(since == nil ? Palette.red.opacity(0.45) : Palette.separator))
        .accessibilityElement(children: .contain)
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
