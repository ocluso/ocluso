import SwiftUI

// Home on a new Mac: until a key is stored, used and what was found is looked at, four steps stand where the
// tiles will be. Tiles of zeros would say that all is well when nothing is protected yet.

/// How far somebody got since Ocluso first saw this Mac without a key. Only a Mac that started empty has steps:
/// an update shows none to who has keys already.
@MainActor final class FirstSteps: ObservableObject {
    static let shared = FirstSteps()
    /// Its place among the hidden suggestions: Settings › General brings it back.
    static let tip = "first-steps"
    private static let stateKey = "firstSteps", usedKey = "firstStepsUsed", reviewedKey = "firstStepsReviewed"

    enum Stage: String { case open, done }
    @Published private(set) var stage = UserDefaults.standard.string(forKey: stateKey).flatMap(Stage.init)
    /// The first use of a key, in words. Kept, since the app reads only the last day of the log.
    @Published private(set) var used = UserDefaults.standard.string(forKey: usedKey)
    /// Clean up was opened from here. What is left there is on Home and Clean up as ever.
    @Published private(set) var reviewed = UserDefaults.standard.bool(forKey: reviewedKey)

    /// After each refresh: starts the steps on a Mac without keys, and notices the first use.
    func look(_ store: TokenStore) {
        guard stage != .done, store.loadState == .loaded else { return }
        if stage == nil {
            guard Self.starts(tokens: store.tokens) else { return }
            set(.open)
        }
        if used == nil, let says = Self.firstUse(store.activity) {
            used = says
            UserDefaults.standard.set(says, forKey: Self.usedKey)
        }
    }

    static func starts(tokens: [Token]) -> Bool { tokens.isEmpty }

    func review() {
        reviewed = true
        UserDefaults.standard.set(true, forKey: Self.reviewedKey)
        Nav.shared.go(.clean)
    }

    func finish() { set(.done) }

    private func set(_ s: Stage) {
        stage = s
        UserDefaults.standard.set(s.rawValue, forKey: Self.stateKey)
    }

    /// "Claude Code used GITHUB_TOKEN", of the oldest use there is.
    static func firstUse(_ log: [AuditEntry]) -> String? {
        guard let e = log.filter({ $0.event == "access" && !($0.tokens ?? []).isEmpty }).min(by: { $0.time < $1.time }), let key = e.tokens?.first else { return nil }
        return "\(e.isAgent ? Agents.label(e.actor) : "You") used \(key)"
    }
}

/// What the steps say, from what is known: nothing here asks or keeps anything.
struct FirstStepsPlan: Equatable {
    enum Kind: Int, CaseIterable { case agents, key, use, review }
    struct Step: Equatable, Identifiable {
        var id: Kind { kind }
        let kind: Kind, title: String, says: String, done: Bool
        var button: String?
    }
    /// What any program can read: the number Clean up's tab has, the logins, and the places Ocluso can't move.
    struct Found: Equatable {
        var keys = 0, logins = 0, places = 0
        var none: Bool { keys + logins + places == 0 }
    }
    let steps: [Step]
    let headline: String
    /// What to try, and who can: nil while there is no key.
    let trial: Trial?

    var next: Kind? { steps.first { !$0.done }?.kind }
    var finished: Bool { next == nil }

    /// `installed` and `connected` are agents by name; `found` is nil while Ocluso still looks.
    init(installed: [String], connected: [String], keys: Int, trial: Trial? = nil, used: String?, found: Found?, reviewed: Bool) {
        let known = found != nil
        self.trial = trial
        let agents = Step(kind: .agents, title: "Connect your agents",
                          says: !known && installed.isEmpty ? "Looking\u{2026}" : installed.isEmpty ? "None found on this Mac. Your own commands work without one."
                              : connected.isEmpty ? "They use your keys without being shown one." : connected.formatted(.list(type: .and)),
                          done: !connected.isEmpty || known && installed.isEmpty, button: installed.isEmpty ? nil : "Connect\u{2026}")
        // A key that was used was stored, also if it is gone since.
        let key = Step(kind: .key, title: "Store your first key", says: keys > 0 ? "\(Fmt.count(keys, "key")) in Ocluso" : used != nil ? "Done" : "Paste one, and choose the commands that get it, such as gh.",
                       done: keys > 0 || used != nil, button: "Add a Key\u{2026}")
        let use = Step(kind: .use, title: "See it work", says: used ?? (keys == 0 ? "\(connected.first.map { "Ask \($0) to run" } ?? "Run") a command that needs the key."
                           : "\(trial?.says(agents: !connected.isEmpty) ?? "Use it once.") The step ticks itself once the key is used."),
                       done: used != nil)
        let review = Step(kind: .review, title: "Look at what else is in the open", says: found.map(Self.says) ?? "Looking\u{2026}", done: reviewed || found?.none == true, button: known ? "Review" : nil)
        steps = [agents, key, use, review]
        let left = steps.filter { !$0.done }.count
        headline = !key.done ? (connected.isEmpty ? "Your keys aren\u{2019}t protected yet." : "Your agents are connected. Your keys aren\u{2019}t protected yet.")
            : !use.done ? "Your first key is stored. Now see it work." : left == 0 ? "You\u{2019}re set up." : "It works. \(left == 1 ? "One step" : "\(left) steps") left."
    }

    /// "Any program can read 21 keys and 10 logins. 9 more places to look at."
    static func says(_ f: Found) -> String {
        let can = [f.keys > 0 ? Fmt.count(f.keys, "key") : nil, f.logins > 0 ? Fmt.count(f.logins, "login") : nil].compactMap { $0 }
        if f.none { return "No key is in plain text." }
        if can.isEmpty { return "\(Fmt.count(f.places, "place")) to look at." }
        return "Any program can read \(can.joined(separator: " and "))." + (f.places > 0 ? " \(f.places) more \(f.places == 1 ? "place" : "places") to look at." : "")
    }

    /// The suggestions the last step stands for, so Home doesn't say them twice.
    static func covers(_ tip: String) -> Bool { ["plain", "rc", "mcp", "ssh", "logins"].contains(tip) || tip.hasPrefix("env-") }
}

/// What to try to see a key work: something to ask an agent that may have it, else a command to type.
struct Trial: Equatable {
    var key: String
    var agent: String? // nil: no agent may, so it is for the user
    var ask: String
    var command: String
    /// What to copy.
    var line: String { agent == nil ? command : ask }

    /// "Ask Claude Code this.", or why it is up to you though agents are connected.
    func says(agents: Bool) -> String {
        if let agent { return "Ask \(agent) this." }
        return agents ? "\(key) is off-limits to your agents, so run this yourself in a new terminal." : "Run this in a new terminal."
    }

    /// `agents` as the log and the keys name them. A key an agent may use comes first: gh's, npm's, the one just stored, any.
    static func pick(_ tokens: [Token], first: String? = nil, agents: [String]) -> Trial? {
        let gets = { (c: String) in tokens.first { ($0.commands ?? []).contains(c) } }
        let order = [gets("gh"), gets("npm"), tokens.first { $0.name == first }].compactMap { $0 } + tokens
        for t in order { if let a = agents.first(where: { may($0, t) }) { return Trial(t, agent: Agents.label(a)) } }
        return order.first.map { Trial($0, agent: nil) }
    }
    private static func may(_ agent: String, _ t: Token) -> Bool { t.locked_only != true && t.agents?.contains(agent) != false }

    private init(_ t: Token, agent: String?) {
        let gets = t.commands ?? [], run = "ocluso run -t \(t.name) -- true"
        (key, self.agent) = (t.name, agent)
        (ask, command) = gets.contains("gh") ? ("List my open pull requests with gh", "gh pr list") : gets.contains("npm") ? ("Run npm whoami", "npm whoami") : ("Run this: \(run)", run)
    }
}

extension TokenStore {
    fileprivate var firstStepsPlan: FirstStepsPlan {
        let agents = tools.filter { $0.id != "shell" && $0.status != "not_installed" }, p = plainKeys, steps = FirstSteps.shared
        let connected = agents.filter { ["connected", "partial"].contains($0.status) }
        return FirstStepsPlan(installed: agents.map(\.name), connected: connected.map(\.name), keys: tokens.count,
                              trial: Trial.pick(tokens, agents: connected.map { Agents.actor(tool: $0.id) }), used: steps.used,
                              found: reportsLoaded ? .init(keys: p.shell + p.env + p.mcp + p.files, logins: Logins.shared.open.count, places: PlainWatch.shared.others.count) : nil,
                              reviewed: steps.reviewed)
    }
}

/// The headline and the four steps, one button on the step that is next.
struct FirstStepsCard: View {
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var state = FirstSteps.shared
    @ObservedObject private var logins = Logins.shared
    @ObservedObject private var plain = PlainWatch.shared

    var body: some View {
        let plan = store.firstStepsPlan
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .firstTextBaseline, spacing: 12) {
                Text(plan.headline).font(.ui(size: 24, weight: .bold)).tracking(-0.26).foregroundStyle(Palette.ink)
                    .fixedSize(horizontal: false, vertical: true).accessibilityAddTraits(.isHeader)
                Spacer(minLength: 8)
                if plan.finished {
                    Button("Done") { state.finish() }.buttonStyle(HomeButton(strong: true))
                } else {
                    Button("Hide") { store.hiddenTips.insert(FirstSteps.tip) }.buttonStyle(.plain).font(.ui(size: 13, weight: .medium)).foregroundStyle(Palette.soft)
                        .accessibilityLabel("Hide the first steps").help("Settings \u{203A} General shows them again")
                }
            }
            VStack(spacing: 0) {
                ForEach(plan.steps) { s in
                    if s.kind != .agents { Hairline() }
                    row(s, next: plan.next == s.kind, trial: plan.trial)
                }
            }
            .background(Palette.box, in: HomeTiles.shape)
            .overlay(HomeTiles.shape.strokeBorder(Palette.separator))
        }
    }

    private func row(_ s: FirstStepsPlan.Step, next: Bool, trial: Trial?) -> some View {
        HStack(alignment: .top, spacing: 12) {
            ZStack {
                Circle().strokeBorder(next ? Palette.mint : Palette.separator, lineWidth: 1.5)
                if s.done { Image(systemName: "checkmark").font(.ui(size: 10, weight: .bold)).foregroundStyle(Palette.mint) }
                else { Text("\(s.kind.rawValue + 1)").font(.ui(size: 11.5, weight: .medium)).monospacedDigit().foregroundStyle(next ? Palette.mint : Palette.faint) }
            }
            .frame(width: S(22), height: S(22)).padding(.top, 3).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(s.title).font(.ui(size: 13, weight: .semibold)).foregroundStyle(s.done ? Palette.soft : Palette.ink)
                Text(s.says).font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
                if s.kind == .use, next, let trial {
                    CommandSnippet(command: trial.line).frame(maxWidth: S(460)).padding(.top, 6)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .accessibilityElement(children: .contain).accessibilityLabel("Step \(s.kind.rawValue + 1) of 4, \(s.done ? "done" : next ? "next" : "to do"): \(s.title)")
            if !s.done, let b = s.button { Button(b) { act(s.kind) }.buttonStyle(HomeButton(strong: next)) }
        }
        .padding(.horizontal, 16).padding(.vertical, 12)
    }

    private func act(_ k: FirstStepsPlan.Kind) {
        switch k {
        case .agents: store.sheet = .agents
        case .key: store.sheet = .add
        case .use: break
        case .review: state.review()
        }
    }
}
