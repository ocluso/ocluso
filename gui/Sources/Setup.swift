import SwiftUI
import LocalAuthentication

/// What macOS asks for when a key is at Ask: a finger where this Mac has a sensor it can use now, the
/// Mac's login password where it has none (a Mac mini, a closed lid, no finger enrolled).
enum Sensor {
    nonisolated(unsafe) static var preview: Bool? // renders show both
    private static let found = LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    static var has: Bool { preview ?? found }
    /// "Touch ID" or "Your Mac password", to start a sentence.
    static var name: String { has ? "Touch ID" : "Your Mac password" }
    static var toUse: String { has ? "Touch ID to use it" : "your Mac password to use it" }
}

/// The first-time setup: what was found, moving it, and the proof. Shared, so that
/// nothing is lost when another page is shown in between.
@MainActor final class SetupRun: ObservableObject {
    static let shared = SetupRun()

    enum Phase { case looking, plan, moving, moved, proof }
    enum State: Equatable { case waiting, moving, checking, good(String), bad(String), stayed(String) }

    /// One key in a file.
    struct Row: Identifiable, Equatable {
        let id: String
        let name: String
        let place: String
        var to: [String]
        var server: String? // the MCP server that uses it
        var ask = false     // the user says what uses it
        var onlyRun = false // nothing gets it by itself
        var on: Bool
        var seal: StartPlan.Seal? // whether every tool it is for can go through the app
        var danger: String?       // why it can do real damage ("called PROD"), from the plan
        var level = "standard"    // standard | ask | sealed: how careful, set by the one question and changed per row
        var sealed: Bool { level == "sealed" }
        var state = State.waiting
        /// AWS keys work as a set, and so do the keys of one server.
        func moves(with r: Row) -> Bool { name == r.name || server != nil && id.prefix(while: { $0 != "\n" }) == r.id.prefix(while: { $0 != "\n" }) || server == nil && r.server == nil && name.hasPrefix("AWS_") && r.name.hasPrefix("AWS_") }
    }

    @Published var phase = Phase.looking
    @Published var plan: StartPlan?
    @Published var rows: [Row] = []
    @Published var error: String?
    @Published var warnings: [String] = []
    @Published var masked: (env: String, text: String)? // what a real command printed
    @Published var added: String? // the first key, pasted by the user
    var adding = false // the form on the page is at work
    private(set) var since = Date()
    /// The page stays until the user leaves it, also once there are keys.
    @Published var active = false
    @Published var skipped = false
    /// Opened again from the menu: it starts at step 2, and leaving is Close.
    @Published private(set) var again = false

    /// Set Up This Mac: the first run once more, from the keys it finds.
    func reopen() {
        guard !TokenStore.shared.settingUp else { return }
        reset()
        again = true
        TokenStore.shared.show()
        Nav.shared.go(.keys)
        active = true
    }

    var chosen: [Row] { rows.filter(\.on) }
    /// Keys any program can read: those that can move, and the rest the files hold.
    var exposed: Int { Set(rows.map(\.name)).union((plan?.fixed ?? []).filter { $0.plain == true }.map(\.name)).count }
    var tools: [String] { plan?.tools ?? [] }
    var apps: [String] { Array(Set((plan?.mcp ?? []).filter { m in rows.contains { $0.on && $0.server == m.server } }.compactMap(\.app))).sorted() }
    static func tool(_ id: String) -> String { ["shell": "Terminal", "claude": "Claude Code", "codex": "Codex", "cursor": "Cursor", "gemini": "Gemini CLI", "claude-desktop": "Claude Desktop", "windsurf": "Windsurf", "vscode": "VS Code", "opencode": "opencode", "jetbrains": "JetBrains (Junie)", "zed": "Zed", "cline": "Cline", "amp": "Amp", "goose": "goose"][id] ?? id }

    private func read() async -> (plan: StartPlan?, message: String) {
        await CLI.loadPath() // or it would link fewer programs than a terminal has
        let r = await CLI.run(["start", "--dry-run", "--json"], cwd: "/") // "/": no project's .env belongs to this
        return (r.json(StartPlan.self), r.message)
    }

    private static func rows(_ p: StartPlan, care: Care) -> [Row] {
        (p.keys.filter { $0.action == "move" || $0.ask == true }.map { Row(id: $0.id, name: $0.name, place: Folder.short($0.file), to: $0.commands ?? [], ask: $0.ask == true, on: $0.action == "move",
                                                                       seal: $0.seal, danger: $0.danger) }
            + (p.mcp ?? []).flatMap { m in (m.keys ?? []).map { Row(id: "\(m.file)|\(m.server)\n\($0)", name: $0, place: "\(m.app ?? "MCP") settings", to: [], server: m.server, on: true) } })
            .map { var r = $0; r.level = level(r, care); return r }
    }

    // MARK: How careful

    /// One question for every key. Each row shows what it got and why, and can be changed.
    enum Care: String, CaseIterable { case relaxed = "Relaxed", recommended = "Recommended", strict = "Strict" }
    @Published var care = Care.recommended { didSet { if care != oldValue { for i in rows.indices { rows[i].level = Self.level(rows[i], care) } } } }

    /// Every tool the key is for can go through the app, and this copy of the app can hold keys.
    static func canSeal(_ r: Row) -> Bool { r.seal?.can == true && !r.ask && r.server == nil && KeyHolder.available }
    /// A level can be chosen for it: an MCP server's key is started with the server, so it keeps Standard.
    static func hasLevel(_ r: Row) -> Bool { r.server == nil }

    static func level(_ r: Row, _ c: Care) -> String {
        guard hasLevel(r) else { return "standard" }
        switch c {
        case .relaxed: return "standard"
        case .recommended: return canSeal(r) ? "sealed" : r.danger != nil ? "ask" : "standard"
        case .strict: return canSeal(r) ? "sealed" : "ask"
        }
    }

    /// Why a row has its level, in a few words; `warn` where a key that can do damage is left at Standard.
    static func why(_ r: Row) -> (text: String, warn: Bool) {
        // Short enough for the row; the chip's menu has the whole sentence.
        let raw = r.seal?.raw ?? []
        let cant = r.seal?.can != false ? nil : raw.count == 1 ? "\(raw[0]) needs the key itself" : raw.count > 1 ? "\(raw.count) tools need the key itself" : r.seal?.why.map { KeyWords.sentence($0) }
        switch r.level {
        case "sealed": return (r.danger ?? "commands never hold it", false)
        case "ask": return (r.danger ?? cant ?? Sensor.toUse, false)
        default: return r.danger.map { ($0, true) } ?? (cant ?? "", false)
        }
    }

    func setLevel(_ row: Row, _ level: String) {
        for i in rows.indices where rows[i].name == row.name && Self.hasLevel(rows[i]) && (level != "sealed" || Self.canSeal(rows[i])) { rows[i].level = level }
    }

    /// Under the list: where a level is changed later. The cards above carry the counts.
    var levelSummary: String {
        chosen.contains { Self.hasLevel($0) } ? "Change a key later on its page, or the least for every key in Settings \u{203A} Access." : ""
    }

    func load() async {
        guard phase == .looking || phase == .plan else { return }
        error = nil
        let r = await read()
        guard phase == .looking || phase == .plan else { return }
        guard let p = r.plan else { error = r.message; return }
        if p != plan { plan = p; rows = Self.rows(p, care: care) }
        phase = .plan
    }

    func reset() { phase = .looking; plan = nil; rows = []; error = nil; warnings = []; masked = nil; added = nil }

    func toggle(_ row: Row) {
        let on = !row.on
        for i in rows.indices where rows[i].id == row.id || rows[i].moves(with: row) {
            if rows[i].ask, on, rows[i].to.isEmpty, !rows[i].onlyRun { rows[i].onlyRun = true }
            rows[i].on = on
            if rows[i].ask, !on { rows[i].to = []; rows[i].onlyRun = false }
        }
    }

    /// Who uses a key nobody is known to use. No command and not `onlyRun` leaves it where it is.
    func answer(_ row: Row, to: [String], onlyRun: Bool = false) {
        for i in rows.indices where rows[i].ask && (rows[i].id == row.id || rows[i].moves(with: row)) {
            rows[i].to = to
            rows[i].onlyRun = onlyRun
            rows[i].on = onlyRun || !to.isEmpty
            rows[i].seal = nil // asked again below: it depends on what uses it
            rows[i].level = Self.level(rows[i], care)
        }
        guard !to.isEmpty else { return }
        Task {
            guard let p: StartPlan = await CLI.run(["start", "--dry-run", "--json", "--for", "\(row.name)=\(to.joined(separator: ","))"], cwd: "/").json() else { return }
            for i in rows.indices where rows[i].id == row.id && rows[i].to == to {
                rows[i].seal = p.keys.first { $0.id == row.id }?.seal
                rows[i].level = Self.level(rows[i], care)
            }
        }
    }


    /// Keys at Ask take Touch ID from now on. One that can't stays at Standard, and says so.
    private func askFirst(_ store: TokenStore) async {
        var seen = Set<String>()
        for r in rows where r.on && r.level == "ask" && seen.insert(r.name).inserted && store.tokens.contains(where: { $0.name == r.name }) {
            let done = await store.perform(["edit", r.name, "--level", "ask"])
            if done.ok {
                for i in rows.indices where rows[i].name == r.name { if case .good(let t) = rows[i].state { rows[i].state = .good("Ask \u{00B7} \(t)") } }
            } else { warnings.append("\(r.name) stayed at Standard: \(done.message)") }
        }
    }

    /// Hands the keys marked Sealed to the key holder, which is turned on for it. One that can't go stays in the
    /// keychain, and says so.
    private func seal(_ store: TokenStore) async {
        let want = rows.filter { r in r.on && r.sealed && store.tokens.contains { $0.name == r.name } }
        guard !want.isEmpty else { return }
        if !KeyHolder.on {
            do { try KeyHolder.set(true) } catch { warnings.append("Sealed couldn\u{2019}t be turned on: \(error.localizedDescription)") }
            for _ in 0..<10 where !(await CLI.run(["holder", "status", "--json"], timeout: 5).ok) { try? await Task.sleep(for: .milliseconds(500)) }
        }
        guard KeyHolder.on else {
            warnings.append("\(want.map(\.name).formatted(.list(type: .and))) stayed in the keychain: allow Ocluso in System Settings \u{2192} General \u{2192} Login Items, then seal \(want.count == 1 ? "it" : "them") from \(want.count == 1 ? "its page" : "their pages").")
            return
        }
        for r in want {
            let args = ["holder", "move", r.name] + (r.seal?.hosts ?? []).flatMap { ["--host", $0] } + (r.seal?.header.map { ["--header", $0] } ?? []) + ["--agents"]
            let moved = await store.perform(args)
            if moved.ok {
                _ = await store.perform(["edit", r.name, "--level", "sealed"])
                for i in rows.indices where rows[i].name == r.name { if case .good(let t) = rows[i].state { rows[i].state = .good("Sealed \u{00B7} \(t)") } }
            } else { warnings.append("\(r.name) stayed in the keychain: \(moved.message)") }
        }
        await SealedState.shared.refresh()
    }

    /// Moves what is ticked and connects the tools. Each row then says what became of it.
    func move(_ store: TokenStore) async {
        guard phase == .plan, !store.settingUp else { return }
        store.settingUp = true
        defer { store.settingUp = false }
        phase = .moving
        error = nil
        since = Date()
        for i in rows.indices { rows[i].state = rows[i].on ? .moving : .stayed("Stays where it is") }
        var args = ["start", "--yes", "--no-check"]
        let off = Set(rows.filter { !$0.on && !$0.ask }.map(\.name))
        if !off.isEmpty { args += ["--skip", off.sorted().joined(separator: ",")] }
        var told = Set<String>()
        for r in rows where r.on && r.ask && told.insert(r.name).inserted { args += ["--for", "\(r.name)=\(r.to.joined(separator: ","))"] }
        let before = Set(store.tokens.map(\.name))
        let r = await store.perform(args, cwd: "/")
        // What is still in the files did not move, whatever was said.
        let now = await read().plan
        guard r.ok else {
            error = r.message
            if let now { plan = now; rows = Self.rows(now, care: care) } else { for i in rows.indices { rows[i].state = .waiting } }
            phase = .plan
            return
        }
        warnings = r.stderr.components(separatedBy: "\n").filter { $0.contains("warning: ") }.map { KeyWords.sentence($0.components(separatedBy: "warning: ").last ?? $0) }
        let left = Set((now.map { Self.rows($0, care: care) } ?? []).map { "\($0.name)|\($0.place)" })
        let new = store.tokens.filter { !before.contains($0.name) }.map(\.name)
        for i in rows.indices where rows[i].on {
            rows[i].state = left.contains("\(rows[i].name)|\(rows[i].place)") || now == nil ? .bad("Still in \(rows[i].place)") : (store.tokens.contains { $0.name == rows[i].name } ? .checking : .good("Moved"))
        }
        for n in Set(rows.filter { $0.state == .checking }.map(\.name)).union(new).sorted() {
            _ = await store.runCheck(n)
            let says = Self.verdict(store.tokens.first { $0.name == n })
            for i in rows.indices where rows[i].name == n && rows[i].state == .checking { rows[i].state = says }
        }
        await seal(store)
        await askFirst(store)
        await finish(store)
        phase = .moved
    }

    private static func verdict(_ t: Token?) -> State {
        guard let t, let c = t.last_check else { return .good("Moved") }
        let end = t.ends.map { ", until \(Fmt.long($0))" } ?? ""
        switch c.status {
        case "valid": return .good("Works" + (c.identity.map { ", as \(Outside.shorten($0, 28))" } ?? "") + end)
        case "invalid": return .bad("Moved, but its provider rejects it")
        case "error": return .good("Moved. Its provider didn't answer")
        default: return .good("Moved" + end)
        }
    }

    /// After the first key was pasted: connect the tools too.
    func connect(_ store: TokenStore, key: String?) async {
        guard !store.settingUp else { return }
        added = key
        since = Date()
        guard !tools.isEmpty else { await finish(store); phase = .proof; return }
        store.settingUp = true
        let r = await store.perform(["start", "--yes", "--no-check"], cwd: "/")
        store.settingUp = false
        guard r.ok else { error = r.message; return }
        await finish(store)
        if key != nil { phase = .proof } else { await load() }
    }

    private func finish(_ store: TokenStore) async {
        await store.refreshSetup()
        await store.refreshReports()
        let mine = Set(chosen.map(\.name) + [added].compactMap { $0 })
        // Only where no dialog asks for it, and only if the answer is exactly the placeholder.
        guard let t = store.tokens.filter({ mine.contains($0.name) && $0.canCopy && !$0.inOnePassword }).sorted(by: { ($0.name == "GITHUB_TOKEN" ? 0 : 1, $0.name) < ($1.name == "GITHUB_TOKEN" ? 0 : 1, $1.name) }).first, let env = t.env?.first else { return }
        let r = await CLI.run(["run", "-t", t.name, "--", "printenv", env], cwd: "/", timeout: 10)
        let want = "[REDACTED:\(t.name)]"
        if r.stdout.trimmingCharacters(in: .whitespacesAndNewlines) == want { masked = (env, want) }
    }

    /// Back to the setup, from Home.
    func start() { reset(); skipped = false; active = true }

    func leave() {
        active = false
        skipped = true
        if phase == .moved || phase == .proof || again { reset() }
        again = false
    }
}

// MARK: - The list

/// Every key with where it is and who will get it. The same rows later say what became of them.
struct SetupRows: View {
    @ObservedObject var run = SetupRun.shared
    var wide = true
    private var after: Bool { run.phase == .moved }

    var body: some View {
        VStack(spacing: 0) {
            if wide {
                HStack(spacing: 12) {
                    Color.clear.frame(width: S(18), height: 1)
                    Text("Key").frame(maxWidth: .infinity, alignment: .leading)
                    Text(after ? "Where it was" : "Where it is now").frame(width: S(150), alignment: .leading)
                    Color.clear.frame(width: S(34), height: 1)
                    HStack { Text(after ? "Now" : "Who will get it"); Spacer(minLength: 0); if !after { Text("How careful") } }.frame(width: S(330), alignment: .leading)
                }
                .font(.ui(size: 11.5, weight: .medium)).foregroundStyle(Theme.faint).padding(.bottom, 7).accessibilityHidden(true)
            }
            ForEach(run.rows) { r in
                Hairline()
                row(r)
            }
            Hairline()
        }
    }

    @ViewBuilder private func row(_ r: SetupRun.Row) -> some View {
        let name = Text(r.name).font(.ui(size: 13, weight: .medium, design: .monospaced)).foregroundStyle(Theme.ink).lineLimit(1).truncationMode(.middle).help(r.name)
        let gone = { if case .good = r.state { return true }; return false }()
        let place = Text(r.place).strikethrough(gone).font(.ui(size: 13, design: .monospaced)).foregroundStyle(gone ? Theme.faint : Theme.blocked).lineLimit(1).truncationMode(.middle).help(r.place)
        Group {
            if wide {
                HStack(spacing: 12) {
                    lead(r).frame(width: S(18))
                    name.frame(maxWidth: .infinity, alignment: .leading)
                    place.frame(width: S(150), alignment: .leading)
                    Image(systemName: "arrow.right").font(.ui(size: 11)).foregroundStyle(gone ? Theme.good : Theme.faint).frame(width: S(34)).accessibilityHidden(true)
                    who(r).frame(width: S(330), alignment: .leading)
                }
            } else {
                HStack(alignment: .firstTextBaseline, spacing: 10) {
                    lead(r).frame(width: S(18))
                    VStack(alignment: .leading, spacing: 5) {
                        HStack(spacing: 10) { name; Spacer(minLength: 0); place }
                        who(r)
                    }
                }
            }
        }
        .padding(.vertical, 8).frame(minHeight: S(44))
        .accessibilityElement(children: .contain)
    }

    @ViewBuilder private func lead(_ r: SetupRun.Row) -> some View {
        switch r.state {
        case .waiting:
            Toggle("Move \(r.name) out of \(r.place)", isOn: Binding(get: { r.on }, set: { _ in run.toggle(r) })).toggleStyle(.checkbox).labelsHidden().tint(Theme.accent)
        case .moving, .checking: ProgressView().controlSize(.mini)
        case .good: Image(systemName: "checkmark").font(.ui(size: 11, weight: .semibold)).foregroundStyle(Theme.good).accessibilityLabel("Done")
        case .bad: Image(systemName: "exclamationmark.triangle").font(.ui(size: 11, weight: .semibold)).foregroundStyle(Theme.bad).accessibilityLabel("Problem")
        case .stayed: Color.clear.frame(height: 1)
        }
    }

    @ViewBuilder private func who(_ r: SetupRun.Row) -> some View {
        switch r.state {
        case .good(let t): Text(t).font(.ui(size: 13)).foregroundStyle(Theme.good).lineLimit(2).help(t)
        case .bad(let t): Text(t).font(.ui(size: 13)).foregroundStyle(Theme.bad).lineLimit(2).help(t)
        case .stayed(let t): Text(t).font(.ui(size: 13)).foregroundStyle(Theme.faint)
        case .checking: Text("Asking its provider…").font(.ui(size: 13)).foregroundStyle(Theme.soft)
        default:
            if r.ask, r.state == .waiting { AskUse(row: r) }
            else if !r.on { Text("Stays where it is").font(.ui(size: 13)).foregroundStyle(Theme.faint) }
            else if let s = r.server { Chip(text: "MCP server \(Outside.shorten(s, 24))") }
            else {
                HStack(spacing: 8) {
                    if r.to.isEmpty { Chip(text: "only ocluso run") }
                    else { ChipRow(items: Array(r.to.prefix(2)) + (r.to.count > 2 ? ["+\(r.to.count - 2)"] : [])).help(r.to.joined(separator: ", ")) }
                    Spacer(minLength: 0)
                    LevelChip(row: r)
                }
            }
        }
    }
}

/// The one question above the list: how careful, for every key at once.
struct CarePicker: View {
    @ObservedObject var run = SetupRun.shared
    @EnvironmentObject var store: TokenStore
    @State private var explaining = false
    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 12) {
                Text("How careful?").font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink)
                SettingsChoice(options: SetupRun.Care.allCases.map { ($0, $0.rawValue) }, value: $run.care)
            }
            Text(says).font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
            LevelCards()
            HStack(spacing: 5) {
                Text("Two stronger levels, for later: Never handed out and Vault.").font(.ui(size: 11.5)).foregroundStyle(Palette.faint)
                Button("See all five") { explaining.toggle() }.buttonStyle(.plain).font(.ui(size: 11.5)).foregroundStyle(Palette.mint)
                    .popover(isPresented: $explaining, arrowEdge: .bottom) { LevelsExplained() }
            }
        }
        .accessibilityElement(children: .contain)
    }
    private var says: String {
        let seal = KeyHolder.available
        switch run.care {
        case .relaxed: return "Every key in \(store.keptWhere). Each goes to its commands without asking."
        case .recommended: return (seal ? "Sealed where a key\u{2019}s tools allow it, so commands never hold it. " : "") + "\(Sensor.name) for a key that can do real damage. The rest in \(store.keptWhere)."
        case .strict: return seal ? "Sealed where a key\u{2019}s tools allow it. \(Sensor.name) for every other key." : "\(Sensor.name) for every key."
        }
    }
}

/// The three levels setup offers, each as a picture and three short lines: where the key is kept, whether an
/// agent can use it without you, and what you notice. A card is lit, with its count, when a key here gets it.
private struct LevelCards: View {
    @ObservedObject var run = SetupRun.shared
    @EnvironmentObject var store: TokenStore
    private var cards: [(id: String, title: String, kept: String, agent: String, notice: String)] { [
        ("standard", "Standard", "Kept in \(store.keptWhere == "the keychain" ? "your keychain" : store.keptWhere). Only the commands you chose get it.", "can use it by running those commands", "nothing"),
        ("ask", "Ask", "The same, but nothing gets it until you \(Sensor.has ? "touch the sensor" : "type your Mac password").", "can\u{2019}t use it without you", Sensor.has ? "a Touch ID prompt" : "a password prompt"),
        ("sealed", "Sealed", "Stays inside the Ocluso app on this Mac. The app makes the call for the command, so no command ever holds it.", "can use it, can\u{2019}t copy it", "a few tools can\u{2019}t use it"),
    ] }
    /// Keys at each level, a key in two files counted once.
    private var counts: [String: Int] {
        var seen = Set<String>(), n: [String: Int] = [:]
        for r in run.chosen where seen.insert(r.name).inserted { n[r.level, default: 0] += 1 }
        return n
    }
    var body: some View {
        let n = counts
        // Side by side at every width the window allows: each card wraps its own words.
        HStack(alignment: .top, spacing: 10) { ForEach(cards, id: \.id) { card($0, n[$0.id] ?? 0) } }
            .fixedSize(horizontal: false, vertical: true)
    }

    private func card(_ c: (id: String, title: String, kept: String, agent: String, notice: String), _ n: Int) -> some View {
        let on = n > 0, off = c.id == "sealed" && !KeyHolder.available
        return VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                picture(c.id, on)
                Spacer(minLength: 4)
                if on {
                    Text(n == 1 ? "1 key" : "\(n) keys").font(.ui(size: 11.5, weight: .semibold)).foregroundStyle(Palette.mint)
                        .padding(.horizontal, 8).frame(height: S(20)).background(Palette.mintBg, in: Capsule())
                }
            }
            Text(c.title).font(.ui(size: 13, weight: .semibold)).foregroundStyle(off ? Palette.soft : Palette.ink)
            Text(off ? "Not in this copy of the app." : c.kept).font(.ui(size: 11.5)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
            if !off {
                VStack(alignment: .leading, spacing: 2) {
                    line("An agent", c.agent)
                    line("You notice", c.notice)
                }
            }
        }
        .padding(12)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .background(on ? Palette.mintBg.opacity(0.45) : Palette.field, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(on ? Palette.mintFill : Palette.separator))
        .accessibilityElement(children: .combine)
    }

    private func line(_ label: String, _ says: String) -> some View {
        (Text("\(label): ").foregroundColor(Palette.faint) + Text(says).foregroundColor(Palette.ink))
            .font(.ui(size: 11.5)).fixedSize(horizontal: false, vertical: true)
    }

    /// The key's way to a command: straight there, through your finger, or never leaving Ocluso.
    private func picture(_ id: String, _ on: Bool) -> some View {
        let ink = on ? Palette.mint : Palette.soft
        return HStack(spacing: 5) {
            tile(id == "sealed" ? "lock" : "key", ink)
            if id == "ask" { tile(Sensor.has ? "touchid" : "rectangle.and.pencil.and.ellipsis", ink) } else {
                Image(systemName: id == "sealed" ? "arrow.left.arrow.right" : "arrow.right").font(.ui(size: 10, weight: .semibold)).foregroundStyle(Palette.faint)
            }
            tile("terminal", ink)
        }
        .accessibilityHidden(true)
    }

    private func tile(_ symbol: String, _ ink: Color) -> some View {
        Image(systemName: symbol).font(.ui(size: 13, weight: .medium)).foregroundStyle(ink)
            .frame(width: S(28), height: S(28))
            .background(Palette.field, in: RoundedRectangle(cornerRadius: 7, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 7, style: .continuous).strokeBorder(Palette.separator))
    }
}

/// All five levels as one table: can an agent use the key without you, can anything copy it, and what you
/// notice. Under it, where the least any key gets is set.
struct LevelsExplained: View {
    private static var rows: [(id: String, agent: String, copy: String, notice: String)] { [
        ("standard", "Yes, through your commands", "A command that gets it could", "Nothing"),
        ("ask", "No", Sensor.has ? "Not without your touch" : "Not without your password", Sensor.has ? "A Touch ID prompt" : "A password prompt"),
        ("never-handed-out", "Only a stand-in or a one-hour key", "Not the real one", "Some tools can\u{2019}t use it"),
        ("sealed", "Yes, through the app", "No. macOS would ask you first", "A few tools can\u{2019}t use it"),
        ("vault", "Yes, by its rules", "No. Another macOS user holds it", "Admin password once"),
    ] }
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Grid(alignment: .topLeading, horizontalSpacing: 16, verticalSpacing: 9) {
                GridRow {
                    Text("")
                    head("Can an agent use it without you?")
                    head("Can anything copy it?")
                    head("What you notice")
                }
                ForEach(Self.rows, id: \.id) { r in
                    Hairline().gridCellColumns(4)
                    GridRow {
                        Text(LevelPicker.title(r.id)).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).fixedSize()
                        cell(r.agent)
                        cell(r.copy)
                        cell(r.notice)
                    }
                }
            }
            Hairline()
            Text("Setup offers Standard, Ask and Sealed. Never handed out and Vault are chosen on a key\u{2019}s page. The least any key gets, new ones included, is in Settings \u{203A} Access \u{203A} Every key is at least.")
                .font(.ui(size: 11.5)).foregroundStyle(Palette.faint).fixedSize(horizontal: false, vertical: true)
        }
        .padding(16).frame(width: S(660))
        .accessibilityElement(children: .contain)
    }
    private func head(_ t: String) -> some View { Text(t).font(.ui(size: 11.5)).foregroundStyle(Palette.faint).fixedSize(horizontal: false, vertical: true) }
    private func cell(_ t: String) -> some View { Text(t).font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true) }
}

/// How careful Ocluso is with this key, why, and a menu to change it. The other two levels are on the key's page.
private struct LevelChip: View {
    let row: SetupRun.Row
    @State private var picking = false
    var body: some View {
        let why = SetupRun.why(row)
        let title = LevelList.levels.first { $0.id == row.level }?.title ?? row.level
        VStack(alignment: .trailing, spacing: 2) {
            // A plain button and a list of its own, so each level's words line up and one that can't be had says why.
            // The pill's ends are circles: the default continuous corner leaves a short straight line at each end.
            Button { picking.toggle() } label: {
                HStack(spacing: 4) {
                    Text(title).font(.ui(size: 11.5, weight: row.level == "standard" ? .regular : .semibold))
                    Image(systemName: "chevron.down").font(.ui(size: 8.5, weight: .bold))
                }
                .foregroundStyle(row.sealed ? Palette.mint : row.level == "ask" ? Palette.ink : Palette.soft)
                .padding(.horizontal, 10).frame(height: S(23))
                .background(row.sealed ? Palette.mintBg : .clear, in: Capsule(style: .circular))
                .overlay(Capsule(style: .circular).strokeBorder(row.sealed ? Palette.mintFill : Palette.separator))
                .contentShape(Capsule(style: .circular))
            }
            .buttonStyle(.plain).fixedSize()
            .popover(isPresented: $picking, arrowEdge: .bottom) { LevelList(row: row) { picking = false } }
            .help("How careful Ocluso is with \(row.name). Never handed out and Vault are on the key\u{2019}s page")
            .accessibilityLabel("\(row.name): \(title)")
            if !why.text.isEmpty {
                Text(why.warn ? "\(why.text): consider Ask" : why.text).font(.ui(size: 11.5)).foregroundStyle(why.warn ? Palette.amber : Palette.faint)
                    .lineLimit(1).truncationMode(.tail).help(why.text)
            }
        }
    }
}

/// The three levels setup offers, the one in use ticked. Sealed says why where this key can't have it.
struct LevelList: View {
    let row: SetupRun.Row
    var picked: () -> Void = {}
    static var levels: [(id: String, title: String, says: String)] { [
        ("standard", "Standard", "in the keychain, to its commands without asking"),
        ("ask", "Ask", Sensor.toUse),
        ("sealed", "Sealed", "kept by the app, commands never hold it"),
    ] }
    var body: some View {
        let can = SetupRun.canSeal(row)
        VStack(alignment: .leading, spacing: 2) {
            ForEach(Self.levels, id: \.id) { l in
                let off = l.id == "sealed" && !can, on = row.level == l.id
                Button { SetupRun.shared.setLevel(row, l.id); picked() } label: {
                    HStack(spacing: 8) {
                        Image(systemName: "checkmark").font(.ui(size: 10, weight: .bold)).foregroundStyle(Palette.mint).opacity(on ? 1 : 0)
                        Text(l.title).font(.ui(size: 13, weight: .semibold)).foregroundStyle(off ? Palette.faint : Palette.ink).frame(width: S(72), alignment: .leading)
                        Text(off ? (row.seal?.why.map { KeyWords.sentence($0) } ?? "Its tools need the key itself") : KeyWords.sentence(l.says))
                            .font(.ui(size: 13)).foregroundStyle(off ? Palette.faint : Palette.soft).lineLimit(1)
                        Spacer(minLength: 0)
                    }
                    .padding(.horizontal, 10).frame(height: S(30)).contentShape(Rectangle())
                }
                .buttonStyle(.plain).disabled(off)
                .accessibilityLabel("\(l.title): \(l.says)").accessibilityAddTraits(on ? .isSelected : [])
            }
        }
        .padding(6).fixedSize()
    }
}

/// "What uses it?" for a key no known program reads by itself.
private struct AskUse: View {
    let row: SetupRun.Row
    @ObservedObject private var run = SetupRun.shared
    @State private var typing = false
    @State private var other = ""
    @State private var wrong: String?
    @FocusState private var focused: Bool

    private var guesses: [String] { let g = run.plan?.guess ?? []; return g + row.to.filter { !g.contains($0) } }

    var body: some View {
        if typing {
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    TextField("Command", text: $other, prompt: Text("a command, like deno")).focused($focused).modifier(FieldLook(on: focused)).onSubmit { Task { await add() } }.onExitCommand { typing = false }
                    Button("Add") { Task { await add() } }.buttonStyle(PillButton())
                }
                if let w = wrong { Text(w).font(.ui(size: 11.5)).foregroundStyle(Theme.bad) }
            }
            .onAppear { focused = true }
        } else {
            FlowLayout(spacing: 5) {
                if !row.on { Text("What uses it?").font(.ui(size: 13)).foregroundStyle(Theme.warn).padding(.vertical, 2) }
                ForEach(guesses, id: \.self) { g in
                    pick(g, row.to.contains(g)) { run.answer(row, to: row.to.contains(g) ? row.to.filter { $0 != g } : row.to + [g]) }
                }
                pick("ocluso run", row.onlyRun) { run.answer(row, to: [], onlyRun: !row.onlyRun) }.help("No program gets it by itself. Use it with: ocluso run -t \(row.name) -- COMMAND")
                pick("Other…", false) { other = ""; wrong = nil; typing = true }
            }
        }
    }

    private func pick(_ text: String, _ on: Bool, _ act: @escaping () -> Void) -> some View { PickChip(text: text, on: on, act: act) }

    private func add() async {
        let names = other.split { $0 == "," || $0.isWhitespace }.map(String.init)
        guard !names.isEmpty else { typing = false; return }
        if names.contains(where: { KeyShape.matches($0) }) { wrong = "That looks like a key, not a command."; other = ""; return }
        for n in names {
            guard n.range(of: #"^[A-Za-z0-9][A-Za-z0-9._+-]*$"#, options: .regularExpression) != nil, CLI.finds(n) else { wrong = "There is no command called \(Outside.shorten(n, 24)) here."; return }
        }
        run.answer(row, to: row.to + names.filter { !row.to.contains($0) })
        typing = false
    }
}

/// One of a few answers.
private struct PickChip: View {
    let text: String
    let on: Bool
    var mono = true
    let act: () -> Void
    var body: some View {
        Button(action: act) {
            Text(text).font(.ui(size: 13, design: mono ? .monospaced : .default)).foregroundStyle(on ? Theme.accent : Theme.ink).padding(.horizontal, 7).padding(.vertical, 2)
                .background(Theme.raised, in: RoundedRectangle(cornerRadius: 4)).overlay(RoundedRectangle(cornerRadius: 4).strokeBorder(on ? Theme.accent : Theme.edge)).contentShape(Rectangle())
        }
        .buttonStyle(.plain).accessibilityAddTraits(on ? .isSelected : [])
    }
}

/// What can't be moved, and why.
struct Staying: View {
    let plan: StartPlan
    var body: some View {
        DisclosureGroup {
            VStack(alignment: .leading, spacing: 5) {
                ForEach(plan.fixed) { k in Text("\(k.name) in \(Folder.short(k.file)): \(k.reason ?? "")").fixedSize(horizontal: false, vertical: true) }
                ForEach(plan.left ?? [], id: \.self) { Text($0).fixedSize(horizontal: false, vertical: true) }
            }
            .foregroundStyle(Theme.soft).textSelection(.enabled).padding(.top, 5)
        } label: { Text("\(plan.staying) more \(plan.staying == 1 ? "needs" : "need") a look from you").foregroundStyle(Theme.soft) }
        .font(.ui(size: 11.5))
    }
}


// MARK: - The window, until there is something to navigate

/// The whole window the first time: no sidebar, one thing to do.
/// What a command prints, and the user's own agent.
struct Proof: View {
    let wide: Bool
    /// In the first run's frame, which has its own title and buttons.
    var framed = false
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var run = SetupRun.shared

    /// The first thing an agent did with a key since the setup.
    private var use: AuditEntry? { store.activity.filter { $0.isAgent && $0.time > run.since && $0.event == "access" && !($0.tokens ?? []).isEmpty }.min { $0.time < $1.time } }
    private var agent: String? { ["claude", "codex", "gemini", "cursor"].first { id in store.setupStatus[id] == "set up" }.map(SetupRun.tool) }
    private var ask: String {
        let mine = store.tokens.filter { !($0.commands ?? []).isEmpty }
        if mine.contains(where: { ($0.commands ?? []).contains("gh") }) { return "List my open pull requests with gh" }
        if mine.contains(where: { ($0.commands ?? []).contains("npm") }) { return "Run npm whoami" }
        return "Run this: ocluso run -t \(run.added ?? run.chosen.first?.name ?? store.tokens.first?.name ?? "NAME") -- true"
    }

    var body: some View {
        if !framed {
            VStack(alignment: .leading, spacing: 6) {
                Text("See it work").font(.ui(size: 24, weight: .semibold)).tracking(-0.5).accessibilityAddTraits(.isHeader)
                Text("Your commands get the key. If one prints it, you and your agents see a placeholder.").font(.ui(size: 13)).foregroundStyle(Theme.soft).fixedSize(horizontal: false, vertical: true)
            }
            .padding(.bottom, 24)
        }
        let cards = wide ? AnyLayout(HStackLayout(alignment: .top, spacing: 16)) : AnyLayout(VStackLayout(spacing: 16))
        cards {
            if let m = run.masked {
                card("What a command prints", "This ran on your Mac just now.") {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("$ printenv \(m.env)").foregroundStyle(Theme.ink)
                        Text(m.text).foregroundStyle(Theme.accent)
                    }
                    .font(.ui(size: 13, design: .monospaced)).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading).padding(10).background(Theme.field, in: Theme.shape)
                }
            }
            if let agent {
                card("Now try your own agent", "\(agent == "Cursor" ? "Restart Cursor" : "Open a new terminal, start \(agent)") and ask:") {
                    CommandSnippet(command: ask)
                    if let u = use {
                        Label("\(Agents.label(u.actor)) used \((u.tokens ?? []).first ?? "a key") without being shown it", systemImage: "checkmark").font(.ui(size: 13, weight: .medium)).foregroundStyle(Theme.good).fixedSize(horizontal: false, vertical: true)
                    } else {
                        HStack(spacing: 8) { ProgressView().controlSize(.mini); Text("Waiting for its first use of a key…").font(.ui(size: 13)).foregroundStyle(Theme.soft) }
                    }
                }
            }
        }
        if !framed {
        HStack(spacing: 12) {
            Button("Open Ocluso") { run.leave() }.buttonStyle(MainButton()).keyboardShortcut(.defaultAction)
            if !run.apps.isEmpty { Text("Open \(run.apps.formatted(.list(type: .and))) again, so \(run.apps.count == 1 ? "its" : "their") MCP servers get their keys.").font(.ui(size: 13)).foregroundStyle(Theme.warn) }
        }
        .padding(.top, 22)
        }
        if !run.chosen.isEmpty { Text("These keys were in plain text until now. When you have a minute, replace each one.").font(.ui(size: 11.5)).foregroundStyle(Theme.soft).padding(.top, 14) }
        Color.clear.frame(height: 1).task {
            while !Task.isCancelled, use == nil {
                try? await Task.sleep(for: .seconds(3))
                if !Task.isCancelled { await store.refresh() }
            }
        }
    }

    private func card<C: View>(_ title: String, _ text: String, @ViewBuilder _ content: () -> C) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            VStack(alignment: .leading, spacing: 3) {
                Text(title).font(.ui(size: 13, weight: .semibold))
                Text(text).font(.ui(size: 13)).foregroundStyle(Theme.soft).fixedSize(horizontal: false, vertical: true)
            }
            content()
        }
        .padding(16).frame(maxWidth: .infinity, alignment: .leading).card()
    }
}
