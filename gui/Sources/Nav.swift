import SwiftUI

/// Something the main button, Return, a menu or a context menu can do.
struct MenuEntry: Identifiable {
    var id: String { title }
    let title: String
    var symbol = "return" // in search
    var key = "" // shown as a shortcut; the menu bar is what handles it
    var modifiers: NSEvent.ModifierFlags = .command
    var enabled = true
    var destructive = false
    var divider = false // a line above it
    let run: @MainActor () -> Void
    /// "⇧⌘K"
    var shortcut: String { key.isEmpty ? "" : (modifiers.contains(.shift) ? "⇧" : "") + "⌘" + key.uppercased() }
}

/// A suggestion in "Needs you" that is not about a single key's health.
struct Tip: Identifiable {
    let id: String
    let symbol: String
    let title: String
    let short: String // for the list
    let text: String
    let button: String
    var command: String? // the same thing in a terminal
    var hideable = true
    var covers: [String] = [] // suggestions this one stands for
    var bad = false // red: it has stopped working
    /// As one line of Home's list: who or what in bold, then a few words. Without it, the title and `short`.
    var line: (name: String, says: String)?
    let run: @MainActor () -> Void
    func shows(hidden: Set<String>) -> Bool { !hideable || !hidden.contains(id) }
}

/// Where the user is in the main window: page, search and selected row.
@MainActor
final class Nav: ObservableObject {
    static let shared = Nav()

    /// `keys` is what needs you. `vault` is every key. The first five are the main places; the rest sit lower in the sidebar.
    enum Page: String, CaseIterable { case keys = "Needs you", vault = "Keys", activity = "History", alerts = "Alerts", projects = "Projects", integrations = "Agents", mcp = "MCP servers", sealed = "Sealed and Vault", report = "Report", clean = "Clean up", programs = "Programs", breakIn = "Break-in" }
    enum Item: Hashable {
        case ask(String), key(String), tip(String), folder(String), task(String), command(String), tool(String), server(String), health, plain, alert(String), conversation(String), variable(String)
    }
    struct Group: Identifiable {
        var id: String { title }
        let title: String
        let items: [Item]
    }

    private let store = TokenStore.shared

    @Published var page = Page.keys { didSet { if page != oldValue { searching = false; opened = nil } } }
    @Published var query = "" { didSet { if query != oldValue { found = nil; if !query.isEmpty { searching = true; dropCaught() } } } } // typing starts again at the first row
    /// The search panel is open.
    @Published var searching = false { didSet { if !searching { found = nil; query = ""; dropCaught() } } }
    /// The row the arrows chose in it. The first row counts if it is gone.
    @Published private var found: Item?
    /// Under this width the toolbar has an icon for search, and the panel has the field.
    var searchFolded: Bool { width < 860 }
    /// A key pasted into the field: what it seems to be. The key itself waits in `store.caught` and is never shown.
    struct Caught: Equatable { var label: String?; var provider: String?; var name: String?; var dots: String }
    @Published private(set) var caught: Caught?
    var searchPrompt: String { caught?.dots ?? "Search" }
    /// Rises to ask the search field to take the keyboard.
    @Published var focusSearch = 0
    /// Rises to bring the open key's level into view (Key › Level…).
    @Published var showLevel = 0
    /// The row of a key's page to open when the page appears: "who", "where" or "level". Taken once.
    var keyRow: String?
    /// The page that is open on top of the one the rail shows: a key, a folder, an agent. nil is that page itself.
    /// It opens where you are, so Back leads to where you came from.
    @Published var opened: Item?
    /// The window's width, so the toolbar can drop the section names before it overflows.
    @Published var width: CGFloat = 1000
    /// Opened with the global shortcut, so Escape puts it away again.
    var summoned = false
    /// The first-run page's one button.
    @Published var firstStep: MenuEntry?

    /// What History shows. A link sets it with `showHistory`; opening History itself starts afresh.
    struct HistoryFilter: Equatable { var who = "All", event = "All", range = "24h", search = "" }
    @Published var history = HistoryFilter()
    /// The lines whose trace is open there.
    @Published var historyOpen: Set<String> = []

    var q: String { query.trimmingCharacters(in: .whitespaces) }

    // MARK: Rows

    /// What the search panel lists. Nothing while it is closed, so no key acts on a row nobody sees.
    var groups: [Group] {
        guard searching else { return [] }
        let all = caught != nil ? [Group(title: "Same provider", items: sameProvider)] : q.isEmpty ? [Group(title: "Recent", items: recent), Group(title: "Do", items: quick)] : results
        return all.filter { !$0.items.isEmpty }
    }

    var selected: Item? {
        let rows = groups.flatMap(\.items)
        if let f = found, rows.contains(f) { return f }
        return caught == nil ? rows.first : nil // Return adds the pasted key
    }

    /// What the bar at the bottom acts on: the open page, or else the chosen row.
    var current: Item? { opened ?? selected }

    var selectedToken: Token? {
        guard case .key(let n) = current else { return nil }
        return store.tokens.first { $0.name == n }
    }

    /// Everything that needs the user, the most pressing first: an agent that is waiting, a key that
    /// stopped working, something half done, a key that runs out, then suggestions.
    var needs: [Need] {
        let keys = store.tokens.filter { $0.needsAttention && !store.isSnoozed($0) }.sorted { ($0.rank, $0.ends ?? .distantFuture, $0.name) < ($1.rank, $1.ends ?? .distantFuture, $1.name) }
        var t = tips
        var out = store.asks.map(Need.ask)
        out += keys.filter { $0.rank == 0 }.map(Need.key)
        t = Self.together(t, store.plainKeys)
        out += t.filter { !$0.hideable && $0.bad }.map(Need.tip) + t.filter { !$0.hideable && !$0.bad }.map(Need.tip)
        out += keys.filter { $0.rank != 0 }.map(Need.key)
        out += t.filter(\.hideable).map(Need.tip)
        return out
    }

    /// How many things need you: the number Home's headline, the menu bar and the Dock all say. An agent
    /// that is waiting is said in words of its own ("1 waiting"), so it is not in this number.
    var needCount: Int { needs.filter { if case .ask = $0 { return false }; return true }.count }

    /// Keys in shell files, .env files and MCP settings are one thing to the user: keys in plain text.
    /// One card says so, and its button shows every place with its own way out.
    private static func together(_ tips: [Tip], _ n: (shell: Int, env: Int, mcp: Int, files: Int)) -> [Tip] {
        let plain = tips.filter { $0.id == "rc" || $0.id == "mcp" || $0.id == "ssh" || $0.id.hasPrefix("env-") }
        guard plain.count > 1 else { return tips }
        var places: [String] = []
        if n.shell > 0 { places.append("\(n.shell) in shell files") }
        if n.env > 0 { places.append("\(n.env) in .env files") }
        if n.mcp > 0 { places.append("\(n.mcp) in MCP settings") }
        if n.files > 0 { places.append("\(Fmt.count(n.files, "key file"))") }
        let total = n.shell + n.env + n.mcp + n.files
        let one = Tip(id: "plain", symbol: "eye", title: "\(Fmt.count(total, "key")) in plain text", short: places.joined(separator: ", "),
                      text: places.joined(separator: ", ") + ". Any program can read them.", button: "Clean up", command: "ocluso start", covers: plain.map(\.id)) { Nav.shared.open(.plain) }
        var out = tips.filter { t in !plain.contains { $0.id == t.id } }
        out.insert(one, at: 0)
        return out
    }

    /// Keys nothing is wrong with, the one used last first, then the ones never used.
    var working: [Token] {
        store.tokens.filter { !$0.needsAttention }.sorted { a, b in
            let (x, y) = (store.lastUse(of: a.name)?.when ?? .distantPast, store.lastUse(of: b.name)?.when ?? .distantPast)
            return x != y ? x > y : a.name.localizedStandardCompare(b.name) == .orderedAscending
        }
    }

    private var results: [Group] {
        func hit(_ s: String?) -> Bool { s?.localizedCaseInsensitiveContains(q) == true }
        let keys = store.tokens.filter { t in
            hit(t.name) || hit(t.provider) || hit(ProviderStyle.info(t.provider).label) || hit(t.note) || hit(t.storeLabel) || hit(t.last_check?.identity)
                || (t.commands ?? []).contains(where: hit) || t.envLabels.contains(where: hit)
        }.sorted { a, b in // names that start with it first
            let (x, y) = (a.name.lowercased().hasPrefix(q.lowercased()), b.name.lowercased().hasPrefix(q.lowercased()))
            return x != y ? x : a.name.localizedStandardCompare(b.name) == .orderedAscending
        }
        return [
            Group(title: "Keys", items: keys.prefix(6).map { .key($0.name) }),
            Group(title: "Folders", items: store.knownFolders.filter { hit($0.folder) }.prefix(4).map { .folder($0.folder) }),
            Group(title: "Agents", items: agentItems),
            Group(title: "Do", items: commands.filter { hit($0.title) && $0.enabled }.prefix(4).map { .command($0.title) }),
            Group(title: "Activity", items: store.tasks.filter { $0.matches(q) }.prefix(4).map { .task($0.id) }),
        ]
    }

    /// Agents, the terminal and MCP servers the search names, what is missing first.
    private var agentItems: [Item] {
        func hit(_ s: String...) -> Bool { s.contains { $0.localizedCaseInsensitiveContains(q) } }
        let tools = store.tools.filter { hit($0.name, $0.id == "shell" ? "Terminal" : "") }, servers = (store.integrations?.mcp_servers ?? []).filter { hit($0.server, $0.app ?? "") }
        let setup: [Item] = !store.problems.isEmpty && hit("Your setup") ? [.health] : []
        return Array((setup + servers.filter { $0.status == "exposed" }.map { .server($0.id) } + tools.filter { $0.status != "not_installed" }.map { .tool($0.id) }
            + servers.filter { $0.status != "exposed" }.map { .server($0.id) } + tools.filter { $0.status == "not_installed" }.map { .tool($0.id) }).prefix(4))
    }

    // MARK: The search panel

    /// Keys and folders opened lately, as "key:NAME" and "folder:PATH".
    private var recentIDs = UserDefaults.standard.stringArray(forKey: "recentlyOpened") ?? []
    private var recent: [Item] {
        recentIDs.compactMap { id in
            if id.hasPrefix("key:") { let n = String(id.dropFirst(4)); return store.tokens.contains { $0.name == n } ? .key(n) : nil }
            return .folder(String(id.dropFirst(7)))
        }.prefix(4).map { $0 }
    }
    private func remember(_ i: Item) {
        let id: String
        switch i { case .key(let n): id = "key:" + n; case .folder(let f): id = "folder:" + f; default: return }
        recentIDs = Array(([id] + recentIDs.filter { $0 != id }).prefix(8))
        UserDefaults.standard.set(recentIDs, forKey: "recentlyOpened")
    }
    private var quick: [Item] {
        let want = ["Add Key…", "Check All Keys", "Pause All Agents", "Resume All Agents"]
        return commands.filter { want.contains($0.title) && $0.enabled }.map { .command($0.title) }
    }
    private var sameProvider: [Item] {
        guard let p = caught?.provider, !["", "custom"].contains(p) else { return [] }
        return store.tokens.filter { $0.provider == p && $0.canReplace }.prefix(4).map { .key($0.name) }
    }

    func openSearch() {
        guard !store.presenting else { return }
        searching = true
        focusSearch += 1
    }

    /// A row of the panel: a key, folder or agent opens, a command runs. With a pasted key, a key is replaced by it.
    func openFound(_ i: Item) {
        if caught != nil, case .key(let n) = i, let t = store.tokens.first(where: { $0.name == n }) {
            let key = store.caught
            open(i)
            store.caught = key
            store.sheet = .rotate(t)
            return
        }
        if case .command(let title) = i { let c = commands.first { $0.title == title }; searching = false; c?.run(); return }
        open(i)
    }

    /// A key was pasted: it goes nowhere until the user says so. Only what it is for is looked up, over stdin.
    func catchKey(_ key: String) {
        query = ""
        searching = true
        store.caught = key
        let head = key.range(of: #"^[A-Za-z]{2,8}[_-]"#, options: .regularExpression).map { String(key[$0]) } ?? ""
        caught = Caught(dots: head + String(repeating: "\u{2022}", count: 16))
        Task {
            let d: DetectResponse? = await CLI.run(["_detect"], stdin: key, timeout: 10).json()
            guard caught != nil, store.caught == key else { return }
            caught = Caught(label: d?.label, provider: d?.provider, name: d?.name, dots: caught!.dots)
            try? await Task.sleep(for: .seconds(60)) // not held for longer than it takes to decide
            if store.caught == key { searching = false }
        }
    }
    func addCaught() {
        let key = store.caught
        searching = false
        store.caught = key
        store.sheet = .add
    }
    private func dropCaught() {
        guard caught != nil else { return }
        caught = nil
        store.caught = ""
    }

    // MARK: Moving around

    /// Opens `i` on top of the page you are on, so Back leads to where you came from.
    /// What lives on one page only (a row in Activity, a card on Home) goes to that page.
    func open(_ i: Item) {
        if i == .plain { return go(.clean) }
        switch i {
        case .task(let id):
            let t = store.tasks.first { $0.id == id }
            let e = t?.entries.first { $0.ref != nil } ?? t?.entries.first
            return showHistory(actor: t?.actor, search: e?.command ?? "", open: e?.id)
        case .ask, .tip, .command: page = .keys
        default: break
        }
        searching = false
        remember(i)
        switch i {
        case .key, .folder, .tool, .server, .health, .alert, .conversation, .variable: opened = i
        default: opened = nil
        }
    }
    func close() { opened = nil; focusSearch += 1 }

    /// The rail: to a page itself, also from something open on top of it.
    func go(_ p: Page) {
        page = p
        searching = false
        opened = nil
        if p == .activity { history = HistoryFilter(); historyOpen = [] }
        focusSearch += 1
    }

    /// History, showing only what a link is about; `open` is the line whose trace is open.
    func showHistory(actor: String? = nil, event: String = "All", range: String = "24h", search: String = "", open line: String? = nil) {
        go(.activity)
        history = HistoryFilter(who: actor.map(Self.historyName) ?? "All", event: event, range: range, search: search)
        historyOpen = line.map { [$0] } ?? []
    }
    /// An actor as History's filter spells it.
    static func historyName(_ actor: String) -> String { actor == "human" ? "You" : Agents.label(actor) }

    func move(_ step: Int) {
        let rows = groups.flatMap(\.items)
        guard !rows.isEmpty else { return }
        let at = selected.flatMap { rows.firstIndex(of: $0) } ?? 0
        found = rows[min(max(at + step, 0), rows.count - 1)]
    }

    /// Escape: close the search, then what is open, then back to the section an older page sits in,
    /// then Home, then what is open on it, then put a summoned window away.
    func escape() {
        if searching { searching = false } else if opened != nil { close() } else if isSubpage { go(section: section) } else if page != .keys { go(section: .home) } else if HomeState.shared.close() {} else if summoned { NSApp.hide(nil) }
    }

    /// The setup has the window to itself until the user leaves it.
    func firstRun(_ store: TokenStore, _ setup: SetupRun) -> Bool {
        (store.tokens.isEmpty && !setup.skipped || setup.active) && store.asks.isEmpty && store.loadState == .loaded && page == .keys && opened == nil && q.isEmpty
    }

    // MARK: Doing things

    /// What Return and the main button do for a key.
    func mainAction(_ t: Token) -> MenuEntry {
        if !t.hasValue, store.canSignIn(t), t.needsAttention || t.isUnverified {
            return MenuEntry(title: "Sign in", enabled: !store.busy) { [store] in Task { await store.signIn(t) } }
        }
        if t.isElsewhere, !t.writesElsewhere, t.needsAttention { return changedAction(t) }
        switch store.replaceStage(t) {
        case .stored: return MenuEntry(title: "Finish") { [store] in store.sheet = .rotate(t) }
        case .started: return MenuEntry(title: "Continue") { [store] in store.sheet = .rotate(t) }
        case .none: break
        }
        if let k = t.key_file { return t.needsAttention && !k.isSSH ? MenuEntry(title: "Replace") { Self.replaceFile(t) } : (opened == nil ? MenuEntry(title: "Open") { [weak self] in self?.open(.key(t.name)) } : MenuEntry(title: "Edit") { [store] in store.sheet = .edit(t) }) }
        if t.isUnverified, !KeyWords.hasCheck(t) { return MenuEntry(title: "Edit") { [store] in store.sheet = .edit(t) } } // to say what it is for
        if !t.canReplace || t.isUnverified {
            return MenuEntry(title: "Check", enabled: !store.busy) { [store] in Task { await store.check(t.name) } }
        }
        // Nothing is wrong with it: on the board, Return opens it.
        if !t.needsAttention, opened == nil { return MenuEntry(title: "Open") { [weak self] in self?.open(.key(t.name)) } }
        return MenuEntry(title: "Replace") { [store] in store.sheet = .rotate(t) }
    }

    /// For a key kept in another manager: the user changes it there, and Ocluso checks the new value.
    private func changedAction(_ t: Token) -> MenuEntry {
        MenuEntry(title: "I've changed it", enabled: !store.busy) { [store] in
            Task {
                let r = await store.perform(["rotate", t.name, "--check"])
                guard r.ok, let now = store.tokens.first(where: { $0.name == t.name }) else { return store.failed(r.message) }
                let c = CheckResponse(recorded: now)
                if c.passed { store.succeeded(c.summary) } else { store.failed(c.summary) }
            }
        }
    }

    var mainAction: MenuEntry? {
        switch current {
        case .key(let n): return store.tokens.first { $0.name == n }.map { mainAction($0) }
        case .tip(let id): return tips.first { $0.id == id }.map { t in MenuEntry(title: t.button, run: t.run) }
        case .ask: return nil // answered in its own field
        case .command(let title): return commands.first { $0.title == title }.map { c in MenuEntry(title: "Go", enabled: c.enabled) { [weak self] in self?.query = ""; c.run() } }
        case .folder(let f): return opened == nil ? MenuEntry(title: "Open") { [weak self] in self?.open(.folder(f)) } : MenuEntry(title: "Show in Finder") { Self.reveal(f) }
        case .task(let id):
            return MenuEntry(title: "Show in History") { [weak self] in self?.open(.task(id)) }
        case .tool(let id): return store.tools.first { $0.id == id }.flatMap { toolAction($0) } ?? (opened == nil ? MenuEntry(title: "Open") { [weak self] in self?.open(.tool(id)) } : nil)
        case .server(let id): return store.integrations?.mcp_servers?.first { $0.id == id }.flatMap { serverAction($0) }
        case .health: return MenuEntry(title: "Check again", enabled: !store.busy) { [store] in Task { await store.retry() } }
        case .plain, .alert, .conversation, .variable: return nil
        case nil: return page == .keys && store.tokens.isEmpty && store.loadState == .loaded && q.isEmpty ? firstStep : nil
        }
    }

    func toolAction(_ t: IntegrationsResponse.Tool) -> MenuEntry? {
        if t.automatic == false { // connected by hand, with what the CLI says to paste or run
            guard t.status == "missing" || t.status == "partial", let text = t.snippet ?? t.fix, !text.isEmpty else { return nil }
            return MenuEntry(title: t.snippet == nil ? "Copy command" : "Copy setting") { [store] in
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(text, forType: .string)
                store.succeeded(t.snippet == nil ? "Copied. Run it in a terminal" : "Copied. Paste it into \(t.name)'s settings file")
            }
        }
        switch t.status {
        case "missing", "partial":
            if t.only == nil, let n = t.note, !n.isEmpty { return nil } // the page says what to do by hand
            return MenuEntry(title: t.status == "missing" ? "Connect" : "Repair") { [store] in store.sheet = t.only == nil ? .agents : .connect(t) }
        case "connected": return MenuEntry(title: "Review") { [store] in store.sheet = t.id == "shell" ? .agents : .connect(t) }
        default: return nil
        }
    }

    func serverAction(_ s: IntegrationsResponse.Server) -> MenuEntry? {
        switch s.status {
        case "exposed" where s.move != nil: return MenuEntry(title: "Move into Ocluso") { [store] in store.sheet = .moveMCP(s) }
        case "protected": return s.tokens?.first.flatMap { n in store.tokens.contains { $0.name == n } ? MenuEntry(title: "Show the key") { [weak self] in self?.open(.key(n)) } : nil }
        default: return s.file.map { f in MenuEntry(title: "Show the file") { Self.reveal(f) } }
        }
    }

    func runMain() {
        if searching {
            if let s = selected { return openFound(s) }
            if caught != nil { addCaught() }
            return
        }
        guard !store.presenting, let a = mainAction, a.enabled else { return }
        a.run()
    }

    static func replaceFile(_ t: Token) {
        guard let u = AppCommands.chooseFile("Choose the new key file for \(t.name)") else { return }
        TokenStore.shared.show(.key(t.name), sheet: .keep(path: u.path, replacing: t))
    }
    /// Writes the key to disk in plain text, where the user says.
    static func putBack(_ t: Token, _ k: KeyFileInfo) {
        let p = NSSavePanel()
        p.message = "This writes \(t.name) to disk in plain text. Ocluso keeps its copy too."
        p.prompt = "Write File"
        p.nameFieldStringValue = k.file
        p.showsHiddenFiles = true
        if let from = k.from { p.directoryURL = URL(fileURLWithPath: from).deletingLastPathComponent() }
        guard p.runModal() == .OK, let u = p.url else { return }
        Task {
            let r = await TokenStore.shared.perform(["keep", "--back", t.name, u.path, "--yes", "--json"])
            if r.ok { TokenStore.shared.succeeded("Wrote \(u.lastPathComponent)"); await TokenStore.shared.refreshKeyFiles() } else { TokenStore.shared.failed(r.message) }
        }
    }

    static func reveal(_ path: String) { NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: Folder.full(path))]) }

    /// Everything that can be done with a key, most likely first.
    func actions(_ t: Token) -> [MenuEntry] {
        let noCLI = store.loadState == .cliMissing
        var out: [MenuEntry] = []
        if t.canReplace { out.append(MenuEntry(title: "Replace…", key: "r", modifiers: [.command, .shift], enabled: !noCLI) { [store] in store.show(.key(t.name), sheet: .rotate(t)) }) }
        if let k = t.key_file {
            if !k.isSSH { out.append(MenuEntry(title: "Replace with a File…", enabled: !noCLI) { Self.replaceFile(t) }) }
            if k.isSSH, let from = k.from { out.append(MenuEntry(title: "Replace with a New Key…", enabled: !noCLI) { [store] in store.show(.key(t.name), sheet: .newSSH(old: from, name: t.name, resume: nil)) }) }
            out.append(MenuEntry(title: "Put the File Back…", enabled: !noCLI) { Self.putBack(t, k) })
        }
        if t.isElsewhere { out.append(changedAction(t)) }
        if store.canSignIn(t) { out.append(MenuEntry(title: "Sign In…", enabled: !store.busy) { [store] in Task { await store.signIn(t) } }) }
        if t.key_file == nil { out.append(MenuEntry(title: "Check", key: "k", enabled: !store.busy && !noCLI) { [store] in Task { await store.check(t.name) } }) }
        if store.canCopy(t) { out.append(MenuEntry(title: "Copy for \(Clipboard.seconds) Seconds", key: "c", modifiers: [.command, .shift]) { [store] in Task { await store.copy(t) } }) }
        out.append(MenuEntry(title: "Edit…", key: "e", enabled: !noCLI) { [store] in store.show(.key(t.name), sheet: .edit(t)) })
        if t.hasValue, t.key_file == nil, !t.asksTouchID, (t.login ?? "").isEmpty {
            if t.isElsewhere || t.inOnePassword { out.append(MenuEntry(title: "Keep in macOS Keychain", enabled: !store.busy && !noCLI) { [store] in Task { await store.move(t, to: "keychain") } }) }
            else if store.sources.contains(where: { $0.id == "op" && $0.installed == true }) { out.append(MenuEntry(title: "Move to 1Password", enabled: !store.busy && !noCLI) { [store] in Task { await store.move(t, to: "1password") } }) }
            // The place chosen for added keys. Others may read there, so it asks first.
            if !t.isElsewhere, let at = store.keepAt { out.append(MenuEntry(title: "Move to \(Token.managerLabel(at))…", enabled: !store.busy && !noCLI) { [store] in store.show(.key(t.name)); store.movingAway = t }) }
        }
        if t.hasValue, t.key_file == nil, (t.login ?? "").isEmpty { out.append(MenuEntry(title: "Send to Kubernetes…", enabled: !noCLI) { [store] in store.show(.key(t.name), sheet: .sendKube(t)) }) }
        if t.hasValue, !t.isElsewhere {
            out.append(MenuEntry(title: t.asksTouchID ? "Stop Asking for Touch ID" : "Ask for Touch ID Every Time", enabled: !store.busy && !noCLI) { [store] in Task { await store.setTouchID(t, !t.asksTouchID) } })
        }
        if let page = ProviderStyle.tokenPage(t) {
            out.append(MenuEntry(title: "Open \(page.host() ?? "Provider's Page")", divider: true) { NSWorkspace.shared.open(page) })
        }
        out.append(MenuEntry(title: "Show in History", divider: ProviderStyle.tokenPage(t) == nil) { [weak self] in self?.showHistory(search: t.name) })
        out.append(MenuEntry(title: "Delete…", enabled: !noCLI, destructive: true, divider: true) { [store] in store.show(.key(t.name)); store.deleting = t })
        return out
    }

    /// Actions that are not about one row. Also found by searching.
    var commands: [MenuEntry] {
        let ok = store.loadState != .cliMissing
        func sheet(_ title: String, _ s: SheetKind, _ symbol: String = "return", key: String = "", enabled: Bool = true) -> MenuEntry {
            MenuEntry(title: title, symbol: symbol, key: key, enabled: ok && enabled) { [store] in store.show(sheet: s) }
        }
        return [
            sheet("Add Key…", .add, "plus", key: "n"),
            sheet("New SSH Key…", .newSSH(old: nil, name: nil, resume: nil)),
            MenuEntry(title: "Check All Keys", symbol: "checkmark", key: "k", modifiers: [.command, .shift], enabled: ok && !store.busy && !store.tokens.isEmpty) { [store] in Task { await store.check() } },
            store.canConvert ? MenuEntry(title: "Import a .env File…", key: "o", enabled: ok) { [store] in if let url = AppCommands.chooseFile("Choose a .env file") { store.show(sheet: .convert(url)) } } : nil,
            MenuEntry(title: "Import from a File…", enabled: ok) { [store] in if let url = AppCommands.chooseFile() { store.show(sheet: .importFile(url)) } },
            MenuEntry(title: "Import a Key File…", enabled: ok) { [store] in if let url = AppCommands.chooseFile("Choose an SSH key, .pem, .p8, .p12 or service account") { store.show(sheet: .keep(path: url.path, replacing: nil)) } },
            sheet("Import from Shell Files…", .importRC),
            sheet("Add AWS Profile…", .awsProfile, enabled: !store.awsProfiles.isEmpty),
            sheet("Connect Agents…", .agents),
            sheet("Send Activity to a Log Tool…", .sendLog, enabled: store.logTo != nil),
            MenuEntry(title: "Set Up This Mac…", enabled: ok) { SetupRun.shared.reopen() },
            MenuEntry(title: PauseState.shared.all == nil ? "Pause All Agents" : "Resume All Agents", symbol: "pause", enabled: ok && !store.tokens.isEmpty) { Task { await PauseState.shared.toggleAll() } },
            MenuEntry(title: "Break-In: Revoke Keys…", enabled: ok) { [weak self] in self?.store.show(); self?.go(.breakIn) },
        ].compactMap { $0 }
    }

    /// Command-period: a native menu, so arrows, typing and VoiceOver work as usual.
    func popUpActions(at point: NSPoint? = nil) {
        guard !store.presenting, let w = NSApp.keyWindow ?? Self.mainWindow, let v = w.contentView else { return }
        let menu = NSMenu()
        menu.autoenablesItems = false
        if let t = selectedToken { actions(t).forEach { menu.add($0) } }
        for (i, c) in commands.enumerated() {
            var c = c
            c.divider = i == 0 && !menu.items.isEmpty
            menu.add(c)
        }
        let size = menu.size
        // Above the bar at the bottom right, or under the button that was clicked.
        let p = point ?? NSPoint(x: v.bounds.maxX - size.width - 24, y: v.isFlipped ? 64 : v.bounds.maxY - 64)
        menu.popUp(positioning: nil, at: p, in: v)
    }

    static var mainWindow: NSWindow? { NSApp.windows.first { $0.identifier?.rawValue.hasPrefix("main") == true } }

    // MARK: Suggestions

    /// Also the ones the user asked not to be reminded of: their buttons still work elsewhere.
    var allTips: [Tip] {
        guard store.loadState != .cliMissing else { return [] }
        var out: [Tip] = SafetySwitches.shared.tips // first: while one is off, nothing else may tell you
        for t in store.tokens where !t.needsAttention && store.replaceStage(t) == .stored { // others show it on their own row
            let unsure = KeyWords.unconfirmed(t)
            out.append(Tip(id: "revoke-\(t.name)", symbol: "key.slash", title: unsure ? "Check the new \(t.name)" : "Revoke the old \(t.name)", short: unsure ? "It isn't confirmed yet" : "The new one is stored",
                           text: unsure ? "You replaced \(t.name), but no check has confirmed the new key. Keep the old one until it works." : "You replaced \(t.name), but the old key may still work. Revoke it where you made it.", button: "Finish", hideable: false) { [store] in store.sheet = .rotate(t) })
        }
        if let mine = CLI.binaryPath, mine != CLI.bundledPath, let v = CLI.version(mine), let app = CLI.bundledPath.flatMap({ CLI.version($0) }), v.compare(app, options: .numeric) == .orderedAscending {
            out.append(Tip(id: "old-cli", symbol: "arrow.up.circle", title: "Update the ocluso command", short: "\(v) is older than this app",
                           text: "This app came with ocluso \(app), but \(Folder.short(mine)) is \(v). Some things here need the newer one.", button: "Copy command", command: mine.contains("/.local/") ? "./install.sh" : "brew upgrade ocluso") { [store] in
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(mine.contains("/.local/") ? "./install.sh" : "brew upgrade ocluso", forType: .string)
                store.succeeded("Copied. Run it in a terminal")
            })
        }
        out += Updates.shared.tips
        out += HotTalk.now(store).map(\.tip)
        out += AlertWatch.shared.tips
        out += projectTips
        out += SetupFix.tips(store.problems + store.notes)
        out += Logins.shared.tips
        let exposed = (store.integrations?.mcp_servers ?? []).filter { $0.status == "exposed" }
        if let first = exposed.first {
            let one = exposed.count == 1
            out.append(Tip(id: "mcp", symbol: "eye", title: one ? "\(first.title): plain key" : "\(exposed.count) MCP servers have plain keys", short: one ? (first.appName.map { "MCP server in \($0)" } ?? "MCP server") : exposed.prefix(3).map(\.title).joined(separator: ", "),
                           text: "\(one ? "Its key is" : "Their keys are") in a settings file that any program can read, agents included.",
                           button: "Show", command: "ocluso mcp-keys") { [weak self] in self?.open(.server(first.id)) })
        }
        if !store.rcFindings.isEmpty {
            let n = store.rcFindings.count, files = Set(store.rcFindings.map { Folder.short($0.file) }).sorted()
            out.append(Tip(id: "rc", symbol: "terminal", title: "\(Fmt.count(n, "key")) in your shell files", short: files.joined(separator: ", "),
                           text: "Every program you start gets \(n == 1 ? "it" : "them"), agents included. Moved, only the commands you choose do.",
                           button: "Move", command: "ocluso start") { [store] in store.sheet = .importRC })
        }
        for (folder, files) in store.envFiles.sorted(by: { $0.key < $1.key }) {
            let plain = files.flatMap { $0.plain ?? [] }
            guard !plain.isEmpty else { continue }
            if store.canConvert, let f = files.first(where: { $0.plain?.contains { ($0.reason ?? "").isEmpty } == true }) {
                out.append(Tip(id: "env-\(folder)", symbol: "doc.text", title: "\(Fmt.count(plain.count, "key")) in \(Outside.name(folder, max: 50))", short: files.filter { $0.plain?.isEmpty == false }.map { ($0.file as NSString).lastPathComponent }.joined(separator: ", "),
                               text: "Converted, the file keeps only \(plain.count == 1 ? "the key's name" : "the keys' names") and your commands work as before.", button: "Convert", command: "ocluso convert \(Folder.quoted(f.file))") { [store] in store.sheet = .convert(URL(fileURLWithPath: Folder.full(f.file))) })
                continue
            }
            out.append(Tip(id: "env-\(folder)", symbol: "doc.text", title: "\(Fmt.count(plain.count, "key")) in \(Outside.name(folder, max: 50))", short: files.filter { $0.plain?.isEmpty == false }.map { ($0.file as NSString).lastPathComponent }.joined(separator: ", "),
                           text: "The .env file there holds \(plain.count == 1 ? "it" : "them") as plain text.", button: "Show") { [weak self] in self?.open(.folder(folder)) })
        }
        // "left out" is their own choice (`ocluso setup`, "leave my terminal as it is"): nothing to suggest.
        if let s = store.setupStatus["shell"], s != "set up", s != "n/a", s != "left out", !store.tokens.isEmpty {
            out.append(Tip(id: "shell", symbol: "terminal", title: "Connect your terminal", short: "Then commands get their keys",
                           text: "Then gh, tofu and the like get their keys by themselves. You see every change first.", button: "Connect", command: "ocluso setup") { [store] in store.sheet = .agents })
        }
        let agents = store.tools.filter { $0.id != "shell" && $0.status != "not_installed" }.compactMap { store.setupStatus[$0.id] }
        if !store.tokens.isEmpty, !agents.isEmpty, !agents.contains("set up"), agents.contains(where: { $0 != "n/a" }) {
            out.append(Tip(id: "agents", symbol: "sparkles", title: "Connect your AI agents", short: "They use keys without being shown them",
                           text: "Then they use your keys without being shown one.", button: "Connect", command: "ocluso setup") { [store] in store.sheet = .agents })
        }
        for f in store.downloads.prefix(3) {
            out.append(Tip(id: "file-\(f.path)", symbol: KeyFileInfo.symbol(f.kind), title: "A key is in \(f.folder)", short: Outside.name(f.file, max: 50),
                           text: "\(Outside.name(f.file, max: 50)), \(f.label). Any program can read it.", button: "Store", command: "ocluso keep \(Folder.quoted(f.path))") { [store] in store.sheet = .keep(path: f.path, replacing: nil) })
        }
        if let f = store.openSSH.first {
            let n = store.openSSH.count
            out.append(Tip(id: "ssh", symbol: "key.horizontal", title: n == 1 ? "\(f.file) has no passphrase" : "\(n) SSH keys without a passphrase", short: store.openSSH.map(\.file).joined(separator: ", "),
                           text: "Any program can copy \(n == 1 ? "it" : "them"). Kept in Ocluso, ssh and git work as before and nothing gets the key.", button: n == 1 ? "Protect" : "Show", command: "ocluso keep \(Folder.quoted(f.path))") { [weak self, store] in if n == 1 { store.sheet = .keep(path: f.path, replacing: nil) } else { self?.go(.clean) } })
        }
        // A copy somewhere else still has the key from before it was replaced.
        for t in store.tokens {
            let old = t.oldCopies
            if old.contains(where: { $0.secret != nil }) {
                let places = old.filter { $0.secret != nil }.map(\.place)
                out.append(Tip(id: "copy-\(t.name)", symbol: "arrow.triangle.2.circlepath", title: "Old \(t.name) \(places.allSatisfy { $0.hasPrefix("github:") } ? "on GitHub" : places.allSatisfy { $0.hasPrefix("k8s:") } ? "in Kubernetes" : places.count == 1 ? "in another place" : "in \(places.count) places")", short: places.map { Outside.text($0, max: 40) }.joined(separator: ", "),
                               text: "You replaced \(t.name), but \(places.count == 1 ? "the copy" : "\(places.count) copies") there still \(places.count == 1 ? "has" : "have") the old one.", button: "Update", command: "ocluso send \(t.name)", hideable: false) { [store] in
                    Task {
                        let r = await store.perform(["send", t.name])
                        if r.ok { store.succeeded("Updated the copies of \(t.name)") } else { store.failed(r.message) }
                    }
                })
            }
            for c in old where c.secret == nil {
                out.append(Tip(id: "copy-\(t.name)-\(c.place)", symbol: "arrow.triangle.2.circlepath", title: "\(Outside.text(c.place, max: 30)) has the old \(t.name)", short: "Change it there",
                               text: "You replaced \(t.name). Paste the new one into \(Outside.text(c.place, max: 40)) yourself, then say so here.", button: "I've changed it", command: nil, hideable: false) { [store] in
                    Task {
                        let r = await store.perform(["send", t.name, "--by-hand", c.place])
                        if r.ok { store.succeeded("Noted") } else { store.failed(r.message) }
                    }
                })
            }
        }
        // A command with a key failed today, and the key hasn't been checked since.
        var failedWith: [String: AuditEntry] = [:]
        for e in store.activity where e.event == "access" && e.exit != nil && e.exit != "exit 0" { // newest first
            if let n = e.tokens?.first, failedWith[n] == nil { failedWith[n] = e }
        }
        for (name, e) in failedWith.sorted(by: { $0.value.time > $1.value.time }).prefix(2) {
            guard let t = store.tokens.first(where: { $0.name == name }), !t.needsAttention, (t.last_check?.at ?? .distantPast) < e.time, KeyWords.hasCheck(t) || !t.hasValue else { continue }
            let cmd = Outside.text(e.command ?? "A command", max: 40)
            out.append(Tip(id: "failed-\(name)-\(Int(e.time.timeIntervalSince1970))", symbol: "exclamationmark.triangle.fill", title: "\(cmd) failed", short: "It used \(name)",
                           text: "It ended with \(e.exit ?? "an error") \(Fmt.ago(e.time)). That may have nothing to do with \(name): a check tells.", button: "Check \(name)", command: "ocluso check \(name)") { [store] in Task { await store.check(name) } })
        }
        // Agents on this Mac that aren't connected, when others are: one card for all of them.
        let off = store.tools.filter { $0.id != "shell" && $0.automatic != false && ($0.status == "missing" || $0.status == "partial") }
        if agents.contains("set up"), let first = off.first {
            let names = off.map(\.name).formatted(.list(type: .and))
            let one = off.count == 1 ? toolAction(first) : nil
            let run: @MainActor () -> Void = { [store] in if let one { one.run() } else { store.sheet = .agents } }
            out.append(Tip(id: "tools-" + off.map(\.id).joined(separator: "-"), symbol: "sparkles", title: off.count == 1 ? "\(first.name) isn't connected" : "\(off.count) agents aren't connected", short: names,
                           text: off.count == 1 ? "Connected, it uses your keys without being shown one." : "\(names). Connected, they use your keys without being shown one.", button: "Connect", command: "ocluso setup", run: run))
        }
        return out
    }
    /// A folder whose key list waits for your approval, or lists keys ocluso doesn't have.
    private var projectTips: [Tip] {
        store.projects.filter { $0.kind == "folder" }.flatMap { p -> [Tip] in
            let name = Outside.name(Folder.name(p.path), max: 50), open = { @MainActor [weak self] in self?.open(.folder(p.path)); return }
            var out: [Tip] = []
            if p.state == "untrusted" || p.state == "changed" {
                let new = p.state == "untrusted"
                out.append(Tip(id: "project-\(p.path)", symbol: "folder", title: new ? "\(name) wants \(Fmt.count(p.tokens.count, "key"))" : "\(name)\u{2019}s key list changed", short: "waits for your approval",
                               text: p.tokens.joined(separator: ", "), button: "Review", command: "ocluso trust", hideable: false,
                               line: (name, new ? "lists keys you haven\u{2019}t approved" : "changed its key list since you approved it"), run: open))
            }
            if let k = p.notStored.first {
                let one = p.notStored.count == 1
                out.append(Tip(id: "missing-\(p.path)", symbol: "folder", title: "\(name) lists \(one ? "a key" : "\(p.notStored.count) keys") you don\u{2019}t have", short: p.notStored.joined(separator: ", "),
                               text: p.notStored.joined(separator: ", "), button: one ? "Add" : "Show",
                               line: (name, one ? "lists \(Outside.name(k, max: 60)), which Ocluso doesn\u{2019}t have" : "lists \(p.notStored.count) keys Ocluso doesn\u{2019}t have")) { [store] in if one { store.show(sheet: .addNamed(k)) } else { open() } })
            }
            return out
        }
    }

    var tips: [Tip] { allTips.filter { $0.shows(hidden: store.hiddenTips) } }
}

extension TokenStore {
    /// Tools from `ocluso integrations`, or from `setup --status` in an older CLI.
    var tools: [IntegrationsResponse.Tool] {
        if let t = integrations?.tools { return t }
        return [("shell", "Terminal"), ("claude", "Claude Code"), ("codex", "Codex"), ("cursor", "Cursor")].compactMap { id, name in
            guard let s = setupStatus[id] else { return nil }
            let status = s == "set up" ? "connected" : (s == "n/a" ? "not_installed" : (s.hasPrefix("partial") ? "partial" : "missing"))
            return .init(id: id, name: name, status: status, automatic: true)
        }
    }
}

// MARK: - Native menus

private final class MenuTarget: NSObject {
    let run: @MainActor () -> Void
    init(_ run: @escaping @MainActor () -> Void) { self.run = run }
    @objc func fire() { let run = run; Task { @MainActor in run() } } // after the menu has closed
}

extension NSMenu {
    func add(_ e: MenuEntry) {
        if e.divider { addItem(.separator()) }
        let target = MenuTarget(e.run)
        let i = NSMenuItem(title: e.title, action: #selector(MenuTarget.fire), keyEquivalent: e.key)
        i.keyEquivalentModifierMask = e.modifiers
        i.target = target
        i.representedObject = target // the item keeps it alive
        i.isEnabled = e.enabled
        addItem(i)
    }
}

/// The same entries as a SwiftUI context menu.
struct MenuItems: View {
    let entries: [MenuEntry]
    var body: some View {
        ForEach(entries) { e in
            if e.divider { Divider() }
            Button(e.title, role: e.destructive ? .destructive : nil, action: e.run).disabled(!e.enabled)
        }
    }
}
