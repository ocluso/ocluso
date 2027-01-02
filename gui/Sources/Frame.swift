import SwiftUI

// The main window's frame (APP_DESIGN.md §3): a native unified toolbar with the four sections,
// Simple or Detailed, search and one main button. No sidebar.

extension Nav {
    /// The four places in the toolbar. The older pages each sit under one of them until they are replaced.
    enum Section: String, CaseIterable, Identifiable {
        case home = "Home", projects = "Projects", keys = "Keys", agents = "Agents"
        var id: String { rawValue }
        var symbol: String {
            switch self {
            case .home: return "house"
            case .projects: return "folder"
            case .keys: return "key"
            case .agents: return "sparkles"
            }
        }
        /// The page the section opens on.
        var root: Page {
            switch self {
            case .home: return .keys
            case .projects: return .projects
            case .keys: return .vault
            case .agents: return .integrations
            }
        }
        var shortcut: KeyEquivalent { KeyEquivalent(Character("\((Self.allCases.firstIndex(of: self) ?? 0) + 1)")) }
    }

    var section: Section {
        switch page {
        case .keys, .activity, .alerts: return .home
        case .vault, .clean, .programs, .breakIn, .sealed, .report: return .keys
        case .projects: return .projects
        case .integrations, .mcp: return .agents
        }
    }

    /// An older page reached from a section, which shows the way back to it.
    var isSubpage: Bool { page != section.root }

    func go(section s: Section) { go(s.root) }

    /// The section shows its new Detailed picture rather than its older page.
    var mapShown: Bool {
        guard opened == nil else { return false }
        return [.keys, .vault, .projects, .integrations].contains(page)
    }
}

extension Nav {
    /// The page has a timeline as well as its cards, so the switch in the toolbar changes something.
    var hasTimeline: Bool {
        switch opened {
        case nil: return [.keys, .vault, .projects, .integrations, .mcp].contains(page)
        case .key, .folder, .tool, .server, .conversation, .alert: return true
        default: return false
        }
    }
}

/// Simple shows cards and sentences; Detailed shows lanes and lines. One setting for every screen.
enum ViewMode: String {
    case simple, detailed
    static let key = "viewMode"
    /// Words first (decided 21 Dec 2026): cards and sentences are what every page opens on. The lanes and
    /// lines stay one click away until each page shows them for the one thing you open.
    static let standard = ViewMode.simple
    /// The one-time "Switch to Simple" hint has been answered.
    static let hintKey = "simpleHintDone"
    /// Set once the reset below has run.
    static let movedKey = "wordsFirstMoved"
    /// Before words first, the timeline was what every page opened on, so a stored "detailed" from then is
    /// the old default and not a choice. It is cleared once, at the first start of a build that has words
    /// first; whatever is chosen after that stays.
    static func moveToWordsFirst(_ d: UserDefaults = .standard) {
        guard !d.bool(forKey: movedKey) else { return }
        d.set(true, forKey: movedKey)
        if d.string(forKey: key) == ViewMode.detailed.rawValue { d.removeObject(forKey: key) }
    }
}

// MARK: - Toolbar

/// The toolbar's content, left to right after the window buttons.
struct MainToolbar: ToolbarContent {
    @ObservedObject var store: TokenStore
    @ObservedObject var nav: Nav

    // As drawn on the canvas: each control has its own field-coloured shape, so macOS 26's glass
    // behind toolbar items is turned off.
    var body: some ToolbarContent {
        if #available(macOS 26.0, *) {
            ToolbarItem(placement: .navigation) { SectionSwitch(store: store, nav: nav).padding(.leading, 12) }.sharedBackgroundVisibility(.hidden)
            ToolbarSpacer(.flexible)
            ToolbarItem(placement: .primaryAction) { ViewModeSwitch(nav: nav) }.sharedBackgroundVisibility(.hidden)
            ToolbarItem(placement: .primaryAction) { SettingsGear() }.sharedBackgroundVisibility(.hidden)
            ToolbarItem(placement: .primaryAction) { ToolbarSearch(nav: nav, busy: store.busy) }.sharedBackgroundVisibility(.hidden)
            ToolbarItem(placement: .primaryAction) { MainActionButton(store: store, section: nav.section) }.sharedBackgroundVisibility(.hidden)
        } else {
            ToolbarItem(placement: .navigation) { SectionSwitch(store: store, nav: nav).padding(.leading, 12) }
            ToolbarItem(placement: .primaryAction) { ViewModeSwitch(nav: nav) }
            ToolbarItem(placement: .primaryAction) { SettingsGear() }
            ToolbarItem(placement: .primaryAction) { ToolbarSearch(nav: nav, busy: store.busy) }
            ToolbarItem(placement: .primaryAction) { MainActionButton(store: store, section: nav.section) }
        }
    }
}

/// Home · Projects · Keys · Agents, with what needs you counted in amber.
struct SectionSwitch: View {
    @ObservedObject var store: TokenStore
    @ObservedObject var nav: Nav

    var body: some View {
        HStack(spacing: 2) {
            ForEach(Nav.Section.allCases) { s in segment(s) }
        }
        .fixedSize() // never squeezed: under 980 points the names go, they are not cut
        .segmentGroup(edge: false)
        .accessibilityElement(children: .contain).accessibilityLabel("Sections")
    }

    private func segment(_ s: Nav.Section) -> some View {
        let on = nav.section == s
        let n = count(s)
        return Button { store.show(); nav.go(section: s) } label: {
            HStack(spacing: 6) {
                Image(systemName: s.symbol).font(.system(size: 13, weight: .medium)).frame(width: 18).accessibilityHidden(true)
                if nav.width >= Self.namesFrom {
                    // Always as wide as its medium weight, whichever section is chosen: the toolbar keeps the
                    // width it first measured, so a name that grew when chosen ("Projects", the longest) pushed
                    // the last one out of it, and "Agents" was cut to "Age…".
                    Text(s.rawValue).font(.system(size: 13, weight: .medium)).lineLimit(1).fixedSize().hidden()
                        .overlay { Text(s.rawValue).font(.system(size: 13, weight: on ? .medium : .regular)).lineLimit(1).fixedSize() }
                }
                if n > 0 { Text("\(n)").font(.system(size: 11, weight: .semibold)).monospacedDigit().foregroundStyle(Palette.amber) }
            }
            .foregroundStyle(on ? Palette.ink : Palette.soft)
            .padding(.horizontal, 12).frame(height: 26)
            .background { if on { SelectedSegment() } }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help("\(s.rawValue) (⌘\(Nav.Section.allCases.firstIndex(of: s)! + 1))")
        .accessibilityLabel(s.rawValue + (n > 0 ? ", \(n) need you" : ""))
        .accessibilityAddTraits(on ? [.isButton, .isSelected] : .isButton)
    }

    /// Below this width the sections show their symbols only, so search and the main button stay in the toolbar.
    static let namesFrom: CGFloat = 980

    /// What needs you in each place. Home counts nothing of its own: everything on it is somewhere else too.
    private func count(_ s: Nav.Section) -> Int {
        switch s {
        case .home: return 0
        case .projects: return store.projects.filter { $0.state != "trusted" && $0.state != "missing" }.count
        case .keys: return store.tokens.filter { $0.needsAttention && !store.isSnoozed($0) }.count
        case .agents: return store.asks.count + SetupFix.tips(store.problems).filter { $0.shows(hidden: store.hiddenTips) }.count
        }
    }
}

/// A plain gear: opens Settings on Access. ⌘, and the app menu do the same.
struct SettingsGear: View {
    @Environment(\.openSettings) private var openSettings
    @State private var over = false
    var body: some View {
        Button {
            UserDefaults.standard.set("access", forKey: "settingsTab")
            openSettings()
        } label: {
            Image(systemName: "gearshape").font(.system(size: 15, weight: .regular))
                .foregroundStyle(over ? Palette.ink : Palette.soft)
                .frame(width: 30, height: 28).contentShape(Rectangle())
        }
        .buttonStyle(.plain).focusEffectDisabled()
        .onHover { over = $0 }
        .help("Settings (⌘,)")
        .accessibilityLabel("Settings")
    }
}

/// Cards, or the timeline and its lines: two symbols in one group, in the toolbar because it changes the whole page.
/// It is always there, and dim on a page that has one view, so nothing beside it moves.
struct ViewModeSwitch: View {
    @ObservedObject var nav: Nav
    @AppStorage(ViewMode.key) private var mode = ViewMode.standard
    @AppStorage(ViewMode.hintKey) private var hintDone = false
    var body: some View {
        HStack(spacing: 2) {
            button(.simple, "rectangle.grid.1x2", "Cards")
            button(.detailed, "chart.bar.xaxis", "Timeline and lines")
        }
        .segmentGroup(edge: false)
        .disabled(!nav.hasTimeline).opacity(nav.hasTimeline ? 1 : 0.45)
        .accessibilityElement(children: .contain).accessibilityLabel("View")
    }

    private func button(_ m: ViewMode, _ symbol: String, _ name: String) -> some View {
        let on = mode == m
        return Button { withMotion(.easeOut(duration: 0.2)) { mode = m }; hintDone = true } label: {
            Image(systemName: symbol).font(.system(size: 13, weight: .medium))
                .foregroundStyle(on ? Palette.ink : Palette.soft)
                .frame(width: 30, height: 26)
                .background { if on { SelectedSegment() } }
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help(nav.hasTimeline ? "\(name) (⌘⇧S)" : "This page has one view")
        .accessibilityLabel(name)
        .accessibilityAddTraits(on ? [.isButton, .isSelected] : .isButton)
    }
}

/// The search field; under 860 points an icon, and the panel has the field. Not `.searchable`: a pasted key must
/// be caught before it is ever drawn, and the arrows, Return and Escape belong to the panel.
struct ToolbarSearch: View {
    @ObservedObject var nav: Nav
    var busy: Bool
    var body: some View {
        if nav.searchFolded {
            Button { if nav.searching { nav.searching = false } else { nav.openSearch() } } label: {
                Image(systemName: "magnifyingglass").font(.system(size: 13, weight: .medium)).foregroundStyle(Palette.soft).frame(width: 30, height: 28)
                    .background(nav.searching ? Palette.field : .clear, in: Palette.control).contentShape(Rectangle())
            }
            .buttonStyle(.plain).help("Search, or paste a key to add it (⌘F)").accessibilityLabel("Search")
        } else {
            HStack(spacing: 6) {
                Image(systemName: "magnifyingglass").font(.system(size: 11, weight: .semibold)).foregroundStyle(Palette.faint).accessibilityHidden(true)
                SearchField(text: $nav.query, prompt: nav.searchPrompt, focus: nav.focusSearch).frame(height: 18)
                if busy { ProgressView().controlSize(.mini).accessibilityLabel("Working") }
            }
            .padding(.horizontal, 8)
            .frame(width: nav.width < 1060 ? 160 : 200, height: 28)
            .background(Palette.field, in: Palette.control)
            .help("Search, or paste a key to add it (⌘F)")
        }
    }
}

/// The one prominent button, in mint. What it does depends on the section.
struct MainActionButton: View {
    @ObservedObject var store: TokenStore
    let section: Nav.Section

    var body: some View {
        Button(action: run) {
            Label(title, systemImage: "plus").font(.system(size: 13, weight: .medium))
        }
        .buttonStyle(MintButton(fixed: true))
        .disabled(store.loadState == .cliMissing || store.presenting)
        .help(help)
    }

    private var title: String {
        switch section {
        case .projects: return "Set Up a Project"
        case .agents: return "Connect an Agent"
        case .home, .keys: return "Add Key"
        }
    }
    private var help: String {
        switch section {
        case .projects: return "Choose a folder and the keys it needs"
        case .agents: return "Connect Terminal and AI agents"
        case .home, .keys: return "Add a key (⌘N)"
        }
    }
    private func run() {
        switch section {
        case .projects: if let url = AppCommands.chooseProject() { store.show(sheet: .setUpProject(url)) }
        case .agents: store.show(sheet: .agents)
        case .home, .keys: store.show(sheet: .add)
        }
    }
}

/// Mint fill, dark text on it: the window's main button.
struct MintButton: ButtonStyle {
    /// True in the toolbar, whose controls keep one size. In a page the button grows with the text size.
    var fixed = false
    func makeBody(configuration c: Configuration) -> some View {
        ButtonFace(c: c, role: .main, size: fixed ? .toolbar : .regular).labelStyle(Tight(fixed: fixed))
    }
    private struct Tight: LabelStyle {
        let fixed: Bool
        func makeBody(configuration: Configuration) -> some View {
            HStack(spacing: 6) {
                configuration.icon.font(fixed ? .system(size: 11, weight: .heavy) : .ui(size: 10, weight: .heavy))
                configuration.title.font(fixed ? .system(size: 13, weight: .medium) : .ui(size: 13, weight: .medium))
            }
        }
    }
}

// MARK: - In the page

/// The pages of a section in one fixed row under the toolbar: always in the same place, with a count where
/// something waits. It replaces the links that each page kept in a place of its own.
struct SectionTabs: View {
    @ObservedObject var nav: Nav
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var alerts = AlertWatch.shared

    struct Tab: Identifiable, Equatable {
        let page: Nav.Page
        let title: String
        var count = 0
        var id: String { page.rawValue }
    }

    /// Which pages a section has, in order. Projects has one page, so it has no row.
    static func tabs(_ s: Nav.Section, plain: Int = 0, mcp: Int = 0, alerts: Int = 0) -> [Tab] {
        switch s {
        case .home: return [Tab(page: .keys, title: "Overview"), Tab(page: .activity, title: "History"), Tab(page: .alerts, title: "Alerts", count: alerts)]
        case .keys: return [Tab(page: .vault, title: "All keys"), Tab(page: .clean, title: "Clean up", count: plain), Tab(page: .programs, title: "Programs"), Tab(page: .sealed, title: "Sealed and Vault"), Tab(page: .report, title: "Report")]
        case .agents: return [Tab(page: .integrations, title: "Agents"), Tab(page: .mcp, title: "MCP servers", count: mcp)]
        case .projects: return []
        }
    }

    var body: some View {
        let p = store.plainKeys
        let tabs = Self.tabs(nav.section, plain: p.shell + p.env + p.mcp + p.files, mcp: p.mcp, alerts: AlertsPage.groups(alerts.items.filter { $0.open != false }).count)
        if !tabs.isEmpty {
            VStack(spacing: 0) {
                HStack(spacing: 24) {
                    ForEach(tabs) { tab($0) }
                    Spacer(minLength: 8)
                    if nav.section == .keys {
                        Button("Think someone got in?") { nav.go(.breakIn) }.buttonStyle(.plain)
                            .font(.ui(size: 13)).foregroundStyle(nav.page == .breakIn ? Palette.ink : Palette.faint)
                            .help("Break-in: stop everything, then revoke and replace each key")
                    }
                }
                .padding(.horizontal, 24)
                Divider()
            }
            .background(Palette.window)
            .accessibilityElement(children: .contain).accessibilityLabel("Pages of \(nav.section.rawValue)")
        }
    }

    private func tab(_ t: Tab) -> some View {
        let on = nav.page == t.page
        return Button { nav.go(t.page) } label: {
            HStack(spacing: 6) {
                Text(t.title).foregroundStyle(on ? Palette.ink : Palette.faint)
                if t.count > 0 { Text("\(t.count)").foregroundStyle(Palette.amber) }
            }
            .font(.ui(size: 13, weight: .medium))
            .padding(.vertical, 8)
            .overlay(alignment: .bottom) { Rectangle().fill(on ? Palette.mint : Color.clear).frame(height: 2) }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .animation(.easeOut(duration: 0.15), value: on)
        .accessibilityLabel(t.count > 0 ? "\(t.title), \(t.count)" : t.title)
        .accessibilityAddTraits(on ? [.isButton, .isSelected] : .isButton)
    }
}

/// Shown once on Home in Detailed: where the Simple view is. Answering it, or using the switch, puts it away for good.
struct SimpleHint: View {
    @AppStorage(ViewMode.key) private var mode = ViewMode.standard
    @AppStorage(ViewMode.hintKey) private var done = false
    var body: some View {
        HStack(spacing: 12) {
            Text("Prefer cards to lanes?")
                .font(.ui(size: 13)).foregroundStyle(Palette.ink).fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 8)
            Button("Switch to Simple") { mode = .simple; done = true }.buttonStyle(MintButton())
            Button("Keep Detailed") { done = true }.buttonStyle(.plain).font(.ui(size: 13)).foregroundStyle(Palette.soft)
        }
        .padding(.horizontal, 16).padding(.vertical, 12)
        .background(Palette.mintBg, in: Palette.card)
        .overlay(Palette.card.strokeBorder(Palette.mintEdge))
        .accessibilityElement(children: .contain)
    }

    /// Only while nothing has answered it, and only where there is a Detailed view to leave: Home shows it
    /// from build step 3, when its lanes replace today's page.
    static func shows(mode: ViewMode, done: Bool, newHome: Bool) -> Bool { newHome && mode == .detailed && !done }
}

#Preview("Simple hint") { SimpleHint().padding(20).frame(width: 900) }

/// An explanation behind an ⓘ: a click opens it, a hover shows it.
struct InfoDot: View {
    let text: String
    @State private var open = false
    init(_ text: String) { self.text = text }
    var body: some View {
        Button { open.toggle() } label: { Image(systemName: "info.circle").font(.ui(size: 13)).foregroundStyle(Palette.faint).contentShape(Rectangle()) }
            .buttonStyle(.plain).help(text).accessibilityLabel("How this works").accessibilityHint(text)
            .popover(isPresented: $open, arrowEdge: .bottom) {
                Text(text).font(.ui(size: 13)).foregroundStyle(Palette.ink).fixedSize(horizontal: false, vertical: true).padding(16).frame(width: 300, alignment: .leading)
            }
    }
}

// MARK: - Sheets

/// A sheet's top, as the canvas draws every sheet: its title, the command that does
/// the same in a terminal, and a line on what happens.
struct SheetTop: View {
    let title: String
    var same: String?
    var intro: String?
    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Said(title, size: 17, weight: .semibold).font(.ui(size: 17, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(2).truncationMode(.middle).accessibilityAddTraits(.isHeader)
                Spacer(minLength: 8)
                if let same {
                    Text(same).font(.ui(size: 13, design: .monospaced)).foregroundStyle(Palette.faint).lineLimit(1).truncationMode(.middle)
                        .textSelection(.enabled).help("The same, in a terminal")
                }
            }
            if let intro, !intro.isEmpty { Said(intro).font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true) }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

/// Where a sheet of several steps is: done ones ticked, the current one in mint.
struct SheetSteps: View {
    let labels: [String]
    let current: Int // from 1; past the last: all done
    var body: some View {
        FlowLayout(spacing: 6) {
            ForEach(labels.indices, id: \.self) { i in
                let n = i + 1, done = n < current, on = n == current
                HStack(spacing: 6) {
                    Group { if done { Image(systemName: "checkmark").font(.ui(size: 10, weight: .bold)) } else { Text("\(n)").font(.ui(size: 11.5, weight: .semibold)) } }.frame(width: S(18), height: S(18))
                        .foregroundStyle(done ? Color.white : on ? Palette.onMint : Palette.faint)
                        .background(Circle().fill(done ? Palette.green : on ? Palette.mintFill : Palette.field))
                    Text(labels[i]).font(.ui(size: 11.5, weight: on ? .semibold : .regular)).foregroundStyle(on ? Palette.ink : done ? Palette.soft : Palette.faint)
                }
                .padding(.leading, 4).padding(.trailing, 12).frame(height: S(26))
                .overlay(Capsule(style: .circular).strokeBorder(on ? Palette.mint : Palette.separator)) // as FactChip: the default leaves a short straight line at each end
                .accessibilityElement(children: .combine).accessibilityValue(done ? "Done" : on ? "Now" : "")
            }
        }
    }
}
