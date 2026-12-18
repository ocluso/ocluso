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
            case .agents: return "terminal"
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
        case .keys, .activity: return .home
        case .vault, .access, .clean, .breakIn: return .keys
        case .projects: return .projects
        case .integrations: return .agents
        }
    }

    /// An older page reached from a section, which shows the way back to it.
    var isSubpage: Bool { page != section.root }

    func go(section s: Section) { go(s.root) }
}

/// Simple shows cards and sentences; Detailed shows lanes and lines. One setting for every screen.
enum ViewMode: String {
    case simple, detailed
    static let key = "viewMode"
    /// Detailed is the default (decided 18 Dec 2026).
    static let standard = ViewMode.detailed
    /// The one-time "Switch to Simple" hint has been answered.
    static let hintKey = "simpleHintDone"
}

// MARK: - Toolbar

/// The toolbar's content, left to right after the window buttons.
struct MainToolbar: ToolbarContent {
    @ObservedObject var store: TokenStore
    @ObservedObject var nav: Nav

    var body: some ToolbarContent {
        ToolbarItem(placement: .navigation) { SectionSwitch(store: store, nav: nav) }
        if #available(macOS 26.0, *) { ToolbarSpacer(.flexible) } // the rest sits at the trailing edge
        ToolbarItem(placement: .primaryAction) { ViewModeSwitch() }
        ToolbarItem(placement: .primaryAction) { ToolbarSearch(nav: nav, busy: store.busy) }
        if #available(macOS 26.0, *) {
            // The main button stands on its own, not in the search field's glass.
            ToolbarItem(placement: .primaryAction) { MainActionButton(store: store, section: nav.section) }.sharedBackgroundVisibility(.hidden)
        } else {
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
        .padding(2)
        .accessibilityElement(children: .contain).accessibilityLabel("Sections")
    }

    private func segment(_ s: Nav.Section) -> some View {
        let on = nav.section == s
        let n = count(s)
        return Button { store.show(); nav.go(section: s) } label: {
            HStack(spacing: 6) {
                Image(systemName: s.symbol).font(.system(size: 13, weight: .regular)).frame(width: 16)
                if nav.width >= Self.namesFrom { Text(s.rawValue).font(.system(size: 13, weight: on ? .semibold : .regular)) }
                if n > 0 { Text("\(n)").font(.system(size: 11, weight: .semibold)).monospacedDigit().foregroundStyle(Palette.amber) }
            }
            .foregroundStyle(on ? Palette.ink : Palette.soft)
            .padding(.horizontal, 10).frame(height: 26)
            .background { if on { SelectedSegment() } }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help("\(s.rawValue) (⌘\(Nav.Section.allCases.firstIndex(of: s)! + 1))")
        .accessibilityLabel(s.rawValue + (n > 0 ? ", \(n) need you" : ""))
        .accessibilityAddTraits(on ? [.isButton, .isSelected] : .isButton)
    }

    /// Below this width the sections show their symbols only, so search and the main button stay in the toolbar.
    static let namesFrom: CGFloat = 940

    /// What needs you in each place. Home counts nothing of its own: everything on it is somewhere else too.
    private func count(_ s: Nav.Section) -> Int {
        switch s {
        case .home: return 0
        case .projects: return store.projects.filter { $0.state != "trusted" && $0.state != "missing" }.count
        case .keys: return store.tokens.filter { $0.needsAttention && !store.isSnoozed($0) }.count
        case .agents: return store.asks.count + store.problems.count
        }
    }
}

/// The chosen segment: a raised capsule, as in a system segmented control.
private struct SelectedSegment: View {
    @Environment(\.colorScheme) private var scheme
    var body: some View {
        Capsule(style: .continuous)
            .fill(scheme == .dark ? Color.white.opacity(0.16) : Color.white)
            .shadow(color: .black.opacity(scheme == .dark ? 0.3 : 0.12), radius: 1, y: 0.5)
            .overlay(Capsule(style: .continuous).strokeBorder(Color.black.opacity(scheme == .dark ? 0 : 0.06), lineWidth: 0.5))
    }
}

/// Simple or Detailed, as two symbols.
struct ViewModeSwitch: View {
    @AppStorage(ViewMode.key) private var mode = ViewMode.standard
    @AppStorage(ViewMode.hintKey) private var hintDone = false
    var body: some View {
        Picker("View", selection: Binding(get: { mode }, set: { mode = $0; hintDone = true })) {
            Label("Simple", systemImage: "rectangle.grid.1x2").tag(ViewMode.simple).help("Simple: cards and sentences (⌘⇧S)")
            Label("Detailed", systemImage: "chart.line.flattrend.xyaxis").tag(ViewMode.detailed).help("Detailed: lanes and lines (⌘⇧S)")
        }
        .pickerStyle(.segmented).labelStyle(.iconOnly)
        .help(mode == .simple ? "Simple view (⌘⇧S)" : "Detailed view (⌘⇧S)")
    }
}

/// The search field. Not `.searchable`: a pasted key must go to the Add form before it is ever drawn,
/// and the arrows, Return and Escape belong to the page.
struct ToolbarSearch: View {
    @ObservedObject var nav: Nav
    var busy: Bool
    var body: some View {
        HStack(spacing: 6) {
            Image(systemName: "magnifyingglass").font(.system(size: 12)).foregroundStyle(Palette.faint).accessibilityHidden(true)
            SearchField(text: $nav.query, prompt: prompt, focus: nav.focusSearch).frame(height: 18)
            if busy { ProgressView().controlSize(.mini).accessibilityLabel("Working") }
        }
        .padding(.horizontal, 8)
        .frame(width: nav.width < 900 ? 160 : 220, height: 28)
        .background { if !LiquidGlass.on { RoundedRectangle(cornerRadius: 7, style: .continuous).fill(Palette.field) } } // on macOS 26 the toolbar's glass is the field
    }

    private var prompt: String {
        switch nav.page {
        case .activity: return "Search activity"
        case .integrations: return "Search agents"
        default: return "Search, or paste a key"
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
        .buttonStyle(MintButton())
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
    func makeBody(configuration c: Configuration) -> some View { Face(c: c) }
    private struct Face: View {
        let c: ButtonStyleConfiguration
        @Environment(\.isEnabled) private var enabled
        @State private var over = false
        var body: some View {
            c.label.labelStyle(Tight()).lineLimit(1).fixedSize()
                .foregroundStyle(Palette.onMint)
                .padding(.horizontal, 12).frame(height: 28)
                .background(Palette.mintFill.opacity(c.isPressed ? 0.8 : over ? 0.92 : 1), in: RoundedRectangle(cornerRadius: LiquidGlass.on ? 14 : 7, style: .continuous))
                .opacity(enabled ? 1 : 0.45)
                .contentShape(Rectangle()).onHover { over = $0 }
        }
    }
    private struct Tight: LabelStyle {
        func makeBody(configuration: Configuration) -> some View {
            HStack(spacing: 5) { configuration.icon.font(.system(size: 11, weight: .bold)); configuration.title }
        }
    }
}

// MARK: - In the page

/// "← Home": the way back from an older page to its section. Escape does the same.
struct SectionBackBar: View {
    @ObservedObject var nav: Nav
    let title: String
    let back: () -> Void
    var body: some View {
        HStack(spacing: 6) {
            Button(action: back) {
                HStack(spacing: 5) {
                    Image(systemName: "chevron.left").font(.system(size: 11, weight: .bold))
                    Text(title).font(.system(size: 13, weight: .medium))
                }
                .foregroundStyle(Palette.mint).padding(.horizontal, 8).frame(minHeight: 28).contentShape(Rectangle())
            }
            .buttonStyle(.plain).help("Back (Esc)").accessibilityLabel("Back to \(title)")
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 20).padding(.top, 10).padding(.bottom, -10)
        .frame(maxWidth: S(1120)).frame(maxWidth: .infinity)
    }
}

/// Older pages that live under a section until they are replaced, as links at the top of it.
struct OlderPages: View {
    @ObservedObject var nav: Nav
    private var pages: [Nav.Page] {
        switch nav.section {
        case .home: return [.activity]
        case .keys: return [.access, .clean, .breakIn]
        default: return []
        }
    }
    var body: some View {
        if !pages.isEmpty, !nav.isSubpage, nav.opened == nil {
            HStack(spacing: 16) {
                Spacer(minLength: 0)
                ForEach(pages, id: \.self) { p in
                    Button { nav.go(p) } label: { Text(p.rawValue + " →").font(.system(size: 12, weight: .medium)).foregroundStyle(Palette.mint) }.buttonStyle(.plain)
                }
            }
            .padding(.horizontal, 28).padding(.top, 10).padding(.bottom, -6)
            .frame(maxWidth: S(1120)).frame(maxWidth: .infinity)
        }
    }
}

/// Shown once on Home in Detailed: where the Simple view is. Answering it, or using the switch, puts it away for good.
struct SimpleHint: View {
    @AppStorage(ViewMode.key) private var mode = ViewMode.standard
    @AppStorage(ViewMode.hintKey) private var done = false
    var body: some View {
        HStack(spacing: 14) {
            (Text("This is the Detailed view: every agent and key, minute by minute. ")
                + Text("Prefer fewer details? Simple shows the same in cards and sentences.").foregroundColor(Palette.soft))
                .font(.system(size: 13)).foregroundStyle(Palette.ink).fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 8)
            Button("Switch to Simple") { mode = .simple; done = true }.buttonStyle(MintButton())
            Button("Keep Detailed") { done = true }.buttonStyle(.plain).font(.system(size: 12.5)).foregroundStyle(Palette.soft)
        }
        .padding(.horizontal, 14).padding(.vertical, 10)
        .background(Palette.mintBg, in: Palette.card)
        .overlay(Palette.card.strokeBorder(Palette.mintEdge))
        .accessibilityElement(children: .contain)
    }

    /// Only while nothing has answered it, and only where there is a Detailed view to leave: Home shows it
    /// from build step 3, when its lanes replace today's page.
    static func shows(mode: ViewMode, done: Bool, newHome: Bool) -> Bool { newHome && mode == .detailed && !done }
}

#Preview("Simple hint") { SimpleHint().padding(20).frame(width: 900) }
