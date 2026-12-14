import SwiftUI

/// The window's content, plus the sheets and questions that belong to it.
struct MainView: View {
    @EnvironmentObject var store: TokenStore
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        WindowContent()
            .ignoresSafeArea()
            .background(WindowSetup())
            .sheet(item: $store.sheet, onDismiss: { Nav.shared.focusSearch += 1 }) { kind in
                SheetContent(kind: kind).environmentObject(store).tint(Theme.accent)
            }
            .confirmationDialog("Delete \(store.deleting?.name ?? "")?", isPresented: Binding(get: { store.deleting != nil }, set: { if !$0 { store.deleting = nil } }),
                                presenting: store.deleting) { t in
                Button(t.isElsewhere || !t.hasValue ? "Remove from Ocluso" : t.asksTouchID ? "Delete" : "Delete from \(t.storeLabel)", role: .destructive) { Task { await delete(t) } }
            } message: { t in Text(deleteWarning(t)) }
            .onAppear { store.openMainWindow = { openWindow(id: "main") } }
            .task { await store.refresh() }
    }

    private func deleteWarning(_ t: Token) -> String {
        if !t.hasValue { return "Your AWS profile itself is not changed." }
        if t.isElsewhere { return "The key itself stays in \(t.storeLabel)." }
        if t.key_file != nil { return "Ocluso may have the only copy of this key. To keep the file, cancel and choose “Put the File Back”. This cannot be undone." }
        let places = store.folders(of: t.name).prefix(3).map { Folder.short($0.folder) }
        let used = places.isEmpty ? "" : "It was used in \(places.formatted(.list(type: .and))). "
        return used + (t.inOnePassword ? "The key is moved to 1Password's archive." : "This cannot be undone.")
    }

    private func delete(_ t: Token) async {
        let r = await store.perform(["rm", t.name, "--yes"])
        guard r.ok else { return store.failed("Could not delete \(t.name): \(r.message)") }
        store.finishReplacing(t.name)
        store.succeeded("Deleted \(t.name)")
        await store.refreshReports()
    }
}

/// Hosts the layout in a view of its own that knows nothing of the title bar:
/// scroll views would otherwise grow under the search field and take its clicks.
struct WindowContent: NSViewRepresentable {
    func makeNSView(context: Context) -> NSView {
        let v = NSHostingView(rootView: MainLayout().environmentObject(TokenStore.shared))
        v.safeAreaRegions = []
        v.sizingOptions = []
        return v
    }
    func updateNSView(_ v: NSView, context: Context) {}
}

/// The places on the left, one field to find or add things with on top, and the page.
struct MainLayout: View {
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @ObservedObject private var setup = SetupRun.shared

    /// The setup has the window to itself until the user leaves it.
    private var firstRun: Bool { (store.tokens.isEmpty && !setup.skipped || setup.active) && store.asks.isEmpty && store.loadState == .loaded && nav.page == .keys && nav.opened == nil && nav.q.isEmpty }

    var body: some View {
        GeometryReader { _ in
            HStack(spacing: 0) {
                if firstRun {
                    Welcome()
                } else {
                    if !nav.sidebarHidden { Sidebar() }
                    VStack(spacing: 0) {
                        CommandBar()
                        content.frame(maxWidth: .infinity, maxHeight: .infinity)
                    }
                }
            }
            .padding(.top, nav.topInset)
            .overlay(alignment: .bottom) { VStack(spacing: 8) { Banners(); Toast() }.padding(.bottom, 14) }
        }
        .background(Theme.bg.ignoresSafeArea())
        .background(WindowTitle(title: windowTitle))
        .tint(Theme.accent)
        .id(store.textSize)
        .dropDestination(for: URL.self) { urls, _ in drop(urls) }
    }

    /// What the Window menu and Mission Control call the window: the page or what is open in it.
    private var windowTitle: String {
        switch nav.opened {
        case .key(let n): return n
        case .folder(let f): return Folder.name(f)
        case .trace: return "Trace"
        default: return firstRun ? "Welcome" : nav.page.rawValue
        }
    }

    /// A dropped .env file is converted; other files with keys are imported.
    private func drop(_ urls: [URL]) -> Bool {
        guard let u = urls.first, u.isFileURL, !store.presenting, store.loadState != .cliMissing else { return false }
        let name = u.lastPathComponent
        let isEnv = name == ".env" || name.hasPrefix(".env.") || name.hasSuffix(".env")
        let ext = u.pathExtension.lowercased()
        if !isEnv, ["pem", "p8", "p12", "pfx", "key", "ppk", "jks", "keystore", "json", "csv"].contains(ext) || name.hasPrefix("id_") { store.show(sheet: .keep(path: u.path, replacing: nil)); return true }
        guard isEnv || [".npmrc", "credentials"].contains(name) else { store.failed("Ocluso can take keys from .env files, .npmrc, ~/.aws/credentials and key files, not from \(name)."); return false }
        store.show(sheet: isEnv && store.canConvert ? .convert(u) : .importFile(u))
        return true
    }

    @ViewBuilder private var content: some View {
        if store.tokens.isEmpty, store.loadState != .loaded {
            LoadStateView()
        } else if let item = nav.opened, nav.q.isEmpty {
            VStack(spacing: 0) {
                BackBar()
                opened(item).frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        } else if nav.page == .activity {
            ActivityView()
        } else if !nav.q.isEmpty {
            SideList().padding(.horizontal, 18).frame(maxWidth: S(1120)).frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        } else if nav.page == .access {
            AccessPage()
        } else if nav.page == .projects {
            ProjectsPage()
        } else if nav.page == .integrations {
            AgentsBoard()
        } else if nav.page == .clean {
            PlainPage()
        } else if nav.page == .breakIn {
            BreakInPage()
        } else if nav.page == .vault {
            KeysPage()
        } else {
            NeedsPage()
        }
    }

    @ViewBuilder private func opened(_ item: Nav.Item) -> some View {
        switch item {
        case .key(let n):
            if let t = store.tokens.first(where: { $0.name == n }) { KeyPage(token: t).id(n) } else { gone }
        case .folder(let f): FolderPage(folder: f).id(f)
        case .trace(let r): TracePage(ref: r).id(r)
        case .tool, .server, .health: IntegrationDetail()
        default: gone
        }
    }
    private var gone: some View {
        Blank(title: "It isn't there any more") { Button("Back") { nav.close() }.buttonStyle(MainButton(strong: false)) }
    }
}

/// The way back from an open page to the board. Escape does the same.
private struct BackBar: View {
    @ObservedObject private var nav = Nav.shared
    var body: some View {
        HStack(spacing: 6) {
            Button { nav.close() } label: {
                HStack(spacing: 5) {
                    Image(systemName: "chevron.left").font(.ui(size: 11, weight: .bold))
                    Text(nav.page.rawValue).font(.ui(size: 13, weight: .medium))
                }
                .foregroundStyle(Theme.soft).padding(.horizontal, 8).frame(minHeight: S(28)).contentShape(Rectangle())
            }
            .buttonStyle(.plain).help("Back (Esc)").accessibilityLabel("Back")
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 20).padding(.top, 10).padding(.bottom, -10)
        .frame(maxWidth: S(1120)).frame(maxWidth: .infinity)
    }
}

struct SheetContent: View {
    let kind: SheetKind
    var body: some View {
        switch kind {
        case .add: TokenForm(mode: .add)
        case .addNamed(let n): TokenForm(mode: .add, suggestedName: n)
        case .setUpProject(let url): ProjectSetupView(folder: url)
        case .edit(let t): TokenForm(mode: .edit(t))
        case .rotate(let t): ReplaceFlow(token: t)
        case .agents: AgentSetupView()
        case .connect(let t): AgentSetupView(tool: t)
        case .importRC: ImportView()
        case .awsProfile: AWSProfileForm()
        case .importFile(let url): ImportFileView(url: url)
        case .start: StartSheet()
        case .moveMCP(let s): MoveMCPView(server: s)
        case .convert(let url): ConvertView(url: url)
        case .cleanUp(let trash): CleanUpSheet(trash: trash)
        case .sendKube(let t): SendKubeView(token: t)
        case .sendLog: SendLogView()
        case .newSSH(let old, let name, let resume): NewSSHView(old: old, oldName: name, resume: resume)
        case .keep(let path, let t): KeepView(path: path, replacing: t)
        case .addFor(let n, let url): TokenForm(mode: .add, suggestedName: n, convert: url)
        case .file(let p, let s): FileSheet(path: p, server: s)
        }
    }
}

// MARK: - Frame

/// The places, each with how much is there, and where your keys are kept.
struct Sidebar: View {
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared

    private static func symbol(_ p: Nav.Page) -> String {
        switch p {
        case .keys: return "tray"
        case .vault: return "key"
        case .activity: return "waveform.path.ecg"
        case .access: return "square.grid.3x3"
        case .projects: return "folder"
        case .integrations: return "cpu"
        case .clean: return "eye"
        case .breakIn: return "exclamationmark.triangle"
        }
    }

    /// Three groups, each with a small title. Nothing important sits at the bottom, where a window's edge can hide it.
    private static let groups: [(String, [Nav.Page])] = [("Keys", [.keys, .vault, .activity]), ("Who and where", [.access, .projects, .integrations]), ("Protect", [.clean, .breakIn])]

    var body: some View {
        VStack(alignment: .leading, spacing: 1) {
            HStack(spacing: 9) {
                Mark(size: 20)
                VStack(alignment: .leading, spacing: 0) {
                    Text("Ocluso").font(.ui(size: 14, weight: .semibold)).foregroundStyle(Theme.ink)
                    Text(store.storesInUse).font(.ui(size: 11.5)).foregroundStyle(Theme.soft).lineLimit(1)
                }
            }
            .padding(.horizontal, 8).padding(.bottom, 6)
            .help(store.tokens.isEmpty ? "No keys yet" : "\(store.storesInUse) holds your \(Fmt.count(store.tokens.count, "key"))")
            if store.notes.first != nil {
                Button { nav.go(.integrations) } label: { Text("Claude Code's guard is off").font(.ui(size: 12)).foregroundStyle(Theme.warn) }
                    .buttonStyle(.plain).padding(.horizontal, 8).help(KeyWords.sentence(store.notes.first?.detail ?? "") + ". Click to see your agents")
            }
            ForEach(Self.groups, id: \.0) { g in
                Text(g.0).font(.ui(size: 11, weight: .medium)).foregroundStyle(Theme.faint).padding(.horizontal, 8).padding(.top, 12).padding(.bottom, 3).accessibilityAddTraits(.isHeader)
                ForEach(g.1, id: \.self) { item($0) }
            }
            Spacer(minLength: 8)
        }
        .padding(.horizontal, 10).padding(.top, nav.fullScreen ? 18 : 50).padding(.bottom, 10)
        .frame(width: S(184))
        .background(SidebarBackground())
    }

    private func line(_ symbol: String, _ title: String, _ detail: String, _ warn: Bool) -> some View {
        HStack(spacing: 9) {
            Image(systemName: symbol).font(.ui(size: 13)).frame(width: S(18))
            Text(title).font(.ui(size: 13, weight: .medium))
            Spacer(minLength: 4)
            Text(detail).font(.ui(size: 12)).monospacedDigit().foregroundStyle(warn ? Theme.blocked : Theme.soft)
        }
        .lineLimit(1)
    }

    private func item(_ p: Nav.Page) -> some View {
        let on = nav.page == p
        let d = detail(p)
        return Button { nav.go(p) } label: { line(Self.symbol(p), p.rawValue, d.text, d.warn) }
            .buttonStyle(SideButton(on: on)).help(d.help)
            .accessibilityElement(children: .ignore).accessibilityLabel(p.rawValue + (d.text.isEmpty ? "" : ", \(d.text)" + (d.warn ? " stopped" : ""))).accessibilityAddTraits(on ? [.isButton, .isSelected] : .isButton)
            .accessibilityAction { nav.go(p) }
    }
    private func detail(_ p: Nav.Page) -> (text: String, warn: Bool, help: String) {
        func n(_ x: Int) -> String { x > 0 ? "\(x)" : "" }
        switch p {
        case .keys: return (n(nav.needs.count), false, "What needs you (⌘1)")
        case .vault: return (n(store.tokens.count), false, "All your keys (⌘2)")
        case .activity: let b = store.newBlockedCount; return (n(b), b > 0, b > 0 ? "\(b) stopped since you last looked (⌘3)" : "Who used which key (⌘3)")
        case .access: return ("", false, "Which agent may use which key (⌘4)")
        case .projects: let c = store.projects.filter { $0.state != "trusted" }.count; return (n(c), false, c > 0 ? "\(c) folders want keys and wait for your approval (⌘5)" : "Folders that ask for keys (⌘5)")
        case .integrations: let p = store.problems.count; return (n(p), p > 0, p > 0 ? "\(Fmt.count(p, "thing")) to fix in your setup (⌘6)" : "Your AI agents and what they used (⌘6)") // a count is for what needs you
        case .clean: let p = store.plainKeys; return (n(p.shell + p.env + p.mcp + p.files + PlainWatch.shared.others.reduce(0) { $0 + $1.count } + Logins.shared.open.count), false, "Keys still in plain text (⌘7)")
        case .breakIn: return ("", false, "Think someone got in? Revoke your keys (⌘8)")
        }
    }
}

private struct SideButton: ButtonStyle {
    let on: Bool
    func makeBody(configuration c: Configuration) -> some View { Face(c: c, on: on) }
    struct Face: View {
        let c: ButtonStyleConfiguration
        let on: Bool
        @State private var over = false
        var body: some View {
            c.label.foregroundStyle(on || over ? Theme.ink : Theme.soft)
                .padding(.horizontal, 8).frame(maxWidth: .infinity, minHeight: S(30), alignment: .leading)
                .background { if on { Theme.shape.fill(Theme.raised).strokeBorder(Theme.line) } }
                .contentShape(Rectangle()).contentShape(.focusEffect, Theme.shape).onHover { over = $0 }
        }
    }
}

/// Along the top: one field to find things with, or to paste a key into, and the button for adding one.
struct CommandBar: View {
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared

    var body: some View {
        VStack(spacing: 0) {
            // As Apple's toolbars: the sidebar's button on the leading side, search and the main action on the trailing side.
            HStack(spacing: 10) {
                Button { nav.sidebarHidden.toggle() } label: { Image(systemName: "sidebar.left").font(.ui(size: 14)) }
                    .buttonStyle(IconButton()).help(nav.sidebarHidden ? "Show the sidebar (⌃⌘S)" : "Hide the sidebar (⌃⌘S)").accessibilityLabel(nav.sidebarHidden ? "Show sidebar" : "Hide sidebar")
                Spacer(minLength: 8)
                FindField(capsule: true) { SearchField(text: $nav.query, prompt: prompt, focus: nav.focusSearch) } trailing: {
                    if store.busy { ProgressView().controlSize(.mini).accessibilityLabel("Working") } else { KeyCap(text: "⌘F") }
                }
                .frame(maxWidth: S(420))
                AddKeyButton { store.sheet = .add }.disabled(store.loadState == .cliMissing)
            }
            .padding(.horizontal, 20).padding(.leading, nav.sidebarHidden && !nav.fullScreen ? 70 : 0) // clear of the window buttons
            .frame(maxWidth: .infinity, minHeight: max(52, S(48)))
            if !LiquidGlass.on { Hairline() }
        }
        .fixedSize(horizontal: false, vertical: true)
        .background(DragArea())
    }

    private var prompt: String {
        switch nav.page {
        case .keys, .vault, .clean, .breakIn, .access, .projects: return "Find, or paste a key to add it"
        case .activity: return "Find in activity"
        case .integrations: return "Find an agent or MCP server"
        }
    }
}

/// The box around a search field.
struct FindField<Field: View, Trailing: View>: View {
    var capsule = false // in the toolbar: a capsule, of glass where macOS has it
    @ViewBuilder var field: Field
    @ViewBuilder var trailing: Trailing
    var body: some View {
        let row = HStack(spacing: 8) {
            Image(systemName: "magnifyingglass").font(.ui(size: 12)).foregroundStyle(Theme.soft).accessibilityHidden(true)
            field.frame(height: S(18))
            trailing
        }
        .padding(.horizontal, capsule ? 12 : 10).frame(minHeight: S(capsule ? 30 : 28))
        if capsule { row.glass(Capsule(), fallback: Theme.field) } else { row.background(Theme.field, in: Theme.shape).overlay(Theme.shape.strokeBorder(Theme.line)) }
    }
}

/// Liquid Glass, where this macOS has it (26 and later); the app's own flat look before.
enum LiquidGlass {
    static var on: Bool { if #available(macOS 26.0, *) { return true }; return false }
}

extension View {
    /// A control of glass in the shape given, or, before macOS 26, the colour given with a hairline.
    @ViewBuilder func glass<S: InsettableShape>(_ shape: S, fallback: Color, tint: Color? = nil) -> some View {
        if #available(macOS 26.0, *) {
            glassEffect(tint.map { SwiftUI.Glass.regular.tint($0).interactive() } ?? SwiftUI.Glass.regular.interactive(), in: shape)
        } else {
            background(fallback, in: shape).overlay(shape.strokeBorder(Theme.line))
        }
    }
}

/// The window's main action: a teal capsule of glass on macOS 26, the app's own teal button before.
struct AddKeyButton: View {
    let action: () -> Void
    var body: some View {
        Group {
            if #available(macOS 26.0, *) {
                Button(action: action) { Label("Add key", systemImage: "plus").font(.ui(size: 12.5, weight: .semibold)).foregroundStyle(Theme.onFill).padding(.horizontal, 4) }
                    .buttonStyle(.glassProminent).tint(Theme.fill).controlSize(.large)
            } else {
                Button(action: action) { Label("Add key", systemImage: "plus") }.buttonStyle(MainButton())
            }
        }
        .help("Add a key (⌘N)").accessibilityLabel("Add a key")
    }
}

/// What just happened, in a small capsule that goes away again.
struct Toast: View {
    @EnvironmentObject var store: TokenStore
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    var body: some View {
        Group {
            if let hold = store.clipboard {
                HStack(spacing: 10) {
                    Image(systemName: "doc.on.clipboard.fill").font(.ui(size: 11)).foregroundStyle(Theme.accent)
                    ClipboardCountdown(hold: hold)
                    Button("Clear") { store.clearClipboard() }.buttonStyle(PillButton())
                }
                .modifier(Capsuled())
            } else if let n = store.notice, !n.isError {
                HStack(spacing: 8) {
                    Image(systemName: "checkmark").font(.ui(size: 11, weight: .semibold)).foregroundStyle(Theme.accent)
                    Text(n.text).lineLimit(1).truncationMode(.middle).help(n.text)
                }
                .modifier(Capsuled()).accessibilityAddTraits(.updatesFrequently)
            }
        }
        .transition(reduceMotion ? .opacity : .move(edge: .bottom).combined(with: .opacity))
        .animation(reduceMotion ? nil : .spring(response: 0.35, dampingFraction: 0.8), value: store.notice)
        .animation(reduceMotion ? nil : .spring(response: 0.35, dampingFraction: 0.8), value: store.clipboard)
    }
    private struct Capsuled: ViewModifier {
        @Environment(\.colorScheme) private var scheme
        func body(content: Content) -> some View {
            content.font(.ui(size: 13, weight: .medium)).foregroundStyle(Theme.ink)
                .padding(.horizontal, 16).frame(minHeight: S(38)).frame(maxWidth: 560)
                .background {
                    Theme.shape.fill(Theme.raised).strokeBorder(Theme.edge).shadow(color: .black.opacity(scheme == .dark ? 0.5 : 0.14), radius: 12, y: 4)
                }
                .fixedSize()
        }
    }
}

/// Moves the window like a title bar does.
private struct DragArea: NSViewRepresentable {
    func makeNSView(context: Context) -> NSView { Area() }
    func updateNSView(_ v: NSView, context: Context) {}
    private final class Area: NSView {
        override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }
        override func mouseDown(with e: NSEvent) {
            guard e.clickCount == 2 else { window?.performDrag(with: e); return }
            switch UserDefaults.standard.string(forKey: "AppleActionOnDoubleClick") { // System Settings > Desktop & Dock
            case "Minimize": window?.performMiniaturize(nil)
            case "None": break
            default: window?.performZoom(nil)
            }
        }
    }
}

/// The search field keeps the keyboard, and hands arrows, Return and Escape to the list.
struct SearchField: NSViewRepresentable {
    @Binding var text: String
    let prompt: String
    let focus: Int
    /// In the menu bar panel: what a pasted key and Return do there. Arrows and Escape are the panel's own.
    var pasted: (@MainActor () -> Void)?
    var entered: (@MainActor () -> Void)?

    func makeNSView(context: Context) -> NSTextField {
        let f = NSTextField()
        f.isBordered = false
        f.drawsBackground = false
        f.focusRingType = .none
        f.font = .systemFont(ofSize: 13 * Theme.scale)
        f.cell?.usesSingleLineMode = true
        f.cell?.isScrollable = true
        f.delegate = context.coordinator
        f.identifier = NSUserInterfaceItemIdentifier("search")
        f.setContentHuggingPriority(.defaultLow, for: .horizontal)
        f.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        DispatchQueue.main.async { f.window?.makeFirstResponder(f) }
        return f
    }

    func updateNSView(_ f: NSTextField, context: Context) {
        context.coordinator.parent = self
        if f.stringValue != text, (f.currentEditor() as? NSTextView)?.hasMarkedText() != true { f.stringValue = text }
        if f.accessibilityLabel() != prompt { f.setAccessibilityLabel(prompt) }
        f.textColor = NSColor(Theme.ink)
        f.placeholderAttributedString = NSAttributedString(string: prompt, attributes: [
            .font: NSFont.systemFont(ofSize: 13 * Theme.scale), .foregroundColor: NSColor(Theme.soft),
            .paragraphStyle: { let p = NSMutableParagraphStyle(); p.lineBreakMode = .byTruncatingTail; return p }(),
        ])
        if context.coordinator.focus != focus {
            context.coordinator.focus = focus
            DispatchQueue.main.async { if f.currentEditor() == nil { f.window?.makeFirstResponder(f) } }
        }
    }

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    @MainActor final class Coordinator: NSObject, NSTextFieldDelegate {
        var parent: SearchField
        var focus = 0
        init(_ p: SearchField) { parent = p; focus = p.focus }
        func controlTextDidChange(_ n: Notification) {
            guard let f = n.object as? NSTextField else { return }
            guard KeyShape.matches(f.stringValue) else { parent.text = f.stringValue; return }
            // A key must not be readable here. Before it is ever drawn, hand it to the Add form.
            let key = f.stringValue
            f.stringValue = ""
            f.currentEditor()?.undoManager?.removeAllActions()
            parent.text = ""
            let store = TokenStore.shared
            if let pasted = parent.pasted, store.loadState != .cliMissing { store.caught = key; return pasted() }
            guard !store.presenting, store.loadState != .cliMissing else { return }
            store.caught = key
            store.sheet = .add
        }
        func control(_ c: NSControl, textView: NSTextView, doCommandBy s: Selector) -> Bool {
            guard !textView.hasMarkedText() else { return false }
            if let entered = parent.entered {
                guard s == #selector(NSResponder.insertNewline(_:)) else { return false }
                entered()
                return true
            }
            switch s {
            case #selector(NSResponder.moveUp(_:)): Nav.shared.move(-1)
            case #selector(NSResponder.moveDown(_:)): Nav.shared.move(1)
            case #selector(NSResponder.scrollPageUp(_:)), #selector(NSResponder.pageUp(_:)): Nav.shared.move(-8)
            case #selector(NSResponder.scrollPageDown(_:)), #selector(NSResponder.pageDown(_:)): Nav.shared.move(8)
            case #selector(NSResponder.moveToBeginningOfDocument(_:)): Nav.shared.move(-100_000)
            case #selector(NSResponder.moveToEndOfDocument(_:)): Nav.shared.move(100_000)
            case #selector(NSResponder.insertNewline(_:)): Nav.shared.runMain()
            case #selector(NSResponder.cancelOperation(_:)): Nav.shared.escape()
            default: return false
            }
            return true
        }
    }
}

/// Title bar details SwiftUI has no words for, and arrows when a button has the keyboard.
struct WindowSetup: NSViewRepresentable {
    func makeNSView(context: Context) -> NSView { Probe() }
    func updateNSView(_ v: NSView, context: Context) {}

    private final class Probe: NSView {
        private var monitor: Any?
        private var watching: [NSObjectProtocol] = []
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            if let m = monitor { NSEvent.removeMonitor(m); monitor = nil }
            guard let w = window else { return }
            w.titleVisibility = .hidden
            w.titlebarAppearsTransparent = true
            w.styleMask.insert(.fullSizeContentView)
            // An empty toolbar makes the title bar as tall as the search field, which centres the window buttons.
            let bar = NSToolbar(identifier: "main")
            bar.showsBaselineSeparator = false
            w.toolbar = bar
            w.toolbarStyle = .unified
            w.titlebarSeparatorStyle = .none
            // In full screen macOS draws the title bar as a band of its own, on top of whatever is under it,
            // and on some Macs it stays there. So the toolbar goes, the band gets the window's own
            // colour, and the page starts below it.
            w.backgroundColor = NSColor(Theme.bg)
            for o in watching { NotificationCenter.default.removeObserver(o) }
            let full = { [weak w] (on: Bool) in
                guard let w else { return }
                if on { w.toolbar = nil } else if w.toolbar == nil { w.toolbar = bar }
                Nav.shared.fullScreen = on
                let measure = { [weak w] in
                    guard let w else { return }
                    Nav.shared.topInset = w.styleMask.contains(.fullScreen) ? max(0, w.frame.height - w.contentLayoutRect.maxY) : 0
                }
                measure()
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.6, execute: measure)
            }
            let nc = NotificationCenter.default
            watching = [
                nc.addObserver(forName: NSWindow.willEnterFullScreenNotification, object: w, queue: .main) { _ in MainActor.assumeIsolated { full(true) } },
                nc.addObserver(forName: NSWindow.didEnterFullScreenNotification, object: w, queue: .main) { _ in MainActor.assumeIsolated { full(true) } },
                nc.addObserver(forName: NSWindow.didExitFullScreenNotification, object: w, queue: .main) { _ in MainActor.assumeIsolated { full(false) } },
            ]
            if w.styleMask.contains(.fullScreen) { full(true) }
            monitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak w] e in
                guard let w, e.window === w, w.isKeyWindow, w.attachedSheet == nil, !(w.firstResponder is NSText),
                      e.modifierFlags.intersection([.command, .option, .control, .shift]).isEmpty else { return e }
                switch e.keyCode {
                case 126: Nav.shared.move(-1)
                case 125: Nav.shared.move(1)
                // With Tab on a button, Return is not ours.
                case 36, 76: if w.firstResponder === w { Nav.shared.runMain() } else { return e }
                case 53: Nav.shared.escape()
                default: return e
                }
                return nil
            }
        }
    }
}

// MARK: - List

struct SideList: View {
    /// One flat list, so a row that changes groups stays the same row and never shows an old selection.
    private enum Line: Hashable { case title(String), item(Nav.Item) }
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        let selected = nav.selected
        let groups = nav.groups
        ScrollViewReader { proxy in
            Scroll {
                LazyVStack(alignment: .leading, spacing: 1) {
                    ForEach(groups.flatMap { [.title($0.title)] + $0.items.map { .item($0) } } as [Line], id: \.self) { line in
                        switch line {
                        case .title(""): EmptyView()
                        case .title(let t):
                            Text(t).font(.ui(size: 12, weight: .semibold))
                                .foregroundStyle(t.hasPrefix("All ") ? Theme.good : Theme.soft)
                                .padding(.horizontal, 10).padding(.top, 14).padding(.bottom, 5)
                                .accessibilityAddTraits(.isHeader)
                        case .item(let i): ListRow(item: i, selected: i == selected)
                        }
                    }
                    if groups.isEmpty {
                        Text(nav.q.isEmpty ? "Nothing here yet" : "Nothing found").font(.ui(size: 13)).foregroundStyle(Theme.soft).padding(.horizontal, 10).padding(.top, 16)
                    }
                }
                .padding(.horizontal, 10).padding(.bottom, 12)
            }
            .onChange(of: selected) { _, s in
                guard let s else { return }
                // The first row brings its heading along.
                let to: Line = groups.first?.items.first == s ? .title(groups[0].title) : .item(s)
                if reduceMotion { proxy.scrollTo(to) } else { withAnimation(.easeOut(duration: 0.12)) { proxy.scrollTo(to) } }
            }
        }
        .accessibilityLabel(nav.page.rawValue)
    }
}

struct ListRow: View {
    let item: Nav.Item
    let selected: Bool
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @State private var over = false

    var body: some View {
        Button { nav.select(item); nav.focusSearch += 1; go() } label: {
            content
                .padding(.horizontal, 10)
                .frame(maxWidth: .infinity, minHeight: S(38), alignment: .leading)
                .background(selected ? Theme.selection : (over ? Theme.hover : .clear), in: Theme.shape)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .contextMenu { context }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(spoken)
        .accessibilityAddTraits(selected ? [.isButton, .isSelected] : .isButton)
        .accessibilityAction { nav.select(item) }
        .accessibilityAction(named: "Do the main action") { nav.select(item); nav.runMain() }
        // On top of the row, because a button inside a button gets no clicks.
        .overlay(alignment: .trailing) { pill.padding(.trailing, 10).accessibilityHidden(true) }
        .onHover { over = $0 }
    }

    /// A found row opens what it stands for; a command runs.
    private func go() {
        switch item {
        case .key, .folder, .tool, .server, .health, .task: nav.open(item)
        case .command: nav.runMain()
        default: break
        }
    }

    /// The fix, for rows that have one.
    private var fix: MenuEntry? {
        switch item {
        case .key(let n): return store.tokens.first { $0.name == n && $0.needsAttention }.map { nav.mainAction($0) }
        case .tip(let id): return nav.tips.first { $0.id == id }.map { MenuEntry(title: $0.button, run: $0.run) }
        case .ask: return MenuEntry(title: "Answer") {}
        case .tool(let id): return store.tools.first { $0.id == id && $0.automatic != false && ["partial", "missing"].contains($0.status) }.flatMap { nav.toolAction($0) }
        case .server(let id):
            guard let s = store.integrations?.mcp_servers?.first(where: { $0.id == id }), s.move != nil, let a = nav.serverAction(s) else { return nil }
            return MenuEntry(title: "Move", run: a.run)
        default: return nil
        }
    }
    @ViewBuilder private var pill: some View {
        if let a = fix { Button(a.title) { nav.select(item); a.run() }.buttonStyle(PillButton(strong: selected)).disabled(!a.enabled) }
    }
    @ViewBuilder private var context: some View {
        switch item {
        case .key(let n): if let t = store.tokens.first(where: { $0.name == n }) { MenuItems(entries: nav.actions(t)) }
        case .tip(let id): if let t = nav.tips.first(where: { $0.id == id }), t.hideable { Button("Don't Suggest This Again") { store.hiddenTips.insert(t.id) } }
        default: EmptyView()
        }
    }

    @ViewBuilder private var content: some View {
        switch item {
        case .ask(let id):
            if let a = store.asks.first(where: { $0.id == id }) {
                Row2(title: a.title, detail: a.short, tint: Theme.accent, truncation: .tail) { ActorMark(actor: a.agent) } action: { pill }.help(a.title)
            }
        case .key(let n):
            if let t = store.tokens.first(where: { $0.name == n }) {
                if t.needsAttention {
                    Row2(title: t.name, detail: KeyWords.short(t), tint: t.rank == 0 ? Theme.bad : Theme.warn) { ProviderMark(provider: t.provider, name: t.name) } action: { pill }.help(t.name)
                } else {
                    Row1(title: t.name, trailing: KeyWords.trailing(t), barred: t.agents != nil) { ProviderMark(provider: t.provider, name: t.name) }.help(t.name)
                }
            }
        case .tip(let id):
            if let t = nav.tips.first(where: { $0.id == id }) {
                Row2(title: t.title, detail: t.short, tint: Theme.soft, truncation: .tail) { SymbolMark(symbol: t.symbol) } action: { pill }.help(t.title)
            }
        case .folder(let f):
            Row1(title: Folder.short(f), trailing: store.knownFolders.first { $0.folder == f }.map { Fmt.count($0.keys.count, "key") } ?? "", truncation: .head) { SymbolMark(symbol: "folder") }.help(f)
        case .task(let id):
            if let t = store.tasks.first(where: { $0.id == id }) {
                Row2(title: t.title, detail: [t.summary, Fmt.ago(t.last)].filter { !$0.isEmpty }.joined(separator: ", "), tint: t.blocked.isEmpty ? Theme.soft : Theme.warn) { ActorMark(actor: t.mark) } action: { EmptyView() }
            }
        case .command(let c): Row1(title: c, trailing: shortcut(c)) { SymbolMark(symbol: "return") }
        case .tool(let id):
            if let t = store.tools.first(where: { $0.id == id }) {
                if t.status == "partial" || t.status == "missing" {
                    Row2(title: t.name, detail: t.status == "partial" ? "Partly connected" : "Not connected", tint: t.status == "partial" ? Theme.warn : Theme.soft) { ToolMark(id: t.id) } action: { pill }
                } else {
                    Row1(title: t.name, check: t.status == "connected") { ToolMark(id: t.id) }.opacity(t.status == "not_installed" ? 0.6 : 1)
                }
            }
        case .server(let id):
            if let s = store.integrations?.mcp_servers?.first(where: { $0.id == id }) {
                if s.status == "exposed" || s.status == "check" {
                    Row2(title: s.title, detail: s.isWholeFile ? "Couldn't be read" : (s.status == "exposed" ? "Plain key in \(s.appName ?? "a settings file")" : "Needs a look, \(s.appName ?? "a settings file")"), tint: s.status == "exposed" ? Theme.warn : Theme.soft) { SymbolMark(symbol: "server.rack") } action: { pill }
                } else {
                    Row1(title: s.title, trailing: s.appName ?? "", check: s.status == "protected") { SymbolMark(symbol: "server.rack") }
                }
            }
        case .health:
            let p = store.problems
            Row2(title: "Your setup", detail: p.count == 1 ? p[0].title : "\(p.count) things to fix", tint: Theme.warn) { SymbolMark(symbol: "stethoscope", tint: Theme.warn) } action: { EmptyView() }
        case .plain: Row1(title: "Keys in plain text") { SymbolMark(symbol: "eye", tint: Theme.warn) }
        case .trace: Row1(title: "What happened") { SymbolMark(symbol: "point.topleft.down.to.point.bottomright.curvepath", tint: Theme.accent) }
        }
    }

    private func shortcut(_ c: String) -> String { c.hasPrefix("Add a Key") ? "⌘N" : (c.hasPrefix("Check All") ? "⇧⌘K" : "") }

    private var spoken: String {
        switch item {
        case .ask(let id): return store.asks.first { $0.id == id }.map { "\($0.title), \($0.short)" } ?? ""
        case .key(let n): return store.tokens.first { $0.name == n }.map(KeyWords.spoken) ?? n
        case .tip(let id): return nav.tips.first { $0.id == id }.map { "\($0.title), \($0.short)" } ?? ""
        case .folder(let f): return "Folder \(f)"
        case .task(let id): return store.tasks.first { $0.id == id }.map { "\($0.title), \($0.summary)" } ?? ""
        case .command(let c): return c
        case .tool(let id): return store.tools.first { $0.id == id }.map { "\($0.name), \(IntegrationWords.tool($0.status))" } ?? ""
        case .server(let id): return store.integrations?.mcp_servers?.first { $0.id == id }.map { "\($0.title), MCP server, \(IntegrationWords.server($0.status))" } ?? ""
        case .health: return "Your setup, \(Fmt.count(store.problems.count, "thing")) to fix"
        case .plain: return "Keys in plain text"
        case .trace: return "What happened"
        }
    }
}

/// One line: mark, name, quiet detail.
private struct Row1<Mark: View>: View {
    let title: String
    var trailing = ""
    var truncation = Text.TruncationMode.middle
    var check = false
    var barred = false // not for every agent
    @ViewBuilder var mark: Mark
    var body: some View {
        HStack(spacing: 6) {
            mark.padding(.trailing, 4)
            Text(title).font(.ui(size: 13, weight: .medium)).foregroundStyle(Theme.ink).lineLimit(1).truncationMode(truncation)
            if barred { Image(systemName: "hand.raised").font(.ui(size: 9)).foregroundStyle(Theme.soft).help("Not for every AI agent") }
            Spacer(minLength: 0)
            Text(trailing).font(.ui(size: 12)).monospacedDigit().foregroundStyle(Theme.soft).lineLimit(1).fixedSize()
            if check { Image(systemName: "checkmark").font(.ui(size: 11, weight: .bold)).foregroundStyle(Theme.good) }
        }
    }
}

/// Two lines: what it is, what is wrong, and the fix.
private struct Row2<Mark: View, Action: View>: View {
    let title: String
    let detail: String
    let tint: Color
    var truncation = Text.TruncationMode.middle
    @ViewBuilder var mark: Mark
    @ViewBuilder var action: Action // only keeps the room for it
    var body: some View {
        HStack(spacing: 10) {
            mark
            VStack(alignment: .leading, spacing: 1) {
                Text(title).font(.ui(size: 13, weight: .medium)).foregroundStyle(Theme.ink).truncationMode(truncation)
                Text(detail).font(.ui(size: 12)).foregroundStyle(tint).truncationMode(.tail)
            }
            .lineLimit(1)
            Spacer(minLength: 0)
            action.hidden()
        }
        .padding(.vertical, 7)
    }
}

/// Failures stay readable above the bar until dismissed.
struct Banners: View {
    @EnvironmentObject var store: TokenStore
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    var body: some View {
        VStack(spacing: 8) {
            if let p = store.loadState.problem, !store.tokens.isEmpty {
                banner(p) { Button("Try again") { Task { await store.retry() } }.buttonStyle(PillButton()).disabled(store.busy) }
            }
            if let n = store.notice, n.isError {
                banner(n.text) { Button { store.dismissNotice() } label: { Image(systemName: "xmark").font(.ui(size: 11, weight: .bold)) }.buttonStyle(.plain).foregroundStyle(Theme.soft).accessibilityLabel("Dismiss") }
            }
        }
        .padding(.horizontal, 12)
        .animation(reduceMotion ? nil : .easeOut(duration: 0.2), value: store.notice)
        .animation(reduceMotion ? nil : .easeOut(duration: 0.2), value: store.loadState)
    }
    private func banner(_ text: String, @ViewBuilder action: () -> some View) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(Theme.bad).accessibilityHidden(true)
            Text(text).font(.ui(size: 13)).foregroundStyle(Theme.ink).lineLimit(5).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading)
            action()
        }
        .padding(12).frame(maxWidth: 640)
        .background(Theme.raised, in: Theme.shape)
        .overlay(Theme.shape.strokeBorder(Theme.bad.opacity(0.45)))
        .shadow(color: .black.opacity(0.18), radius: 10, y: 3)
        .transition(.opacity)
    }
}

/// Shown in place of everything while the keys are loading or could not be read.
struct LoadStateView: View {
    @EnvironmentObject var store: TokenStore
    var body: some View {
        switch store.loadState {
        case .loading, .loaded: ProgressView("Loading your keys…").frame(maxWidth: .infinity, maxHeight: .infinity)
        case .cliMissing: InstallCLI()
        case .failed(let message): Blank(title: "Your keys could not be loaded", text: message, failed: true) { retry }
        }
    }
    private var retry: some View { Button("Try again") { Task { await store.retry() } }.buttonStyle(MainButton()).disabled(store.busy) }
}

/// Sets the window's title, which is hidden in the title bar but shown in the Window menu and Mission Control.
struct WindowTitle: NSViewRepresentable {
    let title: String
    func makeNSView(context: Context) -> NSView { NSView() }
    func updateNSView(_ v: NSView, context: Context) {
        DispatchQueue.main.async { if let w = v.window, w.title != title { w.title = title } }
    }
}

/// Behind the sidebar: on macOS 26 a pane of glass that floats inside the window, as Apple's own sidebars do.
struct SidebarBackground: View {
    var body: some View {
        if #available(macOS 26.0, *) {
            Color.clear.glassEffect(.regular, in: .rect(cornerRadius: 16)).padding(6)
        } else {
            Theme.pane.overlay(alignment: .trailing) { Rectangle().fill(Theme.line).frame(width: 1) }
        }
    }
}
