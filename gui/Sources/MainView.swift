import SwiftUI

/// The window's content, plus the sheets and questions that belong to it.
struct MainView: View {
    @EnvironmentObject var store: TokenStore
    @Environment(\.openWindow) private var openWindow
    @ObservedObject private var nav = Nav.shared
    @ObservedObject private var setup = SetupRun.shared

    var body: some View {
        WindowContent()
            .background(WindowSetup())
            .toolbar { if !nav.firstRun(store, setup) { MainToolbar(store: store, nav: nav) } }
            .toolbarBackground(Palette.toolbar, for: .windowToolbar)
            .toolbarBackground(.visible, for: .windowToolbar)
            .sheet(item: $store.sheet, onDismiss: { Nav.shared.focusSearch += 1 }) { kind in
                SheetContent(kind: kind).environmentObject(store).tint(Theme.accent)
            }
            .confirmationDialog("Delete \(store.deleting?.name ?? "")?", isPresented: Binding(get: { store.deleting != nil }, set: { if !$0 { store.deleting = nil } }),
                                presenting: store.deleting) { t in
                Button(t.isElsewhere || !t.hasValue ? "Remove from Ocluso" : t.asksTouchID ? "Delete" : "Delete from \(t.storeLabel)", role: .destructive) { Task { await delete(t) } }
            } message: { t in Text(deleteWarning(t)) }
            .confirmationDialog("Move \(store.movingAway?.name ?? "") to \(store.keepAt.map(Token.managerLabel) ?? "the secret manager")?", isPresented: Binding(get: { store.movingAway != nil }, set: { if !$0 { store.movingAway = nil } }),
                                presenting: store.movingAway) { t in
                Button("Move Key") { if let at = store.keepAt { Task { await store.move(t, to: at) } } }
            } message: { _ in Text("Everyone who can read \(store.keepAt ?? "that place") can then read this key. It is written there, read back, and then removed from this Mac. If a key with that name is there already, nothing is moved.") }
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

    private var firstRun: Bool { nav.firstRun(store, setup) }

    var body: some View {
        GeometryReader { g in
            Group {
                if firstRun {
                    Welcome()
                } else {
                    VStack(spacing: 0) {
                        SectionTabs(nav: nav)
                        content.frame(maxWidth: .infinity, maxHeight: .infinity)
                    }
                }
            }
            .overlay(alignment: .bottom) { VStack(spacing: 8) { Banners(); Toast() }.padding(.bottom, 14) }
            .overlay(alignment: .topTrailing) {
                if nav.searching, !firstRun {
                    ZStack(alignment: .topTrailing) {
                        // A click beside the panel closes it.
                        Color.black.opacity(0.001).onTapGesture { nav.searching = false }.accessibilityHidden(true)
                        SearchPopover().padding(.top, 4).padding(.trailing, g.size.width < 500 ? 20 : 96)
                    }
                }
            }
            .onAppear { nav.width = g.size.width }
            .onChange(of: g.size.width) { _, w in if abs(nav.width - w) > 1 { nav.width = w } }
        }
        .background(Palette.window.ignoresSafeArea()) // the system window colour, as the toolbar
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
        case .alert: return "New place"
        case .conversation: return "Conversation"
        case .variable(let v): return "$" + v
        default: return firstRun ? "Welcome" : nav.page.rawValue
        }
    }

    /// A dropped .env file is converted; other files with keys are imported.
    private func drop(_ urls: [URL]) -> Bool {
        guard let u = urls.first, u.isFileURL, !store.presenting, store.loadState != .cliMissing else { return false }
        let name = u.lastPathComponent
        var dir: ObjCBool = false
        if store.canConvert, FileManager.default.fileExists(atPath: u.path, isDirectory: &dir), dir.boolValue { store.show(sheet: .setUpProject(u)); return true }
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
        } else if let item = nav.opened {
            VStack(spacing: 0) {
                BackBar()
                opened(item).frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        } else if nav.mapShown {
            switch nav.page {
            case .vault: KeysMap()
            case .projects: ProjectsMap()
            case .integrations: AgentsMap()
            default: HomeMap()
            }
        } else if nav.page == .activity {
            HistoryPage()
        } else if nav.page == .alerts {
            AlertsPage()
        } else if nav.page == .mcp {
            MCPPage()
        } else if nav.page == .sealed {
            SealedVaultPage()
        } else if nav.page == .report {
            ReportPage()
        } else if nav.page == .clean {
            PlainPage()
        } else if nav.page == .programs {
            ProgramsPage()
        } else if nav.page == .breakIn {
            BreakInPage()
        } else {
            HomeMap()
        }
    }

    @ViewBuilder private func opened(_ item: Nav.Item) -> some View {
        switch item {
        case .key(let n):
            if let t = store.tokens.first(where: { $0.name == n }) { KeyPage(token: t).id(n) } else { gone }
        case .folder(let f): FolderPage(folder: f).id(f)
        case .alert(let id): PlacePage(id: id).id(id)
        case .conversation(let id): ConversationPage(id: id).id(id)
        case .variable(let v): VariablePage(variable: v).id(v)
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
                    Text(nav.isSubpage ? nav.page.rawValue : nav.section.rawValue).font(.ui(size: 13, weight: .medium))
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
        case .disconnect(let t): AgentSetupView(tool: t, disconnect: true)
        case .importRC: ImportView()
        case .awsProfile: AWSProfileForm()
        case .importFile(let url): ImportFileView(url: url)
        case .moveMCP(let s): MoveMCPView(server: s)
        case .convert(let url): ConvertView(url: url)
        case .cleanUp(let trash): CleanUpSheet(trash: trash)
        case .sendKube(let t): SendKubeView(token: t)
        case .sendLog: SendLogView()
        case .seal(let t): SealSheet(token: t)
        case .vault(let t): VaultSheet(only: t)
        case .lockdown(let a): LockdownSheet(agent: a)
        case .approve(let p): ApproveProjectSheet(project: p)
        case .newSSH(let old, let name, let resume): NewSSHView(old: old, oldName: name, resume: resume)
        case .keep(let path, let t): KeepView(path: path, replacing: t)
        case .addFor(let n, let url): TokenForm(mode: .add, suggestedName: n, convert: url)
        case .file(let p, let s): FileSheet(path: p, server: s)
        }
    }
}

// MARK: - Frame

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
        context.coordinator.watch(f)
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

    static func dismantleNSView(_ f: NSTextField, coordinator: Coordinator) { coordinator.stop() }
    func makeCoordinator() -> Coordinator { Coordinator(self) }

    @MainActor final class Coordinator: NSObject, NSTextFieldDelegate {
        var parent: SearchField
        var focus = 0
        private var clicks: Any?
        init(_ p: SearchField) { parent = p; focus = p.focus }
        /// A click in the toolbar's field opens the panel. The field usually has the keyboard already, so nothing else says it.
        func watch(_ f: NSTextField) {
            guard parent.pasted == nil else { return }
            clicks = NSEvent.addLocalMonitorForEvents(matching: .leftMouseDown) { [weak f] e in
                if let f, e.window === f.window, f.bounds.contains(f.convert(e.locationInWindow, from: nil)) { Nav.shared.searching = true }
                return e
            }
        }
        func stop() { clicks.map(NSEvent.removeMonitor); clicks = nil }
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
            Nav.shared.catchKey(key)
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

/// Window details SwiftUI has no words for, and arrows when a button has the keyboard.
struct WindowSetup: NSViewRepresentable {
    func makeNSView(context: Context) -> NSView { Probe() }
    func updateNSView(_ v: NSView, context: Context) {}

    private final class Probe: NSView {
        private var monitor: Any?
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            if let m = monitor { NSEvent.removeMonitor(m); monitor = nil }
            guard let w = window else { return }
            // The native unified toolbar holds the sections, search and the main button (APP_DESIGN §3).
            w.titleVisibility = .hidden
            w.toolbarStyle = .unified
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
