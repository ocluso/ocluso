import SwiftUI
import UserNotifications

/// Brings the window to the front at launch, keeps the app (and its menu bar
/// item) alive after the window is closed, and handles notification clicks.
final class AppDelegate: NSObject, NSApplicationDelegate, UNUserNotificationCenterDelegate {
    func applicationWillFinishLaunching(_ notification: Notification) {
        if Notifier.available { UNUserNotificationCenter.current().delegate = self }
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        let nc = NotificationCenter.default
        nc.addObserver(self, selector: #selector(windowsChanged), name: NSWindow.willCloseNotification, object: nil)
        nc.addObserver(self, selector: #selector(windowsChanged), name: NSWindow.didBecomeMainNotification, object: nil)
        nc.addObserver(self, selector: #selector(sheetOpens), name: NSWindow.willBeginSheetNotification, object: nil)
        watchRightClicks()
        let menuBarOnly = TokenStore.shared.menuBarOnly
        // Started by macOS at login: stay out of the way.
        let atLogin = NSAppleEventManager.shared().currentAppleEvent?.paramDescriptor(forKeyword: keyAEPropData)?.enumCodeValue == keyAELaunchedAsLogInItem
        NSApp.setActivationPolicy(menuBarOnly ? .accessory : .regular)
        HotKey.shared.update(on: TokenStore.shared.shortcutOn)
        AppTheme.apply() // Settings > Appearance can pin light or dark for this app
        if !menuBarOnly, !atLogin { NSApp.activate(ignoringOtherApps: true) }
        DispatchQueue.main.async {
            let main = NSApp.windows.first { $0.identifier?.rawValue.hasPrefix("main") == true || $0.title == "Ocluso" }
            if menuBarOnly || atLogin { main?.close() } else { main?.makeKeyAndOrderFront(nil) }
        }
    }

    /// In menu-bar-only mode the Dock icon is there only while a window is open.
    @objc func windowsChanged() {
        DispatchQueue.main.async { // a closing window is still visible during the notification
            let open = NSApp.isHidden || NSApp.windows.contains { $0.isMiniaturized || ($0.isVisible && $0.canBecomeMain) }
            let policy: NSApplication.ActivationPolicy = TokenStore.shared.menuBarOnly && !open ? .accessory : .regular
            if NSApp.activationPolicy() != policy { NSApp.setActivationPolicy(policy) }
        }
    }

    /// The shell files and integration may have been changed in another app.
    func applicationDidBecomeActive(_ notification: Notification) { Task { await TokenStore.shared.refreshSetup(); await TokenStore.shared.refreshReports(ifOlderThan: 15) } }
    func applicationDidResignActive(_ notification: Notification) { Nav.shared.summoned = false }

    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse) async {
        let info = response.notification.request.content.userInfo
        if await Moments.answer(info, action: response.actionIdentifier) { return }
        if let ask = info["ask"] as? String { return await MainActor.run { TokenStore.shared.show(.ask(ask)) } }
        if let page = info["page"] as? String {
            return await MainActor.run { TokenStore.shared.show(); Nav.shared.go(page == "projects" ? .projects : page == "home" ? .keys : .vault) }
        }
        if let folder = info["folder"] as? String { return await MainActor.run { TokenStore.shared.show(.folder(folder)) } }
        if let plain = info["plain"] as? String { return await MainActor.run { PlainWatch.shared.open(plain) } }
        if let alert = info["alert"] as? String {
            let action = response.actionIdentifier
            await AlertWatch.shared.refresh() // the click may have started the app
            return await MainActor.run {
                switch action {
                case "fine": Task { await AlertWatch.shared.ok([alert]) }
                case "revoke": TokenStore.shared.show(); Nav.shared.go(.breakIn)
                default: AlertWatch.shared.review(alert)
                }
            }
        }
        if let path = info["file"] as? String {
            let keep = response.actionIdentifier == "keep"
            return await MainActor.run {
                let store = TokenStore.shared
                // One click is enough unless something has to be typed or decided.
                if keep, let f = store.keyFiles.first(where: { $0.path == path }), f.locked != true, !f.isSSH { Task { await store.keepByItself(f) } } else { store.show(sheet: .keep(path: path, replacing: nil)) }
            }
        }
        let name = info["token"] as? String
        let rotate = response.actionIdentifier == "rotate"
        await open(name, rotate: rotate)
    }

    @MainActor private func open(_ name: String?, rotate: Bool) async {
        let store = TokenStore.shared
        if store.loadState == .loading { await store.refresh() } // the click launched the app
        let token = store.tokens.first { $0.name == name }
        store.show(name.map { .key($0) }, sheet: rotate && token?.canReplace == true ? token.map { .rotate($0) } : nil)
    }

    /// An open sheet would otherwise make Quit do nothing at all.
    @objc func sheetOpens(_ n: Notification) {
        let w = n.object as? NSWindow
        DispatchQueue.main.async { w?.sheets.forEach { $0.preventsApplicationTerminationWhenModal = false } }
    }

    /// Lets a command that is changing something finish. When the Mac logs out
    /// or shuts down it gets a few seconds, not more.
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard TokenStore.shared.writing > 0 else { return .terminateNow }
        let leaving = NSAppleEventManager.shared().currentAppleEvent?.attributeDescriptor(forKeyword: AEKeyword(0x7768793F)) != nil // 'why?': only then is there a reason
        let end = Date().addingTimeInterval(leaving ? 4 : 120)
        let t = Timer(timeInterval: 0.1, repeats: true) { t in
            MainActor.assumeIsolated {
                guard TokenStore.shared.writing == 0 || Date() > end else { return }
                t.invalidate()
                NSApp.reply(toApplicationShouldTerminate: true)
            }
        }
        RunLoop.main.add(t, forMode: .common)
        RunLoop.main.add(t, forMode: .modalPanel)
        return .terminateLater
    }

    /// Quitting must not leave a token behind on the clipboard.
    func applicationWillTerminate(_ notification: Notification) { TokenStore.shared.clearClipboard(); AskListener.shared.stop() }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
    /// A right click on the menu bar icon: the short menu, as before the panel. SwiftUI's window style has none.
    @MainActor private func watchRightClicks() {
        NSEvent.addLocalMonitorForEvents(matching: .rightMouseDown) { e in
            guard let w = e.window, "\(type(of: w))".contains("StatusBar"), let v = w.contentView else { return e }
            NSMenu.popUpContextMenu(self.shortMenu(), with: e, for: v)
            return nil
        }
    }

    @MainActor private func shortMenu() -> NSMenu {
        let store = TokenStore.shared, m = NSMenu()
        m.autoenablesItems = false
        m.addItem(DockItem("Open Ocluso") { store.show() })
        m.addItem(DockItem("Find or Add a Key…") { HotKey.shared.pressed() })
        let lock = DockItem("Lock Open Keys Now") { Task { _ = await CLI.run(["lock"]) } }
        lock.isEnabled = store.loadState != .cliMissing
        m.addItem(lock)
        m.addItem(.separator())
        m.addItem(DockItem("Settings…") {
            SettingsOpener.open()
        })
        m.addItem(DockItem("Quit Ocluso") { NSApp.terminate(nil) })
        return m
    }

    /// The Dock icon's menu: who is waiting, what needs you, pausing all agents, adding and checking keys.
    func applicationDockMenu(_ sender: NSApplication) -> NSMenu? {
        let store = TokenStore.shared, pause = PauseState.shared
        let m = NSMenu()
        m.autoenablesItems = false
        if !store.asks.isEmpty {
            m.addItem(DockItem(store.asks.count == 1 ? "\(store.asks[0].who) is waiting for you" : "\(store.asks.count) agents are waiting for you") { store.show(); Nav.shared.go(.keys) })
        }
        let n = Nav.shared.needs.filter { if case .ask = $0 { return false }; return true }.count
        if n > 0 { m.addItem(DockItem(n == 1 ? "1 thing needs you" : "\(n) things need you") { store.show(); Nav.shared.go(.keys) }) }
        if !m.items.isEmpty { m.addItem(.separator()) }
        let ready = store.loadState != .cliMissing && !store.presenting
        let all = DockItem(pause.all == nil ? "Pause All Agents" : "Resume All Agents") { Task { await pause.toggleAll() } }
        all.isEnabled = store.loadState != .cliMissing && !store.tokens.isEmpty && !pause.working
        m.addItem(all)
        m.addItem(.separator())
        let add = DockItem("Add Key…") { store.show(sheet: .add) }
        add.isEnabled = ready
        m.addItem(add)
        let check = DockItem("Check All Keys") { if !store.busy { Task { await store.check() } } }
        check.isEnabled = ready && !store.tokens.isEmpty
        m.addItem(check)
        return m
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows: Bool) -> Bool {
        if !hasVisibleWindows { TokenStore.shared.show() }
        return true
    }
}

@main
struct OclusoApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @StateObject private var store = TokenStore.shared
    @StateObject private var nav = Nav.shared
    @StateObject private var sealed = SealedState.shared

    var body: some Scene {
        Window("Ocluso", id: "main") {
            MainView().environmentObject(store)
                .frame(minWidth: 760, minHeight: 414) // APP_DESIGN §6, under the toolbar
        }
        .windowToolbarStyle(.unified(showsTitle: false))
        .defaultSize(width: 1000, height: 640)
        .commands { AppCommands(store: store, outLevel: nav.selectedToken.flatMap { sealed.outLevel($0.name) }) }

        // The designed panel on a click; a right click opens the short menu (AppDelegate.watchRightClicks).
        MenuBarExtra {
            MenuBarPanel().environmentObject(store)
        } label: {
            MenuBarLabel(store: store)
        }
        .menuBarExtraStyle(.window)

        Settings {
            SettingsView().environmentObject(store)
        }
    }
}

/// A menu item that runs a closure.
final class DockItem: NSMenuItem {
    private let run: () -> Void
    init(_ title: String, _ run: @escaping () -> Void) {
        self.run = run
        super.init(title: title, action: #selector(fire), keyEquivalent: "")
        target = self
    }
    required init(coder: NSCoder) { fatalError("not used") }
    @objc private func fire() { run() }
}
