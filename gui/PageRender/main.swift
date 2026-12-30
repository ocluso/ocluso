import AppKit
import SwiftUI

// Draws whole pages of the app as PNGs, from the made-up Mac in Fixture.swift: gui/render-pages.sh.
// Nothing is asked of the installed CLI or the keychain: CLI.canned answers every question, the one store is a
// still one, and the script runs this in an empty home folder.

/// One picture: what is open, and how large it is drawn.
struct Shot {
    enum Frame {
        case window(points: CGSize)          // the main window with its toolbar
        case panel(width: CGFloat, height: CGFloat?) // the menu bar panel or a sheet, as high as it is or as said
    }
    let name: String
    let frame: Frame
    /// The picture's size in pixels. A window is drawn at whatever scale fills it; nil is twice the points.
    var pixels: (Int, Int)?
    /// How long to let the page load and its lines draw in.
    var settle = 2.5
    var light = false
    let open: @MainActor (TokenStore, Nav) async -> AnyView
}

@main
struct RenderPages {
    /// 1840 × 1180 pixels, as the website's pictures of the window have always been, of a window 1000 points
    /// wide: the width the app opens at, and wide enough for the toolbar to name its sections.
    static let wide: CGFloat = 1000
    static let window = CGSize(width: wide, height: wide * 1180 / 1840)
    /// The corners the website's styles expect: 24 pixels.
    static let corner: CGFloat = 24

    @MainActor static func page(_ name: String, tall: Bool = false, settle: Double = 2.5, _ go: @escaping @MainActor (TokenStore, Nav) async -> Void) -> Shot {
        let size = tall ? CGSize(width: wide, height: wide * 1800 / 1840) : window
        return Shot(name: name, frame: .window(points: size), pixels: (1840, tall ? 1800 : 1180), settle: settle) { store, nav in
            nav.go(.keys); _ = HomeState.shared.close(); store.sheet = nil
            await go(store, nav)
            return AnyView(MainLayout())
        }
    }

    @MainActor static var shots: [Shot] {
        [
            page("app-main") { _, _ in },
            page("app-keys") { _, nav in nav.go(.vault) },
            page("app-key") { _, nav in nav.go(.vault); nav.open(.key("GITHUB_TOKEN")) },
            page("app-agents") { _, nav in nav.go(.integrations) },
            page("app-conversation") { store, nav in
                nav.go(.integrations)
                let lanes = Lanes.conversations(store.activity, span: .hour, now: Date())
                if let l = lanes.first(where: { $0.id.contains(Made.talks[0].id) }) ?? lanes.max(by: { $0.total < $1.total }) { nav.open(.conversation(l.id)) }
            },
            page("app-activity") { _, nav in nav.go(.activity) },
            page("app-trace", tall: true, settle: 4) { store, nav in
                // The conversation open, and in it why the first stopped command was stopped.
                nav.showHistory(open: store.activity.first { $0.session == Made.talks[0].id && $0.result == "guard: print-token" }?.id)
            },
            page("app-break-in") { _, nav in nav.go(.breakIn) },
            Shot(name: "app-menu", frame: .panel(width: 383, height: nil)) { _, _ in AnyView(MenuBarPanel()) },
            Shot(name: "app-menu-light", frame: .panel(width: 383, height: nil), light: true) { _, _ in AnyView(MenuBarPanel()) },
            Shot(name: "app-replace", frame: .panel(width: 594, height: nil)) { store, _ in
                AnyView(SheetContent(kind: .rotate(store.tokens.first { $0.name == Made.ending }!)).background(Palette.window))
            },
        ]
    }

    /// Home on a new Mac, a picture for each stage. Only when named, on their own: they are of another made-up Mac.
    @MainActor static var firstSteps: [Shot] {
        [("first-steps-1-empty", Made.Fresh.empty), ("first-steps-2-stored", .stored), ("first-steps-2-off-limits", .offLimits), ("first-steps-3-used", .used)].map { name, stage in
            page(name) { store, _ in
                SetupRun.shared.leave() // past the welcome, as after Skip setup or its last step
                Made.fresh = stage
                await store.refresh()
            }
        } + Made.plainPlaces.map { p in
            let place = p["place"] as! String, file = p["file"] as! String
            return page("first-steps-clean-" + (file as NSString).lastPathComponent.replacingOccurrences(of: ".", with: ""), tall: true) { store, nav in
                SetupRun.shared.leave()
                Made.fresh = .stored
                await store.refresh()
                await PlainWatch.shared.again()
                PlainPage.previewOpen = "other-\(place)|\(file)"
                nav.go(.clean)
            }
        }
    }

    @MainActor static func main() {
        let args = Array(CommandLine.arguments.dropFirst())
        let out = URL(fileURLWithPath: args.first ?? "build/pages")
        let only = Set(args.dropFirst())
        // The script makes the home folder and leaves this mark in it. Without it this may be somebody's real
        // home, whose files (SSH keys, agents' conversations, preferences) must not get into a picture.
        guard FileManager.default.fileExists(atPath: NSHomeDirectory() + "/.ocluso-pictures") else {
            FileHandle.standardError.write(Data("Not drawn: \(NSHomeDirectory()) is not a made-up home folder. Run gui/render-pages.sh.\n".utf8))
            exit(2)
        }
        let new = !only.isEmpty && only.allSatisfy { $0.hasPrefix("first-steps") }
        if new { Made.fresh = .empty }
        CLI.canned = { Made.answer($0, $1) } // before anything touches TokenStore.shared
        // macOS keeps this program's preferences under its own name, not in the made-up home, so what one run left
        // (a new Mac's first steps) would show in the next one's pictures.
        UserDefaults.standard.removePersistentDomain(forName: ProcessInfo.processInfo.processName)
        // The same dates and 24-hour times on every Mac, whatever its own region is.
        UserDefaults.standard.set("en_GB", forKey: "AppleLocale")
        UserDefaults.standard.set(["en-GB"], forKey: "AppleLanguages")
        writeTitles()
        try? FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
        _ = NSApplication.shared
        Task { @MainActor in
            let store = TokenStore.shared, nav = Nav.shared
            UserDefaults.standard.set(true, forKey: ViewMode.hintKey)
            await store.refresh(); await store.refreshSetup(); await store.refreshReports()
            await Usual.shared.refresh(); await AlertWatch.shared.refresh(); await SealedState.shared.refresh()
            await PauseState.shared.refresh(force: true); await LockdownWatch.shared.refresh(); await SafetySwitches.shared.load()
            for e in store.activity { _ = SessionNames.shared.name(e.session) }
            try? await Task.sleep(for: .seconds(1))
            var failed = false
            for s in new ? firstSteps : shots where only.isEmpty || only.contains(s.name) {
                NSApp.appearance = NSAppearance(named: s.light ? .aqua : .darkAqua)
                let view = await s.open(store, nav)
                let file = out.appendingPathComponent(s.name + ".png")
                if let png = await draw(view, s, store: store, nav: nav) { try? png.write(to: file); print(file.path) } else { print("could not draw \(s.name)"); failed = true }
            }
            if !Made.unanswered.isEmpty { print("asked of the CLI, and not answered: " + Made.unanswered.sorted().joined(separator: " | ")) }
            exit(failed ? 1 : 0)
        }
        NSApp.run()
    }

    /// The titles agents give their conversations, where the app reads them: the made-up home's ~/.claude.
    static func writeTitles() {
        let dir = NSHomeDirectory() + "/.claude/projects/made-up"
        try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        for t in Made.talks {
            guard let title = t.title else { continue }
            let line = try! JSONSerialization.data(withJSONObject: ["type": "custom-title", "customTitle": title])
            FileManager.default.createFile(atPath: "\(dir)/\(t.id).jsonl", contents: line + Data("\n".utf8))
        }
    }

    /// In a borderless window far off screen, which also draws text fields (ImageRenderer leaves them out) and
    /// lets a page load what it loads when it appears. One thing it draws wrong: the outline of a default
    /// Capsule() gets a short straight line at each end, where ImageRenderer draws none. Capsule(style: .circular)
    /// comes out right, which is what FactChip and the sheets' step pills use.
    @MainActor static func draw(_ view: AnyView, _ shot: Shot, store: TokenStore, nav: Nav) async -> Data? {
        let content: AnyView, size: CGSize?, scale: CGFloat
        switch shot.frame {
        case .window(let points):
            scale = CGFloat(shot.pixels?.0 ?? Int(points.width * 2)) / points.width
            content = AnyView(WindowChrome(store: store, nav: nav, radius: corner / scale) { view }.frame(width: points.width, height: points.height))
            size = points
        case .panel(let width, let height):
            scale = 2
            let shape = RoundedRectangle(cornerRadius: corner / scale, style: .continuous)
            content = AnyView(view.frame(width: width).frame(height: height, alignment: .top).fixedSize(horizontal: false, vertical: height == nil)
                .clipShape(shape).overlay(shape.strokeBorder(shot.light ? Color.black.opacity(0.1) : Color.white.opacity(0.14), lineWidth: 0.5)))
            size = height.map { CGSize(width: width, height: $0) }
        }
        let host = NSHostingView(rootView: content.environmentObject(store).environment(\.colorScheme, shot.light ? .light : .dark))
        let win = NSWindow(contentRect: NSRect(origin: NSPoint(x: -20000, y: -20000), size: size ?? CGSize(width: 400, height: 400)), styleMask: .borderless, backing: .buffered, defer: false)
        win.isReleasedWhenClosed = false
        win.appearance = NSApp.appearance
        win.isOpaque = false
        win.backgroundColor = .clear
        win.contentView = host
        if size == nil { win.setContentSize(host.fittingSize) }
        win.orderFrontRegardless()
        try? await Task.sleep(for: .seconds(shot.settle))
        if size == nil { win.setContentSize(host.fittingSize); try? await Task.sleep(for: .seconds(0.3)) }
        host.layoutSubtreeIfNeeded()
        let points = host.bounds.size
        let wide = shot.pixels?.0 ?? Int((points.width * scale).rounded()), high = shot.pixels?.1 ?? Int((points.height * scale).rounded())
        guard let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: wide, pixelsHigh: high, bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                                         colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0) else { return nil }
        rep.size = points // the pixels above over these points: the scale it is drawn at
        host.cacheDisplay(in: host.bounds, to: rep)
        win.orderOut(nil)
        win.contentView = nil
        return rep.representation(using: .png, properties: [:])
    }
}

/// The main window as macOS draws it around MainLayout: the unified toolbar with the window's three buttons,
/// the sections, the gear, search and the one mint button, and the window's round corners.
struct WindowChrome<Page: View>: View {
    @ObservedObject var store: TokenStore
    @ObservedObject var nav: Nav
    let radius: CGFloat
    @ViewBuilder var page: Page

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: radius, style: .continuous)
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                HStack(spacing: 8) {
                    ForEach([Color(red: 1, green: 0.37, blue: 0.34), Color(red: 1, green: 0.74, blue: 0.18), Color(red: 0.16, green: 0.78, blue: 0.25)], id: \.self) {
                        Circle().fill($0).frame(width: 12, height: 12)
                    }
                }
                .padding(.leading, 20)
                SectionSwitch(store: store, nav: nav).padding(.leading, 10)
                Spacer(minLength: 8)
                ViewModeSwitch(nav: nav)
                SettingsGear()
                ToolbarSearch(nav: nav, busy: false)
                MainActionButton(store: store, section: nav.section)
            }
            .padding(.trailing, 12).frame(height: 52).background(Palette.toolbar)
            page.frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .background(Palette.window)
        .clipShape(shape)
        .overlay(shape.strokeBorder(Color.white.opacity(0.14), lineWidth: 0.5))
    }
}
