import SwiftUI
import ServiceManagement

/// The Settings window (APP_DESIGN.md §6, canvas "Settings"): a native settings window with its tabs in the
/// toolbar. Every setting from before keeps a place. Rules joins when ocluso's rules exist (RULES.md phase 1).
struct SettingsView: View {
    @AppStorage("settingsTab") private var tab = "access"

    /// The tabs as the canvas draws them: its own icons, the label under each, a raised box for the one open.
    private static let tabs: [(id: String, title: String, icon: String)] = [
        ("access", "Access", SVGShape.Canvas.shield),
        ("projects", "Projects", SVGShape.Canvas.folder),
        ("rules", "Rules", SVGShape.Canvas.rules),
        ("alerts", "Alerts", SVGShape.Canvas.bell),
        ("look", "Appearance", SVGShape.Canvas.appearance),
        ("logs", "Logs", SVGShape.Canvas.logs),
        ("general", "General", SVGShape.Canvas.gear),
    ]

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 4) {
                ForEach(Self.tabs, id: \.id) { t in
                    let on = tab == t.id
                    Button { tab = t.id } label: {
                        VStack(spacing: 4) {
                            SVGIcon(d: t.icon, lineWidth: 1.7).frame(width: 20, height: 20)
                            Text(t.title).font(.ui(size: 11.5))
                        }
                        .foregroundStyle(on ? Palette.ink : Palette.faint)
                        .frame(width: 84).padding(.vertical, 6)
                        .background { if on { SettingsTabBox() } }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain).focusEffectDisabled()
                    .accessibilityLabel(t.title).accessibilityAddTraits(on ? [.isButton, .isSelected] : .isButton)
                }
            }
            .padding(.top, 6).padding(.bottom, 8)
            .frame(maxWidth: .infinity)
            .background(Palette.toolbar)
            Divider()
            ScrollView {
                Group {
                    switch tab {
                    case "projects": ProjectsSettings()
                    case "rules": RulesSettings()
                    case "alerts": AlertSettings()
                    case "look": AppearanceSettings()
                    case "logs": LogSettings()
                    case "general": GeneralSettings()
                    default: AccessSettings()
                    }
                }
                .padding(.horizontal, 32).padding(.top, 24).padding(.bottom, 32)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .background(Palette.window)
        }
        .frame(width: 720, height: 600)
        .navigationTitle(Self.tabs.first { $0.id == tab }?.title ?? "Settings")
        .tint(Palette.mint)
    }
}

/// The open tab's box: the canvas's raised button.
private struct SettingsTabBox: View {
    @Environment(\.colorScheme) private var scheme
    var body: some View {
        RoundedRectangle(cornerRadius: 8, style: .continuous).fill(scheme == .dark ? Color.white.opacity(0.12) : Color.white)
    }
}

// MARK: - Parts, as the canvas draws them

/// A group of settings: a small uppercase title over a bordered box of rows.
struct SettingsGroup<Content: View>: View {
    let title: String
    var info: String?
    @ViewBuilder var content: Content
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                Text(title.uppercased()).font(.ui(size: 11.5, weight: .semibold)).tracking(0.7).foregroundStyle(Palette.soft)
                    .accessibilityAddTraits(.isHeader)
                if let info { InfoDot(info) }
            }
            VStack(spacing: 0) {
                _VariadicView.Tree(Separated()) { content }
            }
            .background(Palette.box, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(Palette.separator))
        }
        .padding(.bottom, 22)
    }

    /// A line between rows.
    private struct Separated: _VariadicView_MultiViewRoot {
        func body(children: _VariadicView.Children) -> some View {
            ForEach(Array(children.enumerated()), id: \.element.id) { i, child in
                if i > 0 { Rectangle().fill(Palette.separator).frame(height: 1) }
                child
            }
        }
    }
}

/// One setting: its label and a line of help on the left, its control on the right.
struct SettingsRow<Control: View>: View {
    let label: String
    var help = ""
    /// More than a line: behind an ⓘ.
    var info: String?
    @ViewBuilder var control: Control
    var body: some View {
        HStack(alignment: .center, spacing: 16) {
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(label).font(.ui(size: 13)).foregroundStyle(Palette.ink).fixedSize(horizontal: false, vertical: true)
                    if let info { InfoDot(info) }
                }
                if !help.isEmpty { Text(help).font(.ui(size: 11.5)).foregroundStyle(Palette.faint).fixedSize(horizontal: false, vertical: true) }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            control
        }
        .padding(.horizontal, 16).padding(.vertical, 12)
        .accessibilityElement(children: .combine)
    }
}

extension SettingsRow where Control == EmptyView {
    init(label: String, help: String = "", info: String? = nil) { self.init(label: label, help: help, info: info) { EmptyView() } }
}

/// The canvas's switch: green when on.
struct SettingsSwitch: View {
    let label: String
    @Binding var on: Bool
    var body: some View {
        Toggle(label, isOn: $on).labelsHidden().toggleStyle(.switch).tint(Palette.green).controlSize(.small)
    }
}

/// The canvas's choice of a few: segments in a field-coloured box.
struct SettingsChoice<Value: Hashable, More: View>: View {
    let options: [(Value, String)]
    @Binding var value: Value
    /// A last segment that is more than one choice, such as a menu of the rest.
    let more: More
    init(options: [(Value, String)], value: Binding<Value>, @ViewBuilder more: () -> More) {
        (self.options, self._value, self.more) = (options, value, more())
    }
    var body: some View {
        HStack(spacing: 2) {
            ForEach(options.indices, id: \.self) { i in
                let (v, t) = options[i]
                let on = value == v
                Button { value = v } label: { ChoiceSegment(text: t, on: on) }
                    .buttonStyle(.plain)
                    .accessibilityAddTraits(on ? [.isButton, .isSelected] : .isButton)
            }
            more
        }
        .padding(2)
        .background(Palette.field, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(Palette.separator))
        .fixedSize()
    }
}

extension SettingsChoice where More == EmptyView {
    init(options: [(Value, String)], value: Binding<Value>) { self.init(options: options, value: value) { EmptyView() } }
}

/// One segment of a `SettingsChoice`, as drawn.
struct ChoiceSegment: View {
    let text: String
    let on: Bool
    /// It opens a menu.
    var opens = false
    var body: some View {
        // One text, arrow and all: as two views, a menu's label is two buttons to a screen reader.
        (opens ? Text(text).font(.ui(size: 11.5)) + Text("  \(Image(systemName: "chevron.down"))").font(.ui(size: 8.5, weight: .bold)) : Text(text).font(.ui(size: 11.5)))
            .foregroundStyle(on ? Palette.ink : Palette.faint)
        .padding(.horizontal, 10).frame(height: 26)
        .background { if on { SettingsTabBox().clipShape(RoundedRectangle(cornerRadius: 6)) } }
        .contentShape(Rectangle())
    }
}

// MARK: - Access

struct AccessSettings: View {
    @EnvironmentObject var store: TokenStore

    @State private var floor = "standard"
    @State private var savedFloor = "standard"
    @State private var floorBusy = true
    @State private var floorError: String?

    private struct Levels: Decodable { var floor: String? }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            SettingsGroup(title: "Touch ID and copying") {
                // Turning it off needs the same proof, or it would protect nothing.
                SettingsRow(label: "Ask before copying a key", help: "With Touch ID or your password.") {
                    SettingsSwitch(label: "Ask before copying a key", on: Binding(get: { store.authBeforeCopy }, set: { on in
                        if on { store.authBeforeCopy = true; return }
                        Task { if await TokenStore.authenticate("turn off the check before copying") { store.authBeforeCopy = false } }
                    }))
                }
            }
            SettingsGroup(title: "Every key") {
                VStack(alignment: .leading, spacing: 10) {
                    SettingsRow(label: "Every key is at least", help: floorHelp)
                    LevelPicker(value: $floor, compact: true, kept: store.keptWhere == "the keychain" ? "your keychain" : store.keptWhere).disabled(floorBusy).padding(.horizontal, 16).padding(.bottom, 12)
                }
                if let e = floorError { InlineError(text: e).padding(12) }
            }
            .onChange(of: floor) { _, v in
                guard v != savedFloor else { return }
                floorBusy = true
                Task {
                    defer { floorBusy = false }
                    let r = await CLI.run(["level", "--floor", v])
                    if r.ok { savedFloor = v; floorError = nil; await store.refresh() } else { floorError = r.message; floor = savedFloor }
                }
            }
            SettingsGroup(title: "Storage") {
                StoreChooser(info: "Every new key goes there: one you add, and one Ocluso takes out of your files. 1Password needs its command-line tool with \u{201C}Integrate with 1Password CLI\u{201D} on. The others are places in a secret manager your team may share, written like vault://secret/team. To move a key you have, use its menu.")
            }
            KeyHolderSettings()
            LockdownSettings()
            SettingsGroup(title: "AI agents") {
                SettingsRow(label: "Who may use each key", help: "On each key\u{2019}s page.")
            }
            Text(Seatbelt.text).font(.ui(size: 11.5)).foregroundStyle(Palette.faint).fixedSize(horizontal: false, vertical: true)
        }
        .task {
            await store.refreshSetup()
            if let l = await CLI.run(["level", "--json"], timeout: 20).json(Levels.self), let f = l.floor { savedFloor = f; floor = f }
            floorBusy = false
        }
    }

    private var floorHelp: String { "A key can go higher on its own page." }
}

// MARK: - Projects

struct ProjectsSettings: View {
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            SettingsGroup(title: "Set up a project") {
                SettingsRow(label: "Choose its folder and keys, then approve with Touch ID") {
                    Button("Set Up a Project\u{2026}") { if let url = AppCommands.chooseProject() { store.show(sheet: .setUpProject(url)) } }
                        .buttonStyle(MintButton()).disabled(store.loadState == .cliMissing)
                }
            }
            let projects = store.projects.filter { $0.kind == "folder" }
            SettingsGroup(title: "Projects") {
                if projects.isEmpty { SettingsRow(label: "No project asks for keys yet.") }
                ForEach(projects) { p in
                    HStack(spacing: 10) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(Folder.name(p.path)).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink)
                            Text(p.path).font(.ui(size: 11.5)).foregroundStyle(Palette.faint).lineLimit(1).truncationMode(.middle)
                        }
                        Spacer()
                        StateChip(text: state(p).0, tone: state(p).1)
                        action(p)
                    }
                    .padding(.horizontal, 16).padding(.vertical, 11)
                }
            }
        }
    }

    private func state(_ p: ProjectInfo) -> (String, Node.Tone) {
        switch p.state {
        case "untrusted": return ("Not approved", .warn)
        case "changed": return ("List changed", .warn)
        case "missing": return ("Folder gone", .quiet)
        default: return p.notStored.isEmpty ? ("Approved", .good) : ("Key missing", .warn)
        }
    }

    @ViewBuilder private func action(_ p: ProjectInfo) -> some View {
        if let k = p.notStored.first, p.state == "trusted" {
            Button("Add \(k)") { store.show(sheet: .addNamed(k)) }.buttonStyle(PillButton())
        } else if p.waits {
            Button("Review") { store.show(); nav.open(.folder(p.path)) }.buttonStyle(PillButton())
        } else if p.state != "missing" {
            Button("Open") { store.show(); nav.open(.folder(p.path)) }.buttonStyle(PillButton())
        }
    }
}

// MARK: - Alerts

struct AlertSettings: View {
    @ObservedObject private var events = LogWatch.shared
    @ObservedObject private var switches = SafetySwitches.shared

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            SettingsGroup(title: "Tell me when") {
                SafetyRow(id: "alerts", label: "Something new uses a key, or one is refused", help: "Also when a key goes somewhere new.")
                SafetyRow(id: "plain", label: "A new key appears in plain text", help: "Shell files, .env files, MCP settings and logins.")
            }
            SettingsGroup(title: "Projects and keys") {
                SafetyRow(id: "projects", label: "A project is created, approved or changed")
                SettingsRow(label: "A key is added, replaced or deleted outside this app") { SettingsSwitch(label: "A key changes outside this app", on: $events.keyChanges) }
            }
            Text(switches.loaded
                 ? "Kept by Ocluso, where AI agents can\u{2019}t change them. Turning one off \(switches.touchID ? "takes Touch ID and " : "")is logged, and Ocluso shows it until it\u{2019}s on again."
                 : "Update the ocluso command to change these. Until then they stay on.")
                .font(.ui(size: 11.5)).foregroundStyle(Palette.faint).fixedSize(horizontal: false, vertical: true)
        }
        .task { await switches.load() }
    }
}

/// A safety switch: ocluso keeps it (agents can't turn it off), and one that is off says since when and by what.
struct SafetyRow: View {
    let id: String
    let label: String
    var help = ""
    @ObservedObject private var switches = SafetySwitches.shared

    var body: some View {
        let off = switches.state[id].flatMap { $0.warn == true ? $0.offText : nil }
        SettingsRow(label: label, help: [help, off].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " ")) {
            SettingsSwitch(label: label, on: switches.binding(id)).disabled(!switches.loaded || switches.busy.contains(id))
        }
    }
}

// MARK: - Appearance

/// Match my Mac, Light or Dark, for this app only. Kept across launches.
enum AppTheme: String, CaseIterable {
    case system, light, dark
    static let key = "theme"
    var title: String { switch self { case .system: "Match my Mac"; case .light: "Light"; case .dark: "Dark" } }

    @MainActor static func apply() {
        let t = UserDefaults.standard.string(forKey: key).flatMap(AppTheme.init) ?? .system
        NSApp.appearance = t == .light ? NSAppearance(named: .aqua) : t == .dark ? NSAppearance(named: .darkAqua) : nil
    }
}

struct AppearanceSettings: View {
    @EnvironmentObject var store: TokenStore
    @AppStorage(AppTheme.key) private var theme = AppTheme.system
    @AppStorage(ViewMode.key) private var viewMode = ViewMode.standard

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text("THEME").font(.ui(size: 11.5, weight: .semibold)).tracking(0.7).foregroundStyle(Palette.soft).padding(.bottom, 10)
            HStack(spacing: 12) {
                ForEach(AppTheme.allCases, id: \.self) { t in
                    Button { theme = t; AppTheme.apply() } label: { ThemePreview(theme: t, on: theme == t) }.buttonStyle(.plain)
                        .accessibilityLabel(t.title).accessibilityAddTraits(theme == t ? [.isButton, .isSelected] : .isButton)
                }
            }
            .padding(.bottom, 24)
            VStack(spacing: 0) {
                line("Timeline and lines", "On Home, Projects, Keys and Agents. Also at the foot of each, and ⌘⇧S.") {
                    SettingsChoice(options: [(ViewMode.simple, "Hidden"), (ViewMode.detailed, "Shown")], value: $viewMode)
                }
                line("Text size", "Also ⌘+ and ⌘−.") {
                    SettingsChoice(options: Theme.textSizes.map { ($0.id, $0.name) }, value: $store.textSize)
                }
                line("Motion and contrast", "Follow your Mac\u{2019}s Accessibility settings.") { EmptyView() }
            }
        }
    }

    /// The canvas's appearance rows: no box, a line under each.
    private func line<C: View>(_ label: String, _ help: String, @ViewBuilder _ control: () -> C) -> some View {
        VStack(spacing: 0) {
            HStack(spacing: 16) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(label).font(.ui(size: 13)).foregroundStyle(Palette.ink)
                    if !help.isEmpty { Text(help).font(.ui(size: 11.5)).foregroundStyle(Palette.faint).fixedSize(horizontal: false, vertical: true) }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                control()
            }
            .padding(.vertical, 14)
            Rectangle().fill(Palette.separator).frame(height: 1)
        }
    }
}

/// A small window in a theme's colours: its toolbar, two lines of text, the mint button.
struct ThemePreview: View {
    let theme: AppTheme
    let on: Bool
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            ZStack(alignment: .topLeading) {
                if theme == .system {
                    HStack(spacing: 0) { window(dark: false); window(dark: true) }
                } else {
                    window(dark: theme == .dark)
                }
            }
            .frame(height: 74)
            .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
            Text(theme.title).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink)
        }
        .padding(10)
        .frame(maxWidth: .infinity)
        .background(Palette.box, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(on ? Palette.mint : Palette.separator, lineWidth: 2))
        .contentShape(Rectangle())
    }

    private func window(dark: Bool) -> some View {
        ZStack(alignment: .topLeading) {
            Theme.hex(dark ? 0x1E1E1E : 0xFFFFFF)
            VStack(alignment: .leading, spacing: 8) {
                Capsule().fill(Theme.hex(dark ? 0x2A2A2B : 0xF2F2F4)).frame(height: 8)
                Capsule().fill(Theme.hex(dark ? 0x48484A : 0xD1D1D6)).frame(width: 60, height: 6)
                HStack {
                    Capsule().fill(Theme.hex(dark ? 0x48484A : 0xD1D1D6)).frame(width: 40, height: 6)
                    Spacer()
                    RoundedRectangle(cornerRadius: 5).fill(Theme.hex(dark ? 0x5EEAD4 : 0x14B8A6)).frame(width: 34, height: 20)
                }
            }
            .padding(10)
        }
    }
}

// MARK: - Logs

struct LogSettings: View {
    @EnvironmentObject var store: TokenStore

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            SettingsGroup(title: "Where activity goes") {
                SettingsRow(label: "On this Mac", help: "Always, in Ocluso\u{2019}s own log.")
                if store.logTo?.on != true { SettingsRow(label: "Another tool", help: "Not sending.") }
            }
            // Where it goes, what is waiting or refused, Send now, Change and Switch off.
            if let l = store.logTo, !l.places.isEmpty { LogCard(log: l).padding(.bottom, 18) } else {
            SettingsGroup(title: "Send to a log tool") {
                SettingsRow(label: "Splunk, Datadog, Grafana Loki, Elasticsearch or OTLP", info: "Its key is kept in Ocluso. In a terminal: ocluso log --to URL --level LEVEL.") {
                    Button("Set Up\u{2026}") { store.show(sheet: .sendLog) }
                        .buttonStyle(PillButton())
                        .disabled(store.loadState == .cliMissing || store.logTo == nil)
                }
            }
            }
        }
    }
}

// MARK: - General

struct GeneralSettings: View {
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var hotKey = HotKey.shared
    @State private var launchAtLogin = SMAppService.mainApp.status == .enabled
    @State private var hintsDone = PageHint.anyDone
    @State private var savedLaunchAtLogin = SMAppService.mainApp.status == .enabled
    @State private var loginError: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            SettingsGroup(title: "Checks") {
                SettingsRow(label: "Check that keys still work", help: "Every \(store.checkIntervalHours) hours, each key only with its own provider.") {
                    HStack(spacing: 10) {
                        Stepper("Every \(store.checkIntervalHours) hours", value: $store.checkIntervalHours, in: 1...168).labelsHidden().disabled(!store.backgroundChecks)
                        SettingsSwitch(label: "Ask providers regularly", on: $store.backgroundChecks)
                    }
                }
                UpdatesRow()
            }
            SettingsGroup(title: "Downloads") {
                SafetyRow(id: "downloads", label: "Watch Downloads for key files", help: "Only while Ocluso is open. SSH keys, AWS keys and files with a password always ask first.")
                SettingsRow(label: "Store them by itself, then tell me") {
                    SettingsSwitch(label: "Store them by itself", on: $store.autoKeep).disabled(!store.watchDownloads)
                }
            }
            SettingsGroup(title: "App") {
                SettingsRow(label: "Open Ocluso from anywhere with \(HotKey.label)",
                            help: store.shortcutOn && !hotKey.active ? (hotKey.voiceOver ? "Off while VoiceOver is on, which uses these keys itself." : "Another app already uses this shortcut.") : "") {
                    SettingsSwitch(label: "Global shortcut", on: $store.shortcutOn)
                }
                SettingsRow(label: "Open at login", help: loginError ?? "") {
                    SettingsSwitch(label: "Open at login", on: $launchAtLogin)
                }
                SettingsRow(label: "Run in the menu bar only", help: "No Dock icon while the window is closed.") {
                    SettingsSwitch(label: "Menu bar only", on: $store.menuBarOnly)
                }
                SettingsRow(label: "Command-line tool") {
                    Text(CLI.binaryPath.map { p in Folder.short(p) + (CLI.version(p).map { " (\($0))" } ?? "") } ?? "not found").font(.mono(size: 13)).foregroundStyle(Palette.soft)
                }
                if !store.hiddenTips.isEmpty {
                    SettingsRow(label: "Hidden suggestions") { Button("Show Again") { store.hiddenTips = [] }.buttonStyle(PillButton()) }
                }
                if hintsDone {
                    SettingsRow(label: "Hints you put away", help: "The one line at the foot of a page that says what you can do there.") {
                        Button("Show Again") { PageHint.showAll(); hintsDone = false }.buttonStyle(PillButton())
                    }
                }
            }
        }
        .task { await SafetySwitches.shared.load() }
        .onChange(of: launchAtLogin) { _, on in
            guard on != savedLaunchAtLogin else { return } // reverted after a failure
            do {
                if on { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() }
                savedLaunchAtLogin = on
                loginError = nil
            } catch {
                loginError = error.localizedDescription
                launchAtLogin = savedLaunchAtLogin
            }
        }
    }
}

enum SettingsOpener {
    /// Opens Settings from outside SwiftUI, on `tab` if given. macOS 14 ignores showSettingsWindow:, so this
    /// chooses Settings… in the app's own menu.
    @MainActor static func open(_ tab: String? = nil) {
        if let tab { UserDefaults.standard.set(tab, forKey: "settingsTab") }
        // Without a Dock icon the app is not active, and Settings would open behind other windows.
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
        guard let m = NSApp.mainMenu?.items.first?.submenu, let i = m.items.firstIndex(where: { $0.keyEquivalent == "," }) else { return }
        m.performActionForItem(at: i)
    }
}
