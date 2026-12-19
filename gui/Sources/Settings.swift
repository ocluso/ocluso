import SwiftUI
import ServiceManagement

/// The Settings window (APP_DESIGN.md §6, canvas "Settings"): a native settings window with its tabs in the
/// toolbar. Every setting from before keeps a place. Rules joins when ocluso's rules exist (RULES.md phase 1).
struct SettingsView: View {
    @AppStorage("settingsTab") private var tab = "access"

    var body: some View {
        TabView(selection: $tab) {
            AccessSettings().tabItem { Label("Access", systemImage: "lock.shield") }.tag("access")
            ProjectsSettings().tabItem { Label("Projects", systemImage: "folder") }.tag("projects")
            AlertSettings().tabItem { Label("Alerts", systemImage: "bell") }.tag("alerts")
            AppearanceSettings().tabItem { Label("Appearance", systemImage: "circle.lefthalf.filled") }.tag("look")
            LogSettings().tabItem { Label("Logs", systemImage: "doc.text.magnifyingglass") }.tag("logs")
            GeneralSettings().tabItem { Label("General", systemImage: "gearshape") }.tag("general")
        }
        .frame(width: 600)
        .tint(Palette.mint)
    }
}

/// A settings row's help line.
private struct Help: View {
    let text: String
    init(_ text: String) { self.text = text }
    var body: some View { Text(text).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true) }
}

// MARK: - Access

struct AccessSettings: View {
    @EnvironmentObject var store: TokenStore
    @State private var backend = "keychain"
    @State private var savedBackend = "keychain" // what the CLI last reported
    @State private var backendBusy = true // until the first load finishes, and while saving
    @State private var backendError: String?
    @State private var floor = "standard"
    @State private var savedFloor = "standard"
    @State private var floorBusy = true
    @State private var floorError: String?

    private struct Levels: Decodable { var floor: String? }

    var body: some View {
        Form {
            Section("Touch ID and copying") {
                // Turning it off needs the same proof, or it would protect nothing.
                Toggle("Ask before copying a key", isOn: Binding(get: { store.authBeforeCopy }, set: { on in
                    if on { store.authBeforeCopy = true; return }
                    Task { if await TokenStore.authenticate("turn off the check before copying") { store.authBeforeCopy = false } }
                }))
                Help("Touch ID or your password before a key goes to the clipboard. 1Password asks by itself. \(Seatbelt.text)")
            }
            Section("Every key") {
                Picker("Every key is at least", selection: $floor) {
                    Text("Standard").tag("standard")
                    Text("Ask").tag("ask")
                    Text("Never handed out").tag("never-handed-out")
                }
                .pickerStyle(.segmented)
                .onChange(of: floor) { _, v in
                    guard v != savedFloor else { return }
                    floorBusy = true
                    Task {
                        defer { floorBusy = false }
                        let r = await CLI.run(["level", "--floor", v])
                        if r.ok { savedFloor = v; floorError = nil; await store.refresh() } else { floorError = r.message; floor = savedFloor }
                    }
                }
                .disabled(floorBusy)
                if let e = floorError { InlineError(text: e) }
                Help(floorHelp)
            }
            Section("Storage") {
                Picker("Keep new keys in", selection: $backend) {
                    Text("macOS Keychain").tag("keychain")
                    Text("1Password").tag("1password")
                }
                .onChange(of: backend) { _, v in
                    guard v != savedBackend else { return } // loaded or reverted, not picked
                    backendBusy = true
                    Task {
                        defer { backendBusy = false }
                        let r = await CLI.run(["backend", "set", v])
                        if r.ok { savedBackend = v; store.defaultStore = v; backendError = nil } else { backendError = r.message; backend = savedBackend }
                    }
                }
                .disabled(backendBusy)
                if let e = backendError { InlineError(text: e) }
                Help("1Password needs its command-line tool, with \u{201C}Integrate with 1Password CLI\u{201D} turned on under Settings > Developer. To move the keys you have: ocluso migrate --to 1password")
            }
            Section("AI agents") {
                LabeledContent("Who may use each key") { Text("On the key\u{2019}s page").foregroundStyle(.secondary) }
                Help("Pausing all agents, closing a conversation\u{2019}s Touch ID window when it ends, and asking each time in a folder come here with the next ocluso.")
            }
        }
        .formStyle(.grouped)
        .task {
            await store.refreshSetup()
            savedBackend = store.defaultStore
            backend = savedBackend
            backendBusy = false
            if let l = await CLI.run(["level", "--json"], timeout: 20).json(Levels.self), let f = l.floor { savedFloor = f; floor = f }
            floorBusy = false
        }
    }

    private var floorHelp: String {
        switch floor {
        case "ask": return "Ask: every key needs Touch ID before a command gets it. Keys can still be set higher on their own page."
        case "never-handed-out": return "Never handed out: programs get a stand-in, never the key itself, where ocluso can do that."
        default: return "Standard: shims hand each key to the commands it is for, and mask it in their output. Set a key higher on its own page."
        }
    }
}

// MARK: - Projects

struct ProjectsSettings: View {
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared

    var body: some View {
        Form {
            Section {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Set up a project")
                        Help("Choose its folder, the keys it needs, and approve its .ocluso.toml with Touch ID.")
                    }
                    Spacer()
                    Button("Set Up a Project\u{2026}") { if let url = AppCommands.chooseProject() { store.show(sheet: .setUpProject(url)) } }
                        .disabled(store.loadState == .cliMissing)
                }
            }
            Section("Projects") {
                let projects = store.projects.filter { $0.kind == "folder" }
                if projects.isEmpty { Text("No project asks for keys yet.").foregroundStyle(.secondary) }
                ForEach(projects) { p in
                    HStack(spacing: 10) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(Folder.name(p.path)).font(.system(.body, design: .monospaced))
                            Text(p.path).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                        }
                        Spacer()
                        StateChip(text: state(p).0, tone: state(p).1)
                        action(p)
                    }
                }
            }
        }
        .formStyle(.grouped)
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
            Button("Add \(k)") { store.show(sheet: .addNamed(k)) }
        } else if p.waits {
            Button("Review") { store.show(); nav.open(.folder(p.path)) }
        } else if p.state != "missing" {
            Button("Open") { store.show(); nav.open(.folder(p.path)) }
        }
    }
}

// MARK: - Alerts

struct AlertSettings: View {
    @ObservedObject private var events = LogWatch.shared
    @ObservedObject private var switches = SafetySwitches.shared

    var body: some View {
        Form {
            Section("Tell me when") {
                SafetyToggle(id: "alerts", label: "Something new uses a key, or one is refused")
                Help("Including a key going somewhere new: hosts of one program, key and company are one alert with one answer. It learns for three days first, and only sees what goes through Ocluso.")
                SafetyToggle(id: "plain", label: "A new key appears in plain text")
                Help("In shell files and history, .env and other project files, MCP settings, kubeconfig, and the logins of AWS, Docker and others. Open terminals say it themselves.")
            }
            Section("Projects and keys") {
                SafetyToggle(id: "projects", label: "A project is created, approved or changed")
                Toggle("A key is added, replaced or deleted outside this app", isOn: $events.keyChanges)
            }
            Section {
                Help(switches.loaded
                     ? "Kept by ocluso, where AI agents can\u{2019}t change them. Turning one off \(switches.touchID ? "takes Touch ID and " : "")is logged, and Ocluso shows it until it\u{2019}s on again."
                     : "Update the ocluso command to change these. Until then they stay on.")
            }
        }
        .formStyle(.grouped)
        .task { await switches.load() }
    }
}

/// A safety switch: ocluso keeps it, and a switch that is off says since when and by what.
struct SafetyToggle: View {
    let id: String
    let label: String
    @ObservedObject private var switches = SafetySwitches.shared

    var body: some View {
        Toggle(label, isOn: switches.binding(id))
            .disabled(!switches.loaded || switches.busy.contains(id))
        if let s = switches.state[id], s.warn == true {
            Label(s.offText, systemImage: "bell.slash").font(.caption).foregroundStyle(Theme.warn)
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
        Form {
            Section("Theme") {
                HStack(spacing: 12) {
                    ForEach(AppTheme.allCases, id: \.self) { t in
                        Button { theme = t; AppTheme.apply() } label: { ThemePreview(theme: t, on: theme == t) }.buttonStyle(.plain)
                            .accessibilityLabel(t.title).accessibilityAddTraits(theme == t ? [.isButton, .isSelected] : .isButton)
                    }
                }
                .padding(.vertical, 4)
            }
            Section {
                Picker("Start in", selection: $viewMode) { Text("Simple").tag(ViewMode.simple); Text("Detailed").tag(ViewMode.detailed) }.pickerStyle(.segmented)
                Help("Simple shows cards and sentences; Detailed shows lanes and lines. Switch any time in the toolbar, or with ⌘⇧S.")
                Picker("Text size", selection: $store.textSize) { ForEach(Theme.textSizes, id: \.id) { Text($0.name).tag($0.id) } }.pickerStyle(.segmented)
                Help("Also ⌘+ and ⌘− in the window.")
            }
            Section {
                Help("Motion and contrast follow your Mac\u{2019}s Accessibility settings. Marks differ by shape as well as colour: a square for stopped, a diamond for a new place, a ring for asking.")
            }
        }
        .formStyle(.grouped)
    }
}

/// A small window in a theme's colours: its toolbar, two lines of text, the mint button.
private struct ThemePreview: View {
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
            Text(theme.title).font(.system(size: 12, weight: .semibold))
        }
        .padding(10)
        .frame(maxWidth: .infinity)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(on ? Palette.mint : Color(nsColor: .separatorColor), lineWidth: on ? 2 : 1))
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
        Form {
            Section("Where activity goes") {
                LabeledContent("On this Mac") { Text("Always, in ocluso\u{2019}s own log").foregroundStyle(.secondary) }
                if let l = store.logTo, l.on {
                    LabeledContent(l.by == "company" ? "Your company\u{2019}s tool" : "Your own tool") {
                        Text(Outside.name(LogProduct.address(of: l.to), max: 50)).font(.system(.body, design: .monospaced)).foregroundStyle(.secondary)
                    }
                    LabeledContent("How much") { Text(l.level.capitalized).foregroundStyle(.secondary) }
                    if l.backlog > 0 { Help("\(Fmt.count(l.backlog, "line")) waiting to be sent.") }
                    if let d = l.last_success { Help("Last sent \(Fmt.ago(d)).") }
                } else {
                    LabeledContent("Another tool") { Text("Not sending").foregroundStyle(.secondary) }
                }
            }
            Section {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Send activity to a log tool")
                        Help("Splunk, Datadog, Grafana Loki, Elasticsearch or OTLP, with its key kept in ocluso. The same as ocluso log --to URL --level LEVEL.")
                    }
                    Spacer()
                    Button(store.logTo?.on == true && store.logTo?.by != "company" ? "Change\u{2026}" : "Set Up\u{2026}") { store.show(sheet: .sendLog) }
                        .disabled(store.loadState == .cliMissing || store.logTo == nil || store.logTo?.by == "company")
                }
            }
        }
        .formStyle(.grouped)
    }
}

// MARK: - General

struct GeneralSettings: View {
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var hotKey = HotKey.shared
    @State private var launchAtLogin = SMAppService.mainApp.status == .enabled
    @State private var savedLaunchAtLogin = SMAppService.mainApp.status == .enabled
    @State private var loginError: String?

    var body: some View {
        Form {
            Section("Checks") {
                Toggle("Ask providers regularly whether your keys still work", isOn: $store.backgroundChecks)
                Stepper("Every \(store.checkIntervalHours) hours", value: $store.checkIntervalHours, in: 1...168)
                    .disabled(!store.backgroundChecks)
                Help("A key goes to its own provider, or to the check you set up for it.")
            }
            Section("Downloads") {
                SafetyToggle(id: "downloads", label: "Watch Downloads for key files")
                Toggle("Store them by itself, then tell me", isOn: $store.autoKeep).disabled(!store.watchDownloads)
                Help("Only what arrives while Ocluso is open. SSH keys, AWS keys and files with a password always ask first. macOS asks you once to let Ocluso look into Downloads.")
            }
            Section("App") {
                Toggle("Open Ocluso from anywhere with \(HotKey.label)", isOn: $store.shortcutOn)
                if store.shortcutOn, !hotKey.active { Text(hotKey.voiceOver ? "Off while VoiceOver is on, which uses these keys itself." : "Another app already uses this shortcut.").font(.caption).foregroundStyle(Theme.warn) }
                Toggle("Open at login", isOn: $launchAtLogin)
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
                if let e = loginError { InlineError(text: e) }
                Toggle("Run in the menu bar only", isOn: $store.menuBarOnly)
                Help("No window at launch, and no Dock icon while the window is closed.")
                LabeledContent("Command-line tool", value: CLI.binaryPath.map { p in Folder.short(p) + (CLI.version(p).map { " (\($0))" } ?? "") } ?? "not found")
                if !store.hiddenTips.isEmpty { Button("Show Hidden Suggestions Again") { store.hiddenTips = [] } }
            }
        }
        .formStyle(.grouped)
        .task { await SafetySwitches.shared.load() }
    }
}
