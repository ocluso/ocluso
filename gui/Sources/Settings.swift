import SwiftUI
import ServiceManagement

struct SettingsView: View {
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var hotKey = HotKey.shared
    @ObservedObject private var alerts = AlertWatch.shared
    @ObservedObject private var events = LogWatch.shared
    @ObservedObject private var plain = PlainWatch.shared
    @ObservedObject private var switches = SafetySwitches.shared
    @State private var launchAtLogin = SMAppService.mainApp.status == .enabled
    @State private var backend = "keychain"
    @State private var savedBackend = "keychain" // what the CLI last reported
    @State private var backendBusy = true // until the first load finishes, and while saving
    @State private var backendError: String?
    @State private var savedLaunchAtLogin = SMAppService.mainApp.status == .enabled
    @State private var loginError: String?
    @AppStorage(ViewMode.key) private var viewMode = ViewMode.standard

    var body: some View {
        Form {
            Section("Checks") {
                Toggle("Ask providers regularly whether your keys still work", isOn: $store.backgroundChecks)
                Stepper("Every \(store.checkIntervalHours) hours", value: $store.checkIntervalHours, in: 1...168)
                    .disabled(!store.backgroundChecks)
                Text("A key goes to its own provider, or to the check you set up for it.")
                    .font(.caption).foregroundStyle(.secondary)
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
                Text("1Password needs its command-line tool, with \u{201C}Integrate with 1Password CLI\u{201D} turned on under Settings > Developer. To move the keys you have: ocluso migrate --to 1password")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Section("Security") {
                // Turning it off needs the same proof, or it would protect nothing.
                Toggle("Ask for Touch ID or your password before copying a key", isOn: Binding(get: { store.authBeforeCopy }, set: { on in
                    if on { store.authBeforeCopy = true; return }
                    Task { if await TokenStore.authenticate("turn off the check before copying") { store.authBeforeCopy = false } }
                }))
                Text("1Password asks by itself. \(Seatbelt.text)").font(.caption).foregroundStyle(.secondary)
            }
            Section("Alerts") {
                safety("alerts", "Tell me when something new uses a key")
                Text("Also when one is refused. It learns for three days first, and only sees what goes through Ocluso.").font(.caption).foregroundStyle(.secondary)
                safety("plain", "Tell me when a new key appears in plain text")
                Text("In shell files and history, .env and other project files, MCP settings, kubeconfig, and the logins of AWS, Docker and others. Open terminals say it themselves.").font(.caption).foregroundStyle(.secondary)
                safety("projects", "Tell me when a project is created, approved or changed")
                Toggle("Tell me when a key is added, replaced or deleted outside this app", isOn: $events.keyChanges)
                Text(switches.loaded
                     ? "Kept by ocluso, where AI agents can\u{2019}t change them. Turning one off \(switches.touchID ? "takes Touch ID and " : "")is logged, and Ocluso shows it until it\u{2019}s on again."
                     : "Update the ocluso command to change these. Until then they stay on.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Section("Downloads") {
                safety("downloads", "Watch Downloads for key files")
                Toggle("Store them by itself, then tell me", isOn: $store.autoKeep).disabled(!store.watchDownloads)
                Text("Only what arrives while Ocluso is open. SSH keys, AWS keys and files with a password always ask first. macOS asks you once to let Ocluso look into Downloads.").font(.caption).foregroundStyle(.secondary)
            }
            Section("Look") {
                Picker("View", selection: $viewMode) { Text("Detailed").tag(ViewMode.detailed); Text("Simple").tag(ViewMode.simple) }.pickerStyle(.segmented)
                Picker("Text size", selection: $store.textSize) { ForEach(Theme.textSizes, id: \.id) { Text($0.name).tag($0.id) } }.pickerStyle(.segmented)
                Text("Detailed shows lanes and lines, Simple cards and sentences; also ⌘⇧S. Text size: also ⌘+ and ⌘−. Light or dark, contrast and motion follow your Mac's own settings.").font(.caption).foregroundStyle(.secondary)
            }
            Section("General") {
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
                Text("No window at launch, and no Dock icon while the window is closed.").font(.caption).foregroundStyle(.secondary)
                LabeledContent("Command-line tool", value: CLI.binaryPath.map { p in Folder.short(p) + (CLI.version(p).map { " (\($0))" } ?? "") } ?? "not found")
                if !store.hiddenTips.isEmpty { Button("Show Hidden Suggestions Again") { store.hiddenTips = [] } }
            }
        }
        .formStyle(.grouped)
        .task { await switches.load() }
        .padding(.vertical, 8)
        .task {
            await store.refreshSetup()
            savedBackend = store.defaultStore
            backend = savedBackend
            backendBusy = false
        }
    }

    /// A safety switch: ocluso keeps it, and a switch that is off says since when and by what.
    @ViewBuilder private func safety(_ id: String, _ label: String) -> some View {
        Toggle(label, isOn: switches.binding(id))
            .disabled(!switches.loaded || switches.busy.contains(id))
        if let s = switches.state[id], s.warn == true {
            Label(s.offText, systemImage: "bell.slash").font(.caption).foregroundStyle(Theme.warn)
        }
    }
}
