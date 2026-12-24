import SwiftUI

/// Where new keys are kept: the keychain, 1Password, or a place in another secret manager, each by its
/// name. Settings and first run show the same choice; picking one tells the CLI (`ocluso backend set`).
struct StoreChooser: View {
    var label = "Keep new keys in"
    /// More than a line: behind an ⓘ.
    var info: String?
    /// First run: on the page itself, with no box around it, and it loads what is saved by itself.
    var plain = false
    @EnvironmentObject var store: TokenStore
    @State private var choice = "keychain" // keychain | 1password | a manager's id, such as "vault"
    @State private var place = "" // in that manager, as typed
    @State private var busy = false
    @State private var error: String?

    static func scheme(_ place: String) -> String { String(place.prefix(while: { $0 != ":" })) }
    /// The managers Ocluso can write a new key to, as the CLI lists them.
    private var managers: [SourcesResponse.Source] { store.sources.filter { $0.writes == true } }
    private var manager: SourcesResponse.Source? { managers.first { $0.id == choice } }
    private var isManager: Bool { choice != "keychain" && choice != "1password" }
    /// What is saved, as a choice: a place wins over the store.
    private var saved: String { store.keepAt.map(Self.scheme) ?? store.defaultStore }
    private var managerName: String { manager?.name ?? Token.managerLabel(choice + ":") }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .center, spacing: 16) {
                HStack(spacing: 6) {
                    Text(label).font(.ui(size: 13)).foregroundStyle(Palette.ink).fixedSize(horizontal: false, vertical: true)
                    if let info { InfoDot(info) }
                }
                .frame(maxWidth: plain ? nil : .infinity, alignment: .leading)
                Picker(label, selection: $choice) {
                    Text("macOS Keychain").tag("keychain")
                    Text("1Password").tag("1password")
                    ForEach(managers) { Text($0.name).tag($0.id) }
                    if isManager, manager == nil { Text(managerName).tag(choice) } // chosen, and the list is not here yet
                }
                .labelsHidden().pickerStyle(.menu).fixedSize().disabled(busy)
                if plain { Spacer(minLength: 0) }
            }
            .padding(.horizontal, plain ? 0 : 16).padding(.vertical, plain ? 0 : 12)
            if isManager {
                if !plain { Rectangle().fill(Palette.separator).frame(height: 1) }
                placeRow.padding(.horizontal, plain ? 0 : 16).padding(.top, plain ? 10 : 12).padding(.bottom, plain ? 0 : 12)
            }
            if let e = error { InlineError(text: e).padding(.horizontal, plain ? 0 : 16).padding(.top, plain ? 8 : 0).padding(.bottom, plain ? 0 : 12) }
        }
        .onChange(of: choice) { _, v in picked(v) }
        .onChange(of: store.keepAt) { _, _ in load() } // read from the CLI, or changed in the other place this is shown
        .onChange(of: store.defaultStore) { _, _ in load() }
        .task {
            load()
            if plain { await store.refreshSetup() }
            if store.sources.isEmpty { await store.refreshReports(ifOlderThan: 60) } // the managers, by name
        }
    }

    @ViewBuilder private var placeRow: some View {
        let typed = place.trimmingCharacters(in: .whitespacesAndNewlines)
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                TextField("Place", text: $place, prompt: Text(manager?.place ?? choice + "://"))
                    .textFieldStyle(.roundedBorder).font(.ui(size: 13, design: .monospaced)).autocorrectionDisabled().labelsHidden()
                    .onSubmit(usePlace)
                    .accessibilityLabel("Place in \(managerName)")
                Button(store.keepAt.map(Self.scheme) == choice ? "Change" : "Use") { usePlace() }.disabled(busy || typed.isEmpty || typed == store.keepAt || manager?.installed == false)
            }
            Group {
                if let at = store.keepAt, typed == at {
                    Text("New keys are written to \(managerName) once, and read there each time. Everyone who can read this place can read them. Logins, key files and Touch ID keys stay on this Mac.")
                } else if manager?.installed == false {
                    Text("\(managerName) needs its command-line tool on this Mac first.")
                } else {
                    Text("Where keys are kept in \(managerName), written without a key\u{2019}s name. Nothing that is there already is overwritten.")
                }
            }
            .font(.ui(size: 11.5)).foregroundStyle(Palette.faint).fixedSize(horizontal: false, vertical: true)
        }
    }

    private func load() {
        choice = saved
        place = store.keepAt ?? ""
    }

    private func picked(_ v: String) {
        guard v != saved else { place = store.keepAt ?? ""; return } // loaded or reverted, not picked
        error = nil
        guard v == "keychain" || v == "1password" else { place = ""; return } // a manager: saved once a place is given
        apply(v) { store.defaultStore = v; store.keepAt = nil }
    }

    /// Keeps new keys at the place that was typed, if the CLI takes it.
    private func usePlace() {
        let p = place.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !p.isEmpty, p != store.keepAt, !busy else { return }
        apply(p) { store.keepAt = p }
    }

    private func apply(_ what: String, then done: @escaping () -> Void) {
        busy = true
        Task {
            defer { busy = false }
            let r = await CLI.run(["backend", "set", what])
            if r.ok { done(); load(); error = nil } else { load(); error = r.message }
        }
    }
}
