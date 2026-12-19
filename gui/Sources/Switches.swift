import SwiftUI

/// Mirrors `ocluso notify --json`.
struct SwitchesResponse: Codable {
    struct Switch: Codable, Hashable, Identifiable {
        var id: String // alerts | plain | downloads | projects
        var title: String
        var about: String
        var on: Bool
        var `default`: Bool
        var warn: Bool?
        var off_at: Date?
        var off_by: String?
        var off_chain: [String]?
        var unrecorded: Bool?

        /// "Turned off 19 Dec at 14:02, in the Ocluso app, approved with Touch ID."
        var offText: String {
            if unrecorded == true { return "Off, and Ocluso\u{2019}s log has no record of anyone turning it off: something changed its settings file directly." }
            guard let at = off_at else { return "Off." }
            let by = Outside.text(off_by ?? "", max: 120)
            let chain = (off_chain ?? []).prefix(4).map { Outside.name($0, max: 30) }.joined(separator: " \u{2190} ")
            return "Turned off \(at.formatted(date: .abbreviated, time: .shortened))" + (by.isEmpty ? "" : ", \(by)") + "." + (chain.isEmpty ? "" : " From: \(chain).")
        }
    }
    var switches: [Switch]
    var from_app: Bool?
    var touch_id: Bool?
}

/// The app's safety switches: alerts, plain-text alerts, the Downloads watch and project
/// notifications. They live in ocluso's settings, not in this app's preferences, which any
/// program can change with `defaults write`. Agents can't change them; turning one off takes
/// Touch ID, and while one is off the app says so, with when and by what, until it is on again.
@MainActor final class SafetySwitches: ObservableObject {
    static let shared = SafetySwitches()

    /// Until the CLI answers, every switch is at its default: nothing is silenced by not knowing.
    @Published private(set) var state: [String: SwitchesResponse.Switch] = [:]
    @Published private(set) var loaded = false
    @Published private(set) var busy: Set<String> = []
    @Published private(set) var touchID = true

    private static let defaults = ["alerts": true, "plain": true, "downloads": false, "projects": true]
    /// The app's old preference keys, carried over once.
    private static let oldKeys = ["alerts": "alerts", "plain": "plainAlerts", "downloads": "watchDownloads", "projects": "notifyProjects"]
    private static let movedKey = "safetySwitchesMoved"

    private var timer: Timer?
    private var stamp: Date?

    func on(_ id: String) -> Bool { state[id]?.on ?? Self.defaults[id] ?? true }
    /// The switches that are off and shouldn't go unnoticed, in the CLI's order.
    var warnings: [SwitchesResponse.Switch] { ["alerts", "plain", "projects", "downloads"].compactMap { state[$0] }.filter { $0.warn == true } }

    /// Same lookup as config.TokensFile() in the CLI.
    private static var file: String {
        let env = ProcessInfo.processInfo.environment.filter { !$0.value.isEmpty }
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        return (env["OCLUSO_HOME"] ?? (env["XDG_CONFIG_HOME"] ?? "\(home)/.config") + "/ocluso") + "/tokens.json"
    }

    func start() {
        guard timer == nil else { return }
        Task {
            await moveOldPreferences()
            await load()
        }
        // ocluso's settings change when a switch does, from here or a terminal: their date is enough.
        let t = Timer(timeInterval: 3, repeats: true) { _ in MainActor.assumeIsolated { SafetySwitches.shared.look() } }
        t.tolerance = 1
        RunLoop.main.add(t, forMode: .common)
        timer = t
    }

    private func look() {
        let now = try? FileManager.default.attributesOfItem(atPath: Self.file)[.modificationDate] as? Date
        guard now != stamp else { return }
        stamp = now
        Task { await load() }
    }

    func load() async {
        guard let r = await CLI.run(["notify", "--json"], timeout: 20).json(SwitchesResponse.self) else { return }
        let before = Dictionary(uniqueKeysWithValues: Self.defaults.keys.map { ($0, on($0)) })
        state = Dictionary(uniqueKeysWithValues: r.switches.map { ($0.id, $0) })
        touchID = r.touch_id ?? true
        loaded = true
        TokenStore.shared.objectWillChange.send() // the menu bar icon and Needs you
        for (id, was) in before where on(id) != was { changed(id) }
    }

    /// Turning one off asks for Touch ID in ocluso's own window: the CLI waits for it.
    func set(_ id: String, _ on: Bool) async {
        guard !busy.contains(id) else { return }
        busy.insert(id)
        defer { busy.remove(id) }
        let r = await CLI.run(["notify", id, on ? "on" : "off"], timeout: 120)
        if !r.ok { TokenStore.shared.failed(r.timedOut ? "Nobody answered the Touch ID prompt in time. Nothing was changed" : r.message) }
        await load()
    }

    func binding(_ id: String) -> Binding<Bool> {
        Binding(get: { self.on(id) }, set: { v in Task { await self.set(id, v) } })
    }

    /// What follows a switch, wherever it was changed.
    private func changed(_ id: String) {
        switch id {
        case "plain": Task { await PlainWatch.shared.switched() }
        case "downloads":
            let store = TokenStore.shared
            DownloadsWatch.shared.update(on: on(id))
            Task { await store.refreshKeyFiles() }
        default: break
        }
    }

    /// The app kept these in its own preferences before. They are handed to ocluso once, which
    /// keeps a switch off only if the user confirms it with Touch ID, and are never read again.
    private func moveOldPreferences() async {
        let d = UserDefaults.standard
        guard !d.bool(forKey: Self.movedKey) else { return }
        let had = Self.oldKeys.sorted { $0.key < $1.key }.compactMap { id, key in (d.object(forKey: key) as? Bool).map { "\(id)=\($0 ? "on" : "off")" } }
        if !had.isEmpty {
            let r = await CLI.run(["notify", "--from-app", had.joined(separator: ",")], timeout: 120)
            guard r.ok else { return } // an older ocluso: try again with the next start
        }
        for key in Self.oldKeys.values { d.removeObject(forKey: key) }
        d.set(true, forKey: Self.movedKey)
    }

    /// One row on Needs you for each switch that is off. They can't be hidden: only turning
    /// the switch back on takes them away.
    var tips: [Tip] {
        warnings.map { s in
            Tip(id: "switch-\(s.id)", symbol: "bell.slash", title: "\(s.title) \(s.title.hasSuffix("s") ? "are" : "is") off",
                short: s.unrecorded == true ? "no record of who" : (s.off_at.map { "since \(Fmt.ago($0))" } ?? "off"),
                text: "\(s.offText) Until it\u{2019}s on again, Ocluso doesn\u{2019}t tell you when \(s.about).",
                button: "Turn On", command: "ocluso notify \(s.id) on", hideable: false) { Task { await SafetySwitches.shared.set(s.id, true) } }
        }
    }
}
