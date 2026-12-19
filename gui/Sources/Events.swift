import SwiftUI

/// Watches the activity log for what happens outside the app: a project made or approved in a
/// terminal, an approval withdrawn, a key added or replaced by a script. It tells you, and keeps
/// the pages up to date. Blocked attempts and first uses are told by AlertWatch already.
@MainActor final class LogWatch: ObservableObject {
    static let shared = LogWatch()

    /// The user's choice, kept by ocluso where agents can't change it (`ocluso notify projects`).
    var projects: Bool { SafetySwitches.shared.on("projects") }
    @Published var keyChanges = UserDefaults.standard.bool(forKey: "notifyKeyChanges") {
        didSet { UserDefaults.standard.set(keyChanges, forKey: "notifyKeyChanges") }
    }

    private var timer: Timer?
    private var path: String?
    private var stamp: Date?
    private var seen = Set<String>()
    private var started = Date()
    private var looking = false
    private var lastRefresh = Date.distantPast

    /// The log only grows when something happens, so its date is enough to look at every two seconds.
    func start() {
        guard timer == nil else { return }
        started = Date()
        let t = Timer(timeInterval: 2, repeats: true) { _ in MainActor.assumeIsolated { LogWatch.shared.look() } }
        t.tolerance = 0.5
        RunLoop.main.add(t, forMode: .common)
        timer = t
    }

    private func look() {
        guard !looking else { return }
        guard let path else {
            looking = true
            Task { // where the log is, from the CLI: the app doesn't guess at its files
                path = await CLI.run(["log", "--json", "-n", "1"], timeout: 20).json(LogResponse.self)?.path
                looking = false
            }
            return
        }
        let now = try? FileManager.default.attributesOfItem(atPath: path)[.modificationDate] as? Date
        guard now != stamp else { return }
        let first = stamp == nil
        stamp = now
        looking = true
        Task { await read(first: first); looking = false }
    }

    private func read(first: Bool) async {
        let store = TokenStore.shared
        guard let entries = await store.log(["--since", "10m", "-n", "0"]) else { return }
        let fresh = entries.filter { !seen.contains($0.id) }
        seen.formUnion(fresh.map(\.id))
        if seen.count > 5000 { seen = Set(entries.map(\.id)) }
        guard !first else { return }
        for e in fresh.reversed() where e.time >= started.addingTimeInterval(-5) { tell(e) }
        // Keep the pages current, but not more often than every ten seconds while an agent is busy.
        if Date().timeIntervalSince(lastRefresh) > 10 {
            lastRefresh = Date()
            await store.refresh()
            if fresh.contains(where: { ["trust", "untrust", "add", "remove", "rotate"].contains($0.event) }) { await store.refreshReports() }
        }
    }

    /// The app's own actions are on screen already: only what came from elsewhere is told.
    private func tell(_ e: AuditEntry) {
        guard e.via != "gui", !TokenStore.shared.isOwn(e.time) else { return }
        let folder = e.cwd.map { Folder.name(Folder.short($0)) } ?? "a folder"
        let keys = (e.tokens ?? []).formatted(.list(type: .and))
        let who = e.isAgent ? Agents.label(e.actor) : "You"
        switch e.event {
        case "trust" where projects:
            let made = e.result?.contains("project init") == true || e.result?.contains("written by") == true
            Notifier.post(id: "project-\(e.cwd ?? e.id)", title: made ? "New project: \(folder)" : "Project approved: \(folder)",
                          body: keys.isEmpty ? "Commands there can now get the keys it names." : "Commands there can now get \(keys).", page: "projects")
        case "untrust" where projects:
            Notifier.post(id: "project-\(e.cwd ?? e.id)", title: "Approval withdrawn: \(folder)", body: "Commands there get no keys from it until it's approved again.", page: "projects")
        case "add" where keyChanges, "rotate" where keyChanges, "remove" where keyChanges:
            let verb = ["add": "added", "rotate": "replaced", "remove": "deleted"][e.event] ?? e.event
            Notifier.post(id: "key-\(e.id)", title: "\(keys.isEmpty ? "A key" : keys) \(verb)", body: "\(who) did it \(e.isAgent ? "" : "in a terminal")".trimmingCharacters(in: .whitespaces) + ".", page: "keys")
        default: break
        }
    }

    /// A project file that changed after you approved it gets no keys until you look again.
    func compare(_ old: [TrustRow]?, _ new: [TrustRow]?) {
        guard projects, let old, let new else { return }
        for r in new where r.state == "changed" {
            guard old.first(where: { $0.path == r.path })?.state == "trusted" else { continue }
            let dir = r.path.hasSuffix("/.ocluso.toml") ? (r.path as NSString).deletingLastPathComponent : r.path
            Notifier.post(id: "project-changed-\(r.path)", title: "\(Folder.name(Folder.short(dir))) changed",
                          body: "Its \((r.path as NSString).lastPathComponent) changed since you approved it. Commands there get no keys from it until you approve it again.", page: "projects")
        }
    }
}
