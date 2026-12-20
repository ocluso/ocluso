import SwiftUI

/// Which agent conversations are paused, and whether all agents are (`ocluso pause --list --json`, #65).
/// Shared by every place with a Pause button, and by the menu bar icon.
@MainActor final class PauseState: ObservableObject {
    static let shared = PauseState()
    @Published private(set) var sessions: Set<String> = []
    @Published private(set) var all: Date? // all agents paused since then
    @Published private(set) var working = false
    @Published var error: String?
    private var loaded = Date.distantPast

    func refresh(force: Bool = false) async {
        guard force || Date().timeIntervalSince(loaded) > 20 else { return }
        loaded = Date()
        struct List: Decodable { struct S: Decodable { var session: String }; var sessions: [S]?; var agents: Date? }
        guard let l: List = await CLI.run(["pause", "--list", "--json"], timeout: 10).json() else { return }
        sessions = Set(l.sessions?.map(\.session) ?? [])
        all = l.agents
    }

    func isPaused(_ session: String?) -> Bool { all != nil || session.map(sessions.contains) == true }

    /// Pauses or resumes one conversation.
    func toggle(_ session: String) async {
        await run([sessions.contains(session) ? "resume" : "pause", "--session", session])
    }

    func toggleAll() async { await run(all == nil ? ["pause", "--agents"] : ["resume", "--agents"]) }

    private func run(_ args: [String]) async {
        working = true
        defer { working = false }
        let r = await TokenStore.shared.perform(args)
        error = r.ok ? nil : r.message
        await refresh(force: true)
    }
}

/// A small red Pause / Resume for one conversation.
struct PauseButton: View {
    let session: String
    var compact = false
    @ObservedObject private var pause = PauseState.shared
    var body: some View {
        let paused = pause.sessions.contains(session)
        Button { Task { await pause.toggle(session) } } label: {
            Label(paused ? "Resume" : "Pause", systemImage: paused ? "play.fill" : "pause.fill")
                .labelStyle(.titleAndIcon).font(.ui(size: compact ? 11.5 : 12, weight: .medium))
                .foregroundStyle(paused ? Palette.ink : Palette.red)
        }
        .buttonStyle(PillButton()).disabled(pause.working || pause.all != nil)
        .help(pause.all != nil ? "All agents are paused" : paused ? "It gets keys again" : "It gets no key until you resume it. Terminals keep working")
        .task { await pause.refresh() }
    }
}
