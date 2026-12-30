import SwiftUI

/// Mirrors `ocluso _update`: whether Ocluso looks for new versions, and what it knows.
struct UpdateInfo: Codable, Equatable {
    var on: Bool
    var by_env: Bool? // off for the whole Mac, not by the setting
    var current: String
    var latest: String? // only if it is newer
    var by: String // formula | cask | app | archive | source
    var command: String? // none where there is a page instead
}

/// Tells about a newer release of the app, in Needs you. The CLI inside the app does the looking, at most once a
/// day and never for an app that is up to date, and knows how the app was installed. Nothing is ever installed here.
@MainActor final class Updates: ObservableObject {
    static let shared = Updates()
    /// Fixed here: no answer from the network ever decides what is opened.
    static let page = URL(string: "https://github.com/ocluso/ocluso/releases/latest")!

    @Published private(set) var info: UpdateInfo?
    @Published private(set) var busy = false
    private var looked = Date.distantPast

    /// Called every minute; asks the CLI once an hour, which asks GitHub once a day.
    func tick() async {
        guard Date().timeIntervalSince(looked) >= 3600 else { return }
        await load()
    }

    func load() async {
        guard let cli = CLI.bundledPath else { return } // an installed one may be older, and speaks for itself
        looked = Date()
        show(await CLI.run(["_update"], executable: cli, timeout: 40).json(UpdateInfo.self))
    }

    func show(_ new: UpdateInfo?) {
        guard new != info else { return }
        info = new
        TokenStore.shared.objectWillChange.send() // Needs you
    }

    func set(_ on: Bool) async {
        guard !busy, let cli = CLI.bundledPath else { return }
        busy = true
        defer { busy = false }
        let r = await CLI.run(["updates", on ? "on" : "off"], executable: cli, timeout: 20)
        if !r.ok { TokenStore.shared.failed(r.message) }
        await load()
    }

    var tips: [Tip] { Self.tip(info).map { [$0] } ?? [] }

    /// Hidden for one version, it comes back with the next.
    static func tip(_ info: UpdateInfo?) -> Tip? {
        guard let info, info.on, let latest = info.latest else { return nil }
        let command = info.command.flatMap { $0.isEmpty ? nil : $0 }
        return Tip(id: "update-\(latest)", symbol: "arrow.up.circle", title: "Ocluso \(latest) is out", short: "You have \(info.current)",
                   text: "Only the latest release gets security fixes. " + (info.by == "source" ? "Run this in the folder you cloned" : command != nil ? "Run this in a terminal" : "Download Ocluso.zip and replace the app") + ", then quit Ocluso and open it again.",
                   button: command != nil ? "Copy command" : "Open download page", command: command) {
            guard let command else { NSWorkspace.shared.open(page); return }
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(command, forType: .string)
            TokenStore.shared.succeeded("Copied. Run it in a terminal")
        }
    }
}

/// The row in Settings › General. The switch is ocluso's own setting (`ocluso updates`), so it counts in the terminal too.
struct UpdatesRow: View {
    @ObservedObject private var updates = Updates.shared
    var body: some View {
        let env = updates.info?.by_env == true
        SettingsRow(label: "Tell me about new versions",
                    help: env ? "Switched off for this Mac with OCLUSO_NO_UPDATE_CHECK." : "Once a day, Ocluso asks GitHub for the number of the latest release. It sends nothing about you and installs nothing.") {
            SettingsSwitch(label: "Tell me about new versions", on: Binding(get: { updates.info?.on ?? true }, set: { v in Task { await updates.set(v) } }))
                .disabled(updates.info == nil || env || updates.busy)
        }
        .task { await updates.load() }
    }
}
