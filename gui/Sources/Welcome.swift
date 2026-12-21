import SwiftUI

/// Mirrors `ocluso start --dry-run --json` (never contains a value).
struct StartPlan: Codable, Equatable {
    struct Key: Codable, Identifiable, Hashable {
        var id: String { "\(file):\(line)" }
        var name: String
        var file: String
        var line: Int
        var action: String // move | keep
        var commands: [String]?
        var reason: String?
        var ask: Bool?   // it can move once the user says what uses it
        var plain: Bool? // the file holds the key itself
        var seal: Seal?  // can it be Sealed from the start; nil: no
    }
    /// Everything a key is for goes through the key holder, or why not. The hosts and header are what
    /// `holder move` takes.
    struct Seal: Codable, Hashable {
        var can: Bool
        var hosts: [String]?
        var header: String?
        var raw: [String]? // its tools that need the key itself
        var why: String?
    }
    struct Server: Codable, Identifiable, Hashable {
        var id: String { "\(file)|\(server)" }
        var server: String
        var app: String?
        var file: String
        var keys: [String]?
    }
    var keys: [Key]
    var tools: [String]
    var files: Int?
    var mcp: [Server]?
    var left: [String]? // what else stays, and why
    var guess: [String]? // installed programs that often use a key

    /// What stays whatever the user says.
    var fixed: [Key] { keys.filter { $0.action != "move" && $0.ask != true } }
    var staying: Int { fixed.count + (left ?? []).count }
}

/// What Ocluso can't do, in the places where people decide to rely on it.
struct Seatbelt: View {
    static let text = "A seatbelt, not a wall: a program running as you that really tries can still reach the keychain."
    var body: some View { Text(Self.text).font(.ui(size: 12)).foregroundStyle(Theme.soft).fixedSize(horizontal: false, vertical: true) }
}

/// The command-line tool is missing: one command, and the app goes on by itself once it is there.
struct InstallCLI: View {
    @EnvironmentObject var store: TokenStore
    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            SymbolMark(symbol: "terminal.fill", size: 40)
            Text("One thing to install").font(.ui(size: 20, weight: .semibold)).foregroundStyle(Theme.ink).accessibilityAddTraits(.isHeader)
            Text("Ocluso works through its command-line tool. Run this in a terminal:").font(.ui(size: 14)).foregroundStyle(Theme.ink)
            CommandSnippet(command: "brew install deeajayi/tap/ocluso")
            HStack(spacing: 8) { ProgressView().controlSize(.small); Text("Waiting for it. This page goes on by itself.").font(.ui(size: 13)).foregroundStyle(Theme.soft) }
            Text("Any keys you have stored are safe.").font(.ui(size: 13)).foregroundStyle(Theme.soft)
        }
        .frame(maxWidth: 440, alignment: .leading).padding(26).card()
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .task {
            while !Task.isCancelled {
                if CLI.binaryPath != nil { await store.retry(); return }
                try? await Task.sleep(for: .seconds(2))
            }
        }
    }
}
