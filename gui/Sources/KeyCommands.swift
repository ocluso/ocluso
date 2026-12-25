import SwiftUI

// MARK: - The commands that get a key, and the program behind each

/// Mirrors `ocluso programs --json --key NAME`.
struct ProgramsResponse: Codable, Equatable {
    var programs: [Remembered]?
    var commands: [CommandProgram]?

    /// A program ocluso remembers for a command name.
    struct Remembered: Codable, Equatable {
        var command: String
        var path: String
        var real: String?
        var signer: String?
        var since: String?
        var by_you: Bool?
    }
}

/// What a command name stands for today, and what its next use with a key would do.
struct CommandProgram: Codable, Hashable, Identifiable {
    var command: String
    var keys: [String]?
    var path: String?   // what PATH finds today
    var real: String?   // the file behind any links
    var signer: String? // Developer ID, checked
    var state: String   // same | fits | new | asks | refused | missing
    var how: String?    // checksum | script | signature | version | admin | you
    var since: String?  // when the program it is checked against was remembered
    var was: String?    // asks: the program that had the keys before
    var why: String?
    var id: String { command }

    var sinceDate: Date? { since.flatMap { ISO8601DateFormatter().date(from: $0) } }

    /// The chip: a word, and how it looks.
    var chip: (String, Node.Tone) {
        switch state {
        case "same": ("Same program", .good)
        case "fits": (how == "admin" ? "Part of macOS" : "Updated", .good)
        case "new": ("Not seen yet", .quiet)
        case "asks": ("Changed", .warn)
        case "refused": ("Refused", .bad)
        default: ("Not found", .quiet)
        }
    }

    /// How ocluso knows, in a few words.
    var check: String {
        let day = sinceDate.map(Fmt.short)
        switch (state, how ?? "") {
        case ("same", "you"): return "You allowed it" + (day.map { " on \($0)" } ?? "")
        case ("same", _): return (signer?.isEmpty == false ? "The same file and signature" : "The same file") + (day.map { " as on \($0)" } ?? "")
        case ("fits", "version"): return "New version, same install"
        case ("fits", "signature"): return "Same developer's signature"
        case ("fits", "script"): return "Script edited in place"
        case ("fits", "admin"): return "Only an administrator can change it"
        case ("fits", _): return "Passes without a question"
        case ("new", _): return "Remembered the first time it gets a key"
        case ("asks", _): return (was.map { "Was \(Folder.short($0)) · " } ?? "") + "Touch ID once at its next use"
        case ("refused", _): return "Gets no key from there"
        default: return "Not on your PATH"
        }
    }

    var needsYou: Bool { state == "asks" }
}

/// The key page's list of commands that get the key: each one's program, whether it is still the one remembered, and since when.
/// Updates that ocluso can verify (checksum, signature, same install) pass silently; only another program asks.
struct KeyCommands: View {
    let token: Token
    var fixed: [CommandProgram]? // previews: no CLI
    @EnvironmentObject var store: TokenStore
    @State private var loaded: [CommandProgram]?
    @State private var working: String?
    @State private var error: String?
    /// In a line of the key page the line is the box, so this draws its name small and no box of its own.
    @Environment(\.inKeyRow) private var bare

    private var list: [CommandProgram] { fixed ?? loaded ?? (token.commands ?? []).map { CommandProgram(command: $0, state: "new") } }

    var body: some View {
        let l = list
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .firstTextBaseline) {
                Text("Commands that get it").font(.ui(size: bare ? 11.5 : 13, weight: .semibold)).foregroundStyle(bare ? Palette.faint : Palette.ink).accessibilityAddTraits(.isHeader)
                Spacer()
                Text(summary(l)).font(.ui(size: 11.5)).foregroundStyle(l.contains(where: \.needsYou) ? Palette.amber : Palette.faint)
                InfoDot("Ocluso remembers the program behind each name: the file itself, and who signed it. Updates in the same install and new versions from the same developer pass without a question. Another program under the name asks for Touch ID once.")
            }
            .padding(.horizontal, bare ? 14 : 0)
            VStack(alignment: .leading, spacing: 0) {
                if l.isEmpty {
                    Text("No command gets it by itself. Use it with ocluso run.").font(.ui(size: 13)).foregroundStyle(Palette.faint).padding(14)
                } else {
                    ForEach(Array(l.enumerated()), id: \.element.id) { i, c in
                        if i > 0 { Hairline() }
                        row(c)
                    }
                }
                if fixed == nil, let shell = store.setupStatus["shell"], shell != "set up", shell != "left out" { // left out: their choice
                    Hairline()
                    HStack(spacing: 8) {
                        Text("Your terminal isn't connected yet").font(.ui(size: 13)).foregroundStyle(Palette.amber)
                        Button("Connect") { store.sheet = .agents }.buttonStyle(PillButton())
                    }
                    .padding(.horizontal, 14).padding(.vertical, 10)
                }
                if let e = error { Hairline(); InlineError(text: e).padding(.horizontal, 14).padding(.vertical, 10) }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Palette.card.fill(bare ? Color.clear : Palette.box)).overlay(Palette.card.strokeBorder(bare ? Color.clear : Palette.separator))
        }
        .task(id: "\(token.name) \(token.commands ?? []) \(store.activityRevision)") { if fixed == nil { await load() } }
    }

    private func summary(_ l: [CommandProgram]) -> String {
        let odd = l.filter(\.needsYou).map(\.command)
        if !odd.isEmpty { return "\(odd.formatted(.list(type: .and))) changed" }
        let checked = l.filter { $0.state == "same" || $0.state == "fits" }.count
        return checked == 0 ? "" : checked == l.count ? (l.count == 1 ? "Checked silently" : "All \(l.count) checked silently") : "\(checked) of \(l.count) checked"
    }


    private func row(_ c: CommandProgram) -> some View {
        HStack(alignment: .center, spacing: 12) {
            Text(c.command).font(.mono(size: 13, weight: .semibold)).foregroundStyle(Palette.ink)
                .frame(minWidth: S(84), alignment: .leading).lineLimit(1)
            VStack(alignment: .leading, spacing: 2) {
                Text(c.path.map(Folder.short) ?? "—").font(.mono(size: 13)).foregroundStyle(Palette.soft)
                    .lineLimit(1).truncationMode(.middle).help(c.real ?? c.path ?? "")
                Text(c.state == "refused" ? (c.why ?? c.check) : c.check).font(.ui(size: 11.5))
                    .foregroundStyle(c.needsYou ? Palette.amber : Palette.faint).lineLimit(2).fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 8)
            StateChip(text: c.chip.0, tone: c.chip.1)
            actions(c)
        }
        .padding(.horizontal, 14).padding(.vertical, 10)
    }

    @ViewBuilder private func actions(_ c: CommandProgram) -> some View {
        if working == c.command { ProgressView().controlSize(.small) }
        if c.needsYou {
            Button("Allow it\u{2026}") { Task { await repin(c) } }.buttonStyle(PillButton(strong: true)).disabled(working != nil)
                .help("Give the key to \(c.path.map(Folder.short) ?? c.command) from now on. Asks for Touch ID.")
        }
        Button { Task { await remove(c) } } label: {
            Image(systemName: "minus.circle").font(.ui(size: 13)).foregroundStyle(Palette.faint).contentShape(Rectangle())
        }
        .buttonStyle(.plain).disabled(working != nil)
        .help("Stop giving \(token.name) to \(c.command)").accessibilityLabel("Remove \(c.command)")
    }

    // MARK: Actions

    private func load() async {
        let r: ProgramsResponse? = await CLI.run(["programs", "--json", "--key", token.name], timeout: 30).json()
        if !Task.isCancelled, let c = r?.commands { loaded = c }
    }

    /// The program PATH finds now gets the key from now on: `ocluso programs allow`, with Touch ID.
    private func repin(_ c: CommandProgram) async {
        working = c.command
        defer { working = nil }
        let r = await store.perform(["programs", "allow", c.command])
        error = r.ok ? nil : r.message
        if r.ok { await load() }
    }

    /// The command stops getting this key: `ocluso edit NAME --for` the others.
    private func remove(_ c: CommandProgram) async {
        working = c.command
        defer { working = nil }
        let rest = (token.commands ?? []).filter { $0 != c.command }
        let r = await store.perform(["edit", token.name, "--for", rest.joined(separator: ",")])
        error = r.ok ? nil : r.message
    }
}

/// Made-up commands for pictures of the list: one of each state.
enum KeyCommandsPreview {
    static let token = try! Fmt.decoder().decode(Token.self, from: Data(#"{"name":"GITHUB_TOKEN","commands":["gh","git","terraform","tofu","curl"],"health":{"level":0,"status":"ok"}}"#.utf8))
    static let commands = [
        CommandProgram(command: "gh", keys: ["GITHUB_TOKEN"], path: "/opt/homebrew/bin/gh", real: "/opt/homebrew/Cellar/gh/2.83.0/bin/gh", signer: "", state: "same", how: "checksum", since: "2026-12-03T10:00:00Z"),
        CommandProgram(command: "git", keys: ["GITHUB_TOKEN"], path: "/opt/homebrew/bin/git", real: "/opt/homebrew/Cellar/git/2.52.0/bin/git", state: "fits", how: "version", since: "2026-11-20T10:00:00Z"),
        CommandProgram(command: "terraform", keys: ["GITHUB_TOKEN"], path: NSHomeDirectory() + "/bin/terraform", state: "asks", since: "2026-12-01T10:00:00Z", was: "/opt/homebrew/bin/terraform", why: "~/bin/terraform is not the terraform that had your keys before, /opt/homebrew/bin/terraform"),
        CommandProgram(command: "tofu", keys: ["GITHUB_TOKEN"], path: "/opt/homebrew/bin/tofu", state: "new"),
        CommandProgram(command: "curl", keys: ["GITHUB_TOKEN"], path: "/usr/bin/curl", state: "fits", how: "admin"),
    ]
    static let calm = commands.filter { $0.state != "asks" }
}
