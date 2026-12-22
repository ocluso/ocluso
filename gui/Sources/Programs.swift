import SwiftUI

// Programs (Keys › Programs): which program each command name stands for when it gets a key. A key is linked
// to a name such as gh, and PATH decides what that name is today. `ocluso programs` remembers the program;
// this page shows what it remembers, what asked in the last 30 days, and lets a person allow or forget one.

/// Mirrors `ocluso programs --json`: the programs remembered for the command names that get keys.
struct ProgramsResponse: Codable {
    struct Program: Codable, Hashable, Identifiable {
        var command: String
        var path: String    // as PATH found it
        var real: String    // the file itself, behind any links
        var signer: String? // TEAM/identifier of its Developer ID signature, checked by the CLI
        var since: Date     // when this file was remembered
        var by_you: Bool    // a person allowed it; otherwise it was there first, or is an update
        var id: String { command + "\u{0}" + real }

        /// How the next program under this name is known to be the same one. The CLI says who allowed it and
        /// who signed it. The other three are read off the path, by the rules the CLI itself applies when the
        /// command runs (`install` and `AdminOnly` in internal/programs): it does not report them.
        enum How { case allowed, system, homebrew, versions, signed, file }
        var how: How {
            if by_you { return .allowed }
            if Self.inSystem(path), Self.inSystem(real) { return .system }
            if Self.versioned(real) { return real.contains("/Cellar/") ? .homebrew : .versions }
            if signer?.isEmpty == false { return .signed }
            return .file
        }
        /// Folders of macOS itself, which only an administrator can change.
        static func inSystem(_ p: String) -> Bool { ["/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/"].contains { p.hasPrefix($0) } }
        /// A folder on the way is a version number, as Homebrew, nvm, mise, asdf and tenv keep them: another
        /// version in the same install passes without a question.
        static func versioned(_ real: String) -> Bool {
            (real as NSString).deletingLastPathComponent.split(separator: "/")
                .contains { $0.range(of: #"^v?[0-9]+(?:\.[0-9]+)+(?:[-_+.][A-Za-z0-9._+-]*)?$"#, options: .regularExpression) != nil }
        }

        /// The chip's words, and whether Ocluso knows by itself (green) or because you said so.
        var chip: (text: String, own: Bool) {
            switch how {
            case .allowed: ("You allowed it", false)
            case .system: ("Part of macOS", true)
            case .homebrew: ("Homebrew", true)
            case .versions: ("Version manager", true)
            case .signed: ("Same developer", true)
            case .file: ("Same file", false)
            }
        }
        /// One line under the path.
        var note: String {
            let day = Fmt.short(since)
            switch how {
            case .allowed: return "You allowed it on \(day), until it changes."
            case .system: return "Only an administrator can change it."
            case .homebrew: return "Remembered \(day). Updates by Homebrew pass without asking."
            case .versions: return "Remembered \(day). Other versions in the same install pass without asking."
            case .signed: return "Remembered \(day). A new version signed by the same developer passes without asking."
            case .file: return "Remembered \(day)."
            }
        }
    }
    var programs: [Program]
}

/// One time a program under a command's name was not the one remembered, from the log's own words
/// (`denyProgram` and `askProgram` in internal/cli/programs.go).
struct ProgramAsk: Identifiable, Hashable {
    enum Kind: Hashable { case another, changed(String), temporary, repository }
    var id: String { command + "\u{0}" + path }
    var command: String
    var path: String // as the log wrote it: "~/code/tools/bin/gh"
    var kind: Kind
    var allowed: Bool // the person said yes
    var why = ""      // when not: the reason the log gives, if any
    var keys: [String]
    var time: Date
    var times = 1

    private static let denied = "another program called ", approved = "approved from now on: "

    static func read(_ e: AuditEntry) -> ProgramAsk? {
        let r = e.result ?? ""
        var command = "", rest = "", allowed = false
        if e.event == "denied", r.hasPrefix(denied) {
            let after = r.dropFirst(denied.count)
            guard let colon = after.range(of: ": ") else { return nil }
            command = String(after[..<colon.lowerBound])
            rest = String(after[colon.upperBound...])
        } else if e.event == "unlock", r.hasPrefix(approved) {
            rest = String(r.dropFirst(approved.count))
            allowed = true
            command = typed(e.command ?? "")
        } else {
            return nil
        }
        let marks = [" is not the ", " was changed since ", " is in a temporary folder", " is in the current repository"]
        let hits = marks.indices.compactMap { i in rest.range(of: marks[i]).map { (at: $0, mark: i) } }
        guard let hit = hits.min(by: { $0.at.lowerBound < $1.at.lowerBound }), hit.at.lowerBound > rest.startIndex else { return nil }
        let path = String(rest[..<hit.at.lowerBound])
        var tail = String(rest[hit.at.upperBound...]), why = ""
        if tail.hasSuffix(")"), let o = tail.range(of: " (", options: .backwards) {
            why = String(tail[o.upperBound...].dropLast())
            tail = String(tail[..<o.lowerBound])
        } else if let o = tail.range(of: ", and nobody is asked in the background") {
            why = "nobody is asked in the background"
            tail = String(tail[..<o.lowerBound])
        }
        let kind: Kind
        switch hit.mark {
        case 0:
            kind = .another
            if let c = tail.range(of: " that had your keys before") { command = String(tail[..<c.lowerBound]) }
        case 1: kind = .changed(tail)
        case 2: kind = .temporary
        default: kind = .repository
        }
        if command.isEmpty || command == "ocluso" { command = (path as NSString).lastPathComponent }
        guard !command.isEmpty else { return nil }
        return ProgramAsk(command: command, path: path, kind: kind, allowed: allowed, why: why, keys: e.tokens ?? [], time: e.time)
    }

    /// The command's name in what was typed: "gh pr list", "/opt/homebrew/bin/gh pr list", "ocluso run -- gh pr list".
    static func typed(_ line: String) -> String {
        var words = line.split(separator: " ").map(String.init)
        if words.first == "ocluso", let dashes = words.firstIndex(of: "--") { words = Array(words[(dashes + 1)...]) }
        return ((words.first ?? "") as NSString).lastPathComponent
    }

    /// The newest of each program, with how often it asked.
    static func list(_ entries: [AuditEntry]) -> [ProgramAsk] {
        var by: [String: ProgramAsk] = [:]
        for a in entries.compactMap(read).sorted(by: { $0.time > $1.time }) {
            if by[a.id] == nil { by[a.id] = a } else { by[a.id]!.times += 1 }
        }
        return by.values.sorted { ($0.time, $0.id) > ($1.time, $1.id) }
    }

    /// "is not the gh that had your keys before"
    var says: String {
        switch kind {
        case .another: "is not the \(Outside.name(command)) that had your keys before"
        case .changed(let since): "was changed since \(Outside.text(since, max: 20))"
        case .temporary: "is in a temporary folder"
        case .repository: "is inside the repository it ran in"
        }
    }
    /// What came of it. Unless you said yes, it got no key.
    var outcome: String {
        if allowed { return "You said yes" }
        if kind == .temporary || kind == .repository { return "Got no key" }
        let w = why.lowercased()
        if w.contains("you said no") { return "You said no" }
        if w.contains("declined") { return "Declined" }
        if w.contains("nobody") { return "Nobody was asked" }
        return "Got no key"
    }
    /// `ocluso programs allow` takes it: not one in a temporary folder, and only a whole path.
    var canAllow: Bool { !allowed && kind != .temporary && (path.hasPrefix("/") || path.hasPrefix("~/")) }
}

/// What `ocluso programs --json` and the log say, read when the page opens and after it changes something.
@MainActor final class ProgramsWatch: ObservableObject {
    static let shared = ProgramsWatch()
    @Published private(set) var programs: [ProgramsResponse.Program]?
    @Published private(set) var asks: [ProgramAsk] = []
    @Published private(set) var failed: String?

    func refresh() async {
        let r = await CLI.run(["programs", "--json"], timeout: 20)
        if let p = r.json(ProgramsResponse.self) { programs = p.programs; failed = nil } else { programs = programs ?? []; failed = r.message }
        var found: [AuditEntry] = []
        for kind in ["denied", "unlock"] {
            found += await CLI.run(["log", "--json", "-n", "0", "--since", "30d", "--event", kind], timeout: 30).json(LogResponse.self)?.entries ?? []
        }
        asks = ProgramAsk.list(found)
    }
}

struct ProgramsPage: View {
    /// Made-up rows for pictures, instead of the CLI's.
    struct Preview { var programs: [ProgramsResponse.Program]; var asks: [ProgramAsk] = [] }
    var preview: Preview?
    /// For pictures of the whole window, and of a row that is open.
    nonisolated(unsafe) static var previewRows: Preview?
    nonisolated(unsafe) static var previewOpen: String?
    /// Where "Forget" shows. True: on every command with a program remembered. False: only on a command with a
    /// program you allowed; the others keep it in their right-click menu.
    nonisolated(unsafe) static var forgetOnEveryRow = true

    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @ObservedObject private var watch = ProgramsWatch.shared
    /// The command whose other remembered programs show.
    @State private var open: String? = ProgramsPage.previewOpen

    private typealias Program = ProgramsResponse.Program

    /// A command name: the programs remembered for it, the newest first, and the keys linked to it.
    struct Command: Identifiable {
        let name: String
        var programs: [ProgramsResponse.Program]
        var keys: [String]
        var id: String { name }
    }

    /// Every command a key is linked to, and every one a program is remembered for, by name.
    static func commands(_ programs: [ProgramsResponse.Program], tokens: [Token]) -> [Command] {
        var names = Set(programs.map(\.command))
        for t in tokens { names.formUnion(t.commands ?? []) }
        return names.sorted { $0.localizedStandardCompare($1) == .orderedAscending }.map { n in
            let mine = programs.enumerated().filter { $0.element.command == n }.sorted { ($0.element.since, -$0.offset) > ($1.element.since, -$1.offset) }.map(\.element)
            return Command(name: n, programs: mine, keys: tokens.filter { ($0.commands ?? []).contains(n) }.map(\.name))
        }
    }

    /// The headline, and a line under it where there is more to say.
    static func headline(_ all: [Command]) -> (String, String?) {
        let n = all.count, known = all.filter { !$0.programs.isEmpty }.count
        let gets = n == 1 ? "1 command gets a key." : "\(n) commands get keys."
        if n == 0 { return ("No command gets a key yet.", "Link a key to a command, such as gh, and Ocluso remembers which program that is.") }
        if known == 0 { return (gets, "Ocluso has not seen \(n == 1 ? "its program" : "their programs") yet. It remembers \(n == 1 ? "it" : "each one") the first time it gets a key.") }
        if known == n { return (gets + (n == 1 ? " Ocluso knows which program it is." : " Ocluso knows which program each one is."), nil) }
        return (gets + " Ocluso knows the program of \(known).", nil)
    }

    var body: some View {
        let shown = preview ?? Self.previewRows
        let programs = shown?.programs ?? watch.programs
        let asks = shown?.asks ?? watch.asks
        let all = Self.commands(programs ?? [], tokens: store.tokens)
        let wide = nav.width >= 900
        let first = all.first { !$0.programs.isEmpty }
        Scroll {
            VStack(alignment: .leading, spacing: 16) {
                let (head, sub) = Self.headline(all)
                VStack(alignment: .leading, spacing: 6) {
                    MapHeadline(text: programs == nil ? "Programs" : head)
                    if let sub, programs != nil { Text(sub).font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true) }
                }
                ProgramsPicture(command: first?.name ?? "gh", path: first.map { Folder.short($0.programs[0].path) }, wide: wide)
                    .padding(.horizontal, 18).padding(.vertical, 18)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Palette.box, in: HomeTiles.shape)
                    .overlay(HomeTiles.shape.strokeBorder(Palette.separator))
                if programs == nil {
                    Text("Looking\u{2026}").font(.ui(size: 13)).foregroundStyle(Palette.faint)
                } else if !all.isEmpty {
                    VStack(spacing: 0) {
                        if wide { header }
                        ForEach(Array(all.enumerated()), id: \.element.id) { i, c in
                            if wide || i > 0 { Hairline() }
                            row(c, wide: wide, real: shown == nil)
                        }
                    }
                    .background(Palette.box, in: HomeTiles.shape)
                    .overlay(HomeTiles.shape.strokeBorder(Palette.separator))
                }
                if shown == nil, let f = watch.failed {
                    Text("Ocluso couldn\u{2019}t list the programs: \(f)").font(.ui(size: 11.5)).foregroundStyle(Palette.amber).fixedSize(horizontal: false, vertical: true)
                }
                if !asks.isEmpty { asked(asks, programs: programs ?? [], wide: wide, real: shown == nil) }
                let run = Text("ocluso run -t KEY -- PROGRAM").font(.mono(size: 11.5))
                (Text("Not checked: ") + run + Text(", where you name both. Under a command\u{2019}s name, a program in a temporary folder never gets a key."))
                    .font(.ui(size: 11.5)).foregroundStyle(Palette.faint).fixedSize(horizontal: false, vertical: true)
                if !all.isEmpty {
                    PageHint("programs", "You are asked once, with \(Sensor.has ? "Touch ID" : "your Mac password"), when another program takes a command\u{2019}s name, or its program is changed. Updates by Homebrew or a version manager don\u{2019}t ask.")
                }
            }
            .page()
        }
        .task { if shown == nil { await watch.refresh() } }
    }

    // MARK: A row per command

    private static let nameWidth: CGFloat = 110, howWidth: CGFloat = 128, getsWidth: CGFloat = 190, endWidth: CGFloat = 52

    private var header: some View {
        HStack(spacing: 12) {
            Text("Command").frame(width: S(Self.nameWidth), alignment: .leading)
            Text("Which program it is").frame(maxWidth: .infinity, alignment: .leading)
            Text("How Ocluso knows").frame(width: S(Self.howWidth), alignment: .leading)
            Text("Gets").frame(width: S(Self.getsWidth + Self.endWidth) + 12, alignment: .leading)
        }
        .font(.ui(size: 11.5)).foregroundStyle(Palette.faint).lineLimit(1)
        .padding(.horizontal, 16).padding(.vertical, 9)
        .accessibilityHidden(true)
    }

    private func row(_ c: Command, wide: Bool, real: Bool) -> some View {
        let main = c.programs.first, more = Array(c.programs.dropFirst()), isOpen = open == c.name
        let name = Text(c.name).font(.mono(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.middle)
        let which = VStack(alignment: .leading, spacing: 3) {
            if let p = main {
                Text(Outside.text(Folder.short(p.path), max: 200)).font(.mono(size: 13)).foregroundStyle(Palette.soft).lineLimit(1).truncationMode(.middle)
                    .help(p.real == p.path ? Folder.short(p.path) : "\(Folder.short(p.path)), which is \(Folder.short(p.real))")
                Text(p.note).font(.ui(size: 13)).foregroundStyle(Palette.faint).fixedSize(horizontal: false, vertical: true)
                    .help(p.how == .signed ? "Signed by \(Outside.text(p.signer ?? "", max: 80))" : "")
                if !more.isEmpty {
                    Button(isOpen ? "Hide the \(more.count == 1 ? "other" : "others")" : "\(more.count) more remembered") { withMotion { open = isOpen ? nil : c.name } }
                        .buttonStyle(LinkButton(quiet: true))
                        .accessibilityLabel(isOpen ? "Hide the other programs remembered for \(c.name)" : "\(more.count) more programs remembered for \(c.name)")
                }
            } else {
                Text("No program remembered yet").font(.ui(size: 13)).foregroundStyle(Palette.soft)
                Text("Ocluso remembers its program the first time it gets a key.").font(.ui(size: 13)).foregroundStyle(Palette.faint).fixedSize(horizontal: false, vertical: true)
            }
        }
        let how = HStack(spacing: 0) { if let p = main { HowChip(program: p) } }
        let keys = FlowRow(spacing: 6) {
            ForEach(c.keys.prefix(4), id: \.self) { k in
                Button { nav.open(.key(k)) } label: { CardChip(text: k) }.buttonStyle(.plain).help("Open \(k)").accessibilityLabel("Gets \(k)")
            }
            if c.keys.count > 4 { CardChip(text: "+\(c.keys.count - 4)", look: .quiet) }
        }
        let forgetSays = "Ocluso forgets which program \(c.name) is: the next one with that name gets its keys, and is remembered. The same as ocluso programs forget \(c.name)"
        let forgetShows = main != nil && (Self.forgetOnEveryRow || c.programs.contains(where: \.by_you))
        let forgetButton = HStack(spacing: 0) {
            if forgetShows {
                Button("Forget") { if real { forget(c.name) } }.buttonStyle(LinkButton(quiet: true)).disabled(store.loadState == .cliMissing || store.busy)
                    .help(forgetSays)
                    .accessibilityLabel("Forget which program \(c.name) is")
            }
        }
        let others = VStack(alignment: .leading, spacing: 8) {
            ForEach(more) { p in
                HStack(alignment: .center, spacing: 12) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(Outside.text(Folder.short(p.path), max: 200)).font(.mono(size: 11.5)).foregroundStyle(Palette.soft).lineLimit(1).truncationMode(.middle)
                        Text(p.note).font(.ui(size: 11.5)).foregroundStyle(Palette.faint).fixedSize(horizontal: false, vertical: true)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    if wide { HowChip(program: p).frame(width: S(Self.howWidth), alignment: .leading) } else { HowChip(program: p) }
                }
            }
        }
        return VStack(alignment: .leading, spacing: 0) {
            if wide {
                HStack(alignment: .center, spacing: 12) {
                    name.frame(width: S(Self.nameWidth), alignment: .leading)
                    which.frame(maxWidth: .infinity, alignment: .leading)
                    how.frame(width: S(Self.howWidth), alignment: .leading)
                    keys.frame(width: S(Self.getsWidth), alignment: .leading)
                    forgetButton.frame(width: S(Self.endWidth), alignment: .trailing)
                }
            } else {
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 10) { name; how; Spacer(minLength: 8); forgetButton }
                    which
                    if isOpen, !more.isEmpty { others.transition(.opacity) }
                    if !c.keys.isEmpty { keys }
                }
            }
            if wide, isOpen, !more.isEmpty {
                others.padding(.leading, S(Self.nameWidth) + 12).padding(.top, 10).padding(.trailing, S(Self.getsWidth + Self.endWidth) + 24).transition(.opacity)
            }
        }
        .padding(.horizontal, 16).padding(.vertical, 12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .contentShape(Rectangle())
        .contextMenu {
            // Where the row shows no "Forget", a right-click still has it.
            if main != nil, !forgetShows {
                Button("Forget Which Program \(c.name) Is") { if real { forget(c.name) } }.disabled(store.loadState == .cliMissing || store.busy).help(forgetSays)
            }
        }
        .accessibilityElement(children: .contain)
    }

    // MARK: Asked in the last 30 days

    private func asked(_ asks: [ProgramAsk], programs: [ProgramsResponse.Program], wide: Bool, real: Bool) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Asked in the last 30 days").font(.ui(size: 17, weight: .semibold)).foregroundStyle(Palette.ink).accessibilityAddTraits(.isHeader)
            VStack(spacing: 0) {
                ForEach(Array(asks.prefix(8).enumerated()), id: \.element.id) { i, a in
                    if i > 0 { Hairline() }
                    askRow(a, known: programs.contains { $0.command == a.command && $0.by_you && [$0.path, $0.real].contains(Folder.full(a.path)) }, wide: wide, real: real)
                }
            }
            .background(Palette.box, in: HomeTiles.shape)
            .overlay(HomeTiles.shape.strokeBorder(Palette.separator))
            if asks.count > 8 {
                Text("The newest 8 of \(asks.count) programs that asked.").font(.ui(size: 11.5)).foregroundStyle(Palette.faint)
            }
        }
    }

    private func askRow(_ a: ProgramAsk, known: Bool, wide: Bool, real: Bool) -> some View {
        let path = Outside.text(a.path, max: 120)
        let lead = Text(path).font(.mono(size: 13)).foregroundColor(Palette.ink) + Text(" " + a.says)
        let asked = a.keys.isEmpty ? Text(".") : Text(" and asked for ") + Text(a.keys.joined(separator: ", ")).font(.mono(size: 13)).foregroundColor(Palette.ink) + Text(".")
        let often = Text(a.times > 1 && !a.allowed ? " Asked \(a.times) times." : "")
        let name = Text(a.command).font(.mono(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.middle)
        let words = (lead + asked + often).font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
        let outcome = Text(known && !a.allowed ? "You allowed it" : a.outcome).font(.ui(size: 13)).foregroundStyle(a.allowed || known ? Palette.green : Palette.red).fixedSize()
            .help(a.why.isEmpty ? "" : Outside.text(a.why, max: 200))
        let day = Text(Fmt.short(a.time)).font(.ui(size: 11.5)).monospacedDigit().foregroundStyle(Palette.faint).fixedSize()
        let allowButton = Group {
            if a.canAllow, !known {
                Button("Allow it\u{2026}") { if real { allow(a) } }.buttonStyle(HomeButton()).disabled(store.loadState == .cliMissing || store.busy)
                    .help("Gives the keys of \(a.command) to \(path) from now on, until it changes. Ocluso asks you first. The same as ocluso programs allow \(a.command) \(Folder.quoted(a.path))")
                    .accessibilityLabel("Allow \(path) to get the keys of \(a.command)")
            }
        }
        return Group {
            if wide {
                HStack(alignment: .center, spacing: 12) {
                    name.frame(width: S(Self.nameWidth), alignment: .leading)
                    words.frame(maxWidth: .infinity, alignment: .leading)
                    outcome; day; allowButton
                }
            } else {
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 10) { name; outcome; day; Spacer(minLength: 8); allowButton }
                    words
                }
            }
        }
        .padding(.horizontal, 16).padding(.vertical, 10).frame(minHeight: S(48))
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .contain)
    }

    // MARK: Changing something: the CLI asks the person itself, and refuses an agent

    private func forget(_ command: String) {
        Task {
            let r = await store.perform(["programs", "forget", command])
            if r.ok { store.succeeded("Forgotten. The next \(command) that needs a key is remembered.") } else { store.failed(r.message) }
            await watch.refresh()
        }
    }

    private func allow(_ a: ProgramAsk) {
        Task {
            let r = await store.perform(["programs", "allow", a.command, Folder.full(a.path)])
            if r.ok { store.succeeded("\(Outside.text(a.path, max: 80)) may get the keys of \(a.command), until it changes.") } else { store.failed(r.message) }
            await watch.refresh()
        }
    }
}

/// "Homebrew", "Part of macOS": green where Ocluso knows by itself, plain where you said so or it is the same file.
private struct HowChip: View {
    let program: ProgramsResponse.Program
    var body: some View {
        let c = program.chip
        Group {
            if c.own { StateChip(text: c.text, tone: .good) } else { CardChip(text: c.text, mono: false) }
        }
        .fixedSize()
        .accessibilityLabel("How Ocluso knows: \(c.text)")
    }
}

// MARK: - The picture

/// You type a command → Ocluso looks whether it is still the same program → the one you linked gets the key,
/// another one with that name asks you first.
struct ProgramsPicture: View {
    var command = "gh"
    /// The program remembered for it, if there is one.
    var path: String?
    let wide: Bool

    var body: some View {
        let h = S(48), gap: CGFloat = 14, total = 2 * h + gap
        let typed = StepBox(label: "You type", text: command == "gh" ? "gh pr list" : command, mono: true, height: h)
        let looks = StepBox(label: "Ocluso looks:", text: "is it still the same program?", fill: Palette.mintBg, edge: Palette.mintFill, tone: Palette.mint, height: S(60))
        let linked = StepBox(label: path == nil ? "gets the key" : "the one you linked \u{00B7} gets the key", text: path.map { Outside.text($0, max: 200) } ?? "The \(command) you linked",
                             mono: path != nil, edge: Palette.mintFill, tone: Palette.mint, labelBelow: true, height: h)
        let other = StepBox(label: "asks you first", text: "Another program called \(command)", edge: Palette.amberFill, tone: Palette.amber, dashed: true, labelBelow: true, height: h)
        DrawnIn { t in
            if wide {
                HStack(spacing: 0) {
                    typed.frame(width: S(150))
                    Wire(t: t).frame(width: S(40), height: total)
                    looks.frame(width: S(240))
                    Canvas { ctx, size in
                        let mid = size.height / 2
                        ctx.stroke(Self.curve(CGPoint(x: 0, y: mid - 12), CGPoint(x: size.width, y: h / 2), across: true).trimmedPath(from: 0, to: t), with: .color(Palette.mintFill), style: StrokeStyle(lineWidth: 3, lineCap: .round))
                        ctx.stroke(Self.curve(CGPoint(x: 0, y: mid + 12), CGPoint(x: size.width, y: h + gap + h / 2), across: true).trimmedPath(from: 0, to: t), with: .color(Palette.amberFill), style: StrokeStyle(lineWidth: 1.5, lineCap: .round, dash: [5, 4]))
                    }
                    .frame(width: S(56), height: total)
                    VStack(spacing: gap) { linked; other }.frame(maxWidth: S(340))
                    Spacer(minLength: 0)
                }
            } else {
                // Too narrow for one row: the two answers sit under the question.
                HStack(alignment: .top, spacing: 0) {
                    typed.frame(width: S(130)).frame(height: S(60))
                    Wire(t: t).frame(width: S(28), height: S(60))
                    VStack(spacing: 0) {
                        looks
                        Canvas { ctx, size in
                            let from = size.width / 2, col = (size.width - 12) / 2
                            ctx.stroke(Self.curve(CGPoint(x: from - 14, y: 0), CGPoint(x: col / 2, y: size.height), across: false).trimmedPath(from: 0, to: t), with: .color(Palette.mintFill), style: StrokeStyle(lineWidth: 3, lineCap: .round))
                            ctx.stroke(Self.curve(CGPoint(x: from + 14, y: 0), CGPoint(x: size.width - col / 2, y: size.height), across: false).trimmedPath(from: 0, to: t), with: .color(Palette.amberFill), style: StrokeStyle(lineWidth: 1.5, lineCap: .round, dash: [5, 4]))
                        }
                        .frame(height: S(30))
                        HStack(spacing: 12) { linked; other }
                    }
                }
            }
        }
        .accessibilityElement()
        .accessibilityLabel("You type \(command). Ocluso looks whether it is still the same program. The one you linked gets the key; another program called \(command) asks you first.")
    }

    /// An S-curve between two points, leaving and arriving level (`across`) or upright.
    private static func curve(_ a: CGPoint, _ b: CGPoint, across: Bool) -> Path {
        var p = Path()
        p.move(to: a)
        if across { p.addCurve(to: b, control1: CGPoint(x: a.x + (b.x - a.x) * 0.55, y: a.y), control2: CGPoint(x: a.x + (b.x - a.x) * 0.45, y: b.y)) }
        else { p.addCurve(to: b, control1: CGPoint(x: a.x, y: a.y + (b.y - a.y) * 0.55), control2: CGPoint(x: b.x, y: a.y + (b.y - a.y) * 0.45)) }
        return p
    }

    /// The plain line from what you type to Ocluso.
    private struct Wire: View {
        let t: CGFloat
        var body: some View {
            Canvas { ctx, size in
                var p = Path()
                p.move(to: CGPoint(x: 0, y: size.height / 2))
                p.addLine(to: CGPoint(x: size.width, y: size.height / 2))
                ctx.stroke(p.trimmedPath(from: 0, to: t), with: .color(Palette.line), style: StrokeStyle(lineWidth: 1.5, lineCap: .round))
            }
        }
    }

    /// A box of the picture: a small line that says what it is, and the thing itself.
    private struct StepBox: View {
        let label: String
        let text: String
        var mono = false
        var fill = Palette.window
        var edge = Palette.separator
        var tone = Palette.faint
        var dashed = false
        var labelBelow = false
        let height: CGFloat
        var body: some View {
            let shape = RoundedRectangle(cornerRadius: 9, style: .continuous)
            let small = Text(label).font(.ui(size: 11.5)).foregroundStyle(tone).lineLimit(1).minimumScaleFactor(0.8)
            let main = Text(text).font(mono ? .mono(size: 13, weight: .medium) : .ui(size: 13)).foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.middle).minimumScaleFactor(0.8)
            VStack(alignment: .leading, spacing: 2) {
                if labelBelow { main; small } else { small; main }
            }
            .padding(.horizontal, 12).frame(maxWidth: .infinity, minHeight: height, maxHeight: height, alignment: .leading)
            .background(fill, in: shape)
            .overlay(shape.strokeBorder(edge, style: StrokeStyle(lineWidth: 1, dash: dashed ? [5, 4] : [])))
        }
    }
}
