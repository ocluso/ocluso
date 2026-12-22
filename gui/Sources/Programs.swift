import SwiftUI

// Programs (Keys › Programs): which program each command name stands for when it gets a key. A key is linked
// to a name such as gh, and PATH decides what that name is today. `ocluso programs` remembers the program;
// this page shows what it remembers, what asked in the last 30 days, and lets a person allow or forget one.

// `ocluso programs --json` is ProgramsResponse, in KeyCommands.swift: `programs` is every program remembered,
// `commands` is each command name as it stands today (its program on PATH, whether it is the one remembered and
// how Ocluso knows, the keys linked to it). The key's page shows the same list for one key, in the same words.

extension ProgramsResponse.Remembered: Identifiable {
    var id: String { command + "\u{0}" + (real ?? path) }
    var sinceDate: Date? { since.flatMap { ISO8601DateFormatter().date(from: $0) } }
    var allowed: Bool { by_you == true }
    /// One line under the path of a program remembered earlier.
    var note: String {
        let day = sinceDate.map(Fmt.short)
        if allowed { return "You allowed it" + (day.map { " on \($0)" } ?? "") + ", until it changes." }
        return day.map { "Remembered \($0)." } ?? "Remembered."
    }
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
    @Published private(set) var programs: ProgramsResponse?
    @Published private(set) var asks: [ProgramAsk] = []
    @Published private(set) var failed: String?

    func refresh() async {
        let r = await CLI.run(["programs", "--json"], timeout: 20)
        if let p = r.json(ProgramsResponse.self) { programs = p; failed = nil } else { programs = programs ?? ProgramsResponse(); failed = r.message }
        var found: [AuditEntry] = []
        for kind in ["denied", "unlock"] {
            found += await CLI.run(["log", "--json", "-n", "0", "--since", "30d", "--event", kind], timeout: 30).json(LogResponse.self)?.entries ?? []
        }
        asks = ProgramAsk.list(found)
    }
}

struct ProgramsPage: View {
    /// Made-up rows for pictures, instead of the CLI's.
    struct Preview { var programs: ProgramsResponse; var asks: [ProgramAsk] = [] }
    var preview: Preview?
    /// For pictures of the whole window, and of a row that is open.
    nonisolated(unsafe) static var previewRows: Preview?
    nonisolated(unsafe) static var previewOpen: String?

    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @ObservedObject private var watch = ProgramsWatch.shared
    /// The command whose other remembered programs show.
    @State private var open: String? = ProgramsPage.previewOpen

    /// A command name: what it is today, and every program remembered for it, the newest first.
    struct Command: Identifiable {
        var now: CommandProgram
        var remembered: [ProgramsResponse.Remembered]
        var name: String { now.command }
        var keys: [String] { now.keys ?? [] }
        var id: String { name }
        /// Programs remembered for the name other than the one it is today.
        var others: [ProgramsResponse.Remembered] {
            let today = [now.path, now.real].compactMap { $0 }
            return today.isEmpty ? Array(remembered.dropFirst()) : remembered.filter { !today.contains($0.path) && !today.contains($0.real ?? $0.path) }
        }
    }

    /// Every command a key is linked to and every one a program is remembered for, as the CLI lists them.
    static func commands(_ r: ProgramsResponse) -> [Command] {
        let known = r.programs ?? []
        return (r.commands ?? []).sorted { $0.command.localizedStandardCompare($1.command) == .orderedAscending }.map { c in
            let mine = known.enumerated().filter { $0.element.command == c.command }
                .sorted { ($0.element.since ?? "", -$0.offset) > ($1.element.since ?? "", -$1.offset) }.map(\.element)
            return Command(now: c, remembered: mine)
        }
    }

    /// The headline, its amber part, and a line under it where there is more to say.
    static func headline(_ all: [Command]) -> (text: String, warn: String?, sub: String?) {
        let n = all.count
        if n == 0 { return ("No command gets a key yet.", nil, "Link a key to a command, such as gh, and Ocluso remembers which program that is.") }
        let gets = n == 1 ? "1 command gets a key." : "\(n) commands get keys."
        let asks = all.filter { $0.now.needsYou }.count
        let unseen = all.filter { $0.now.state == "new" }.count
        let off = all.filter { ["refused", "missing"].contains($0.now.state) }.count
        let sub: String? = unseen == 0 ? nil : unseen == n
            ? "Ocluso has not seen \(n == 1 ? "its program" : "their programs") yet. It remembers \(n == 1 ? "it" : "each one") the first time it gets a key."
            : "\(unseen) not seen yet: Ocluso remembers a program the first time it gets a key."
        if asks > 0 { return (gets, asks == 1 ? "1 is another program now, and asks you first." : "\(asks) are other programs now, and ask you first.", sub) }
        if unseen == n { return (gets, nil, sub) }
        if unseen + off == 0 { return (gets + (n == 1 ? " It is still the program Ocluso remembers." : " Each is still the program Ocluso remembers."), nil, nil) }
        return (gets, nil, sub)
    }

    var body: some View {
        let shown = preview ?? Self.previewRows
        let programs = shown?.programs ?? watch.programs
        let asks = shown?.asks ?? watch.asks
        let all = Self.commands(programs ?? ProgramsResponse())
        let wide = nav.width >= 900
        let first = all.first { $0.now.path != nil && ["same", "fits"].contains($0.now.state) }
        Scroll {
            VStack(alignment: .leading, spacing: 16) {
                let (head, warn, sub) = Self.headline(all)
                VStack(alignment: .leading, spacing: 6) {
                    MapHeadline(text: programs == nil ? "Programs" : head, warn: programs == nil ? nil : warn)
                    if let sub, programs != nil { Text(sub).font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true) }
                }
                ProgramsPicture(command: first?.name ?? "gh", path: first?.now.path.map(Folder.short), wide: wide)
                    .padding(.horizontal, 18).padding(.vertical, 18)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Palette.box, in: HomeTiles.shape)
                    .overlay(HomeTiles.shape.strokeBorder(Palette.separator))
                if programs == nil {
                    Text("Looking\u{2026}").font(.ui(size: 13)).foregroundStyle(Palette.faint)
                } else if !all.isEmpty {
                    VStack(spacing: 0) {
                        if wide { header(end: all.contains { $0.now.needsYou } ? Self.askWidth : Self.endWidth) }
                        ForEach(Array(all.enumerated()), id: \.element.id) { i, c in
                            if wide || i > 0 { Hairline() }
                            row(c, wide: wide, real: shown == nil, end: all.contains { $0.now.needsYou } ? Self.askWidth : Self.endWidth)
                        }
                    }
                    .background(Palette.box, in: HomeTiles.shape)
                    .overlay(HomeTiles.shape.strokeBorder(Palette.separator))
                }
                if shown == nil, let f = watch.failed {
                    Text("Ocluso couldn\u{2019}t list the programs: \(f)").font(.ui(size: 11.5)).foregroundStyle(Palette.amber).fixedSize(horizontal: false, vertical: true)
                }
                if !asks.isEmpty { asked(asks, programs: programs?.programs ?? [], wide: wide, real: shown == nil) }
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

    private static let nameWidth: CGFloat = 110, howWidth: CGFloat = 128, getsWidth: CGFloat = 190, endWidth: CGFloat = 52, askWidth: CGFloat = 104

    private func header(end: CGFloat) -> some View {
        HStack(spacing: 12) {
            Text("Command").frame(width: S(Self.nameWidth), alignment: .leading)
            Text("Which program it is").frame(maxWidth: .infinity, alignment: .leading)
            Text("How Ocluso knows").frame(width: S(Self.howWidth), alignment: .leading)
            Text("Gets").frame(width: S(Self.getsWidth + end) + 12, alignment: .leading)
        }
        .font(.ui(size: 11.5)).foregroundStyle(Palette.faint).lineLimit(1)
        .padding(.horizontal, 16).padding(.vertical, 9)
        .accessibilityHidden(true)
    }

    private func row(_ c: Command, wide: Bool, real: Bool, end: CGFloat) -> some View {
        let now = c.now, more = c.others, isOpen = open == c.name
        let name = Text(c.name).font(.mono(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.middle)
        // The same words as the key's page uses for this command (CommandProgram.check and .chip).
        let says = now.state == "new" ? "Remembered the first time it gets a key" : now.state == "refused" ? (now.why ?? now.check) : now.check
        let which = VStack(alignment: .leading, spacing: 3) {
            if let p = now.path {
                Text(Outside.text(Folder.short(p), max: 200)).font(.mono(size: 13)).foregroundStyle(Palette.soft).lineLimit(1).truncationMode(.middle)
                    .help(now.real == nil || now.real == p ? Folder.short(p) : "\(Folder.short(p)), which is \(Folder.short(now.real!))")
            } else {
                Text("No \(c.name) on your PATH").font(.ui(size: 13)).foregroundStyle(Palette.soft)
            }
            // With no program on PATH the line above has said it all.
            if now.path != nil || now.state != "missing" {
                Text(Outside.text(says, max: 300)).font(.ui(size: 13)).foregroundStyle(now.needsYou ? Palette.amber : Palette.faint).fixedSize(horizontal: false, vertical: true)
                    .help(now.how == "signature" ? "Signed by \(Outside.text(now.signer ?? "", max: 80))" : "")
            }
            if !more.isEmpty {
                Button(isOpen ? "Hide the \(more.count == 1 ? "other" : "others")" : "\(more.count) more remembered") { withMotion { open = isOpen ? nil : c.name } }
                    .buttonStyle(LinkButton(quiet: true))
                    .accessibilityLabel(isOpen ? "Hide the other programs remembered for \(c.name)" : "\(more.count) more programs remembered for \(c.name)")
            }
        }
        let how = StateChip(text: now.chip.0, tone: now.chip.1).fixedSize().accessibilityLabel("How Ocluso knows: \(now.chip.0)")
        let keys = FlowRow(spacing: 6) {
            ForEach(c.keys.prefix(4), id: \.self) { k in
                Button { nav.open(.key(k)) } label: { CardChip(text: k) }.buttonStyle(.plain).help("Open \(k)").accessibilityLabel("Gets \(k)")
            }
            if c.keys.count > 4 { CardChip(text: "+\(c.keys.count - 4)", look: .quiet) }
        }
        let forgetSays = "Ocluso forgets which program \(c.name) is: the next one with that name gets its keys, and is remembered. The same as ocluso programs forget \(c.name)"
        // "Forget" shows only where you allowed a program; the other commands keep it in their right-click menu.
        let forgetShows = c.remembered.contains(where: \.allowed)
        let forgetButton = HStack(spacing: 8) {
            if now.needsYou {
                Button("Allow it\u{2026}") { if real { allow(c.name, path: nil) } }.buttonStyle(HomeButton(strong: true)).disabled(store.loadState == .cliMissing || store.busy)
                    .help("Gives the keys of \(c.name) to \(now.path.map(Folder.short) ?? c.name) from now on, until it changes. Ocluso asks you first. The same as ocluso programs allow \(c.name)")
            }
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
                    let chip = HStack(spacing: 0) { if p.allowed { CardChip(text: "You allowed it", mono: false).fixedSize() } }
                    if wide { chip.frame(width: S(Self.howWidth), alignment: .leading) } else { chip }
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
                    forgetButton.frame(width: S(end), alignment: .trailing)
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
                others.padding(.leading, S(Self.nameWidth) + 12).padding(.top, 10).padding(.trailing, S(Self.getsWidth + end) + 24).transition(.opacity)
            }
        }
        .padding(.horizontal, 16).padding(.vertical, 12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .contentShape(Rectangle())
        .contextMenu {
            // Where the row shows no "Forget", a right-click still has it.
            if !c.remembered.isEmpty, !forgetShows {
                Button("Forget Which Program \(c.name) Is") { if real { forget(c.name) } }.disabled(store.loadState == .cliMissing || store.busy).help(forgetSays)
            }
        }
        .accessibilityElement(children: .contain)
    }

    // MARK: Asked in the last 30 days

    private func asked(_ asks: [ProgramAsk], programs: [ProgramsResponse.Remembered], wide: Bool, real: Bool) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Asked in the last 30 days").font(.ui(size: 17, weight: .semibold)).foregroundStyle(Palette.ink).accessibilityAddTraits(.isHeader)
            VStack(spacing: 0) {
                ForEach(Array(asks.prefix(8).enumerated()), id: \.element.id) { i, a in
                    if i > 0 { Hairline() }
                    askRow(a, known: programs.contains { $0.command == a.command && $0.allowed && [$0.path, $0.real ?? $0.path].contains(Folder.full(a.path)) }, wide: wide, real: real)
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
                Button("Allow it\u{2026}") { if real { allow(a.command, path: a.path) } }.buttonStyle(HomeButton()).disabled(store.loadState == .cliMissing || store.busy)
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

    /// `ocluso programs allow COMMAND [PATH]`: with no path, the program PATH finds for the name now.
    private func allow(_ command: String, path: String?) {
        Task {
            let r = await store.perform(["programs", "allow", command] + (path.map { [Folder.full($0)] } ?? []))
            let who = path.map { Outside.text($0, max: 80) } ?? "The \(command) on your PATH"
            if r.ok { store.succeeded("\(who) may get the keys of \(command), until it changes.") } else { store.failed(r.message) }
            await watch.refresh()
        }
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
