import SwiftUI

/// Settings › Rules, as the canvas draws it: ready-made rules with their own switches, what each would
/// have caught in the last week, the rules added here, and a way to add one. The app writes them into
/// ocluso's rules.toml, between its own markers, and `ocluso rules apply` signs the file with Touch ID.
/// The user's own lines stay as they are.
struct RulesSettings: View {
    @EnvironmentObject var store: TokenStore
    @State private var file = RulesFile.read()
    @State private var saved = RulesFile.read()
    @State private var week: [AuditEntry] = []
    @State private var report: RulesFile.Report?
    @State private var working = false
    @State private var error: String?
    @State private var done: String?
    @State private var proposals: [Proposal] = []
    @State private var acting: String? // the proposal being answered
    // The rule being written
    @State private var what = ""
    @State private var listing: Listing?
    var previewListing: Listing?
    @State private var who = "agents"
    @State private var cls = "write"
    @State private var when = ""
    @State private var then = "deny"

    var body: some View {
        VStack(alignment: .leading, spacing: 22) {
            let waiting = proposals.filter { $0.state == "waiting" }
            if !waiting.isEmpty {
                SettingsGroup(title: "Waiting for you") {
                    ForEach(waiting) { p in proposalRow(p) }
                }
            }
            SettingsGroup(title: "Ready-made rules", info: "What agents most often get wrong. Each change is signed with Touch ID, so no program can loosen a rule quietly.") {
                preset(lead: "An agent clones more than \(file.cloneN) repos in 10 minutes",
                       help: "git clone, gh repo clone and fetching a repo. Counted per conversation.",
                       seen: clonesSeen, value: $file.clone, count: true)
                preset(lead: "An agent runs or enables a workflow",
                       help: "gh workflow run and enable, gh run rerun.",
                       seen: workflowsSeen, value: $file.workflow, count: false)
                VStack(alignment: .leading, spacing: 8) {
                    HStack(alignment: .top, spacing: 16) {
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 8) {
                                Text("An agent tries to read a key or a secret").font(.system(size: 13.5)).foregroundStyle(Palette.ink).fixedSize(horizontal: false, vertical: true)
                                InfoDot("echo $KEY, printenv, gh auth token, secret reads. The guard refuses these anyway; this decides whether you hear about it.")
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        SettingsChoice(options: [("deny", "Block and tell me"), ("notify", "Just tell me"), ("allow", "Off")],
                                       value: Binding(get: { file.readSecret ?? "notify" }, set: { file.readSecret = $0 }))
                    }
                    seenLine(readsSeen)
                }
                .padding(.horizontal, 16).padding(.vertical, 12)
                VStack(alignment: .leading, spacing: 8) {
                    HStack(alignment: .top, spacing: 16) {
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 8) {
                                Text("An agent reaches another project's keys").font(.system(size: 13.5)).foregroundStyle(Palette.ink).fixedSize(horizontal: false, vertical: true)
                                InfoDot("A conversation keeps to the project it started in; worktrees count as that project. Keys for every project aren't affected.")
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        SettingsChoice(options: [("ask", "Ask with Touch ID"), ("refuse", "Block and tell me"), ("off", "Off")], value: $file.project)
                    }
                    seenLine(projectsSeen)
                }
                .padding(.horizontal, 16).padding(.vertical, 12)
            }
            let added = proposals.filter { $0.state == "applied" }
            if !added.isEmpty {
                SettingsGroup(title: "Added by AI agents") {
                    ForEach(added) { p in
                        SettingsRow(label: p.sentence, help: "Added by \(Agents.label(p.agent ?? "an agent")) · stricter, so it's on") {
                            Button("Undo") { Task { await answer(p, "undo") } }.buttonStyle(PillButton()).disabled(acting != nil)
                        }
                    }
                }
            }
            SettingsGroup(title: "Your rules") {
                if file.mine.isEmpty, byHand.isEmpty {
                    SettingsRow(label: "None yet", help: file.others > 0 ? report.map { "The rules in your file would have asked \(Fmt.count($0.asks, "time")) and refused \(Fmt.count($0.refusals, "use")) in the last \($0.days) days." } ?? "" : "Add one below.")
                }
                ForEach(Array(file.mine.enumerated()), id: \.offset) { i, r in
                    SettingsRow(label: r.sentence, help: r.on ? "" : "Off") {
                        HStack(spacing: 10) {
                            Button { file.mine.remove(at: i) } label: { Image(systemName: "xmark") }.buttonStyle(IconButton()).help("Remove this rule").accessibilityLabel("Remove")
                            if listing != nil { SettingsSwitch(label: r.sentence, on: $file.mine[i].on) }
                        }
                    }
                }
                ForEach(byHand) { r in
                    SettingsRow(label: r.says, help: r.off_by.map { "Off with [\($0)]" } ?? "Written by hand, line \(r.line ?? 0)") {
                        if let n = r.line, r.off_by == nil { SettingsSwitch(label: r.says, on: Binding(get: { file.isOn(line: n) }, set: { file.set(line: n, on: $0) })) }
                    }
                }
                if file.others > 0, byHand.isEmpty {
                    SettingsRow(label: "\(Fmt.count(file.others, "more section")) in rules.toml", help: "Written by hand. They count too, and stay as they are.") {
                        Button("Show the File") { NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: RulesFile.path)]) }.buttonStyle(PillButton())
                    }
                }
            }
            SettingsGroup(title: "Add a rule") {
                builder
            }
            if file.watch {
                SettingsRow(label: "Only recording", help: "Rules say what would happen and change nothing. Saving turns them on.")
            }
            footer
        }
        .task { await load() }
    }

    /// Rules in the file that this editor didn't write and no agent added, from the CLI's own reading of it.
    private var byHand: [Listing.Rule] { (listing?.rules ?? []).filter { r in r.line.map(file.isByHand) == true } }

    // MARK: Ready-made

    private func preset(lead: String, help: String, seen: (String, Bool), value: Binding<String>, count: Bool) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .top, spacing: 16) {
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 8) {
                        Text(lead).font(.system(size: 13.5)).foregroundStyle(Palette.ink).fixedSize(horizontal: false, vertical: true)
                        InfoDot(help)
                        if count {
                            HStack(spacing: 0) {
                                Button { file.cloneN = max(2, file.cloneN - 1) } label: { Text("−").frame(width: 22, height: 20) }.buttonStyle(.plain).accessibilityLabel("Fewer")
                                Button { file.cloneN = min(50, file.cloneN + 1) } label: { Text("+").frame(width: 22, height: 20) }.buttonStyle(.plain).accessibilityLabel("More")
                            }
                            .font(.system(size: 13, weight: .medium)).foregroundStyle(Palette.soft)
                            .background(Palette.field, in: RoundedRectangle(cornerRadius: 6))
                        }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                SettingsChoice(options: [("deny", "Block and tell me"), ("notify", "Just tell me"), ("off", "Off")], value: value)
            }
            seenLine(seen)
        }
        .padding(.horizontal, 16).padding(.vertical, 12)
    }

    private func seenLine(_ s: (String, Bool)) -> some View {
        Text(s.0).font(.system(size: 11.5)).foregroundStyle(s.1 ? Palette.amber : Palette.faint).fixedSize(horizontal: false, vertical: true)
    }

    /// The most repos one conversation cloned or fetched in any 10 minutes.
    private var clonesSeen: (String, Bool) {
        guard !week.isEmpty else { return ("Last 7 days: nothing to go on yet.", false) }
        var best = (n: 0, who: "")
        for (_, list) in Dictionary(grouping: week.filter { $0.isAgent && RulesFile.isClone($0.command ?? "") }, by: Lanes.conversationID) {
            let times = list.map(\.time).sorted()
            for (i, t) in times.enumerated() {
                let n = times[i...].prefix { $0.timeIntervalSince(t) <= 600 }.count
                if n > best.n { best = (n, Lanes.who(list[0])) }
            }
        }
        if best.n == 0 { return ("Last 7 days: no agent cloned a repo.", false) }
        return ("Last 7 days: most was \(best.n) in 10 minutes (\(best.who)). " + (best.n > file.cloneN ? "It would have tripped." : "It would not have tripped."), best.n > file.cloneN)
    }

    private var workflowsSeen: (String, Bool) {
        guard !week.isEmpty else { return ("Last 7 days: nothing to go on yet.", false) }
        let runs = week.filter { $0.isAgent && RulesFile.isWorkflow($0.command ?? "") }
        guard let last = runs.last else { return ("Last 7 days: no agent ran a workflow.", false) }
        return ("Last 7 days: \(Fmt.count(runs.count, "time")), most recently \(Lanes.who(last)) ran \(ConversationPage.short(last.command ?? "", max: 50)).", true)
    }

    private var readsSeen: (String, Bool) {
        guard !week.isEmpty else { return ("Last 7 days: nothing to go on yet.", false) }
        let n = week.filter { $0.isAgent && $0.event == "denied" && ($0.result ?? "").lowercased().contains("guard") }
        guard let last = n.last else { return ("Last 7 days: no agent tried.", false) }
        return ("Last 7 days: \(Fmt.count(n.count, "time")), most recently \(Lanes.who(last)).", true)
    }

    // MARK: Proposals (#96)

    struct Proposal: Decodable, Identifiable {
        var id: String; var at: Date?; var agent: String?; var kind: String?; var sentence: String
        var less: Bool?; var why: String?; var warnings: [String]?; var replay: String?; var state: String
    }

    private func proposalRow(_ p: Proposal) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .top, spacing: 12) {
                VStack(alignment: .leading, spacing: 3) {
                    Text(p.sentence).font(.system(size: 13.5)).foregroundStyle(Palette.ink).fixedSize(horizontal: false, vertical: true)
                    Text("\(Agents.label(p.agent ?? "An agent"))\(p.kind == "remove" ? " wants it removed" : p.less == true ? " · looser" : "")\(p.why.map { ": “\(Outside.text($0, max: 160))”" } ?? "")")
                        .font(.system(size: 11.5)).foregroundStyle(Palette.faint).fixedSize(horizontal: false, vertical: true)
                    ForEach(p.warnings ?? [], id: \.self) { w in Text(w).font(.system(size: 11.5)).foregroundStyle(Palette.amber).fixedSize(horizontal: false, vertical: true) }
                    if let r = p.replay { Text(r).font(.system(size: 11.5)).foregroundStyle(Palette.faint).fixedSize(horizontal: false, vertical: true) }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                if acting == p.id { ProgressView().controlSize(.small) }
                Button("Decline") { Task { await answer(p, "decline") } }.buttonStyle(PillButton()).disabled(acting != nil)
                Button("Accept") { Task { await answer(p, "accept") } }.buttonStyle(MintButton()).disabled(acting != nil).help("Signed with Touch ID")
            }
        }
        .padding(.horizontal, 16).padding(.vertical, 12)
    }

    private func answer(_ p: Proposal, _ verb: String) async {
        acting = p.id
        defer { acting = nil }
        let r = await store.perform(["rules", verb, p.id])
        error = r.ok ? nil : r.message
        await loadProposals()
        file = RulesFile.read(); saved = RulesFile.read()
        await loadListing()
    }

    private func loadProposals() async {
        struct List: Decodable { var proposals: [Proposal] }
        proposals = (await CLI.run(["rules", "proposals", "--json"], timeout: 15).json(List.self))?.proposals ?? []
    }

    private var projectsSeen: (String, Bool) {
        guard !week.isEmpty else { return ("Last 7 days: nothing to go on yet.", false) }
        let n = week.filter { ($0.result ?? "").contains("keeps to its project") }.count
        return n == 0 ? ("Last 7 days: no conversation reached another project's keys.", false) : ("Last 7 days: \(Fmt.count(n, "time")).", true)
    }

    // MARK: Builder

    private var builder: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("Key").font(.system(size: 13)).foregroundStyle(Palette.ink)
                Spacer()
                Picker("Key", selection: $what) {
                    Text("Choose a key").tag("")
                    ForEach(store.tokens.map(\.name).sorted(), id: \.self) { Text($0).tag($0) }
                }
                .labelsHidden().fixedSize()
            }
            HStack {
                Text("Who").font(.system(size: 13)).foregroundStyle(Palette.ink)
                InfoDot("Nobody at the Mac: launchd, cron, or a script cut loose from its terminal. One agent's rule comes on top of the rules for all agents, and the strictest holds.")
                Spacer()
                Picker("Who", selection: $who) {
                    Text("AI agents").tag("agents")
                    Text("Anyone").tag("")
                    Text("Over SSH").tag("ssh")
                    Text("Nobody at the Mac").tag("nobody")
                    Divider()
                    ForEach(RulesFile.Mine.agents, id: \.self) { Text(Agents.label($0)).tag($0) }
                }
                .labelsHidden().fixedSize()
            }
            line("Action", $cls, [("read", "Reading"), ("write", "Changes"), ("admin", "Admin")])
            line("When", $when, [("", "Always"), ("19:00-08:00", "Nights"), ("weekends", "Weekends")])
            line("Then", $then, [("allow", "Allow"), ("touch-id each", "Touch ID each time"), ("deny", "Refuse")])
            HStack(alignment: .firstTextBaseline) {
                Text(what.isEmpty ? "Choose a key to see the rule." : "Draft: " + draft.sentence).font(.system(size: 12)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
                Spacer()
                Button("Add Rule") { file.mine.append(draft); what = "" }.buttonStyle(PillButton()).disabled(what.isEmpty)
            }
        }
        .padding(.horizontal, 16).padding(.vertical, 12)
    }

    private func line(_ label: String, _ v: Binding<String>, _ opts: [(String, String)]) -> some View {
        HStack {
            Text(label).font(.system(size: 13)).foregroundStyle(Palette.ink)
            Spacer()
            SettingsChoice(options: opts, value: v)
        }
    }

    private var draft: RulesFile.Mine { RulesFile.Mine(key: what, who: who, cls: cls, when: when, then: then) }

    // MARK: Saving

    private var footer: some View {
        HStack(spacing: 10) {
            if let e = error { InlineError(text: e) } else if let d = done { Text(d).font(.system(size: 12.5, weight: .medium)).foregroundStyle(Palette.green) }
            Spacer()
            if working { ProgressView().controlSize(.small) }
            if file != saved {
                Button("Undo") { file = saved; error = nil }.buttonStyle(PillButton()).disabled(working)
                Button("Save with Touch ID") { Task { await save() } }.buttonStyle(MintButton()).disabled(working)
            }
        }
    }

    /// `ocluso rules --json`. An older command has none, and doesn't know a rule can be off: then there are no switches.
    struct Listing: Decodable {
        struct Rule: Decodable, Identifiable {
            var kind: String; var table: String; var line: Int?; var enabled: Bool; var off_by: String?
            var keys: [String]?; var who: String?; var decisions: [String: String]?; var sentence: String?
            var id: String { "\(table)|\(line ?? 0)" }
            /// The CLI's own words. An older one has none for a table: then only where it is, never a guess at what it does.
            var says: String { sentence ?? "[\(table)]" }
        }
        var state: String; var note: String?; var error: String?; var rules: [Rule]
    }

    private func loadListing() async {
        if let p = previewListing { listing = p; return }
        listing = await CLI.run(["rules", "--json"], timeout: 15).json()
    }

    private func load() async {
        await loadListing()
        await loadProposals()
        week = await store.log(["--since", "7d", "-n", "0"]) ?? []
        report = await CLI.run(["rules", "report", "--json"], timeout: 20).json()
    }

    private func save() async {
        working = true
        defer { working = false }
        error = nil
        done = nil
        let before = try? String(contentsOfFile: RulesFile.path, encoding: .utf8)
        do { try file.write() } catch { self.error = "Couldn't write rules.toml: \(error.localizedDescription)"; return }
        let r = await store.perform(["rules", "apply"])
        if r.ok {
            saved = RulesFile.read()
            file = saved
            await loadListing()
            done = "Signed and on."
            report = await CLI.run(["rules", "report", "--json"], timeout: 20).json()
        } else {
            // Not signed: put the file back as it was.
            if let before { try? before.write(toFile: RulesFile.path, atomically: true, encoding: .utf8) } else { try? FileManager.default.removeItem(atPath: RulesFile.path) }
            error = r.message
        }
    }
}

/// ocluso's rules.toml, as far as Settings › Rules edits it: `watch`, `project`, and the rules between
/// its own markers. Everything else in the file is kept as it is.
struct RulesFile: Equatable {
    var clone = "off"
    var cloneN = 5
    var workflow = "off"
    var readSecret: String? // an agent reads a key or secret: deny | notify | allow (off); nil: not set, the guard's refusals alert
    var project = "ask"
    var mine: [Mine] = []
    var keys: [String: KeyTable] = [:] // Who may use it, per key: set on the key's page
    var watch = true
    var others = 0 // tables written by hand
    /// The lines this doesn't edit, each with its number in the file it was read from.
    private var rest: [Line] = []
    private struct Line: Equatable { var n: Int; var text: String }
    private var agentLines: ClosedRange<Int>? // the block of rules AI agents added
    private var cells: Set<Int> = [] // the lines of the tables in `keys`
    /// Whether line `n` is in a table a key's page shows as cells.
    func isCell(_ n: Int) -> Bool { cells.contains(n) }

    struct Mine: Equatable {
        var key: String
        var who: String // agents | ssh | nobody | one agent's name | "" (anyone)
        var cls: String // read | write | admin
        var when: String // "" | weekends | 19:00-08:00
        var then: String // allow | touch-id each | deny
        var on = true

        var sentence: String {
            let act = ["read": "Reading with", "write": "Changes with", "admin": "Admin actions with"][cls] ?? "Using"
            let by = ["": "", "agents": " by AI agents", "ssh": " over SSH", "nobody": " with nobody at the Mac"][who] ?? " by \(Agents.label(who))"
            let at = ["weekends": " at weekends", "19:00-08:00": " from 19:00 to 08:00"][when] ?? ""
            let dec = ["allow": "are allowed", "touch-id each": "need Touch ID every time", "deny": "are refused"][then] ?? then
            return "\(act) \(key)\(by)\(at) \(dec)."
        }
        /// The agents a rule can name here; any other is written by hand.
        static let agents = ["claude-code", "codex", "cursor", "gemini-cli", "copilot", "grok"]
        static let whos = ["", "agents", "ssh", "nobody"] + agents
        var toml: String {
            var s = "# rule: \(sentence)\n[[rule]]\n\(on ? "" : "enabled = false\n")keys = [\"\(key)\"]\nclass = \"\(cls)\"\n"
            if !who.isEmpty { s += "who = \"\(who)\"\n" }
            if !when.isEmpty { s += "when = \"\(when)\"\n" }
            return s + "decision = \"\(then)\"\n"
        }
    }

    /// A key's decisions by class: for everyone, stricter for AI agents, stricter over SSH.
    struct KeyTable: Equatable {
        var all: [String: String] = [:]    // read | write | admin | unknown -> decision
        var agents: [String: String] = [:]
        var ssh: [String: String] = [:]
        /// Tables that are off ("", "agents", "ssh"): as good as deleted, but kept.
        var off: Set<String> = []
        var isEmpty: Bool { all.isEmpty && agents.isEmpty && ssh.isEmpty && off.isEmpty }
        func toml(_ name: String) -> String {
            var s = ""
            let q = "\"\(name.replacingOccurrences(of: "\"", with: ""))\""
            for (part, m) in [("", all), (".agents", agents), (".ssh", ssh)] {
                let isOff = off.contains(String(part.dropFirst())) // written even when empty: it turns off what is under it
                guard !m.isEmpty || isOff else { continue }
                s += "[key.\(q)\(part)]\n" + (isOff ? "enabled = false\n" : "")
                for c in ["read", "write", "admin", "unknown"] { if let d = m[c] { s += "\(c) = \"\(d)\"\n" } }
            }
            return s
        }
    }

    /// Whether rules.toml has a table written by hand that the key page would write too. It leaves them alone.
    func handWritten(_ name: String) -> Bool {
        let heads = Set([name, "\"\(name)\""].flatMap { n in ["", ".agents", ".ssh"].map { "[key.\(n)\($0)]" } })
        return rest.contains { l in heads.contains(l.text.components(separatedBy: "#")[0].filter { !$0.isWhitespace }) }
    }

    // MARK: Switching a rule written by hand

    /// Where the table whose header is line `n` starts in `rest`, and its `enabled` line, if it has one.
    private func table(_ n: Int) -> (at: Int, enabled: Int?)? {
        guard let at = rest.firstIndex(where: { $0.n == n }) else { return nil }
        for i in rest.indices.dropFirst(at + 1) {
            let l = rest[i].text.trimmingCharacters(in: .whitespaces)
            if l.hasPrefix("[") { break }
            if let (k, _) = Self.pair(l), k == "enabled" { return (at, i) }
        }
        return (at, nil)
    }
    func isByHand(_ n: Int) -> Bool { rest.contains { $0.n == n } && agentLines?.contains(n) != true }
    func isOn(line n: Int) -> Bool { table(n)?.enabled.map { Self.pair(rest[$0].text.trimmingCharacters(in: .whitespaces))?.1 != "false" } ?? true }
    /// Changes that table's `enabled` line and nothing else: on takes it out, off puts one in under the header.
    mutating func set(line n: Int, on: Bool) {
        guard let t = table(n) else { return }
        if let e = t.enabled { rest.remove(at: e) }
        if !on { rest.insert(Line(n: -1, text: "enabled = false"), at: t.at + 1) }
    }

    struct Report: Decodable { var asks: Int; var refusals: Int; var days: Int }

    static var path: String {
        let env = ProcessInfo.processInfo.environment
        let dir = env["OCLUSO_HOME"] ?? env["XDG_CONFIG_HOME"].map { $0 + "/ocluso" } ?? NSHomeDirectory() + "/.config/ocluso"
        return dir + "/rules.toml"
    }

    private static let begin = "# >>> Settings › Rules: edited by the Ocluso app"
    private static let end = "# <<< Settings › Rules"

    static func isClone(_ c: String) -> Bool {
        let w = c.split(separator: " ").map(String.init)
        return w.count >= 2 && ((w[0].hasSuffix("git") && ["clone", "fetch", "pull"].contains(w[1])) || (w[0].hasSuffix("gh") && w.count >= 3 && w[1] == "repo" && w[2] == "clone"))
    }
    static func isWorkflow(_ c: String) -> Bool {
        let w = c.split(separator: " ").map(String.init)
        return w.count >= 3 && w[0].hasSuffix("gh") && ((w[1] == "workflow" && ["run", "enable"].contains(w[2])) || (w[1] == "run" && w[2] == "rerun"))
    }

    static func read() -> RulesFile {
        var f = RulesFile()
        let text = (try? String(contentsOfFile: path, encoding: .utf8)) ?? ""
        var rest: [Line] = [], inside = false, block: [Line] = []
        for (i, line) in text.components(separatedBy: "\n").enumerated() {
            if line == begin { inside = true; continue }
            if line == end { inside = false; continue }
            if inside { block.append(Line(n: i + 1, text: line)) } else { rest.append(Line(n: i + 1, text: line)) }
        }
        // Top-level watch and project, before the first table. Rules agents added sit in a block of their own (#96).
        var top = true, agentBlock = false, agentFrom = 0, gone = Set<Int>()
        for (i, line) in rest.enumerated() {
            let l = line.text.trimmingCharacters(in: .whitespaces)
            if l.hasPrefix("# >>> Added by AI agents") { agentBlock = true; agentFrom = line.n; top = false; continue }
            if l.hasPrefix("# <<< Added by AI agents") { agentBlock = false; f.agentLines = agentFrom...max(agentFrom, line.n); continue }
            if l.hasPrefix("["), !agentBlock { top = false; f.others += 1 }
            guard top, let (k, v) = Self.pair(l) else { continue }
            if k == "watch" { f.watch = v == "true"; gone.insert(i) }
            if k == "project" { f.project = v; gone.insert(i) }
        }
        func blank(_ l: Line) -> Bool { l.text.trimmingCharacters(in: .whitespaces).isEmpty }
        rest = rest.enumerated().filter { !gone.contains($0.offset) }.map(\.element)
        while rest.first.map(blank) == true { rest.removeFirst() }
        while rest.last.map(blank) == true { rest.removeLast() }
        f.rest = rest
        // The block, a table at a time. What the editor would not write back the same (a table it doesn't know, a
        // comment, another setting) is not its to change: it joins the lines written by hand, as it stands.
        for t in Self.tables(block) where !f.take(t) {
            if !f.rest.isEmpty { f.rest.append(Line(n: -1, text: "")) }
            f.rest += t
            f.others += 1
        }
        if text.isEmpty { f.watch = false } // a new file acts on its rules
        return f
    }

    /// Splits the app's block into its tables, each with the comments right above its header.
    private static func tables(_ block: [Line]) -> [[Line]] {
        var out: [[Line]] = [], above: [Line] = []
        for l in block {
            let t = l.text.trimmingCharacters(in: .whitespaces)
            if t.hasPrefix("[") { out.append(above + [l]); above = [] }
            else if t.isEmpty || t.hasPrefix("#") { above.append(l) }
            else if out.isEmpty { above.append(l) }
            else { out[out.count - 1] += above + [l]; above = [] }
        }
        if above.contains(where: { !$0.text.trimmingCharacters(in: .whitespaces).isEmpty }) { if out.isEmpty { out = [above] } else { out[out.count - 1] += above } }
        return out
    }

    /// Takes a table from the app's block into what this edits. False if writing it back would change it.
    private mutating func take(_ table: [Line]) -> Bool {
        /// What counts in a table: its lines without the comment the app puts above a rule.
        func bare(_ lines: [String]) -> [String] { lines.map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty && !$0.hasPrefix("# rule: ") } }
        let lines = bare(table.map(\.text))
        guard let head = lines.first else { return true }
        var set: [String: String] = [:]
        for l in lines.dropFirst() { guard let (k, v) = Self.pair(l), set[k] == nil else { return false }; set[k] = v }
        let off = set["enabled"] == "false"
        func same(_ toml: String) -> Bool { bare(toml.components(separatedBy: "\n")) == lines }
        if head == "[[rule]]" {
            guard let d = set["decision"] else { return false }
            var one = RulesFile()
            switch set["action"] {
            case "clone":
                one.clone = d
                if let n = set["rate"]?.split(separator: " ").first.flatMap({ Int($0) }) { one.cloneN = n }
            case "workflow": one.workflow = d
            case "read-secret": one.readSecret = d
            case nil:
                guard let k = set["keys"].map({ $0.trimmingCharacters(in: CharacterSet(charactersIn: "[]\" ")) }), let c = set["class"] else { return false }
                let m = Mine(key: k, who: set["who"] ?? "", cls: c, when: set["when"] ?? "", then: d, on: !off)
                // Only what the app has words for: any other agent, class, time or decision is the CLI's to say.
                guard Mine.whos.contains(m.who), ["read", "write", "admin"].contains(c), ["", "weekends", "19:00-08:00"].contains(m.when), ["allow", "touch-id each", "deny"].contains(d), same(m.toml) else { return false }
                mine.append(m)
                return true
            default: return false
            }
            // A ready-made rule: its switch is its choice, so one that is off by `enabled` stays as written.
            guard same(one.presets) else { return false }
            if one.clone != "off" { guard clone == "off" else { return false }; (clone, cloneN) = (one.clone, one.cloneN) }
            if one.workflow != "off" { guard workflow == "off" else { return false }; workflow = one.workflow }
            if let r = one.readSecret { guard readSecret == nil else { return false }; readSecret = r }
            return true
        }
        // [key."X"], [key."X".agents] or [key."X".ssh]
        guard head.hasPrefix("[key.\""), head.hasSuffix("]") else { return false }
        var name = String(head.dropFirst(6).dropLast()), part = ""
        for p in ["agents", "ssh"] where name.hasSuffix("\"." + p) { part = p; name = String(name.dropLast(p.count + 1)) }
        guard name.hasSuffix("\"") else { return false }
        name = String(name.dropLast())
        let d = set.filter { $0.key != "enabled" }
        let one = KeyTable(all: part.isEmpty ? d : [:], agents: part == "agents" ? d : [:], ssh: part == "ssh" ? d : [:], off: off ? [part] : [])
        guard !name.contains("\""), d.values.allSatisfy(KeyWho.cycle.contains), same(one.toml(name)) else { return false }
        var t = keys[name] ?? KeyTable()
        if !one.all.isEmpty { t.all = d }
        if !one.agents.isEmpty { t.agents = d }
        if !one.ssh.isEmpty { t.ssh = d }
        t.off.formUnion(one.off)
        keys[name] = t
        cells.formUnion(table.map(\.n))
        return true
    }

    private static func pair(_ l: String) -> (String, String)? {
        guard !l.hasPrefix("#"), let (k, v) = l.split(separator: "=", maxSplits: 1).map({ $0.trimmingCharacters(in: .whitespaces) }).twoParts else { return nil }
        // Without a comment after the value; a # inside quotes is part of it.
        var quoted = false, end = v.endIndex
        for i in v.indices { if v[i] == "\"" { quoted.toggle() } else if v[i] == "#", !quoted { end = i; break } }
        return (k, v[..<end].trimmingCharacters(in: .whitespaces).trimmingCharacters(in: CharacterSet(charactersIn: "\"")))
    }

    /// The ready-made rules, as this writes them.
    private var presets: String {
        var block = ""
        if clone != "off" { block += "[[rule]]\nwho = \"agents\"\naction = \"clone\"\nrate = \"\(cloneN) repos / 10m\"\ndecision = \"\(clone)\"\n" + (clone == "deny" ? "then = \"pause\"\n" : "") }
        if let r = readSecret { block += "[[rule]]\nwho = \"agents\"\naction = \"read-secret\"\ndecision = \"\(r)\"\n" }
        if workflow != "off" { block += "[[rule]]\nwho = \"agents\"\naction = \"workflow\"\ndecision = \"\(workflow)\"\n" + (workflow == "deny" ? "then = \"notify\"\n" : "") }
        return block
    }

    /// The file with this editor's part written again: watch off (the rules act), the project
    /// choice, then the user's own lines, then the block.
    func text() -> String {
        var head = "watch = false\n"
        if project != "ask" { head += "project = \"\(project)\"\n" }
        var block = ""
        block += presets
        for m in mine { block += m.toml }
        for (k, t) in keys.sorted(by: { $0.key < $1.key }) where !t.isEmpty { block += t.toml(k) }
        var out = head + (rest.isEmpty ? "" : "\n" + rest.map(\.text).joined(separator: "\n") + "\n")
        if !block.isEmpty { out += "\n\(Self.begin)\n\(block)\(Self.end)\n" }
        return out
    }

    func write() throws {
        let dir = (Self.path as NSString).deletingLastPathComponent
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        try text().write(toFile: Self.path, atomically: true, encoding: .utf8)
    }

    static func == (a: RulesFile, b: RulesFile) -> Bool { a.text() == b.text() }
}

private extension Array where Element == String {
    var twoParts: (String, String)? { count == 2 ? (self[0], self[1]) : nil }
}
