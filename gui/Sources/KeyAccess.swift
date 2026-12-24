import SwiftUI

// The editors behind a key page's three lines (KeySettings): who may use the key for what, where, when,
// and how careful ocluso is with it.

private func panel(_ title: String, note: String? = nil, named: Bool = false, @ViewBuilder content: () -> some View) -> some View {
    Panel(title: title, note: note, named: named, content: content)
}

/// A titled box. Inside one of the key page's three lines the line is the title and the box, so it draws neither.
private struct Panel<Content: View>: View {
    let title: String
    var note: String?
    /// In a line of the key page it still says its name: it is not what the line is called.
    var named = false
    @ViewBuilder var content: Content
    @Environment(\.inKeyRow) private var bare
    var body: some View {
        if bare {
            VStack(alignment: .leading, spacing: 0) {
                if named { Text(title).font(.ui(size: 11.5, weight: .semibold)).foregroundStyle(Palette.faint).padding(.horizontal, 14).accessibilityAddTraits(.isHeader) }
                if let note { Text(note).font(.ui(size: 11.5)).foregroundStyle(Palette.faint).padding(.horizontal, 14).padding(.bottom, 2) }
                content
            }
        } else {
            VStack(alignment: .leading, spacing: 8) {
                HStack(alignment: .firstTextBaseline) {
                    Text(title).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).accessibilityAddTraits(.isHeader)
                    Spacer()
                    if let note { Text(note).font(.ui(size: 11.5)).foregroundStyle(Palette.faint) }
                }
                VStack(alignment: .leading, spacing: 0) { content }
                    .background(Palette.card.fill(Palette.box))
                    .overlay(Palette.card.strokeBorder(Palette.separator))
            }
        }
    }
}

// MARK: - Who may use it

/// Who × Read / Push / Admin. Each cell cycles Allow → Touch ID · 1 h → Touch ID each → Never, and Save signs
/// the change into rules.toml with Touch ID. The rows are those ocluso's rules can tell apart.
struct KeyWho: View {
    let token: Token
    @EnvironmentObject var store: TokenStore
    @State private var file = RulesFile.read()
    @State private var saved = RulesFile.read()
    @State private var working = false
    @State private var error: String?
    @State private var done = false
    @State private var rules: [RulesSettings.Listing.Rule]? // those about this key, as the CLI reads them
    @Environment(\.inKeyRow) private var bare

    /// The columns: the classes ocluso's rules can tell apart for this key's programs, from `list --json`'s packs.
    /// A key without a pack has one, Use: every action of it is "unknown" to the rules.
    /// A key with a pack ends in Other commands: what the pack doesn't know (curl, a script), which asks with
    /// Touch ID every time once any cell is set, unless that column says otherwise.
    static func columns(_ packs: [String]) -> [(String, String, String)] {
        let p = Set(packs)
        if p.isEmpty { return [("unknown", "Use", "any command")] }
        let other = ("unknown", "Other commands", "curl, scripts, other tools")
        if p.isSubset(of: ["gh", "git"]) { return [("read", "Read", "gh pr list, git fetch"), ("write", "Push", "git push, tags, releases"), ("admin", "Admin", "secrets, workflows, settings"), other] }
        if p == ["aws"] { return [("read", "Read", "describe, list, get"), ("write", "Change", "create, put, update"), ("admin", "Admin", "secrets, IAM, deletes"), other] }
        if p == ["kubectl"] { return [("read", "Read", "get, describe, logs"), ("write", "Change", "apply, scale, rollout"), ("admin", "Admin", "secrets, exec, delete"), other] }
        return [("read", "Read", "looks, lists"), ("write", "Change", "creates, updates"), ("admin", "Admin", "secrets, access, deletes"), other]
    }
    private var classes: [(String, String, String)] { Self.columns(token.packs ?? []) }
    private var plain: Bool { classes.count == 1 }
    private static let rows = [("", "You · Terminal", "your own commands"), ("agents", "AI agents", "every agent conversation"), ("ssh", "Over SSH", "a remote session")]
    static let cycle = ["allow", "touch-id 1h", "touch-id each", "deny"]

    var body: some View {
        let hand = file.handWritten(token.name)
        panel("Who may use it", note: hand ? "Set by hand in rules.toml" : "Click a cell to change it") {
            // In the key page's line the sentence is said already, unless other rules add to it.
            let words = said(hand), told = !bare || hand || words != sentence
            if told {
                Text(words)
                    .font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
                    .padding(.horizontal, 14).padding(.vertical, 10)
            }
            if !hand {
            if told { Palette.separator.frame(height: 1) }
            Grid(alignment: .leading, horizontalSpacing: 10, verticalSpacing: 8) {
                GridRow {
                    Text("Who").font(.ui(size: 11.5, weight: .semibold)).foregroundStyle(Palette.faint)
                    ForEach(classes, id: \.0) { c in
                        VStack(alignment: .leading, spacing: 1) {
                            Text(c.1).font(.ui(size: 11.5, weight: .semibold)).foregroundStyle(Palette.faint)
                            Text(c.2).font(.ui(size: 10)).foregroundStyle(Palette.dim).lineLimit(1)
                        }
                    }
                }
                ForEach(Self.rows, id: \.0) { r in
                    GridRow {
                        VStack(alignment: .leading, spacing: 1) {
                            Text(r.1).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink)
                            Text(r.2).font(.ui(size: 11.5)).foregroundStyle(Palette.faint)
                        }
                        ForEach(classes, id: \.0) { c in cell(row: r.0, cls: c.0, locked: hand) }
                    }
                }
            }
            .padding(.horizontal, 14).padding(.vertical, 12)
            }
            if plain, let s = unused {
                Palette.separator.frame(height: 1)
                Text(s).font(.ui(size: 13)).foregroundStyle(Palette.amber).fixedSize(horizontal: false, vertical: true)
                    .padding(.horizontal, 14).padding(.vertical, 10)
            }
            if file != saved || error != nil || done {
                Palette.separator.frame(height: 1)
                HStack(spacing: 10) {
                    if let e = error { InlineError(text: e) } else if done { Text("Saved and signed. Agents can't change it.").font(.ui(size: 13, weight: .medium)).foregroundStyle(Palette.green) }
                    Spacer()
                    if working { ProgressView().controlSize(.small) }
                    if file != saved {
                        Button("Undo Changes") { file = saved; error = nil }.buttonStyle(PillButton()).disabled(working)
                        Button("Save with Touch ID") { Task { await save() } }.buttonStyle(MintButton()).disabled(working)
                    }
                }
                .padding(.horizontal, 14).padding(.vertical, 10)
            }
        }
        HStack(spacing: 6) {
            Text(plain ? "Ocluso can't tell a read from a change for this key's commands." : "Agents name themselves, so this isn't a wall.").font(.ui(size: 11.5)).foregroundStyle(Palette.faint)
            InfoDot("The strictest setting wins: an agent is held to the You row too. Over SSH, Touch ID can't be asked, so it counts as Never.")
        }
        .padding(.horizontal, bare ? 14 : 0)
        .task(id: token.name) { await loadRules() }
    }

    private func value(_ row: String, _ cls: String) -> String { Self.value(file, token.name, row, cls) }

    static func value(_ file: RulesFile, _ name: String, _ row: String, _ cls: String) -> String {
        let t = file.keys[name] ?? RulesFile.KeyTable()
        if t.off.contains("") || t.off.contains(row) { return "allow" } // off: as if it weren't there
        let m = row == "agents" ? t.agents : row == "ssh" ? t.ssh : t.all
        // Once a key has a table, what no pack recognises asks every time unless its own "unknown" says otherwise.
        if cls == "unknown", row == "", m[cls] == nil, !t.isEmpty { return "touch-id each" }
        return m[cls] ?? "allow"
    }

    /// Read, write or admin set in rules.toml for a key whose commands the rules never sort that way: shown, not changed.
    private var unused: String? {
        let t = file.keys[token.name] ?? RulesFile.KeyTable()
        let names = ["read": "Read", "write": "Change", "admin": "Admin"], rows = ["": "You", "agents": "AI agents", "ssh": "Over SSH"]
        let set = [("", t.all), ("agents", t.agents), ("ssh", t.ssh)].flatMap { r, m in
            ["read", "write", "admin"].compactMap { c in m[c].map { "\(rows[r]!) · \(names[c]!): \(Self.word($0))" } }
        }
        return set.isEmpty ? nil : "rules.toml also sets " + set.joined(separator: "; ") + ". This key's commands are never sorted that way, so those don't apply."
    }

    static func word(_ v: String) -> String { ["allow": "Allow", "deny": "Never", "touch-id each": "Touch ID each"][v] ?? "Touch ID · 1 h" }

    private func cell(row: String, cls: String, locked: Bool) -> some View {
        let v = value(row, cls)
        let (label, ink, bg): (String, Color, Color) = switch v {
        case "allow": ("Allow", Palette.green, Palette.green.opacity(0.13))
        case "deny": ("Never", Palette.red, Palette.red.opacity(0.13))
        case "touch-id each": ("Touch ID each", Palette.amber, Palette.amberBg)
        default: ("Touch ID · 1 h", Palette.amber, Palette.amberBg)
        }
        return Button {
            let next = Self.cycle[((Self.cycle.firstIndex(of: v) ?? 0) + 1) % Self.cycle.count]
            var t = file.keys[token.name] ?? RulesFile.KeyTable()
            // "unknown" for everyone is written even as allow: without it, a key with a table asks every time.
            let set: String? = next == "allow" && !(cls == "unknown" && row == "") ? nil : next
            if cls == "unknown", t.all["unknown"] == nil, row != "" { t.all["unknown"] = value("", "unknown") } // You's cell stays as it shows
            // Changing a table that is off starts it afresh, so nothing old comes back with it.
            if t.off.contains("") { t = RulesFile.KeyTable() }
            if t.off.remove(row) != nil { switch row { case "agents": t.agents = [:]; case "ssh": t.ssh = [:]; default: t.all = [:] } }
            switch row { case "agents": t.agents[cls] = set; case "ssh": t.ssh[cls] = set; default: t.all[cls] = set }
            if t.all == ["unknown": "allow"], t.agents.isEmpty, t.ssh.isEmpty, t.off.isEmpty { t = RulesFile.KeyTable() } // nothing left to say
            file.keys[token.name] = t
            done = false
        } label: {
            Text(label).font(.ui(size: 11.5, weight: .medium)).foregroundStyle(ink).frame(width: 118, height: 26)
                .background(bg, in: RoundedRectangle(cornerRadius: 6))
                .overlay { if v == "touch-id each" { RoundedRectangle(cornerRadius: 6).strokeBorder(Palette.amberEdge) } }
        }
        .buttonStyle(.plain).disabled(locked || working).opacity(locked ? 0.6 : 1)
        .accessibilityLabel("\(label). Click to change")
    }

    /// The CLI's reading of the file. Its line numbers go with the file they were read from, so both are read again together.
    private func loadRules() async {
        let l: RulesSettings.Listing? = await CLI.run(["rules", "explain", token.name, "--json"], timeout: 15).json()
        rules = l?.rules
    }

    /// What the cells set, then every other rule about the key in the CLI's words: from Settings, by hand, or an agent's.
    private func said(_ hand: Bool) -> String {
        let others = (rules ?? []).filter { r in r.enabled && r.off_by == nil && r.line.map(file.isCell) != true }.map(\.says)
        if rules == nil, !hand, sentence == "No limits.", file.others > 0 { return "Rules written by hand hold too." } // not read yet
        if hand { return others.isEmpty ? "Its rules are in rules.toml." : others.joined(separator: " ") }
        return ((sentence == "No limits." && !others.isEmpty ? [] : [sentence]) + others).joined(separator: " ")
    }

    private var sentence: String { Self.sentence(token.name, file: file, packs: token.packs ?? []) }

    /// What the cells of `name` say, in words. "No limits." when every cell allows.
    static func sentence(_ name: String, file: RulesFile, packs: [String]) -> String {
        let classes = columns(packs)
        func value(_ row: String, _ cls: String) -> String { Self.value(file, name, row, cls) }
        func how(_ v: String) -> String { ["allow": "freely", "deny": "never", "touch-id each": "with Touch ID every time"][v] ?? "after Touch ID, an hour at a time" }
        if classes.allSatisfy({ value("", $0.0) == "allow" && value("agents", $0.0) == "allow" && value("ssh", $0.0) == "allow" }) { return "No limits." }
        var parts: [String] = []
        for (cls, name, _) in classes {
            let you = value("", cls), ag = value("agents", cls)
            let agents = Self.stricter(you, ag)
            parts.append(you == agents ? "\(name): everyone \(how(you))." : "\(name): you \(how(you)); AI agents \(how(agents)).")
        }
        return parts.joined(separator: " ")
    }

    static func stricter(_ a: String, _ b: String) -> String { cycle.firstIndex(of: a) ?? 0 >= cycle.firstIndex(of: b) ?? 0 ? a : b }

    private func save() async {
        working = true
        defer { working = false }
        error = nil
        let before = try? String(contentsOfFile: RulesFile.path, encoding: .utf8)
        do { try file.write() } catch { self.error = "Couldn't write rules.toml: \(error.localizedDescription)"; return }
        let r = await store.perform(["rules", "apply"])
        if r.ok { await loadRules(); saved = RulesFile.read(); file = saved; done = true }
        else {
            if let before { try? before.write(toFile: RulesFile.path, atomically: true, encoding: .utf8) } else { try? FileManager.default.removeItem(atPath: RulesFile.path) }
            error = r.message
        }
    }
}

// MARK: - Where

/// The folders it is given in (`--only`), and what happens in any other (`--elsewhere`): the same choice as Add key.
struct KeyWhere: View {
    let token: Token
    @EnvironmentObject var store: TokenStore
    @State private var scope = "all"
    @State private var folders: Set<String> = []
    @State private var other = "never" // never | touch-id
    @State private var working = false
    @State private var error: String?

    private var changes: [String] { KeyScopeChoice.args(scope: scope, dirs: folders.sorted(), elsewhere: other, was: token) }

    var body: some View {
        panel("Where") {
            VStack(alignment: .leading, spacing: 10) {
                KeyScopeChoice(scope: $scope, folders: $folders, elsewhere: $other, keyName: token.name, variables: token.env ?? [token.name],
                               adding: false, compact: true, showTitle: false)
                if let e = error { InlineError(text: e) }
                if !changes.isEmpty {
                    HStack {
                        Spacer()
                        if working { ProgressView().controlSize(.small) }
                        Button("Undo") { reset() }.buttonStyle(PillButton()).disabled(working)
                        Button("Save") { Task { await save() } }.buttonStyle(MintButton()).disabled(working)
                    }
                }
            }
            .padding(14)
        }
        .onAppear(perform: reset)
        .onChange(of: token.only) { reset() }
        .onChange(of: token.elsewhere) { reset() }
    }

    private func reset() {
        let o = (token.only ?? []).map(Folder.full)
        scope = o.isEmpty ? "all" : "some"
        folders = Set(o)
        other = token.elsewhere == "touch-id" ? "touch-id" : "never"
        error = nil
    }

    private func save() async {
        working = true
        defer { working = false }
        let r = await store.perform(["edit", token.name] + changes)
        error = r.ok ? nil : r.message
    }
}

// MARK: - When

/// Its time rules from Settings › Rules, and the way to add one.
struct KeyWhen: View {
    let token: Token
    @Environment(\.openSettings) private var openSettings
    var body: some View {
        let file = RulesFile.read()
        let times = file.mine.filter { $0.key == token.name && !$0.when.isEmpty }
        panel("When", named: true) {
            VStack(alignment: .leading, spacing: 8) {
                Text(times.isEmpty ? "Always." : "Always, except:").font(.ui(size: 13)).foregroundStyle(Palette.soft)
                ForEach(times.indices, id: \.self) { i in
                    Text(times[i].sentence).font(.ui(size: 13)).foregroundStyle(Palette.ink).fixedSize(horizontal: false, vertical: true)
                }
                Button("Add a time rule…") { UserDefaults.standard.set("rules", forKey: "settingsTab"); openSettings() }.buttonStyle(LinkButton())
            }
            .padding(14).frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

// MARK: - Security level

/// The five levels as option B of the canvas's Levels board draws them: one row each, a few words and
/// what it costs, the chosen one in mint. A level that can't work here says why, in a few words.
struct LevelPicker: View {
    /// Ask is macOS's own question: Touch ID where the Mac has a usable sensor, else the login password.
    static var levels: [(id: String, title: String, help: String, cost: String)] { levels(kept: "your keychain") }
    /// The same for one key: Standard names where that key is kept.
    static func levels(kept: String) -> [(id: String, title: String, help: String, cost: String)] { [
        ("standard", "Standard", "In \(kept). Its commands get it without asking.", "nothing"),
        ("ask", "Ask", Sensor.has ? "Touch ID before it is used." : "Your Mac password before it is used.", Sensor.has ? "a touch" : "a password"),
        ("never-handed-out", "Never handed out", "Commands get a stand-in or a one-hour key.", "some tools"),
        ("sealed", "Sealed", "Stays inside the Ocluso app. No command holds it.", "some tools refused"),
        ("vault", "Vault", "Kept by another macOS user. The strongest.", "admin password once"),
    ] }
    static func title(_ id: String) -> String { levels.first { $0.id == id }?.title ?? id }

    @Binding var value: String
    var unavailable: [String: String] = [:] // level -> a few words on why it can't work here
    var compact = false // in Settings: without the cost
    var kept = "your keychain" // where this key is kept, for Standard
    var body: some View {
        VStack(spacing: 6) {
            ForEach(Self.levels(kept: kept), id: \.id) { l in
                let on = value == l.id
                Button { value = l.id } label: {
                    HStack(spacing: 10) {
                        Circle().strokeBorder(on ? Palette.mintFill : Palette.separator, lineWidth: on ? 4.5 : 1.5).frame(width: 15, height: 15)
                        Text(l.title).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(1).frame(width: S(122), alignment: .leading)
                        Text(unavailable[l.id] ?? l.help).font(.ui(size: 13)).foregroundStyle(unavailable[l.id] == nil ? Palette.soft : Palette.faint).lineLimit(1)
                        Spacer(minLength: 8)
                        if !compact { Text(l.cost).font(.ui(size: 11.5)).foregroundStyle(Palette.faint) }
                    }
                    .padding(.horizontal, 12).frame(height: 36)
                    .background(on ? Palette.mintBg : .clear, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(on ? Palette.mintFill : Palette.separator))
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel("\(l.title). \(l.help)").accessibilityAddTraits(on ? [.isButton, .isSelected] : .isButton)
            }
        }
    }

    /// The CLI's why-not, said in a few words.
    static func short(_ level: String, _ why: String) -> String {
        if level == "sealed", why.contains("holder isn't on") { return "Turn it on in Keys › Sealed and Vault." }
        if level == "sealed", why.contains("holder") { return "Not in the key holder yet." }
        if level == "vault", why.contains("broker") { return "Not set up on this Mac." }
        if level == "never-handed-out", why.contains("stand-in") || why.contains("short-lived") { return "Not for this kind of key." }
        let w = why.split(separator: ";").first.map(String.init) ?? why
        return KeyWords.sentence(w) + "."
    }
}

/// How careful ocluso is with the key (`ocluso level NAME --json`), changed with `edit --level`.
struct KeyLevelControl: View {
    let token: Token
    @EnvironmentObject var store: TokenStore
    @State private var info: Info?
    @State private var working = false
    @State private var error: String?

    struct Info: Decodable {
        struct Why: Decodable { var level: String; var why: String }
        var level: String; var enforced: String?; var why_not: [Why]?
    }
    struct Levels: Decodable { var keys: [Info] }

    var body: some View {
        panel("How careful Ocluso is with it") {
            VStack(alignment: .leading, spacing: 10) {
                if let i = info {
                    LevelPicker(value: Binding(get: { i.level }, set: { l in Task { await set(l) } }),
                                unavailable: Dictionary((i.why_not ?? []).filter { !($0.level == "vault" && VaultSheet.can(token) && (VaultInstall.available || VaultInstall.inPreview)) }.map { ($0.level, LevelPicker.short($0.level, $0.why)) }, uniquingKeysWith: { a, _ in a }), kept: token.keptIn)
                        .disabled(working)
                    if fallsBack(i) { Text(sentence(i)).font(.ui(size: 13)).foregroundStyle(Palette.amber).fixedSize(horizontal: false, vertical: true) }
                    if let e = error { InlineError(text: e) }
                } else {
                    ProgressView().controlSize(.small)
                }
            }
            .padding(14).frame(maxWidth: .infinity, alignment: .leading)
        }
        .task(id: token.name) { await load() }
    }

    private func fallsBack(_ i: Info) -> Bool { i.enforced != nil && i.enforced != i.level }

    private func sentence(_ i: Info) -> String {
        if fallsBack(i), let e = i.enforced {
            let why = (i.why_not ?? []).first { $0.level == i.level }.map { LevelPicker.short($0.level, $0.why) } ?? "\(LevelPicker.title(i.level)) can't work here yet."
            let then = e == "refused" ? "commands are refused" : e == "ask" ? "it asks with \(Sensor.has ? "Touch ID" : "your Mac password")" : "it's at \(LevelPicker.title(e))"
            return String(why.dropLast()) + ", so " + then + "."
        }
        return ""
    }

    private func load() async {
        let r: Levels? = await CLI.run(["level", token.name, "--json"], timeout: 15).json()
        info = r?.keys.first
    }

    private func set(_ l: String) async {
        guard l != info?.level else { return }
        // Sealed means moving the key into the holder first: that's the Seal sheet.
        if l == "sealed", SealedState.shared.held(token.name) == nil { store.sheet = .seal(token); return }
        if l == "vault", VaultSheet.can(token) { store.sheet = .vault(token); return } // and setting the Vault up, if it isn't
        working = true
        defer { working = false }
        let r = await store.perform(["edit", token.name, "--level", l])
        error = r.ok ? nil : r.message
        await load()
    }
}
