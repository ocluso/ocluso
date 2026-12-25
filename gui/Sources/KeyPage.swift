import SwiftUI

/// One key, words first: its name and state, what is unusual, one picture of who used it and where it went,
/// three lines for who may use it, where and how careful, then where it was used. The rest is behind "More".
struct KeyPage: View {
    let token: Token
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @State private var allFolders = false
    @State private var impact: ImpactResponse?
    @State private var more = KeyPage.previewMore
    /// For pictures: "More about this key" starts open.
    nonisolated(unsafe) static var previewMore = false
    @ObservedObject private var sealed = SealedState.shared
    @Environment(\.accessibilityReduceMotion) private var still

    var body: some View {
        let t = token
        GeometryReader { _ in
            ScrollViewReader { proxy in
            Scroll {
                VStack(alignment: .leading, spacing: 18) {
                    KeyTop(token: t)
                    unfinished(t)
                    SSHUnfinished(token: t)
                    if t.isElsewhere, t.needsAttention {
                        Text(t.writesElsewhere ? "Replace it here, and Ocluso writes the new key to \(t.storeLabel). If you changed it there yourself, choose “I've changed it” from the key's menu."
                             : "Change this key in \(t.storeLabel). Then press “I've changed it”, and Ocluso checks the new one.").font(.ui(size: 13)).foregroundStyle(Theme.ink).fixedSize(horizontal: false, vertical: true)
                    }
                    if t.hasValue || t.isElsewhere { KeySettings(token: t).id("level") }
                    used(t)
                    about(t)
                    replace(t)
                    hint(t)
                }
                .page()
            }
            .onChange(of: nav.showLevel) { proxy.scrollTo("level", anchor: .top) }
            }
        }
        .task(id: "\(t.name) \(t.version ?? 0) \(store.activityRevision)") {
            let r = await CLI.run(["impact", t.name, "--json"], timeout: 20)
            if !Task.isCancelled { impact = r.json(ImpactResponse.self) }
        }
    }

    /// A replacement that was started and not finished.
    @ViewBuilder private func unfinished(_ t: Token) -> some View {
        let stage = store.replaceStage(t)
        let unsure = KeyWords.unconfirmed(t) // the old key is the way back
        if stage != .none {
            HStack(spacing: 12) {
                SymbolMark(symbol: stage == .stored ? "key.slash" : "arrow.triangle.2.circlepath", tint: Theme.warn)
                VStack(alignment: .leading, spacing: 1) {
                    Text(stage == .stored ? (unsure ? "The new key is stored, but not confirmed" : "The new key is stored. Revoke the old one") : "You started replacing this key").font(.ui(size: 13, weight: .semibold)).foregroundStyle(Theme.ink)
                    Text(stage == .stored ? (unsure ? "Keep the old one until a check says the new one works." : "Until then the old key may still work.") : "Nothing has changed yet. The current key is still the one in use.").font(.ui(size: 11.5)).foregroundStyle(Theme.soft)
                }
                .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 4)
                Button(stage == .stored ? "It's revoked" : "Never mind") { store.finishReplacing(t.name) }.buttonStyle(PillButton())
            }
            .padding(12)
            .background(Theme.warn.opacity(0.09), in: Theme.shape)
        }
    }

    /// How long it lasts, how it arrives, where it is kept, its copies: there when asked for.
    private func about(_ t: Token) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Button { withAnimation(still ? nil : .easeOut(duration: 0.18)) { more.toggle() } } label: {
                HStack(spacing: 6) {
                    Image(systemName: "chevron.right").font(.ui(size: 10, weight: .semibold)).rotationEffect(.degrees(more ? 90 : 0)).foregroundStyle(Palette.faint).accessibilityHidden(true)
                    Text("More about this key").font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink)
                    Text("how long it lasts, how it arrives, where it is kept").font(.ui(size: 11.5)).foregroundStyle(Palette.faint).lineLimit(1)
                    Spacer(minLength: 0)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain).accessibilityAddTraits(.isHeader).accessibilityValue(more ? "open" : "closed")
            if more { KeyPanel(token: t, titled: false) }
        }
    }

    /// The page's one hint: what raising the level would do, while the key is at the lowest.
    @ViewBuilder private func hint(_ t: Token) -> some View {
        if t.hasValue, sealed.levels.first(where: { $0.name == t.name })?.level == "standard" {
            PageHint("key", "Raise \u{201C}How careful\u{201D} to Ask and this key needs \(Sensor.has ? "your Touch ID" : "your Mac password") before it is used. Good for keys that can push or deploy.")
        }
    }

    /// What replacing it touches, folded to one line.
    @ViewBuilder private func replace(_ t: Token) -> some View {
        if let i = impact, t.canReplace || t.key_file != nil, !i.places.isEmpty || !i.copies.isEmpty || !i.steps.isEmpty {
            ReplaceImpact(impact: i, provider: store.providers.first { $0.name == t.provider }, wide: false)
        }
    }

    /// The folders it was used in, each once, then the hosts it reached.
    private func used(_ t: Token) -> some View {
        let places = store.folders(of: t.name)
        let shown = 5
        return VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .firstTextBaseline) {
                Text("Where it was used").font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).accessibilityAddTraits(.isHeader)
                Spacer()
                MapLink(title: "History") { nav.showHistory(search: t.name) }
            }
            VStack(alignment: .leading, spacing: 0) {
                if places.isEmpty { Text("Not used yet.").font(.ui(size: 13)).foregroundStyle(Palette.faint).padding(.vertical, 7) }
                ForEach(Array((allFolders ? places : Array(places.prefix(shown))).enumerated()), id: \.element.id) { i, p in
                    if i > 0 { Hairline() }
                    FolderRow(place: p)
                }
                if places.count > shown, !allFolders { Button("\(places.count - shown) more") { allFolders = true }.buttonStyle(LinkButton()).padding(.vertical, 6) }
                ConnectedTo(token: t).padding(.top, 14)
            }
            .padding(.horizontal, 14).padding(.vertical, 8).frame(maxWidth: .infinity, alignment: .leading)
            .background(Palette.card.fill(Palette.box)).overlay(Palette.card.strokeBorder(Palette.separator))
        }
    }
}

/// About the key: how long it lasts, how to use it, what it is, and the agents and hosts it is kept to.
struct KeyPanel: View {
    let token: Token
    /// False where what opens it is the title.
    var titled = true
    @EnvironmentObject var store: TokenStore

    var body: some View {
        let t = token
        VStack(alignment: .leading, spacing: 8) {
            if titled { Text("About it").font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).accessibilityAddTraits(.isHeader) }
            details(t).background(Palette.card.fill(Palette.box)).overlay(Palette.card.strokeBorder(Palette.separator))
        }
    }

    private func details(_ t: Token) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            LifeSummary(token: t).padding(14)
            // The commands it is given to are listed above, with their programs (KeyCommands).
            if t.commands?.isEmpty != false { section("To use it") { use(t) } }
            if !simpleName(t) || t.commands?.isEmpty == false, t.key_file?.isSSH != true {
                section("Arrives as") {
                    if let p = t.aws_profile { Text("temporary sign-in for \(p)") } else { ChipRow(items: t.envLabels.map { $0.replacingOccurrences(of: " (", with: " for ").replacingOccurrences(of: ")", with: "") }) }
                }
            }
            if t.hasValue, t.key_file?.isSSH != true, let v = t.env?.first ?? Optional(t.name), v.range(of: "^[A-Za-z_][A-Za-z0-9_]*$", options: .regularExpression) != nil {
                section("In each project") { Button("Which key gives $\(v)") { Nav.shared.open(.variable(v)) }.buttonStyle(LinkButton()) }
            }
            section("Kept in") {
                Text(t.hasValue ? t.storeLabel : "Nowhere. Each use signs in through your AWS profile").fixedSize(horizontal: false, vertical: true)
                if let f = t.from, !f.isEmpty { Text(Outside.text(f, max: 200)).font(.ui(size: 13, design: .monospaced)).foregroundStyle(Theme.soft).textSelection(.enabled).lineLimit(2) }
            }
            if let k = t.key_file { section("Key file") { keyFile(t, k) } }
            if let c = t.copies, !c.isEmpty { section("Copies") { copies(t, c) } }
            if let s = t.last_check?.scopes, !s.isEmpty { section("Allowed to") { ChipRow(items: s) } }
            if let n = t.note, !n.isEmpty { section("Note") { Text(n).textSelection(.enabled).fixedSize(horizontal: false, vertical: true) } }
            if KeyUse.shows(t) { Hairline(); KeyUse(token: t).padding(14) }
            if t.hasValue { Hairline(); AgentAccess(token: t).padding(14) }
            if t.hasValue, t.aws_profile == nil { Hairline(); RecordHosts(token: t).padding(14) }
        }
        .font(.ui(size: 13)).foregroundStyle(Theme.ink)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func section(_ label: String, @ViewBuilder content: () -> some View) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            Hairline()
            VStack(alignment: .leading, spacing: 5) {
                Text(label).font(.ui(size: 11.5)).foregroundStyle(Theme.faint).accessibilityAddTraits(.isHeader)
                content()
            }
            .padding(.horizontal, 14).padding(.vertical, 11)
        }
    }

    /// One variable for every command, so it fits behind them.
    private func simpleName(_ t: Token) -> Bool { t.hasValue && t.envLabels.count == 1 && t.commands?.isEmpty == false }

    @ViewBuilder private func use(_ t: Token) -> some View {
        if let c = t.commands, !c.isEmpty {
            FlowLayout(spacing: 5) {
                ForEach(c, id: \.self) { Chip(text: $0) }
                if simpleName(t) { Text("as").foregroundStyle(Theme.soft).padding(.horizontal, 3).padding(.vertical, 1); Chip(text: t.envLabels[0]) }
            }
            if let shell = store.setupStatus["shell"], shell != "set up", shell != "left out" { // left out: their choice
                HStack(spacing: 8) {
                    Text("Your terminal isn't connected yet").font(.ui(size: 11.5)).foregroundStyle(Theme.warn)
                    Button("Connect") { store.sheet = .agents }.buttonStyle(PillButton())
                }
            }
        } else if t.key_file?.isSSH == true {
            Text("ssh and git, by themselves")
        } else {
            CommandSnippet(command: "ocluso run -t \(t.name) -- COMMAND" + (t.key_file == nil ? "" : " {}"))
            if t.key_file != nil { Text("{} becomes the path of a temporary copy, which goes when the command ends.").font(.ui(size: 11.5)).foregroundStyle(Theme.soft).fixedSize(horizontal: false, vertical: true) }
        }
    }

    @ViewBuilder private func keyFile(_ t: Token, _ k: KeyFileInfo) -> some View {
        Text(k.isSSH ? "Never on disk. Ocluso signs for ssh" : "On disk only while a command runs").fixedSize(horizontal: false, vertical: true)
        if let p = k.print, !p.isEmpty { Text(p).font(.ui(size: 13, design: .monospaced)).foregroundStyle(Theme.soft).textSelection(.enabled).lineLimit(2).truncationMode(.middle) }
        if (k.from as NSString?)?.lastPathComponent == "ocluso-\(t.name)" { Text("Made in Ocluso").foregroundStyle(Theme.soft) }
        else if let f = k.from, !f.isEmpty { Text("From " + Folder.short(f)).font(.ui(size: 11.5)).foregroundStyle(Theme.soft).textSelection(.enabled).lineLimit(2).truncationMode(.middle) }
        if let b = k.backup, !b.isEmpty { Text("Spare copy in " + Folder.short(b)).font(.ui(size: 11.5)).foregroundStyle(Theme.soft).textSelection(.enabled).lineLimit(2).truncationMode(.middle) }
    }

    @ViewBuilder private func copies(_ t: Token, _ c: [Token.Copy]) -> some View {
        ForEach(c, id: \.self) { x in
            HStack(spacing: 6) {
                Text(x.label).textSelection(.enabled).lineLimit(1).truncationMode(.middle)
                if t.oldCopies.contains(x) { Text("old key").foregroundStyle(Theme.warn) }
            }
        }
        if !t.oldCopies.isEmpty {
            Text("Bring them up to date in a terminal:").font(.ui(size: 11.5)).foregroundStyle(Theme.soft)
            CommandSnippet(command: "ocluso send \(t.name)")
        }
    }
}


/// One folder where a key was used: its name, then who ran what and how often.
struct FolderRow: View {
    let place: WhereResponse.Place
    var body: some View {
        Button { if !place.isUnknown { Nav.shared.open(.folder(Folder.short(place.folder))) } } label: {
            HStack(spacing: 10) {
                Image(systemName: place.isUnknown ? "server.rack" : (place.isGone ? "questionmark.folder" : "folder")).font(.ui(size: 12)).foregroundStyle(Theme.soft).frame(width: 16).accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 1) {
                    HStack(alignment: .firstTextBaseline, spacing: 6) {
                        Text(place.isUnknown ? (place.mcp_servers?.joined(separator: ", ") ?? "No known folder") : Folder.name(place.folder)).fontWeight(.medium).foregroundStyle(place.stale == true ? Theme.soft : Theme.ink).lineLimit(1).truncationMode(.middle)
                        PlaceMarks(place: place)
                    }
                    let d = Self.detail(place)
                    if !d.isEmpty { Text(d).font(.ui(size: 11.5)).foregroundStyle(Theme.soft).lineLimit(1).truncationMode(.tail) }
                }
                Spacer(minLength: 6)
                Text(place.last.map { Fmt.ago($0) } ?? "not used yet").font(.ui(size: 11.5)).foregroundStyle(Theme.soft).fixedSize()
            }
            .font(.ui(size: 13)).padding(.vertical, 7).frame(minHeight: S(30)).contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help(place.isUnknown ? "" : Folder.short(place.folder))
    }

    /// "Claude Code · python3 · 2 runs · scratch folder"
    static func detail(_ p: WhereResponse.Place) -> String {
        let who = (p.agents ?? []).map { $0 == "human" ? "You" : Agents.label($0) }.formatted(.list(type: .and))
        let runs = (p.uses ?? 0) > 0 ? Fmt.count(p.uses ?? 0, "run") : ""
        let scratch = !p.isUnknown && !p.isGone && Folder.isScratch(p.folder) ? "scratch folder" : ""
        return [p.repo ?? "", who, how(p), runs, scratch].filter { !$0.isEmpty }.joined(separator: " · ")
    }

    static func how(_ p: WhereResponse.Place) -> String {
        if p.isGone { return "folder is gone" }
        if let c = p.commands, !c.isEmpty { return c.joined(separator: ", ") }
        let d = p.declared ?? []
        if d.contains("mcp") { return p.isUnknown ? "MCP server" : (p.mcp_servers?.joined(separator: ", ") ?? "MCP server") }
        if d.contains("env") { return ".env file" }
        return d.isEmpty ? "" : "asks for it"
    }
}

/// How long the key has left: in words, and as a bar from when it was made to when it runs out.
struct LifeSummary: View {
    let token: Token

    var body: some View {
        let t = token
        let bad = t.isInvalid || (t.ends.map { $0 <= Date() && !t.endIsReminder } ?? false)
        let tint = bad ? Theme.bad : (t.needsAttention ? Theme.warn : Theme.soft)
        VStack(alignment: .leading, spacing: 8) {
            VStack(alignment: .leading, spacing: 1) {
                Text(headline(t)).font(.ui(size: 17, weight: .semibold)).foregroundStyle(bad || t.needsAttention ? tint : Theme.ink)
                Text(detail(t)).font(.ui(size: 11.5)).foregroundStyle(Theme.soft).fixedSize(horizontal: false, vertical: true)
            }
            if t.ends != nil || t.isInvalid {
                VStack(spacing: 5) {
                    LifeBar(spent: t.isInvalid ? 1 : t.lifeSpent, tint: tint, height: 4)
                    HStack {
                        Text(start(t))
                        Spacer()
                        Text(t.isInvalid ? "now" : (t.ends.map(Fmt.short) ?? ""))
                    }
                    .font(.ui(size: 11.5)).monospacedDigit().foregroundStyle(Theme.faint)
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
    }

    private func start(_ t: Token) -> String { t.lastRotated.map { "\(t.rotated_at == nil ? "Added" : "Replaced") \(Fmt.short($0))" } ?? "" }

    private func days(_ t: Token) -> Int {
        (t.endIsReminder ? t.health.rotation_in_days : t.health.expires_in_days) ?? Int(((t.ends ?? Date()).timeIntervalSinceNow / 86400).rounded())
    }

    private func headline(_ t: Token) -> String {
        if t.isInvalid { return "Doesn't work" }
        guard let end = t.ends else { return "No end date" }
        let n = days(t)
        if end <= Date() { return t.endIsReminder ? "Due for a new one" : "Ran out" }
        return n == 0 ? "Last day" : "\(Fmt.count(n, "day")) left"
    }

    private func detail(_ t: Token) -> String {
        if t.isInvalid { return "\(KeyWords.providerName(t) ?? "The provider") no longer accepts this key." }
        guard let end = t.ends else {
            return t.rotated_at == nil ? "Added \(Fmt.ago(t.created_at)), never replaced." : "Last replaced \(Fmt.ago(t.rotated_at))."
        }
        let day = end.formatted(.dateTime.day().month(.wide))
        if end <= Date() { return t.endIsReminder ? "You planned to replace it every \(t.rotate_every_days ?? 0) days." : "It stopped working on \(day)." }
        return t.endIsReminder ? "Replace it by \(day), as you planned." : "Runs out on \(day)."
    }
}

// MARK: - Other things the list can select

struct FolderPage: View {
    let folder: String
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @State private var looking = false

    var body: some View {
        let keys = store.knownFolders.first { $0.folder == folder }?.keys ?? []
        let gone = !keys.isEmpty && !keys.contains { !$0.place.isGone }
        Scroll {
            VStack(alignment: .leading, spacing: 18) {
                ProjectTop(folder: Folder.short(folder))
                if !gone { envFiles; projectFile }
            }
            .page()
        }
    }

    /// What the folder asks for, if it says so in a file of its own.
    @ViewBuilder private var projectFile: some View {
        let path = Folder.full(folder) + "/.ocluso.toml"
        if !Folder.isPrivate(folder), FileManager.default.fileExists(atPath: path) {
            VStack(alignment: .leading, spacing: 8) {
                Heading(text: ".ocluso.toml", detail: "names only")
                FileCard(path: path)
                if let p = store.projects.first(where: { $0.kind == "folder" && $0.path == Folder.short(folder) }), p.waits {
                    Text(p.state == "changed" ? "This file changed since you approved it. Look at it, then approve it again:" : "Commands here get these keys once you approve the file. Look at it, then run:").font(.ui(size: 13)).foregroundStyle(Theme.soft).fixedSize(horizontal: false, vertical: true)
                    CommandSnippet(command: "cd \(Folder.quoted(folder)) && ocluso")
                }
            }
        }
    }

    @ViewBuilder private var envFiles: some View {
        if let files = store.envFiles[folder] {
            ForEach(files) { f in
                let name = (f.file as NSString).lastPathComponent
                let plain = f.plain ?? [], refs = f.refs ?? []
                VStack(alignment: .leading, spacing: 8) {
                    Heading(text: name, detail: plain.isEmpty ? (refs.isEmpty ? "no keys" : "no plain keys") : "\(Fmt.count(plain.count, "plain key"))")
                    FileCard(path: Folder.full(f.file), looked: true).id(f.file)
                    // The file says the rest itself; here only what it can't: why a key stays, and what is missing.
                    ForEach(plain.filter { $0.reason?.isEmpty == false }, id: \.self) { p in
                        Text("\(p.var) stays: \(p.reason ?? "")").font(.ui(size: 11.5)).foregroundStyle(Theme.soft).fixedSize(horizontal: false, vertical: true)
                    }
                    ForEach(refs.filter { $0.stored == false }, id: \.self) { r in
                        Text("\(r.token ?? r.var) is not in Ocluso yet").font(.ui(size: 11.5)).foregroundStyle(Theme.warn)
                    }
                    if plain.contains(where: { ($0.reason ?? "").isEmpty }) {
                        if store.canConvert {
                            Button("Convert \(name)") { store.sheet = .convert(URL(fileURLWithPath: Folder.full(f.file))) }.buttonStyle(MainButton())
                        } else {
                            Text("Move \(plain.count == 1 ? "it" : "them") into Ocluso from a terminal:").font(.ui(size: 13)).foregroundStyle(Theme.soft)
                            CommandSnippet(command: "ocluso convert \(Folder.quoted(f.file))")
                        }
                    }
                    if let p = f.problem, !p.isEmpty { Text(KeyWords.sentence(p)).font(.ui(size: 11.5)).foregroundStyle(Theme.warn).fixedSize(horizontal: false, vertical: true) }
                    if f.in_git == true, !plain.isEmpty { Text("Git has this file, so its history keeps the old keys. Replace them after moving.").font(.ui(size: 11.5)).foregroundStyle(Theme.warn).fixedSize(horizontal: false, vertical: true) }
                    if !refs.isEmpty, ["untrusted", "changed", "replaced"].contains(f.trust ?? "") {
                        Text(f.trust == "untrusted" ? "Commands here get these keys once you approve the folder:" : "This file changed since you approved it. Look at it, then approve it again:").font(.ui(size: 13)).foregroundStyle(Theme.soft).fixedSize(horizontal: false, vertical: true)
                        CommandSnippet(command: "ocluso trust \(Folder.quoted(folder))")
                    }
                }
            }
        } else if Folder.isPrivate(folder), store.places != nil {
            HStack(spacing: 10) {
                Text(looking ? "Looking…" : "Ocluso hasn't looked for .env files here, because macOS may ask you first.").font(.ui(size: 13)).foregroundStyle(Theme.soft).fixedSize(horizontal: false, vertical: true)
                Button("Look") {
                    looking = true
                    Task {
                        if await !store.lookForEnvFiles(in: folder) { store.failed("This version of the ocluso command can't read .env files yet. Update it and try again.") }
                        looking = false
                    }
                }
                .buttonStyle(PillButton()).disabled(looking)
            }
        }
    }
}

struct PageHeader<Mark: View, Action: View>: View {
    let title: String
    let text: String
    @ViewBuilder var mark: Mark
    @ViewBuilder var action: Action
    var body: some View {
        HStack(spacing: 14) {
            mark
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.ui(size: 17, weight: .semibold)).foregroundStyle(Theme.ink).lineLimit(2).minimumScaleFactor(0.7).truncationMode(.middle).accessibilityAddTraits(.isHeader).help(title)
                if !text.isEmpty { Text(text).font(.ui(size: 13)).foregroundStyle(Theme.soft).lineLimit(2) }
            }
            Spacer(minLength: 8)
            action
        }
        .frame(minHeight: S(46))
    }
}

/// Which AI agents may use this key. Click one to let it in or keep it out.
struct AgentAccess: View {
    let token: Token
    @EnvironmentObject var store: TokenStore
    @State private var working = false

    /// The agents on this Mac, and any others the key names.
    private var agents: [String] {
        let here = store.tools.filter { $0.id != "shell" && $0.status != "not_installed" }.map { Agents.actor(tool: $0.id) }
        return here + (token.agents ?? []).filter { !here.contains($0) }
    }
    private func allowed(_ a: String) -> Bool { token.agents.map { $0.contains(a) } ?? true }

    var body: some View {
        let all = agents
        VStack(alignment: .leading, spacing: 7) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text("AI agents").font(.ui(size: 11.5)).foregroundStyle(Theme.faint).accessibilityAddTraits(.isHeader)
                Spacer(minLength: 8)
                Menu {
                    Button("Every Agent Can Use It") { Task { await set(["--agents"]) } }.disabled(token.agents == nil)
                    Button("No Agent Can Use It") { Task { await set(["--no-agents"]) } }.disabled(token.agents?.isEmpty == true)
                } label: { Text("All or none").font(.ui(size: 11.5, weight: .medium)).foregroundStyle(Theme.accent) }
                    .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
            }
            Text(summary).font(.ui(size: 13)).foregroundStyle(token.agents == nil ? Theme.ink : Theme.warn).fixedSize(horizontal: false, vertical: true)
                .help("An agent can use the key in a command, but is never shown it")
            if !all.isEmpty {
                FlowLayout(spacing: 6) {
                    ForEach(all, id: \.self) { a in
                        let on = allowed(a)
                        Button { Task { await toggle(a) } } label: {
                            HStack(spacing: 5) {
                                ActorMark(actor: a, size: 16).saturation(on ? 1 : 0)
                                Text(Agents.label(a)).font(.ui(size: 11.5, weight: .medium)).foregroundStyle(Theme.ink).strikethrough(!on, color: Theme.soft).lineLimit(1)
                            }
                            .padding(.leading, 4).padding(.trailing, 8).frame(minHeight: S(26))
                            .background(Theme.raised, in: Theme.shape).overlay(Theme.shape.strokeBorder(on ? Theme.line : Theme.warn.opacity(0.5)))
                            .opacity(on ? 1 : 0.7).contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .help(on ? "\(Agents.label(a)) can use it. Click to keep it out" : "\(Agents.label(a)) can't use it. Click to let it in")
                        .accessibilityLabel(Agents.label(a)).accessibilityValue(on ? "can use it" : "can't use it").accessibilityAddTraits(.isToggle)
                    }
                }
            }
            lockedOnly
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .disabled(working || store.loadState == .cliMissing)
    }

    /// Only for locked agents (lock down): an agent that isn't locked and tested doesn't get it.
    private var lockedOnly: some View {
        HStack(alignment: .center, spacing: 10) {
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text("Only for locked agents").font(.ui(size: 13)).foregroundStyle(Theme.ink)
                    InfoDot("An agent gets it only while it is locked down and tested. It stops the moment the agent\u{2019}s sandbox settings loosen.")
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            Toggle("Only for locked agents", isOn: Binding(get: { token.locked_only == true }, set: { on in Task { await setLocked(on) } }))
                .labelsHidden().toggleStyle(.switch).tint(Palette.green).controlSize(.small)
        }
        .padding(.top, 4)
    }

    private func setLocked(_ on: Bool) async {
        // Letting unlocked agents have it again takes the same proof as other ways of loosening a key.
        if !on, !(await TokenStore.authenticate("let agents that aren\u{2019}t locked down use \(token.name)")) { return }
        await set([on ? "--locked-agents" : "--no-locked-agents"])
    }

    private var summary: String {
        guard let some = token.agents else { return "Every agent can use it" }
        return some.isEmpty ? "No agent can use it" : "Only \(some.map(Agents.label).formatted(.list(type: .and)))"
    }

    private func toggle(_ a: String) async {
        var now = Set(agents.filter(allowed))
        if now.remove(a) == nil { now.insert(a) }
        let here = Set(agents)
        // "Every agent" also covers ones installed later; a list doesn't.
        await set(now.isEmpty ? ["--no-agents"] : (now == here ? ["--agents"] : ["--agents=" + agents.filter(now.contains).joined(separator: ",")]))
    }

    private func set(_ option: [String]) async {
        working = true
        defer { working = false }
        let r = await store.perform(["edit", token.name] + option)
        if !r.ok { store.failed(r.message) }
    }
}

/// How Ocluso knows a folder uses the key: a file or a choice says so (declared), the log has it (seen),
/// or it has been quiet for 90 days.
struct PlaceMarks: View {
    let place: WhereResponse.Place
    var body: some View {
        HStack(spacing: 4) {
            if place.stale == true { Badge(text: "quiet", tint: nil, help: "Seen using it, but not in the last 90 days") }
            else {
                ForEach(place.evidence ?? [], id: \.self) { e in
                    Badge(text: e, tint: Theme.good, help: e == "declared" ? "A file or a choice says this folder needs it" : "Ocluso handed it out here")
                }
            }
        }
    }
}

/// A small word in a box.
struct Badge: View {
    let text: String
    let tint: Color?
    var help = ""
    var body: some View {
        Text(text).font(.ui(size: 10, weight: .medium)).foregroundStyle(tint ?? Theme.faint).lineLimit(1).fixedSize()
            .padding(.horizontal, 5).frame(minHeight: S(16))
            .overlay(RoundedRectangle(cornerRadius: 4, style: .continuous).strokeBorder(tint?.opacity(0.45) ?? Theme.edge, style: StrokeStyle(lineWidth: 1, dash: tint == nil ? [2, 2] : [])))
            .help(help)
    }
}

/// What replacing this key touches, before anything changes: folders to restart, copies to update,
/// and the steps for its provider, with what Ocluso can do there.
struct ReplaceImpact: View {
    let impact: ImpactResponse
    let provider: ProviderInfo?
    let wide: Bool
    @ObservedObject private var nav = Nav.shared
    @AppStorage("replaceOpen") private var open = false // folded to one line until asked; remembered

    var body: some View {
        let restart = impact.places.filter { !$0.isUnknown && !$0.isGone && $0.stale != true }
        let quiet = impact.places.filter { !$0.isUnknown && !$0.isGone && $0.stale == true }
        let layout = wide ? AnyLayout(HStackLayout(alignment: .top, spacing: 22)) : AnyLayout(VStackLayout(alignment: .leading, spacing: 16))
        VStack(alignment: .leading, spacing: 12) {
            let noCopies = impact.copies.isEmpty && (impact.idle_commands ?? []).isEmpty
            let steps = impact.steps.filter { !$0.hasPrefix("Restart anything") }.count
            Button { open.toggle() } label: {
                HStack(alignment: .firstTextBaseline, spacing: 10) {
                    Eyebrow(text: "If you replace it")
                    if !open {
                        Text([restart.isEmpty ? "nothing to restart" : "restart \(restart.count == 1 ? Folder.name(restart[0].folder) : Fmt.count(restart.count, "folder"))",
                              noCopies ? "no copies" : Fmt.count(impact.copies.count, "copy").replacingOccurrences(of: "copys", with: "copies"),
                              steps > 0 ? Fmt.count(steps, "step") : ""].filter { !$0.isEmpty }.joined(separator: " · "))
                            .font(.ui(size: 13)).foregroundStyle(Theme.soft).lineLimit(1)
                    }
                    Spacer(minLength: 8)
                    if open { Text("Other uses are possible").font(.ui(size: 11.5)).foregroundStyle(Theme.faint).help(impact.coverage) }
                    Image(systemName: "chevron.right").font(.ui(size: 10, weight: .bold)).foregroundStyle(Theme.soft).rotationEffect(.degrees(open ? 90 : 0))
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain).help(open ? "Fold" : "What replacing it touches, and the steps")
            .accessibilityValue(open ? "open" : "folded")
            if open {
            Text(restartLine(restart.count, quiet.count) + (noCopies ? " No copies elsewhere to update." : "")).font(.ui(size: 13)).foregroundStyle(Theme.ink).fixedSize(horizontal: false, vertical: true)
            layout {
                if !noCopies { column("Update copies", impact.copies.count) {
                    if impact.copies.isEmpty { empty("No copies elsewhere") }
                    ForEach(impact.copies, id: \.self) { c in
                        HStack(alignment: .firstTextBaseline, spacing: 6) {
                            Text(c.place).font(.ui(size: 13)).foregroundStyle(Theme.ink).lineLimit(1).truncationMode(.middle)
                            Spacer(minLength: 4)
                            Badge(text: c.by_hand ? "only you" : "Ocluso can", tint: c.by_hand ? Theme.warn : Theme.good,
                                  help: c.by_hand ? "Ocluso can't send the new value there; you paste it" : "Replacing sends the new value there")
                        }
                    }
                    if let idle = impact.idle_commands, !idle.isEmpty {
                        Text("Gets it, never used it: " + idle.joined(separator: ", ")).font(.ui(size: 11.5)).foregroundStyle(Theme.soft).fixedSize(horizontal: false, vertical: true)
                            .help("Ocluso gives it to these commands, but none of them used it. You could take them off.")
                    }
                } }
                column(provider.map { "Steps for a \($0.label) key" } ?? "Steps", nil) {
                    // The restart step is the line above, already.
                    ForEach(Array(impact.steps.filter { !$0.hasPrefix("Restart anything") }.enumerated()), id: \.offset) { i, s in
                        HStack(alignment: .firstTextBaseline, spacing: 6) {
                            Text("\(i + 1)").font(.ui(size: 11.5, weight: .semibold)).foregroundStyle(Theme.faint).frame(width: S(14), alignment: .trailing)
                            Text(s).font(.ui(size: 13)).foregroundStyle(Theme.ink).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    if let p = provider, p.check != nil { abilities(p) }
                }
            }
            }
        }
        .padding(16).card()
    }

    /// The folders are listed under Where it was used; here only what that means for a replacement.
    private func restartLine(_ n: Int, _ quiet: Int) -> String {
        if n == 0 && quiet == 0 { return "No folder is known to use it, so nothing needs a restart that Ocluso knows of." }
        var s = n == 0 ? "None of the folders above used it lately." : (n == 1 ? "Restart what runs in the folder above." : "Restart what runs in the \(n) folders above.")
        if quiet > 0 { s += quiet == 1 ? " The quiet one can wait until it's used again." : " The \(quiet) quiet ones can wait until they're used again." }
        return s
    }

    private func column(_ title: String, _ n: Int?, @ViewBuilder _ rows: () -> some View) -> some View {
        VStack(alignment: .leading, spacing: 7) {
            Text(n.map { "\(title) · \($0)" } ?? title).font(.ui(size: 11.5, weight: .medium)).foregroundStyle(Theme.faint)
            rows()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
    private func empty(_ t: String) -> some View { Text(t).font(.ui(size: 13)).foregroundStyle(Theme.soft) }

    /// "Ocluso can check it · see who it is · replace it · cancel: on their page"
    private func abilities(_ p: ProviderInfo) -> some View {
        let all: [(String, String, Bool?)] = [("check", "check it", p.check), ("identity", "see who it is", p.identity), ("expiry", "see its end date", p.expiry), ("rotate", "replace it by itself", p.rotate), ("cancel", "cancel the old one", p.cancel)]
        return VStack(alignment: .leading, spacing: 5) {
            Text("What Ocluso can do with \(p.label)").font(.ui(size: 11.5)).foregroundStyle(Theme.faint).padding(.top, 4)
            FlowLayout(spacing: 4) {
                ForEach(all, id: \.0) { k, words, on in
                    let note = p.notes?[k]
                    Badge(text: (on == true ? "✓ " : "✗ ") + words, tint: on == true ? (note == nil ? Theme.good : Theme.warn) : nil,
                          help: note ?? (on == true ? "Ocluso can \(words)" : "Ocluso can't \(words) for \(p.label); you do it on their page"))
                }
            }
        }
    }
}

/// The hosts its commands connected to while they had the key, for a key with --record-hosts.
struct ConnectedTo: View {
    let token: Token
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var alerts = AlertWatch.shared
    @State private var all = false

    var body: some View {
        let e = store.places?.tokens.first { $0.name == token.name }
        let hosts = e?.sent_to ?? []
        if token.record_hosts == true || !hosts.isEmpty {
            VStack(alignment: .leading, spacing: 0) {
                Heading(text: "Connected to", detail: hosts.count > 1 ? Fmt.count(hosts.count, "host") : "").padding(.bottom, 4)
                    .help("The hosts commands connected to while they had this key. Ocluso only sees the name; nothing is decrypted")
                if hosts.isEmpty {
                    Text("Nothing yet.").font(.ui(size: 13)).foregroundStyle(Theme.soft).padding(.top, 2)
                }
                ForEach(Array((all ? hosts : Array(hosts.prefix(5))).enumerated()), id: \.element.id) { i, h in
                    if i > 0 { Hairline() }
                    HostRow(host: h, alert: alerts.items.first { $0.kind == "host" && $0.host == h.host && $0.tokens?.contains(token.name) == true })
                }
                if hosts.count > 5, !all { Button("\(hosts.count - 5) more") { all = true }.buttonStyle(LinkButton()).padding(.top, 6) }
                if token.record_hosts != true, !hosts.isEmpty {
                    Text("Not noted any more.").font(.ui(size: 11.5)).foregroundStyle(Theme.soft).padding(.top, 6)
                }
            }
        }
    }
}

/// One host: its name, who connected there with what, how often, and when last.
struct HostRow: View {
    let host: WhereResponse.Host
    var alert: AlertsResponse.Item? // still open: the first connection there was lately
    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: "arrow.up.forward").font(.ui(size: 11, weight: .semibold)).foregroundStyle(Theme.soft).frame(width: 16).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 1) {
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Text(Outside.name(host.host, max: 80)).font(.ui(size: 13, weight: .medium, design: .monospaced)).foregroundStyle(Theme.ink).lineLimit(1).truncationMode(.middle).textSelection(.enabled)
                    if let a = alert {
                        Button { AlertWatch.shared.review(a.id) } label: { Badge(text: "new", tint: Theme.warn, help: "No command with this key connected here before \(Fmt.ago(host.first)). Click to say whether that was you") }.buttonStyle(.plain)
                    }
                }
                Text(detail).font(.ui(size: 11.5)).foregroundStyle(Theme.soft).lineLimit(1).truncationMode(.tail)
            }
            Spacer(minLength: 6)
            Text(Fmt.ago(host.last)).font(.ui(size: 11.5)).foregroundStyle(Theme.soft).fixedSize()
                .help("First \(host.first.formatted(date: .abbreviated, time: .shortened)), last \(host.last.formatted(date: .abbreviated, time: .shortened))")
        }
        .font(.ui(size: 13)).padding(.vertical, 7).frame(minHeight: S(30))
    }

    /// "Claude Code, You · curl, node · 12 times"
    private var detail: String {
        let who = (host.actors ?? []).map { $0 == "human" ? "You" : Agents.label($0) }.formatted(.list(type: .and))
        let what = (host.commands ?? []).prefix(3).joined(separator: ", ")
        return [who, what, host.uses == 1 ? "once" : "\(host.uses.formatted(.number)) times"].filter { !$0.isEmpty }.joined(separator: " · ")
    }
}

/// Whether commands that get the key go through Ocluso's recorder, which notes the hosts they connect to.
struct RecordHosts: View {
    let token: Token
    @EnvironmentObject var store: TokenStore
    @State private var working = false

    var body: some View {
        HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 2) {
                Text("Note which hosts it reaches").font(.ui(size: 13)).foregroundStyle(Theme.ink)
                Text(token.record_hosts == true ? "You get an alert for a new one" : "Off").font(.ui(size: 11.5)).foregroundStyle(Theme.soft)
            }
            Spacer(minLength: 8)
            Toggle("Note which hosts it reaches", isOn: Binding(get: { token.record_hosts == true }, set: { on in Task { await set(on) } }))
                .labelsHidden().toggleStyle(.switch).controlSize(.small)
        }
        .help("Commands that get this key go through a small proxy on this Mac that notes each host they connect to. Nothing is decrypted, and a proxy you set yourself is left alone")
        .disabled(working || store.loadState == .cliMissing)
    }

    private func set(_ on: Bool) async {
        working = true
        defer { working = false }
        let r = await store.perform(["edit", token.name, on ? "--record-hosts" : "--no-record-hosts"])
        if !r.ok { store.failed(r.message) }
    }
}
