import SwiftUI

/// Everything about one key, on one page: where it was used on the left, what it is and its settings on the right.
struct KeyPage: View {
    let token: Token
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @State private var earlier: [ActivityTask] = []
    @State private var allFolders = false
    @State private var impact: ImpactResponse?

    var body: some View {
        let t = token
        GeometryReader { g in
            let wide = min(g.size.width, S(1120)) - 56 > S(660)
            Scroll {
                VStack(alignment: .leading, spacing: 18) {
                    header(t)
                    unfinished(t)
                    SSHUnfinished(token: t)
                    if t.isElsewhere, t.needsAttention {
                        Text("Change this key in \(t.storeLabel). Then press “I've changed it”, and Ocluso checks the new one.").font(.ui(size: 13)).foregroundStyle(Theme.ink).fixedSize(horizontal: false, vertical: true)
                    }
                    KeyTiles(token: t, width: min(g.size.width, S(1120)) - 56, blockedToday: today(t).flatMap { KeyLine.lines($0) }.filter(\.blocked).count)
                    let columns = wide ? AnyLayout(HStackLayout(alignment: .top, spacing: 28)) : AnyLayout(VStackLayout(alignment: .leading, spacing: 22))
                    // Wide, what replacing it touches goes under the uses, beside the tall panel, so no gap opens between them.
                    columns {
                        VStack(alignment: .leading, spacing: 22) {
                            used(t)
                            if wide { replace(t) }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        KeyPanel(token: t).frame(width: wide ? S(300) : nil).frame(maxWidth: wide ? nil : .infinity)
                    }
                    if !wide { replace(t) }
                }
                .page()
            }
        }
        .task(id: "\(t.name) \(t.version ?? 0) \(store.activityRevision)") {
            let r = await CLI.run(["impact", t.name, "--json"], timeout: 20)
            if !Task.isCancelled { impact = r.json(ImpactResponse.self) }
        }
        .task(id: store.activityRevision) {
            guard today(t).isEmpty else { return }
            if let log = await store.log([t.name, "-n", "30"]), !Task.isCancelled { earlier = Array(ActivityTask.group(log, roots: store.roots).prefix(8)) }
        }
    }

    private func header(_ t: Token) -> some View {
        let s = KeyWords.status(t)
        let main = nav.mainAction(t)
        return HStack(alignment: .center, spacing: 14) {
            KeyMark(token: t, size: 44)
            VStack(alignment: .leading, spacing: 2) {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Text(t.name).font(.ui(size: 20, weight: .semibold)).foregroundStyle(Theme.ink).lineLimit(2).minimumScaleFactor(0.7).truncationMode(.middle)
                        .textSelection(.enabled).help(t.name).accessibilityAddTraits(.isHeader)
                    if let v = t.version ?? impact?.version, v > 0 {
                        Text("version \(v)").font(.ui(size: 12)).foregroundStyle(Theme.soft).fixedSize()
                            .help(v == 1 ? "The first value of this key" : "Replaced \(v - 1 == 1 ? "once" : "\(v - 1) times") since it was added")
                    }
                }
                ViewThatFits(in: .horizontal) { // in a small window, when it was checked goes first
                    status(s.word, s.rest, s.color).lineLimit(1)
                    status(s.word, s.rest.components(separatedBy: ", checked")[0], s.color).lineLimit(2)
                }
                .font(.ui(size: 13)).help(s.word + s.rest)
            }
            Spacer(minLength: 8)
            Button(main.title) { main.run() }.buttonStyle(MainButton(strong: t.needsAttention || main.title != "Replace")).disabled(!main.enabled || store.loadState == .cliMissing)
            Menu { MenuItems(entries: nav.actions(t)) } label: { Image(systemName: "ellipsis").font(.ui(size: 14, weight: .bold)).foregroundStyle(Theme.ink) }
                .menuStyle(.borderlessButton).menuIndicator(.hidden).frame(width: 26, height: 30).help("More actions (⇧⌘A)").accessibilityLabel("More actions")
        }
    }

    private func status(_ word: String, _ rest: String, _ color: Color) -> Text {
        Text(word).foregroundStyle(color).fontWeight(.semibold) + Text(rest).foregroundStyle(Theme.soft)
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
                    Text(stage == .stored ? (unsure ? "Keep the old one until a check says the new one works." : "Until then the old key may still work.") : "Nothing has changed yet. The current key is still the one in use.").font(.ui(size: 12)).foregroundStyle(Theme.soft)
                }
                .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 4)
                Button(stage == .stored ? "It's revoked" : "Never mind") { store.finishReplacing(t.name) }.buttonStyle(PillButton())
            }
            .padding(12)
            .background(Theme.warn.opacity(0.09), in: Theme.shape)
        }
    }

    // MARK: Where it was used

    /// The last 24 hours, including blocked commands that named this key.
    @ViewBuilder private func replace(_ t: Token) -> some View {
        if let i = impact, t.canReplace || t.key_file != nil, !i.places.isEmpty || !i.copies.isEmpty || !i.steps.isEmpty {
            ReplaceImpact(impact: i, provider: store.providers.first { $0.name == t.provider }, wide: false)
        }
    }

    private func today(_ t: Token) -> [ActivityTask] {
        let names = Set([t.name] + (t.env ?? []) + (t.command_env ?? [:]).values.flatMap { $0 })
        return ActivityTask.group(store.activity.filter { e in
            e.tokens?.contains(t.name) == true || (e.event == "denied" && names.contains { (e.command ?? "").contains($0) })
        }, roots: store.roots)
    }

    /// One list of folders, each once, with who used the key there; blocked attempts above it, changes below.
    @ViewBuilder private func used(_ t: Token) -> some View {
        let now = today(t)
        let tasks = now.isEmpty ? earlier : now
        let places = store.folders(of: t.name)
        let blocked = now.flatMap { KeyLine.lines($0) }.filter(\.blocked)
        let uses = tasks.filter(\.isUse).flatMap { KeyLine.lines($0) }.filter { !$0.blocked }
        let shown = 5
        VStack(alignment: .leading, spacing: 20) {
            if !blocked.isEmpty {
                VStack(alignment: .leading, spacing: 0) {
                    Heading(text: "Blocked today", detail: blocked.count > 3 ? "\(blocked.count)" : "").padding(.bottom, 4)
                    ForEach(blocked.prefix(3)) { l in line(l, open: true) }
                }
            }
            VStack(alignment: .leading, spacing: 0) {
                Heading(text: "Where it was used").padding(.bottom, 4)
                if !places.isEmpty {
                    ForEach(Array((allFolders ? places : Array(places.prefix(shown))).enumerated()), id: \.element.id) { i, p in
                        if i > 0 { Hairline() }
                        FolderRow(place: p)
                    }
                    if places.count > shown, !allFolders { Button("\(places.count - shown) more") { allFolders = true }.buttonStyle(LinkButton()).padding(.top, 6) }
                } else if !uses.isEmpty { // the folders aren't known yet
                    ForEach(uses.prefix(shown)) { l in line(l, open: !now.isEmpty) }
                } else {
                    Text(blocked.isEmpty ? "Not used yet. Every use through Ocluso and every blocked attempt shows up here." : "Not used yet.").font(.ui(size: 13)).foregroundStyle(Theme.soft).fixedSize(horizontal: false, vertical: true).padding(.top, 2)
                }
            }
            ConnectedTo(token: t)
            changes(t, tasks, today: !now.isEmpty)
        }
    }

    private func line(_ l: KeyLine, open: Bool) -> some View {
        Button { nav.open(.task(l.task)) } label: {
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                Text(l.text).foregroundStyle(l.blocked ? Theme.warn : Theme.ink).lineLimit(2).truncationMode(.middle).fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 8)
                Text(Fmt.ago(l.time)).font(.ui(size: 12)).foregroundStyle(Theme.soft).fixedSize()
            }
            .font(.ui(size: 13)).padding(.vertical, 5).contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(!open)
    }

    /// "You replaced it 2 hr ago · checked 3 times today, all fine", then a way to everything.
    @ViewBuilder private func changes(_ t: Token, _ tasks: [ActivityTask], today: Bool) -> some View {
        let other = tasks.filter { !$0.isUse }
        let checks = other.filter { $0.entries[0].event == "check" }.flatMap(\.entries)
        let failed = checks.filter { !($0.result ?? "").hasPrefix("valid") }.count
        let change = other.first { $0.entries[0].event != "check" }
        let when = today ? " today" : ""
        let parts = [
            change.map { $0.title.replacingOccurrences(of: t.name, with: "it") + " " + Fmt.ago($0.last) },
            checks.isEmpty ? nil : (failed > 0 ? "\(failed) of \(Fmt.count(checks.count, "check"))\(when) didn't pass"
                : (checks.count == 1 ? "checked once\(when), fine" : "checked \(checks.count) times\(when), all fine")),
        ].compactMap { $0 }
        if !tasks.isEmpty {
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                if !parts.isEmpty { Text(KeyWords.sentence(parts.joined(separator: " · "))).font(.ui(size: 12.5)).foregroundStyle(failed > 0 ? Theme.warn : Theme.soft).fixedSize(horizontal: false, vertical: true) }
                Spacer(minLength: 8)
                Button("All activity") { nav.go(.activity); nav.query = t.name }.buttonStyle(LinkButton())
            }
        }
    }
}

/// The side of a key's page: how long it lasts, how to use it, what it is, and its settings.
struct KeyPanel: View {
    let token: Token
    @EnvironmentObject var store: TokenStore

    var body: some View {
        let t = token
        VStack(alignment: .leading, spacing: 0) {
            LifeSummary(token: t).padding(14)
            section(t.commands?.isEmpty == false ? "Given to" : "To use it") { use(t) }
            if !simpleName(t), t.key_file?.isSSH != true {
                section("Arrives as") {
                    if let p = t.aws_profile { Text("temporary sign-in for \(p)") } else { ChipRow(items: t.envLabels.map { $0.replacingOccurrences(of: " (", with: " for ").replacingOccurrences(of: ")", with: "") }) }
                }
            }
            section("Kept in") {
                Text(t.hasValue ? t.storeLabel : "Nowhere. Each use signs in through your AWS profile").fixedSize(horizontal: false, vertical: true)
                if let f = t.from, !f.isEmpty { Text(Outside.text(f, max: 200)).font(.ui(size: 12, design: .monospaced)).foregroundStyle(Theme.soft).textSelection(.enabled).lineLimit(2) }
            }
            if let k = t.key_file { section("Key file") { keyFile(t, k) } }
            if let c = t.copies, !c.isEmpty { section("Copies") { copies(t, c) } }
            if let s = t.last_check?.scopes, !s.isEmpty { section("Allowed to") { ChipRow(items: s) } }
            if let n = t.note, !n.isEmpty { section("Note") { Text(n).textSelection(.enabled).fixedSize(horizontal: false, vertical: true) } }
            if t.hasValue, !t.isElsewhere { Hairline(); KeyUse(token: t).padding(14) }
            if t.hasValue { Hairline(); AgentAccess(token: t).padding(14) }
            if t.hasValue, t.aws_profile == nil { Hairline(); RecordHosts(token: t).padding(14) }
        }
        .font(.ui(size: 13)).foregroundStyle(Theme.ink)
        .frame(maxWidth: .infinity, alignment: .leading)
        .card()
    }

    private func section(_ label: String, @ViewBuilder content: () -> some View) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            Hairline()
            VStack(alignment: .leading, spacing: 5) {
                Text(label).font(.ui(size: 12)).foregroundStyle(Theme.faint).accessibilityAddTraits(.isHeader)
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
            if let shell = store.setupStatus["shell"], shell != "set up" {
                HStack(spacing: 8) {
                    Text("Your terminal isn't connected yet").font(.ui(size: 12)).foregroundStyle(Theme.warn)
                    Button("Connect") { store.sheet = .agents }.buttonStyle(PillButton())
                }
            }
        } else if t.key_file?.isSSH == true {
            Text("ssh and git, by themselves")
        } else {
            CommandSnippet(command: "ocluso run -t \(t.name) -- COMMAND" + (t.key_file == nil ? "" : " {}"))
            if t.key_file != nil { Text("{} becomes the path of a temporary copy, which goes when the command ends.").font(.ui(size: 12)).foregroundStyle(Theme.soft).fixedSize(horizontal: false, vertical: true) }
        }
    }

    @ViewBuilder private func keyFile(_ t: Token, _ k: KeyFileInfo) -> some View {
        Text(k.isSSH ? "Never on disk. Ocluso signs for ssh" : "On disk only while a command runs").fixedSize(horizontal: false, vertical: true)
        if let p = k.print, !p.isEmpty { Text(p).font(.ui(size: 12, design: .monospaced)).foregroundStyle(Theme.soft).textSelection(.enabled).lineLimit(2).truncationMode(.middle) }
        if (k.from as NSString?)?.lastPathComponent == "ocluso-\(t.name)" { Text("Made in Ocluso").foregroundStyle(Theme.soft) }
        else if let f = k.from, !f.isEmpty { Text("From " + Folder.short(f)).font(.ui(size: 12)).foregroundStyle(Theme.soft).textSelection(.enabled).lineLimit(2).truncationMode(.middle) }
        if let b = k.backup, !b.isEmpty { Text("Spare copy in " + Folder.short(b)).font(.ui(size: 12)).foregroundStyle(Theme.soft).textSelection(.enabled).lineLimit(2).truncationMode(.middle) }
    }

    @ViewBuilder private func copies(_ t: Token, _ c: [Token.Copy]) -> some View {
        ForEach(c, id: \.self) { x in
            HStack(spacing: 6) {
                Text(x.label).textSelection(.enabled).lineLimit(1).truncationMode(.middle)
                if t.oldCopies.contains(x) { Text("old key").foregroundStyle(Theme.warn) }
            }
        }
        if !t.oldCopies.isEmpty {
            Text("Bring them up to date in a terminal:").font(.ui(size: 12)).foregroundStyle(Theme.soft)
            CommandSnippet(command: "ocluso send \(t.name)")
        }
    }
}

/// "Claude Code ran 3 commands in ~/api" or "Claude Code was blocked: …"
struct KeyLine: Identifiable {
    let id: String
    let task: String
    let text: AttributedString
    let time: Date
    var blocked = false

    static func lines(_ t: ActivityTask) -> [KeyLine] {
        guard t.isUse else { return [KeyLine(id: t.id, task: t.id, text: AttributedString(t.title + (t.summary.isEmpty ? "" : ": \(t.summary)")), time: t.last)] }
        var out: [KeyLine] = []
        let place = t.place.map { " in \($0)" } ?? ""
        if let b = t.blocked.first {
            let what = t.blocked.count == 1 ? "was blocked" : "was blocked \(t.blocked.count) times"
            out.append(KeyLine(id: t.id + "-blocked", task: t.id, text: AttributedString("\(t.who) \(t.isAgent ? what : what.replacingOccurrences(of: "was", with: "were"))\(place): \(b.reason)"), time: b.time, blocked: true))
        }
        if let u = t.used.first {
            var s = AttributedString("\(t.who) ran ")
            if t.used.count == 1, let c = u.command, !c.isEmpty {
                var code = AttributedString(c)
                code.font = .ui(size: 12, design: .monospaced)
                s += code
            } else {
                s += AttributedString(Fmt.count(t.used.count, "command"))
            }
            out.append(KeyLine(id: t.id, task: t.id, text: s + AttributedString(place), time: u.time))
        }
        return out.sorted { $0.time > $1.time }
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
                    if !d.isEmpty { Text(d).font(.ui(size: 12)).foregroundStyle(Theme.soft).lineLimit(1).truncationMode(.tail) }
                }
                Spacer(minLength: 6)
                Text(place.last.map { Fmt.ago($0) } ?? "not used yet").font(.ui(size: 12)).foregroundStyle(Theme.soft).fixedSize()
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
                Text(headline(t)).font(.ui(size: 15, weight: .semibold)).foregroundStyle(bad || t.needsAttention ? tint : Theme.ink)
                Text(detail(t)).font(.ui(size: 12)).foregroundStyle(Theme.soft).fixedSize(horizontal: false, vertical: true)
            }
            if t.ends != nil || t.isInvalid {
                VStack(spacing: 5) {
                    LifeBar(spent: t.isInvalid ? 1 : t.lifeSpent, tint: tint, height: 4)
                    HStack {
                        Text(start(t))
                        Spacer()
                        Text(t.isInvalid ? "now" : (t.ends.map(Fmt.short) ?? ""))
                    }
                    .font(.ui(size: 11)).monospacedDigit().foregroundStyle(Theme.faint)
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
                PageHeader(title: Folder.name(folder), text: Folder.short(folder) + (gone ? " · this folder is gone" : " · " + Fmt.count(keys.count, "key") + " used here")) { SymbolMark(symbol: gone ? "questionmark.folder" : "folder", size: 46) } action: {
                    if !gone { Button("Show in Finder") { Nav.reveal(folder) }.buttonStyle(MainButton(strong: false)) }
                }
                VStack(alignment: .leading, spacing: 2) {
                    ForEach(keys, id: \.name) { k in
                        Button { nav.open(.key(k.name)) } label: {
                            HStack(spacing: 10) {
                                ProviderMark(provider: store.tokens.first { $0.name == k.name }?.provider, name: k.name, size: 24)
                                Text(k.name).fontWeight(.medium).foregroundStyle(Theme.ink).lineLimit(1).truncationMode(.middle)
                                Text(FolderRow.how(k.place)).foregroundStyle(Theme.soft).lineLimit(1)
                                Spacer(minLength: 6)
                                Text([k.place.uses.flatMap { $0 > 0 ? Fmt.count($0, "time") : nil }, k.place.last.map { Fmt.ago($0) }].compactMap { $0 }.joined(separator: ", ")).foregroundStyle(Theme.soft).fixedSize()
                            }
                            .font(.ui(size: 13)).frame(minHeight: S(32)).contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                }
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
                        Text("\(p.var) stays: \(p.reason ?? "")").font(.ui(size: 12)).foregroundStyle(Theme.soft).fixedSize(horizontal: false, vertical: true)
                    }
                    ForEach(refs.filter { $0.stored == false }, id: \.self) { r in
                        Text("\(r.token ?? r.var) is not in Ocluso yet").font(.ui(size: 12)).foregroundStyle(Theme.warn)
                    }
                    if plain.contains(where: { ($0.reason ?? "").isEmpty }) {
                        if store.canConvert {
                            Button("Convert \(name)") { store.sheet = .convert(URL(fileURLWithPath: Folder.full(f.file))) }.buttonStyle(MainButton())
                        } else {
                            Text("Move \(plain.count == 1 ? "it" : "them") into Ocluso from a terminal:").font(.ui(size: 13)).foregroundStyle(Theme.soft)
                            CommandSnippet(command: "ocluso dotenv move \(Folder.quoted(f.file))")
                        }
                    }
                    if let p = f.problem, !p.isEmpty { Text(KeyWords.sentence(p)).font(.ui(size: 12)).foregroundStyle(Theme.warn).fixedSize(horizontal: false, vertical: true) }
                    if f.in_git == true, !plain.isEmpty { Text("Git has this file, so its history keeps the old keys. Replace them after moving.").font(.ui(size: 12)).foregroundStyle(Theme.warn).fixedSize(horizontal: false, vertical: true) }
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
                Text("AI agents").font(.ui(size: 12)).foregroundStyle(Theme.faint).accessibilityAddTraits(.isHeader)
                Spacer(minLength: 8)
                Menu {
                    Button("Every Agent Can Use It") { Task { await set(["--agents"]) } }.disabled(token.agents == nil)
                    Button("No Agent Can Use It") { Task { await set(["--no-agents"]) } }.disabled(token.agents?.isEmpty == true)
                } label: { Text("All or none").font(.ui(size: 12, weight: .medium)).foregroundStyle(Theme.accent) }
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
                                Text(Agents.label(a)).font(.ui(size: 12, weight: .medium)).foregroundStyle(Theme.ink).strikethrough(!on, color: Theme.soft).lineLimit(1)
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
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .disabled(working || store.loadState == .cliMissing)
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
        Text(text).font(.ui(size: 10.5, weight: .medium)).foregroundStyle(tint ?? Theme.faint).lineLimit(1).fixedSize()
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
                            .font(.ui(size: 12.5)).foregroundStyle(Theme.soft).lineLimit(1)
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
                            Text(c.place).font(.ui(size: 12.5)).foregroundStyle(Theme.ink).lineLimit(1).truncationMode(.middle)
                            Spacer(minLength: 4)
                            Badge(text: c.by_hand ? "only you" : "Ocluso can", tint: c.by_hand ? Theme.warn : Theme.good,
                                  help: c.by_hand ? "Ocluso can't send the new value there; you paste it" : "Replacing sends the new value there")
                        }
                    }
                    if let idle = impact.idle_commands, !idle.isEmpty {
                        Text("Gets it, never used it: " + idle.joined(separator: ", ")).font(.ui(size: 12)).foregroundStyle(Theme.soft).fixedSize(horizontal: false, vertical: true)
                            .help("Ocluso gives it to these commands, but none of them used it. You could take them off.")
                    }
                } }
                column(provider.map { "Steps for a \($0.label) key" } ?? "Steps", nil) {
                    // The restart step is the line above, already.
                    ForEach(Array(impact.steps.filter { !$0.hasPrefix("Restart anything") }.enumerated()), id: \.offset) { i, s in
                        HStack(alignment: .firstTextBaseline, spacing: 6) {
                            Text("\(i + 1)").font(.ui(size: 12, weight: .semibold)).foregroundStyle(Theme.faint).frame(width: S(14), alignment: .trailing)
                            Text(s).font(.ui(size: 12.5)).foregroundStyle(Theme.ink).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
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
            Text(n.map { "\(title) · \($0)" } ?? title).font(.ui(size: 12, weight: .medium)).foregroundStyle(Theme.faint)
            rows()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
    private func empty(_ t: String) -> some View { Text(t).font(.ui(size: 12.5)).foregroundStyle(Theme.soft) }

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
                    Text("Nothing yet. The hosts show up after its next use.").font(.ui(size: 13)).foregroundStyle(Theme.soft).padding(.top, 2)
                }
                ForEach(Array((all ? hosts : Array(hosts.prefix(5))).enumerated()), id: \.element.id) { i, h in
                    if i > 0 { Hairline() }
                    HostRow(host: h, alert: alerts.items.first { $0.kind == "host" && $0.host == h.host && $0.tokens?.contains(token.name) == true })
                }
                if hosts.count > 5, !all { Button("\(hosts.count - 5) more") { all = true }.buttonStyle(LinkButton()).padding(.top, 6) }
                if token.record_hosts != true, !hosts.isEmpty {
                    Text("Not noted any more.").font(.ui(size: 12)).foregroundStyle(Theme.soft).padding(.top, 6)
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
                Text(detail).font(.ui(size: 12)).foregroundStyle(Theme.soft).lineLimit(1).truncationMode(.tail)
            }
            Spacer(minLength: 6)
            Text(Fmt.ago(host.last)).font(.ui(size: 12)).foregroundStyle(Theme.soft).fixedSize()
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
                Text(token.record_hosts == true ? "You get an alert for a new one" : "Off").font(.ui(size: 12)).foregroundStyle(Theme.soft)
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
