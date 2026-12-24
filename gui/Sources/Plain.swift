import SwiftUI

/// Every place on this Mac that still holds a key as plain text, each with its own way out.
/// The Clean up page.
struct PlainPage: View {
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @ObservedObject private var logins = Logins.shared
    @ObservedObject private var plain = PlainWatch.shared

    private struct Place: Identifiable {
        let id: String
        let symbol: String
        let title: String
        let detail: String
        let keys: [String]
        var unnamed = 0 // keys besides those
        var count: Int { max(keys.count + unnamed, 1) }
        var what = ""
        var note = ""
        let button: String
        var open: (@MainActor () -> Void)? // more about it
        var files: [(path: String, server: String?)] = [] // to look into
        var said: [(text: String, warn: Bool, command: String?)] = [] // who else can read it, and its fix
        var from = "" // the file, short: "web/.env"
        var to = ""   // what the file holds once the key is moved: "ocluso://NAME"
        let run: @MainActor () -> Void
    }

    private var places: [Place] {
        var out: [Place] = []
        let rc = store.rcFindings
        if !rc.isEmpty {
            let files = Set(rc.map { Folder.short($0.file) }).sorted()
            out.append(Place(id: "rc", symbol: "terminal.fill", title: "Shell files", detail: files.joined(separator: ", "), keys: rc.map(\.name),
                             note: "Every program you start gets \(rc.count == 1 ? "it" : "these"), agents included.", button: "Move", files: Set(rc.map(\.file)).sorted().map { ($0, nil) },
                             from: files.count == 1 ? files[0] : "") { [store] in store.sheet = .importRC })
        }
        for (folder, files) in store.envFiles.sorted(by: { $0.key < $1.key }) {
            for f in files {
                let plain = f.plain ?? []
                guard !plain.isEmpty else { continue }
                let movable = plain.contains { ($0.reason ?? "").isEmpty }
                let name = (f.file as NSString).lastPathComponent
                out.append(Place(id: "env-" + f.file, symbol: "doc.text.fill", title: "\(name) in \(Folder.name(folder))", detail: Folder.short(folder), keys: plain.map(\.var),
                                 note: "Read by anything you run in \(Folder.name(folder))." + (f.in_git == true ? " Git has this file, so its history keeps the old keys." : ""),
                                 button: movable && store.canConvert ? "Move" : "Show",
                                 open: { [nav] in nav.open(.folder(folder)) }, files: [(Folder.full(f.file), nil)],
                                 from: Folder.name(folder) + "/" + name, to: !movable ? "" : plain.count == 1 ? "ocluso://" + plain[0].var : "ocluso://\u{2026}") { [store, nav] in
                    if movable, store.canConvert { store.sheet = .convert(URL(fileURLWithPath: Folder.full(f.file))) } else { nav.open(.folder(folder)) }
                })
            }
        }
        for s in store.integrations?.mcp_servers ?? [] where s.status == "exposed" {
            out.append(Place(id: "mcp-" + s.id, symbol: "server.rack", title: "\(s.title), an MCP server" + (s.appName.map { " in \($0)" } ?? ""), detail: s.file.map(Folder.short) ?? "", keys: s.keys ?? [],
                             note: (s.isWholeFile ? "" : "Read by \(s.appName ?? "its app") each time it starts this server.") + (s.in_git == true ? " Git has this file, so its history keeps the old key." : ""),
                             button: s.move != nil ? "Move" : "Show",
                             open: { [nav] in nav.open(.server(s.id)) }, files: s.file.map { [(Folder.full($0), s.isWholeFile ? nil : s.server)] } ?? [],
                             from: s.file.map { Self.tail($0) } ?? "", to: s.move != nil ? "{{ocluso:\u{2026}}}" : "") { [store, nav] in
                if s.move != nil { store.sheet = .moveMCP(s) } else { nav.open(.server(s.id)) }
            })
        }
        for f in store.looseFiles where !CleanUp.lists(f) {
            out.append(Place(id: "file-" + f.path, symbol: KeyFileInfo.symbol(f.kind), title: f.file, detail: Folder.short(f.path), keys: [], what: f.label,
                             note: f.stored.map { "Also in Ocluso as \($0), so this copy can go." } ?? (f.isSSH ? "Any program can copy it. Kept in Ocluso, ssh and git work as before." : (f.locked == true ? "It has a password of its own, but any program can copy it." : "Any program can read it.")),
                             button: f.isSSH ? "Protect" : "Move") { [store] in store.sheet = .keep(path: f.path, replacing: nil) })
        }
        return out
    }

    /// What Ocluso can't move for you: a line each, with what puts it right.
    private var rest: [Place] { plain.others.map(other) }

    /// What only a command, or the user, can clean up.
    private func other(_ s: PlainResponse.Spot) -> Place {
        let file = (s.file as NSString).lastPathComponent
        let (symbol, title, note): (String, String, String) = switch s.place {
        case "kubernetes": s.kubectl_reads == false ? ("server.rack", "Kubernetes logins, a copy", "kubectl doesn\u{2019}t use this file, but any program can read it.")
                                                     : ("server.rack", "Kubernetes logins", "kubectl reads them from this file, and so can any program.")
        case "aws": ("cloud.fill", "AWS keys in \(file)", "A file in ~/.aws besides credentials. Any program can read it.")
        case "aws_temporary": ("hourglass", "Temporary AWS keys", "They end by themselves. Until then any program can read them.")
        case "history": ("clock.arrow.circlepath", "Shell history", "Typed in a command once. Replace each at its provider; ocluso cleanup takes out those Ocluso stores.")
        case "saved_commands": ("sparkles", "Commands Claude Code saved", "Saved when you chose \u{201C}don\u{2019}t ask again\u{201D}.")
        case "passwords": ("key.fill", "Passwords in \(file)", "Take out those you no longer need.")
        default: ("doc.text.fill", "\(file) in \(Folder.name((s.file as NSString).deletingLastPathComponent))", "")
        }
        // The button copies Ocluso's own command. Advice is said in words, and any other command (chmod, rm) gets a Copy beside it.
        let fix = s.fix.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.flatMap { $0.isEmpty ? nil : $0 }
        let command = Fix.command(fix, given: s.fix_command), whole = command?.hasPrefix("ocluso ") == true
        let words = fix == command ? nil : fix
        var said: [(text: String, warn: Bool, command: String?)] = []
        if s.others_can_read == true {
            said.append(("Other users of this Mac can read it." + (s.keep_out.map { " Keep them out: \(Outside.text($0, max: 200))" } ?? ""), true, Fix.command(s.keep_out)))
        }
        let inWords = command.map { words?.contains($0) == true } ?? false // the words already show the command
        if let w = words { said.append((KeyWords.sentence(Outside.text(w, max: 300)), false, inWords && !whole ? command : nil)) }
        if let c = command, !inWords { said.append(("Fix: \(Outside.text(c, max: 200))", false, whole ? nil : c)) }
        return Place(id: "other-" + s.id, symbol: symbol, title: title, detail: Folder.short(s.file), keys: s.names ?? [], unnamed: s.more ?? 0, what: s.isLogin ? s.what : "",
                     note: note, button: whole ? "Copy Command" : "Show in Finder", said: said) { [store] in
            guard whole, let fix = command else { return Nav.reveal(s.file) }
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(fix, forType: .string)
            store.succeeded("Copied. Paste it in a terminal: \(fix)")
        }
    }

    /// "shop-api/.mcp.json": a file with the folder it is in.
    private static func tail(_ path: String) -> String {
        let parts = Folder.short(path).split(separator: "/")
        return Outside.text(parts.suffix(2).joined(separator: "/"), max: 50)
    }

    /// The row of the second box that is open in place.
    @State private var open: String? = PlainPage.previewOpen
    /// For pictures.
    nonisolated(unsafe) static var previewOpen: String?

    var body: some View {
        let all = places, rest = rest
        let ssh = store.looseFiles.filter(CleanUp.lists)
        let p = store.plainKeys
        let keys = p.shell + p.env + p.mcp + p.files // what the tab and Home count
        Scroll {
            VStack(alignment: .leading, spacing: 16) {
                VStack(alignment: .leading, spacing: 6) {
                    MapHeadline(text: keys == 1 ? "1 key any program can read." : keys > 1 ? "\(keys) keys any program can read."
                        : all.isEmpty && rest.isEmpty ? "No key is in plain text." : all.count + rest.count == 1 ? "1 place to look at." : "\(all.count + rest.count) places to look at.")
                    // The count includes SSH keys in ~/.ssh, which have their own line further down: say where
                    // each part of the number is, so the first box holding fewer isn't a puzzle.
                    if let w = Self.whereTheyAre(keys: keys, listed: all.reduce(0) { $0 + $1.count }, ssh: ssh.count) {
                        Text(w).font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
                    }
                    if all.isEmpty, rest.isEmpty, store.removedKeys > 0 {
                        Text("\(Fmt.count(store.removedKeys, "key")) taken out of files so far.").font(.ui(size: 13)).foregroundStyle(Palette.soft)
                    }
                }
                if !all.isEmpty {
                    VStack(spacing: 0) {
                        HStack(spacing: 12) {
                            Text("A moved key goes on working: its file keeps a name where the key was, or its command gets it from Ocluso.")
                                .font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true).frame(maxWidth: .infinity, alignment: .leading)
                            if all.count > 1, all.contains(where: { $0.id == "rc" || $0.id.hasPrefix("mcp-") }) {
                                Button(keys == 2 ? "Move both\u{2026}" : "Move all\u{2026}") { SetupRun.shared.reopen() }.buttonStyle(HomeButton(strong: true)).disabled(store.loadState == .cliMissing)
                                    .help("Each key, where it is and who will get it; untick what should stay. The same as ocluso start in a terminal")
                            }
                        }
                        .padding(.horizontal, 16).padding(.vertical, 12)
                        ForEach(all) { p in Hairline(); row(p) }
                    }
                    .background(Palette.box, in: HomeTiles.shape)
                    .overlay(HomeTiles.shape.strokeBorder(Palette.separator))
                }
                if !rest.isEmpty {
                    VStack(spacing: 0) {
                        Text("Ocluso can\u{2019}t move \(rest.count == 1 ? "this" : "these") for you. \(rest.count == 1 ? "It says" : "Each says") what puts it right.")
                            .font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true).frame(maxWidth: .infinity, alignment: .leading)
                            .padding(.horizontal, 16).padding(.vertical, 12)
                        ForEach(rest) { p in Hairline(); row(p) }
                    }
                    .background(Palette.box, in: HomeTiles.shape)
                    .overlay(HomeTiles.shape.strokeBorder(Palette.separator))
                }
                others(ssh)
                HStack(spacing: 4) {
                    Text("Not searched: Documents, Desktop and old git history.").foregroundStyle(Palette.faint)
                    Button("Look again") { Task { await store.refreshSetup(); await store.refreshReports() } }.buttonStyle(.plain).foregroundStyle(Palette.mint).disabled(store.busy)
                }
                .font(.ui(size: 11.5))
                if keys > 0 {
                    PageHint("clean", "A key that was in plain text may have been read already. After moving it, replace it at its provider: its page walks you through it.")
                }
            }
            .page()
        }
        .safeAreaInset(edge: .bottom, spacing: 0) { CleanUpBar() }
        .onDisappear { CleanUp.shared.leave() }
    }

    /// "1 is in the list below. The other 2 are SSH keys in ~/.ssh, under SSH keys." Nothing to say while
    /// the list holds them all.
    static func whereTheyAre(keys: Int, listed: Int, ssh: Int) -> String? {
        guard keys > 0, ssh > 0 else { return nil }
        let keysWord = ssh == 1 ? "is an SSH key" : "are SSH keys"
        if listed == 0 { return ssh == 1 ? "It is an SSH key in ~/.ssh: see SSH keys below." : "All \(ssh) are SSH keys in ~/.ssh: sort them under SSH keys below." }
        return "\(listed) \(listed == 1 ? "is" : "are") in the list below. The other \(ssh == 1 ? "one" : "\(ssh)") \(keysWord) in ~/.ssh, under SSH keys."
    }

    // MARK: The rest, a line each

    /// Logins other tools keep, SSH keys, and key files that arrive as downloads. Each opens in place.
    @ViewBuilder private func others(_ ssh: [KeyFound]) -> some View {
        let showLogins = !logins.all.isEmpty, showDownloads = !store.watchDownloads
        if showLogins || !ssh.isEmpty || showDownloads {
            VStack(spacing: 0) {
                if showLogins {
                    let tools = Set(logins.open.map(\.tool)).sorted().map { $0 == "gh" ? "gh" : $0 }
                    let says = logins.open.isEmpty ? "\(Fmt.count(logins.all.count, "login")) found, none in the open. You can put one back."
                        : "\(tools.prefix(3).formatted(.list(type: .and)))\(tools.count > 3 ? " and \(tools.count - 3) more" : "") \(tools.count == 1 ? "keeps its sign-in" : "keep their sign-ins") where any program can take \(tools.count == 1 ? "it" : "them"). Ocluso can take \(tools.count == 1 ? "it" : "them") over, and put \(tools.count == 1 ? "it" : "them") back."
                    line("logins", "Logins kept by their tools", says, button: logins.open.isEmpty ? "Show" : "Take over\u{2026}") { LoginsCard(titled: false) }
                }
                if !ssh.isEmpty {
                    if showLogins { Hairline() }
                    let used = ssh.filter(SSHKeyGroups.used).count
                    line("ssh", "SSH keys", "\(ssh.count) on this Mac. Your settings name \(used); nothing names \(ssh.count - used).", button: "Sort\u{2026}") {
                        VStack(alignment: .leading, spacing: 12) { SSHKeyGroups(keys: ssh) }
                    }
                }
                if showDownloads {
                    if showLogins || !ssh.isEmpty { Hairline() }
                    line("downloads", "Key files in Downloads", "Off. Ocluso can watch that folder and offer to store a key file that lands there. macOS asks you once.", button: "Watch", act: { store.watchDownloads = true }) { EmptyView() }
                }
            }
            .background(Palette.box, in: HomeTiles.shape)
            .overlay(HomeTiles.shape.strokeBorder(Palette.separator))
        }
    }

    private func line<Inside: View>(_ id: String, _ title: String, _ says: String, button: String, act: (@MainActor () -> Void)? = nil, @ViewBuilder inside: () -> Inside) -> some View {
        let isOpen = open == id, wide = nav.width >= 900
        return VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: wide ? .center : .top, spacing: 12) {
                let name = Text(title).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink)
                let words = Text(says).font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
                if wide { name.frame(width: S(210), alignment: .leading); words.frame(maxWidth: .infinity, alignment: .leading) }
                else { VStack(alignment: .leading, spacing: 2) { name; words }.frame(maxWidth: .infinity, alignment: .leading) }
                Button(isOpen ? "Close" : button) { if let act { act() } else { withMotion { open = isOpen ? nil : id } } }
                    .buttonStyle(HomeButton()).disabled(store.loadState == .cliMissing).accessibilityLabel("\(isOpen ? "Close" : button), \(title)")
            }
            .padding(.horizontal, 16).padding(.vertical, 8).frame(minHeight: S(48))
            if isOpen { inside().padding(.horizontal, 16).padding(.bottom, 16).transition(.opacity) }
        }
        .accessibilityElement(children: .contain)
    }

    // MARK: A key in plain text

    private func row(_ p: Place) -> some View {
        let wide = nav.width >= 900
        return HStack(alignment: .center, spacing: 12) {
            VStack(alignment: .leading, spacing: 3) {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    if p.keys.count == 1 && p.unnamed == 0 && !p.id.hasPrefix("other-") {
                        Text(p.keys[0]).font(.mono(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.middle)
                        if p.from.isEmpty || !wide { Text(p.title).font(.ui(size: 11.5)).foregroundStyle(Palette.faint).lineLimit(1) }
                    } else {
                        Text(p.title).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(2)
                        Text(p.what.isEmpty ? Fmt.count(p.count, "key") : p.what).font(.ui(size: 11.5)).foregroundStyle(Palette.amber).fixedSize()
                    }
                }
                if p.keys.count > 1 || (p.keys.count == 1 && p.id.hasPrefix("other-")) { Text((p.keys.prefix(6) + (p.keys.count > 6 ? ["+\(p.keys.count - 6)"] : [])).joined(separator: "  ")).font(.mono(size: 13)).foregroundStyle(Palette.soft).lineLimit(1).truncationMode(.tail) }
                if !p.note.isEmpty { Text(p.note).font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true) }
                if p.from.isEmpty, !p.detail.isEmpty { Text(p.detail).font(.ui(size: 11.5)).foregroundStyle(Palette.faint).lineLimit(1).truncationMode(.middle).help(p.detail) }
                ForEach(Array(p.said.enumerated()), id: \.offset) { _, x in SaidLine(text: x.text, warn: x.warn, command: x.command) }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            if wide, !p.from.isEmpty {
                HStack(spacing: 8) {
                    PlaceChip(text: p.from, tone: Palette.red).help(p.detail)
                    if !p.to.isEmpty {
                        Image(systemName: "arrow.right").font(.ui(size: 10, weight: .semibold)).foregroundStyle(Palette.faint).accessibilityHidden(true)
                        PlaceChip(text: p.to, tone: Palette.mint).help("What the file holds once the key is moved")
                    }
                }
                .accessibilityElement(children: .combine).accessibilityLabel(p.to.isEmpty ? "In \(p.from)" : "In \(p.from), which will hold \(p.to)")
            }
            HStack(spacing: 12) {
                if p.files.count == 1, let f = p.files.first { Button("View file") { store.sheet = .file(path: f.path, server: f.server) }.buttonStyle(LinkButton(quiet: true)).help("The file, with its keys as dots") }
                else if p.files.count > 1 {
                    Menu("View file") { ForEach(p.files, id: \.path) { f in Button(Folder.short(f.path)) { store.sheet = .file(path: f.path, server: f.server) } } }
                        .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize().font(.ui(size: 13, weight: .medium)).foregroundStyle(Palette.soft)
                }
                Button(p.button, action: p.run).buttonStyle(HomeButton()).disabled(store.loadState == .cliMissing)
                    .accessibilityLabel("\(p.button), \(p.keys.count == 1 ? p.keys[0] : p.title)")
                    .contextMenu { if let open = p.open { Button("Details", action: open) } }
            }
        }
        .padding(.horizontal, 16).padding(.vertical, 12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .contain)
    }
}

/// Where a key is, or what takes its place: a small outlined label in the code font.
private struct PlaceChip: View {
    let text: String
    let tone: Color
    var body: some View {
        Text(text).font(.mono(size: 11.5, weight: .medium)).foregroundStyle(tone).lineLimit(1).truncationMode(.middle)
            .padding(.horizontal, 7).padding(.vertical, 3)
            .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).strokeBorder(tone.opacity(0.6)))
            .fixedSize()
    }
}
