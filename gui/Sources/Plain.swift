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
        let run: @MainActor () -> Void
    }

    private var places: [Place] {
        var out: [Place] = []
        let rc = store.rcFindings
        if !rc.isEmpty {
            let files = Set(rc.map { Folder.short($0.file) }).sorted()
            out.append(Place(id: "rc", symbol: "terminal.fill", title: "Shell files", detail: files.joined(separator: ", "), keys: rc.map(\.name),
                             note: "Every program you start gets these, agents included.", button: "Move into Ocluso", files: Set(rc.map(\.file)).sorted().map { ($0, nil) }) { [store] in store.sheet = .importRC })
        }
        for (folder, files) in store.envFiles.sorted(by: { $0.key < $1.key }) {
            for f in files {
                let plain = f.plain ?? []
                guard !plain.isEmpty else { continue }
                let movable = plain.contains { ($0.reason ?? "").isEmpty }
                let name = (f.file as NSString).lastPathComponent
                out.append(Place(id: "env-" + f.file, symbol: "doc.text.fill", title: "\(name) in \(Folder.name(folder))", detail: Folder.short(folder), keys: plain.map(\.var),
                                 note: f.in_git == true ? "Git has this file, so its history keeps the old keys." : "", button: movable && store.canConvert ? "Move into Ocluso" : "Show",
                                 open: { [nav] in nav.open(.folder(folder)) }, files: [(Folder.full(f.file), nil)]) { [store, nav] in
                    if movable, store.canConvert { store.sheet = .convert(URL(fileURLWithPath: Folder.full(f.file))) } else { nav.open(.folder(folder)) }
                })
            }
        }
        for s in store.integrations?.mcp_servers ?? [] where s.status == "exposed" {
            out.append(Place(id: "mcp-" + s.id, symbol: "server.rack", title: "\(s.title), an MCP server" + (s.appName.map { " in \($0)" } ?? ""), detail: s.file.map(Folder.short) ?? "", keys: s.keys ?? [],
                             note: s.in_git == true ? "Git has this file, so its history keeps the old key." : "", button: s.move != nil ? "Move into Ocluso" : "Show",
                             open: { [nav] in nav.open(.server(s.id)) }, files: s.file.map { [(Folder.full($0), s.isWholeFile ? nil : s.server)] } ?? []) { [store, nav] in
                if s.move != nil { store.sheet = .moveMCP(s) } else { nav.open(.server(s.id)) }
            })
        }
        for f in store.looseFiles where !CleanUp.lists(f) {
            out.append(Place(id: "file-" + f.path, symbol: KeyFileInfo.symbol(f.kind), title: f.file, detail: Folder.short(f.path), keys: [], what: f.label,
                             note: f.stored.map { "Also in Ocluso as \($0), so this copy can go." } ?? (f.isSSH ? "Any program can copy it. Kept in Ocluso, ssh and git work as before." : (f.locked == true ? "It has a password of its own, but any program can copy it." : "Any program can read it.")),
                             button: f.isSSH ? "Protect" : "Move into Ocluso") { [store] in store.sheet = .keep(path: f.path, replacing: nil) })
        }
        for s in plain.others { out.append(other(s)) }
        return out
    }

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

    var body: some View {
        let all = places
        let ssh = store.looseFiles.filter(CleanUp.lists)
        let left = all.reduce(ssh.count) { $0 + $1.count }
        let safe = store.tokens.count
        let taken = logins.open.count
        Scroll {
            VStack(alignment: .leading, spacing: 18) {
                HStack(alignment: .top, spacing: 16) {
                    VStack(alignment: .leading, spacing: 6) {
                        (Text("Clean up · ").foregroundColor(Palette.ink) + Text(left + taken == 0 ? "all clean" : "\(left + taken) to look at").foregroundColor(left + taken == 0 ? Palette.green : Palette.amber))
                            .font(.ui(size: 26, weight: .semibold)).accessibilityAddTraits(.isHeader)
                        Text(left + taken == 0 ? "No key is in plain text" + (store.removedKeys > 0 ? " · \(store.removedKeys) taken out of files so far." : ".") : "Found in places any program can read, agents included. \(safe) keys are safe in Ocluso.")
                            .font(.ui(size: 13.5)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer(minLength: 10)
                    if all.contains(where: { $0.id == "rc" || $0.id.hasPrefix("mcp-") }) {
                        Button("Move All into Ocluso\u{2026}") { SetupRun.shared.reopen() }.buttonStyle(MintButton()).disabled(store.loadState == .cliMissing)
                            .help("Each key, where it is and who will get it; untick what should stay. The same as ocluso start in a terminal")
                    }
                }
                if !all.isEmpty {
                    GroupHead(title: "Keys in plain text", note: Fmt.count(all.reduce(0) { $0 + $1.count }, "key"))
                    VStack(spacing: 0) { ForEach(Array(all.enumerated()), id: \.element.id) { i, p in if i > 0 { Hairline() }; row(i + 1, p) } }.card()
                }
                if !ssh.isEmpty {
                    GroupHead(title: "SSH keys", note: "sorted by whether anything uses them")
                    SSHKeyGroups(keys: ssh)
                }
                LoginsCard()
                if !store.watchDownloads {
                    HStack(spacing: 10) {
                        Text("Keys also arrive as downloads. Ocluso can watch that folder and offer to store them. macOS asks you once.").font(.ui(size: 12.5)).foregroundStyle(Theme.soft).fixedSize(horizontal: false, vertical: true)
                        Spacer(minLength: 0)
                        Button("Watch Downloads") { store.watchDownloads = true }.buttonStyle(PillButton())
                    }
                    .padding(14).card()
                }
                if all.isEmpty, ssh.isEmpty {
                    Button("Look again") { Task { await store.refreshSetup(); await store.refreshReports() } }.buttonStyle(MainButton(strong: false)).disabled(store.busy)
                }
            }
            .page()
        }
        .safeAreaInset(edge: .bottom, spacing: 0) { CleanUpBar() }
        .onDisappear { CleanUp.shared.leave() }
    }

    private func row(_ n: Int, _ p: Place) -> some View {
        HStack(alignment: .center, spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    if p.keys.count == 1 && p.unnamed == 0 {
                        Text(p.keys[0]).font(.system(size: 13, weight: .medium, design: .monospaced)).foregroundStyle(Palette.ink).lineLimit(1)
                        Text(p.title).font(.ui(size: 12)).foregroundStyle(Palette.faint).lineLimit(1)
                    } else {
                        Text(p.title).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(2)
                        Text(p.what.isEmpty ? Fmt.count(p.count, "key") : p.what).font(.ui(size: 12)).foregroundStyle(Palette.amber).fixedSize()
                    }
                }
                if !p.detail.isEmpty { Text(p.detail).font(.ui(size: 12)).foregroundStyle(Palette.faint).lineLimit(1).truncationMode(.middle).help(p.detail) }
                if p.keys.count > 1 { Text((p.keys.prefix(6) + (p.keys.count > 6 ? ["+\(p.keys.count - 6)"] : [])).joined(separator: "  ")).font(.system(size: 12, design: .monospaced)).foregroundStyle(Palette.soft).lineLimit(1).truncationMode(.tail) }
                if !p.note.isEmpty { Text(p.note).font(.ui(size: 12)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true) }
                ForEach(Array(p.said.enumerated()), id: \.offset) { _, x in SaidLine(text: x.text, warn: x.warn, command: x.command) }
            }
            Spacer(minLength: 10)
            HStack(spacing: 14) {
                if p.files.count == 1, let f = p.files.first { Button("View file") { store.sheet = .file(path: f.path, server: f.server) }.buttonStyle(LinkButton()).help("The file, with its keys as dots") }
                else if p.files.count > 1 {
                    Menu("View file") { ForEach(p.files, id: \.path) { f in Button(Folder.short(f.path)) { store.sheet = .file(path: f.path, server: f.server) } } }
                        .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize().font(.ui(size: 12.5, weight: .medium)).foregroundStyle(Theme.accent)
                }
                if let open = p.open, p.button != "Show" { Button("Details", action: open).buttonStyle(LinkButton()) }
                Button(p.button, action: p.run).buttonStyle(MintButton()).disabled(store.loadState == .cliMissing)
            }
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .contain)
    }
}

/// A group's title over its rows, as the canvas draws them: "SSH keys · sorted by …".
private struct GroupHead: View {
    let title: String
    let note: String
    var body: some View {
        (Text(title).font(.ui(size: 13, weight: .semibold)).foregroundColor(Palette.ink) + Text(" · " + note).font(.ui(size: 12.5)).foregroundColor(Palette.faint))
            .padding(.bottom, -10).accessibilityAddTraits(.isHeader)
    }
}
