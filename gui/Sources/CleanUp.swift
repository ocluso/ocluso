import SwiftUI

/// The SSH keys ticked on the Clean up page, and what was just done with them.
@MainActor final class CleanUp: ObservableObject {
    static let shared = CleanUp()

    struct Done { let text: String; var trashed: [(from: URL, now: URL)] = []; var kept: [Kept] = [] }
    /// A protected key, and every file of it that went.
    struct Kept { let name: String; var paths: [String] }
    @Published var chosen: Set<String> = []
    @Published var progress: String?
    @Published var done: Done?
    @Published var problems: [String] = []

    /// Keys in ~/.ssh are listed here, the rest one by one.
    nonisolated static func lists(_ f: KeyFound) -> Bool { f.isSSH && f.path.contains("/.ssh/") }
    var keys: [KeyFound] { TokenStore.shared.looseFiles.filter { Self.lists($0) && chosen.contains($0.path) } }
    /// A tool that made a key itself may look for the file, so those are only protected one by one.
    var protectable: [KeyFound] { keys.filter { $0.use?.tool == nil } }

    func toggle(_ f: KeyFound) { clear(); if chosen.remove(f.path) == nil { chosen.insert(f.path) } }
    func toggle(_ all: [KeyFound]) {
        clear()
        let p = Set(all.map(\.path))
        if p.isSubset(of: chosen) { chosen.subtract(p) } else { chosen.formUnion(p) }
    }
    private func clear() { done = nil; problems = [] }
    func leave() { guard progress == nil else { return }; chosen = []; clear() }

    /// Looks again first: only files that are still what the user saw are touched.
    private func fresh(_ seen: [KeyFound]) async -> [KeyFound] {
        await TokenStore.shared.refreshKeyFiles()
        let now = Dictionary(TokenStore.shared.keyFiles.map { ($0.path, $0.sum) }, uniquingKeysWith: { a, _ in a })
        for f in seen where now[f.path] != f.sum || f.sum == nil { problems.append("\(f.file) changed just now and was left alone.") }
        return seen.filter { $0.sum != nil && now[$0.path] == $0.sum }
    }

    func trash() async {
        let seen = keys
        guard progress == nil, !seen.isEmpty else { return }
        clear()
        progress = "Moving to the Trash…"
        var moved: [(from: URL, now: URL)] = [], n = 0
        for f in await fresh(seen) {
            // Its public half, and identical copies, go along.
            let also = ([f.path + ".pub"] + (f.copies ?? [])).filter { FileManager.default.fileExists(atPath: $0) }
            var ok = true
            for p in [f.path] + also {
                var now: NSURL?
                do { try FileManager.default.trashItem(at: URL(fileURLWithPath: p), resultingItemURL: &now); if let now { moved.append((URL(fileURLWithPath: p), now as URL)) } }
                catch { problems.append("\((p as NSString).lastPathComponent): \(error.localizedDescription)"); if p == f.path { ok = false; break } }
            }
            if ok { n += 1 }
        }
        await finish(n > 0 ? Done(text: "\(Fmt.count(n, "key")) in the Trash", trashed: moved) : nil)
    }

    /// One file or folder, from its row. Undo puts it back.
    func trash(_ path: String) async {
        guard progress == nil else { return }
        clear()
        progress = "Moving to the Trash\u{2026}"
        let from = URL(fileURLWithPath: Folder.full(path))
        var now: NSURL?, d: Done?
        do {
            try FileManager.default.trashItem(at: from, resultingItemURL: &now)
            d = Done(text: "\(from.lastPathComponent) is in the Trash", trashed: now.map { [(from, $0 as URL)] } ?? [])
        } catch { problems.append("\(from.lastPathComponent): \(error.localizedDescription)") }
        await PlainWatch.shared.again()
        await finish(d)
    }

    func protect() async {
        let seen = protectable, store = TokenStore.shared
        guard progress == nil, !seen.isEmpty else { return }
        clear()
        progress = "Protecting…"
        struct Result: Decodable { var name: String; var deleted: [String]?; var stays: String?; var warnings: [String]? }
        var kept: [Kept] = [], count = 0, had = Set<String>()
        let files = await fresh(seen)
        for (i, f) in files.enumerated() {
            progress = "Protecting \(i + 1) of \(files.count)…"
            let r = await store.perform(["keep", f.path, "--yes", "--json"])
            guard r.ok, let a = r.json(Result.self) else { problems.append("\(f.file): \(r.message)"); continue }
            problems += (a.warnings ?? []).map { "\(f.file): \($0)" }
            if let s = a.stays, !s.isEmpty { problems.append("\(f.file) is in Ocluso, but the file stays: \(s)") }
            count += 1
            if f.stored != nil { had.insert(a.name) } // Ocluso had it before, so it stays there when this is undone
            let gone = [f.path] + (a.deleted ?? []).filter { $0 != f.path }
            if let i = kept.firstIndex(where: { $0.name == a.name }) { kept[i].paths += gone } else { kept.append(Kept(name: a.name, paths: gone)) }
        }
        await finish(count == 0 ? nil : Done(text: "\(Fmt.count(count, "key")) protected", kept: kept.filter { !had.contains($0.name) }))
    }

    func undo() async {
        guard progress == nil, let d = done else { return }
        let store = TokenStore.shared
        clear()
        progress = "Putting back…"
        var left = Done(text: "Not everything is back")
        for m in d.trashed {
            guard !FileManager.default.fileExists(atPath: m.from.path) else { problems.append("\(m.from.lastPathComponent) is there again already, so the old one stays in the Trash."); continue }
            do { try FileManager.default.moveItem(at: m.now, to: m.from) } catch { problems.append("\(m.from.lastPathComponent) is still in the Trash: \(error.localizedDescription)"); left.trashed.append(m) }
        }
        for k in d.kept {
            var missing: [String] = []
            for p in k.paths {
                let r = await store.perform(["keep", "--back", k.name, p, "--yes", "--json"])
                if !r.ok { problems.append("\((p as NSString).lastPathComponent): \(r.message)"); missing.append(p) }
            }
            // Ocluso's copy only goes once every file is back.
            if missing.isEmpty { _ = await store.perform(["rm", k.name, "--yes"]) } else { left.kept.append(Kept(name: k.name, paths: missing)) }
        }
        // The last one went: ~/.ssh/config needs no lines of Ocluso's. This refuses while there are keys.
        if !d.kept.isEmpty, !store.tokens.contains(where: { $0.key_file?.isSSH == true }) { _ = await store.perform(["ssh", "off"]) }
        await PlainWatch.shared.again() // a file may be on its list again
        await finish(left.trashed.isEmpty && left.kept.isEmpty ? nil : left)
    }

    private func finish(_ d: Done?) async {
        chosen = []
        await TokenStore.shared.refreshKeyFiles()
        progress = nil
        done = d
        if let d { NSAccessibility.post(element: NSApp as Any, notification: .announcementRequested, userInfo: [.announcement: d.text]) }
    }
}

extension TokenStore {
    /// Moves the key itself between the keychain and 1Password, or to a place in another secret manager
    /// (written like "vault://secret/team"). One kept in another manager is copied from there.
    func move(_ t: Token, to place: String) async {
        let r = await perform(["migrate", "--to", place, t.name])
        let moved = tokens.first { $0.name == t.name }.map { place.contains("://") ? $0.isElsewhere : true } ?? false // the CLI names a key it left behind, and still exits 0 for one that was there already
        if r.ok, moved { succeeded("\(t.name) is kept in \(place.contains("://") ? Token.managerLabel(place) : Token.storeLabel(place)) now") } else { failed(r.stderr.isEmpty ? r.message : KeyWords.sentence(r.stderr.components(separatedBy: "\n").first { !$0.trimmingCharacters(in: .whitespaces).isEmpty } ?? r.message)) }
    }
}

/// SSH keys in two groups: those somebody may be using, and the rest.
struct SSHKeyGroups: View {
    let keys: [KeyFound]
    @ObservedObject private var clean = CleanUp.shared
    @EnvironmentObject var store: TokenStore

    static func used(_ f: KeyFound) -> Bool { f.use?.auto == true || f.use?.hosts?.isEmpty == false || f.use?.named?.isEmpty == false }
    private static func sorted(_ l: [KeyFound]) -> [KeyFound] { l.sorted { ($0.added ?? .distantPast, $1.file) > ($1.added ?? .distantPast, $0.file) } }

    var body: some View {
        let used = Self.sorted(keys.filter(Self.used)), rest = Self.sorted(keys.filter { !Self.used($0) })
        if !used.isEmpty { group("SSH keys you may be using", "Your settings name them, or ssh tries them by itself.", used) }
        if !rest.isEmpty { group(used.isEmpty ? "SSH keys" : "Other SSH keys", "Nothing in your settings names them. You may still use one by hand.", rest) }
    }

    private func group(_ title: String, _ text: String, _ l: [KeyFound]) -> some View {
        let on = l.filter { clean.chosen.contains($0.path) }.count
        return VStack(spacing: 0) {
            HStack(spacing: 12) {
                Tick(on: on == l.count, some: on > 0, label: "All \(l.count): \(title)") { clean.toggle(l) }
                VStack(alignment: .leading, spacing: 1) {
                    Text("\(title) · \(l.count)").font(.ui(size: 13, weight: .semibold)).foregroundStyle(Theme.ink).accessibilityAddTraits(.isHeader)
                    Text(text).font(.ui(size: 11.5)).foregroundStyle(Theme.soft).fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 14).padding(.vertical, 10).background(Theme.pane)
            ForEach(l) { f in Hairline(); SSHKeyRow(file: f) }
        }
        .disabled(clean.progress != nil || store.loadState == .cliMissing)
        .card()
    }
}

/// A checkbox that looks the same in light and dark, and can be half ticked.
private struct Tick: View {
    let on: Bool
    var some = false
    let label: String
    let act: () -> Void
    var body: some View {
        Button(action: act) {
            RoundedRectangle(cornerRadius: 4).fill(on || some ? Theme.accent : Theme.field)
                .overlay(RoundedRectangle(cornerRadius: 4).strokeBorder(on || some ? Theme.accent : Theme.edge))
                .overlay { if on || some { Image(systemName: on ? "checkmark" : "minus").font(.ui(size: 9, weight: .heavy)).foregroundStyle(Theme.bg) } }
                .frame(width: S(16), height: S(16)).contentShape(Rectangle().inset(by: -6))
        }
        .buttonStyle(.plain).accessibilityLabel(label).accessibilityValue(on ? "ticked" : (some ? "partly ticked" : "not ticked"))
    }
}

private struct SSHKeyRow: View {
    let file: KeyFound
    @ObservedObject private var clean = CleanUp.shared
    @EnvironmentObject var store: TokenStore
    @State private var over = false

    private var about: (text: String, tint: Color) {
        let u = file.use
        if let s = file.stored { return ("Also in Ocluso as \(s)", Theme.warn) }
        if u?.loose == true { return ("ssh refuses it: its permissions are too open", Theme.warn) }
        if let t = u?.tool { return ("Made by \(t), which may need the file", Theme.warn) }
        if let h = u?.hosts, !h.isEmpty { return ("For " + h.prefix(2).map { Outside.shorten($0, 32) }.joined(separator: ", ") + (h.count > 2 ? " and \(h.count - 2) more" : ""), Theme.soft) }
        if let n = u?.named?.first { return ("Named in \(n)", Theme.soft) }
        return (u?.auto == true ? "ssh tries it by itself" : "", Theme.soft)
    }

    var body: some View {
        let on = clean.chosen.contains(file.path), a = about
        HStack(spacing: 12) {
            Tick(on: on, label: file.file + (a.text.isEmpty ? "" : ", \(a.text)")) { clean.toggle(file) }
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 12) { name.frame(minWidth: S(200), maxWidth: .infinity, alignment: .leading); words(a).frame(minWidth: S(260), maxWidth: .infinity, alignment: .leading); date }
                VStack(alignment: .leading, spacing: 2) { HStack { name; Spacer(minLength: 8); date }; if !a.text.isEmpty { words(a) } }
            }
            Menu { menu } label: { Image(systemName: "ellipsis").foregroundStyle(Theme.faint).frame(width: S(22), height: S(22)).contentShape(Rectangle()) }
                .menuStyle(.button).buttonStyle(.plain).menuIndicator(.hidden).fixedSize().accessibilityLabel("More for \(file.file)")
        }
        .padding(.horizontal, 14).padding(.vertical, 5).frame(minHeight: S(38))
        .background(on ? Theme.selection : (over ? Theme.hover : .clear))
        .contentShape(Rectangle()).onTapGesture { clean.toggle(file) }.onHover { over = $0 }
        .contextMenu { menu }
    }
    private var name: some View { Text(file.file).font(.ui(size: 13, weight: .medium, design: .monospaced)).foregroundStyle(Theme.ink).lineLimit(1).truncationMode(.middle).help(Folder.short(file.path)) }
    private func words(_ a: (text: String, tint: Color)) -> some View { Text(a.text).font(.ui(size: 13)).foregroundStyle(a.tint).lineLimit(1).truncationMode(.tail).help(a.text) }
    private var date: some View { Text(file.added.map { $0.formatted(.dateTime.month(.abbreviated).year()) } ?? "").font(.ui(size: 13)).foregroundStyle(Theme.faint).monospacedDigit().frame(width: S(78), alignment: .trailing).help("When this file came here. Nobody notes when ssh last used a key.") }
    @ViewBuilder private var menu: some View {
        Button("Protect…") { store.sheet = .keep(path: file.path, replacing: nil) }
        Button("Replace with a New Key…") { store.sheet = .newSSH(old: file.path, name: file.stored, resume: nil) }
        Button("Move to Trash…") { clean.chosen = [file.path]; store.sheet = .cleanUp(trash: true) }
        Divider()
        Button("Show in Finder") { Nav.reveal(file.path) }
    }
}

/// What to do with the ticked keys, and the way back afterwards.
struct CleanUpBar: View {
    @ObservedObject private var clean = CleanUp.shared
    @EnvironmentObject var store: TokenStore
    var body: some View {
        let n = clean.keys.count, out = n - clean.protectable.count
        if n > 0 || clean.progress != nil || clean.done != nil || !clean.problems.isEmpty {
            VStack(spacing: 0) {
                Hairline()
                HStack(spacing: 10) {
                    VStack(alignment: .leading, spacing: 2) {
                        if let p = clean.progress { HStack(spacing: 8) { ProgressView().controlSize(.small); Text(p) } }
                        else if let d = clean.done { Label(d.text, systemImage: clean.problems.isEmpty ? "checkmark" : "exclamationmark.triangle").foregroundStyle(clean.problems.isEmpty ? Theme.good : Theme.warn) }
                        else if n > 0 { Text("\(Fmt.count(n, "key")) selected") }
                        if clean.progress == nil, clean.done == nil, out > 0 { Text("\(out == n ? (n == 1 ? "It is" : "They are") : "\(out) of them \(out == 1 ? "is" : "are")") left out of Protect: another tool may need the file.").font(.ui(size: 11.5)).foregroundStyle(Theme.warn).fixedSize(horizontal: false, vertical: true) }
                        ForEach(clean.problems.prefix(4), id: \.self) { Text($0).font(.ui(size: 11.5)).foregroundStyle(Theme.bad).lineLimit(2).textSelection(.enabled) }
                        if clean.problems.count > 4 { Text("and \(clean.problems.count - 4) more").font(.ui(size: 11.5)).foregroundStyle(Theme.bad) }
                    }
                    .font(.ui(size: 13, weight: .medium)).foregroundStyle(Theme.ink)
                    Spacer(minLength: 8)
                    if clean.progress != nil { EmptyView() }
                    else if let d = clean.done {
                        if !d.trashed.isEmpty || !d.kept.isEmpty { Button(d.text.hasPrefix("Not everything") ? "Try Again" : "Undo") { Task { await clean.undo() } }.buttonStyle(MainButton(strong: false)) }
                        Button("Done") { clean.leave() }.buttonStyle(MainButton(strong: false))
                    } else if n > 0 {
                        Button("Clear") { clean.leave() }.buttonStyle(MainButton(strong: false))
                        Button("Move to Trash…") { store.sheet = .cleanUp(trash: true) }.buttonStyle(MainButton(strong: false))
                        Button("Protect…") { store.sheet = .cleanUp(trash: false) }.buttonStyle(MainButton()).disabled(out == n)
                    } else { Button("Done") { clean.leave() }.buttonStyle(MainButton(strong: false)) }
                }
                .padding(.horizontal, 28).padding(.vertical, 11).frame(maxWidth: S(1120)).frame(maxWidth: .infinity)
            }
            .background(Theme.pane)
        }
    }
}

/// Names every key before anything happens.
struct CleanUpSheet: View {
    let trash: Bool
    @ObservedObject private var clean = CleanUp.shared
    @Environment(\.dismiss) private var dismiss
    @State private var files: [KeyFound] = []
    var body: some View {
        let one = files.count == 1, n = one ? files[0].file : Fmt.count(files.count, "key"), busy = files.filter { $0.use?.hosts?.isEmpty == false || $0.use?.auto == true || $0.use?.named?.isEmpty == false }.count
        VStack(alignment: .leading, spacing: 14) {
            Text(trash ? "Move \(n) to the Trash?" : "Protect \(n)?").font(.ui(size: 17, weight: .semibold)).foregroundStyle(Theme.ink).lineLimit(2).accessibilityAddTraits(.isHeader)
            say(trash ? "If a server accepts only \(one ? "this key" : "one of these"), you can't log in there without it. You can put \(one ? "it" : "them") back until you empty the Trash."
                : "Ocluso stores \(one ? "the key" : "each key"), reads it back, and only then removes the file. ssh and git work as before. Tools that read the file itself, like Ansible, need it put back.")
            if trash, busy > 0 { Text(one ? "You may be using this key." : "You may be using \(busy == files.count ? "all" : "\(busy)") of these.").font(.ui(size: 13, weight: .medium)).foregroundStyle(Theme.warn) }
            ScrollView {
                VStack(alignment: .leading, spacing: 4) { ForEach(files) { f in Text(([f.file] + (f.copies ?? []).map { ($0 as NSString).lastPathComponent }).joined(separator: ", and its copy ")).font(.ui(size: 13, design: .monospaced)).foregroundStyle(Theme.ink).lineLimit(1).truncationMode(.middle) } }.frame(maxWidth: .infinity, alignment: .leading).padding(10)
            }
            .frame(height: min(CGFloat(files.count) * S(20) + 22, 170)).background(Theme.field, in: Theme.shape)
            if trash { say("Servers go on accepting \(one ? "it" : "them"). Remove \(one ? "it" : "them") there too if you can.") }
            HStack(spacing: 8) {
                Spacer()
                Button("Cancel") { dismiss() }.buttonStyle(MainButton(strong: false)).keyboardShortcut(.cancelAction)
                if trash { Button("Move to Trash") { dismiss(); Task { await clean.trash() } }.buttonStyle(MainButton()) }
                else { Button("Protect") { dismiss(); Task { await clean.protect() } }.buttonStyle(MainButton()).keyboardShortcut(.defaultAction) }
            }
        }
        .padding(22).frame(width: 460).background(Theme.paper)
        .onAppear { files = trash ? clean.keys : clean.protectable }
    }
    private func say(_ t: String) -> some View { Text(t).font(.ui(size: 13)).foregroundStyle(Theme.soft).fixedSize(horizontal: false, vertical: true) }
}
