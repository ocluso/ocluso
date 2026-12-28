import SwiftUI

/// Mirrors a file in `ocluso keep --find --json` and `keep FILE --dry-run --json`. It never holds the key.
struct KeyFound: Codable, Identifiable, Hashable {
    var id: String { path }
    var path: String
    var kind: String
    var label: String
    var id_: String?
    var name: String
    var ends: Date?
    var added: Date?
    var locked: Bool?
    var print: String?
    var site: String?
    var copies: [String]?
    var stored: String?
    var delete: [String]? // only in a plan
    var stays: String?
    var stubs: [String]? // of these, where the public half of an SSH key stays
    var sum: String?
    var use: Use? // SSH keys: who uses it, as far as anybody can tell
    struct Use: Codable, Hashable { var hosts: [String]?; var auto: Bool?; var tool: String?; var loose: Bool?; var named: [String]? }

    private enum CodingKeys: String, CodingKey { case path, kind, label, id_ = "id", name, ends, added, locked, print, site, copies, stored, delete, stays, stubs, sum, use }

    var file: String { (path as NSString).lastPathComponent }
    var folder: String { Folder.name((path as NSString).deletingLastPathComponent) }
    var isSSH: Bool { kind == "ssh" }
    /// Any program can use it as it lies there.
    var open: Bool { locked != true || stored != nil }
}
struct FoundResponse: Codable { var files: [KeyFound]; var unreadable: [String]? }

/// What a kept key file is, from `ocluso list --json`.
struct KeyFileInfo: Codable, Hashable {
    var kind: String
    var label: String
    var file: String
    var from: String?
    var id: String?
    var pub: String?
    var print: String?
    var backup: String?
    var isSSH: Bool { pub?.isEmpty == false }
    static func symbol(_ kind: String) -> String {
        switch kind {
        case "ssh", "putty": return "key.horizontal"
        case "apple": return "apple.logo"
        case "google": return "cloud"
        case "github-app": return "chevron.left.forwardslash.chevron.right"
        case "certificate", "bundle": return "checkmark.seal"
        case "keystore": return "signature"
        default: return "doc.badge.ellipsis"
        }
    }
}

/// Notices files that land in Downloads. Opening the folder makes macOS ask the user once, so it only happens when they chose it.
@MainActor final class DownloadsWatch {
    static let shared = DownloadsWatch()
    static let folder = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Downloads")
    private var source: DispatchSourceFileSystemObject?
    private var pending: Task<Void, Never>?

    func update(on: Bool) {
        source?.cancel()
        source = nil
        guard on else { return }
        let fd = open(Self.folder.path, O_EVTONLY)
        guard fd >= 0 else { return }
        let s = DispatchSource.makeFileSystemObjectSource(fileDescriptor: fd, eventMask: .write, queue: .main)
        s.setEventHandler { MainActor.assumeIsolated { DownloadsWatch.shared.changed() } }
        s.setCancelHandler { close(fd) }
        s.resume()
        source = s
    }

    /// A browser writes a download in several steps.
    private func changed() {
        pending?.cancel()
        pending = Task { try? await Task.sleep(for: .seconds(1.5)); if !Task.isCancelled { await TokenStore.shared.refreshKeyFiles(news: true) } }
    }
}

extension TokenStore {
    var downloads: [KeyFound] { keyFiles.filter { !$0.path.contains("/.ssh/") } }
    /// SSH keys lying in ~/.ssh that any program could copy and use.
    var openSSH: [KeyFound] { keyFiles.filter { $0.path.contains("/.ssh/") && $0.open } }
    /// What belongs on Clean up: those, and every key file in Downloads.
    var looseFiles: [KeyFound] { keyFiles.filter { $0.open || !$0.path.contains("/.ssh/") } }

    func refreshKeyFiles(news: Bool = false) async {
        let home = FileManager.default.homeDirectoryForCurrentUser
        var dirs = [home.appendingPathComponent(".ssh").path]
        if watchDownloads { dirs.append(DownloadsWatch.folder.path) }
        let r = await CLI.run(["keep", "--find"] + dirs + ["--json"], timeout: 20)
        guard let answer = r.json(FoundResponse.self) else { return } // an older CLI
        if answer.files != keyFiles { keyFiles = answer.files }
        guard watchDownloads, answer.unreadable?.isEmpty != false else { knownDownloads = nil; return }
        // Only what came after a first good look is news. Until then, nothing is done by itself.
        let before = knownDownloads
        knownDownloads = Set(downloads.map(\.path))
        guard news, let before else { return }
        for f in downloads where !before.contains(f.path) && f.stored == nil {
            if autoKeep, f.locked != true, !f.isSSH, f.kind != "aws-csv" { await keepByItself(f); continue }
            Notifier.post(id: "file-" + f.path, title: "A key landed in Downloads", body: "\(Outside.name(f.file, max: 60)), \(f.label). Any program can read it.", file: f.path)
        }
    }

    /// Stores a key file without questions and says so. Undo is one button on its page.
    func keepByItself(_ f: KeyFound) async {
        let r = await perform(["keep", f.path, "--yes", "--json"])
        await refreshKeyFiles()
        guard r.ok else { return failed(r.message) }
        succeeded("Stored \(f.name), and the file is gone")
        Notifier.post(id: "file-" + f.path, title: "\(f.label) stored", body: "\(Outside.name(f.file, max: 60)) is in Ocluso as \(f.name), and no longer in Downloads.", token: f.name)
    }
}

/// One key file: what Ocluso read from it, already filled in, to confirm.
struct KeepView: View {
    let path: String
    var replacing: Token?
    @EnvironmentObject var store: TokenStore
    @Environment(\.dismiss) private var dismiss
    @State private var plan: KeyFound?
    @State private var name = ""
    @State private var agents = false
    @State private var remind = true
    @State private var passphrase = ""
    @State private var backup = ""
    @State private var backupAgain = ""
    @State private var error: String?
    @State private var working = false
    @FocusState private var field: Field?
    private enum Field { case name, passphrase, backup, again }
    private struct Result: Decodable { var name: String; var stays: String?; var warnings: [String]? }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            SheetTop(title: replacing.map { "Replace \($0.name)" } ?? "Store this key and clean up", same: "ocluso keep \(Folder.short(path))" + (replacing.map { " --replace \($0.name)" } ?? ""), intro: (path as NSString).lastPathComponent)
            if let p = plan { facts(p) } else if error == nil { ProgressView().frame(maxWidth: .infinity, minHeight: 80) }
            if let e = error { InlineError(text: e) }
            HStack(spacing: 8) {
                if working { ProgressView().controlSize(.small) }
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction).buttonStyle(MainButton(strong: false)).disabled(working)
                if let p = plan {
                    Button(p.delete?.isEmpty == false ? "Store and clean up" : "Store") { Task { await keep(p) } }.keyboardShortcut(.defaultAction).buttonStyle(MainButton())
                        .disabled(working || name.isEmpty || p.isSSH && p.locked == true && passphrase.isEmpty || backup != backupAgain)
                }
            }
        }
        .font(.ui(size: 13)).foregroundStyle(Theme.ink)
        .padding(24).frame(width: S(540)).fixedSize(horizontal: false, vertical: true).background(Theme.paper)
        .interactiveDismissDisabled(working)
        .task { await load() }
    }

    private func facts(_ p: KeyFound) -> some View {
        VStack(spacing: 0) {
            row("Kind") {
                Text(p.label + (p.id_.map { " " + Outside.text($0, max: 60) } ?? ""))
                if let s = p.site, !s.isEmpty { note("downloaded from \(Outside.text(s, max: 60))") }
                if let f = p.print, !f.isEmpty { Text(f).font(.ui(size: 11.5, design: .monospaced)).foregroundStyle(Theme.soft).textSelection(.enabled) }
            }
            row("Runs out") {
                if let e = p.ends { Text(Fmt.long(e)); note("read from the file") } else {
                    Text(p.kind == "aws-csv" ? "When you cancel it" : "No end date in this file")
                    if p.kind != "aws-csv", replacing == nil { Toggle("Remind me to replace it in a year", isOn: $remind).toggleStyle(.checkbox) }
                }
            }
            if p.kind != "aws-csv", replacing == nil, p.stored == nil {
                row("Name") { TextField("Name", text: $name).focused($field, equals: .name).modifier(FieldLook(on: field == .name)).frame(maxWidth: S(300)) }
            }
            if replacing == nil, p.stored == nil {
                row("AI agents") {
                    Picker("", selection: $agents) { Text("Can't use it").tag(false); Text("Can use it").tag(true) }.pickerStyle(.segmented).labelsHidden().fixedSize()
                    note(p.isSSH ? "An agent that can use it may push and sign in to your servers. It never gets the key." : "An agent that can use it gets the file while its command runs.")
                }
            }
            if p.isSSH, p.locked == true {
                row("Passphrase") {
                    SecureField("Passphrase", text: $passphrase, prompt: Text("The one this key has now")).focused($field, equals: .passphrase).modifier(FieldLook(on: field == .passphrase)).frame(maxWidth: S(300))
                    note("Needed once. From then on your keychain protects the key.")
                }
            }
            if p.isSSH, p.stored == nil, replacing == nil {
                row("Spare copy") {
                    SecureField("Passphrase for a spare copy", text: $backup, prompt: Text("A passphrase, or leave empty")).focused($field, equals: .backup).modifier(FieldLook(on: field == .backup)).frame(maxWidth: S(300))
                    if !backup.isEmpty { SecureField("The same again", text: $backupAgain, prompt: Text("The same again")).focused($field, equals: .again).modifier(FieldLook(on: field == .again)).frame(maxWidth: S(300)) }
                    note("In case your keychain is ever lost. Any ssh can read it with this passphrase.")
                }
            }
            row("Then") {
                if p.isSSH { Text("ssh and git work as before. They ask Ocluso to sign, and no program gets the key.").fixedSize(horizontal: false, vertical: true) }
                if let d = p.delete, !d.isEmpty {
                    ForEach(d, id: \.self) { f in
                        HStack(alignment: .firstTextBaseline, spacing: 6) {
                            Text(p.stubs?.contains(f) == true ? "Leaves only the public half in" : "Deletes").foregroundStyle(Theme.soft).fixedSize()
                            Text(Folder.short(f)).font(.ui(size: 13, design: .monospaced)).lineLimit(1).truncationMode(.middle)
                        }
                    }
                    note(p.isSSH ? "Time Machine may still have a copy." : "Time Machine or your browser may still have a copy.")
                }
                if let s = p.stays, !s.isEmpty { Text("Stays on disk: \(Outside.text(s, max: 160)).").foregroundStyle(Theme.warn).fixedSize(horizontal: false, vertical: true) }
            }
        }
        .disabled(working)
    }

    private func row(_ title: String, @ViewBuilder content: () -> some View) -> some View {
        VStack(spacing: 0) {
            Hairline()
            HStack(alignment: .firstTextBaseline, spacing: 12) {
                Text(title).foregroundStyle(Theme.soft).frame(width: S(88), alignment: .leading)
                VStack(alignment: .leading, spacing: 4) { content() }.frame(maxWidth: .infinity, alignment: .leading)
            }
            .padding(.vertical, 12)
        }
    }
    private func note(_ s: String) -> some View { Text(s).font(.ui(size: 11.5)).foregroundStyle(Theme.faint).fixedSize(horizontal: false, vertical: true) }

    private func load() async {
        let r = await CLI.run(["keep", path] + (replacing.map { ["--replace", $0.name] } ?? []) + ["--dry-run", "--json"])
        guard let p = r.json(FoundResponse.self)?.files.first else { error = r.message; return }
        plan = p
        name = p.stored ?? p.name
        agents = p.isSSH || p.kind == "aws-csv"
        if p.isSSH, p.locked == true { field = .passphrase }
    }

    private func keep(_ p: KeyFound) async {
        working = true
        defer { working = false }
        error = nil
        var args = ["keep", path, "--yes", "--json"]
        if let t = replacing { args += ["--replace", t.name] } else if p.stored == nil {
            if name != p.name, p.kind != "aws-csv" { args += ["--name", name] }
            args.append(agents ? "--agents" : "--no-agents")
            if remind, p.ends == nil, p.kind != "aws-csv" { args += ["--remind", "365d"] }
        }
        var input: String?
        if p.isSSH {
            args.append("--stdin")
            input = (try? JSONEncoder().encode(["passphrase": passphrase, "backup": backup])).map { String(decoding: $0, as: UTF8.self) }
        }
        let r = await store.perform(args, stdin: input)
        guard r.ok, let done = r.json(Result.self) else { error = r.message; return }
        passphrase = ""
        backup = ""
        backupAgain = ""
        await store.refreshKeyFiles()
        let more = (done.warnings ?? []) + [done.stays.flatMap { $0.isEmpty ? nil : "The file stays on disk: \($0)." }].compactMap { $0 }
        if more.isEmpty { store.succeeded("\(done.name) is in Ocluso") } else { store.failed("\(done.name) is in Ocluso. " + more.map { Outside.text($0, max: 240) }.joined(separator: " ")) }
        dismiss()
        Nav.shared.open(.key(done.name))
    }
}
