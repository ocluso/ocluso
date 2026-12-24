import SwiftUI

/// Mirrors `ocluso convert FILE --json` (never contains a value).
struct ConvertResponse: Codable {
    struct Change: Codable, Identifiable, Hashable {
        var id: String { "\(`var`)|\(line ?? 0)" }
        var `var`: String
        var line: Int?
        var action: String // store | reuse | add | keep
        var token: String?
        var reason: String?
        var grant: Bool? // gives this folder's code a key it did not have
        var hazard: String? // what breaks if this line becomes a reference
        var risky: Bool { hazard?.isEmpty == false }
        var ready: Bool { action == "store" || action == "reuse" }
    }
    struct File: Codable {
        var file: String
        var changes: [Change]?
        var in_git: Bool?
        var error: String?
        var done: Bool?
        var hazards: [String]?
        var trust: String? // "trusted" once its references may be used
        var notes: [String]?
        var change: FileChange? // what happens to the file, or did
    }
    var files: [File]
    var start: String? // how the app is started, if that is certain
    var shim: String?  // a command that then gets this folder's keys by itself
    var next: [String]? // afterwards: how to start the app, or what to approve first
}

/// Swaps the keys in a .env file for their names. The CLI does the work; this
/// view never sees a value.
struct ConvertView: View {
    let url: URL
    @EnvironmentObject var store: TokenStore
    @Environment(\.dismiss) private var dismiss
    @State private var plan: ConvertResponse?
    @State private var chosen: Set<String> = []
    @State private var link = true // let the app's usual command get the keys
    @State private var error: String?
    @State private var working = false
    @State private var done = false
    @State private var change: FileChange? // for what is ticked

    private var file: ConvertResponse.File? { plan?.files.first }
    private var changes: [ConvertResponse.Change] {
        let order = ["store": 0, "reuse": 1, "add": 2]
        return (file?.changes ?? []).sorted { (order[$0.action] ?? 3, $0.line ?? 0) < (order[$1.action] ?? 3, $1.line ?? 0) }
    }
    private var name: String { url.lastPathComponent }
    private var missing: Int { changes.filter { $0.action == "add" }.count }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            SheetTop(title: done ? "\(name) is converted" : "Convert \(Folder.short(url.path))", same: "Ocluso convert \(name)", intro: done ? nil : "Keys move into Ocluso; the file keeps only names. Values that aren't secrets stay as they are.")
            if plan != nil {
                if done { finished } else {
                    Text(changes.contains(where: \.ready) ? "Each key moves into Ocluso, and its line keeps only the name. Everything else in the file stays the same."
                         : (changes.isEmpty ? "There are no plain keys in this file." : (missing > 0 ? "These lines have no value yet. Add each key, and its line will point at it." : "There is nothing to convert here.")))
                        .foregroundStyle(Theme.soft).fixedSize(horizontal: false, vertical: true)
                }
                if !done { hazards }
                if !changes.isEmpty { list }
                if let c = change, !c.lines.isEmpty { ChangeView(path: url.path, change: c, maxHeight: 220) }
                if !done, let s = plan?.shim, !s.isEmpty, changes.contains(where: \.ready) {
                    Toggle(isOn: $link) {
                        VStack(alignment: .leading, spacing: 1) {
                            Text("Let \(Outside.name(s)) get these keys by itself")
                            Text("Ocluso then starts \(Outside.name(s)) for you, and hands over keys only in folders you approved.").font(.ui(size: 11.5)).foregroundStyle(Theme.soft).fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    .toggleStyle(.checkbox).disabled(working)
                }
                if file?.in_git == true, changes.contains(where: { $0.action == "store" }) {
                    Text("Git has this file, so its history keeps the old keys. Replace them at their providers afterwards.").foregroundStyle(Theme.warn).fixedSize(horizontal: false, vertical: true)
                }
            } else if error == nil {
                ProgressView().frame(maxWidth: .infinity, minHeight: 80)
            }
            if let e = error { InlineError(text: e) }
            HStack(spacing: 8) {
                if working { ProgressView().controlSize(.small) }
                Spacer()
                let ready = changes.contains(where: \.ready)
                Button(done || !ready ? "Done" : "Cancel") { dismiss() }.keyboardShortcut(.cancelAction).buttonStyle(MainButton(strong: false)).disabled(working)
                if !done, ready { Button("Convert \(Fmt.count(chosen.count, "key"))") { Task { await convert() } }.keyboardShortcut(.defaultAction).buttonStyle(MainButton()).disabled(working || chosen.isEmpty || file?.error != nil) }
            }
            .controlSize(.large)
        }
        .font(.ui(size: 13)).foregroundStyle(Theme.ink)
        .padding(22).frame(width: 660).fixedSize(horizontal: false, vertical: true).background(Theme.paper)
        .interactiveDismissDisabled(working)
        .task { await load() }
        .task(id: chosen) { await preview() }
    }

    /// The file as it will be with what is ticked now.
    private func preview() async {
        guard plan != nil, !done, !working else { return }
        guard !chosen.isEmpty else { change = nil; return }
        try? await Task.sleep(for: .milliseconds(150)) // several ticks in a row are one question
        guard !Task.isCancelled else { return }
        let r = await CLI.run(["convert", url.path, "--only", chosen.sorted().joined(separator: ","), "--dry-run", "--json"])
        guard !Task.isCancelled, !done, !working, let d = decode(r) else { return }
        change = d.files.first?.change
    }

    /// What converting could break, before anything is done.
    @ViewBuilder private var hazards: some View {
        let h = Array(Set(file?.hazards ?? [])).sorted()
        if !h.isEmpty {
            HStack(alignment: .top, spacing: 10) {
                Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(Theme.warn).accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 4) {
                    Text("This could break something. Those lines are left out unless you tick them.").fontWeight(.semibold)
                    ForEach(h.prefix(4), id: \.self) { Text(KeyWords.sentence(Outside.shorten($0, 260))).foregroundStyle(Theme.soft) }
                    if h.count > 4 { Text("and \(h.count - 4) more").foregroundStyle(Theme.soft) }
                }
                .fixedSize(horizontal: false, vertical: true)
            }
            .padding(12).frame(maxWidth: .infinity, alignment: .leading)
            .background(Theme.warn.opacity(0.09), in: Theme.shape)
        }
    }

    private var list: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 10) { ForEach(changes) { row($0) } }
                .padding(14).frame(maxWidth: .infinity, alignment: .leading)
        }
        .frame(height: min(CGFloat(changes.count) * 44 + 20, change == nil ? 284 : 196))
        .background(Theme.raised, in: Theme.shape)
        .overlay(Theme.shape.strokeBorder(Theme.line))
    }

    private func row(_ c: ConvertResponse.Change) -> some View {
        HStack(alignment: .center, spacing: 10) {
            if c.ready, !done {
                Toggle(c.var, isOn: Binding(get: { chosen.contains(c.var) }, set: { if $0 { chosen.insert(c.var) } else { chosen.remove(c.var) } })).labelsHidden().toggleStyle(.checkbox).disabled(working).frame(width: 16)
            } else {
                let moved = done && c.ready
                Image(systemName: moved ? "checkmark" : (c.action == "add" ? "plus" : "minus")).font(.ui(size: 11, weight: .bold)).foregroundStyle(moved ? Theme.good : (c.action == "add" ? Theme.warn : Theme.soft)).frame(width: 16).accessibilityHidden(true)
            }
            VStack(alignment: .leading, spacing: 1) {
                Text(c.var).font(.ui(size: 13, weight: .semibold, design: .monospaced)).lineLimit(1).truncationMode(.middle)
                Text(words(c)).font(.ui(size: 11.5)).foregroundStyle((c.grant == true || c.risky) && !done ? Theme.warn : Theme.soft).lineLimit(2).help(words(c))
            }
            Spacer(minLength: 6)
            if c.action == "add" { Button("Add key…") { store.sheet = .addFor(name: c.token.flatMap { $0.isEmpty ? nil : $0 } ?? c.var, file: url) }.buttonStyle(PillButton()).disabled(working) }
        }
    }

    @ViewBuilder private var finished: some View {
        // The CLI knows how this app starts, and whether something has to be approved first.
        let lines = (plan?.next ?? []).filter { !$0.isEmpty }
        let waiting = file?.trust != nil && file?.trust != "trusted"
        if waiting { Text("The keys are stored, but this file isn't approved yet, so your app doesn't get them.").foregroundStyle(Theme.warn).fixedSize(horizontal: false, vertical: true) }
        ForEach(lines, id: \.self) { l in
            if let at = l.range(of: #":\s+(?=(cd |ocluso ))|^Start the app( as usual)?:\s+"#, options: .regularExpression) {
                Text(KeyWords.sentence(String(l[..<at.upperBound]).trimmingCharacters(in: .whitespaces)))
                CommandSnippet(command: String(l[at.upperBound...]))
            } else {
                Text(l).foregroundStyle(Theme.soft).fixedSize(horizontal: false, vertical: true)
            }
        }
        if lines.isEmpty, !waiting {
            Text("Start your app like this from now on:")
            CommandSnippet(command: "ocluso run -- YOUR COMMAND")
        }
        ForEach(file?.notes ?? [], id: \.self) { n in if !lines.contains(n) { Text(n).foregroundStyle(Theme.soft).fixedSize(horizontal: false, vertical: true) } }
        if missing > 0 { Text("\(Fmt.count(missing, "line")) still \(missing == 1 ? "has" : "have") no key.").foregroundStyle(Theme.warn) }
    }

    private func words(_ c: ConvertResponse.Change) -> String {
        let why = c.reason.flatMap { $0.isEmpty ? nil : $0 }
        if c.risky, c.ready, !done { return "Could break: " + Outside.shorten(c.hazard ?? "", 160) }
        let named = c.token.flatMap { $0.isEmpty || $0 == c.var ? nil : " as \($0)" } ?? ""
        switch c.action {
        case "store": return (done ? "Now in Ocluso" : "Moves into Ocluso") + named
        case "reuse" where c.grant == true: return "This folder's code gets your stored \(c.token ?? c.var)"
        case "reuse": return "Already in Ocluso" + named
        case "add": return "No value yet"
        default: return "Stays: \(why ?? "not a key")"
        }
    }

    private func decode(_ r: CLI.Result) -> ConvertResponse? { r.json(ConvertResponse.self) }

    private func load() async {
        let r = await CLI.run(["convert", url.path, "--dry-run", "--json"])
        guard let d = decode(r) else { error = r.message; return }
        plan = d
        error = d.files.first?.error.flatMap { $0.isEmpty ? nil : $0 }.map(KeyWords.sentence)
        // An empty line may ask for any key by its name, so giving it one of
        // yours is a separate yes, unless you just added the key for that line.
        let mine = store.addedFor[url.path] ?? []
        chosen = Set(changes.filter { $0.ready && !$0.risky && ($0.grant != true || mine.contains($0.token ?? "")) }.map(\.var))
    }

    /// Does exactly what is ticked.
    private func convert() async {
        working = true
        defer { working = false }
        error = nil
        let r = await store.perform(["convert", url.path, "--only", chosen.sorted().joined(separator: ","), "--yes", "--json"] + (link ? [] : ["--no-shim"]))
        let after = decode(r)
        let problem = after?.files.first?.error.flatMap { $0.isEmpty ? nil : $0 }
        guard r.ok, let after, !after.files.isEmpty, problem == nil else {
            await load() // some keys may be stored already; the file is changed completely or not at all
            error = problem.map(KeyWords.sentence) ?? r.message
            return
        }
        let untouched = (file?.changes ?? []).filter { !chosen.contains($0.var) }.map { c in var c = c; if c.ready { c.action = "keep"; c.reason = "you left it out" }; return c }
        plan = after
        plan?.files[0].changes = (after.files.first?.changes ?? []) + untouched
        change = after.files.first?.change ?? change
        done = true
        store.addedFor[url.path] = nil
        await store.refreshReports()
    }
}
