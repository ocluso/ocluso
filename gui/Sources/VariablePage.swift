import SwiftUI

/// Mirrors `ocluso which VARIABLE --json`: which key each folder gets for a variable, and why.
struct WhichResponse: Codable, Equatable {
    struct Key: Codable, Hashable { var name: String; var commands: [String]?; var only: [String]?; var elsewhere: String? }
    struct Get: Codable, Hashable {
        var key: String
        var why: String // use | env | only | ocluso.toml | everywhere
        var at: String?
        var status: String // given | touch-id | refused | missing
        var commands: [String]?
        var run: Bool?
        var by_name: Bool?
    }
    struct Folder: Codable, Hashable, Identifiable { var id: String { folder ?? "" }; var folder: String?; var gets: [Get]; var kept_out: [String]? }
    var variable: String
    var keys: [Key]
    var folders: [Folder]
    var any_other: Folder
}

/// Mirrors `ocluso use --json`: the choices that hold in a folder.
struct UsesResponse: Codable, Equatable {
    struct Choice: Codable, Hashable {
        var usual: String // the variable or key it was made for
        var key: String
        var variables: [String]
        var set_in: String? // the folder it was made in, if that is one above
    }
    struct Folder: Codable, Hashable { var folder: String; var choices: [Choice] }
    var folders: [Folder]
}

/// What to run so that a folder gets another key for a variable. A choice can be stored for the variable
/// (GITHUB_TOKEN=work) or for a key that gives it (personal=work), and here or in a folder above.
enum UseChange {
    /// `usual` is the key other folders get: AWS accounts are chosen by key, not by variable.
    static func pick(_ key: String, for variable: String, usual: String, choices: [UsesResponse.Choice]) -> [String] {
        let here = choices.filter { $0.set_in == nil && $0.variables.contains(variable) }.map(\.usual)
        // The choice there is changed. One choice is left: two for the same variable would each win for some commands.
        let from = here.first { $0 == variable } ?? here.first { $0 != key } ?? (variable.hasPrefix("AWS_") ? usual : variable)
        return ["use"] + here.filter { $0 != from }.flatMap { ["--remove", $0] } + ["\(from)=\(key)"]
    }

    /// Taking the choice back, in the folder it was made in: nil is this one. No choice: nothing to run.
    static func back(for variable: String, choices: [UsesResponse.Choice]) -> (args: [String], in: String?)? {
        let mine = choices.filter { $0.variables.contains(variable) }
        guard let first = mine.first(where: { $0.set_in == nil }) ?? mine.first else { return nil }
        return (["use"] + mine.filter { $0.set_in == first.set_in }.flatMap { ["--remove", $0.usual] }, first.set_in)
    }
}

/// One variable (canvas "Scopes · variable"): the keys that give it, which one each project gets, and why.
/// Changing it is `ocluso use` in that folder, on this Mac only.
struct VariablePage: View {
    let variable: String
    var preview: WhichResponse?
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @State private var which: WhichResponse?
    @State private var working = false
    @State private var note = ""
    @State private var error: String?

    var body: some View {
        Scroll {
            VStack(alignment: .leading, spacing: 14) {
                VStack(alignment: .leading, spacing: 4) {
                    if let w = which { Text(w.keys.count == 1 ? "1 key gives this variable" : "\(w.keys.count) keys give this variable").font(.ui(size: 12.5)).foregroundStyle(Palette.faint) }
                    HStack(spacing: 8) {
                        Text("$" + variable).font(.mono(size: 23, weight: .semibold)).foregroundStyle(Palette.ink).textSelection(.enabled).accessibilityAddTraits(.isHeader)
                        InfoDot("In order: your choice on this Mac (ocluso use), an approved .env, a key kept to the folder, the approved .ocluso.toml, then your key for every project. A key kept to some projects is refused everywhere else and never falls back to another.")
                    }
                }
                if let w = which {
                    LazyVGrid(columns: [GridItem(.adaptive(minimum: 280), spacing: 10, alignment: .top)], spacing: 10) { ForEach(w.keys, id: \.self) { card($0) } }
                    table(w)
                    if !note.isEmpty { Text(note).font(.ui(size: 12.5, weight: .semibold)).foregroundStyle(Palette.green).textSelection(.enabled) }
                    if let e = error { InlineError(text: e) }
                } else if let e = error { InlineError(text: e) } else { ProgressView().controlSize(.small) }
            }
            .padding(.horizontal, 28).padding(.vertical, 20)
            .frame(maxWidth: S(1120), alignment: .leading).frame(maxWidth: .infinity)
        }
        .task(id: variable) { await load() }
    }

    private func card(_ k: WhichResponse.Key) -> some View {
        let only = (k.only ?? []).map { Folder.name($0) }
        return Button { nav.open(.key(k.name)) } label: {
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 8) {
                    RoundedRectangle(cornerRadius: 2).fill(only.isEmpty ? Palette.bar : Palette.mintFill).frame(width: 9, height: 9)
                    Text(k.name).font(.mono(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.middle)
                    Spacer(minLength: 6)
                    Text(only.isEmpty ? "Every project" : "Only \(AgentPage.names(only, max: 2))").font(.ui(size: 11.5)).foregroundStyle(Palette.soft).lineLimit(1)
                        .padding(.horizontal, 8).padding(.vertical, 2).background(Palette.field, in: Capsule())
                }
                Text(((k.commands ?? []).isEmpty ? "Only with ocluso run" : AgentPage.names(k.commands ?? [])) + (only.isEmpty ? "" : k.elsewhere == "touch-id" ? " \u{00B7} asks elsewhere" : " \u{00B7} refused elsewhere"))
                    .font(.ui(size: 12.5)).foregroundStyle(Palette.soft).lineLimit(1)
            }
            .padding(.horizontal, 14).padding(.vertical, 12).frame(maxWidth: .infinity, alignment: .leading)
            .background(Palette.box, in: Palette.card).overlay(Palette.card.strokeBorder(Palette.separator)).contentShape(Rectangle())
        }
        .buttonStyle(.plain).help("Open \(k.name)")
    }

    private func table(_ w: WhichResponse) -> some View {
        VStack(spacing: 0) {
            HStack(spacing: 12) { Text("Project").frame(width: S(230), alignment: .leading); Text("Gets").frame(width: S(210), alignment: .leading); Text("Because").frame(maxWidth: .infinity, alignment: .leading) }
                .font(.ui(size: 11.5, weight: .semibold)).foregroundStyle(Palette.faint).padding(.vertical, 9)
            ForEach(w.folders) { f in Palette.separator.frame(height: 1); row(f, w) }
            Palette.separator.frame(height: 1)
            row(w.any_other, w)
        }
        .padding(.horizontal, 14).background(Palette.box, in: Palette.card).overlay(Palette.card.strokeBorder(Palette.separator))
    }

    private func row(_ f: WhichResponse.Folder, _ w: WhichResponse) -> some View {
        HStack(alignment: .center, spacing: 12) {
            Group {
                if let p = f.folder { Text(Folder.short(p)).font(.mono(size: 12, weight: .medium)).truncationMode(.middle).help(p) } else { Text("Any other folder").font(.ui(size: 13, weight: .medium)) }
            }
            .lineLimit(1).foregroundStyle(Palette.ink).frame(width: S(230), alignment: .leading)
            Group {
                if let p = f.folder, w.keys.count > 1, let g = f.gets.first { choose(g, in: p, f, w) }
                else if f.gets.isEmpty { Text("Nothing").font(.ui(size: 12.5)).foregroundStyle(Palette.faint) }
                else { VStack(alignment: .leading, spacing: 2) { ForEach(f.gets, id: \.self) { g in Text(g.key).font(.mono(size: 12, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.middle) } } }
            }
            .frame(width: S(210), alignment: .leading)
            Text(because(f)).font(.ui(size: 12.5)).foregroundStyle(f.gets.contains { $0.status != "given" } ? Palette.amber : Palette.soft)
                .fixedSize(horizontal: false, vertical: true).frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(.vertical, 9)
        .accessibilityElement(children: .contain)
    }

    /// The key as a menu: another one for this folder, or back to the usual. A key kept to other folders can't be chosen.
    private func choose(_ g: WhichResponse.Get, in folder: String, _ f: WhichResponse.Folder, _ w: WhichResponse) -> some View {
        let one = f.gets.count == 1 // more: commands get different keys here
        return Menu {
            ForEach(w.keys, id: \.name) { k in
                let out = (f.kept_out ?? []).contains(k.name)
                Button { Task { await use(k.name, usual: usual(w), in: folder) } } label: {
                    if k.name == g.key, one { Label(k.name, systemImage: "checkmark") } else { Text(out ? "\(k.name) (kept to other projects)" : k.name) }
                }
                .disabled(out || k.name == g.key && one)
            }
            if let made = f.gets.first(where: { $0.why == "use" }) { Divider(); Button(made.at == nil || made.at == folder ? "Back to the Usual Key" : "Take Back the Choice in \(Folder.short(made.at!))") { Task { await use(nil, usual: usual(w), in: folder) } } }
        } label: {
            Text(one ? g.key : f.gets.map(\.key).joined(separator: ", ")).font(.mono(size: 12, weight: .semibold)).lineLimit(1).truncationMode(.middle)
        }
        .menuStyle(.borderlessButton).fixedSize(horizontal: false, vertical: true).disabled(working)
        .accessibilityLabel("\(g.key) for \(Folder.name(folder)). Change it")
    }

    /// The key other folders get: the one `ocluso use` replaces.
    private func usual(_ w: WhichResponse) -> String { w.any_other.gets.first?.key ?? w.keys.first { ($0.only ?? []).isEmpty }?.name ?? w.keys[0].name }

    private func because(_ f: WhichResponse.Folder) -> String {
        guard let g = f.gets.first else { return (f.kept_out ?? []).isEmpty ? "No key gives it here." : "\(AgentPage.names(f.kept_out ?? [])) \((f.kept_out ?? []).count == 1 ? "is" : "are") kept to other projects." }
        if f.gets.count > 1 { return f.gets.map { "\($0.key): \(AgentPage.names($0.commands ?? []))" }.joined(separator: "; ") }
        switch g.status {
        case "refused": return "Refused: it is kept to other projects."
        case "touch-id": return "Asks with Touch ID each time: it is kept to other projects."
        case "missing": return "The chosen key is no longer stored, so nothing is given."
        default: break
        }
        let file = g.at.map { ($0 as NSString).lastPathComponent }
        switch g.why {
        case "use": return "Your choice on this Mac."
        case "env": return "The approved \(file ?? ".env") names it."
        case "only": return "Kept to this project."
        case "ocluso.toml": return "The approved .ocluso.toml names it."
        default: return "Your key for every project."
        }
    }

    private func load() async {
        if let preview { which = preview; return }
        let r = await CLI.run(["which", variable, "--json"], timeout: 30)
        if let w = r.json(WhichResponse.self) { which = w; error = nil } else { error = r.message }
    }

    /// Gives the folder `key`, or takes your choice back (nil). What it says afterwards is what `which` says.
    private func use(_ key: String?, usual: String, in folder: String) async {
        working = true
        defer { working = false }
        (note, error) = ("", nil)
        let r = await CLI.run(["use", "--json"], cwd: folder, timeout: 20)
        guard let choices = r.json(UsesResponse.self)?.folders.first?.choices else { error = r.message; return }
        var args: [String], place = folder
        if let key { args = UseChange.pick(key, for: variable, usual: usual, choices: choices) } else {
            guard let b = UseChange.back(for: variable, choices: choices) else { await load(); return }
            (args, place) = (b.args, b.in ?? folder)
        }
        let done = await store.perform(args, cwd: place)
        await load()
        guard done.ok else { error = done.message; return }
        guard let w = which else { return }
        let now = w.folders.first { $0.folder == folder } ?? w.any_other
        let gets = now.gets.map(\.key), name = Folder.name(folder)
        if let key, gets != [key] { error = "\(name) still gets \(gets.isEmpty ? "nothing" : AgentPage.names(gets)). \(because(now))"; return }
        note = "\(name) now gets \(gets.isEmpty ? "nothing" : AgentPage.names(gets)). In a terminal: \(place == folder ? "" : "in \(Folder.short(place)), ")ocluso \(args.joined(separator: " "))"
    }
}
