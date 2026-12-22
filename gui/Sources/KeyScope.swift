import SwiftUI

// MARK: - Where a key can be used

/// Every project, some, or only the one it was opened from; and what happens anywhere else (`--only`, `--elsewhere`).
/// The canvas's "Key scopes" board. The same choice in Add key, the full form, Edit, and the key page.
struct KeyScopeChoice: View {
    @Binding var scope: String           // all | some | here
    @Binding var folders: Set<String>    // full paths, for some
    @Binding var elsewhere: String       // never | touch-id
    var here: String?                    // the project it was opened from, a full path
    var keyName: String
    var variables: [String]              // what it arrives as, for the sentence
    var adding = true                    // the CLI line: add or edit
    var compact = false                  // the key page's half-width panel: no help under each choice
    var showTitle = true
    @EnvironmentObject var store: TokenStore
    @State private var refused: String? // a folder that can't be chosen, and why

    /// `--only` takes folders separated by commas, so a folder with one in its name can't be named there.
    static func usable(_ path: String) -> Bool { !path.contains(",") }

    struct Option { let id: String, title: String, help: String }

    private var options: [Option] {
        [Option(id: "all", title: "Every project", help: "Any folder, for its commands."),
         Option(id: "some", title: "Some projects", help: "These folders and their worktrees.")]
            + (here.flatMap { Self.usable($0) ? $0 : nil }.map { [Option(id: "here", title: "Only \(Folder.name(Folder.short($0)))", help: "\(Folder.short($0)) and its worktrees.")] } ?? [])
    }

    /// Known projects, then whatever is chosen already.
    private var choices: [String] {
        let known = store.projects.filter { $0.kind == "folder" }.map { Folder.full($0.path) }
        return Array(Set(known + folders + [here].compactMap { $0 })).sorted()
    }

    /// The folders it goes to, as chosen.
    var dirs: [String] { scope == "here" ? [here].compactMap { $0 } : scope == "some" ? folders.sorted() : [] }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            if showTitle { Text("Where can it be used?").font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink) }
            HStack(alignment: .top, spacing: 8) {
                ForEach(options, id: \.id) { o in card(o) }
            }
            .accessibilityElement(children: .contain).accessibilityLabel("Where can it be used")
            if scope == "some" {
                folderChips
                if let r = refused { Text(r).font(.ui(size: 12)).foregroundStyle(Palette.amber).fixedSize(horizontal: false, vertical: true) }
            }
            if scope != "all" {
                HStack(spacing: 8) {
                    Text("Anywhere else").font(.ui(size: 12.5)).foregroundStyle(Palette.soft)
                    SettingsChoice(options: [("never", "Never"), ("touch-id", "Touch ID each time")], value: $elsewhere)
                    Spacer(minLength: 0)
                }
            }
            sentence
        }
    }

    private func card(_ o: Option) -> some View {
        let on = scope == o.id
        return Button { scope = o.id } label: {
            VStack(alignment: .leading, spacing: 3) {
                Text(o.title).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.middle)
                if !compact {
                    Text(o.help).font(.ui(size: 11.5)).foregroundStyle(Palette.faint).lineLimit(2).fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(.horizontal, 12).padding(.vertical, compact ? 8 : 10)
            .frame(maxWidth: .infinity, alignment: .topLeading)
            .background(Palette.box, in: RoundedRectangle(cornerRadius: 9, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 9, style: .continuous).strokeBorder(on ? Palette.mintFill : Palette.separator, lineWidth: on ? 2 : 1))
            .contentShape(RoundedRectangle(cornerRadius: 9, style: .continuous))
        }
        .buttonStyle(.plain)
        .accessibilityLabel(o.title).accessibilityHint(o.help)
        .accessibilityAddTraits(on ? [.isButton, .isSelected] : .isButton)
    }

    private var folderChips: some View {
        FlowLayout(spacing: 6) {
            ForEach(choices, id: \.self) { f in
                let on = folders.contains(f), ok = Self.usable(f)
                Button { if on { folders.remove(f) } else if ok { folders.insert(f) } } label: {
                    Text((on ? "✓ " : "") + Folder.name(Folder.short(f))).font(.system(size: 12 * Theme.scale, design: .monospaced))
                        .foregroundStyle(on ? Palette.ink : Palette.faint)
                        .padding(.horizontal, 10).frame(height: S(26))
                        .background(on ? Palette.mintBg : .clear, in: Capsule())
                        .overlay(Capsule().strokeBorder(on ? Palette.mintFill : Palette.separator))
                        .contentShape(Capsule())
                }
                .buttonStyle(.plain).disabled(!ok && !on).help(ok ? Folder.short(f) : "\(Folder.short(f)) has a comma in its name, which ocluso can't take as a folder here")
                .accessibilityAddTraits(on ? [.isButton, .isSelected] : .isButton)
            }
            Button {
                guard let u = AppCommands.chooseProject() else { return }
                if Self.usable(u.path) { folders.insert(u.path); refused = nil } else { refused = "\(Folder.name(Folder.short(u.path))) has a comma in its name, so it can't be chosen. Rename the folder to use it here." }
            } label: {
                Text("+ Folder…").font(.ui(size: 12)).foregroundStyle(Palette.mint).padding(.horizontal, 10).frame(height: S(26))
                    .overlay(Capsule().strokeBorder(Palette.separator, style: StrokeStyle(lineWidth: 1, dash: [3, 2])))
                    .contentShape(Capsule())
            }
            .buttonStyle(.plain)
        }
    }

    /// What will happen, in one sentence; the key it stands in for; and the same as a command.
    private var sentence: some View {
        let names = dirs.map { Folder.name(Folder.short($0)) }
        let name = keyName.isEmpty ? "The key" : keyName
        let what: String = scope == "all" ? "\(name) goes to its commands in any folder."
            : names.isEmpty ? "Choose at least one folder."
            : "\(name) goes only to \(names.formatted(.list(type: .and))). Anywhere else it " + (elsewhere == "never" ? "is refused, also with ocluso run -t." : "needs Touch ID each time.")
        return VStack(alignment: .leading, spacing: 4) {
            Text(what).font(.ui(size: 12.5)).foregroundStyle(Palette.ink)
            if scope != "all", !names.isEmpty, let s = standsIn { Text(s).font(.ui(size: 12)).foregroundStyle(Palette.soft) }
            Text(cli).font(.system(size: 11 * Theme.scale, design: .monospaced)).foregroundStyle(Palette.faint).lineLimit(2).textSelection(.enabled)
        }
        .fixedSize(horizontal: false, vertical: true)
        .padding(.horizontal, 12).padding(.vertical, 10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Palette.field, in: RoundedRectangle(cornerRadius: 9, style: .continuous))
    }

    /// Keys for every project that give the same variable: in these folders this one takes their place.
    private var standsIn: String? {
        let others = store.tokens.filter { t in t.name != keyName && (t.only ?? []).isEmpty && !Set(t.env ?? [t.name]).isDisjoint(with: variables) }
        guard let o = others.first, let v = Set(o.env ?? [o.name]).intersection(variables).sorted().first else { return nil }
        return "\(o.name) stays $\(v) everywhere else."
    }

    private var cli: String {
        let n = keyName.isEmpty ? "NAME" : keyName
        if scope == "all" { return adding ? "ocluso add \(n)" : "ocluso edit \(n) --everywhere" }
        let d = dirs.isEmpty ? "DIR" : Self.shellWord(dirs.map(Folder.short).joined(separator: ","))
        return "ocluso \(adding ? "add" : "edit") \(n) --only \(d)" + (elsewhere == "touch-id" ? " --elsewhere touch-id" : "")
    }

    /// One word for a shell: as it is when that is safe, else in single quotes. ocluso expands ~ itself.
    static func shellWord(_ s: String) -> String {
        s.range(of: "^[A-Za-z0-9~/._@+,][A-Za-z0-9~/._@+,-]*$", options: .regularExpression) != nil ? s : "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    /// The arguments for `ocluso add` or `edit`, or none when nothing changed from `was` (an edit).
    static func args(scope: String, dirs: [String], elsewhere: String, was: Token? = nil) -> [String] {
        let wasDirs = Set((was?.only ?? []).map(Folder.full)), wasElse = was?.elsewhere == "touch-id" ? "touch-id" : "never"
        if scope == "all" { return wasDirs.isEmpty ? [] : ["--everywhere"] }
        let dirs = dirs.filter(usable)
        guard !dirs.isEmpty else { return [] }
        if was != nil, Set(dirs.map(Folder.full)) == wasDirs, elsewhere == wasElse { return [] }
        return ["--only", dirs.joined(separator: ","), "--elsewhere", elsewhere]
    }
}
