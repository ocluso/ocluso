import SwiftUI

// MARK: - Add / edit

/// Mirrors `ocluso _detect`: what a pasted key is for. It never repeats the key.
struct DetectResponse: Codable, Equatable {
    var provider: String?
    var label: String?
    var name: String?
    var commands: [String]?
    var taken: String?
    var old: String?
    var source: String? // a reference to this secret manager, not a key
}

struct TokenForm: View {
    enum Mode { case add, edit(Token) }
    let mode: Mode
    var suggestedName = ""
    var embedded = false // on the first-run page, not in a sheet
    var convert: URL? // go back to converting this file afterwards
    var close: (() -> Void)? // in the menu bar panel: goes back to the list
    var done: ((String) -> Void)? // on the first-run page: what comes after
    @EnvironmentObject var store: TokenStore
    @Environment(\.dismiss) private var dismiss

    @State private var name = ""
    @State private var storeChoice = "default"
    @State private var value = ""      // add only; never pre-filled
    @State private var more = false // everything but paste and name
    @State private var found: DetectResponse?
    @State private var foundFor = "" // the text it is about
    @State private var filled = DetectResponse() // what detection put in the fields, so typing is never overwritten
    @FocusState private var pasting: Bool
    @FocusState private var naming: Bool
    @State private var pasted = PasteWatch()
    @State private var elsewhere = false // the value stays in another secret manager
    @State private var reference = ""
    @State private var env = ""
    @State private var provider = "auto"
    @State private var commands = ""
    @State private var commandEnv = ""
    @State private var agentAccess = "all" // all | some | none
    @State private var chosenAgents: Set<String> = []
    @State private var manualExpiry = false
    @State private var expiryDate = Calendar.current.date(byAdding: .day, value: 90, to: Date())!
    @State private var hadManualExpiry = false
    @State private var rotateEvery = 0
    @State private var checkCmd = ""
    @State private var checkURL = ""
    @State private var apiURL = ""
    @State private var note = ""
    @State private var showAdvanced = false
    @State private var error: String?
    @State private var saving = false
    // The Add key sheet, as the canvas draws it
    @State private var offCmds: Set<String> = [] // suggested, then switched off
    @State private var picking = false
    @State private var pickQuery = ""
    @State private var onPath: [String] = []
    @State private var keepIn = "" // keychain | touch | 1password
    @State private var clearClip = true
    @State private var scope = "all" // all | some | here: Where can it be used?
    @State private var scopeFolders: Set<String> = [] // full paths
    @State private var here: String? // the project the sheet was opened from
    @State private var elsewhereMode = "never" // never | touch-id

    private var isAdd: Bool { if case .add = mode { return true }; return false }
    private var existing: Token? { if case .edit(let t) = mode { return t }; return nil }
    private var providers: [String] {
        let all = store.providers.map(\.name)
        return ["auto"] + (all.isEmpty ? [provider].filter { $0 != "auto" && $0 != "none" } : all) + ["none"]
    }
    private var isProfile: Bool { existing?.hasValue == false }

    var body: some View {
        VStack(spacing: 0) {
            if let t = existing, done == nil {
                SheetTop(title: "Edit \(t.name)", same: close == nil ? "ocluso edit \(t.name)" : nil,
                         intro: "What it is called, which commands get it and when it needs care. The value can't be seen or changed here: Replace does that.")
                    .padding([.horizontal, .top], close == nil ? 20 : 16).padding(.bottom, 8)
            } else if done == nil, !canvas { HStack(spacing: 12) {
                ProviderMark(provider: provider == "auto" ? existing?.provider ?? found?.provider : provider, name: name, size: 36)
                VStack(alignment: .leading) {
                    Text(isAdd ? "Add a key" : "Edit \(name)").font(close == nil ? .ui(size: 15, weight: .semibold) : .ui(size: 15, weight: .semibold)).lineLimit(1).truncationMode(.middle)
                    Text(isAdd ? (elsewhere ? "The key stays where it is. Ocluso keeps only the reference." : "It goes straight into \(targetStore).") : "Settings only. To change the key itself, use Replace.")
                        .font(.ui(size: 12.5)).foregroundStyle(Theme.soft)
                }
                Spacer()
            }
            .padding([.horizontal, .top], close == nil ? 20 : 16).padding(.bottom, close == nil ? 8 : 0) }

            if canvas { canvasAdd } else if isAdd, !more { quick } else {
            Form {
                Section("Key") {
                    TextField("Name", text: safeName, prompt: Text("GITHUB_TOKEN"))
                        .disabled(!isAdd)
                    if isAdd, !store.sources.isEmpty {
                        Picker("The key itself", selection: $elsewhere) {
                            Text("I'll paste it").tag(false)
                            Text("Stays in another secret manager").tag(true)
                        }
                    }
                    if isAdd && elsewhere || existing?.isElsewhere == true {
                        TextField("Reference", text: $reference, prompt: Text(store.sources.first { $0.installed == true }?.example ?? store.sources.first?.example ?? "vault://secret/app#token")).font(.body.monospaced())
                        if !store.sources.isEmpty { SourceHint(sources: store.sources, reference: $reference) }
                    } else if isAdd {
                        SecureField("Value", text: secret, prompt: Text("Paste the key"))
                        Picker("Store in", selection: $storeChoice) {
                            Text("Default (\(Token.storeLabel(store.defaultStore)))").tag("default")
                            Text("macOS Keychain").tag("keychain")
                            Text("1Password").tag("1password")
                        }
                    }
                    if let t = existing {
                        LabeledContent("Kept in", value: t.storeLabel)
                    }
                    if isAdd, !store.awsProfiles.isEmpty, convert == nil {
                        Button("Use an AWS profile (SSO) instead…") { store.sheet = .awsProfile }.buttonStyle(.link)
                    }
                    Picker("Provider", selection: $provider) {
                        ForEach(providers, id: \.self) { p in
                            Text(p == "auto" ? "Detect automatically" : (p == "none" ? "None" : ProviderStyle.info(p).label)).tag(p)
                        }
                    }
                    .disabled(isProfile)
                }
                Section {
                    TextField("Arrives as variable", text: $env, prompt: Text(name.isEmpty ? "same as name" : name.uppercased().replacingOccurrences(of: "-", with: "_")))
                    TextField("Different name per command", text: $commandEnv, prompt: Text("gh=GH_TOKEN, glab=GITLAB_TOKEN"))
                    TextField("Goes to commands", text: $commands, prompt: Text("tofu, terraform, gh"))
                    Picker("AI agents", selection: $agentAccess) {
                        Text("All may use it").tag("all")
                        Text("Only some").tag("some")
                        Text("None").tag("none")
                    }
                    if agentAccess == "some" {
                        ForEach(agentChoices, id: \.self) { a in
                            Toggle(Agents.label(a), isOn: Binding(get: { chosenAgents.contains(a) }, set: { if $0 { chosenAgents.insert(a) } else { chosenAgents.remove(a) } }))
                        }
                        Text("Agents are recognised by the name they give themselves. Choose None for keys no agent should ever use.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                } header: { Text("Use") } footer: {
                    Text("These commands get the key by themselves, in every connected terminal. AI agents can run them too, without being shown the key.")
                        .font(.caption).foregroundStyle(.secondary)
                }
                Section("Reminders") {
                    Toggle("Set the date it runs out", isOn: $manualExpiry)
                    if manualExpiry {
                        DatePicker("Runs out", selection: $expiryDate, displayedComponents: .date)
                    } else if let e = existing?.expires_at {
                        LabeledContent("Runs out", value: Fmt.long(e))
                    }
                    Picker("Replace every", selection: $rotateEvery) {
                        Text("No reminder").tag(0)
                        ForEach(rotationChoices, id: \.self) { d in Text("\(d) days").tag(d) }
                    }
                }
                Section {
                    DisclosureGroup("Your own check, self-hosted services", isExpanded: $showAdvanced) {
                        TextField("Check command", text: $checkCmd, prompt: Text("aws sts get-caller-identity"))
                        TextField("Check URL", text: $checkURL, prompt: Text("https://api.vendor.com/v1/me"))
                        TextField("API base URL", text: $apiURL, prompt: Text("GitHub Enterprise / self-hosted GitLab"))
                    }
                    TextField("Note", text: $note, prompt: Text("Optional"))
                }
            }
            .formStyle(.grouped).scrollContentBackground(.hidden)
            }

            HStack {
                if isAdd, !more { Button("More options") { moreOptions() }.buttonStyle(.plain).font(.ui(size: 13, weight: .medium)).foregroundStyle(Theme.accent).disabled(saving) }
                if let e = error, !(isAdd && !more) { InlineError(text: e) }
                Spacer()
                if saving { ProgressView().controlSize(.small) }
                if !embedded { Button("Cancel") { if let close { value = ""; close() } else if let convert { store.sheet = .convert(convert) } else { dismiss() } }.keyboardShortcut(.cancelAction).buttonStyle(MainButton(strong: false)).disabled(saving) }
                Button(canvas ? "Add Key" : isAdd ? (elsewhere || isReference && !more ? "Add" : (close == nil ? "Store in \(targetStore)" : "Store")) : "Save") { Task { await save() } }
                    .keyboardShortcut(.defaultAction)
                    .buttonStyle(MainButton())
                    .disabled(!canSave)
            }
            .padding(.horizontal, canvas ? 24 : 16).padding(.vertical, 16)
        }
        .frame(width: close != nil ? S(348) : canvas ? S(620) : (isAdd && !more ? S(480) : 560), height: isAdd && !more ? nil : 620).fixedSize(horizontal: false, vertical: isAdd && !more)
        .background(Theme.paper)
        .interactiveDismissDisabled(saving)
        .task(id: trimmed) { await detect() }
        .onAppear(perform: load)
    }

    /// Adding a key is a paste: Ocluso works out the rest.
    private var quick: some View {
        VStack(alignment: .leading, spacing: 10) {
            SecureField("Key", text: secret, prompt: Text("Paste the key, or a reference like op://Private/GitHub/token")).focused($pasting).modifier(FieldLook(on: pasting)).accessibilityLabel("Key")
            TextField("Name", text: safeName, prompt: Text("Its name, like GITHUB_TOKEN")).focused($naming).modifier(FieldLook(on: naming)).accessibilityLabel("Name")
            Text(hint).font(.ui(size: 12.5)).foregroundStyle(found?.old != nil ? Theme.warn : Theme.soft).frame(maxWidth: .infinity, minHeight: S(34), alignment: .topLeading).fixedSize(horizontal: false, vertical: true)
            if let e = error { InlineError(text: e) }
        }
        .onSubmit { if canSave { Task { await save() } } }
        .controlSize(.large).padding(.horizontal, close == nil ? 20 : 16).padding(.top, done == nil ? 12 : 20)
        .task { pasting = true; try? await Task.sleep(for: .milliseconds(350)); pasting = pasting || name == suggestedName } // again, for a sheet that replaces another
    }

    /// The window's Add key sheet. The panel, the first run and the full form keep their own look.
    private var canvas: Bool { isAdd && !more && close == nil && !embedded && done == nil }
    private var cmdList: [String] { commands.split { $0 == "," || $0.isWhitespace }.map(String.init) }
    private var keepChoice: Binding<String> {
        let usual = store.defaultStore == "1password" ? "1password" : "keychain"
        return Binding(get: { keepIn.isEmpty ? usual : keepIn }, set: { v in
            keepIn = v
            let place = v == "touch" ? "keychain" : v
            storeChoice = place == usual ? "default" : place
        })
    }

    private var canvasAdd: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text(suggestedName.isEmpty ? "Add a key" : "Add \(suggestedName)").font(.ui(size: 17, weight: .semibold)).foregroundStyle(Palette.ink)
            VStack(alignment: .leading, spacing: 5) {
                Text("The key").font(.ui(size: 12)).foregroundStyle(Palette.faint)
                HStack(spacing: 8) {
                    SecureField("Key", text: secret, prompt: Text("Paste the key, or a reference like op://Private/GitHub/token"))
                        .textFieldStyle(.plain).font(.system(size: 13, design: .monospaced)).focused($pasting).accessibilityLabel("Key")
                    if let d = detectedLine { Text(d.text).font(.ui(size: 12)).foregroundStyle(d.tone).lineLimit(1).fixedSize() }
                }
                .padding(.horizontal, 10).frame(height: 34)
                .background(Palette.window, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(pasting ? Palette.mintFill : Palette.separator, lineWidth: pasting ? 1.5 : 1))
            }
            .padding(.top, 16)
            HStack(alignment: .top, spacing: 12) {
                VStack(alignment: .leading, spacing: 5) {
                    Text("Name").font(.ui(size: 12)).foregroundStyle(Palette.faint)
                    TextField("Name", text: safeName, prompt: Text("GITHUB_TOKEN")).textFieldStyle(.plain).font(.system(size: 13, weight: .medium, design: .monospaced))
                        .focused($naming).accessibilityLabel("Name")
                        .padding(.horizontal, 10).frame(height: 30)
                        .background(Palette.window, in: RoundedRectangle(cornerRadius: 7, style: .continuous))
                        .overlay(RoundedRectangle(cornerRadius: 7, style: .continuous).strokeBorder(naming ? Palette.mintFill : Palette.separator))
                }
                VStack(alignment: .leading, spacing: 5) {
                    Text("Check").font(.ui(size: 12)).foregroundStyle(Palette.faint)
                    Text(checkLine).font(.ui(size: 12.5)).foregroundStyle(Palette.soft).lineLimit(1)
                        .padding(.horizontal, 10).frame(maxWidth: .infinity, minHeight: 30, alignment: .leading)
                        .background(Palette.field, in: RoundedRectangle(cornerRadius: 7, style: .continuous))
                }
            }
            .padding(.top, 12)
            commandsBox.padding(.top, 14)
            whereBox.padding(.top, 14)
            HStack {
                Text("Keep it in").font(.ui(size: 13)).foregroundStyle(Palette.ink)
                Spacer()
                SettingsChoice(options: [("keychain", "Keychain"), ("touch", "Keychain + Touch ID"), ("1password", "1Password")], value: keepChoice)
            }
            .padding(.top, 14)
            HStack {
                Text("AI agents").font(.ui(size: 13)).foregroundStyle(Palette.ink)
                Spacer()
                SettingsChoice(options: [("all", "Can use it"), ("none", "Never")], value: $agentAccess)
            }
            .padding(.top, 10)
            Toggle("Clear the clipboard afterwards", isOn: $clearClip).toggleStyle(.checkbox).tint(Palette.mintFill)
                .font(.ui(size: 13)).foregroundStyle(Palette.soft).padding(.top, 14)
            if let e = error { InlineError(text: e).padding(.top, 10) }
        }
        .padding(.horizontal, 24).padding(.top, 22)
        .onSubmit { if canSave { Task { await save() } } }
        .task { pasting = true; try? await Task.sleep(for: .milliseconds(350)); pasting = pasting || name == suggestedName }
    }

    /// What the paste turned out to be, beside the field.
    private var detectedLine: (text: String, tone: Color)? {
        guard !trimmed.isEmpty, foundFor == trimmed else { return nil }
        if let old = found?.old { return ("An old \(old), already replaced", Palette.amber) }
        if let from = found?.source { return ("Stays in \(from)", Palette.mint) }
        if let l = found?.label { return ("Looks like \(l.first.map { "AEIOU".contains($0) } == true ? "an" : "a") \(l) key", Palette.green) }
        return ("Not a kind ocluso knows", Palette.faint)
    }

    private var checkLine: String {
        if let l = found?.label, foundFor == trimmed, !trimmed.isEmpty { return "Ocluso asks \(l) once it's added" }
        return "Once it's added, where ocluso can"
    }

    private var commandsBox: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline) {
                Text("Commands that get it").font(.ui(size: 12)).foregroundStyle(Palette.faint)
                Spacer()
                if let l = found?.label, foundFor == trimmed, !(found?.commands ?? []).isEmpty { Text("Usual for \(l) keys, if installed").font(.ui(size: 11.5)).foregroundStyle(Palette.faint) }
            }
            FlowLayout(spacing: 6) {
                ForEach(cmdList, id: \.self) { c in
                    let on = !offCmds.contains(c)
                    Button { if on { offCmds.insert(c) } else { offCmds.remove(c) } } label: {
                        Text(c).font(.system(size: 12, design: .monospaced)).foregroundStyle(on ? Palette.ink : Palette.faint)
                            .padding(.horizontal, 10).frame(height: 26)
                            .background(on ? Palette.mintBg : .clear, in: Capsule())
                            .overlay(Capsule().strokeBorder(on ? Palette.mintFill : Palette.separator))
                    }
                    .buttonStyle(.plain).help(on ? "Gets the key. Click to leave it out" : "Left out. Click to give it the key")
                    .accessibilityAddTraits(on ? [.isButton, .isSelected] : .isButton)
                }
                Button { picking.toggle() } label: {
                    Text("+ Add a command").font(.ui(size: 12)).foregroundStyle(Palette.soft).padding(.horizontal, 10).frame(height: 26)
                        .overlay(Capsule().strokeBorder(Palette.separator, style: StrokeStyle(lineWidth: 1, dash: [3, 2])))
                        .contentShape(Capsule())
                }
                .buttonStyle(.plain)
            }
            if picking { commandPicker }
            let broad = cmdList.filter { !offCmds.contains($0) && PathCommands.broad.contains($0) }
            if !broad.isEmpty {
                Text("\(broad.formatted(.list(type: .and))) \(broad.count > 1 ? "run" : "runs") anything: every script it starts would get the key. A project is usually the better fit.")
                    .font(.ui(size: 12)).foregroundStyle(Palette.amber).fixedSize(horizontal: false, vertical: true)
            }
            Text("These commands get the key by themselves in every connected terminal. AI agents can run them too, without seeing the key.")
                .font(.ui(size: 12)).foregroundStyle(Palette.faint).tint(Palette.mint).fixedSize(horizontal: false, vertical: true)
                .environment(\.openURL, OpenURLAction { _ in dismiss(); Nav.shared.go(section: .projects); return .handled })
        }
    }

    /// Every project, some, or only the one it was opened from; and what happens anywhere else (`--only`, `--elsewhere`).
    private var whereBox: some View {
        let projects = store.projects.filter { $0.kind == "folder" }.map { Folder.full($0.path) }
        return VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Where can it be used?").font(.ui(size: 13)).foregroundStyle(Palette.ink)
                Spacer()
                SettingsChoice(options: (here == nil ? [] : [("here", "Only \(Folder.name(Folder.short(here!)))")]) + [("all", "Every project"), ("some", "Some projects")], value: $scope)
            }
            if scope == "some" {
                FlowLayout(spacing: 6) {
                    ForEach(projects, id: \.self) { f in
                        let on = scopeFolders.contains(f)
                        Button { if on { scopeFolders.remove(f) } else { scopeFolders.insert(f) } } label: {
                            Text((on ? "✓ " : "") + Folder.name(Folder.short(f))).font(.ui(size: 12)).foregroundStyle(on ? Palette.ink : Palette.faint)
                                .padding(.horizontal, 10).frame(height: 26)
                                .background(on ? Palette.mintBg : .clear, in: Capsule())
                                .overlay(Capsule().strokeBorder(on ? Palette.mintFill : Palette.separator))
                        }
                        .buttonStyle(.plain)
                    }
                    Button { if let u = AppCommands.chooseProject() { scopeFolders.insert(u.path) } } label: {
                        Text("+ Folder…").font(.ui(size: 12)).foregroundStyle(Palette.soft).padding(.horizontal, 10).frame(height: 26)
                            .overlay(Capsule().strokeBorder(Palette.separator, style: StrokeStyle(lineWidth: 1, dash: [3, 2])))
                    }
                    .buttonStyle(.plain)
                }
            }
            if scope != "all" {
                HStack {
                    Text("Anywhere else").font(.ui(size: 13)).foregroundStyle(Palette.ink)
                    Spacer()
                    SettingsChoice(options: [("never", "Never"), ("touch-id", "Touch ID each time")], value: $elsewhereMode)
                }
                Text(elsewhereMode == "never" ? "Refused in every other folder, also with ocluso run -t, and never swapped for another key." : "Every other folder asks for Touch ID at each use.")
                    .font(.ui(size: 12)).foregroundStyle(Palette.faint).fixedSize(horizontal: false, vertical: true)
            }
        }
        .onAppear { if let h = store.addOnlyHere { here = h; scope = "here"; store.addOnlyHere = nil } }
    }

    private var commandPicker: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 6) {
                Image(systemName: "magnifyingglass").font(.system(size: 11, weight: .semibold)).foregroundStyle(Palette.faint)
                TextField("Search commands", text: $pickQuery, prompt: Text("Search commands on this Mac")).textFieldStyle(.plain).font(.system(size: 12.5, design: .monospaced))
                    .onSubmit { addCommand(pickQuery) }
            }
            .padding(.horizontal, 8).frame(height: 28).background(Palette.field, in: RoundedRectangle(cornerRadius: 7, style: .continuous))
            Text("INSTALLED ON THIS MAC · \(onPath.count) IN YOUR PATH").font(.ui(size: 11, weight: .semibold)).tracking(0.5).foregroundStyle(Palette.faint)
                .padding(.init(top: 8, leading: 4, bottom: 4, trailing: 4))
            ForEach(pickList, id: \.self) { n in
                Button { addCommand(n) } label: {
                    HStack(spacing: 10) {
                        Text(n).font(.system(size: 12.5, design: .monospaced)).foregroundStyle(Palette.ink).frame(width: 120, alignment: .leading).lineLimit(1)
                        Text(PathCommands.note[n] ?? "").font(.ui(size: 12)).foregroundStyle(PathCommands.broad.contains(n) ? Palette.amber : Palette.faint).lineLimit(1)
                        Spacer()
                        Text("Add").font(.ui(size: 12)).foregroundStyle(Palette.mint)
                    }
                    .padding(6).contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }
            Text("Not listed? Type its name; it only needs to be on your PATH.").font(.ui(size: 11.5)).foregroundStyle(Palette.faint)
                .padding(.init(top: 6, leading: 4, bottom: 0, trailing: 4))
        }
        .padding(8)
        .background(Palette.window, in: RoundedRectangle(cornerRadius: 9, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 9, style: .continuous).strokeBorder(Palette.separator))
        .task { if onPath.isEmpty { onPath = await PathCommands.load() } }
    }

    /// With nothing typed: known programs on this Mac; then what starts with, or holds, the text.
    private var pickList: [String] {
        let have = Set(cmdList), q = pickQuery.trimmingCharacters(in: .whitespaces).lowercased(), here = Set(onPath)
        guard !q.isEmpty else {
            let known = PathCommands.note.keys.filter { here.contains($0) && !have.contains($0) }
            return Array((known.filter { !PathCommands.broad.contains($0) }.sorted() + known.filter { PathCommands.broad.contains($0) }.sorted()).prefix(6))
        }
        let rest = onPath.filter { !have.contains($0) }
        return Array((rest.filter { $0.lowercased().hasPrefix(q) } + rest.filter { !$0.lowercased().hasPrefix(q) && $0.lowercased().contains(q) }).prefix(8))
    }

    private func addCommand(_ raw: String) {
        let n = raw.trimmingCharacters(in: .whitespaces)
        guard n.range(of: #"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$"#, options: .regularExpression) != nil else { return }
        if !cmdList.contains(n) { commands = (cmdList + [n]).joined(separator: ", ") }
        offCmds.remove(n)
        pickQuery = ""
    }

    /// The full form is a sheet on the window. What was pasted in the panel goes along.
    private func moreOptions() {
        guard let close else { if embedded { store.sheet = .add } else { more = true }; return }
        store.show()
        guard !store.presenting else { return }
        store.caught = trimmed
        store.addInFull = true
        value = ""
        store.sheet = .add
        close()
    }

    private var secret: Binding<String> { Binding(get: { value }, set: { pasted.changed(from: value, to: $0); value = $0 }) }
    /// A key pasted as the name belongs in the other field. Names end up in settings and logs.
    private var safeName: Binding<String> {
        Binding(get: { name }, set: { new in
            guard KeyShape.matches(new) else { name = new; return }
            if isAdd, !elsewhere, value.isEmpty { secret.wrappedValue = new }
            name = ""
        })
    }
    /// Some name the user gave is really a key. Names the key already has are fine.
    private var keyAsName: Bool {
        let had = Set((existing?.env ?? []) + (existing?.command_env ?? [:]).values.flatMap { $0 })
        let names = (isAdd ? [name] : []) + [env, commandEnv].flatMap { $0.split { ", =:".contains($0) }.map(String.init) }
        return names.contains { !had.contains($0) && KeyShape.matches($0) }
    }

    private var hint: String {
        let list = commands.split { $0 == "," || $0.isWhitespace }.map(String.init)
        let goes = list.isEmpty ? "" : " \(list.formatted(.list(type: .and))) will get it by \(list.count == 1 ? "itself" : "themselves")."
        guard !trimmed.isEmpty else { return convert.map { "The line in \($0.lastPathComponent) will point at it." } ?? "Ocluso sees what kind of key it is and fills in the rest." }
        if let old = found?.old { return "This is an old \(old) that you already replaced." }
        guard let f = found else { return goes }
        if let from = f.source { return "It stays in \(from). Ocluso reads it there each time." + goes }
        if let t = f.taken { return "\(f.label ?? "Known") key. You already have \(t), so this one gets its own name." + goes }
        if let l = f.label { return "\(l) key." + (goes.isEmpty ? " Use it with: ocluso run -t \(name) -- COMMAND" : goes) }
        return "Give it the name your programs read it by." + goes
    }

    /// Asks the CLI what was pasted. The key goes over stdin, like when storing it.
    private func detect() async {
        guard isAdd else { return }
        try? await Task.sleep(for: .milliseconds(150))
        guard !Task.isCancelled else { return }
        var d: DetectResponse?
        if !trimmed.isEmpty { d = await CLI.run(["_detect"], stdin: trimmed, timeout: 10).json() }
        guard !Task.isCancelled else { return }
        found = d
        foundFor = trimmed
        let list = (d?.commands ?? []).joined(separator: ", ")
        if suggestedName.isEmpty, name.isEmpty || name == filled.name { name = d?.name ?? ""; filled.name = d?.name }
        if commands.isEmpty || commands == filled.commands?.first { commands = list; filled.commands = [list] }
    }

    private var isReference: Bool {
        guard found?.source != nil, foundFor == trimmed else { return false }
        return trimmed.hasPrefix("https://start.1password.com/open/i") || store.sources.contains { trimmed.hasPrefix($0.id + "://") }
    }
    private var targetStore: String { Token.storeLabel(storeChoice == "default" ? store.defaultStore : storeChoice) }
    private var canSave: Bool { !(saving || name.isEmpty || isAdd && KeyShape.matches(name) || (isAdd && !elsewhere && trimmed.isEmpty) || (elsewhere && refText.isEmpty) || (agentAccess == "some" && chosenAgents.isEmpty) || (canvas && scope == "some" && scopeFolders.isEmpty)) }
    private var refText: String { reference.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var trimmed: String { value.trimmingCharacters(in: .whitespacesAndNewlines) }

    /// Known agents, those already allowed, and any seen in the last day.
    private var agentChoices: [String] {
        let seen = Set(store.activity.filter(\.isAgent).map(\.actor)
            .filter { $0 != "mcp-client" && $0.range(of: "^[a-z0-9][a-z0-9:._-]{0,47}$", options: .regularExpression) != nil }).union(existing?.agents_allowed ?? [])
        return Agents.known + seen.subtracting(Agents.known).sorted()
    }

    private var rotationChoices: [Int] {
        var c = [30, 60, 90, 180, 365]
        if rotateEvery > 0 && !c.contains(rotateEvery) { c.append(rotateEvery); c.sort() }
        return c
    }

    private func load() {
        guard let t = existing else {
            if name.isEmpty { name = suggestedName }
            if close == nil, store.addInFull { more = true; store.addInFull = false }
            if !store.caught.isEmpty { secret.wrappedValue = store.caught; store.caught = "" } // pasted into the search field
            return
        }
        name = t.name
        reference = t.from ?? ""
        env = (t.env ?? []).joined(separator: ", ")
        provider = t.provider ?? "none"
        commands = (t.commands ?? []).joined(separator: ", ")
        commandEnv = (t.command_env ?? [:]).keys.sorted().flatMap { cmd in (t.command_env?[cmd] ?? []).map { "\(cmd)=\($0)" } }.joined(separator: ", ")
        agentAccess = t.agents.map { $0.isEmpty ? "none" : "some" } ?? "all"
        chosenAgents = Set(t.agents ?? [])
        hadManualExpiry = t.expiry_source == "manual"
        manualExpiry = hadManualExpiry
        if hadManualExpiry, let e = t.expires_at { expiryDate = e }
        rotateEvery = t.rotate_every_days ?? 0
        checkCmd = t.check?.command ?? ""
        checkURL = t.check?.url ?? ""
        apiURL = t.api_url ?? ""
        note = t.note ?? ""
        showAdvanced = !checkCmd.isEmpty || !checkURL.isEmpty || !apiURL.isEmpty
    }

    private func save() async {
        guard !saving else { return }
        // Before any process starts: arguments are visible to other programs.
        if keyAsName { error = "That looks like a key, not a name. Put the key itself in the Value field."; return }
        saving = true
        if done != nil { SetupRun.shared.adding = true }
        defer { saving = false; if done != nil { SetupRun.shared.adding = false } }
        // Pasted where a key goes. Arguments are visible to other programs, so the text itself must say it is a reference.
        let ref = isAdd && !more && isReference
        // Accept commas, spaces or both between items.
        let clean = { (s: String) in s.split { $0 == "," || $0.isWhitespace }.joined(separator: ",") }
        var args = [isAdd ? "add" : "edit", name.trimmingCharacters(in: .whitespaces)]
        if !env.isEmpty && !isProfile { args += ["--env", clean(env)] }
        if provider != "auto" && !isProfile { args += ["--provider", provider] }
        args += ["--for", clean(commands).split(separator: ",").map(String.init).filter { !offCmds.contains($0) }.joined(separator: ",")]
        if !isProfile { args += ["--command-env", clean(commandEnv.replacingOccurrences(of: #"\s*([=:])\s*"#, with: "$1", options: .regularExpression))] }
        if manualExpiry {
            args += ["--expires", Fmt.day.string(from: expiryDate)]
        } else if hadManualExpiry {
            args += ["--expires", "never"]
        }
        args += ["--rotate-every", "\(rotateEvery)d"]
        args.append(agentAccess == "none" ? "--no-agents" : (agentAccess == "all" ? "--agents" : "--agents=" + chosenAgents.sorted().joined(separator: ",")))
        if !checkCmd.isEmpty || !isAdd { args += ["--check-cmd", checkCmd] }
        if !checkURL.isEmpty || !isAdd { args += ["--check-url", checkURL] }
        if !apiURL.isEmpty || !isAdd { args += ["--api-url", apiURL] }
        if !note.isEmpty || !isAdd { args += ["--note", note] }
        if isAdd && !elsewhere && !ref && storeChoice != "default" { args += ["--store", storeChoice] }
        if ref { args += ["--from", trimmed] }
        if elsewhere || (existing?.isElsewhere == true && !refText.isEmpty && refText != existing?.from) { args += ["--from", refText] }
        if canvas && keepIn == "touch" && !ref { args.append("--touch-id") }
        if canvas, scope != "all" {
            let dirs = scope == "here" ? [here].compactMap { $0 } : scopeFolders.sorted()
            if !dirs.isEmpty { args += ["--only", dirs.joined(separator: ","), "--elsewhere", elsewhereMode] }
        }
        if isAdd && !elsewhere && !ref { args.append("--stdin") }
        let r = await store.perform(args, stdin: isAdd && !elsewhere && !ref ? trimmed : nil)
        guard r.ok else { error = r.message; return } // keep the pasted value for another try
        value = ""
        if clearClip { pasted.clear() }
        if let convert { store.addedFor[convert.path, default: []].insert(args[1]) }
        store.succeeded(isAdd ? "Added \(args[1])" : "Saved \(args[1])")
        if let convert { store.sheet = .convert(convert); return }
        if !suggestedName.isEmpty { Task { await store.refreshReports() } } // a project waited for this key
        if let done { // the next page says the rest
            _ = await store.runCheck(args[1])
            return done(args[1])
        }
        if let close { close() } else { dismiss() }
        guard isAdd else { return }
        if close == nil { Nav.shared.open(.key(args[1])) }
        // Ends with proof: ask the provider right away.
        if let t = store.tokens.first(where: { $0.name == args[1] }), KeyWords.hasCheck(t) { await store.check(t.name, prefix: "Added. ") }
    }
}

/// Which managers can be used, as buttons that fill in an example.
private struct SourceHint: View {
    let sources: [SourcesResponse.Source]
    @Binding var reference: String
    var body: some View {
        let ready = sources.filter { $0.installed == true }
        VStack(alignment: .leading, spacing: 6) {
            if !ready.isEmpty { FlowLayout { ForEach(ready) { s in Button(s.name) { reference = s.example ?? s.scheme }.controlSize(.small) } } }
            let rest = sources.filter { $0.installed != true }.map(\.name)
            if !rest.isEmpty { Text("\(ready.isEmpty ? "Works" : "Also works") with \(rest.formatted(.list(type: .and))), once \(rest.count == 1 ? "its" : "their") command-line tool is installed.").font(.caption).foregroundStyle(.secondary) }
        }
    }
}

// MARK: - AWS profile

/// Adds a token that stands for an AWS profile. Nothing is stored.
struct AWSProfileForm: View {
    @EnvironmentObject var store: TokenStore
    @Environment(\.dismiss) private var dismiss
    @State private var profile = ""
    @State private var name = ""
    @State private var commands = ""
    @State private var agents = false
    @State private var error: String?
    @State private var saving = false

    var body: some View {
        VStack(spacing: 0) {
            SheetTop(title: "Use an AWS profile", same: profile.isEmpty ? "ocluso add --aws-profile" : "ocluso add --aws-profile \(profile)",
                     intro: "Ocluso hands commands a key that lasts an hour, made from the profile. Nothing long-lived goes to a command.")
                .padding([.horizontal, .top], 20)
            Form {
                Picker("Profile", selection: $profile) {
                    ForEach(store.awsProfiles) { Text($0.sso ? "\($0.name) (SSO)" : $0.name).tag($0.name) }
                }
                TextField("Name", text: $name)
                TextField("Goes to commands", text: $commands, prompt: Text("aws, tofu (optional)"))
                Toggle("AI agents may use it", isOn: $agents)
            }
            .formStyle(.grouped).scrollContentBackground(.hidden)
            HStack {
                if let e = error { InlineError(text: e) }
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction).buttonStyle(MainButton(strong: false)).disabled(saving)
                Button("Add") { Task { await add() } }.keyboardShortcut(.defaultAction).buttonStyle(MainButton())
                    .disabled(saving || name.isEmpty || profile.isEmpty)
            }
            .padding(16)
        }
        .frame(width: 520, height: 360).background(Theme.paper)
        .onAppear { profile = store.awsProfiles.first?.name ?? "" }
        .onChange(of: profile, initial: true) { old, new in if name.isEmpty || name == Self.tokenName(old) { name = Self.tokenName(new) } }
    }

    /// Profile names may hold characters a token name can't.
    private static func tokenName(_ profile: String) -> String {
        profile.isEmpty ? "" : "aws-" + profile.replacingOccurrences(of: "[^A-Za-z0-9_.-]+", with: "-", options: .regularExpression)
    }

    private func add() async {
        saving = true
        defer { saving = false }
        let list = commands.split { $0 == "," || $0.isWhitespace }.joined(separator: ",")
        let r = await store.perform(["add", name, "--aws-profile", profile, "--for", list, agents ? "--agents" : "--no-agents"])
        guard r.ok else { error = r.message; return }
        Nav.shared.open(.key(name))
        store.succeeded("Added \(name)")
        dismiss()
    }
}

// MARK: - Import from a file

/// Lists credentials in a .env, .npmrc or ~/.aws/credentials file. The CLI
/// copies the chosen ones into the store; this view never sees a value.
struct ImportFileView: View {
    let url: URL
    @EnvironmentObject var store: TokenStore
    @Environment(\.dismiss) private var dismiss
    @State private var items: [ImportResponse.Item]?
    @State private var chosen: Set<String> = []
    @State private var error: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Import from \(url.lastPathComponent)").font(.ui(size: 15, weight: .semibold))
            Text("The file is not changed, so it still holds these keys in plain text afterwards.").font(.callout).foregroundStyle(.secondary)
            if let items, !items.isEmpty {
                List(items) { i in
                    Toggle(isOn: Binding(get: { chosen.contains(i.name) && i.action == "import" }, set: { if $0 { chosen.insert(i.name) } else { chosen.remove(i.name) } })) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(i.name).font(.system(.body, design: .monospaced).weight(.medium))
                            Text("Line \(i.line)" + (i.reason.map { ": \($0)" } ?? (i.provider.map { " · \(ProviderStyle.info($0).label)" } ?? ""))).font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    .disabled(i.action != "import")
                }
                .listStyle(.bordered)
            } else {
                Group { if items == nil, error == nil { ProgressView() } else { ContentUnavailableView("No keys found", systemImage: "doc.text.magnifyingglass") } }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            if let e = error { InlineError(text: e) }
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction).buttonStyle(MainButton(strong: false))
                Button("Import \(chosen.count)") { Task { await run() } }.keyboardShortcut(.defaultAction).buttonStyle(MainButton())
                    .disabled(store.busy || chosen.isEmpty)
            }
        }
        .padding(22).frame(width: 600, height: 480).background(Theme.paper)
        .task {
            let r = await CLI.run(["import", url.path, "--dry-run", "--json"])
            guard let d = r.json(ImportResponse.self) else { error = r.message; return }
            items = d.items
            chosen = Set(d.items.filter { $0.action == "import" }.map(\.name))
        }
    }

    private func run() async {
        let r = await store.perform(["import", url.path, "--only", chosen.sorted().joined(separator: ","), "--yes", "--json"])
        guard r.ok else { error = r.message; return }
        store.succeeded("Imported \(Fmt.count(chosen.count, "key"))")
        dismiss()
    }
}

// MARK: - Import from shell files

/// Lists tokens exported in shell files. The CLI copies a value straight into
/// the store, and removes a line only if its value is still the stored one.
/// This view never sees a value.
struct ImportView: View {
    @EnvironmentObject var store: TokenStore
    @Environment(\.dismiss) private var dismiss
    @State private var loading = true
    @State private var error: String?
    @State private var removing: (finding: RCFinding, plan: CleanupResponse.Line)? // waiting for confirmation

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            PageHeader(title: "Keys in your shell files", text: "Every program you start can read these, AI agents included. Move each one into Ocluso, then remove its line.") { SymbolMark(symbol: "terminal.fill", tint: Theme.warn, size: 40) } action: { EmptyView() }
            if store.rcFindings.isEmpty {
                Group {
                    if loading { ProgressView() } else { ContentUnavailableView("No keys found", systemImage: "checkmark.circle", description: Text("Your shell files don't hold any keys.")) }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView {
                    VStack(spacing: 8) { ForEach(store.rcFindings) { row($0) } }
                }
            }
            if let e = error { InlineError(text: e) }
            HStack {
                if store.busy { ProgressView().controlSize(.small) }
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.defaultAction).buttonStyle(MainButton(strong: next == nil))
            }
        }
        .padding(22).frame(width: 640, height: min(460, max(260, 170 + CGFloat(store.rcFindings.count) * 76))).background(Theme.paper)
        .task { await store.refreshSetup(); loading = false }
        .confirmationDialog("Remove \(removing?.finding.name ?? "") from line \(removing?.finding.line ?? 0)?",
                            isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }), presenting: removing) { r in
            Button("Remove Line", role: .destructive) { Task { await remove(r.finding) } }
            if r.plan.unbound == true, let t = store.tokens.first(where: { $0.name == r.plan.stored_as }) {
                Button("Choose Commands First…") { store.sheet = .edit(t) }
            }
        } message: { r in Text(warning(r.plan)) }
    }

    /// The first one there is something to do about.
    private var next: RCFinding.ID? { store.rcFindings.first { $0.kind == "literal" }?.id }

    private func warning(_ p: CleanupResponse.Line) -> String {
        let name = p.stored_as ?? p.name
        var s = "The value stays stored in Ocluso as \(name)."
        if p.unbound == true { s += " No command gets it automatically yet, so programs that rely on this variable will stop getting it." }
        if p.in_git == true { s += " This file is in a Git repository, so its history may still contain the value." }
        return s + " It was in plain text, so replace it when you can."
    }

    /// Asks the CLI what it would do with this line. Compares values, so 1Password may prompt.
    private func prepareRemoval(_ f: RCFinding) async {
        error = nil
        let r = await store.perform(["cleanup", f.location, "--dry-run", "--json"])
        guard let plan = (r.json(CleanupResponse.self))?.rc.first else { error = r.message; return }
        if plan.action == "remove" { removing = (f, plan) } else { error = "Line \(f.line) was left alone: \(plan.reason ?? "it can't be removed safely")." }
    }

    private func remove(_ f: RCFinding) async {
        let r = await store.perform(["cleanup", f.location, "--yes", "--json"])
        if !r.ok { error = r.message }
        await store.refreshSetup()
    }

    private func row(_ f: RCFinding) -> some View {
        HStack(alignment: .center, spacing: 12) {
            Image(systemName: f.stored_as == nil ? "eye" : "checkmark.circle.fill").font(.ui(size: 13)).foregroundStyle(f.stored_as == nil ? Theme.warn : Theme.good).frame(width: 18)
                .accessibilityLabel(f.stored_as == nil ? "Plain text" : "Stored in Ocluso")
            VStack(alignment: .leading, spacing: 3) {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Text(f.name).font(.ui(size: 13, weight: .semibold, design: .monospaced)).foregroundStyle(Theme.ink).lineLimit(1).truncationMode(.middle)
                    Text("\(Folder.short(f.file)), line \(f.line)").font(.ui(size: 12)).foregroundStyle(Theme.soft).lineLimit(1).truncationMode(.middle)
                }
                Text(advice(f)).font(.ui(size: 12.5)).foregroundStyle(Theme.soft).fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 8)
            Button("Open file") { open(f) }.buttonStyle(LinkButton())
            if f.stored_as == nil, f.kind == "literal" {
                Button("Move into Ocluso") { Task { await add(f) } }.buttonStyle(PillButton(strong: f.id == next)).disabled(store.busy)
            }
            if f.stored_as != nil, f.kind == "literal" {
                Button("Remove line…") { Task { await prepareRemoval(f) } }.buttonStyle(PillButton(strong: f.id == next)).disabled(store.busy)
            }
        }
        .padding(.horizontal, 14).padding(.vertical, 12)
        .background(Theme.raised, in: Theme.shape)
        .overlay(Theme.shape.strokeBorder(Theme.line))
    }

    private func advice(_ f: RCFinding) -> String {
        if let s = f.stored_as { return "Ocluso has \(s) for this. Check that it works, then remove line \(f.line)." }
        if f.kind != "literal" { return "Set by a command, so there is no value to import. Add the key by hand, then delete line \(f.line)." }
        return "Not in Ocluso yet. Its line stays until you remove it."
    }

    private func add(_ f: RCFinding) async {
        error = nil
        let r = await store.perform(["add", f.name, "--from-rc", f.location])
        if !r.ok { error = r.message }
        await store.refreshSetup()
    }

    private func open(_ f: RCFinding) {
        // Dotfiles have no default app.
        NSWorkspace.shared.open([URL(fileURLWithPath: f.file)], withApplicationAt: URL(fileURLWithPath: "/System/Applications/TextEdit.app"), configuration: NSWorkspace.OpenConfiguration())
    }
}

/// Programs a terminal finds, for the Add key sheet's command picker. Only names are read.
enum PathCommands {
    static func load() async -> [String] {
        let path = (CLI.childEnv["PATH"] ?? "").split(separator: ":").map(String.init)
        return await Task.detached(priority: .userInitiated) {
            var seen = Set<String>()
            for d in path where !d.hasSuffix("/ocluso/shims") {
                for n in (try? FileManager.default.contentsOfDirectory(atPath: d)) ?? [] where !n.hasPrefix(".") && !seen.contains(n) && FileManager.default.isExecutableFile(atPath: d + "/" + n) {
                    seen.insert(n)
                }
            }
            return seen.sorted()
        }.value
    }

    /// Programs that run whatever they are given: every script they start would get the key.
    static let broad: Set<String> = ["python3", "python", "node", "bash", "sh", "zsh", "fish", "curl", "wget", "make", "deno", "bun", "ruby", "perl", "npx", "env", "xargs", "uv"]

    static let note: [String: String] = [
        "python3": "Every Python script would get it", "python": "Every Python script would get it", "node": "Every Node script would get it",
        "bash": "Every shell script would get it", "zsh": "Every shell script would get it", "curl": "Every curl call would get it",
        "make": "Runs whatever the Makefile says", "deno": "Every script it runs would get it", "bun": "Every script it runs would get it",
        "ruby": "Every Ruby script would get it", "npx": "Every package it runs would get it", "uv": "Every Python script would get it",
        "gh": "GitHub's CLI", "glab": "GitLab's CLI", "git": "Git", "tofu": "OpenTofu · infrastructure", "terraform": "Terraform · infrastructure",
        "terragrunt": "Terragrunt · infrastructure", "pulumi": "Pulumi · infrastructure", "aws": "AWS CLI", "gcloud": "Google Cloud CLI", "az": "Azure CLI",
        "kubectl": "Kubernetes", "helm": "Kubernetes charts", "docker": "Docker", "wrangler": "Cloudflare Workers", "flarectl": "Cloudflare's other CLI",
        "vercel": "Vercel", "netlify": "Netlify", "flyctl": "Fly.io", "heroku": "Heroku", "npm": "Node packages", "pnpm": "Node packages",
        "yarn": "Node packages", "sentry-cli": "Sentry", "stripe": "Stripe", "supabase": "Supabase", "doctl": "DigitalOcean", "op": "1Password's CLI",
        "vault": "HashiCorp Vault", "psql": "PostgreSQL", "mysql": "MySQL", "redis-cli": "Redis", "goreleaser": "Release builds", "twine": "Python packages",
    ]
}
