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
    var pair: Pair? // it is half of a key of two values: what the other half is

    /// Mirrors the CLI's table of such keys (AWS, Tailscale OAuth, Datadog, Docker Hub, Azure). The Add sheet
    /// asks for the other half too, and for the third value some need, and stores all in one step (`ocluso add --pair`).
    struct Pair: Codable, Equatable {
        var title: String // "AWS access key"
        var this: String // what was pasted: "Access key ID"
        var other: String // what is missing: "Secret access key"
        var base: String // the usual name of what was pasted
        var other_base: String // and of what is missing
        var pattern: String? // what the other half must look like
        var wrong: String? // said when it doesn't
        var one_hour: Bool? // AWS, Tailscale: commands can get a key that ends after an hour instead
        var one_hour_touch: Bool? // Tailscale: that puts the secret behind Touch ID, asked once an hour, so it is offered and not chosen
        var main: Bool? // the pasted half is the one to show afterwards
        var other_open: Bool? // what is missing is no secret (a username, a client ID): shown as it is typed
        var extra: Extra? // a third value the two need, which is no secret: Azure's tenant ID

        struct Extra: Codable, Equatable {
            var label: String // "Tenant ID"
            var base: String // its usual name
            var pattern: String // what it must look like
            var wrong: String // said when it doesn't
        }
        /// The third value's name follows the halves' names: AZURE_TENANT_ID_CI.
        func extraName(for name: String) -> String? {
            guard let x = extra, name.hasPrefix(base) else { return nil }
            let tail = name.dropFirst(base.count)
            return tail.isEmpty || tail.hasPrefix("_") ? x.base + tail : nil
        }

        /// What follows one name goes on the other: AWS_ACCESS_KEY_ID_WORK, AWS_SECRET_ACCESS_KEY_WORK.
        func otherName(for name: String) -> String? {
            guard name.hasPrefix(base) else { return nil }
            let tail = name.dropFirst(base.count)
            return tail.isEmpty || tail.hasPrefix("_") ? other_base + tail : nil
        }
        /// "an AWS access key", "a Tailscale OAuth client"
        var aTitle: String { ("AEIOU".contains(title.prefix(1)) ? "an " : "a ") + title }
        /// A label inside a sentence: "secret access key", but "API key" as it is.
        static func said(_ label: String) -> String {
            label.dropFirst().first?.isUppercase == true ? label : label.prefix(1).lowercased() + label.dropFirst()
        }
    }
}

/// Both halves of an AWS key pasted at once: the two lines of ~/.aws/credentials, or the row of the console's CSV.
enum AWSPair {
    static func isID(_ s: String) -> Bool { s.range(of: "^AKIA[A-Z0-9]{16}$", options: .regularExpression) != nil }
    static func isSecret(_ s: String) -> Bool { s.range(of: "^[A-Za-z0-9/+]{40}$", options: .regularExpression) != nil }
    static func split(_ text: String) -> (id: String, secret: String)? {
        let parts = text.split { $0.isWhitespace || ",=\"'".contains($0) }.map(String.init)
        guard parts.count > 1, let id = parts.first(where: isID), let secret = parts.first(where: isSecret) else { return nil }
        return (id, secret)
    }
}

struct TokenForm: View {
    enum Mode { case add, edit(Token) }
    let mode: Mode
    var suggestedName = ""
    var embedded = false // on the first-run page, not in a sheet
    var convert: URL? // go back to converting this file afterwards
    var close: (() -> Void)? // in the menu bar panel: goes back to the list
    var done: ((String) -> Void)? // on the first-run page: what comes after
    var preset: Preset? // for the previews: what was pasted, and what the CLI said of it
    struct Preset { var key = "", half = "", extra = "", name = "", commands = "", more = false, found = DetectResponse(), oneHour: Bool?, keep = "", place = "" }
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
    // A key of two halves: the other one, and for AWS what commands get
    @State private var otherHalf = ""
    @State private var extraValue = "" // the third value, where the key has one
    @State private var pastedHalf = PasteWatch()
    @State private var oneHour = true
    @FocusState private var halving: Bool
    @FocusState private var extring: Bool
    @FocusState private var placing: Bool
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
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
    @State private var keepIn = "" // "": the usual store | keychain | touch | 1password | a manager's id, such as "vault"
    @State private var keepPlace = "" // in that manager, as typed
    @State private var clearClip = true
    @State private var scope = "all" // all | some | here: Where can it be used?
    @State private var scopeFolders: Set<String> = [] // full paths
    @State private var here: String? // the project the sheet was opened from
    @State private var elsewhereMode = "never" // never | touch-id

    init(mode: Mode, suggestedName: String = "", embedded: Bool = false, convert: URL? = nil, close: (() -> Void)? = nil, done: ((String) -> Void)? = nil, preset: Preset? = nil) {
        (self.mode, self.suggestedName, self.embedded, self.convert, self.close, self.done, self.preset) = (mode, suggestedName, embedded, convert, close, done, preset)
        guard let p = preset else { return }
        (_value, _otherHalf, _name, _commands) = (State(initialValue: p.key), State(initialValue: p.half), State(initialValue: p.name), State(initialValue: p.commands))
        _extraValue = State(initialValue: p.extra)
        _oneHour = State(initialValue: p.oneHour ?? (p.found.pair?.one_hour_touch != true))
        (_more, _found, _foundFor) = (State(initialValue: p.more), State(initialValue: p.found), State(initialValue: p.key))
        (_keepIn, _keepPlace) = (State(initialValue: p.keep), State(initialValue: p.place))
    }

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
                    Text(pair.map { "Add \($0.aTitle)" } ?? (isAdd ? "Add a key" : "Edit \(name)")).font(close == nil ? .ui(size: 17, weight: .semibold) : .ui(size: 17, weight: .semibold)).lineLimit(1).truncationMode(.middle)
                    Text(isAdd ? (elsewhere ? "The key stays where it is. Ocluso keeps only the reference." : "It goes straight into \(targetStore).") : "Settings only. To change the key itself, use Replace.")
                        .font(.ui(size: 13)).foregroundStyle(Theme.soft)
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
                        SecureField(pair?.this ?? "Value", text: secret, prompt: Text("Paste the key"))
                        if let p = pair {
                            halfField(p, prompt: "Paste the \(DetectResponse.Pair.said(p.other))")
                            if let w = pairNote { Text(w.text).font(.caption).foregroundStyle(w.warn ? Theme.warn : .secondary) }
                            if let x = p.extra {
                                TextField(x.label, text: $extraValue, prompt: Text("Paste the \(DetectResponse.Pair.said(x.label))")).autocorrectionDisabled()
                                if let w = extraNote { Text(w.text).font(.caption).foregroundStyle(w.warn ? Theme.warn : .secondary) }
                            }
                            if p.one_hour == true { Toggle("Commands get a one-hour key", isOn: $oneHour).help(oneHourMeans) }
                        }
                        Picker("Store in", selection: $storeChoice) {
                            Text("Default (\(store.addedKeysLabel))").tag("default")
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
                    .disabled(isProfile || isPair)
                }
                Section {
                    if !isPair {
                        TextField("Arrives as variable", text: $env, prompt: Text(name.isEmpty ? "same as name" : name.uppercased().replacingOccurrences(of: "-", with: "_")))
                        TextField("Different name per command", text: $commandEnv, prompt: Text("gh=GH_TOKEN, glab=GITLAB_TOKEN"))
                    }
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
                Section("Where") { whereBox.padding(.vertical, 4) }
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
                    if !isPair {
                        DisclosureGroup("Your own check, self-hosted services", isExpanded: $showAdvanced) {
                            TextField("Check command", text: $checkCmd, prompt: Text("aws sts get-caller-identity"))
                            TextField("Check URL", text: $checkURL, prompt: Text("https://api.vendor.com/v1/me"))
                            TextField("API base URL", text: $apiURL, prompt: Text("GitHub Enterprise / self-hosted GitLab"))
                        }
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
                if !embedded { Button("Cancel") { if let close { value = ""; otherHalf = ""; extraValue = ""; close() } else if let convert { store.sheet = .convert(convert) } else { dismiss() } }.keyboardShortcut(.cancelAction).buttonStyle(MainButton(strong: false)).disabled(saving) }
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
        .task(id: trimmed + "\u{0}" + nameHint) { await detect() }
        .onAppear(perform: load)
        .onChange(of: isPair) { _, on in if on, otherHalf.isEmpty { halving = true } }
        .onChange(of: pair?.one_hour_touch) { _, touch in oneHour = touch != true } // chosen for AWS, offered where it costs a Touch ID question
        .onChange(of: trimmed.isEmpty) { _, empty in if empty { otherHalf = ""; extraValue = "" } }
        .animation(reduceMotion ? nil : .easeOut(duration: 0.18), value: isPair)
    }

    /// Adding a key is a paste: Ocluso works out the rest.
    private var quick: some View {
        VStack(alignment: .leading, spacing: 10) {
            SecureField("Key", text: secret, prompt: Text("Paste the key, or a reference like op://Private/GitHub/token")).focused($pasting).modifier(FieldLook(on: pasting)).accessibilityLabel(pair?.this ?? "Key")
            if let p = pair {
                halfField(p, prompt: "Now the \(DetectResponse.Pair.said(p.other))").focused($halving).modifier(FieldLook(on: halving)).accessibilityLabel(p.other)
                    .transition(.opacity)
                if let x = p.extra {
                    TextField(x.label, text: $extraValue, prompt: Text("And the \(DetectResponse.Pair.said(x.label))")).autocorrectionDisabled().focused($extring).modifier(FieldLook(on: extring)).accessibilityLabel(x.label)
                        .transition(.opacity)
                }
            }
            TextField("Name", text: safeName, prompt: Text("Its name, like GITHUB_TOKEN")).focused($naming).modifier(FieldLook(on: naming)).accessibilityLabel("Name")
            Text(hint).font(.ui(size: 13)).foregroundStyle(found?.old != nil || isPair && pairNote?.warn == true ? Theme.warn : Theme.soft).frame(maxWidth: .infinity, minHeight: S(34), alignment: .topLeading).fixedSize(horizontal: false, vertical: true)
            if let e = error { InlineError(text: e) }
        }
        .onSubmit { if canSave { Task { await save() } } }
        .controlSize(.large).padding(.horizontal, close == nil ? 20 : 16).padding(.top, done == nil ? 12 : 20)
        .task { pasting = true; try? await Task.sleep(for: .milliseconds(350)); pasting = pasting || name == suggestedName } // again, for a sheet that replaces another
    }

    /// The window's Add key sheet. The panel, the first run and the full form keep their own look.
    private var canvas: Bool { isAdd && !more && close == nil && !embedded && done == nil }
    private var cmdList: [String] { commands.split { $0 == "," || $0.isWhitespace }.map(String.init) }
    /// Where a key added here goes when nothing else is picked: the place Settings chose, else this Mac's own store.
    /// A key of two halves is not kept at a place.
    private var usualKeep: String { store.keepAt != nil && !isPair ? "place" : store.defaultStore == "1password" ? "1password" : "keychain" }
    /// Every store but the usual one and this Mac, by name: 1Password, and the managers Ocluso can write a new key to.
    /// Each is ready once its own command-line tool is on this Mac.
    private var otherStores: [(id: String, name: String, ready: Bool)] {
        var out: [(id: String, name: String, ready: Bool)] = usualKeep == "1password" ? [] : [("1password", "1Password", store.sources.first { $0.id == "op" }?.installed != false)]
        guard !isPair else { return out }
        let usual = store.keepAt.map(StoreChooser.scheme)
        return out + store.sources.filter { $0.writes == true && $0.id != usual }.map { ($0.id, $0.name, $0.installed != false) }
    }
    private var keepChoice: Binding<String> {
        Binding(get: {
            // What was picked, while it is still offered: pasting half of a pair takes the managers away.
            keepIn == "keychain" || keepIn == "touch" || otherStores.contains { $0.id == keepIn } ? keepIn : usualKeep
        }, set: { v in
            if v != keepIn { keepPlace = UserDefaults.standard.string(forKey: "keepPlace." + v) ?? "" } // the place used there last time
            keepIn = v
        })
    }
    /// The manager picked under Other: the key is written to a place in it.
    private var keptManager: SourcesResponse.Source? { store.sources.first { $0.writes == true && $0.id == keepChoice.wrappedValue } }
    private var keepPlaceText: String { keepPlace.trimmingCharacters(in: .whitespacesAndNewlines) }
    /// Written like a place in that manager. The CLI checks the rest.
    private func placeFits(_ m: SourcesResponse.Source) -> Bool { keepPlaceText.hasPrefix(m.id + "://") && keepPlaceText.count > m.id.count + 3 }
    /// What the window's sheet tells `add` about where the key goes: nothing for the usual store.
    private var keepArgs: [String] {
        let v = keepChoice.wrappedValue
        if v == "touch" { return ["--touch-id"] } // Touch ID picks its own store; the CLI takes no --store with it
        if v == usualKeep { return [] }
        return ["--store", keptManager == nil ? v : keepPlaceText]
    }

    /// The row's segments: the usual store, this Mac, and a menu of every other store.
    private func keepSegments(short: Bool) -> some View {
        let others = otherStores, v = keepChoice.wrappedValue
        let named = { (id: String, full: String) in short && id != "1password" ? Token.managerShort(id + ":") : full }
        var options: [(String, String)] = []
        if usualKeep == "place", let at = store.keepAt { options.append(("place", short ? Token.managerShort(at) : Token.managerLabel(at))) }
        if usualKeep == "1password" { options.append(("1password", "1Password")) }
        options += [("keychain", "This Mac"), ("touch", "This Mac + Touch ID")]
        if others.count == 1 { options.append((others[0].id, others[0].name)) } // one more store needs no menu
        return SettingsChoice(options: options, value: keepChoice) {
            if others.count > 1 {
                let picked = others.first { $0.id == v }
                Menu {
                    ForEach(others.filter(\.ready), id: \.id) { o in Button(o.name) { keepChoice.wrappedValue = o.id } }
                    let rest = others.filter { !$0.ready }
                    if !rest.isEmpty { Section("Needs its command-line tool on this Mac") { ForEach(rest, id: \.id) { o in Button(o.name) {}.disabled(true) } } }
                } label: { ChoiceSegment(text: picked.map { named($0.id, $0.name) } ?? "Other", on: picked != nil, opens: true) }
                .menuStyle(.button).buttonStyle(.plain).menuIndicator(.hidden).fixedSize()
                .accessibilityLabel(picked.map { "Keep it in \($0.name)" } ?? "Other stores")
            }
        }
    }

    /// Under the row, once a manager is picked from Other: where in it the key goes.
    private func keepPlaceField(_ m: SourcesResponse.Source) -> some View {
        let wrong = !keepPlaceText.isEmpty && !placeFits(m)
        return VStack(alignment: .leading, spacing: 5) {
            TextField("Place", text: $keepPlace, prompt: Text(m.place ?? m.id + "://")).textFieldStyle(.plain).font(.ui(size: 13, design: .monospaced)).autocorrectionDisabled()
                .focused($placing).accessibilityLabel("Place in \(m.name)")
                .padding(.horizontal, 10).frame(height: 30)
                .background(Palette.window, in: RoundedRectangle(cornerRadius: 7, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 7, style: .continuous).strokeBorder(placing ? Palette.mintFill : Palette.separator))
            Text(wrong ? "A place in \(m.name) is written like \(m.place ?? m.id + "://")" : "Where in \(m.name) this key goes. Everyone who can read that place can read it.")
                .font(.ui(size: 11.5)).foregroundStyle(wrong ? Palette.amber : Palette.faint).fixedSize(horizontal: false, vertical: true)
        }
    }

    private var canvasAdd: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text(pair.map { "Add \($0.aTitle)" } ?? (suggestedName.isEmpty ? "Add a key" : "Add \(suggestedName)")).font(.ui(size: 17, weight: .semibold)).foregroundStyle(Palette.ink)
            VStack(alignment: .leading, spacing: 5) {
                Text(pair?.this ?? "The key").font(.ui(size: 11.5)).foregroundStyle(Palette.faint)
                HStack(spacing: 8) {
                    SecureField("Key", text: secret, prompt: Text("Paste the key, or a reference like op://Private/GitHub/token"))
                        .textFieldStyle(.plain).font(.ui(size: 13, design: .monospaced)).focused($pasting).accessibilityLabel("Key")
                    if let d = detectedLine { Text(d.text).font(.ui(size: 11.5)).foregroundStyle(d.tone).lineLimit(1).fixedSize() }
                }
                .padding(.horizontal, 10).frame(height: 34)
                .background(Palette.window, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(pasting ? Palette.mintFill : Palette.separator, lineWidth: pasting ? 1.5 : 1))
            }
            .padding(.top, 16)
            if let p = pair {
                VStack(alignment: .leading, spacing: 5) {
                    Text(p.other).font(.ui(size: 11.5)).foregroundStyle(Palette.faint)
                    HStack(spacing: 8) {
                        halfField(p, prompt: "Paste the \(DetectResponse.Pair.said(p.other))")
                            .textFieldStyle(.plain).font(.ui(size: 13, design: .monospaced)).focused($halving).accessibilityLabel(p.other)
                        if let w = pairNote { Text(w.text).font(.ui(size: 11.5)).foregroundStyle(w.warn ? Palette.amber : Palette.green).lineLimit(1).fixedSize() }
                    }
                    .padding(.horizontal, 10).frame(height: 34)
                    .background(Palette.window, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(halving ? Palette.mintFill : Palette.separator, lineWidth: halving ? 1.5 : 1))
                }
                .padding(.top, 12)
                .transition(.opacity)
                if let x = p.extra {
                    VStack(alignment: .leading, spacing: 5) {
                        Text(x.label).font(.ui(size: 11.5)).foregroundStyle(Palette.faint)
                        HStack(spacing: 8) {
                            TextField(x.label, text: $extraValue, prompt: Text("Paste the \(DetectResponse.Pair.said(x.label))")).autocorrectionDisabled()
                                .textFieldStyle(.plain).font(.ui(size: 13, design: .monospaced)).focused($extring).accessibilityLabel(x.label)
                            if let w = extraNote { Text(w.text).font(.ui(size: 11.5)).foregroundStyle(w.warn ? Palette.amber : Palette.green).lineLimit(1).fixedSize() }
                        }
                        .padding(.horizontal, 10).frame(height: 34)
                        .background(Palette.window, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                        .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(extring ? Palette.mintFill : Palette.separator, lineWidth: extring ? 1.5 : 1))
                    }
                    .padding(.top, 12)
                    .transition(.opacity)
                }
            }
            HStack(alignment: .top, spacing: 12) {
                VStack(alignment: .leading, spacing: 5) {
                    Text("Name").font(.ui(size: 11.5)).foregroundStyle(Palette.faint)
                    TextField("Name", text: safeName, prompt: Text("GITHUB_TOKEN")).textFieldStyle(.plain).font(.ui(size: 13, weight: .medium, design: .monospaced))
                        .focused($naming).accessibilityLabel("Name")
                        .padding(.horizontal, 10).frame(height: 30)
                        .background(Palette.window, in: RoundedRectangle(cornerRadius: 7, style: .continuous))
                        .overlay(RoundedRectangle(cornerRadius: 7, style: .continuous).strokeBorder(naming ? Palette.mintFill : Palette.separator))
                }
                VStack(alignment: .leading, spacing: 5) {
                    Text("Check").font(.ui(size: 11.5)).foregroundStyle(Palette.faint)
                    // The whole sentence, on as many lines as it needs: one line cut it off.
                    Text(checkLine).font(.ui(size: 13)).foregroundStyle(Palette.soft).lineLimit(4).fixedSize(horizontal: false, vertical: true)
                        .padding(.horizontal, 10).padding(.vertical, 6).frame(maxWidth: .infinity, minHeight: 30, alignment: .leading)
                        .background(Palette.field, in: RoundedRectangle(cornerRadius: 7, style: .continuous))
                }
            }
            .padding(.top, 12)
            commandsBox.padding(.top, 14)
            whereBox.padding(.top, 14)
            HStack {
                Text("Keep it in").font(.ui(size: 13)).foregroundStyle(Palette.ink).fixedSize()
                Spacer(minLength: 8)
                // Each store's whole name where the row has room, its short one where it has not.
                ViewThatFits(in: .horizontal) { keepSegments(short: false); keepSegments(short: true) }.layoutPriority(1)
            }
            .padding(.top, 14)
            if let at = store.keepAt, keepChoice.wrappedValue == "place" {
                Text(at).font(.ui(size: 11.5, design: .monospaced)).foregroundStyle(Palette.faint).lineLimit(1).truncationMode(.middle)
                    .frame(maxWidth: .infinity, alignment: .trailing).padding(.top, 5)
            }
            if let m = keptManager { keepPlaceField(m).padding(.top, 8).transition(.opacity) }
            HStack {
                Text("AI agents").font(.ui(size: 13)).foregroundStyle(Palette.ink)
                Spacer()
                SettingsChoice(options: [("all", "Can use it"), ("none", "Never")], value: $agentAccess)
            }
            .padding(.top, 10)
            if pair?.one_hour == true {
                HStack {
                    Text("Commands get").font(.ui(size: 13)).foregroundStyle(Palette.ink)
                    Spacer()
                    SettingsChoice(options: [(true, "A one-hour key"), (false, "The key itself")], value: $oneHour)
                }
                .padding(.top, 10)
                .help(oneHourMeans).accessibilityHint(oneHourMeans)
                .transition(.opacity)
                if pair?.one_hour_touch == true, oneHour {
                    Text("To make it, Ocluso asks for Touch ID once an hour.").font(.ui(size: 11.5)).foregroundStyle(Palette.faint)
                        .frame(maxWidth: .infinity, alignment: .trailing).padding(.top, 4).transition(.opacity)
                }
            }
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
        if let p = pair { return ("\(p.extra == nil ? "Half" : "Part") of \(p.aTitle)", Palette.green) }
        if let l = found?.label { return ("Looks like \(l.first.map { "AEIOU".contains($0) } == true ? "an" : "a") \(l) key", Palette.green) }
        return ("Not a kind Ocluso knows", Palette.faint)
    }

    /// Half of a key of two values was pasted: the sheet asks for the other half too, and stores both or neither.
    private var pair: DetectResponse.Pair? {
        guard isAdd, !elsewhere, convert == nil, !trimmed.isEmpty, let p = found?.pair, suggestedName.isEmpty || p.otherName(for: suggestedName) != nil else { return nil }
        return p
    }
    private var isPair: Bool { pair != nil }
    /// A name the user gave, for keys that only their name tells apart (Datadog's). Never something that looks like a key:
    /// it is passed as an argument, which other programs can see.
    private var nameHint: String {
        guard isAdd, name != filled.name, !KeyShape.matches(name), name.range(of: "^[A-Za-z][A-Za-z0-9_]{0,63}$", options: .regularExpression) != nil else { return "" }
        return name
    }
    private var halfTrimmed: String { otherHalf.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var extraTrimmed: String { extraValue.trimmingCharacters(in: .whitespacesAndNewlines) }
    /// The other half's field: hidden as it is typed, unless it is no secret.
    @ViewBuilder private func halfField(_ p: DetectResponse.Pair, prompt: String) -> some View {
        if p.other_open == true { TextField(p.other, text: half, prompt: Text(prompt)).autocorrectionDisabled() } else { SecureField(p.other, text: half, prompt: Text(prompt)) }
    }
    /// Beside the third field: what is wrong with it, or the name it will get.
    private var extraNote: (text: String, warn: Bool)? {
        guard let p = pair, let x = p.extra, !extraTrimmed.isEmpty else { return nil }
        if extraTrimmed.range(of: x.pattern, options: .regularExpression) == nil { return ("That is not a \(DetectResponse.Pair.said(x.label))", true) }
        return p.extraName(for: name).map { ("Stored as \($0)", false) }
    }
    private var half: Binding<String> { Binding(get: { otherHalf }, set: { pastedHalf.changed(from: otherHalf, to: $0); otherHalf = AWSPair.split($0)?.secret ?? $0 }) }
    /// Beside the second field: what is wrong with it, or the name it will get.
    private var pairNote: (text: String, warn: Bool)? {
        guard let p = pair else { return nil }
        guard let n = p.otherName(for: name) else { return ("Start the name with \(p.base)", true) }
        if halfTrimmed.isEmpty { return nil }
        if halfTrimmed == trimmed { return ("That is the same value again", true) }
        if let shape = p.pattern, halfTrimmed.range(of: shape, options: .regularExpression) == nil { return (p.wrong ?? "That is not \(DetectResponse.Pair.said(p.other))", true) }
        return ("Stored as \(n)", false)
    }
    private var oneHourMeans: String {
        if pair?.one_hour_touch == true {
            return oneHour ? "Each command gets a key that Tailscale makes from this client and ends after an hour, as TAILSCALE_API_KEY. To make it, Ocluso asks for Touch ID once an hour." : "Each command gets the client ID and the secret themselves."
        }
        return oneHour ? "Each command gets a key made from this one, which ends after an hour. Such a key can't change IAM." : "Each command gets the long-lived key itself."
    }

    private var checkLine: String {
        if let l = found?.label, foundFor == trimmed, !trimmed.isEmpty { return "Ocluso asks \(l) once it\u{2019}s added" }
        return "Checked once it\u{2019}s added, if Ocluso knows its provider"
    }

    private var commandsBox: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline) {
                Text("Commands that get it").font(.ui(size: 11.5)).foregroundStyle(Palette.faint)
                Spacer()
                if let l = found?.label, foundFor == trimmed, !(found?.commands ?? []).isEmpty { Text("Usual for \(l) keys, if installed").font(.ui(size: 11.5)).foregroundStyle(Palette.faint) }
            }
            FlowLayout(spacing: 6) {
                ForEach(cmdList, id: \.self) { c in
                    let on = !offCmds.contains(c)
                    Button { if on { offCmds.insert(c) } else { offCmds.remove(c) } } label: {
                        Text(c).font(.ui(size: 13, design: .monospaced)).foregroundStyle(on ? Palette.ink : Palette.faint)
                            .padding(.horizontal, 10).frame(height: 26)
                            .background(on ? Palette.mintBg : .clear, in: Capsule())
                            .overlay(Capsule().strokeBorder(on ? Palette.mintFill : Palette.separator))
                    }
                    .buttonStyle(.plain).help(on ? "Gets the key. Click to leave it out" : "Left out. Click to give it the key")
                    .accessibilityAddTraits(on ? [.isButton, .isSelected] : .isButton)
                }
                Button { picking.toggle() } label: {
                    Text("+ Add a command").font(.ui(size: 11.5)).foregroundStyle(Palette.soft).padding(.horizontal, 10).frame(height: 26)
                        .overlay(Capsule().strokeBorder(Palette.separator, style: StrokeStyle(lineWidth: 1, dash: [3, 2])))
                        .contentShape(Capsule())
                }
                .buttonStyle(.plain)
            }
            if picking { commandPicker }
            let broad = cmdList.filter { !offCmds.contains($0) && PathCommands.broad.contains($0) }
            if !broad.isEmpty {
                Text("\(broad.formatted(.list(type: .and))) \(broad.count > 1 ? "run" : "runs") anything: every script it starts would get the key. A project is usually the better fit.")
                    .font(.ui(size: 11.5)).foregroundStyle(Palette.amber).fixedSize(horizontal: false, vertical: true)
            }
            Text("These commands get the key by themselves in every connected terminal. AI agents can run them too, without seeing the key.")
                .font(.ui(size: 11.5)).foregroundStyle(Palette.faint).tint(Palette.mint).fixedSize(horizontal: false, vertical: true)
                .environment(\.openURL, OpenURLAction { _ in dismiss(); Nav.shared.go(section: .projects); return .handled })
        }
    }

    /// Where can it be used: the canvas's Key scopes choice, the same in every form.
    private var whereBox: some View {
        KeyScopeChoice(scope: $scope, folders: $scopeFolders, elsewhere: $elsewhereMode, here: here, keyName: name, variables: scopeVariables, adding: isAdd)
    }
    private var scopeVariables: [String] {
        let e = env.split { $0 == "," || $0.isWhitespace }.map(String.init)
        return e.isEmpty ? [name.uppercased().replacingOccurrences(of: "-", with: "_")] : e
    }
    private var scopeDirs: [String] { scope == "here" ? [here].compactMap { $0 } : scope == "some" ? scopeFolders.sorted() : [] }

    private var commandPicker: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 6) {
                Image(systemName: "magnifyingglass").font(.ui(size: 11, weight: .semibold)).foregroundStyle(Palette.faint)
                TextField("Search commands", text: $pickQuery, prompt: Text("Search commands on this Mac")).textFieldStyle(.plain).font(.ui(size: 13, design: .monospaced))
                    .onSubmit { addCommand(pickQuery) }
            }
            .padding(.horizontal, 8).frame(height: 28).background(Palette.field, in: RoundedRectangle(cornerRadius: 7, style: .continuous))
            Text("INSTALLED ON THIS MAC · \(onPath.count) IN YOUR PATH").font(.ui(size: 11.5, weight: .semibold)).tracking(0.5).foregroundStyle(Palette.faint)
                .padding(.init(top: 8, leading: 4, bottom: 4, trailing: 4))
            ForEach(pickList, id: \.self) { n in
                Button { addCommand(n) } label: {
                    HStack(spacing: 10) {
                        Text(n).font(.ui(size: 13, design: .monospaced)).foregroundStyle(Palette.ink).frame(width: 120, alignment: .leading).lineLimit(1)
                        Text(PathCommands.note[n] ?? "").font(.ui(size: 11.5)).foregroundStyle(PathCommands.broad.contains(n) ? Palette.amber : Palette.faint).lineLimit(1)
                        Spacer()
                        Text("Add").font(.ui(size: 11.5)).foregroundStyle(Palette.mint)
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
        otherHalf = ""
        extraValue = ""
        store.sheet = .add
        close()
    }

    private var secret: Binding<String> {
        Binding(get: { value }, set: { new in
            pasted.changed(from: value, to: new)
            guard isAdd, let both = AWSPair.split(new) else { value = new; return }
            value = both.id
            if otherHalf.isEmpty { otherHalf = both.secret }
        })
    }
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
        if let p = pair {
            if let w = pairNote, w.warn { return w.text + "." }
            if let x = p.extra, extraNote?.warn == true { return x.wrong + "." }
            let title = p.aTitle.prefix(1).uppercased() + p.aTitle.dropFirst()
            return (p.extra == nil ? "\(title) has two halves, and both are stored together." : "\(title) is three values, and all are stored together.") + (p.one_hour == true && oneHour && !list.isEmpty ? " \(list.formatted(.list(type: .and))) will get a key that lasts an hour." : goes)
        }
        guard let f = found else { return goes }
        if let from = f.source { return "It stays in \(from). Ocluso reads it there each time." + goes }
        if let t = f.taken { return "\(f.label ?? "Known") key. You already have \(t), so this one gets its own name." + goes }
        if let l = f.label { return "\(l) key." + (goes.isEmpty ? " Use it with: ocluso run -t \(name) -- COMMAND" : goes) }
        return "Give it the name your programs read it by." + goes
    }

    /// Asks the CLI what was pasted. The key goes over stdin, like when storing it.
    private func detect() async {
        guard isAdd, preset == nil else { return }
        try? await Task.sleep(for: .milliseconds(150))
        guard !Task.isCancelled else { return }
        var d: DetectResponse?
        let hint = nameHint
        if !trimmed.isEmpty { d = await CLI.run(["_detect"] + (hint.isEmpty ? [] : [hint]), stdin: trimmed, timeout: 10).json() }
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
    private var targetStore: String { storeChoice == "default" ? store.addedKeysLabel : Token.storeLabel(storeChoice) }
    private var canSave: Bool { !(saving || name.isEmpty || (isPair && (pairNote == nil || pairNote?.warn == true || foundFor != trimmed || pair?.extra != nil && extraNote?.warn != false)) || isAdd && KeyShape.matches(name) || (isAdd && !elsewhere && trimmed.isEmpty) || (elsewhere && refText.isEmpty) || (agentAccess == "some" && chosenAgents.isEmpty) || (scope == "some" && scopeFolders.isEmpty && (canvas || more || !isAdd)) || (canvas && !isReference && keptManager.map(placeFits) == false)) }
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
            if let h = store.addOnlyHere { here = h; scope = "here"; store.addOnlyHere = nil }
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
        if let o = t.only, !o.isEmpty {
            scope = "some"
            scopeFolders = Set(o.map(Folder.full))
            elsewhereMode = t.elsewhere == "touch-id" ? "touch-id" : "never"
        }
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
        // Both halves of an AWS key, stored together. What is set per key and not per pair stays out.
        let half = self.pair, pair = half?.otherName(for: args[1])
        if pair != nil { args += ["--pair"] + (half?.one_hour == true ? [oneHour ? "--short-lived" : "--no-short-lived"] : []) }
        if !env.isEmpty && !isProfile && pair == nil { args += ["--env", clean(env)] }
        if provider != "auto" && !isProfile && pair == nil { args += ["--provider", provider] }
        args += ["--for", clean(commands).split(separator: ",").map(String.init).filter { !offCmds.contains($0) }.joined(separator: ",")]
        if !isProfile && pair == nil { args += ["--command-env", clean(commandEnv.replacingOccurrences(of: #"\s*([=:])\s*"#, with: "$1", options: .regularExpression))] }
        if manualExpiry {
            args += ["--expires", Fmt.day.string(from: expiryDate)]
        } else if hadManualExpiry {
            args += ["--expires", "never"]
        }
        args += ["--rotate-every", "\(rotateEvery)d"]
        args.append(agentAccess == "none" ? "--no-agents" : (agentAccess == "all" ? "--agents" : "--agents=" + chosenAgents.sorted().joined(separator: ",")))
        if pair == nil {
            if !checkCmd.isEmpty || !isAdd { args += ["--check-cmd", checkCmd] }
            if !checkURL.isEmpty || !isAdd { args += ["--check-url", checkURL] }
            if !apiURL.isEmpty || !isAdd { args += ["--api-url", apiURL] }
        }
        if !note.isEmpty || !isAdd { args += ["--note", note] }
        let kept = canvas && !ref ? keptManager : nil // written to a place in this manager
        if canvas { if !ref { args += keepArgs } } else if isAdd && !elsewhere && !ref && storeChoice != "default" { args += ["--store", storeChoice] }
        if ref { args += ["--from", trimmed] }
        if elsewhere || (existing?.isElsewhere == true && !refText.isEmpty && refText != existing?.from) { args += ["--from", refText] }
        if canvas || more || !isAdd { args += KeyScopeChoice.args(scope: scope, dirs: scopeDirs, elsewhere: elsewhereMode, was: existing) }
        if isAdd && !elsewhere && !ref { args.append("--stdin") }
        let r = await store.perform(args, stdin: isAdd && !elsewhere && !ref ? (pair == nil ? trimmed : trimmed + "\n" + halfTrimmed + (half?.extra == nil ? "" : "\n" + extraTrimmed)) : nil)
        guard r.ok else { error = r.message; return } // keep the pasted value for another try
        value = ""
        otherHalf = ""
        extraValue = ""
        if clearClip { pasted.clear(); pastedHalf.clear() }
        if let kept { UserDefaults.standard.set(keepPlaceText, forKey: "keepPlace." + kept.id) } // offered there the next time
        if let convert { store.addedFor[convert.path, default: []].insert(args[1]) }
        store.succeeded(pair.map { o in half?.extraName(for: args[1]).map { "Added \(args[1]), \(o) and \($0)" } ?? "Added \(args[1]) and \(o)" } ?? (isAdd ? "Added \(args[1])" : "Saved \(args[1])"))
        if let convert { store.sheet = .convert(convert); return }
        if !suggestedName.isEmpty { Task { await store.refreshReports() } } // a project waited for this key
        let shown = half?.main == true ? args[1] : pair ?? args[1] // of two halves, the one Touch ID guards: an AWS key's secret
        if let done { // the next page says the rest
            _ = await store.runCheck(shown)
            return done(shown)
        }
        if let close { close() } else { dismiss() }
        guard isAdd else { return }
        if close == nil { Nav.shared.open(.key(shown)) }
        // Ends with proof: ask the provider right away.
        if let t = store.tokens.first(where: { $0.name == shown }), KeyWords.hasCheck(t) { await store.check(t.name, prefix: "Added. ") }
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
