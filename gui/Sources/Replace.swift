import SwiftUI

/// Replacing a key in four steps: make a new one, paste it, see that it works,
/// revoke the old one.
struct ReplaceFlow: View {
    let token: Token
    @EnvironmentObject var store: TokenStore
    @Environment(\.dismiss) private var dismiss
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    enum Outcome: Equatable {
        case works(String)             // stored and confirmed
        case stored(String)            // stored, but the check did not confirm it
        case unchecked                 // stored, and there is no check
        case rejected(String)          // not stored, the old one is still in place
    }

    @State private var value = ""
    @State private var opened = false
    @State private var expiryDate = Date()
    @State private var outcome: Outcome?
    @State private var oldStillWorks: Bool?
    /// More than one new key was stored, so what the CLI calls the old one is not the original.
    @State private var several = false
    @State private var pasted = PasteWatch()
    @State private var error: String?
    @State private var saving = false
    @State private var confirmAuto = false
    @FocusState private var pasting: Bool

    /// The date was typed in by hand, so only the user knows the new one.
    private var manualExpiry: Bool { token.expiry_source == "manual" && token.expires_at != nil }
    private var canCheck: Bool { KeyWords.hasCheck(token) }
    private var provider: String { KeyWords.providerName(token) ?? "its provider" }
    private var page: URL? { ProviderStyle.tokenPage(token) }
    private var trimmed: String { value.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var isStored: Bool {
        switch outcome {
        case .works, .stored, .unchecked: return true
        default: return false
        }
    }
    private var step: Int {
        switch outcome {
        case .works, .unchecked: return 4
        case .stored: return 3
        case .rejected: return 2
        case nil: return saving ? 3 : (opened || page == nil || !value.isEmpty ? 2 : 1)
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            header
            VStack(alignment: .leading, spacing: 0) {
                row(1, isStored ? "New key made" : "Make a new key at \(provider)") { if !isStored { make } }
                row(2, isStored ? "New key \(token.writesElsewhere ? "written to" : "stored in") \(token.storeLabel)" : "Paste it here") { if !isStored { paste } }
                row(3, canCheck ? "Ocluso checks it" : "Try it") { check }
                row(4, "Revoke the old key", last: true) { if isStored { revoke } }
            }
            .padding(.horizontal, 24).padding(.top, 16)
            if let e = error { InlineError(text: e).frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 24).padding(.top, 6) }
            footer.padding(.horizontal, 24).padding(.vertical, 16)
        }
        .frame(width: S(540)).fixedSize(horizontal: false, vertical: true)
        .background(Theme.paper)
        .interactiveDismissDisabled(saving)
        .confirmationDialog("Let GitLab replace \(token.name)?", isPresented: $confirmAuto) {
            Button("Replace Key", role: .destructive) { Task { await replaceAuto() } }
        } message: {
            Text(token.writesElsewhere
                ? "GitLab makes a new key and revokes the old one at once. Ocluso writes the new one to \(token.storeLabel), for everyone who reads it there. Anything else that uses the old key stops working."
                : "GitLab makes a new key and revokes the old one at once. Anything outside Ocluso that uses the old key stops working.")
        }
        .onAppear(perform: resume)
    }

    /// Picks up a replacement the app or the user left halfway.
    private func resume() {
        let days = token.rotate_every_days ?? 0
        expiryDate = Calendar.current.date(byAdding: .day, value: days > 0 ? days : 90, to: Date())!
        switch store.replaceStage(token) {
        case .stored: outcome = result(of: token); several = store.storedTwice.contains(token.name)
        case .started: opened = true; pasting = true
        case .none: pasting = page == nil
        }
        guard !store.caught.isEmpty, !isStored else { return } // pasted into the search field
        pasted.changed(from: "", to: store.caught)
        value = store.caught
        store.caught = ""
    }

    private var header: some View {
        VStack(alignment: .leading, spacing: 16) {
            SheetTop(title: "Replace \(token.name)", same: "ocluso rotate \(token.name)",
                     intro: (token.rotated_at == nil ? "" : "Last replaced \(Fmt.ago(token.rotated_at)). ") + (token.writesElsewhere ? "Make a new one, paste it, and Ocluso writes it to \(token.storeLabel)." : "Make a new one, paste it, and Ocluso keeps every copy it knows in step."))
            SheetSteps(labels: ["Make a new one", "Paste it", canCheck ? "Check it" : "Try it", "Revoke the old one"], current: step)
                .animation(reduceMotion ? nil : .easeInOut(duration: 0.3), value: step)
        }
        .padding(.horizontal, 24).padding(.top, 24)
    }

    // MARK: Steps

    private func row(_ n: Int, _ title: String, last: Bool = false, @ViewBuilder content: () -> some View) -> some View {
        let done = n < step || (n == 3 && step == 4)
        let now = n == step
        return HStack(alignment: .top, spacing: 12) {
            VStack(spacing: 0) {
                ZStack {
                    Circle().fill(done ? Theme.good.opacity(0.16) : (now ? Palette.mintFill : Theme.pane))
                    if done { Image(systemName: "checkmark").font(.ui(size: 10, weight: .bold)).foregroundStyle(Theme.good) }
                    else { Text("\(n)").font(.ui(size: 11.5, weight: .semibold)).foregroundStyle(now ? Palette.onMint : Theme.soft) }
                }
                .frame(width: 24, height: 24)
                if !last { Rectangle().fill(Theme.line).frame(width: 1.5).frame(minHeight: 12, maxHeight: .infinity) }
            }
            .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 8) {
                Text(title).font(.ui(size: 13, weight: now ? .semibold : .medium)).foregroundStyle(now || done ? Theme.ink : Theme.soft).frame(minHeight: S(24))
                    .accessibilityLabel("Step \(n): \(title)\(done ? ", done" : "")")
                content()
            }
            .padding(.bottom, last ? 0 : 16)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .font(.ui(size: 13)).foregroundStyle(Theme.soft)
        .fixedSize(horizontal: false, vertical: true)
    }

    /// Folders that use the key now: not gone, not unknown, not quiet for months.
    private var liveFolders: [WhereResponse.Place] {
        store.folders(of: token.name).filter { !$0.isGone && !$0.isUnknown && $0.stale != true && $0.folder != "/" }
    }

    /// One line on what the new key has to reach, before it is made.
    private var reach: String? {
        let n = liveFolders.count, copies = store.copies(of: token.name), hand = copies.filter { $0.by_hand == true }.count
        var parts: [String] = []
        if n > 0 { parts.append(n == 1 ? "1 folder" : "\(n) folders") }
        if !copies.isEmpty { parts.append((copies.count == 1 ? "1 copy elsewhere" : "\(copies.count) copies elsewhere") + (hand > 0 ? " (\(hand) you change by hand)" : "")) }
        return parts.isEmpty ? nil : "Used in " + parts.joined(separator: " and ") + "."
    }

    @ViewBuilder private var make: some View {
        if let r = reach { Text(r).help("What Ocluso saw or was told about. Other uses are possible: ocluso impact \(token.name)") }
        if let s = token.last_check?.scopes, !s.isEmpty {
            Text("Allow it the same things as now:")
            ChipRow(items: s)
        }
        HStack(spacing: 8) {
            if let url = page {
                Button("Open \(url.host() ?? provider)") {
                    store.startReplacing(token)
                    opened = true
                    pasting = true
                    NSWorkspace.shared.open(url)
                }
                .buttonStyle(MainButton(strong: step == 1))
            }
            if token.provider == "gitlab", !token.isElsewhere || token.writesElsewhere { // not where Ocluso only reads
                Button("Let GitLab do it…") { confirmAuto = true }.buttonStyle(MainButton(strong: false)).disabled(saving)
            }
        }
        .disabled(saving)
    }

    @ViewBuilder private var paste: some View {
        SecureField("New key", text: Binding(get: { value }, set: { pasted.changed(from: value, to: $0); value = $0 }), prompt: Text("Paste the new key")).modifier(FieldLook(on: pasting)).labelsHidden()
            .focused($pasting).disabled(saving).onSubmit { if !trimmed.isEmpty { Task { await save(check: canCheck) } } }
            .accessibilityLabel("New key")
        if token.writesElsewhere, let at = token.from {
            // The same key for everyone who reads it there: said before it is written.
            VStack(alignment: .leading, spacing: 2) {
                Text("Everyone who reads it in \(token.storeLabel) gets the new key. Other fields of that secret stay as they are.")
                Text(at).font(.ui(size: 11.5, design: .monospaced)).lineLimit(1).truncationMode(.middle).textSelection(.enabled)
            }
            .fixedSize(horizontal: false, vertical: true)
        }
        if manualExpiry { DatePicker("Runs out on", selection: $expiryDate, displayedComponents: .date).foregroundStyle(Theme.ink).fixedSize() }
        if case .rejected(let why) = outcome {
            VStack(alignment: .leading, spacing: 6) {
                (Text("\(provider == "its provider" ? "The provider" : provider) didn't accept that key. ").foregroundStyle(Theme.bad).fontWeight(.semibold) + Text("Nothing was changed, so your current key is still in place. Copy the new one again and paste it here."))
                if !why.isEmpty { Text(why).font(.ui(size: 11.5)).textSelection(.enabled) }
                if !trimmed.isEmpty { Button(token.writesElsewhere ? "Write it anyway" : "Store it anyway") { Task { await save(check: false) } }.buttonStyle(PillButton()).disabled(saving) }
            }
        }
    }

    @ViewBuilder private var check: some View {
        if saving {
            HStack(spacing: 8) { ProgressView().controlSize(.small); Text(canCheck ? "Asking \(provider)…" : token.writesElsewhere ? "Writing…" : "Storing…") }
        } else {
            switch outcome {
            case .works(let s): Text(s).foregroundStyle(Theme.good)
            case .unchecked: Text("Ocluso has no check for this key. Run a command that uses it.")
            case .stored(let why):
                (Text("The new key is already \(token.writesElsewhere ? "written" : "stored"), but it isn't confirmed to work. ").foregroundStyle(Theme.warn).fontWeight(.semibold) + Text(why))
                HStack(spacing: 8) {
                    Button("Check again") { Task { await checkAgain() } }.buttonStyle(MainButton())
                    Button("Paste another") { outcome = nil; opened = true; pasting = true }.buttonStyle(MainButton(strong: false))
                }
            default: EmptyView()
            }
        }
    }

    /// The old key is the way back until the new one is known to work.
    private var unsure: Bool { if case .stored = outcome { return true }; return false }

    @ViewBuilder private var revoke: some View {
        if unsure { Text("Wait until the new key works. Until then the old one is your way back.") } else { revokeNow }
    }

    @ViewBuilder private var revokeNow: some View {
        switch oldStillWorks {
        case false?: Text("The old key no longer works, so there is nothing to revoke.").foregroundStyle(Theme.good)
        case true?: Text("The old key still works. Delete it at \(provider) so nobody else can use it.")
        case nil: Text(several ? "Delete the original key at \(provider), and any other you pasted here before this one. Ocluso can't tell whether they still work." : "Delete the old key at \(provider), if it is still there.")
        }
        if oldStillWorks != false, let url = page { Button("Open \(url.host() ?? provider)") { NSWorkspace.shared.open(url) }.buttonStyle(MainButton(strong: step == 4)) }
        let places = liveFolders
        let byHand = store.copies(of: token.name).filter { $0.by_hand == true }
        if !byHand.isEmpty {
            Text("Change it by hand in \(byHand.map(\.place).joined(separator: ", ")). Ocluso can't reach \(byHand.count == 1 ? "that place" : "those places").")
        }
        if !places.isEmpty {
            Text("New commands already get the new key. Restart anything still running in:")
            VStack(alignment: .leading, spacing: 4) {
                ForEach(places.prefix(4)) { p in
                    HStack(spacing: 8) {
                        Image(systemName: "folder").font(.ui(size: 10)).foregroundStyle(Theme.accent).accessibilityHidden(true)
                        Text(Folder.short(p.folder)).foregroundStyle(Theme.ink).lineLimit(1).truncationMode(.head)
                        Text(FolderRow.how(p)).lineLimit(1)
                    }
                }
                if places.count > 4 { Text("and \(places.count - 4) more") }
            }
        }
    }

    private var footer: some View {
        HStack(spacing: 8) {
            Spacer()
            if isStored {
                Button("Later") { dismiss() }.keyboardShortcut(.cancelAction).buttonStyle(MainButton(strong: false)).help("Ocluso reminds you to revoke the old key")
                Button(oldStillWorks == false ? "Done" : "Done, it's revoked") { store.finishReplacing(token.name); dismiss() }.keyboardShortcut(unsure ? nil : .defaultAction).buttonStyle(MainButton(strong: !unsure))
            } else {
                Button("Cancel") { if !opened { store.finishReplacing(token.name) }; dismiss() }.keyboardShortcut(.cancelAction).buttonStyle(MainButton(strong: false)).disabled(saving)
                Button(storeTitle) { Task { await save(check: canCheck) } }.keyboardShortcut(.defaultAction).buttonStyle(MainButton()).disabled(saving || trimmed.isEmpty)
            }
        }
        .controlSize(.large).disabled(saving)
    }

    /// The main button says where the key goes: into Ocluso's store, or into the manager others read too.
    private var storeTitle: String {
        guard token.writesElsewhere, let at = token.from else { return canCheck ? "Check and store" : "Store" }
        return (canCheck ? "Check and write to " : "Write to ") + Token.managerShort(at)
    }

    // MARK: Doing it

    private func result(of t: Token) -> Outcome {
        guard canCheck else { return .unchecked }
        guard let c = t.last_check else { // storing a new key forgets the last check
            return .stored("It hasn't been checked yet.")
        }
        if c.status == "valid" { return .works(CheckResponse(recorded: t).summary) }
        let why = KeyWords.sentence(KeyWords.plain(c.message ?? "", t))
        return .stored(why.isEmpty || why.hasSuffix("?") || why.hasSuffix(".") ? why : why + ".")
    }

    /// `rotate` exits 0 only if the new value was stored. With `--check` a
    /// rejected one is not, unless the check itself was unsure.
    private func save(check: Bool) async {
        guard !saving, !trimmed.isEmpty else { return }
        saving = true
        defer { saving = false }
        error = nil
        outcome = nil
        // If this replacement already stored a key, the CLI's "old value" is that
        // one, and the original may well be live. Known from the dates, so it
        // holds after a relaunch too.
        let before = store.tokens.first { $0.name == token.name } ?? token
        if store.replaceStage(before) == .stored { several = true; store.storedTwice.insert(token.name) }
        store.startReplacing(token) // before anything is stored, so quitting now loses nothing
        var args = ["rotate", token.name, "--stdin"]
        // The sheet said where it is written and who gets it; the CLI then doesn't ask again.
        if token.writesElsewhere { args.append("--yes") }
        if manualExpiry { args += ["--expires", Fmt.day.string(from: expiryDate)] }
        if check { args.append("--check") }
        let r = await store.perform(args, stdin: trimmed)
        // Written to a manager, the key is checked afterwards too, and a check that fails makes the CLI
        // exit with an error although the key is there. The newer date tells.
        let written = token.writesElsewhere && store.tokens.contains { $0.name == token.name && ($0.rotated_at ?? .distantPast) > (before.rotated_at ?? .distantPast) }
        guard r.ok || written else {
            if check, r.message.contains("was rejected") {
                outcome = .rejected(r.message.components(separatedBy: " was not changed: ").last?.components(separatedBy: ". To store it anyway").first.map(KeyWords.sentence) ?? "")
            } else {
                error = r.message.replacingOccurrences(of: ". If you really want it back, add --force", with: ".")
            }
            pasting = true
            return // keep the pasted value for another try
        }
        value = ""
        pasted.clear()
        if several { oldStillWorks = nil } else if r.stdout.contains("The OLD value still works") { oldStillWorks = true } else if r.stdout.contains("The old value no longer works") { oldStillWorks = false }
        // Only a list from after this replacement says anything about the new key.
        let now = store.tokens.first { $0.name == token.name && ($0.rotated_at ?? .distantPast) > (before.rotated_at ?? .distantPast) }
        if check || written && canCheck { outcome = now.map { result(of: $0) } ?? .stored("Its check could not be read.") } else { outcome = canCheck ? .stored("You stored it without a check.") : .unchecked }
        // Nothing left to remember: it works and the old one doesn't.
        if oldStillWorks == false, case .works = outcome { store.finishReplacing(token.name) }
    }

    private func checkAgain() async {
        saving = true
        defer { saving = false }
        let (_, e) = await store.runCheck(token.name)
        if !e.isEmpty { error = e }
        if let t = store.tokens.first(where: { $0.name == token.name }) { outcome = result(of: t) }
    }

    private func replaceAuto() async {
        saving = true
        defer { saving = false }
        error = nil
        store.startReplacing(token)
        let r = await store.perform(["rotate", token.name, "--auto", "--yes"] + (manualExpiry ? ["--expires", Fmt.day.string(from: expiryDate)] : []))
        guard r.ok else { error = r.message; return }
        oldStillWorks = false
        store.finishReplacing(token.name)
        if let t = store.tokens.first(where: { $0.name == token.name }), case .works(let s) = result(of: t) { outcome = .works(s) } else { outcome = .works("GitLab made the new key and revoked the old one.") }
    }
}
