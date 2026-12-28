import SwiftUI

/// How far the user got with a new SSH key. Kept by key name, so that it can wait for days. Holds no secret.
struct SSHSetup: Codable, Equatable {
    enum Use: String, Codable { case github, server, sign }
    enum Step: String, Codable { case place, check, settings, retire, done }
    var use: Use
    var host: String
    var old: String?      // the file of the key it replaces
    var oldName: String?  // that key's name, if Ocluso holds it
    var oldSum: String?   // of that file, so that no other one is thrown away
    var step = Step.place
    var still: [String]?  // hosts that go on using the old key

    var steps: [Step] { use == .sign ? [.place, .settings] : [.place, .check, .settings] + (old == nil ? [] : [.retire]) }
    /// "web.example.com" in "me@web.example.com:22"
    var shown: String { use == .github ? "GitHub" : String(host.split(separator: "@").last?.split(separator: ":").first ?? "") }
    /// The old file, if it is still the one the user chose.
    @MainActor var oldFile: KeyFound? { TokenStore.shared.keyFiles.first { $0.path == old && $0.sum == oldSum && oldSum != nil } }
    @MainActor var oldToken: Token? { TokenStore.shared.tokens.first { $0.name == oldName } }
    /// Other places that still name the old key.
    @MainActor var elsewhere: [String] { still ?? (oldFile?.use?.hosts ?? []).filter { $0 != shown && $0 != host } }
    mutating func next() { let i = steps.firstIndex(of: step) ?? 0; step = i + 1 < steps.count ? steps[i + 1] : .done }

    private static let key = "sshSetups"
    static var all: [String: SSHSetup] {
        get { UserDefaults.standard.data(forKey: key).flatMap { try? JSONDecoder().decode([String: SSHSetup].self, from: $0) } ?? [:] }
        set { UserDefaults.standard.set(try? JSONEncoder().encode(newValue), forKey: key) }
    }
}

/// Makes an SSH key, or goes on where the user stopped.
struct NewSSHView: View {
    var old: String?
    var oldName: String?
    var resume: String? // the key's name
    @EnvironmentObject var store: TokenStore
    @Environment(\.dismiss) private var dismiss

    @State private var name: String?
    @State private var plan = SSHSetup(use: .github, host: "github.com")
    @State private var server = ""
    @State private var agents = true
    @State private var touch = false
    @State private var spare = false
    @State private var pass = ""
    @State private var again = ""
    @State private var changes: [String] = []
    @State private var said: [SSHSetup.Step: String] = [:]
    @State private var error: String?
    @State private var terminal: String? // what to run when Ocluso can't log in by itself
    @State private var working = false
    @State private var removed = false

    private var token: Token? { store.tokens.first { $0.name == name } }
    private var pub: String { (token?.key_file?.pub ?? "") + " ocluso-\(name ?? "")" }
    private var oldFile: String { ((plan.old ?? old ?? "") as NSString).lastPathComponent }
    private var known: KeyFound? { store.keyFiles.first { $0.path == old } }
    private var hosts: [String] { (known?.use?.hosts ?? []).filter { !$0.contains(" ") && !$0.contains("*") && $0 != "github.com" } }
    private var target: String { server.trimmingCharacters(in: .whitespaces) }
    private var okTarget: Bool { target.range(of: #"^([A-Za-z0-9_][A-Za-z0-9_.-]*@)?[A-Za-z0-9][A-Za-z0-9_.-]*(:[0-9]{1,5})?$"#, options: .regularExpression) != nil }
    private var ready: Bool { !working && (plan.use != .server || okTarget) && (!spare || !pass.isEmpty && pass == again) }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            SheetTop(title: title, same: name == nil ? "ocluso ssh new" : nil, intro: sub)
            if name == nil { form } else { progress }
            if let e = error { InlineError(text: e) }
            if let t = terminal { CommandSnippet(command: t) }
            HStack(spacing: 8) {
                if working { ProgressView().controlSize(.small) }
                Spacer()
                if name == nil {
                    Button("Cancel") { dismiss() }.buttonStyle(MainButton(strong: false)).keyboardShortcut(.cancelAction).disabled(working)
                    Button("Make the Key") { Task { await make() } }.buttonStyle(MainButton()).keyboardShortcut(.defaultAction).disabled(!ready)
                } else {
                    Button(plan.step == .done ? "Done" : "Go On Later") { dismiss() }.buttonStyle(MainButton(strong: plan.step == .done)).keyboardShortcut(plan.step == .done ? .defaultAction : .cancelAction).disabled(working)
                }
            }
        }
        .font(.ui(size: 13)).padding(24).frame(width: S(560)).fixedSize(horizontal: false, vertical: true).background(Theme.paper)
        .interactiveDismissDisabled(working)
        .onAppear(perform: load)
    }

    private var title: String {
        if plan.old ?? old != nil { return "Replace \(oldFile)" }
        return name == nil ? "New SSH key" : (plan.use == .sign ? "New key for signing commits" : "New SSH key for \(plan.shown)")
    }
    private var sub: String {
        if name != nil { return plan.step == .done ? "\(name ?? "") is ready." : "You can stop after any step and go on later, from the key's page." }
        return old == nil ? "Ocluso makes the key and keeps the private half. It is never a plain file on your disk." : "The new key is never a plain file, and the old one works until the new one does."
    }

    private func load() {
        if let resume, let s = SSHSetup.all[resume] { name = resume; plan = s; if s.step == .settings { Task { await preview() } }; Task { await store.refreshKeyFiles() }; return }
        guard old != nil else { return }
        if known?.use?.hosts?.contains("github.com") != true, let h = hosts.first { plan.use = .server; server = h }
    }

    // MARK: Before there is a key

    private var form: some View {
        VStack(alignment: .leading, spacing: 16) {
            VStack(alignment: .leading, spacing: 8) {
                Text(old == nil ? "What is it for?" : "Where do you use the old key?").font(.ui(size: 13, weight: .semibold))
                HStack(spacing: 8) { pick(.github, "GitHub"); pick(.server, "A server"); if old == nil { pick(.sign, "Signing commits") } }
            }
            if plan.use == .server {
                TextField("Log in as", text: $server, prompt: Text("me@web.example.com, or a name from your SSH settings")).modifier(FieldLook()).accessibilityLabel("Server")
                if hosts.count > 1 { FlowLayout(spacing: 6) { Text("Named for").foregroundStyle(Theme.soft).padding(.vertical, 2); ForEach(hosts.prefix(8), id: \.self) { h in Button { server = h } label: { Chip(text: h) }.buttonStyle(.plain) } } }
            }
            VStack(spacing: 0) {
                option("AI agents may use it", "They can push and log in with it. They are never shown the key.", $agents)
                Hairline()
                option("Ask for Touch ID every time", "macOS asks before each use.", $touch)
                Hairline()
                option("Keep a spare copy", "A file locked with a passphrase you choose, in case you lose your keychain.", $spare)
                if spare {
                    HStack(spacing: 8) { SecureField("Passphrase", text: $pass, prompt: Text("Passphrase")).modifier(FieldLook()); SecureField("Again", text: $again, prompt: Text("The same again")).modifier(FieldLook()) }.padding([.horizontal, .bottom], 12)
                }
            }
            .boxed()
        }
        .foregroundStyle(Theme.ink).disabled(working)
    }
    private func pick(_ u: SSHSetup.Use, _ text: String) -> some View {
        Button { plan.use = u } label: { Text(text).foregroundStyle(plan.use == u ? Theme.accent : Theme.ink) }
            .buttonStyle(MainButton(strong: false)).overlay(Theme.shape.strokeBorder(plan.use == u ? Theme.accent : .clear, lineWidth: 1.5).allowsHitTesting(false)).accessibilityAddTraits(plan.use == u ? .isSelected : [])
    }
    private func option(_ t: String, _ d: String, _ on: Binding<Bool>) -> some View {
        Toggle(isOn: on) { VStack(alignment: .leading, spacing: 2) { Text(t); Text(d).font(.ui(size: 11.5)).foregroundStyle(Theme.soft).fixedSize(horizontal: false, vertical: true) }.frame(maxWidth: .infinity, alignment: .leading) }
            .toggleStyle(.switch).controlSize(.small).tint(Theme.good).padding(12)
    }

    private struct Made: Decodable { var name: String; var warning: String? }
    private func make() async {
        guard ready else { return }
        working = true; error = nil
        defer { working = false }
        plan.host = plan.use == .server ? target : "github.com"
        plan.old = old; plan.oldName = oldName; plan.oldSum = known?.sum
        let base = plan.use == .sign ? "signing" : plan.use == .github ? "github" : plan.shown.lowercased().split(separator: ".").first.map(String.init) ?? "server"
        var args = ["ssh", "new", "--name", base, "--json"]
        if !agents { args.append("--no-agents") }
        var stdin: String?
        if spare, let b = try? JSONEncoder().encode(["backup": pass]) { args.append("--stdin"); stdin = String(decoding: b, as: UTF8.self) }
        let r = await store.perform(args, stdin: stdin)
        pass = ""; again = ""
        guard r.ok, let m = r.json(Made.self) else { error = r.message; return }
        name = m.name
        keep()
        if let w = m.warning, !w.isEmpty { error = "The key is made, but \(w)" }
        if touch {
            let t = await store.perform(["edit", m.name, "--touch-id"])
            if !t.ok { error = "The key is made, but it doesn't ask for Touch ID: \(t.message)" }
        }
    }
    private func keep() { guard let name else { return }; SSHSetup.all[name] = plan.step == .done ? nil : plan; store.objectWillChange.send() }
    private func advance(_ text: String = "") { said[plan.step] = text; error = nil; terminal = nil; plan.next(); keep(); if plan.step == .settings { Task { await preview() } } }

    // MARK: The steps

    private var progress: some View {
        VStack(alignment: .leading, spacing: 0) {
            StepRow(n: 1, title: "Key made", state: .done, last: false) { Text("The private half is locked with \(token?.storeLabel ?? "macOS Keychain"). It was never a plain file.") }
            ForEach(Array(plan.steps.enumerated()), id: \.element) { i, s in
                let at = plan.steps.firstIndex(of: plan.step) ?? plan.steps.count
                StepRow(n: i + 2, title: words(s), state: i < at ? .done : (i == at ? .now : .waiting), last: i == plan.steps.count - 1) {
                    if i < at, let t = said[s], !t.isEmpty { Text(t).foregroundStyle(Theme.good) }
                    if i == at { step(s).disabled(working) }
                }
            }
        }
    }
    private func words(_ s: SSHSetup.Step) -> String {
        switch s {
        case .place: return plan.use == .server ? "Put the public half on \(plan.shown)" : (plan.use == .sign ? "Add the public half to GitHub, as a signing key" : "Add the public half to GitHub")
        case .check: return "Check that you can log in"
        case .settings: return plan.use == .sign ? "Sign your commits with it" : "Use it for \(plan.host == "github.com" ? "github.com" : plan.shown)"
        case .retire: return "Retire \(oldFile)"
        case .done: return ""
        }
    }

    @ViewBuilder private func step(_ s: SSHSetup.Step) -> some View {
        switch s {
        case .place:
            Text(plan.use != .server ? (plan.use == .sign ? "On the page that opens, choose Signing Key as the type, paste it and save." : "Paste it on the page that opens, and save.") : "Ocluso logs in the way you do now and adds it next to the keys that are there.")
            Text(pub).font(.ui(size: 11.5, design: .monospaced)).foregroundStyle(Theme.ink).textSelection(.enabled).lineLimit(3).padding(8).frame(maxWidth: .infinity, alignment: .leading).background(Theme.field, in: Theme.shape)
            HStack(spacing: 8) {
                if plan.use == .server {
                    Button("Add It for Me") { Task { await add() } }.buttonStyle(MainButton())
                    Button("Copy") { copy() }.buttonStyle(MainButton(strong: false))
                    Button("It's There") { advance() }.buttonStyle(MainButton(strong: false))
                } else {
                    Button("Copy and Open GitHub") { copy(); if let u = URL(string: "https://github.com/settings/ssh/new") { NSWorkspace.shared.open(u) } }.buttonStyle(MainButton())
                    Button("I've Added It") { advance() }.buttonStyle(MainButton(strong: false))
                }
            }
        case .check:
            Text("Ocluso tries the new key, and only the new key.")
            HStack(spacing: 8) { Button("Check Now") { Task { await check() } }.buttonStyle(MainButton()); Button("Back") { plan.step = .place; error = nil; keep() }.buttonStyle(MainButton(strong: false)) }
        case .settings:
            Text(plan.use == .sign ? "This changes your git settings, for all repositories. A test signature is checked first." : "This changes ~/.ssh/config.")
            if !changes.isEmpty {
                VStack(alignment: .leading, spacing: 2) { ForEach(changes, id: \.self) { l in Text(l).foregroundStyle(l.hasPrefix("+") ? Theme.good : (l.hasPrefix("-") ? Theme.warn : Theme.soft)) } }
                    .font(.ui(size: 11.5, design: .monospaced)).textSelection(.enabled).padding(8).frame(maxWidth: .infinity, alignment: .leading).background(Theme.field, in: Theme.shape)
            }
            HStack(spacing: 8) {
                Button(plan.use == .sign ? "Change Git Settings" : "Change SSH Settings") { Task { await change() } }.buttonStyle(MainButton())
                Button("Skip") { advance("Skipped"); if plan.step == .retire { advance("Kept, because ssh still uses it") } }.buttonStyle(MainButton(strong: false))
            }
        case .retire:
            Text(plan.use == .github ? "Delete it on GitHub, so that a copied file is worth nothing. Used anywhere else? Replace it there first." : "Take it off \(plan.shown), so that a copied file is worth nothing. Used anywhere else? Replace it there first.").fixedSize(horizontal: false, vertical: true)
            if !plan.elsewhere.isEmpty { Text("Your SSH settings still name it for \(plan.elsewhere.prefix(4).formatted(.list(type: .and))). Without it you can't log in there.").foregroundStyle(Theme.warn).fixedSize(horizontal: false, vertical: true) }
            HStack(spacing: 8) {
                if plan.use == .github { Button("Open GitHub") { if let u = URL(string: "https://github.com/settings/keys") { NSWorkspace.shared.open(u) }; removed = true }.buttonStyle(MainButton(strong: !removed)) }
                else { Button(removed ? "Removed There" : "Remove It There") { Task { await unadd() } }.buttonStyle(MainButton(strong: !removed)).disabled(removed) }
                if plan.oldFile != nil { Button("Move the File to the Trash") { Task { await trash() } }.buttonStyle(MainButton(strong: removed && plan.elsewhere.isEmpty)) }
                else if let t = plan.oldToken { Button("Delete It from Ocluso…") { dismiss(); DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { store.deleting = t } }.buttonStyle(MainButton(strong: removed && plan.elsewhere.isEmpty)) }
                Button("Keep It for Now") { advance("Kept for now") }.buttonStyle(MainButton(strong: false))
            }
        case .done: EmptyView()
        }
    }

    private func copy() { NSPasteboard.general.clearContents(); NSPasteboard.general.setString(pub, forType: .string) }
    private func run(_ args: [String]) async -> CLI.Result {
        working = true; error = nil; terminal = nil
        defer { working = false }
        return await store.perform(["ssh"] + args + ["--json"])
    }
    private func add() async {
        guard let name else { return }
        let r = await run(["add", name, plan.host, "--batch"])
        if r.ok { advance("\(plan.shown) has it") } else { error = "Ocluso can't log in there without asking you something. Run this in a terminal, then press “It's There”:"; terminal = "ocluso ssh add \(name) \(plan.host)" }
    }
    private struct Tried: Decodable { var ok: Bool; var `as`: String?; var why: String? }
    private func check() async {
        guard let name else { return }
        let r = await run(["test", name, plan.host])
        guard r.ok, let t = r.json(Tried.self) else { error = r.message; return }
        if t.ok { advance((t.as ?? "").isEmpty ? "Logged in to \(plan.shown)" : "\(plan.shown) knows you as \(t.as ?? "")") } else { error = KeyWords.sentence(t.why ?? "ssh could not log in") }
    }
    private struct Changes: Decodable { var changes: [String]; var second: Bool?; var still: [String]? }
    private var settingArgs: [String] { plan.use == .sign ? ["sign", name ?? ""] : ["use", name ?? "", plan.host] + (plan.old.map { ["--instead-of", $0] } ?? []) }
    private func preview() async {
        let r = await run(settingArgs + ["--dry-run"])
        if r.ok, let c = r.json(Changes.self) { changes = c.changes } else { error = r.message }
    }
    private func change() async {
        let r = await run(settingArgs + ["--yes"])
        if r.ok { plan.still = r.json(Changes.self)?.still; advance(plan.use == .sign ? "The test signature is good" : (r.json(Changes.self)?.second == true ? "ssh tries it first. A setting for several hosts still names the old key" : "ssh uses it from now on")) } else { error = r.message }
    }
    private func unadd() async {
        guard let name, let old = plan.old else { return }
        let r = await run(["unadd", name, plan.host, "--key", old, "--yes"])
        if r.ok { removed = true } else { error = r.message }
    }
    /// Looks again first: days may have passed, and another file may be there now.
    private func trash() async {
        working = true; error = nil
        defer { working = false }
        await store.refreshKeyFiles()
        guard let f = plan.oldFile else { error = "\(oldFile) is not the file it was, so it was left alone."; return }
        do {
            for p in [f.path, f.path + ".pub"] where FileManager.default.fileExists(atPath: p) { try FileManager.default.trashItem(at: URL(fileURLWithPath: p), resultingItemURL: nil) }
            await store.refreshKeyFiles()
            if plan.oldToken == nil { advance("In the Trash") }
        } catch { self.error = error.localizedDescription }
    }
}

/// One numbered step with a line to the next.
struct StepRow<Content: View>: View {
    enum State { case done, now, waiting }
    let n: Int
    let title: String
    let state: State
    let last: Bool
    @ViewBuilder let content: Content
    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            VStack(spacing: 0) {
                ZStack {
                    Circle().fill(state == .done ? Theme.good.opacity(0.16) : (state == .now ? Palette.mintFill : Theme.pane))
                    if state == .done { Image(systemName: "checkmark").font(.ui(size: 10, weight: .bold)).foregroundStyle(Theme.good) }
                    else { Text("\(n)").font(.ui(size: 11.5, weight: .semibold)).foregroundStyle(state == .now ? Palette.onMint : Theme.soft) }
                }
                .frame(width: 24, height: 24)
                if !last { Rectangle().fill(Theme.line).frame(width: 1.5).frame(minHeight: 10, maxHeight: .infinity) }
            }
            .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 8) {
                Text(title).font(.ui(size: 13, weight: state == .now ? .semibold : .medium)).foregroundStyle(state == .waiting ? Theme.soft : Theme.ink).frame(minHeight: S(24)).accessibilityLabel("Step \(n): \(title)\(state == .done ? ", done" : "")")
                content
            }
            .padding(.bottom, last ? 0 : 12).frame(maxWidth: .infinity, alignment: .leading)
        }
        .font(.ui(size: 13)).foregroundStyle(Theme.soft).fixedSize(horizontal: false, vertical: true)
    }
}

/// On a key's page, while its setup is not finished.
struct SSHUnfinished: View {
    let token: Token
    @EnvironmentObject var store: TokenStore
    var body: some View {
        if let s = SSHSetup.all[token.name], s.step != .retire || s.oldFile != nil || s.oldToken != nil {
            HStack(spacing: 8) {
                Text(s.step == .retire ? "The new key works. The old one, \(((s.old ?? "") as NSString).lastPathComponent), is still around." : "This key is made, but not in use yet.").font(.ui(size: 13)).foregroundStyle(Theme.ink).fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 8)
                Button("Go On") { store.sheet = .newSSH(old: nil, name: nil, resume: token.name) }.buttonStyle(MainButton())
            }
            .padding(16).boxed(edge: Palette.amberEdge)
        }
    }
}
