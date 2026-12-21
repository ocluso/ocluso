import SwiftUI

// The sheets around connecting and importing, as the canvas draws every sheet ("Sheets"): a title with the same
// command, one line on what happens, a box of rows, a note, and the buttons.

/// The frame of these sheets.
struct SheetFrame<Content: View, Buttons: View>: View {
    let title: String
    var same: String?
    var intro: String
    var width: CGFloat = 660
    /// What was done, in green beside the buttons.
    var done = ""
    @ViewBuilder var content: Content
    @ViewBuilder var buttons: Buttons
    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            SheetTop(title: title, same: same, intro: intro)
            content
            HStack(spacing: 8) {
                if !done.isEmpty { Text(done).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.green).fixedSize(horizontal: false, vertical: true) }
                Spacer(minLength: 8)
                buttons
            }
            .controlSize(.large)
        }
        .padding(.horizontal, 24).padding(.top, 22).padding(.bottom, 18)
        .frame(width: width).fixedSize(horizontal: false, vertical: true)
        .background(Palette.window)
    }
}

/// A box of rows with a line between them.
struct SheetBox<Rows: View>: View {
    @ViewBuilder var rows: Rows
    var body: some View {
        VStack(spacing: 0) { _VariadicView.Tree(Lined()) { rows } }
            .padding(.horizontal, 14).padding(.vertical, 2)
            .background(Palette.box, in: Palette.card).overlay(Palette.card.strokeBorder(Palette.separator))
    }
    private struct Lined: _VariadicView_MultiViewRoot {
        func body(children: _VariadicView.Children) -> some View {
            ForEach(Array(children.enumerated()), id: \.element.id) { i, child in
                if i > 0 { Palette.separator.frame(height: 1) }
                child
            }
        }
    }
}

/// One row: a tick if it can be left out, what it is, its value, and at most one thing to do.
struct SheetRow<Trailing: View>: View {
    let label: String
    var value = ""
    var mono = true
    var tone: Color = Palette.ink
    var labelWidth: CGFloat = 170
    var on: Binding<Bool>?
    var inset = false // no tick of its own, among rows that have one
    @ViewBuilder var trailing: Trailing
    var body: some View {
        HStack(alignment: .center, spacing: 12) {
            if let on { Toggle(label, isOn: on).toggleStyle(.checkbox).labelsHidden().accessibilityLabel("\(label), \(value)") } else if inset { Color.clear.frame(width: 16, height: 1) }
            Text(label).font(.ui(size: 12.5)).foregroundStyle(Palette.faint).lineLimit(1).truncationMode(.middle).frame(width: S(labelWidth * 0.9), alignment: .leading).help(label)
            Text(value).font(mono ? .mono(size: 12) : .ui(size: 13)).foregroundStyle(tone).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
            trailing
        }
        .padding(.vertical, 9).opacity(on?.wrappedValue == false ? 0.6 : 1)
    }
}
extension SheetRow where Trailing == EmptyView {
    init(label: String, value: String = "", mono: Bool = true, tone: Color = Palette.ink, labelWidth: CGFloat = 170, on: Binding<Bool>? = nil, inset: Bool = false) {
        self.init(label: label, value: value, mono: mono, tone: tone, labelWidth: labelWidth, on: on, inset: inset) { EmptyView() }
    }
}

// MARK: - Connecting the terminal and agents

struct AgentSetupView: View {
    var tool: IntegrationsResponse.Tool? // nil: everything
    var disconnect = false
    var preview: String? // for renders: the plan `ocluso setup --diff` prints
    @EnvironmentObject var store: TokenStore
    @Environment(\.dismiss) private var dismiss
    @State private var diff = ""
    @State private var loading = true
    @State private var working = false
    @State private var off: Set<String> = [] // tools left out
    @State private var showLines = false
    @State private var done = ""
    @State private var error: String?
    @State private var planFailed = false

    private struct Change { let id: String; let action: String; let path: String }
    /// Headings in the plan look like "# [shell] modify /Users/maya/.zshrc".
    private var changes: [Change] {
        diff.split(separator: "\n").compactMap { l in
            guard l.hasPrefix("# ["), let end = l.firstIndex(of: "]") else { return nil }
            let rest = l[l.index(after: end)...].split(separator: " ", maxSplits: 1)
            return rest.count == 2 ? Change(id: String(l[l.index(l.startIndex, offsetBy: 3)..<end]), action: String(rest[0]), path: String(rest[1])) : nil
        }
    }
    private var tools: [IntegrationsResponse.Tool] { tool.map { [$0] } ?? store.tools.filter { $0.automatic != false && $0.status != "not_installed" } }
    private func name(_ id: String) -> String { id == "shell" ? "Terminal" : store.tools.first { $0.id == id }?.name ?? id }

    /// The parts that change something and are ticked, in the CLI's names. An agent can need the terminal too.
    private var chosen: [String] {
        let ids = Set(changes.map(\.id)).subtracting(off)
        if let t = tool { return ids.isEmpty ? [] : disconnect ? [t.id] : (t.only ?? t.id).split(separator: ",").map(String.init) }
        return Array(Set(ids.flatMap { id in (tools.first { $0.id == id }?.only ?? id).split(separator: ",").map(String.init) })).sorted()
    }
    private var command: [String] { [disconnect ? "teardown" : "setup"] + (tool.map { ["--only", disconnect ? $0.id : ($0.only ?? $0.id)] } ?? []) }

    var body: some View {
        let changes = changes, nothing = !loading && !planFailed && changes.isEmpty
        SheetFrame(title: disconnect ? "Disconnect \(tool.map { name($0.id) } ?? "")" : "Connect \(tool.map { name($0.id) } ?? "your terminal and AI apps")", same: "ocluso " + command.joined(separator: " "),
                   intro: planFailed ? "That didn\u{2019}t work. Nothing was changed." : disconnect ? "Your keys stay stored. Only the connection goes." : tool == nil ? "Commands get keys by themselves. AI apps use keys without seeing them." : tool?.id == "shell" ? "Commands get keys by themselves." : "It uses keys without seeing them.", done: done) {
            if loading { ProgressView().controlSize(.small).frame(maxWidth: .infinity).padding(.vertical, 24) }
            else if let e = error { InlineError(text: e) }
            if !loading, !planFailed, done.isEmpty {
                SheetBox {
                    ForEach(rows(changes), id: \.id) { r in
                        if r.files.isEmpty { SheetRow(label: name(r.id), value: disconnect ? "Not connected" : store.tools.first { $0.id == r.id }?.status == "connected" ? "Connected already" : "Nothing to change", mono: false, tone: Palette.faint, labelWidth: 130, inset: !nothing) }
                        else { SheetRow(label: name(r.id), value: r.files.map { Folder.short($0.path) }.joined(separator: "\n"), labelWidth: 130, on: tool == nil ? tick(r.id) : nil, inset: true) }
                    }
                    if !nothing { SheetRow(label: "Show", value: "Every changed line", mono: false, labelWidth: 130, on: $showLines) }
                }
                if showLines, !nothing {
                    SetupChanges(text: diff).frame(height: 240).background(Palette.box, in: Palette.card).overlay(Palette.card.strokeBorder(Palette.separator))
                }
                Text(disconnect ? "Files you haven\u{2019}t touched since are restored exactly." : "Your own settings stay. Disconnect undoes all of it. Agents can still read files they reach: Lock down closes that.")
                    .font(.ui(size: 12.5)).foregroundStyle(Palette.faint).fixedSize(horizontal: false, vertical: true)
            }
        } buttons: {
            if working { ProgressView().controlSize(.small) }
            Button(done.isEmpty && !nothing ? "Cancel" : "Done") { dismiss() }.buttonStyle(PillButton()).keyboardShortcut(.cancelAction).disabled(working)
            if planFailed { Button("Try again") { Task { await plan() } }.buttonStyle(MintButton()).disabled(working) }
            else if done.isEmpty, !nothing {
                Button(disconnect ? "Disconnect" : "Connect") { Task { await apply() } }.buttonStyle(MintButton()).keyboardShortcut(.defaultAction)
                    .disabled(loading || working || chosen.isEmpty)
            }
        }
        .interactiveDismissDisabled(working)
        .task { await plan() }
    }

    private func rows(_ changes: [Change]) -> [(id: String, files: [Change])] {
        var ids = tools.map(\.id)
        for c in changes where !ids.contains(c.id) { ids.append(c.id) }
        return ids.map { id in (id, changes.filter { $0.id == id }) }.sorted { !$0.files.isEmpty && $1.files.isEmpty }
    }

    private func tick(_ id: String) -> Binding<Bool> { Binding(get: { !off.contains(id) }, set: { if $0 { off.remove(id) } else { off.insert(id) } }) }

    private func plan() async {
        if let preview { diff = preview; loading = false; return }
        (loading, error) = (true, nil)
        let r = await CLI.run(command + ["--dry-run", "--diff"])
        guard !Task.isCancelled else { return }
        planFailed = !r.ok
        diff = r.ok ? r.stdout : ""
        error = r.ok ? nil : r.message
        loading = false
    }

    private func apply() async {
        working = true
        defer { working = false }
        error = nil
        let r = await store.perform([disconnect ? "teardown" : "setup", "--only", chosen.joined(separator: ","), "--yes"])
        await store.refreshSetup()
        await store.refreshReports()
        guard r.ok else { error = r.message; return }
        let apps = chosen.filter { $0 != "shell" }.map(name)
        done = disconnect ? "Disconnected. Your keys are still stored."
            : "Connected." + (chosen.contains("shell") ? " Open a new terminal." : "") + (apps.isEmpty ? "" : " Quit and reopen \(apps.formatted(.list(type: .and))).")
    }
}

// MARK: - Keys in shell files

/// Keys set in shell files. The CLI copies a value straight into the store, and removes a line only if its value
/// is still the stored one. This view never sees a value.
struct ImportView: View {
    var preview: [RCFinding]?
    @EnvironmentObject var store: TokenStore
    @Environment(\.dismiss) private var dismiss
    @State private var loading = true
    @State private var error: String?
    @State private var removing: (finding: RCFinding, plan: CleanupResponse.Line)? // waiting for confirmation

    var body: some View {
        let found = preview ?? store.rcFindings
        SheetFrame(title: "Keys in your shell files", same: "ocluso add NAME --from-rc", intro: "Every program you start can read these. Move each one in, then remove its line.") {
            if found.isEmpty {
                if loading { ProgressView().controlSize(.small).frame(maxWidth: .infinity).padding(.vertical, 24) }
                else { SheetBox { SheetRow(label: "None", value: "Your shell files hold no keys.", mono: false, tone: Palette.faint) } }
            } else {
                ScrollView { SheetBox { ForEach(found) { row($0) } } }.frame(maxHeight: 360).fixedSize(horizontal: false, vertical: found.count < 9)
            }
            if let e = error { InlineError(text: e) }
        } buttons: {
            if store.busy { ProgressView().controlSize(.small) }
            Button("Done") { dismiss() }.buttonStyle(MintButton()).keyboardShortcut(.defaultAction)
        }
        .task { if preview == nil { await store.refreshSetup() }; loading = false }
        .confirmationDialog("Remove \(removing?.finding.name ?? "") from line \(removing?.finding.line ?? 0)?",
                            isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }), presenting: removing) { r in
            Button("Remove Line", role: .destructive) { Task { await remove(r.finding) } }
            if r.plan.unbound == true, let t = store.tokens.first(where: { $0.name == r.plan.stored_as }) {
                Button("Choose Commands First…") { store.sheet = .edit(t) }
            }
        } message: { r in Text(warning(r.plan)) }
    }

    @ViewBuilder private func row(_ f: RCFinding) -> some View {
        let at = "\(Folder.short(f.file)), line \(f.line)"
        if f.kind != "literal" {
            SheetRow(label: f.name, value: at + " \u{00B7} set by a command", tone: Palette.faint)
        } else if let s = f.stored_as {
            SheetRow(label: f.name, value: at + " \u{00B7} in Ocluso" + (s == f.name ? "" : " as \(s)"), tone: Palette.green) {
                Button("Remove line\u{2026}") { Task { await prepareRemoval(f) } }.buttonStyle(PillButton()).disabled(store.busy)
            }
        } else {
            SheetRow(label: f.name, value: at + " \u{00B7} not in Ocluso") {
                Button("Move in") { Task { await add(f) } }.buttonStyle(PillButton()).disabled(store.busy)
            }
        }
    }

    private func warning(_ p: CleanupResponse.Line) -> String {
        var s = "The value stays stored in Ocluso as \(p.stored_as ?? p.name)."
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

    private func add(_ f: RCFinding) async {
        error = nil
        let r = await store.perform(["add", f.name, "--from-rc", f.location])
        if !r.ok { error = r.message }
        await store.refreshSetup()
    }
}

// MARK: - Import from a file

struct ImportFileView: View {
    let url: URL
    var preview: [ImportResponse.Item]?
    @EnvironmentObject var store: TokenStore
    @Environment(\.dismiss) private var dismiss
    @State private var items: [ImportResponse.Item]?
    @State private var chosen: Set<String> = []
    @State private var clean = true
    @State private var canClean = false // an older ocluso only copies
    @State private var working = false
    @State private var done = ""
    @State private var error: String?

    private var file: String { Folder.short(url.path) }
    /// Your own npm settings: taking its login out changes what npm and the like can do.
    private var isHomeNPM: Bool { url.standardizedFileURL.path == NSHomeDirectory() + "/.npmrc" }

    var body: some View {
        SheetFrame(title: "Import from \(file)", same: "ocluso import \(file)" + (canClean && clean ? " --clean" : ""),
                   intro: canClean && clean ? "Moves the keys into Ocluso, then takes them out of the file." : "Copies the keys into Ocluso. The file still holds them.", done: done) {
            if let items {
                if items.isEmpty { SheetBox { SheetRow(label: "None", value: "No keys found in this file.", mono: false, tone: Palette.faint) } }
                else {
                    ScrollView {
                        SheetBox {
                            ForEach(items) { row($0) }
                            if canClean, done.isEmpty {
                                SheetRow(label: "Then", value: "Take them out of \(file)", mono: false, on: $clean) {
                                    InfoDot("Its programs get the key from Ocluso instead. What changed is recorded without the keys, and ocluso says how to put it back.")
                                }
                            }
                        }
                    }
                    .frame(maxHeight: 380).fixedSize(horizontal: false, vertical: items.count < 9)
                }
            } else if error == nil { ProgressView().controlSize(.small).frame(maxWidth: .infinity).padding(.vertical, 24) }
            if isHomeNPM, canClean, clean, done.isEmpty, let key = items?.first(where: { $0.action == "import" && $0.kept == nil && chosen.contains($0.name) })?.name {
                Text("npm stays signed in to publish. pnpm, yarn and bun are signed out of npmjs, and installing a private package takes: ocluso run -t \(key) -- npm install")
                    .font(.ui(size: 12.5)).foregroundStyle(Palette.amber).fixedSize(horizontal: false, vertical: true)
            }
            if let e = error { InlineError(text: e) }
        } buttons: {
            if working { ProgressView().controlSize(.small) }
            Button(done.isEmpty ? "Cancel" : "Done") { dismiss() }.buttonStyle(PillButton()).keyboardShortcut(.cancelAction).disabled(working)
            if done.isEmpty { Button("Import \(chosen.count)") { Task { await run() } }.buttonStyle(MintButton()).keyboardShortcut(.defaultAction).disabled(working || chosen.isEmpty) }
        }
        .interactiveDismissDisabled(working)
        .task { await load() }
    }

    @ViewBuilder private func row(_ i: ImportResponse.Item) -> some View {
        let maker = i.provider.map { ProviderStyle.info($0).label }.map { $0 == "Key" ? "" : " \u{00B7} \($0)" } ?? ""
        if !done.isEmpty, i.action == "imported" {
            SheetRow(label: i.name, value: i.cleaned == true ? "Out of the file" : "Still in the file" + (i.kept.map { ": \($0)" } ?? ""), mono: false, tone: i.cleaned == true ? Palette.green : Palette.amber)
        } else if i.action == "import" {
            // What will stay in the file is said before, not after.
            SheetRow(label: i.name, value: "Line \(i.line)\(maker)" + (clean ? i.kept.map { "\nStays in the file: \($0)" } ?? "" : ""), mono: false, on: tick(i.name))
        } else {
            SheetRow(label: i.name, value: "Line \(i.line)" + (i.reason.map { " \u{00B7} \($0)" } ?? ""), mono: false, tone: Palette.faint, inset: done.isEmpty)
        }
    }

    private func tick(_ n: String) -> Binding<Bool> { Binding(get: { chosen.contains(n) }, set: { if $0 { chosen.insert(n) } else { chosen.remove(n) } }) }

    private func load() async {
        if let preview { items = preview; canClean = true; chosen = Set(preview.filter { $0.action == "import" }.map(\.name)); return }
        var r = await CLI.run(["import", url.path, "--clean", "--dry-run", "--json"])
        canClean = r.ok
        if !r.ok { r = await CLI.run(["import", url.path, "--dry-run", "--json"]) }
        guard let d = r.json(ImportResponse.self) else { error = r.message; return }
        items = d.items
        chosen = Set(d.items.filter { $0.action == "import" }.map(\.name))
    }

    private func run() async {
        working = true
        defer { working = false }
        error = nil
        let r = await store.perform(["import", url.path, "--only", chosen.sorted().joined(separator: ",")] + (canClean && clean ? ["--clean"] : []) + ["--yes", "--json"])
        guard r.ok, let d = r.json(ImportResponse.self) else { error = r.message; return }
        items = d.items.filter { $0.action == "imported" }
        let n = items?.count ?? 0, left = items?.filter { $0.cleaned != true }.count ?? 0
        done = "Imported \(Fmt.count(n, "key"))." + (left == 0 ? " \(file) no longer holds \(n == 1 ? "it" : "them")." : left == n ? " \(file) still holds \(n == 1 ? "it" : "them")." : " \(file) still holds \(left).")
    }
}
