import SwiftUI

/// The first run: the setup has the window to itself, in five named steps. It opens with what the app is for,
/// then looks, moves keys, connects agents and shows it working. "Skip setup" is bottom left, Back and one main
/// button bottom right. Plain `ocluso` in a terminal starts it again.
struct Welcome: View {
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var run = SetupRun.shared
    /// 1 what it does, 2 look, 3 move keys, 4 agents, 5 see it work. OCLUSO_FIRST_RUN_STEP opens another step, for
    /// screenshots of each one; it only shows, it doesn't move or connect anything. Started again from Clean up,
    /// it opens on the keys to move.
    @State private var plantingDecoys = false
    @State private var step = ProcessInfo.processInfo.environment["OCLUSO_FIRST_RUN_STEP"].flatMap(Int.init).map { min(max($0, 1), 5) } ?? (SetupRun.shared.again ? 3 : 1)
    private static let names = ["What it does", "Look", "Move keys", "Connect agents", "See it work"]

    var body: some View {
        VStack(spacing: 0) {
            header
            Divider()
            GeometryReader { g in
                Scroll {
                    VStack(alignment: .leading, spacing: 0) { page(wide: g.size.width > 860) }
                        .padding(.horizontal, g.size.width > 860 ? 56 : 28).padding(.top, 32).padding(.bottom, 40)
                        .frame(maxWidth: 980, alignment: .leading).frame(maxWidth: .infinity)
                }
            }
            Divider()
            footer
        }
        .background(Palette.window)
        .font(.ui(size: 13)).foregroundStyle(Palette.ink)
        // The first page only says what the app is for: the look starts when you ask for it.
        .task(id: step > 1) { run.active = true; if step > 1 { await run.load() } }
        .onChange(of: run.phase) { _, p in if p == .moved, step == 3 { step = 4 } } // moved and connected: on to the agents
        // A key came some other way: from a terminal, or the full form.
        .onChange(of: store.tokens.isEmpty) { _, none in if !none, !run.adding, !store.settingUp, run.phase == .looking || run.phase == .plan, step <= 3 { run.leave() } }
        .onDisappear { Nav.shared.firstStep = nil }
    }

    // MARK: Frame

    /// The app's name, then the five steps by name: done ones ticked, this one in mint. A narrow window names only this one.
    private var header: some View {
        GeometryReader { g in
            let wide = g.size.width > 860
            HStack(spacing: wide ? 18 : 8) {
                Text(run.again ? "Set up this Mac" : "Welcome to Ocluso").font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(1)
                Spacer(minLength: 8)
                ForEach(1...5, id: \.self) { i in
                    let on = i == step, done = i < step
                    HStack(spacing: 6) {
                        ZStack {
                            Circle().strokeBorder(on ? Palette.mint : Palette.separator, lineWidth: 1.5)
                            if done { Image(systemName: "checkmark").font(.ui(size: 10, weight: .bold)).foregroundStyle(Palette.faint) }
                            else { Text("\(i)").font(.ui(size: 11.5, weight: .medium)).monospacedDigit().foregroundStyle(on ? Palette.mint : Palette.faint) }
                        }
                        .frame(width: S(22), height: S(22))
                        if wide || on { Text(Self.names[i - 1]).font(.ui(size: 13, weight: on ? .semibold : .regular)).foregroundStyle(on ? Palette.mint : Palette.faint).lineLimit(1).fixedSize() }
                    }
                }
            }
            .padding(.horizontal, 20).frame(maxHeight: .infinity)
            .accessibilityElement().accessibilityLabel("Step \(step) of 5: \(Self.names[step - 1])")
        }
        .frame(height: S(48))
    }

    private var footer: some View {
        HStack(spacing: 10) {
            if step < 5 {
                Button(run.again ? "Close" : "Skip setup") { run.leave() }.buttonStyle(.plain).foregroundStyle(Palette.faint).disabled(store.settingUp)
                    .help(run.again ? "" : "Plain ocluso in a terminal starts it again")
            }
            Spacer()
            if step == 1 { Text("Next it only looks. Nothing changes until you say so.").font(.ui(size: 13)).foregroundStyle(Palette.faint).lineLimit(2) }
            if step > 1, step != 4 || run.phase != .moving {
                Button("Back") { step -= 1 }.buttonStyle(PillButton()).disabled(store.settingUp || step == 4 && run.phase == .moved)
            }
            main
        }
        .padding(.horizontal, 20).padding(.vertical, 14)
    }

    @ViewBuilder private var main: some View {
        switch step {
        case 1:
            Button("Look for my keys") { step = 2 }.buttonStyle(MintButton()).keyboardShortcut(.defaultAction)
        case 2:
            Button("Next") { step = 3 }.buttonStyle(MintButton()).keyboardShortcut(.defaultAction).disabled(run.phase == .looking)
        case 3:
            if run.rows.isEmpty {
                Button(store.settingUp ? "Connecting…" : run.tools.isEmpty ? "Next" : "Connect agents") {
                    if run.tools.isEmpty { step = 4 } else { Task { await run.connect(store, key: nil); if run.error == nil { step = 4 } } }
                }
                .buttonStyle(MintButton()).keyboardShortcut(.defaultAction).disabled(store.settingUp || run.phase == .looking && run.error == nil)
            } else {
                Button(run.phase == .moving ? "Moving…" : moveTitle) { Task { await run.move(store) } }
                    .buttonStyle(MintButton()).keyboardShortcut(.defaultAction)
                    .disabled(run.phase != .plan || run.chosen.isEmpty && run.tools.isEmpty)
            }
        case 4:
            Button("Next") { step = 5 }.buttonStyle(MintButton()).keyboardShortcut(.defaultAction)
        default:
            Button("Open Ocluso") { run.leave() }.buttonStyle(MintButton()).keyboardShortcut(.defaultAction)
        }
    }

    private var moveTitle: String { run.chosen.isEmpty ? "Connect only" : "Move \(Fmt.count(Set(run.chosen.map(\.name)).count, "key"))" }

    private func title(_ t: Text, _ lead: String) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            t.font(.ui(size: 24, weight: .bold)).tracking(-0.3).fixedSize(horizontal: false, vertical: true).accessibilityAddTraits(.isHeader)
            Text(lead).font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
        }
        .padding(.bottom, 22)
    }

    @ViewBuilder private func page(wide: Bool) -> some View {
        switch step {
        case 1: WhatItDoes(wide: wide)
        case 2: look
        case 3: move(wide: wide)
        case 4: agents
        default: proof(wide: wide)
        }
    }

    // MARK: 2 · Look

    /// Each place checked, with what was found there.
    private struct Place: Identifiable {
        var id: String { name }
        let name: String
        let result: String
        var found = 0
        var done = true
        var skipped = false // not searched here: no tick
    }

    private var places: [Place] {
        guard let p = run.plan else {
            return ["Shell files and history", "Project .env files", "MCP settings", "AWS, Docker and npm logins"].map { Place(name: $0, result: "Looking…", done: false) }
        }
        func count(_ f: (String) -> Bool) -> Int { Set(p.keys.filter { f($0.file) }.map(\.name)).count }
        let shell = count { f in [".zshrc", ".bashrc", ".bash_profile", ".profile", ".zprofile", "history", "config.fish", ".zshenv"].contains { f.hasSuffix($0) || f.contains("/.\($0)") || f.contains("_history") } }
        let env = count { f in (f as NSString).lastPathComponent.hasPrefix(".env") || f.hasSuffix(".env") }
        let logins = count { f in f.contains("/.aws/") || f.hasSuffix(".npmrc") || f.contains("/.docker/") }
        let mcp = Set((p.mcp ?? []).flatMap { $0.keys ?? [] }).count
        func say(_ n: Int) -> String { n == 0 ? "nothing in plain text" : "\(Fmt.count(n, "key")) in plain text" }
        return [
            Place(name: "Shell files and history", result: say(shell), found: shell),
            Place(name: "Project .env files", result: say(env), found: env),
            Place(name: "MCP settings", result: say(mcp), found: mcp),
            Place(name: "AWS, Docker and npm logins", result: say(logins), found: logins),
            Place(name: "SSH keys", result: "sorted later, in Clean up", skipped: true),
            Place(name: "Agent logins", result: "kept by their own tools", skipped: true),
            Place(name: "Documents and Desktop", result: "not searched", skipped: true),
        ]
    }

    @ViewBuilder private var look: some View {
        title(Text(run.phase == .looking ? "Looking for keys on this Mac…" : "Looked for keys on this Mac"), "This only reads. Nothing changes until you say so.")
        VStack(spacing: 0) {
            ForEach(Array(places.enumerated()), id: \.element.id) { i, p in
                if i > 0 { Divider() }
                HStack(spacing: 12) {
                    Group {
                        if !p.done { ProgressView().controlSize(.small) }
                        else if p.found > 0 { Image(systemName: "exclamationmark.circle.fill").foregroundStyle(Palette.amberFill) }
                        else if p.skipped { Image(systemName: "minus.circle").foregroundStyle(Palette.faint) }
                        else { Image(systemName: "checkmark.circle.fill").foregroundStyle(Palette.green) }
                    }
                    .frame(width: 18)
                    Text(p.name).font(.ui(size: 13, weight: .medium))
                    Spacer()
                    Text(p.result).font(.ui(size: 13)).foregroundStyle(p.found > 0 ? Palette.amber : Palette.faint)
                }
                .padding(.horizontal, 16).padding(.vertical, 11)
                .accessibilityElement(children: .combine)
            }
        }
        .background(Palette.box, in: Palette.card).overlay(Palette.card.strokeBorder(Palette.separator))
        if let e = run.error { InlineError(text: e).padding(.top, 12); Button("Try again") { Task { await run.load() } }.buttonStyle(PillButton()).padding(.top, 8) }
    }

    // MARK: 3 · Move keys

    @ViewBuilder private func move(wide: Bool) -> some View {
        if run.phase == .looking, run.error == nil {
            title(Text("Looking for keys on this Mac\u{2026}"), "This only reads.")
            ProgressView().controlSize(.small)
        } else if run.rows.isEmpty, run.phase != .moved, !store.tokens.isEmpty {
            title(Text(run.error == nil ? "Nothing left to move" : "Couldn\u{2019}t look for keys"), run.error != nil ? "" : (run.plan?.staying ?? 0) > 0 ? "What stays, and why:" : "No keys in plain text in your shell files or MCP settings.")
            if let p = run.plan, p.staying > 0 { Staying(plan: p) }
            if let e = run.error { InlineError(text: e); Button("Try again") { Task { await run.load() } }.buttonStyle(PillButton()).padding(.top, 8) }
        } else if run.rows.isEmpty, run.phase != .moved {
            title(Text("Add your first key"), (run.plan?.staying ?? 0) > 0 ? "Ocluso found nothing it can move by itself." : "No keys in plain text in your shell files or MCP settings.")
            StoreChooser(label: "Keep keys in", plain: true).padding(.bottom, 16)
            TokenForm(mode: .add, embedded: true, done: { n in Task { await run.connect(store, key: n); step = 4 } })
                .clipShape(Palette.card).overlay(Palette.card.strokeBorder(Palette.separator))
            VStack(alignment: .leading, spacing: 12) {
                if let p = run.plan, p.staying > 0 { Staying(plan: p) }
                if let e = run.error { InlineError(text: e) }
                Seatbelt()
            }
            .padding(.top, 16)
        } else {
            title(Text("Found ") + Text(run.exposed == 1 ? "1 key" : "\(run.exposed) keys").foregroundColor(Palette.amber) + Text(" any program can read."),
                  "Move \(run.exposed == 1 ? "it" : "them") into \(store.addedKeysLabel). Each goes only to the commands that need it, so your tools work as before.")
            // Where they go is chosen here, before anything moves: every store by its name.
            if run.phase == .plan { StoreChooser(label: "Keep keys in", plain: true).padding(.bottom, 16) }
            if run.phase == .plan { CarePicker().padding(.bottom, 14) }
            SetupRows(wide: wide)
            VStack(alignment: .leading, spacing: 12) {
                if run.phase == .plan, !run.levelSummary.isEmpty {
                    Text(run.levelSummary).font(.ui(size: 13)).foregroundStyle(Palette.soft)
                }
                if let p = run.plan, p.staying > 0 { Staying(plan: p) }
                ForEach(run.warnings, id: \.self) { InlineError(text: $0) }
                if let e = run.error { InlineError(text: e) }
                let files = run.plan?.files.flatMap { $0 > 0 ? "This changes \(Fmt.count($0, "settings file")). Disconnect undoes it." : nil }
                let quit = run.apps.isEmpty ? nil : "Quit \(run.apps.formatted(.list(type: .and))) first: its MCP settings move too."
                if files != nil || quit != nil { Text([files, quit].compactMap { $0 }.joined(separator: " ")).font(.ui(size: 11.5)).foregroundStyle(quit == nil ? Palette.faint : Palette.amber) }
                // What the look covered, said where you decide: a key somewhere else is still there.
                Text("Looked in your shell files, history, MCP settings and the projects Ocluso knows. Not in other folders, Documents or Desktop.")
                    .font(.ui(size: 11.5)).foregroundStyle(Palette.faint).fixedSize(horizontal: false, vertical: true)
                    .padding(.horizontal, 14).padding(.vertical, 10).frame(maxWidth: .infinity, alignment: .leading)
                    .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(Palette.separator, style: StrokeStyle(lineWidth: 1, dash: [4, 3])))
                if run.phase == .plan { PageHint("firstrun-move", "Untick a key to leave it where it is.") }
                Seatbelt()
            }
            .padding(.top, 16)
        }
    }

    // MARK: 4 · Agents

    @ViewBuilder private var agents: some View {
        title(Text("Connect your AI agents"), "They use your keys without seeing them.")
        let here = store.tools.filter { $0.id != "shell" && $0.status != "not_installed" }
        VStack(spacing: 0) {
            if here.isEmpty { Text("No AI agent found on this Mac.").foregroundStyle(Palette.faint).padding(16) }
            ForEach(Array(here.enumerated()), id: \.element.id) { i, t in
                if i > 0 { Divider() }
                HStack(spacing: 12) {
                    ToolMark(id: t.id, size: 22)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(t.name).font(.ui(size: 13, weight: .semibold))
                        Text(note(t)).font(.ui(size: 11.5)).foregroundStyle(Palette.faint).fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer()
                    StateChip(text: t.status == "connected" ? "Connected" : t.status == "partial" ? "Partly connected" : "Not connected", tone: t.status == "connected" ? .good : .warn)
                    if t.status != "connected", let a = Nav.shared.toolAction(t) { Button(a.title) { a.run() }.buttonStyle(PillButton()) }
                }
                .padding(.horizontal, 16).padding(.vertical, 12)
            }
        }
        .background(Palette.box, in: Palette.card).overlay(Palette.card.strokeBorder(Palette.separator))
        let absent = store.tools.filter { $0.status == "not_installed" }.map(\.name)
        if !absent.isEmpty {
            Text("Not on this Mac: \(absent.formatted(.list(type: .and))).")
                .font(.ui(size: 11.5)).foregroundStyle(Palette.faint).fixedSize(horizontal: false, vertical: true).padding(.top, 12)
        }
    }

    private func note(_ t: IntegrationsResponse.Tool) -> String {
        if t.id == "codex", t.status == "connected" { return "Approve Ocluso\u{2019}s hooks in Codex with /hooks." }
        if t.status == "connected" { return t.guarded ? "Guarded" : "No guard" }
        let missing = (t.parts ?? []).filter { !$0.ok }.map(\.name)
        return missing.isEmpty ? (t.note.map { Prose.named(Outside.name($0, max: 140)) } ?? "") : "Missing: " + missing.joined(separator: ", ")
    }

    // MARK: 5 · See it work

    @ViewBuilder private func proof(wide: Bool) -> some View {
        let moved = Set(run.rows.filter { if case .good = $0.state { return true }; if case .bad(let t) = $0.state { return t.hasPrefix("Moved") }; return false }.map(\.name)).count
        title(moved > 0 ? Text("\(Fmt.count(moved, "key")) out of plain text. ").foregroundColor(Palette.mint) + Text("See it work.") : Text("See it work."),
              "Kept in \(store.addedKeysLabel) now. Each goes only to what you chose.")
        if moved > 0, let name = run.rows.first(where: { $0.on })?.name {
            HStack(alignment: .top, spacing: 14) {
                shell("Before", "$ echo $\(name)", "the key itself  ← any program could read this", Palette.amber)
                shell("Now", "$ echo $\(name)", "(empty)", Palette.mint)
            }
            .padding(.bottom, 18)
        }
        Proof(wide: wide, framed: true)
        // Optional, and last: nothing before it depends on it.
        HStack(alignment: .center, spacing: 16) {
            VStack(alignment: .leading, spacing: 2) {
                (Text("Decoy keys").font(.ui(size: 13, weight: .semibold)).foregroundColor(Palette.ink) + Text(" · optional").font(.ui(size: 13)).foregroundColor(Palette.faint))
                Text("Fake keys that catch whatever uses them.").font(.ui(size: 11.5)).foregroundStyle(Palette.soft)
            }
            Spacer(minLength: 8)
            Button("Set Up…") { plantingDecoys = true }.buttonStyle(MainButton(strong: false))
        }
        .padding(16).background(Palette.box, in: Palette.card).overlay(Palette.card.strokeBorder(Palette.separator)).padding(.top, 22)
        .sheet(isPresented: $plantingDecoys) { DecoySetupSheet { plantingDecoys = false } }
    }

    private func shell(_ title: String, _ command: String, _ result: String, _ tone: Color) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title).font(.ui(size: 11.5, weight: .semibold)).foregroundStyle(Palette.soft)
            VStack(alignment: .leading, spacing: 4) {
                Text(command).foregroundStyle(Palette.ink)
                Text(result).foregroundStyle(tone)
            }
            .font(.mono(size: 13)).padding(12).frame(maxWidth: .infinity, alignment: .leading)
            .background(Palette.field, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        }
        .frame(maxWidth: .infinity)
    }
}
