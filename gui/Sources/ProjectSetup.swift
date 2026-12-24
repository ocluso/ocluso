import SwiftUI

/// Mirrors `ocluso project init --json`: what a folder's code reads. Names only.
struct ProjectFound: Codable {
    struct Key: Codable, Identifiable, Hashable {
        var id: String { name }
        var name: String
        var file: String?
        var line: Int?
        var stored: Bool
    }
    var exists: Bool
    var keys: [Key]
    var commands: [String]
}

/// Writes down which keys a project needs. The CLI finds them and writes the file.
struct ProjectSetupView: View {
    let folder: URL
    @EnvironmentObject var store: TokenStore
    @Environment(\.dismiss) private var dismiss
    @State private var found: ProjectFound?
    @State private var chosen: Set<String> = []
    @State private var commands = ""
    @State private var error: String?
    @State private var working = false
    @State private var done = false

    private var path: String { Folder.short(folder.path) }
    private var names: [String] { (found?.keys ?? []).map(\.name).filter(chosen.contains) }
    private var missing: [String] { (found?.keys ?? []).filter { chosen.contains($0.name) && !$0.stored && !store.tokens.map(\.name).contains($0.name) }.map(\.name) }
    private var commandList: [String] { commands.split { $0 == "," || $0.isWhitespace }.map(String.init) }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            PageHeader(title: done ? "\(Folder.name(path)) is set up" : "Set up \(Folder.name(path))", text: path) { SymbolMark(symbol: "folder.fill", size: 40) } action: { EmptyView() }
            if let f = found {
                if done { finished } else if f.exists {
                    Text("It has a .ocluso.toml already. To approve it, and add what is missing, run this in a terminal:").foregroundStyle(Theme.soft).fixedSize(horizontal: false, vertical: true)
                    CommandSnippet(command: "cd \(Folder.quoted(path)) && ocluso")
                } else if f.keys.isEmpty {
                    Text("Ocluso found no code here that reads a key. If the project needs one all the same, name it in a terminal:").foregroundStyle(Theme.soft).fixedSize(horizontal: false, vertical: true)
                    CommandSnippet(command: "cd \(Folder.quoted(path)) && ocluso project init GITHUB_TOKEN")
                } else { choose(f) }
            } else if error == nil {
                ProgressView().frame(maxWidth: .infinity, minHeight: 80)
            }
            if let e = error { InlineError(text: e) }
            HStack(spacing: 8) {
                if working { ProgressView().controlSize(.small) }
                Spacer()
                let can = !done && found?.exists == false && found?.keys.isEmpty == false
                Button(can ? "Cancel" : "Done") { dismiss() }.keyboardShortcut(.cancelAction).buttonStyle(MainButton(strong: false)).disabled(working)
                if can { Button("Set up") { Task { await write() } }.keyboardShortcut(.defaultAction).buttonStyle(MainButton()).disabled(working || chosen.isEmpty) }
            }
            .controlSize(.large)
        }
        .font(.ui(size: 13)).foregroundStyle(Theme.ink)
        .padding(22).frame(width: 560).fixedSize(horizontal: false, vertical: true).background(Theme.paper)
        .interactiveDismissDisabled(working)
        .task { await load() }
    }

    @ViewBuilder private func choose(_ f: ProjectFound) -> some View {
        Text("Its code reads these keys. Tick the ones you need on your own machine.").foregroundStyle(Theme.soft).fixedSize(horizontal: false, vertical: true)
        ScrollView {
            VStack(alignment: .leading, spacing: 10) { ForEach(f.keys) { row($0) } }
                .padding(14).frame(maxWidth: .infinity, alignment: .leading)
        }
        .frame(height: min(CGFloat(f.keys.count) * 44 + 20, 284))
        .background(Theme.raised, in: Theme.shape).overlay(Theme.shape.strokeBorder(Theme.line))
        VStack(alignment: .leading, spacing: 6) {
            Text("Commands that get them by themselves").fontWeight(.medium)
            TextField("Commands", text: $commands, prompt: Text("tofu, npm")).modifier(FieldLook()).disabled(working)
            Text("Only in this folder. Anything else gets them with: ocluso run -- COMMAND").font(.ui(size: 11.5)).foregroundStyle(Theme.soft).fixedSize(horizontal: false, vertical: true)
        }
    }

    private func row(_ k: ProjectFound.Key) -> some View {
        HStack(spacing: 10) {
            Toggle(k.name, isOn: Binding(get: { chosen.contains(k.name) }, set: { if $0 { chosen.insert(k.name) } else { chosen.remove(k.name) } })).labelsHidden().toggleStyle(.checkbox).disabled(working).frame(width: 16)
            VStack(alignment: .leading, spacing: 1) {
                Text(k.name).font(.ui(size: 13, weight: .semibold, design: .monospaced)).lineLimit(1).truncationMode(.middle)
                if let f = k.file { Text(Outside.text(f, max: 120) + (k.line.map { ":\($0)" } ?? "")).font(.ui(size: 11.5)).foregroundStyle(Theme.soft).lineLimit(1).truncationMode(.middle) }
            }
            Spacer(minLength: 6)
            Text(k.stored ? "In Ocluso" : "Not in Ocluso yet").font(.ui(size: 11.5)).foregroundStyle(k.stored ? Theme.soft : Theme.warn).fixedSize()
        }
    }

    @ViewBuilder private var finished: some View {
        if let n = missing.first {
            HStack(spacing: 10) {
                Text("Still missing: \(missing.prefix(3).joined(separator: ", "))\(missing.count > 3 ? " and \(missing.count - 3) more" : "")").foregroundStyle(Theme.warn).fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 6)
                Button("Add key…") { store.sheet = .addNamed(n) }.buttonStyle(PillButton(strong: true))
            }
        } else {
            Text(commandList.isEmpty ? "Start commands there with: ocluso run -- COMMAND" : "Run \(commandList.formatted(.list(type: .and))) there as usual, in a new terminal.").fixedSize(horizontal: false, vertical: true)
        }
        Text("For your team: commit .ocluso.toml. It holds names, never keys. A teammate only types this in the folder:").foregroundStyle(Theme.soft).fixedSize(horizontal: false, vertical: true)
        CommandSnippet(command: "ocluso")
    }

    private func load() async {
        let r = await CLI.run(["project", "init", "--json"], cwd: folder.path)
        guard let f = r.json(ProjectFound.self) else {
            error = r.stderr.contains("unknown") ? "This version of the ocluso command can't do this yet. Update it with: brew upgrade ocluso" : r.message
            return
        }
        found = f
        let have = f.keys.filter(\.stored)
        chosen = Set((have.isEmpty && f.keys.count == 1 ? f.keys : have).map(\.name))
        commands = f.commands.joined(separator: ", ")
    }

    private func write() async {
        working = true
        defer { working = false }
        error = nil
        let r = await store.perform(["project", "init"] + names + (commandList.isEmpty ? [] : ["--commands", commandList.joined(separator: ",")]), cwd: folder.path)
        guard r.ok else { error = r.message; return }
        done = true
        await store.refreshReports()
    }
}
