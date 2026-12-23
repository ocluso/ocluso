import SwiftUI

/// Review a repository's key list (.ocluso.toml) and approve it: what it asks for now, and for which
/// commands. A key list is a request from whoever wrote the file, so nothing it names is handed out
/// until a person approves it here or with `ocluso trust`. Agents can't approve; the CLI refuses them.
struct ApproveProjectSheet: View {
    let project: ProjectInfo
    /// For the previews: the keys you have, so the store (which starts the CLI) is never touched.
    var stored: Set<String>? = nil
    @EnvironmentObject var store: TokenStore
    @Environment(\.dismiss) private var dismiss
    @State private var working = false
    @State private var error: String?

    private var file: String { project.file ?? (project.path + "/.ocluso.toml") }
    private var asksNow: [String] { project.nowTokens ?? project.tokens }
    private var commandsNow: [String] { project.nowCommands ?? project.commands }
    private var changed: Bool { project.state == "changed" }
    /// Keys the changed file asks for that the approved one didn't.
    private var added: Set<String> { changed && project.nowTokens != nil ? Set(asksNow).subtracting(project.tokens) : [] }
    private var dropped: [String] { changed && project.nowTokens != nil ? project.tokens.filter { !asksNow.contains($0) } : [] }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            VStack(alignment: .leading, spacing: 4) {
                Text(changed ? "Its key list changed" : "Approve this key list").font(.ui(size: 17, weight: .semibold)).foregroundStyle(Theme.ink)
                    .accessibilityAddTraits(.isHeader)
                Text(file).font(.mono(size: 12)).foregroundStyle(Theme.soft).textSelection(.enabled).lineLimit(1).truncationMode(.middle)
                Text(changed
                     ? "Someone changed it since you approved it\(project.since.map { " on \($0.formatted(date: .abbreviated, time: .omitted))" } ?? ""). Until you approve it again, commands here get none of its keys."
                     : "A key list is a request from whoever wrote the file. Commands in this folder get these keys only once you approve it.")
                    .font(.ui(size: 13)).foregroundStyle(Theme.soft).fixedSize(horizontal: false, vertical: true)
            }
            HStack(alignment: .top, spacing: 12) {
                box("It asks for") {
                    if asksNow.isEmpty { Text("No keys.").foregroundStyle(Palette.faint) }
                    ForEach(asksNow, id: \.self) { k in keyLine(k) }
                    ForEach(dropped, id: \.self) { k in
                        Text(k).font(.mono(size: 12)).strikethrough().foregroundStyle(Palette.faint)
                            + Text("  no longer asked for").font(.ui(size: 11.5)).foregroundStyle(Palette.faint)
                    }
                }
                box("For") {
                    Text(commandsNow.isEmpty ? "Every command run in this folder" : commandsNow.formatted(.list(type: .and)))
                        .font(commandsNow.isEmpty ? .ui(size: 12.5) : .mono(size: 12)).foregroundStyle(Theme.ink).fixedSize(horizontal: false, vertical: true)
                    if commandsNow.isEmpty {
                        Text("Any program started here gets them, scripts too.").font(.ui(size: 11.5)).foregroundStyle(Palette.amber).fixedSize(horizontal: false, vertical: true)
                    }
                    if changed, project.nowCommands != nil, Set(commandsNow) != Set(project.commands) {
                        Text("Before: " + (project.commands.isEmpty ? "every command" : project.commands.formatted(.list(type: .and))))
                            .font(.ui(size: 11.5)).foregroundStyle(Palette.faint).fixedSize(horizontal: false, vertical: true)
                    }
                }
                .frame(width: S(200))
            }
            if let e = error {
                InlineError(text: e)
                Text("To approve it in a terminal, where ocluso can ask more:").font(.ui(size: 12)).foregroundStyle(Theme.soft)
                CommandSnippet(command: "ocluso trust " + Folder.quoted((file as NSString).deletingLastPathComponent))
            }
            HStack(spacing: 8) {
                Button("Show the File") { Nav.reveal(file) }.buttonStyle(PillButton())
                Spacer(minLength: 8)
                Button("Cancel") { dismiss() }.buttonStyle(MainButton(strong: false)).keyboardShortcut(.cancelAction)
                Button(working ? "Approving\u{2026}" : (changed ? "Approve Again" : "Approve")) { Task { await approve() } }
                    .buttonStyle(MainButton()).keyboardShortcut(.defaultAction).disabled(working)
            }
        }
        .font(.ui(size: 13)).foregroundStyle(Theme.ink).padding(22).frame(width: S(640)).fixedSize(horizontal: false, vertical: true).background(Theme.paper)
    }

    private func keyLine(_ k: String) -> some View {
        let stored = self.stored?.contains(k) ?? store.tokens.contains { $0.name == k }
        return HStack(spacing: 6) {
            Text(k).font(.mono(size: 12)).foregroundStyle(Theme.ink).lineLimit(1).truncationMode(.middle)
            if added.contains(k) { StateChip(text: "New", tone: .new) }
            Spacer(minLength: 4)
            Text(stored ? "yours" : "you have none").font(.ui(size: 11.5)).foregroundStyle(stored ? Palette.soft : Palette.faint)
        }
    }

    private func box<C: View>(_ title: String, @ViewBuilder _ c: () -> C) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.ui(size: 11.5, weight: .semibold)).foregroundStyle(Palette.faint).textCase(.uppercase)
            c()
        }
        .padding(12).frame(maxWidth: .infinity, alignment: .topLeading)
        .background(Palette.box, in: Palette.card).overlay(Palette.card.strokeBorder(Palette.separator))
    }

    private func approve() async {
        working = true
        defer { working = false }
        error = nil
        let r = await store.perform(["trust", Folder.full(file), "--yes"])
        guard r.ok else { error = r.message; return }
        await store.refreshTrusted()
        await store.refreshReports()
        dismiss()
    }
}
