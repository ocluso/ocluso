import SwiftUI

/// What puts one place on Clean up right, in order: what happens, what to know first, and what the button does.
struct PlainFix: Equatable {
    struct Step: Equatable { var text: String; var command: String? }
    enum Act: Equatable {
        case trash              // the file goes to the Trash; Undo puts it back
        case run([String])      // ocluso does it
        case deleteTyped        // the commands of a history file that hold a key
        case edit               // only the user knows which lines
        case none
    }
    var steps: [Step]
    var act: Act
    var button = ""
    /// The steps come one after the other; else they are things to know, or a choice.
    var ordered = false

    init(_ s: PlainResponse.Spot) {
        let file = (s.file as NSString).lastPathComponent
        let command = Fix.command(s.fix, given: s.fix_command)
        // As the CLI quoted it for a shell.
        let quoted = command.flatMap { c in ["rm -r ", "rm "].first(where: c.hasPrefix).map { String(c.dropFirst($0.count)) } }
        switch s.place {
        case "kubernetes" where s.kubectl_reads == false:
            steps = [Step(text: "Probably an old copy. Nothing uses it unless a script or $KUBECONFIG names it. If none does, move it to the Trash; Undo puts it back.")]
            if let q = quoted { steps.append(Step(text: "Still using it? Keep the file and move its logins into Ocluso instead. In a terminal:", command: "KUBECONFIG=\(q) ocluso kube move")) }
            (act, button) = (.trash, "Move to Trash")
        case "kubernetes":
            let n = s.count == 1 ? "the login" : "these \(s.count) logins"
            steps = [Step(text: "Ocluso stores \(n). In the file, a command takes \(s.count == 1 ? "its" : "their") place, which kubectl runs to sign in. kubectl works as before."),
                     Step(text: "kubectl then connects to one of the clusters, to see that it works. If it can\u{2019}t sign in, the file is put back as it was."),
                     Step(text: "To put a login back later:", command: "ocluso kube restore NAME")]
            if s.fix?.contains("kubectl is needed") == true {
                steps.insert(Step(text: "This needs kubectl, which Ocluso didn\u{2019}t find. Install it first, for example:", command: "brew install kubectl"), at: 0)
            }
            (act, button) = (.run(["kube", "move", "--yes"]), s.count == 1 ? "Move the login" : "Move \(s.count) logins")
        case "aws" where file == "config": // the AWS tools read this one: it must stay
            steps = [Step(text: "The AWS tools read this file, so take out only the lines with the key. Commands that used it need the key from Ocluso then: add it there first.")]
            (act, button) = (.edit, "Open in Editor")
        case "aws":
            steps = [Step(text: "The AWS tools don\u{2019}t read this file. If no script of yours does, move it to the Trash; Undo puts it back."),
                     Step(text: "Any program could read the key. If it is still active, make a new one in the AWS console under IAM \u{203A} Users \u{203A} Security credentials, and deactivate this one.")]
            (act, button) = (.trash, "Move to Trash")
        case "aws_temporary":
            steps = [Step(text: "Nothing to do. These keys stop working by themselves, mostly within hours.")]
            act = .none
        case "history":
            steps = [Step(text: "Replace the key at its provider: make a new one there, and revoke this one. It was readable all along, and deleting the command doesn\u{2019}t change that."),
                     Step(text: "Then delete the command from your history. This can\u{2019}t be undone.")]
            (act, ordered) = (.deleteTyped, true)
        case "passwords" where file == ".git-credentials":
            steps = [Step(text: "Have git keep passwords in the macOS keychain instead. In a terminal:", command: "git config --global --replace-all credential.helper osxkeychain"),
                     Step(text: "Then move this file to the Trash. git asks for each password once more, so have them at hand, or make new tokens. Undo puts the file back.")]
            (act, button, ordered) = (.trash, "Move to Trash", true)
        case "passwords" where file == ".npmrc" || file == "hosts.yml":
            let tool = file == ".npmrc" ? "npm" : "gh"
            steps = [Step(text: "Ocluso can take over \(tool)\u{2019}s login, and \(tool) goes on working in your terminal. In a terminal:", command: "ocluso logins move \(tool)"),
                     Step(text: "Something else in the file? Take it out in your editor.")]
            (act, button) = (.edit, "Open in Editor")
        case "passwords":
            steps = [Step(text: "Take out the machines you no longer use. Programs such as curl read the others from here, so any program still can.")]
            (act, button) = (.edit, "Open in Editor")
        default:
            if let c = command, c.hasPrefix("ocluso ") {
                steps = [Step(text: "In a terminal. It shows what it will do, and asks first:", command: c)]
                act = .none
            } else {
                steps = [Step(text: s.fix.map { KeyWords.sentence(Outside.text($0, max: 300)) } ?? "Replace the key at its provider, then take it out of the file.")]
                if let c = command { steps.append(Step(text: "In a terminal:", command: c)) }
                (act, button) = (.edit, "Open in Editor")
            }
        }
    }
}

/// Mirrors `ocluso cleanup --typed --json`: commands that hold a key, which is dots.
struct TypedCommands: Decodable {
    struct Line: Decodable, Hashable { var file: String; var line: Int; var text: String }
    var typed: [Line]
    var deleted: Int?
}

/// The open row: the steps, and a button that does the last of them.
struct PlainFixCard: View {
    let spot: PlainResponse.Spot
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var clean = CleanUp.shared
    @State private var typed: [TypedCommands.Line]?
    @State private var working = false
    @State private var problem = ""

    var body: some View {
        let fix = PlainFix(spot)
        VStack(alignment: .leading, spacing: 12) {
            if fix.act == .deleteTyped { commands }
            ForEach(Array(fix.steps.enumerated()), id: \.offset) { i, s in
                HStack(alignment: .firstTextBaseline, spacing: 10) {
                    if fix.ordered { Text("\(i + 1)").font(.ui(size: 11.5, weight: .medium)).monospacedDigit().foregroundStyle(Palette.faint).frame(width: S(12)).accessibilityHidden(true) }
                    VStack(alignment: .leading, spacing: 6) {
                        Text(s.text).font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
                        if let c = s.command { CommandSnippet(command: Outside.text(c, max: 400)).frame(maxWidth: S(640)) }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            if !problem.isEmpty { InlineError(text: problem) }
            HStack(spacing: 12) {
                button(fix)
                if fix.act != .none { Button("Show in Finder") { Nav.reveal(spot.file) }.buttonStyle(LinkButton(quiet: true)) }
                if working { ProgressView().controlSize(.small) }
            }
            .disabled(working || clean.progress != nil || store.loadState == .cliMissing)
        }
        .task(id: spot) { if fix.act == .deleteTyped { await look() } }
    }

    @ViewBuilder private func button(_ fix: PlainFix) -> some View {
        switch fix.act {
        case .trash: Button(fix.button) { Task { await clean.trash(spot.file) } }.buttonStyle(HomeButton(strong: true))
        case .run(let args): Button(fix.button) { Task { await run(args) } }.buttonStyle(HomeButton(strong: true))
        case .deleteTyped:
            if let n = typed?.count, n > 0 { Button(n == 1 ? "Delete the command" : "Delete \(n) commands") { Task { await delete() } }.buttonStyle(HomeButton(strong: true)) }
        case .edit: Button(fix.button) { FileCard.edit(spot.file) }.buttonStyle(HomeButton(strong: true))
        case .none: Button("Show in Finder") { Nav.reveal(spot.file) }.buttonStyle(HomeButton())
        }
    }

    /// Which commands, so that the user can tell which key it is.
    @ViewBuilder private var commands: some View {
        if let typed {
            if typed.isEmpty { Text("No command here holds a key any more.").font(.ui(size: 13)).foregroundStyle(Palette.soft) }
            else { CodeLines(rows: typed.map { CodeRow(number: $0.line, text: Outside.text($0.text, max: 2000)) }, maxHeight: 200).background(Theme.field, in: Theme.shape).overlay(Theme.shape.strokeBorder(Theme.line)) }
        } else if problem.isEmpty { Text("Looking\u{2026}").font(.ui(size: 13)).foregroundStyle(Palette.soft) }
    }

    private func look() async {
        let r = await CLI.run(["cleanup", "--typed", spot.file, "--dry-run", "--json"], timeout: 20)
        guard !Task.isCancelled else { return }
        if let t = r.json(TypedCommands.self) { typed = t.typed; problem = "" } else { problem = r.message }
    }

    private func delete() async {
        working = true
        defer { working = false }
        let r = await store.perform(["cleanup", "--typed", spot.file, "--yes", "--json"])
        guard r.ok, let n = r.json(TypedCommands.self)?.deleted else { problem = r.message; return }
        store.succeeded("\(Fmt.count(n, "command")) deleted from your history")
        await PlainWatch.shared.again()
    }

    private func run(_ args: [String]) async {
        working = true
        defer { working = false }
        problem = ""
        let r = await store.perform(args)
        if r.ok { store.succeeded("Moved into Ocluso") } else { problem = r.message }
        await PlainWatch.shared.again()
    }
}
