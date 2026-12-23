import SwiftUI

/// The programs behind a command, nearest first. One of them may be an AI tool ocluso doesn't know, and took for you:
/// it can be named here.
struct StartedBy: View {
    let programs: [String]
    var unknown: String?
    @EnvironmentObject var store: TokenStore
    @State private var asking = false
    @State private var working = false
    @State private var done: String?
    @State private var error: String?

    static func line(_ p: [String]) -> String { p.map { Outside.name($0, max: 40) }.joined(separator: " \u{2190} ") }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text("Started by").foregroundStyle(Palette.faint)
                Text(Self.line(programs)).font(.mono(size: 11.5)).foregroundStyle(Palette.ink).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
            }
            .font(.ui(size: 11.5))
            if let done {
                Text(done).font(.ui(size: 11.5)).foregroundStyle(Palette.green)
            } else if let u = unknown {
                HStack(spacing: 10) {
                    Text("Wasn\u{2019}t you?").font(.ui(size: 11.5)).foregroundStyle(Palette.soft)
                    Button("\(Outside.name(u, max: 30)) Is an AI Tool\u{2026}") { asking = true }.buttonStyle(PillButton()).disabled(working)
                }
                .confirmationDialog("Is \(Outside.name(u, max: 30)) an AI tool?", isPresented: $asking) {
                    Button("Yes, It\u{2019}s an AI Tool") { Task { await add(u) } }
                } message: { Text(AITools.effect(u)) }
            }
            if let error { InlineError(text: error) }
        }
    }

    private func add(_ program: String) async {
        working = true
        defer { working = false }
        let r = await store.perform(["agents", "add", program])
        (done, error) = r.ok ? ("From now on it is logged by its own name.", nil) : (nil, r.message)
    }
}

enum AITools {
    static func effect(_ program: String) -> String {
        "From now on, what \(Outside.name(program, max: 30)) starts is logged by its name instead of yours, and your rules for AI agents hold for it. Older lines stay as they are."
    }
}

/// Names a tool ocluso doesn't recognise, from the Agents page.
struct AddAITool: View {
    @Binding var open: Bool
    @EnvironmentObject var store: TokenStore
    @State private var program = ""
    @State private var working = false
    @State private var done: String?
    @State private var error: String?
    @FocusState private var typing: Bool
    private var name: String { program.trimmingCharacters(in: .whitespaces) }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                TextField("Program or app, such as mytool", text: $program).textFieldStyle(.plain).font(.mono(size: 13)).focused($typing)
                    .padding(.horizontal, 10).frame(width: 280, height: 28).background(Palette.field, in: RoundedRectangle(cornerRadius: 7, style: .continuous))
                    .onSubmit { Task { await add() } }.accessibilityLabel("Program or app of the AI tool")
                Button("Add") { Task { await add() } }.buttonStyle(PillButton()).disabled(working || name.isEmpty)
                Button("Close") { open = false }.buttonStyle(LinkButton(quiet: true))
            }
            Text(done ?? "One ocluso doesn\u{2019}t know counts as you. Once named, your rules for AI agents hold for it.")
                .font(.ui(size: 11.5)).foregroundStyle(done == nil ? Palette.faint : Palette.green)
            if let error { InlineError(text: error) }
        }
        .onAppear { typing = true }
    }

    private func add() async {
        guard !name.isEmpty, !working else { return }
        working = true
        defer { working = false }
        let r = await store.perform(["agents", "add", name])
        if r.ok { (done, error, program) = ("\(Outside.name(name, max: 30)) is an AI tool from now on.", nil, "") } else { (done, error) = (nil, r.message) }
    }
}
