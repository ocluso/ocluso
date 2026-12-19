import SwiftUI

/// Puts a key into a Kubernetes Secret: choose where, look, send.
struct SendKubeView: View {
    let token: Token
    @EnvironmentObject var store: TokenStore
    @Environment(\.dismiss) private var dismiss

    private struct Contexts: Decodable { var contexts: [String]?; var current: String? }
    private struct Plan: Decodable { var server: String; var creates: Bool; var replaces: Bool; var applied: Bool }

    @State private var contexts: [String] = []
    @State private var context = ""
    @State private var namespace = ""
    @State private var secret = ""
    @State private var key = ""
    @State private var plan: Plan?
    @State private var error: String?
    @State private var working = false
    @State private var loaded = false

    private var place: String { "k8s:\(context)/\(clean(namespace))/\(clean(secret))" }
    private func clean(_ s: String) -> String { s.trimmingCharacters(in: .whitespaces) }
    private var ready: Bool { !working && !context.isEmpty && !clean(namespace).isEmpty && !clean(secret).isEmpty && !clean(key).isEmpty && ![namespace, secret, key].contains { KeyShape.matches(clean($0)) } }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            SheetTop(title: "Send \(token.name) to Kubernetes", same: "ocluso send \(token.name) k8s:…",
                     intro: "Puts the key into a Kubernetes Secret and keeps that copy in step when you replace it. Only people can do this; AI agents can't.")
            if let p = plan { look(p) } else { form }
            if let e = error { InlineError(text: e) }
            HStack(spacing: 8) {
                if working { ProgressView().controlSize(.small) }
                Spacer()
                Button(plan == nil ? "Cancel" : "Back") { if plan == nil { dismiss() } else { plan = nil; error = nil } }.buttonStyle(MainButton(strong: false)).keyboardShortcut(.cancelAction).disabled(working)
                if let p = plan { Button(p.replaces ? "Replace" : "Send") { Task { await send(p) } }.buttonStyle(MainButton()).keyboardShortcut(.defaultAction).disabled(working) }
                else { Button("Next") { Task { await preview() } }.buttonStyle(MainButton()).keyboardShortcut(.defaultAction).disabled(!ready) }
            }
        }
        .font(.ui(size: 13)).foregroundStyle(Theme.ink).padding(22).frame(width: S(460)).fixedSize(horizontal: false, vertical: true).background(Theme.paper)
        .interactiveDismissDisabled(working)
        .task {
            key = token.env?.first ?? token.name
            let r = await CLI.run(["kube", "--json"], timeout: 20).json(Contexts.self)
            contexts = r?.contexts ?? []
            context = r?.current.flatMap { contexts.contains($0) ? $0 : nil } ?? contexts.first ?? ""
            loaded = true
        }
    }

    @ViewBuilder private var form: some View {
        if loaded, contexts.isEmpty { Text("There is no context in your kubeconfig.").foregroundStyle(Theme.soft) }
        else {
            Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 10) {
                GridRow {
                    Text("Cluster").foregroundStyle(Theme.soft)
                    Menu { ForEach(contexts, id: \.self) { c in Button(Outside.text(c, max: 90)) { context = c } } } label: {
                        HStack { Text(context.isEmpty ? "…" : Outside.text(context, max: 90)).lineLimit(1).truncationMode(.middle); Spacer(minLength: 4); Image(systemName: "chevron.up.chevron.down").font(.ui(size: 10)).foregroundStyle(Theme.faint) }.modifier(FieldLook())
                    }
                    .menuStyle(.button).buttonStyle(.plain).menuIndicator(.hidden).accessibilityLabel("Cluster")
                }
                field("Namespace", $namespace, "shop")
                field("Secret", $secret, "shop-db")
                field("Key in it", $key, "DB_PASSWORD")
            }
            .disabled(working)
        }
    }
    private func field(_ label: String, _ text: Binding<String>, _ hint: String) -> some View {
        GridRow { Text(label).foregroundStyle(Theme.soft); TextField(label, text: text, prompt: Text(hint)).modifier(FieldLook()).accessibilityLabel(label) }
    }

    private func look(_ p: Plan) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            VStack(alignment: .leading, spacing: 3) {
                Text("\(clean(secret)) in \(clean(namespace))").font(.ui(size: 13, weight: .semibold))
                Text(Outside.text(p.server, max: 120)).font(.ui(size: 12, design: .monospaced)).foregroundStyle(Theme.soft).textSelection(.enabled).lineLimit(2)
            }
            .padding(12).frame(maxWidth: .infinity, alignment: .leading).background(Theme.field, in: Theme.shape)
            if p.replaces { warn("It already has a \(clean(key)). Kubernetes keeps no old value.") }
            if p.applied { warn("It was made with kubectl apply. Applying that file again can put its old value back.") }
            Text((p.creates ? "Creates the Secret. " : "") + "Everyone who may read Secrets or start pods there can read it.").foregroundStyle(Theme.soft).fixedSize(horizontal: false, vertical: true)
        }
    }
    private func warn(_ t: String) -> some View { Text(t).foregroundStyle(Theme.warn).fixedSize(horizontal: false, vertical: true) }

    private func preview() async {
        working = true; error = nil
        defer { working = false }
        let r = await store.perform(["send", token.name, place, "--as", clean(key), "--dry-run", "--json"])
        if r.ok, let p = r.json(Plan.self) { plan = p } else { error = r.message }
    }
    private func send(_ p: Plan) async {
        working = true; error = nil
        defer { working = false }
        let r = await store.perform(["send", token.name, place, "--as", clean(key), "--server", p.server, "--yes"] + (p.replaces ? ["--force"] : []))
        guard r.ok else { error = r.message; return }
        store.succeeded("Sent \(token.name). Restart the pods that use it")
        dismiss()
    }
}
