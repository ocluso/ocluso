import SwiftUI

/// Beside the range above Activity, until the log goes somewhere: then `LogCard` says where.
struct SendLogButton: View {
    @EnvironmentObject var store: TokenStore
    var body: some View {
        if let l = store.logTo, l.places.isEmpty {
            Button { store.sheet = .sendLog } label: { Label("Send to…", systemImage: "paperplane") }.buttonStyle(MainButton(strong: false))
                .help("Send a copy of this log to Grafana, Splunk, Datadog or another log tool. It stays on this Mac until you do")
        }
    }
}

/// Where your activity goes: one tile for your company's log tool, one for your own.
struct LogCard: View {
    let log: LogToResponse
    @EnvironmentObject var store: TokenStore
    @State private var sending = false
    @State private var asking = false
    @State private var error: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                Heading(text: "Where your activity goes")
                Spacer(minLength: 8)
                if log.places.contains(where: \.stuck) {
                    Button { Task { await sendNow() } } label: { Text(sending ? "Sending…" : "Send now") }.buttonStyle(PillButton()).disabled(sending)
                }
                Button(log.own == nil ? "Send to your own too…" : "Change yours…") { store.sheet = .sendLog }.buttonStyle(PillButton())
            }
            ViewThatFits(in: .horizontal) {
                HStack(alignment: .top, spacing: 10) { tiles }.fixedSize(horizontal: false, vertical: true)
                VStack(alignment: .leading, spacing: 10) { tiles }
            }
            if let e = error { InlineError(text: e) }
        }
        .confirmationDialog("Stop sending your activity to \(log.own.map { Outside.shorten($0.address, 60) } ?? "")?", isPresented: $asking) {
            Button("Stop sending") { Task { await off() } }
            Button("Keep sending", role: .cancel) {}
        } message: {
            Text(log.company == nil ? "Your activity stays on this Mac from then on." : "Your company still gets its copy.")
        }
    }

    private var tiles: some View {
        ForEach(log.places) { p in
            PlaceTile(place: p, off: p.by == "company" ? nil : { asking = true })
        }
    }

    private func sendNow() async {
        sending = true; error = nil
        defer { sending = false }
        let r = await store.perform(["log", "--to", "--send"])
        if !r.ok { error = KeyWords.sentence(r.message) }
        await store.refreshReports()
    }

    private func off() async {
        error = nil
        let r = await store.perform(["log", "--to", "off"])
        if !r.ok { error = KeyWords.sentence(r.message) }
        await store.refreshReports()
    }
}

/// One place: when it last took something, what is waiting, and what is wrong.
private struct PlaceTile: View {
    let place: LogPlace
    var off: (() -> Void)?

    private var refused: Int { place.refused ?? 0 }
    /// What the server said, without its name, which is right above.
    private func said(_ e: String) -> String {
        let host = place.address.components(separatedBy: "/")[0]
        return KeyWords.sentence(Outside.text(e.hasPrefix(host) ? String(e.dropFirst(host.count)).trimmingCharacters(in: CharacterSet(charactersIn: ": ")) : e, max: 160))
    }
    private var trouble: String? {
        if !place.error.isEmpty { return said(place.error) }
        if place.dropped > 0 { return place.dropped == 1 ? "1 entry could not be sent in time and was given up." : "\(place.dropped) entries could not be sent in time and were given up." }
        if refused > 0 { return said(place.refused_why ?? "It refused them").trimmingCharacters(in: CharacterSet(charactersIn: ".")) + ". Set aside so the rest arrives." }
        return nil
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .top, spacing: 14) {
                VStack(alignment: .leading, spacing: 2) {
                    Label(place.by == "company" ? "Your company · \(place.product.long)" : "Yours · \(place.product.long)", systemImage: place.by == "company" ? "building.2" : "person")
                        .font(.ui(size: 12)).foregroundStyle(Theme.soft).lineLimit(1)
                    Text(Outside.text(place.address, max: 80)).font(.ui(size: 13, weight: .medium)).foregroundStyle(Theme.ink).lineLimit(1).truncationMode(.middle).textSelection(.enabled)
                        .help(Outside.text(place.address, max: 200))
                    HStack(spacing: 8) {
                        Text("Level \(place.level)" + (off == nil ? ", set by your company" : "")).font(.ui(size: 12)).foregroundStyle(Theme.faint).help(LevelWords.says(place.level)).lineLimit(1)
                        if let off { Button("Switch off") { off() }.buttonStyle(LinkButton(quiet: true)) }
                    }
                }
                Spacer(minLength: 0)
                HStack(alignment: .top, spacing: 16) {
                    number(place.last_success == nil && place.error.isEmpty ? "soon" : Fmt.ago(place.last_success), place.last_success == nil && place.error.isEmpty ? "first lines" : "last sent", place.last_success == nil && !place.error.isEmpty ? Theme.warn : nil)
                    if place.backlog > 0 { number("\(place.backlog)", "waiting", nil) }
                    if refused > 0 { number("\(refused)", "refused", Theme.warn) }
                    if place.dropped > 0 { number("\(place.dropped)", "given up", Theme.warn) }
                }
                .layoutPriority(1)
            }
            if let t = trouble { Text(t).font(.ui(size: 12)).foregroundStyle(Theme.warn).fixedSize(horizontal: false, vertical: true) }
        }
        .frame(minWidth: S(240), maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .padding(.horizontal, 14).padding(.vertical, 11)
        .background(Theme.raised, in: Theme.shape)
        .overlay(Theme.shape.strokeBorder(trouble == nil ? Theme.line : Theme.warn.opacity(0.6)))
        .accessibilityElement(children: .contain)
    }

    private func number(_ v: String, _ what: String, _ tint: Color?) -> some View {
        VStack(alignment: .trailing, spacing: 1) {
            Text(v).font(.ui(size: 15, weight: .semibold)).monospacedDigit().foregroundStyle(tint ?? Theme.ink).lineLimit(1)
            Text(what).font(.ui(size: 11.5)).foregroundStyle(Theme.soft)
        }
    }
}

/// What each level adds, in a few words.
enum LevelWords {
    static func says(_ level: String) -> String {
        switch level {
        case "trace": "Key names, who, the program, the folder, your user name, this Mac's name, the AI session, where a key went, and key fingerprints"
        case "full": "Key names, who, the program, the folder and how long it took"
        default: "Key names, who used them, and whether it worked"
        }
    }
    /// The fields a level has and the one below it doesn't.
    static func added(by level: String) -> Set<String> {
        switch level {
        case "trace": ["user", "host", "session", "client", "to", "reason", "keys", "extra"]
        case "full": ["id", "program", "cwd", "duration_ms"]
        default: []
        }
    }
}

/// Where to send, how much, and what that would look like.
struct SendLogView: View {
    @EnvironmentObject var store: TokenStore
    @Environment(\.dismiss) private var dismiss
    @State private var product = LogProduct.https
    @State private var address = ""
    @State private var token = ""
    @State private var level = "names"
    @State private var certificate: URL? // chosen now
    @State private var noCertificate = false // the one from before was taken away
    @State private var unknownServer = false // its certificate is the problem
    @State private var line: [String: Any]?
    @State private var working = false
    @State private var error: String?
    @FocusState private var typing: Bool

    private var old: LogPlace? { store.logTo?.own }
    private var company: LogPlace? { store.logTo?.company }
    private var url: String {
        var a = address.trimmingCharacters(in: .whitespacesAndNewlines)
        if let r = a.range(of: "://") { a = String(a[r.upperBound...]) } // pasted with its scheme
        return product.scheme + a
    }
    /// The token and the certificate belong to a server, so they stay for as long as its name does.
    private var sameServer: Bool {
        func host(_ s: String) -> String { LogProduct.address(of: s.trimmingCharacters(in: .whitespacesAndNewlines)).components(separatedBy: "/")[0].lowercased() }
        return old.map { host($0.address) == host(address) } ?? false
    }
    private var certificateName: String? { certificate?.lastPathComponent ?? (sameServer && !noCertificate ? old?.ca : nil) }
    private var ready: Bool { !working && !address.trimmingCharacters(in: .whitespaces).isEmpty && !KeyShape.matches(address) }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            VStack(alignment: .leading, spacing: 3) {
                Text("Send your activity to").font(.ui(size: 17, weight: .semibold)).foregroundStyle(Theme.ink).accessibilityAddTraits(.isHeader)
                Text("Every use of a key, never a key itself.").font(.ui(size: 12.5)).foregroundStyle(Theme.soft)
            }
            Choices(title: "Kind of server", options: LogProduct.allCases.map { ($0, $0.name) }, selection: $product)
            VStack(alignment: .leading, spacing: 8) {
                TextField("Address", text: $address, prompt: Text(product.hint)).focused($typing).modifier(FieldLook(on: typing)).accessibilityLabel("Address")
                    .onChange(of: address) { _, s in typed(s) }
                if let t = product.token {
                    SecureField("Token", text: $token, prompt: Text(sameServer ? "Unchanged" : t)).modifier(FieldLook()).accessibilityLabel(t)
                        .help("Kept in your keychain. Only sent to this address")
                }
                certificateRow
                if let w = product.warning { Text(w).font(.ui(size: 12)).foregroundStyle(Theme.warn).fixedSize(horizontal: false, vertical: true) }
            }
            .disabled(working)
            VStack(alignment: .leading, spacing: 8) {
                Choices(title: "How much", options: [("names", "Names"), ("full", "Full"), ("trace", "Trace")], selection: $level)
                Text(LevelWords.says(level) + ".").font(.ui(size: 12)).foregroundStyle(Theme.soft).fixedSize(horizontal: false, vertical: true)
            }
            VStack(alignment: .leading, spacing: 6) {
                Text(line == nil ? "Use a key once, and this shows what would be sent." : "Your last use, as it would arrive. Long ids are shortened here.").font(.ui(size: 12)).foregroundStyle(Theme.soft)
                if let line { Text(Self.pretty(line, new: LevelWords.added(by: level))).font(.ui(size: 11.5, design: .monospaced)).lineSpacing(3).textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading).padding(10).background(Theme.field, in: Theme.shape).overlay(Theme.shape.strokeBorder(Theme.line)) }
                if level != "names", line != nil {
                    (Text("Coloured").foregroundStyle(Theme.good) + Text(" is what level \(level) adds.")).font(.ui(size: 11.5)).foregroundStyle(Theme.faint)
                }
                if let c = company {
                    Text("Your company gets its own copy at level \(c.level), as before.").font(.ui(size: 11.5)).foregroundStyle(Theme.faint)
                }
            }
            if let e = error {
                HStack(alignment: .firstTextBaseline, spacing: 10) {
                    InlineError(text: e)
                    if unknownServer { Spacer(minLength: 0); Button("Choose Certificate…") { choose() }.buttonStyle(PillButton()) }
                }
            }
            HStack(spacing: 8) {
                if working { ProgressView().controlSize(.small); Text("Sending a test line…").font(.ui(size: 12)).foregroundStyle(Theme.soft) }
                Spacer()
                Button("Cancel") { dismiss() }.buttonStyle(MainButton(strong: false)).keyboardShortcut(.cancelAction).disabled(working)
                Button(old == nil ? "Test and Switch On" : "Test and Save") { Task { await save() } }.buttonStyle(MainButton()).keyboardShortcut(.defaultAction).disabled(!ready)
            }
        }
        .font(.ui(size: 13)).foregroundStyle(Theme.ink).padding(22).frame(width: S(500)).fixedSize(horizontal: false, vertical: true).background(Theme.paper)
        .interactiveDismissDisabled(working)
        .onAppear {
            if let o = old { product = o.product; address = o.address; level = o.level }
            typing = true
        }
        .task(id: level) { line = await Self.preview(level) }
    }

    /// Most servers don't need it, so it is only a link until there is one.
    @ViewBuilder private var certificateRow: some View {
        if let n = certificateName {
            HStack(spacing: 8) {
                Image(systemName: "checkmark.seal").foregroundStyle(Theme.soft).accessibilityHidden(true)
                Text(Outside.text(n, max: 60)).font(.ui(size: 12.5)).foregroundStyle(Theme.ink).lineLimit(1).truncationMode(.middle).accessibilityLabel("Certificate \(Outside.text(n, max: 60))")
                Spacer(minLength: 0)
                Button("Change…") { choose() }.buttonStyle(LinkButton())
                Button("Remove") { certificate = nil; noCertificate = true; clearError() }.buttonStyle(LinkButton(quiet: true))
            }
            .help("Ocluso trusts this certificate for this server only, and keeps its own copy")
        } else {
            Button("Add the server's own certificate…") { choose() }.buttonStyle(LinkButton(quiet: true))
                .help("Only for a server of yours or your company's that signs its own. Log tools on the internet don't need it")
        }
    }

    private func choose() {
        guard let u = AppCommands.chooseFile("Choose the certificate of the server, or of who signed it (.pem, .crt or .cer)") else { return }
        certificate = u; noCertificate = false; clearError()
    }
    private func clearError() { error = nil; unknownServer = false }

    /// An address pasted as the docs and `ocluso log --to` have it also says which kind of server it is.
    private func typed(_ s: String) {
        clearError()
        if let p = LogProduct.pasted(s) { product = p; address = LogProduct.address(of: s.trimmingCharacters(in: .whitespacesAndNewlines)) }
    }

    private func save() async {
        guard !LogProduct.isPlain(address) else { error = "The address must start with https://, or anybody on the way could read along."; return }
        working = true; clearError()
        defer { working = false }
        var args = ["log", "--to", url, "--level", level, "--yes"]
        if let c = certificate { args += ["--ca-file", c.path] } else if noCertificate { args += ["--ca-file", ""] }
        if !token.isEmpty { args.append("--stdin") }
        let r = await store.perform(args, stdin: token.isEmpty ? nil : token)
        guard r.ok else {
            // "x509: certificate signed by unknown authority", "x509: “Acme” certificate is not trusted"
            if r.message.contains("x509"), r.message.contains("unknown authority") || r.message.contains("not trusted") {
                unknownServer = true
                error = certificateName == nil ? "This Mac doesn't know who signed the server's certificate. If the server is yours or your company's, choose its certificate."
                    : "That is not the certificate of this server, or of who signed it."
                return
            }
            error = old != nil && r.message.hasPrefix("not switched on: ") ? "Not changed: " + r.message.dropFirst(17) : KeyWords.sentence(r.message)
            return
        }
        token = ""
        await store.refreshReports()
        dismiss()
        // The first lines are on their way: show that they arrived.
        Task { try? await Task.sleep(for: .seconds(4)); await store.refreshReports() }
    }

    /// The newest line about a key, as `log --to --preview` would send it.
    private static func preview(_ level: String) async -> [String: Any]? {
        let r = await CLI.run(["log", "--to", "--preview", "--level", level], timeout: 20)
        let lines = r.stdout.split(separator: "\n").compactMap { (try? JSONSerialization.jsonObject(with: Data($0.utf8))) as? [String: Any] }
        let uses = lines.filter { ($0["event"] as? String) != "heartbeat" }
        return uses.last { ($0["event"] as? String) == "access" } ?? uses.last
    }

    private static let order = ["device", "seq", "time", "event", "actor", "via", "tokens", "result", "id", "program", "cwd", "duration_ms", "user", "host", "session", "client", "to", "reason", "keys", "extra"]

    /// {"event":"access", …} with the fields a level adds in colour. Long ids are shortened for the eye only.
    private static func pretty(_ l: [String: Any], new: Set<String>) -> AttributedString {
        var out = AttributedString("{")
        out.foregroundColor = Theme.soft
        let keys = order.filter { l[$0] != nil } + l.keys.filter { !order.contains($0) }.sorted()
        for (i, k) in keys.enumerated() {
            var part = AttributedString("\"\(k)\":\(show(l[k]!, k))" + (i == keys.count - 1 ? "" : ", "))
            part.foregroundColor = new.contains(k) ? Theme.good : Theme.soft
            out += part
        }
        var end = AttributedString("}")
        end.foregroundColor = Theme.soft
        out += end
        return out
    }

    private static func show(_ v: Any, _ key: String) -> String {
        if var s = v as? String {
            if ["session", "device"].contains(key), s.count > 12 { s = String(s.prefix(8)) + "…" }
            return "\"\(Outside.text(s, max: 80))\""
        }
        if let keys = v as? [[String: Any]] {
            return "[" + keys.map { k in "{" + ["name", "provider", "print", "id"].compactMap { f in (k[f] as? String).map { "\"\(f)\":\"\(f == "print" ? String($0.prefix(15)) + "…" : $0)\"" } }.joined(separator: ", ") + "}" }.joined(separator: ", ") + "]"
        }
        if let d = try? JSONSerialization.data(withJSONObject: v, options: [.fragmentsAllowed, .withoutEscapingSlashes]), let s = String(data: d, encoding: .utf8) { return Outside.text(s, max: 120) }
        return "\(v)"
    }
}

/// A few choices side by side, like the range above Activity.
struct Choices<T: Hashable>: View {
    let title: String
    let options: [(T, String)]
    @Binding var selection: T
    var body: some View {
        HStack(spacing: 2) {
            ForEach(options, id: \.0) { o in
                let on = selection == o.0
                Button { selection = o.0 } label: {
                    Text(o.1).font(.ui(size: 12.5, weight: on ? .semibold : .medium)).foregroundStyle(on ? Theme.ink : Theme.soft).lineLimit(1)
                        .frame(maxWidth: .infinity).padding(.horizontal, 6).frame(minHeight: S(26))
                        .background { if on { RoundedRectangle(cornerRadius: 4, style: .continuous).fill(Theme.raised).strokeBorder(Theme.edge) } }
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain).accessibilityAddTraits(on ? .isSelected : [])
            }
        }
        .padding(2).background(Theme.field, in: Theme.shape).overlay(Theme.shape.strokeBorder(Theme.line))
        .accessibilityElement(children: .contain).accessibilityLabel(title)
    }
}
