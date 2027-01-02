import SwiftUI

/// Mirrors `ocluso logins --json`: the sign-ins that gh, npm, aws, docker and others keep themselves.
struct LoginsResponse: Codable {
    struct Login: Codable, Hashable, Identifiable {
        var id: String { tool + what + (token ?? "") }
        var tool: String // gh | npm | aws | docker | terraform, and hf | pypi | vercel | wrangler | gcloud | claude | codex | gemini | opencode | openclaw | hermes, which are always left
        var what: String
        var state: String // open | moved | left
        var why: String?
        var token: String?
    }
    var logins: [Login]
}

/// Mirrors `ocluso protect --json`: production and admin keys any program may use.
struct ProtectResponse: Codable {
    struct Key: Codable, Hashable { var name: String; var how: String }
    var keys: [Key]
}

@MainActor final class Logins: ObservableObject {
    static let shared = Logins()
    @Published private(set) var all: [LoginsResponse.Login] = []
    @Published private(set) var unprotected: [ProtectResponse.Key] = []
    /// The CLI has said which keys are unprotected. Until then nothing says they all are.
    @Published private(set) var known = false
    @Published private(set) var working = false
    @Published private(set) var problem = ""

    private static let order = ["gh", "npm", "aws", "docker", "terraform"]
    var open: [LoginsResponse.Login] { all.filter { $0.state == "open" } }

    /// An older CLI has neither, and then nothing shows.
    func refresh() async {
        async let l = CLI.run(["logins", "--json"], timeout: 20)
        async let p = CLI.run(["protect", "--json"], timeout: 20)
        let (a, b) = await (l, p)
        let newAll = a.timedOut ? all : (a.json(LoginsResponse.self)?.logins ?? [])
        let said = b.timedOut ? nil : b.json(ProtectResponse.self)
        let newKeys = b.timedOut ? unprotected : (said?.keys ?? [])
        if !b.timedOut, known != (said != nil) { known = said != nil }
        guard newAll != all || newKeys != unprotected else { return }
        all = newAll
        unprotected = newKeys
        TokenStore.shared.objectWillChange.send() // Home's list and the sidebar's counts depend on these
    }

    func run(_ verb: String, _ tools: [String]) async {
        working = true
        defer { working = false }
        let r = await TokenStore.shared.perform(["logins", verb] + tools + ["--yes"])
        problem = r.ok ? "" : r.message.replacingOccurrences(of: "\nocluso: ", with: "\n") // a line for each that failed
        await refresh()
    }

    func protect() async {
        let names = unprotected.map(\.name)
        let r = await TokenStore.shared.perform(["protect"] + names + ["--yes"])
        if r.ok { TokenStore.shared.succeeded(names.count == 1 ? "\(names[0]) is protected" : "\(names.count) keys are protected") } else { TokenStore.shared.failed(r.message) }
        await refresh()
    }

    /// What Home suggests.
    var tips: [Tip] {
        var out: [Tip] = []
        let tools = Array(Set(open.map(\.tool))).sorted { a, b in (Self.order.firstIndex(of: a) ?? 9) < (Self.order.firstIndex(of: b) ?? 9) }
        if !open.isEmpty {
            let names = tools.formatted(.list(type: .and))
            out.append(Tip(id: "logins", symbol: "eye", title: open.count == 1 ? "A login anyone can take" : "\(open.count) logins anyone can take", short: names,
                           text: "\(names) \(tools.count == 1 ? "keeps it" : "keep them") where any program can read \(open.count == 1 ? "it" : "them").", button: "Take over", command: "ocluso logins move") { Nav.shared.go(.clean) })
        }
        if !unprotected.isEmpty {
            let n = unprotected.count, names = unprotected.map(\.name)
            let list = n > 3 ? "\(names.prefix(2).joined(separator: ", ")) and \(n - 2) more" : names.formatted(.list(type: .and))
            let touch = unprotected.contains { $0.how == "touch-id" }
            out.append(Tip(id: "protect-" + names.joined(separator: "-"), symbol: "eye", title: n == 1 ? "A production key doesn't ask" : "\(n) production keys don't ask", short: list,
                           text: "\(list). " + (touch ? "With Touch ID, every use asks you first." : "Protected, AI agents can't take \(n == 1 ? "it" : "them")."), button: "Protect", command: "ocluso protect") { Task { await Logins.shared.protect() } })
        }
        return out
    }
}

/// On the Clean up page, above the keys in files: these are the easiest to steal.
struct LoginsCard: View {
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var logins = Logins.shared
    /// False where a line above it already says what it is.
    var titled = true

    var body: some View {
        let open = logins.open
        if !logins.all.isEmpty {
            VStack(alignment: .leading, spacing: 8) {
                if titled { Heading(text: "Logins of other programs") }
                VStack(spacing: 0) {
                    ForEach(Array(logins.all.enumerated()), id: \.element.id) { i, l in
                        if i > 0 { Hairline() }
                        row(l)
                    }
                    if !open.isEmpty {
                        Hairline()
                        ViewThatFits(in: .horizontal) {
                            HStack(spacing: 12) { note(open).frame(minWidth: S(260), idealWidth: S(420), maxWidth: .infinity, alignment: .leading); button(open) }
                            VStack(alignment: .leading, spacing: 12) { note(open); button(open) }.frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .padding(12)
                    }
                }
                .boxed()
                if !logins.problem.isEmpty { InlineError(text: logins.problem) }
            }
        }
    }

    private func button(_ open: [LoginsResponse.Login]) -> some View {
        HStack(spacing: 8) {
            if logins.working { ProgressView().controlSize(.small) }
            Button(open.count == 1 ? "Take over" : "Take over all \(open.count)") { Task { await logins.run("move", Array(Set(open.map(\.tool))).sorted()) } }.buttonStyle(MainButton())
        }
        .fixedSize().disabled(logins.working || store.loadState == .cliMissing)
    }

    private func note(_ open: [LoginsResponse.Login]) -> some View {
        let has = { (t: String) in open.contains { $0.tool == t } }
        var s = "They go on working in your terminal."
        if has("npm") { s += " npm installs no longer see your token; private packages need ocluso run -t NPM_LOGIN." }
        if has("aws") { s += " AWS tools get a key for an hour, which can't change IAM, and which regions you had to switch on may refuse." }
        if has("docker") { s += " Apps that read docker's file themselves are signed out of these registries." }
        return Text(s).font(.ui(size: 13)).foregroundStyle(Theme.soft).fixedSize(horizontal: false, vertical: true)
    }

    private func row(_ l: LoginsResponse.Login) -> some View {
        HStack(spacing: 12) {
            ProviderMark(provider: ["gh": "github", "npm": "npm", "aws": "aws", "terraform": "terraform", "hf": "huggingface", "vercel": "vercel", "wrangler": "cloudflare", "claude": "anthropic", "codex": "openai", "gemini": "gemini", "opencode": "opencode"][l.tool], name: l.tool, size: 22)
            VStack(alignment: .leading, spacing: 2) {
                Text(title(l)).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Theme.ink).lineLimit(1).truncationMode(.middle)
                Text(detail(l)).font(.ui(size: 13)).foregroundStyle(Theme.soft).fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 8)
            switch l.state {
            case "moved":
                Label("In Ocluso", systemImage: "checkmark").font(.ui(size: 13, weight: .medium)).foregroundStyle(Theme.good).fixedSize()
                Button("Put back") { Task { await logins.run("restore", [one(l)]) } }.buttonStyle(LinkButton(quiet: true)).disabled(logins.working).help("\(l.tool) keeps it itself again, where any program can take it")
            case "open": Text("In the open").font(.ui(size: 13, weight: .medium)).foregroundStyle(Theme.warn).fixedSize()
            default: Text("Left alone").font(.ui(size: 13, weight: .medium)).foregroundStyle(Theme.soft).fixedSize()
            }
        }
        .padding(.horizontal, 12).padding(.vertical, 8).frame(minHeight: S(48)).accessibilityElement(children: .contain)
    }

    /// What `ocluso logins restore` calls this one.
    private func one(_ l: LoginsResponse.Login) -> String {
        switch l.tool {
        case "aws": return "aws:" + l.what.replacingOccurrences(of: "profile ", with: "", options: .anchored)
        case "docker", "terraform": return l.tool + ":" + l.what
        default: return l.tool
        }
    }
    private func title(_ l: LoginsResponse.Login) -> String {
        switch l.tool {
        case "gh": return "gh and git"
        case "hf": return "Hugging Face"
        case "pypi": return l.what == "uv auth login" ? "uv" : "PyPI, " + Outside.text(l.what, max: 50)
        case "vercel", "wrangler": return l.tool
        case "claude": return "Claude Code"
        case "codex": return "Codex"
        case "gemini": return "Gemini CLI"
        case "opencode", "openclaw", "hermes": // these keep logins in more than one file
            return ["opencode": "opencode", "openclaw": "OpenClaw", "hermes": "Hermes"][l.tool]! + ", " + Outside.text(l.what, max: 50)
        case "npm": return l.what == "registry.npmjs.org" ? "npm" : "npm, " + Outside.text(l.what, max: 50)
        default: return l.tool + ", " + Outside.text(l.what, max: 50)
        }
    }
    private func detail(_ l: LoginsResponse.Login) -> String {
        if l.state == "left" { return KeyWords.sentence(Outside.text(l.why ?? "", max: 300)) }
        let moved = l.state == "moved"
        switch l.tool {
        case "gh": return moved ? "Only gh and git get it" : "Any program can ask gh for it"
        case "npm": return moved ? "npm publish gets it, installs don't" : "Plain text in ~/.npmrc"
        case "docker": return moved ? "Only docker and the like get it, for this registry" : "Plain text in ~/.docker/config.json"
        case "terraform": return moved ? "Only terraform and tofu get it, for this host" : "Plain text in ~/.terraform.d"
        default: return moved ? "AWS tools get a key that lasts an hour" : "Plain text in ~/.aws/credentials"
        }
    }
}
