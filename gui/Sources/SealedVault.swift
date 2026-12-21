import ServiceManagement
import SwiftUI

/// What the key holder and the broker say, for the Sealed and Vault screens (canvas boards "Sealed and Vault",
/// scheme B: Sealed is its own level). Read with `holder status|list --json` and `level --json`.
@MainActor final class SealedState: ObservableObject {
    static let shared = SealedState()
    struct Status: Decodable { var version: String?; var team: String?; var checks: String?; var keys: Int? }
    struct Held: Decodable, Identifiable {
        struct Policy: Decodable { var hosts: [String]?; var agent_allowed: Bool?; var methods: [String]?; var paths: [String]? }
        var name: String; var kind: String?; var policy: Policy?; var added: Date?; var error: String?
        var raw: [String]? // tools that get the key itself, with Touch ID each time: weaker than Sealed
        var id: String { name }
    }
    struct Level: Decodable { var name: String; var level: String; var enforced: String? }
    struct Levels: Decodable { var broker_installed: Bool?; var keys: [Level] }

    @Published private(set) var status: Status?
    @Published private(set) var held: [Held] = []
    @Published private(set) var levels: [Level] = []
    @Published private(set) var brokerInstalled = false
    /// What `broker status --json` says, once the Vault is installed.
    @Published private(set) var broker: BrokerStatus?
    @Published private(set) var loaded = false
    /// The levels were read, so a count of them is a count.
    @Published private(set) var levelsKnown = false

    func refresh() async {
        if KeyHolder.inPreview, !held.isEmpty { return } // a render's made-up keys stay
        if KeyHolder.on {
            status = await CLI.run(["holder", "status", "--json"], timeout: 10).json()
            struct List: Decodable { var keys: [Held]? }
            let l: List? = await CLI.run(["holder", "list", "--json"], timeout: 10).json()
            held = l?.keys ?? []
        } else { status = nil; held = [] }
        let lv: Levels? = await CLI.run(["level", "--json"], timeout: 20).json()
        levels = lv?.keys ?? []
        levelsKnown = lv != nil
        brokerInstalled = lv?.broker_installed ?? false
        broker = brokerInstalled ? await CLI.run(["broker", "status", "--json"], timeout: 20).json() : nil
        loaded = true
    }

    /// For renders: what the holder would say.
    func show(held: [Held], levels: [Level]) { (self.held, self.levels, loaded, levelsKnown) = (held, levels, true, true) }

    /// The tools that get this key itself.
    func raw(_ name: String) -> [String] { held(name)?.raw ?? [] }
    func held(_ name: String) -> Held? { held.first { $0.name == name } }
    func level(_ name: String) -> Level? { levels.first { $0.name == name } }
    /// "sealed" or "vault" for a key that is out of the keychain, so nothing can copy it.
    func outLevel(_ name: String) -> String? {
        let l = level(name).map { $0.enforced ?? $0.level }
        return l == "vault" ? l : held(name) != nil || l == "sealed" ? "sealed" : nil
    }
}

// MARK: - Keys → out of your keychain

/// "4 keys out of your keychain. Commands never hold them." A card for Sealed and one for Vault, a warning for a
/// wildcard host, and the keys with their level, allowed hosts, uses today and refusals.
struct SealedVaultPage: View {
    @State private var confirmOff = false
    @State private var confirmDown = false
    @ObservedObject var install = VaultInstall.shared
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var state = SealedState.shared
    @ObservedObject private var nav = Nav.shared
    @State private var error: String?

    var body: some View {
        // Out: held, or enforced at Sealed or Vault. Chosen but falling back: still in the keychain, listed too.
        let isOut = { (l: SealedState.Level) in state.held(l.name) != nil || ["sealed", "vault"].contains(l.enforced ?? l.level) }
        let rows = state.levels.filter { isOut($0) || ["sealed", "vault"].contains($0.level) }
        let out = rows.filter(isOut)
        Scroll {
            VStack(alignment: .leading, spacing: 18) {
                if state.loaded {
                    VStack(alignment: .leading, spacing: 4) {
                        (Text(out.isEmpty ? "No key is out of your keychain yet." : "\(Fmt.count(out.count, "key")) out of your keychain. ").foregroundColor(Palette.ink)
                         + Text(out.isEmpty ? "" : out.contains { !state.raw($0.name).isEmpty } ? "Tools you named can hold one." : "Commands never hold them.").foregroundColor(Palette.soft))
                            .font(.ui(size: 24, weight: .semibold)).accessibilityAddTraits(.isHeader)
                        Text(rows.count > out.count ? (rows.count - out.count == 1 ? "1 key chosen for it can't move yet, so it asks with Touch ID." : "\(rows.count - out.count) keys chosen for it can't move yet, so they ask with Touch ID.") : out.isEmpty ? "Seal a key from its page: How careful ocluso is with it › Sealed." : "")
                            .font(.ui(size: 13)).foregroundStyle(rows.count > out.count ? Palette.amber : Palette.faint)
                    }
                }
                HStack(alignment: .top, spacing: 14) { sealedCard; vaultCard }
                ForEach(state.held.filter { ($0.policy?.hosts ?? []).contains { $0.hasPrefix("*.") } }) { h in
                    let wild = (h.policy?.hosts ?? []).first { $0.hasPrefix("*.") } ?? ""
                    HStack(spacing: 8) {
                        Text("\(h.name) allows \(wild). Anyone can host there.").font(.ui(size: 12.5)).foregroundStyle(Palette.amber)
                        MapLink(title: "Name the host") { nav.open(.key(h.name)) }
                    }
                }
                // Taking it down has no sheet: what happens shows here.
                if store.sheet == nil, !install.steps.isEmpty { VaultSteps(steps: install.steps).frame(maxWidth: 560) }
                if store.sheet == nil, !install.done.isEmpty { Text(install.done).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.green) }
                if store.sheet == nil, let e = install.error { InlineError(text: e) }
                if store.sheet == nil, !install.gone.isEmpty {
                    Button("Take It Down Without \(install.gone.count == 1 ? install.gone[0] : "Those \(install.gone.count)")") { let g = install.gone; Task { await install.takeDown(without: g, store: store) } }
                        .buttonStyle(PillButton()).help("Its value is gone from the Vault. Its line stays in your list until you remove it.")
                }
                if !rows.isEmpty { table(rows) }
                if let e = error { InlineError(text: e) }
            }
            .padding(.horizontal, 28).padding(.vertical, 20)
            .frame(maxWidth: S(1120), alignment: .leading).frame(maxWidth: .infinity)
        }
        .task { await state.refresh() }
    }

    private func card(_ name: String, state on: String, tone: Color, what: String, facts: [(String, Color, String)], @ViewBuilder action: () -> some View) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                Circle().fill(tone).frame(width: 8, height: 8)
                Text(name).font(.ui(size: 15, weight: .semibold)).foregroundStyle(Palette.ink)
                Text(on).font(.ui(size: 12.5)).foregroundStyle(tone)
            }
            Text(what).font(.ui(size: 12.5)).foregroundStyle(Palette.soft)
            ForEach(facts.indices, id: \.self) { i in
                HStack(spacing: 6) {
                    Text(facts[i].0).font(.ui(size: 12, weight: .bold)).foregroundStyle(facts[i].1).frame(width: 12)
                    Text(facts[i].2).font(.ui(size: 12)).foregroundStyle(Palette.faint)
                }
            }
            Spacer(minLength: 0)
            action()
        }
        .padding(16).frame(maxWidth: .infinity, minHeight: 150, alignment: .topLeading)
        .background(Palette.card.fill(Palette.box))
        .overlay(Palette.card.strokeBorder(Palette.separator))
    }

    private var sealedCard: some View {
        let on = KeyHolder.on
        let running = state.status != nil
        let signed = state.status?.team?.isEmpty == false
        return card("Sealed", state: on ? (running ? "On · \(Fmt.count(state.held.count, "key"))" : "On · not answering") : "Off",
                    tone: on ? (running ? Palette.green : Palette.amber) : Palette.faint, what: "Kept by Ocluso.app. No admin password.",
                    facts: on && running ? [(signed ? "✓" : "·", signed ? Palette.green : Palette.faint, signed ? "Signed by ocluso's team" : "Built from source: checks the user only")]
                                         : [("·", Palette.faint, !KeyHolder.available ? "Not in this copy of the app" : "Turn it on, then seal a key from its page")]) {
            HStack(spacing: 8) {
                if KeyHolder.service.status == .requiresApproval {
                    Button("Allow in Login Items") { SMAppService.openSystemSettingsLoginItems() }.buttonStyle(MintButton())
                } else if on {
                    Button("Turn Off") { if state.held.isEmpty { turn(false) } else { confirmOff = true } }.buttonStyle(PillButton())
                } else {
                    Button("Turn On") { turn(true) }.buttonStyle(MintButton()).disabled(!KeyHolder.available)
                }
                InfoDot(KeyHolder.statusLine + " If macOS ever asks whether another program may use \u{201C}ocluso holder\u{201D} items, click Deny: it never needs you to allow anything.")
            }
            .confirmationDialog("Turn Sealed off?", isPresented: $confirmOff) {
                Button("Turn Off") { turn(false) }
            } message: {
                Text("Commands can\u{2019}t use \(state.held.count == 1 ? state.held[0].name : "its \(state.held.count) keys") until you turn it on again.")
            }
        }
    }

    private func turn(_ on: Bool) {
        do { try KeyHolder.set(on); error = nil } catch { self.error = error.localizedDescription }
        Task { try? await Task.sleep(for: .seconds(2)); await state.refresh() }
    }

    private var vaultCard: some View {
        let on = state.brokerInstalled, st = state.broker, answers = st?.answering != false
        let n = st?.held.count ?? 0, old = on && answers && st?.up_to_date == false
        return card("Vault", state: !on ? "Off" : !answers ? "On · not answering" : "On" + (st == nil ? "" : " · \(Fmt.count(n, "key"))"), tone: !on ? Palette.faint : answers ? Palette.green : Palette.amber,
             what: "Its own macOS user. The strongest.",
             facts: !on ? [("·", Palette.faint, VaultInstall.available || VaultInstall.inPreview ? "Admin password once" : "Only the signed Ocluso.app can set it up")]
                 : old ? [("!", Palette.amber, "It runs an older ocluso")] : answers ? [("✓", Palette.green, "Runs apart from you")] : [("!", Palette.amber, KeyWords.sentence(st?.error ?? "It didn\u{2019}t answer"))]) {
            HStack(spacing: 8) {
                if !on || !answers { Button(on ? "Repair" : "Set Up\u{2026}") { store.show(sheet: .vault(nil)) }.buttonStyle(MintButton()).disabled(!(VaultInstall.available || VaultInstall.inPreview)) } else {
                    Button(old ? "Update\u{2026}" : "Add Keys\u{2026}") { store.show(sheet: .vault(nil)) }.buttonStyle(old ? AnyButtonStyle(MintButton()) : AnyButtonStyle(PillButton()))
                    Button("Take Down\u{2026}") { confirmDown = true }.buttonStyle(PillButton()).disabled(install.working)
                }
                if install.working { ProgressView().controlSize(.small) }
                InfoDot("macOS asks for your admin password in its own window; Ocluso never sees it. A small signed installer does the work and removes itself. A program running as you can\u{2019}t read a key in the Vault.")
            }
            .confirmationDialog("Take the Vault down?", isPresented: $confirmDown) {
                Button("Take It Down") { Task { await install.takeDown(store: store) } }
            } message: {
                // Every key by name: the Vault may have the only copy of one ocluso no longer lists.
                Text(st?.takesDown(here: Set(store.tokens.filter(\.inLoginKeychain).map(\.name))) ?? "Every key in it goes back to your login keychain first. macOS asks for your admin password.")
            }
        }
    }

    private func table(_ out: [SealedState.Level]) -> some View {
        let today = store.activity.filter { Calendar.current.isDateInToday($0.time) }
        return VStack(spacing: 0) {
            HStack(spacing: 12) {
                Text("KEY").frame(width: 190, alignment: .leading)
                Text("LEVEL").frame(width: 172, alignment: .leading)
                Text("ALLOWED").lineLimit(1).frame(maxWidth: .infinity, alignment: .leading)
                Text("TODAY").frame(width: 80, alignment: .trailing)
                Text("REFUSED").frame(width: 80, alignment: .trailing)
            }
            .font(.ui(size: 11, weight: .semibold)).tracking(0.5).foregroundStyle(Palette.faint).padding(.horizontal, 14).padding(.vertical, 8)
            ForEach(out, id: \.name) { l in
                let uses = today.filter { $0.event == "access" && ($0.tokens ?? []).contains(l.name) }.count
                let refused = today.filter { $0.event == "denied" && ($0.tokens ?? []).contains(l.name) }.count
                let hosts = state.held(l.name)?.policy?.hosts ?? state.broker?.keys.first { $0.name == l.name }?.hosts ?? []
                Button { nav.open(.key(l.name)) } label: {
                    HStack(spacing: 12) {
                        Text(l.name).font(.system(size: 12.5, weight: .medium, design: .monospaced)).foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.middle).frame(width: 190, alignment: .leading)
                        VStack(alignment: .leading, spacing: 1) {
                            let raw = state.raw(l.name), falls = l.enforced != nil && l.enforced != l.level
                            Text(LevelPicker.title(l.level) + (falls ? " → \(LevelPicker.title(l.enforced!))" : raw.isEmpty ? "" : ", weaker"))
                                .font(.ui(size: 12.5)).foregroundStyle(falls || !raw.isEmpty ? Palette.amber : Palette.soft)
                            if !raw.isEmpty { Text("\(AgentPage.names(raw, max: 2)) can have the key").font(.ui(size: 11.5)).foregroundStyle(Palette.amber).lineLimit(1).help(raw.joined(separator: ", ")) }
                        }
                        .frame(width: 172, alignment: .leading)
                        Text(hosts.isEmpty ? "—" : hosts.joined(separator: " · ")).font(.system(size: 12, design: .monospaced)).foregroundStyle(hosts.contains { $0.hasPrefix("*.") } ? Palette.amber : Palette.soft)
                            .lineLimit(1).truncationMode(.tail).frame(maxWidth: .infinity, alignment: .leading)
                        Text(Fmt.count(uses, "use")).font(.ui(size: 12.5)).foregroundStyle(Palette.soft).frame(width: 80, alignment: .trailing)
                        Text(refused == 0 ? "none" : "\(refused)").font(.ui(size: 12.5)).foregroundStyle(refused == 0 ? Palette.faint : Palette.red).frame(width: 80, alignment: .trailing)
                    }
                    .padding(.horizontal, 14).padding(.vertical, 10).contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .overlay(alignment: .top) { Palette.separator.frame(height: 1) }
            }
        }
        .background(Palette.card.fill(Palette.box))
        .overlay(Palette.card.strokeBorder(Palette.separator))
    }
}

// MARK: - Seal a key

/// "Seal GITHUB_TOKEN": the hosts it may be sent to (from 30 days of use, and the usual ones for its provider),
/// whether agents may use it, and what happens to tools that need the key itself. `holder move` then
/// `edit --level sealed`.
struct SealSheet: View {
    let token: Token
    @State private var readOnly = false
    @State private var paths = ""
    @EnvironmentObject var store: TokenStore
    @Environment(\.dismiss) private var dismiss
    @State private var hosts: [String] = [] // the provider's own, and those seen on its domain
    @State private var others: [String] = [] // seen while commands had the key, elsewhere: never ticked for you
    @State private var showOthers = false
    @State private var picked: Set<String> = []
    @State private var newHost = ""
    @State private var agents = true
    @State private var test = ""
    @State private var working = false
    @State private var error: String?
    @State private var done = false
    @State private var tested: Int? // the test request's status

    static let usualHosts: [String: [String]] = [
        "github": ["api.github.com", "github.com", "uploads.github.com"], "gitlab": ["gitlab.com"], "openai": ["api.openai.com"],
        "anthropic": ["api.anthropic.com"], "gemini": ["generativelanguage.googleapis.com"], "groq": ["api.groq.com"],
        "cloudflare": ["api.cloudflare.com"], "npm": ["registry.npmjs.org"], "stripe": ["api.stripe.com"], "sentry": ["sentry.io"],
        "vercel": ["api.vercel.com"], "slack": ["slack.com"], "datadog": ["api.datadoghq.com"], "okta": [],
    ]
    /// A page of the provider's that answers 200 only to a key that works.
    private static let tests = ["github": "https://api.github.com/user", "gitlab": "https://gitlab.com/api/v4/user", "openai": "https://api.openai.com/v1/models", "gemini": "https://generativelanguage.googleapis.com/v1beta/models",
                                "groq": "https://api.groq.com/openai/v1/models", "cloudflare": "https://api.cloudflare.com/client/v4/user/tokens/verify", "npm": "https://registry.npmjs.org/-/whoami",
                                "stripe": "https://api.stripe.com/v1/balance", "vercel": "https://api.vercel.com/v2/user"]
    /// These read the key from a header of their own; sealed without it, their requests are refused.
    static let headers = ["anthropic": "X-Api-Key", "gemini": "X-Goog-Api-Key"]
    static let throughApp: Set<String> = ["gh", "git", "curl", "python", "python3", "node", "npm", "npx"]

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            SheetTop(title: "Seal \(token.name)", same: "ocluso holder move \(token.name) --host …", intro: "Commands get the app, never the key.")
            if !KeyHolder.on {
                HStack {
                    Text("Turn the key holder on first.").font(.ui(size: 13)).foregroundStyle(Palette.amber)
                    Spacer()
                    Button("Turn On") { do { try KeyHolder.set(true) } catch { self.error = error.localizedDescription } }.buttonStyle(PillButton())
                }
            }
            VStack(alignment: .leading, spacing: 8) {
                Text("Allowed").font(.ui(size: 12, weight: .semibold)).foregroundStyle(Palette.faint)
                FlowLayout(spacing: 6) {
                    ForEach(hosts, id: \.self) { h in
                        let on = picked.contains(h)
                        Button { if on { picked.remove(h) } else { picked.insert(h) } } label: {
                            Text(h).font(.system(size: 12, design: .monospaced)).foregroundStyle(on ? Palette.ink : Palette.faint)
                                .padding(.horizontal, 10).frame(height: 26)
                                .background(on ? Palette.mintBg : .clear, in: Capsule())
                                .overlay(Capsule().strokeBorder(on ? Palette.mintFill : Palette.separator))
                        }
                        .buttonStyle(.plain)
                    }
                    TextField("+ Host…", text: $newHost).textFieldStyle(.plain).font(.system(size: 12, design: .monospaced)).frame(width: 150)
                        .padding(.horizontal, 10).frame(height: 26).overlay(Capsule().strokeBorder(Palette.separator, style: StrokeStyle(lineWidth: 1, dash: [3, 2])))
                        .onSubmit { addHost() }
                }
                Text(hosts.isEmpty ? "Add the hosts it is for. Requests to any other host get no key." : "Requests to any other host get no key.")
                    .font(.ui(size: 11.5)).foregroundStyle(Palette.faint)
                if !others.isEmpty {
                    Button(showOthers ? "Hide other hosts" : "\(Fmt.count(others.count, "other host")) seen while its commands had it") { showOthers.toggle() }
                        .buttonStyle(LinkButton())
                    if showOthers {
                        Text("Other services its commands reached, such as a cloud provider during tofu apply. Tick one only if the key itself is sent there.")
                            .font(.ui(size: 11.5)).foregroundStyle(Palette.faint).fixedSize(horizontal: false, vertical: true)
                        FlowLayout(spacing: 6) {
                            ForEach(others, id: \.self) { h in
                                let on = picked.contains(h)
                                Button { if on { picked.remove(h) } else { picked.insert(h) } } label: {
                                    Text(h).font(.system(size: 11.5, design: .monospaced)).foregroundStyle(on ? Palette.ink : Palette.faint)
                                        .padding(.horizontal, 9).frame(height: 24)
                                        .background(on ? Palette.amberBg : .clear, in: Capsule())
                                        .overlay(Capsule().strokeBorder(on ? Palette.amberEdge : Palette.separator))
                                }
                                .buttonStyle(.plain)
                            }
                        }
                        .frame(maxHeight: 160)
                    }
                }
                if picked.contains(where: { $0.hasPrefix("*.") }) {
                    Text("A wildcard lets anyone who can host there get the key. Name the host if you can.").font(.ui(size: 12)).foregroundStyle(Palette.amber)
                }
            }
            HStack(spacing: 6) {
                Text("Requests").font(.ui(size: 13)).foregroundStyle(Palette.ink)
                InfoDot("Only reading lets GET and HEAD through. Paths are what the address must start with, such as /repos/me/*. Both hold at every host above.")
                Spacer()
                TextField("Any path", text: $paths).textFieldStyle(.plain).font(.system(size: 12, design: .monospaced)).padding(.horizontal, 10).frame(width: 190, height: 26)
                    .background(Palette.field, in: RoundedRectangle(cornerRadius: 6)).accessibilityLabel("Paths, separated by commas")
                SettingsChoice(options: [(false, "Any"), (true, "Only reading")], value: $readOnly)
            }
            HStack(spacing: 6) {
                Text("Test request").font(.ui(size: 13)).foregroundStyle(Palette.ink)
                InfoDot("Sent once with the key before it leaves your keychain. If the answer isn\u{2019}t a success, nothing moves. Use a page that needs the key. Empty: no test.")
                Spacer()
                TextField("No test", text: $test).textFieldStyle(.plain).font(.system(size: 12, design: .monospaced)).padding(.horizontal, 10).frame(width: 330, height: 26)
                    .background(Palette.field, in: RoundedRectangle(cornerRadius: 6)).accessibilityLabel("Address of the test request")
            }
            let cmds = token.commands ?? []
            if !cmds.isEmpty {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Its commands").font(.ui(size: 12, weight: .semibold)).foregroundStyle(Palette.faint)
                    ForEach(cmds, id: \.self) { c in
                        let ok = Self.throughApp.contains(c)
                        HStack(spacing: 10) {
                            Text(c).font(.system(size: 12.5, design: .monospaced)).foregroundStyle(Palette.ink).frame(width: 110, alignment: .leading)
                            Text(ok ? "Through the app" : "Refused if it needs the key itself").font(.ui(size: 12.5)).foregroundStyle(ok ? Palette.green : Palette.amber)
                        }
                    }
                }
            }
            HStack {
                Text("AI agents").font(.ui(size: 13)).foregroundStyle(Palette.ink)
                Spacer()
                SettingsChoice(options: [(true, "Can use it"), (false, "Never")], value: $agents)
            }
            if VaultSheet.can(token), VaultInstall.available || VaultInstall.inPreview {
                HStack(spacing: 4) {
                    Text("Production key?").font(.ui(size: 12)).foregroundStyle(Palette.faint)
                    Button("Use Vault instead\u{2026}") { store.sheet = .vault(token) }.buttonStyle(LinkButton())
                }
            }
            if let e = error { InlineError(text: e) }
            HStack(spacing: 10) {
                if done { Text("Sealed." + (tested.map { " The test request worked (\($0))." } ?? "") + " It left your login keychain.").font(.ui(size: 12.5, weight: .medium)).foregroundStyle(Palette.green) }
                Spacer()
                if working { ProgressView().controlSize(.small) }
                Button(done ? "Done" : "Cancel") { dismiss() }.buttonStyle(MainButton(strong: false)).keyboardShortcut(.cancelAction)
                if !done {
                    Button("Seal") { Task { await seal() } }.buttonStyle(MintButton()).keyboardShortcut(.defaultAction)
                        .disabled(working || picked.isEmpty || !KeyHolder.on)
                }
            }
        }
        .padding(24).frame(width: S(580))
        .background(Palette.window)
        .task { await loadHosts() }
    }

    private func addHost() {
        let h = newHost.trimmingCharacters(in: .whitespaces).lowercased()
        guard h.range(of: #"^(\*\.)?[a-z0-9.-]+(:[0-9]+)?$"#, options: .regularExpression) != nil else { return }
        if !hosts.contains(h) { hosts.append(h) }
        picked.insert(h)
        newHost = ""
    }

    private func loadHosts() async {
        agents = token.agents.map { !$0.isEmpty } ?? true
        let usual = Self.usualHosts[token.provider ?? ""] ?? []
        let log = await store.log([token.name, "--since", "30d", "-n", "0"]) ?? []
        let seen = Set(log.flatMap { $0.hosts ?? [] })
        // A host on the provider's own domain (github.com for api.github.com) is its own; anything else is
        // where a command went while it had the key, which isn't where the key goes.
        let domains = Set(usual.map { $0.split(separator: ".").suffix(2).joined(separator: ".") })
        let own = seen.filter { h in domains.contains(h.split(separator: ".").suffix(2).joined(separator: ".")) && !usual.contains(h) }.sorted()
        hosts = usual + own
        others = seen.filter { !hosts.contains($0) }.sorted()
        picked = Set(usual)
        test = Self.tests[token.provider ?? ""] ?? ""
    }

    private func seal() async {
        working = true
        defer { working = false }
        error = nil
        var args = ["holder", "move", token.name]
        for h in picked.sorted() { args += ["--host", h] }
        if let h = Self.headers[token.provider ?? ""] { args += ["--header", h] }
        if readOnly { args += ["--method", "GET,HEAD"] }
        for p in paths.split(separator: ",").map({ $0.trimmingCharacters(in: .whitespaces) }) where !p.isEmpty { args += ["--path", p] }
        if agents { args.append("--agents") }
        let page = test.trimmingCharacters(in: .whitespaces)
        if !page.isEmpty { args += ["--test", page, "--json"] }
        let r = await store.perform(args)
        struct Moved: Decodable { struct Test: Decodable { var status: Int?; var error: String? }; var moved: Bool; var test: Test?; var error: String? }
        let m: Moved? = page.isEmpty ? nil : CLI.decode(Moved.self, r.stdout)
        guard r.ok, m?.moved != false else { error = m?.error.map { KeyWords.sentence(Outside.text($0, max: 400)) } ?? r.message; return }
        tested = m?.test?.status
        _ = await store.perform(["edit", token.name, "--level", "sealed"])
        await SealedState.shared.refresh()
        done = true
    }
}

// MARK: - On the key page

/// For a sealed key: how each command gets it, with the choice to let one have the key itself, where it lives, and
/// the ways out (Unseal, Raise to Vault).
struct SealedOnKey: View {
    let token: Token
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var state = SealedState.shared
    @State private var working = false
    @State private var error: String?
    @State private var adding = false
    @State private var tool = ""
    @State private var asking: String? // the tool to allow, until it is confirmed
    @FocusState private var typing: Bool

    enum Way { case app, itself, refused }
    /// Every command of the key, and tools named for it that aren't among them. A tool named for it gets the key
    /// itself, also one that could go through the app, such as curl.
    static func ways(commands: [String], raw: [String]) -> [(String, Way)] {
        (commands + raw.filter { !commands.contains($0) }).map { c in (c, raw.contains(c) ? .itself : SealSheet.throughApp.contains(c) ? .app : .refused) }
    }
    /// What sets the tools that get the key itself: `--raw` takes the whole list.
    static func policy(_ name: String, raw: [String]) -> [String] { ["holder", "policy", name] + (raw.isEmpty ? ["--no-raw"] : ["--raw", raw.joined(separator: ",")]) }
    /// What is said before a tool may have the key itself.
    static func warning(_ tool: String) -> String {
        "Weaker than Sealed: the key is in \(tool) while it runs, where \(tool), what it starts and other programs of yours can read it. Allowed hosts don\u{2019}t bind it there. Touch ID each time."
    }
    /// Today's uses of the key by a command, and how often it was refused because it needs the key itself: ocluso logs
    /// each such refusal with the tool's name. Refusals for another reason (a pause, a rule) are not among them.
    static func count(_ c: String, key: String, in log: [AuditEntry]) -> (uses: Int, refused: Int) {
        let mine = log.filter { e in (e.tokens ?? []).contains(key) && (e.command ?? "").split(separator: " ").first.map { ($0 as NSString).lastPathComponent } == c }
        return (mine.filter { $0.event == "access" }.count, log.filter { $0.event == "denied" && $0.result == "\(c) needs the key itself" && ($0.tokens ?? []).contains(key) }.count)
    }

    var body: some View {
        if let h = state.held(token.name) {
            let raw = h.raw ?? [], ssh = h.kind == "ssh"
            let today = store.activity.filter { Calendar.current.isDateInToday($0.time) }
            VStack(alignment: .leading, spacing: 10) {
                Text("How commands get it").font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink)
                VStack(spacing: 0) {
                    ForEach(Array(Self.ways(commands: token.commands ?? [], raw: raw).enumerated()), id: \.element.0) { i, w in
                        row(w.0, w.1, raw: raw, ssh: ssh, today: today).overlay(alignment: .top) { if i > 0 { Palette.separator.frame(height: 1) } }
                    }
                    if !ssh { foot(raw).overlay(alignment: .top) { Palette.separator.frame(height: 1) } }
                    HStack(spacing: 10) {
                        Text("Allowed").font(.ui(size: 12)).foregroundStyle(Palette.faint).frame(width: 107, alignment: .leading)
                        Text(((h.policy?.hosts ?? []) + [(h.policy?.methods ?? []).joined(separator: ", "), (h.policy?.paths ?? []).joined(separator: ", ")]).filter { !$0.isEmpty }.joined(separator: " · "))
                            .font(.system(size: 12, design: .monospaced)).foregroundStyle(Palette.soft).lineLimit(3)
                        Spacer()
                    }
                    .padding(.horizontal, 14).padding(.vertical, 9).overlay(alignment: .top) { Palette.separator.frame(height: 1) }
                }
                .background(Palette.card.fill(Palette.box))
                .overlay(Palette.card.strokeBorder(Palette.separator))
                .confirmationDialog("Let \(asking ?? "it") have \(token.name) itself?", isPresented: Binding(get: { asking != nil }, set: { if !$0 { asking = nil } }), presenting: asking) { t in
                    Button("Allow \(t)") { allow(t, raw: raw) }
                } message: { t in Text(Self.warning(t)) }
                if let e = error { InlineError(text: e) }
                HStack(spacing: 10) {
                    Text("Sealed" + (h.added.map { " since \($0.formatted(.dateTime.day().month()))" } ?? "") + ". Not in your keychain.")
                        .font(.ui(size: 12.5)).foregroundStyle(Palette.soft)
                    Spacer()
                    if working { ProgressView().controlSize(.small) }
                    Button("Raise to Vault…") { Task { await run(["edit", token.name, "--level", "vault"]) } }.buttonStyle(PillButton()).disabled(working || !state.brokerInstalled)
                        .help(state.brokerInstalled ? "" : "Vault isn't set up on this Mac")
                    Button("Unseal…") { Task { await run(["holder", "back", token.name]) } }.buttonStyle(PillButton()).disabled(working)
                        .help("Back into your login keychain, with Touch ID")
                }
            }
        }
    }

    private func row(_ c: String, _ way: Way, raw: [String], ssh: Bool, today: [AuditEntry]) -> some View {
        let n = Self.count(c, key: token.name, in: today)
        let (tone, says, detail): (Color, String, String) = switch way {
        case .app: (Palette.green, "Through the app", n.uses > 0 ? "\(n.uses) today" : "")
        case .itself: (Palette.amber, "Gets the key \u{00B7} Touch ID", "Weaker than Sealed. Each time")
        case .refused: (Palette.red, "Refused", "Needs the key itself" + (n.refused > 0 ? " \u{00B7} refused \(n.refused)\u{00D7} today" : ""))
        }
        return HStack(spacing: 10) {
            Circle().fill(tone).frame(width: 7, height: 7)
            Text(c).font(.mono(size: 12.5, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.middle).frame(width: S(96), alignment: .leading).help(c)
            Text(says).font(.ui(size: 12.5)).foregroundStyle(way == .app ? Palette.soft : tone).lineLimit(1).frame(width: S(162), alignment: .leading)
            Text(detail).font(.ui(size: 12.5)).foregroundStyle(Palette.faint).lineLimit(1).help(detail)
            Spacer(minLength: 8)
            if !ssh {
                switch way {
                case .app: EmptyView()
                case .itself:
                    Button("Refuse") { Task { await run(Self.policy(token.name, raw: raw.filter { $0 != c })) } }.buttonStyle(PillButton()).disabled(working)
                        .help("It can\u{2019}t have the key itself any more. Asks for Touch ID").accessibilityLabel("Refuse \(c)")
                case .refused:
                    Button("Allow\u{2026}") { asking = c }.buttonStyle(PillButton()).disabled(working)
                        .help("\(c) gets the key itself, with Touch ID each time. Asks for Touch ID now").accessibilityLabel("Allow \(c)")
                }
            }
        }
        .padding(.horizontal, 14).frame(minHeight: S(42))
    }

    private func foot(_ raw: [String]) -> some View {
        HStack(spacing: 8) {
            if adding {
                TextField("terraform", text: $tool).textFieldStyle(.plain).font(.mono(size: 12)).focused($typing)
                    .padding(.horizontal, 10).frame(width: 200, height: S(26)).background(Palette.field, in: RoundedRectangle(cornerRadius: 6))
                    .onSubmit { add() }.accessibilityLabel("Tool that may have the key itself")
                Button("Allow\u{2026}") { add() }.buttonStyle(PillButton()).disabled(working || name.isEmpty)
                Button("Cancel") { (adding, tool) = (false, "") }.buttonStyle(LinkButton(quiet: true))
            } else {
                Button("+ Another tool\u{2026}") { adding = true; typing = true }.buttonStyle(LinkButton())
            }
            InfoDot("A tool like terraform needs the key itself. Allowed, it gets it with Touch ID each time. That is weaker than Sealed: the key is in the tool while it runs, and the hosts below don\u{2019}t bind it there.")
            Spacer()
            if !raw.isEmpty { Button("Refuse all") { Task { await run(Self.policy(token.name, raw: [])) } }.buttonStyle(LinkButton()).disabled(working) }
        }
        .padding(.horizontal, 14).frame(minHeight: S(38))
    }

    private var name: String { tool.trimmingCharacters(in: .whitespaces) }
    private func add() {
        if !name.isEmpty, !working { asking = name }
    }
    private func allow(_ t: String, raw: [String]) {
        Task { if await run(Self.policy(token.name, raw: raw.contains(t) ? raw : raw + [t])), t == name { (adding, tool) = (false, "") } }
    }

    /// The CLI says why it won't: a shell or an interpreter would hand the key to anything.
    @discardableResult private func run(_ args: [String]) async -> Bool {
        working = true
        defer { working = false }
        let r = await store.perform(args)
        error = r.ok ? nil : r.message
        await state.refresh()
        return r.ok
    }
}
