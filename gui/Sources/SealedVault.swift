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
        if KeyHolder.inPreview, !held.isEmpty || status != nil { return } // a render's made-up keys stay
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

    /// For renders: what the holder would say. With a status, Sealed counts as on and answering.
    func show(held: [Held], levels: [Level], status: Status? = nil, vault: Bool = false, broker: BrokerStatus? = nil) {
        (self.held, self.levels, self.status, brokerInstalled, self.broker, loaded, levelsKnown) = (held, levels, status, vault, broker, true, true)
    }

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

// MARK: - Keys → Sealed and Vault

/// Words first: "2 keys are sealed." Then the two levels, each one box with a sentence of what it is, its state and
/// its one action; then the keys that are out of the keychain, a row each that opens the key's page.
struct SealedVaultPage: View {
    @State private var confirmOff = false
    @State private var confirmDown = false
    @ObservedObject var install = VaultInstall.shared
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var state = SealedState.shared
    @ObservedObject private var nav = Nav.shared
    @State private var error: String?

    /// Sealed is on: the key holder runs. In a picture, when it was given something to say.
    private var on: Bool { KeyHolder.on || (KeyHolder.inPreview && state.status != nil) }

    var body: some View {
        // Out: held, or enforced at Sealed or Vault. Chosen but falling back: still in the keychain, listed too.
        let isOut = { (l: SealedState.Level) in state.held(l.name) != nil || ["sealed", "vault"].contains(l.enforced ?? l.level) }
        let rows = state.levels.filter { isOut($0) || ["sealed", "vault"].contains($0.level) }
        let out = rows.filter(isOut)
        Scroll {
            VStack(alignment: .leading, spacing: 16) {
                if state.loaded {
                    VStack(alignment: .leading, spacing: 6) {
                        MapHeadline(text: Self.headline(sealed: out.filter { state.outLevel($0.name) != "vault" }.count, vault: out.filter { state.outLevel($0.name) == "vault" }.count,
                                                        held: out.contains { !state.raw($0.name).isEmpty }),
                                    warn: Self.warn(silent: on && state.status == nil, waiting: rows.count - out.count, sealedOnly: !rows.contains { !isOut($0) && $0.level == "vault" }, none: out.isEmpty))
                        if rows.isEmpty, KeyHolder.available {
                            Text("Seal a key from its page: How careful \u{203A} Raise\u{2026}").font(.ui(size: 13)).foregroundStyle(Palette.soft)
                        }
                    }
                }
                let wide = min(nav.width, S(1120)) - 56 >= S(560)
                let side = wide ? AnyLayout(HStackLayout(alignment: .top, spacing: 12)) : AnyLayout(VStackLayout(spacing: 12))
                side { sealedBox; vaultBox }.fixedSize(horizontal: false, vertical: true)
                // Taking the Vault down has no sheet: what happens shows here.
                if store.sheet == nil, !install.steps.isEmpty { VaultSteps(steps: install.steps).frame(maxWidth: S(560)) }
                if store.sheet == nil, !install.done.isEmpty { Text(install.done).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.green) }
                if store.sheet == nil, let e = install.error { InlineError(text: e) }
                if store.sheet == nil, !install.gone.isEmpty {
                    Button("Take it down without \(install.gone.count == 1 ? install.gone[0] : "those \(install.gone.count)")") { let g = install.gone; Task { await install.takeDown(without: g, store: store) } }
                        .buttonStyle(HomeButton()).help("Its value is gone from the Vault. Its line stays in your list until you remove it.")
                }
                if !rows.isEmpty { keys(rows) }
                if let e = error { InlineError(text: e) }
                if KeyHolder.available {
                    PageHint("sealed", "Seal a key that only talks to its own service: Ocluso sends its requests, and no command holds the key.")
                }
            }
            .page()
        }
        .task { await state.refresh() }
    }

    /// "2 keys are sealed. No command holds them.", "1 key is sealed and 1 is in the Vault.", "No key is sealed yet."
    static func headline(sealed: Int, vault: Int, held: Bool) -> String {
        if sealed + vault == 0 { return "No key is sealed yet." }
        let s = sealed == 1 ? "1 key is sealed" : "\(sealed) keys are sealed"
        let v = vault == 1 ? "1 key is in the Vault" : "\(vault) keys are in the Vault"
        let first = sealed == 0 ? v : vault == 0 ? s : s + " and " + (vault == 1 ? "1 is" : "\(vault) are") + " in the Vault"
        return first + (held ? ". Tools you named can hold one." : sealed + vault == 1 ? ". No command holds it." : ". No command holds them.")
    }

    /// The amber part: Sealed is on but silent, else keys chosen for a level they can't have yet.
    static func warn(silent: Bool, waiting: Int, sealedOnly: Bool = true, none: Bool = false) -> String? {
        if silent { return "Sealed isn\u{2019}t answering." }
        let what = sealedOnly ? "be sealed" : "move", more = none ? "you chose" : "more"
        return waiting == 0 ? nil : waiting == 1 ? "1 \(more) can\u{2019}t \(what) yet." : "\(waiting) \(more) can\u{2019}t \(what) yet."
    }

    // MARK: The two levels

    /// One level: its name and state, what it is in the words the level picker uses, a note, and its one action.
    private func box(_ id: String, chip: (String, Node.Tone), note: String, warn: Bool = false, @ViewBuilder action: () -> some View) -> some View {
        let level = LevelPicker.levels.first { $0.id == id }
        return VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                Text(level?.title ?? id).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).accessibilityAddTraits(.isHeader)
                StateChip(text: chip.0, tone: chip.1)
                Spacer(minLength: 8)
                // How high the level is. Faint while the level is off, so the bar doesn't read as "on".
                LevelMeter(level: id).opacity(chip.0 == "Off" ? 0.3 : 1)
            }
            Text(level?.help ?? "").font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
            if !note.isEmpty {
                Text(note).font(.ui(size: 11.5)).foregroundStyle(warn ? Palette.amber : Palette.faint).fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
            action()
        }
        .padding(16).frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .background(Palette.box, in: HomeTiles.shape)
        .overlay(HomeTiles.shape.strokeBorder(warn ? Palette.amberEdge : Palette.separator))
        .accessibilityElement(children: .contain)
    }

    private var sealedBox: some View {
        let available = KeyHolder.available, running = state.status != nil
        let waiting = KeyHolder.service.status == .requiresApproval
        let signed = state.status?.team?.isEmpty == false
        let chip: (String, Node.Tone) = !available ? ("Off", .quiet) : waiting ? ("Waiting for you", .warn) : on ? (running ? ("On", .good) : ("Not answering", .warn)) : ("Off", .quiet)
        let note: String = !available ? "Not in this copy of the app. Ocluso.app from the website has it."
            : waiting ? "macOS wants you to allow it in System Settings \u{203A} General \u{203A} Login Items."
            : !on ? "Turning it on needs no admin password."
            : !running ? "It is on, but it does not answer."
            : Fmt.count(state.held.count, "key") + " in it. " + (signed ? "Signed by Ocluso\u{2019}s team." : "Built from source: it checks that a caller runs as you, not which program it is.")
        return box("sealed", chip: chip, note: note, warn: available && (waiting || (on && !running))) {
            if available { HStack(spacing: 8) {
                if waiting {
                    Button("Allow in Login Items") { SMAppService.openSystemSettingsLoginItems() }.buttonStyle(HomeButton(strong: true))
                } else if on {
                    Button("Turn off") { if state.held.isEmpty { turn(false) } else { confirmOff = true } }.buttonStyle(HomeButton()).accessibilityLabel("Turn Sealed off")
                } else {
                    Button("Turn on") { turn(true) }.buttonStyle(HomeButton(strong: true)).accessibilityLabel("Turn Sealed on")
                }
                InfoDot(KeyHolder.statusLine + " If macOS ever asks whether another program may use \u{201C}ocluso holder\u{201D} items, click Deny: it never needs you to allow anything.")
            }
            .confirmationDialog("Turn Sealed off?", isPresented: $confirmOff) {
                Button("Turn Off") { turn(false) }
            } message: {
                Text("Commands can\u{2019}t use \(state.held.count == 1 ? state.held[0].name : "its \(state.held.count) keys") until you turn it on again.")
            } }
        }
    }

    private func turn(_ on: Bool) {
        do { try KeyHolder.set(on); error = nil } catch { self.error = error.localizedDescription }
        Task { try? await Task.sleep(for: .seconds(2)); await state.refresh() }
    }

    /// The Vault: set it up, repair or update it, add keys to it, or take it down. macOS asks for the admin password
    /// in its own window; a small signed installer does the work.
    private var vaultBox: some View {
        let on = state.brokerInstalled, st = state.broker, answers = st?.answering != false
        let n = st?.held.count ?? state.levels.filter { state.outLevel($0.name) == "vault" }.count
        let old = on && answers && st?.up_to_date == false
        let can = VaultInstall.available || VaultInstall.inPreview
        let chip: (String, Node.Tone) = !on ? ("Off", .quiet) : answers ? ("On", .good) : ("Not answering", .warn)
        let note = !on ? (can ? "Not set up on this Mac. macOS asks for your admin password once." : "Not set up on this Mac. Only the signed Ocluso app can set it up.")
            : !answers ? KeyWords.sentence(st?.error ?? "It didn\u{2019}t answer")
            : old ? "\(Fmt.count(n, "key")) in it. It runs an older Ocluso."
            : "\(Fmt.count(n, "key")) in it. It runs apart from you."
        return box("vault", chip: chip, note: note, warn: on && (!answers || old)) {
            HStack(spacing: 8) {
                if !on || !answers {
                    Button(on ? "Repair" : "Set up\u{2026}") { store.show(sheet: .vault(nil)) }.buttonStyle(HomeButton(strong: true)).disabled(!can)
                } else {
                    Button(old ? "Update\u{2026}" : "Add keys\u{2026}") { store.show(sheet: .vault(nil)) }.buttonStyle(HomeButton(strong: old))
                    Button("Take down\u{2026}") { confirmDown = true }.buttonStyle(HomeButton()).disabled(install.working)
                }
                if install.working { ProgressView().controlSize(.small) }
                InfoDot("macOS asks for your admin password in its own window; Ocluso never sees it. A small signed installer does the work and removes itself. A program running as you can\u{2019}t read a key in the Vault.")
            }
            .confirmationDialog("Take the Vault down?", isPresented: $confirmDown) {
                Button("Take It Down") { Task { await install.takeDown(store: store) } }
            } message: {
                // Every key by name: the Vault may have the only copy of one Ocluso no longer lists.
                Text(st?.takesDown(here: Set(store.tokens.filter(\.inLoginKeychain).map(\.name))) ?? "Every key in it goes back to your login keychain first. macOS asks for your admin password.")
            }
        }
    }

    // MARK: The keys

    /// A row per key: its level, the hosts it may reach, which tools get the key itself. A warning is an amber line.
    private func keys(_ rows: [SealedState.Level]) -> some View {
        let today = store.activity.filter { Calendar.current.isDateInToday($0.time) }
        return VStack(spacing: 0) {
            ForEach(Array(rows.enumerated()), id: \.element.name) { i, l in
                if i > 0 { Hairline() }
                key(l, today: today)
            }
        }
        .background(Palette.box, in: HomeTiles.shape)
        .overlay(HomeTiles.shape.strokeBorder(Palette.separator))
    }

    private func key(_ l: SealedState.Level, today: [AuditEntry]) -> some View {
        let held = state.held(l.name), raw = state.raw(l.name)
        let falls = l.enforced != nil && l.enforced != l.level
        let uses = today.filter { $0.event == "access" && ($0.tokens ?? []).contains(l.name) }.count
        let refused = today.filter { $0.event == "denied" && ($0.tokens ?? []).contains(l.name) }.count
        let vaultHosts = held == nil ? state.broker?.keys.first { $0.name == l.name }?.hosts ?? [] : []
        let warnings = Self.warnings(l, held: held) + (vaultHosts.first { $0.hasPrefix("*.") }.map { ["It allows \(Outside.text($0, max: 60)). Anyone can host there: name the host."] } ?? [])
        return Button { nav.open(.key(l.name)) } label: {
            HStack(alignment: .center, spacing: 12) {
                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 8) {
                        Text(l.name).font(.mono(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.middle)
                        StateChip(text: falls ? (l.level == "vault" ? "Not in the Vault yet" : "Not sealed yet") : LevelPicker.title(l.level), tone: falls || !raw.isEmpty ? .warn : .good)
                    }
                    if !falls {
                        Self.reach(l, held: held, vaultHosts: vaultHosts).font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true).multilineTextAlignment(.leading)
                    }
                    ForEach(warnings, id: \.self) { w in
                        Text(w).font(.ui(size: 13)).foregroundStyle(Palette.amber).fixedSize(horizontal: false, vertical: true).multilineTextAlignment(.leading)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                VStack(alignment: .trailing, spacing: 2) {
                    Text(uses == 0 ? "Not used today" : Fmt.count(uses, "use") + " today").font(.ui(size: 11.5)).foregroundStyle(Palette.faint)
                    if refused > 0 { Text("\(refused) refused").font(.ui(size: 11.5)).foregroundStyle(Palette.red) }
                }
                .fixedSize()
                Image(systemName: "chevron.right").font(.ui(size: 10, weight: .semibold)).foregroundStyle(Palette.faint).accessibilityHidden(true)
            }
            .padding(.horizontal, 16).padding(.vertical, 10).frame(minHeight: S(48))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain).help("Open \(l.name)")
        .accessibilityElement(children: .combine).accessibilityHint("Opens \(l.name)")
    }

    /// "May reach api.github.com and github.com, only reading. No tool gets the key itself."
    static func reach(_ l: SealedState.Level, held: SealedState.Held?, vaultHosts: [String] = []) -> Text {
        guard let h = held else {
            guard (l.enforced ?? l.level) == "vault" else { return Text("Stays inside the Ocluso app.") }
            if vaultHosts.isEmpty { return Text("Kept by another macOS user.") }
            return vaultHosts.prefix(4).enumerated().reduce(Text("Kept by another macOS user. May reach ")) { acc, x in
                acc + Text(x.offset == 0 ? "" : x.offset == vaultHosts.count - 1 ? " and " : ", ") + Text(Outside.text(x.element, max: 60)).font(.mono(size: 13))
            } + Text(vaultHosts.count > 4 ? " and \(vaultHosts.count - 4) more." : ".")
        }
        if h.kind == "ssh" { return Text("An SSH key: Ocluso signs with it, and it is never handed out.") }
        let hosts = h.policy?.hosts ?? [], methods = Set((h.policy?.methods ?? []).map { $0.uppercased() }), paths = h.policy?.paths ?? []
        var out = Text("")
        if !hosts.isEmpty {
            out = hosts.prefix(4).enumerated().reduce(Text("May reach ")) { acc, x in
                acc + Text(x.offset == 0 ? "" : x.offset == hosts.count - 1 ? " and " : ", ") + Text(Outside.text(x.element, max: 60)).font(.mono(size: 13))
            } + Text(hosts.count > 4 ? " and \(hosts.count - 4) more" : "")
            if !methods.isEmpty { out = out + Text(methods.isSubset(of: ["GET", "HEAD"]) ? ", only reading" : ", only " + methods.sorted().joined(separator: ", ")) }
            if !paths.isEmpty { out = out + Text(", under ") + Text(Outside.text(paths.joined(separator: ", "), max: 80)).font(.mono(size: 13)) }
            out = out + Text(". ")
        }
        return (h.raw ?? []).isEmpty ? out + Text("No tool gets the key itself.") : out
    }

    /// What is weaker than the level promises, in the words the key's page uses.
    static func warnings(_ l: SealedState.Level, held: SealedState.Held?) -> [String] {
        var out: [String] = []
        if l.enforced != nil, l.enforced != l.level { out.append(KeySettings.careful(l)) }
        let raw = held?.raw ?? []
        if !raw.isEmpty { out.append("\(AgentPage.names(raw, max: 3)) \(raw.count == 1 ? "gets" : "get") the key itself, with Touch ID each time. Weaker than Sealed.") }
        if let wild = (held?.policy?.hosts ?? []).first(where: { $0.hasPrefix("*.") }) { out.append("It allows \(Outside.text(wild, max: 60)). Anyone can host there: name the host.") }
        return out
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
                Text("Allowed").font(.ui(size: 11.5, weight: .semibold)).foregroundStyle(Palette.faint)
                FlowLayout(spacing: 6) {
                    ForEach(hosts, id: \.self) { h in
                        let on = picked.contains(h)
                        Button { if on { picked.remove(h) } else { picked.insert(h) } } label: {
                            Text(h).font(.ui(size: 13, design: .monospaced)).foregroundStyle(on ? Palette.ink : Palette.faint)
                                .padding(.horizontal, 10).frame(height: 26)
                                .background(on ? Palette.mintBg : .clear, in: Capsule())
                                .overlay(Capsule().strokeBorder(on ? Palette.mintFill : Palette.separator))
                        }
                        .buttonStyle(.plain)
                    }
                    TextField("+ Host…", text: $newHost).textFieldStyle(.plain).font(.ui(size: 13, design: .monospaced)).frame(width: 150)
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
                                    Text(h).font(.ui(size: 11.5, design: .monospaced)).foregroundStyle(on ? Palette.ink : Palette.faint)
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
                    Text("A wildcard lets anyone who can host there get the key. Name the host if you can.").font(.ui(size: 11.5)).foregroundStyle(Palette.amber)
                }
            }
            HStack(spacing: 6) {
                Text("Requests").font(.ui(size: 13)).foregroundStyle(Palette.ink)
                InfoDot("Only reading lets GET and HEAD through. Paths are what the address must start with, such as /repos/me/*. Both hold at every host above.")
                Spacer()
                TextField("Any path", text: $paths).textFieldStyle(.plain).font(.ui(size: 13, design: .monospaced)).padding(.horizontal, 10).frame(width: 190, height: 26)
                    .background(Palette.field, in: RoundedRectangle(cornerRadius: 6)).accessibilityLabel("Paths, separated by commas")
                SettingsChoice(options: [(false, "Any"), (true, "Only reading")], value: $readOnly)
            }
            HStack(spacing: 6) {
                Text("Test request").font(.ui(size: 13)).foregroundStyle(Palette.ink)
                InfoDot("Sent once with the key before it leaves your keychain. If the answer isn\u{2019}t a success, nothing moves. Use a page that needs the key. Empty: no test.")
                Spacer()
                TextField("No test", text: $test).textFieldStyle(.plain).font(.ui(size: 13, design: .monospaced)).padding(.horizontal, 10).frame(width: 330, height: 26)
                    .background(Palette.field, in: RoundedRectangle(cornerRadius: 6)).accessibilityLabel("Address of the test request")
            }
            let cmds = token.commands ?? []
            if !cmds.isEmpty {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Its commands").font(.ui(size: 11.5, weight: .semibold)).foregroundStyle(Palette.faint)
                    ForEach(cmds, id: \.self) { c in
                        let ok = Self.throughApp.contains(c)
                        HStack(spacing: 10) {
                            Text(c).font(.ui(size: 13, design: .monospaced)).foregroundStyle(Palette.ink).frame(width: 110, alignment: .leading)
                            Text(ok ? "Through the app" : "Refused if it needs the key itself").font(.ui(size: 13)).foregroundStyle(ok ? Palette.green : Palette.amber)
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
                    Text("Production key?").font(.ui(size: 11.5)).foregroundStyle(Palette.faint)
                    Button("Use Vault instead\u{2026}") { store.sheet = .vault(token) }.buttonStyle(LinkButton())
                }
            } else {
                Text("Production key? Vault is stronger, once it\u{2019}s set up.").font(.ui(size: 11.5)).foregroundStyle(Palette.faint)
            }
            if let e = error { InlineError(text: e) }
            HStack(spacing: 10) {
                if done { Text("Sealed." + (tested.map { " The test request worked (\($0))." } ?? "") + " It left your login keychain.").font(.ui(size: 13, weight: .medium)).foregroundStyle(Palette.green) }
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
                        Text("Allowed").font(.ui(size: 11.5)).foregroundStyle(Palette.faint).frame(width: 107, alignment: .leading)
                        Text(((h.policy?.hosts ?? []) + [(h.policy?.methods ?? []).joined(separator: ", "), (h.policy?.paths ?? []).joined(separator: ", ")]).filter { !$0.isEmpty }.joined(separator: " · "))
                            .font(.ui(size: 13, design: .monospaced)).foregroundStyle(Palette.soft).lineLimit(3)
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
                        .font(.ui(size: 13)).foregroundStyle(Palette.soft)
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
            Text(c).font(.mono(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.middle).frame(width: S(96), alignment: .leading).help(c)
            Text(says).font(.ui(size: 13)).foregroundStyle(way == .app ? Palette.soft : tone).lineLimit(1).frame(width: S(162), alignment: .leading)
            Text(detail).font(.ui(size: 13)).foregroundStyle(Palette.faint).lineLimit(1).help(detail)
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
                TextField("terraform", text: $tool).textFieldStyle(.plain).font(.mono(size: 13)).focused($typing)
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
