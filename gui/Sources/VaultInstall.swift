import SwiftUI
import Security
import ServiceManagement

// Setting up the Vault from the app (docs/BROKER.md, "In the app"): macOS asks for an admin password in its own
// window, once, and installs a small signed program that runs ocluso's own install as root and then removes itself.
// ocluso never sees the password. The keys go from `ocluso broker export` to it through a pipe; the app never holds them.

/// Mirrors `ocluso broker status --json`.
struct BrokerStatus: Codable, Equatable {
    struct Key: Codable, Hashable { var name: String; var hosts: [String]?; var methods: [String]?; var paths: [String]?; var in_policy: Bool; var stored: Bool; var moved: Bool }
    var installed: Bool; var answering: Bool; var error: String?; var up_to_date: Bool; var version: String?
    var keys: [Key]
}

extension BrokerStatus {
    /// Every key the Vault has, or that ocluso says it has: either list can be behind.
    var held: [String] { keys.filter { $0.stored || $0.moved }.map(\.name).sorted() }

    /// What taking the Vault down does with them. `here` are the keys ocluso has in the login keychain.
    func takesDown(here: Set<String>) -> String {
        func list(_ n: [String]) -> String { n.count > 6 ? n.prefix(5).joined(separator: ", ") + " and \(n.count - 5) more" : n.formatted(.list(type: .and)) }
        let kept = keys.filter { $0.stored && !$0.moved && here.contains($0.name) }.map(\.name).sorted()
        let lost = keys.filter { $0.stored && !$0.moved && !here.contains($0.name) }.map(\.name).sorted()
        var out = held.isEmpty ? ["ocluso knows of no key in it. Any that is there comes back first."]
            : ["\(list(held)) \(held.count == 1 ? "goes" : "go") back to your login keychain first."]
        if !lost.isEmpty { out.append("ocluso had lost track of \(list(lost)): the Vault may have the only copy.") }
        if !kept.isEmpty { out.append("\(list(kept)) \(kept.count == 1 ? "is" : "are") in your keychain too.") }
        return (out + ["macOS asks for your admin password."]).joined(separator: " ")
    }
}

/// What `ocluso broker teardown --read` prints: every key in the Vault, and those asked for that have no value there.
struct VaultKeys: Decodable {
    struct Key: Decodable { var name: String; var value_hex: String }
    var keys: [Key]; var missing: [String]?

    /// Why the Vault must stay; nil once every key in it is back, and every one without a value was given up.
    func stops(back: Set<String>, without: Set<String>) -> String? {
        let left = keys.map(\.name).filter { !back.contains($0) }
        if !left.isEmpty { return "\(left.formatted(.list(type: .and))) \(left.count == 1 ? "is" : "are") not back yet, so the Vault stays." }
        let gone = (missing ?? []).filter { !without.contains($0) }
        if !gone.isEmpty { return "The Vault has no value for \(gone.formatted(.list(type: .and))), so \(gone.count == 1 ? "it" : "they") can\u{2019}t come back. Nothing was removed." }
        return nil
    }
}

/// One line of what `ocluso broker setup` prints.
struct BrokerProgress: Codable, Equatable {
    var step: String?; var key: String?; var state: String?; var error: String?
    var done: Bool?; var moved: [String]?; var failed: [String]?
}

/// Where a key may go, as the broker's policy file has it.
struct VaultPolicy: Codable, Equatable {
    var hosts: [String]; var scheme: String?; var header: String?; var agent_allowed: Bool?; var methods: [String]?; var paths: [String]?
}

@MainActor final class VaultInstall: ObservableObject {
    static let shared = VaultInstall()

    enum Mark: Equatable { case waiting, busy, done, failed }
    struct Step: Identifiable, Equatable { let id: String; var text: String; var mark: Mark }

    @Published private(set) var steps: [Step] = []
    @Published private(set) var working = false
    @Published private(set) var done = ""
    @Published private(set) var error: String?

    /// This copy of the app can: it is signed, and has the installer.
    nonisolated static let available = VaultWire.team != nil && FileManager.default.fileExists(atPath: Bundle.main.bundlePath + "/Contents/Library/LaunchServices/" + VaultWire.label)
    nonisolated(unsafe) static var inPreview = false

    init(preview: [Step] = [], working: Bool = false, done: String = "", error: String? = nil, gone: [String] = []) { (steps, self.working, self.done, self.error, self.gone) = (preview, working, done, error, gone) }

    func clear() { guard !working else { return }; (steps, done, error, gone) = ([], "", nil, []) }

    // MARK: Setting up

    private static let words = ["user": "Its own macOS user", "files": "Its own copy of ocluso", "keychain": "Its keychain", "daemon": "Running", "policy": "Where the keys may go"]

    /// Installs or updates the Vault, and moves these keys into it.
    func setUp(_ keys: [String: VaultPolicy], store: TokenStore) async {
        let names = keys.keys.sorted()
        begin([Step(id: "password", text: "Your admin password, in macOS\u{2019}s window", mark: .busy)] + ["user", "files", "keychain", "daemon"].map { Step(id: $0, text: Self.words[$0]!, mark: .waiting) }
            + names.map { Step(id: "key " + $0, text: "\($0) out of your keychain", mark: .waiting) })
        defer { working = false }
        do {
            let request: () throws -> (FileHandle, Process?) = {
                if names.isEmpty { return (try Self.pipe(Data(#"{"v":1,"owner_uid":\#(getuid()),"keys":[]}"#.utf8)), nil) }
                // What may go where goes on stdin: in a file, another program could change it before `export` reads it.
                return try Self.start(Self.exporting(names), stdin: JSONEncoder().encode(keys))
            }
            let root = try await Root.connect(asking: "Ocluso sets up the Vault, a macOS user of its own that keeps your keys.")
            mark("password", .done)
            var end: BrokerProgress?, said = ""
            let (input, exporting) = try request()
            do {
                try await root.run("setup", input: input) { line in
                    guard let p = CLI.decode(BrokerProgress.self, line) else { return }
                    if p.done == true { end = p } else { self.take(p) }
                }
            } catch { said = error.localizedDescription }
            if let p = exporting { p.waitUntilExit(); if p.terminationStatus != 0 { said = Self.said(p) } }
            await root.leave()
            guard let end else { throw Failure(error ?? (said.isEmpty ? "The install stopped." : KeyWords.sentence(said))) }
            // Only now does each key leave the login keychain, once the Vault says it holds it.
            var moved: [String] = []
            for n in end.moved ?? [] {
                let r = await Self.person(["broker", "handover", n])
                if r.ok { moved.append(n); mark("key " + n, .done) } else { mark("key " + n, .failed); error = r.message }
            }
            for n in end.failed ?? [] { mark("key " + n, .failed) }
            let st: BrokerStatus? = await Self.person(["broker", "status", "--json"]).json()
            if st?.answering != true { error = error ?? "The Vault is installed but doesn\u{2019}t answer: \(st?.error ?? "no reason given")." }
            done = moved.isEmpty ? (names.isEmpty && error == nil ? "The Vault is on." : "") : "\(moved.count == 1 ? moved[0] : Fmt.count(moved.count, "key")) \(moved.count == 1 ? "is" : "are") in the Vault, out of your keychain."
        } catch is Cancelled { steps = [] } catch { fail(error.localizedDescription) }
        await store.refresh()
        await SealedState.shared.refresh()
    }

    // MARK: Taking it down

    /// Keys whose value the Vault doesn't have, after a try: it goes on without them only if the person says so.
    @Published private(set) var gone: [String] = []

    /// Every key back to the login keychain, then the Vault goes. Nothing is removed unless all are back: the Vault's
    /// own keychain says which there are, not ocluso's list, which can be lost or older. `without`: keys given up.
    func takeDown(without: [String] = [], store: TokenStore) async {
        let st: BrokerStatus? = await Self.person(["broker", "status", "--json"]).json()
        let held = st?.held ?? [], asked = (st?.keys ?? []).filter(\.moved).map(\.name)
        begin([Step(id: "password", text: "Your admin password, in macOS\u{2019}s window", mark: .busy)] + held.filter { !without.contains($0) }.map(Self.backStep)
            + [Step(id: "remove", text: "The Vault removed", mark: .waiting)])
        defer { working = false }
        guard st != nil else { return fail("ocluso can\u{2019}t say what the Vault holds, so nothing was changed.") }
        do {
            let root = try await Root.connect(asking: "Ocluso gives your keys back and removes the Vault.")
            mark("password", .done)
            do {
                var line = ""
                try await root.run("read", names: asked) { line += $0 }
                guard let b = CLI.decode(VaultKeys.self, line) else { throw Failure("The Vault\u{2019}s keys could not be read, so nothing was changed.") }
                line = ""
                for k in b.keys where !steps.contains(where: { $0.id == "key " + k.name }) { steps.insert(Self.backStep(k.name), at: steps.count - 1) } // one nobody knew of
                var back: Set<String> = [], notes: [String] = []
                for k in b.keys {
                    mark("key " + k.name, .busy)
                    guard let v = Self.text(hex: k.value_hex) else { mark("key " + k.name, .failed); continue }
                    let r = await Self.person(["broker", "restore", k.name], stdin: v)
                    mark("key " + k.name, r.ok ? .done : .failed)
                    if r.ok { back.insert(k.name) } else { error = r.message }
                    if r.ok, !asked.contains(k.name) { notes.append(Outside.text(r.stdout.trimmingCharacters(in: .whitespacesAndNewlines), max: 200)) }
                }
                if let why = b.stops(back: back, without: Set(without)) {
                    for n in b.missing ?? [] { mark("key " + n, .failed) }
                    if back.count == b.keys.count { gone = (b.missing ?? []).filter { !without.contains($0) } }
                    throw Failure((error.map { $0 + " " } ?? "") + why)
                }
                mark("remove", .busy)
                try await root.run("remove", names: back.sorted()) { _ in }
                mark("remove", .done)
                done = ["The Vault is gone.", back.isEmpty ? "" : "\(Fmt.count(back.count, "key")) \(back.count == 1 ? "is" : "are") back in your keychain."].filter { !$0.isEmpty }.joined(separator: " ")
                if !notes.isEmpty { done += "\n" + notes.joined(separator: "\n") }
            } catch { await root.leave(); throw error }
            await root.leave()
        } catch is Cancelled { steps = [] } catch { fail(error.localizedDescription) }
        await store.refresh()
        await SealedState.shared.refresh()
    }
    private static func backStep(_ n: String) -> Step { Step(id: "key " + n, text: "\(n) back in your keychain", mark: .waiting) }

    static func text(hex: String) -> String? {
        guard hex.count % 2 == 0, !hex.isEmpty else { return nil }
        var d = Data(), i = hex.startIndex
        while i < hex.endIndex { let j = hex.index(i, offsetBy: 2); guard let b = UInt8(hex[i..<j], radix: 16) else { return nil }; d.append(b); i = j }
        return String(data: d, encoding: .utf8)
    }

    // MARK: Parts

    struct Failure: LocalizedError { let errorDescription: String?; init(_ s: String) { errorDescription = s } }
    struct Cancelled: Error {}

    private func begin(_ s: [Step]) { (steps, working, done, error, gone) = (s, true, "", nil, []) }
    private func mark(_ id: String, _ m: Mark) { if let i = steps.firstIndex(where: { $0.id == id }) { steps[i].mark = m } }
    private func fail(_ why: String) {
        error = why
        for i in steps.indices where steps[i].mark == .busy { steps[i].mark = .failed }
    }

    func take(_ p: BrokerProgress) {
        guard let s = p.step else { return }
        if s == "key", let k = p.key { mark("key " + k, p.state == "failed" ? .failed : .busy) } else { mark(s, p.state == "done" ? .done : p.state == "failed" ? .failed : .busy) }
        if p.state == "failed" { error = KeyWords.sentence(p.error ?? "It stopped here") }
    }

    /// The person's half runs the same ocluso the installer gets: the one in the app.
    private static func person(_ args: [String], stdin: String? = nil) async -> CLI.Result { await CLI.run(args, stdin: stdin, executable: CLI.bundledPath, timeout: 120) }

    static func exporting(_ names: [String]) -> [String] { ["broker", "export", "--policy", "-"] + names }

    static func start(_ args: [String], stdin: Data, cli: String? = CLI.bundledPath) throws -> (FileHandle, Process) {
        guard let cli else { throw Failure("This copy of the app has no ocluso in it.") }
        let p = Process(), inp = Pipe(), out = Pipe(), err = Pipe()
        p.executableURL = URL(fileURLWithPath: cli)
        p.arguments = args
        p.environment = CLI.childEnv
        (p.standardInput, p.standardOutput, p.standardError) = (inp, out, err)
        try p.run()
        let to = inp.fileHandleForWriting
        _ = fcntl(to.fileDescriptor, F_SETNOSIGPIPE, 1)
        DispatchQueue.global().async { try? to.write(contentsOf: stdin); try? to.close() }
        try? out.fileHandleForWriting.close() // the installer sees the end of it
        return (out.fileHandleForReading, p)
    }
    private static func said(_ p: Process) -> String {
        let d = (p.standardError as? Pipe).flatMap { try? $0.fileHandleForReading.readToEnd() }
        let s = d.flatMap { String(data: $0, encoding: .utf8) }?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return s.isEmpty ? "ocluso could not read the keys." : KeyWords.sentence(Outside.text(s.replacingOccurrences(of: "ocluso: ", with: ""), max: 400))
    }
    private static func pipe(_ d: Data) throws -> FileHandle {
        let p = Pipe()
        try p.fileHandleForWriting.write(contentsOf: d)
        try p.fileHandleForWriting.close()
        return p.fileHandleForReading
    }

    // MARK: The installer

    /// A connection to the installer, once macOS has put it in place.
    final class Root: @unchecked Sendable {
        private let c: NSXPCConnection
        init(_ c: NSXPCConnection) { self.c = c }

        static func connect(asking: String) async throws -> Root {
            guard let team = VaultWire.team, VaultInstall.available else { throw Failure("Only the signed Ocluso.app can set up the Vault.") }
            try await Task.detached { try bless(asking) }.value
            let c = NSXPCConnection(machServiceName: VaultWire.label, options: .privileged)
            c.setCodeSigningRequirement(VaultWire.requirement(VaultWire.label, team: team))
            c.remoteObjectInterface = NSXPCInterface(with: VaultInstaller.self)
            c.resume()
            return Root(c)
        }

        /// macOS's own window asks for the password, then macOS checks the installer's signature and starts it.
        private static func bless(_ asking: String) throws {
            var auth: AuthorizationRef?
            guard AuthorizationCreate(nil, nil, [], &auth) == errAuthorizationSuccess, let auth else { throw Failure("macOS could not ask for your password.") }
            defer { AuthorizationFree(auth, [.destroyRights]) }
            let status = kSMRightBlessPrivilegedHelper.withCString { right in
                asking.withCString { text in
                    kAuthorizationEnvironmentPrompt.withCString { key in
                        var item = AuthorizationItem(name: right, valueLength: 0, value: nil, flags: 0)
                        var prompt = AuthorizationItem(name: key, valueLength: strlen(text), value: UnsafeMutableRawPointer(mutating: text), flags: 0)
                        return withUnsafeMutablePointer(to: &item) { i in
                            withUnsafeMutablePointer(to: &prompt) { p in
                                var rights = AuthorizationRights(count: 1, items: i), env = AuthorizationEnvironment(count: 1, items: p)
                                return AuthorizationCopyRights(auth, &rights, &env, [.interactionAllowed, .extendRights, .preAuthorize], nil)
                            }
                        }
                    }
                }
            }
            if status == errAuthorizationCanceled { throw Cancelled() }
            guard status == errAuthorizationSuccess else { throw Failure("macOS didn\u{2019}t accept the password, or this account isn\u{2019}t an administrator.") }
            var why: Unmanaged<CFError>?
            guard SMJobBless(kSMDomainSystemLaunchd, VaultWire.label as CFString, auth, &why) else {
                throw Failure("macOS didn\u{2019}t install it: \(why?.takeRetainedValue().localizedDescription ?? "no reason given"). A company\u{2019}s settings can forbid it; System Settings \u{203A} General \u{203A} Login Items says if it was turned off.")
            }
        }

        /// Runs a job and hands over its output a line at a time.
        func run(_ job: String, names: [String] = [], input: FileHandle? = nil, cli: String? = CLI.bundledPath, line: @escaping @MainActor (String) -> Void) async throws {
            guard let path = cli, let cli = FileHandle(forReadingAtPath: path) else { throw Failure("This copy of the app has no ocluso in it.") }
            let out = Pipe()
            let answer = Task { () throws -> (Int32, String) in
                try await withCheckedThrowingContinuation { cont in
                    let once = Once()
                    let far = c.remoteObjectProxyWithErrorHandler { e in
                        try? out.fileHandleForWriting.close()
                        if once.first() { cont.resume(throwing: Failure("The installer didn\u{2019}t answer (\(e.localizedDescription)).")) }
                    } as? VaultInstaller
                    far?.run(job, names: names, cli: cli, input: input, output: out.fileHandleForWriting) { code, why in
                        try? out.fileHandleForWriting.close() // ours; the installer has let go of its own
                        if once.first() { cont.resume(returning: (code, why)) }
                    }
                }
            }
            for try await l in out.fileHandleForReading.bytes.lines { await line(l) }
            let (code, why) = try await answer.value
            if code != 0 { throw Failure(why.isEmpty ? "It stopped with code \(code)." : Outside.text(why.replacingOccurrences(of: "ocluso: ", with: ""), max: 400)) }
        }

        func leave() async {
            await withCheckedContinuation { cont in
                let once = Once(), go = { if once.first() { cont.resume() } }
                (c.remoteObjectProxyWithErrorHandler { _ in go() } as? VaultInstaller)?.leave { go() }
                DispatchQueue.global().asyncAfter(deadline: .now() + 5) { go() } // it leaves by itself too
            }
            c.invalidate()
        }
    }

    private final class Once: @unchecked Sendable {
        private let lock = NSLock()
        private var used = false
        func first() -> Bool { lock.lock(); defer { lock.unlock(); used = true }; return !used }
    }
}

// MARK: - The sheet

/// "Set Up the Vault", or one key into it: which keys, where each may go, then macOS's window and what happened.
struct VaultSheet: View {
    var only: Token? // one key's page: just that key
    @ObservedObject var install = VaultInstall.shared
    @ObservedObject private var state = SealedState.shared
    @EnvironmentObject var store: TokenStore
    @Environment(\.dismiss) private var dismiss
    @State private var picked: Set<String> = []
    @State private var hosts: [String: String] = [:] // as typed, separated by commas
    @State private var agents: [String: Bool] = [:]
    @State private var reading: Set<String> = []
    // For renders: steps already there, keys already ticked.
    var keep = false
    var pickedNow: Set<String> = []
    var keysNow: [Token]? // made-up keys that can move

    /// Keys a person keeps in the login keychain, that a gateway can use.
    static func can(_ t: Token) -> Bool {
        t.inLoginKeychain && t.key_file == nil && t.kube == nil && t.aws_profile == nil && t.login == nil && t.short_lived != true
    }
    private var keys: [Token] { only.map { [$0] } ?? keysNow ?? store.tokens.filter(Self.can) }
    private func list(_ n: String) -> [String] { (hosts[n] ?? "").split { ", ".contains($0) }.map { $0.lowercased() } }
    private func bad(_ n: String) -> Bool { list(n).isEmpty || !list(n).allSatisfy { $0.range(of: #"^(\*\.)?[a-z0-9-]+(\.[a-z0-9-]+)+(:[0-9]+)?$"#, options: .regularExpression) != nil } }
    private var ready: Bool { picked.allSatisfy { !bad($0) } && (only == nil || !picked.isEmpty) }

    var body: some View {
        SheetFrame(title: only.map { "Move \($0.name) into the Vault" } ?? "Set Up the Vault", same: nil,
                   intro: (only == nil ? "Its own macOS user keeps your keys" : "Its own macOS user keeps the key") + ". macOS asks for your admin password once; Ocluso never sees it.", done: install.done) {
            if !install.steps.isEmpty {
                VaultSteps(steps: install.steps)
            } else if keys.isEmpty {
                SheetBox { SheetRow(label: "Keys", value: "None in your keychain can move. You can set it up now and add keys later.", mono: false, tone: Palette.faint) }
            } else {
                if only == nil { Text("Move now").font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.soft) }
                ScrollView { SheetBox { ForEach(keys, id: \.name) { row($0) } } }.frame(maxHeight: 340).fixedSize(horizontal: false, vertical: keys.count < 7)
                Text("Each key goes only to its hosts. Tools that need the key itself, such as terraform, stop getting it.")
                    .font(.ui(size: 13)).foregroundStyle(Palette.faint).fixedSize(horizontal: false, vertical: true)
            }
            if !VaultInstall.available, !VaultInstall.inPreview { Text("Only the signed Ocluso.app can set it up. In a terminal: ocluso broker install").font(.ui(size: 13)).foregroundStyle(Palette.amber) }
            if let e = install.error { InlineError(text: e) }
        } buttons: {
            if install.working { ProgressView().controlSize(.small) }
            Button(install.done.isEmpty ? "Cancel" : "Done") { dismiss() }.buttonStyle(PillButton()).keyboardShortcut(.cancelAction).disabled(install.working)
            if install.done.isEmpty {
                Button(install.working ? "Working\u{2026}" : install.error != nil ? "Try Again" : only != nil ? "Move" : picked.isEmpty ? "Set Up" : "Set Up and Move \(picked.count)") { Task { await go() } }
                    .buttonStyle(MintButton()).keyboardShortcut(.defaultAction).disabled(install.working || !ready || !(VaultInstall.available || VaultInstall.inPreview))
            }
        }
        .interactiveDismissDisabled(install.working)
        .onAppear(perform: fill)
    }

    private func row(_ t: Token) -> some View {
        let on = picked.contains(t.name)
        return VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 10) {
                Toggle(t.name, isOn: Binding(get: { on }, set: { if $0 { picked.insert(t.name) } else { picked.remove(t.name) } })).toggleStyle(.checkbox).labelsHidden().disabled(only != nil)
                Text(t.name).font(.mono(size: 13, weight: .semibold)).foregroundStyle(on ? Palette.ink : Palette.soft).lineLimit(1).truncationMode(.middle)
                Spacer(minLength: 8)
                if on {
                    SettingsChoice(options: [(false, "Any"), (true, "Only reading")], value: Binding(get: { reading.contains(t.name) }, set: { if $0 { reading.insert(t.name) } else { reading.remove(t.name) } }))
                    SettingsChoice(options: [(true, "Agents too"), (false, "Only you")], value: Binding(get: { agents[t.name] ?? false }, set: { agents[t.name] = $0 }))
                }
            }
            if on {
                TextField("Hosts it may go to, such as api.example.com", text: Binding(get: { hosts[t.name] ?? "" }, set: { hosts[t.name] = $0 }))
                    .textFieldStyle(.plain).font(.mono(size: 13)).padding(.horizontal, 10).frame(height: S(28))
                    .background(Palette.field, in: RoundedRectangle(cornerRadius: 7, style: .continuous))
                    .overlay { if bad(t.name) { RoundedRectangle(cornerRadius: 7, style: .continuous).strokeBorder(Palette.amberEdge) } }
                    .padding(.leading, 26).accessibilityLabel("Hosts for \(t.name)")
                if list(t.name).contains(where: { $0.hasPrefix("*.") }) { Text("Anyone who can host there could get the key.").font(.ui(size: 13)).foregroundStyle(Palette.amber).padding(.leading, 26) }
            }
        }
        .padding(.vertical, 9)
    }

    private func fill() {
        if !keep { install.clear() }
        picked = pickedNow
        for t in keys where hosts[t.name] == nil {
            hosts[t.name] = (SealSheet.usualHosts[t.provider ?? ""] ?? []).joined(separator: ", ")
            agents[t.name] = t.agent_denied != true
        }
        if let t = only { picked = [t.name] }
    }

    private func go() async {
        var out: [String: VaultPolicy] = [:]
        for t in keys where picked.contains(t.name) {
            let h = SealSheet.headers[t.provider ?? ""]
            out[t.name] = VaultPolicy(hosts: list(t.name), scheme: h == nil ? nil : "header", header: h, agent_allowed: agents[t.name] == true ? true : nil, methods: reading.contains(t.name) ? ["GET", "HEAD"] : nil)
        }
        await install.setUp(out, store: store)
    }
}

/// What happens, a line each.
struct VaultSteps: View {
    let steps: [VaultInstall.Step]
    var body: some View {
        VStack(alignment: .leading, spacing: 9) {
            ForEach(steps) { s in
                HStack(spacing: 10) {
                    Group {
                        switch s.mark {
                        case .waiting: Circle().strokeBorder(Palette.faint, lineWidth: 1.5).frame(width: 9, height: 9)
                        case .busy: ProgressView().controlSize(.mini)
                        case .done: Image(systemName: "checkmark").font(.ui(size: 11.5, weight: .bold)).foregroundStyle(Palette.green)
                        case .failed: Image(systemName: "xmark").font(.ui(size: 11.5, weight: .bold)).foregroundStyle(Palette.red)
                        }
                    }
                    .frame(width: 16, height: 16)
                    Text(s.text).font(.ui(size: 13)).foregroundStyle(s.mark == .waiting ? Palette.faint : Palette.ink)
                }
                .accessibilityElement(children: .ignore)
                .accessibilityLabel(s.text + ", " + (["waiting": "waiting", "busy": "in progress", "done": "done", "failed": "failed"]["\(s.mark)"] ?? ""))
            }
        }
        .padding(14).frame(maxWidth: .infinity, alignment: .leading)
        .background(Palette.box, in: Palette.card).overlay(Palette.card.strokeBorder(Palette.separator))
    }
}
