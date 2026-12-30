// Decodes real `ocluso list --json` and `ocluso log --json` output with
// the GUI's model types. Run: gui/check-contract.sh
import Foundation
let args = CommandLine.arguments
let data = FileHandle.standardInput.readDataToEndOfFile()
do {
    if args.count > 1 && args[1] == "log" {
        let resp = try Fmt.decoder().decode(LogResponse.self, from: data)
        for e in resp.entries.suffix(5) { print(e.event, e.actor, e.via ?? "-", (e.tokens ?? []).joined(separator: ","), e.result ?? "") }
        print("decoded \(resp.entries.count) audit entries")
        // Reading only what is new must give what reading everything gives, wherever the last look was.
        let all = resp.entries, whole = AuditEntry.joined(all)
        for i in stride(from: 0, to: all.count, by: max(1, all.count / 20)) {
            let since = all[i].time.addingTimeInterval(-LogDay.overlap)
            let new = all.filter { $0.time >= since.addingTimeInterval(-30) }
            guard AuditEntry.joined(LogDay.join(Array(all[...i]), new, at: since)) == whole else { print("LOG JOIN FAILED at \(i)"); exit(1) }
        }
    } else if args.count > 1 && args[1] == "agents" {
        // The filter in History: the four with the most commands, the chosen one, and none that is hidden.
        let who = ["claude-code": 5, "codex": 4, "grok": 4, "newagent": 3, "cursor": 2, "zed": 1]
        let rows = who.flatMap { a, n in (0..<n).map { ["time": "2026-12-21T10:0\($0):00Z", "event": "access", "actor": a, "tokens": ["K"]] as [String: Any] } } + [["time": "2026-12-21T11:00:00Z", "event": "access", "actor": "human", "tokens": ["K"]]]
        let log = try Fmt.decoder().decode(LogResponse.self, from: JSONSerialization.data(withJSONObject: ["entries": rows])).entries
        let (a, b) = MainActor.assumeIsolated { (HistoryPage.tools(log, chosen: "All"), HistoryPage.tools(log, chosen: "Zed")) }
        guard a.shown == ["Claude Code", "Codex", "Grok", "newagent"], a.more.map(\.0) == ["Cursor", "Zed"], b.shown.last == "Zed", b.more.map(\.0) == ["Cursor"] else { print("AGENTS FAILED: \(a) \(b)"); exit(1) }
        let t = try Fmt.decoder().decode(TraceResponse.self, from: data)
        guard let s = t.started_by, !s.isEmpty else { print("AGENTS FAILED: a trace without started_by"); exit(1) }
        print("agents: none is hidden, and a trace says what started it")
    } else if args.count > 1 && args[1] == "conversations" {
        // Uses logged without a session id join the one identified conversation of the same agent in that folder.
        func use(_ s: String?, _ folder: String, agent: String = "claude-code", event: String = "access", result: String? = nil) -> [String: Any] {
            ["time": "2026-12-21T10:00:00Z", "event": event, "actor": agent, "tokens": ["GH"], "cwd": folder, "session": s, "result": result].compactMapValues { $0 }
        }
        func rows(_ l: [[String: Any]]) throws -> [String: Int] {
            let r = try Fmt.decoder().decode(LogResponse.self, from: JSONSerialization.data(withJSONObject: ["entries": l]))
            let now = r.entries[0].time.addingTimeInterval(60)
            return Dictionary(uniqueKeysWithValues: Lanes.conversations(AuditEntry.joined(r.entries), span: .hour, now: now).map { ($0.id, $0.total) })
        }
        func check(_ got: [String: Int], _ want: [String: Int], _ what: String) { guard got == want else { print("CONVERSATIONS FAILED, \(what): \(got), want \(want)"); exit(1) } }
        try check(rows([use("one", "/w/a"), use(nil, "/w/a"), use(nil, "/w/a")]), ["s:one": 3], "one conversation there")
        try check(rows([use("one", "/w/b"), use(nil, "/w/a"), use("two", "/w/a", agent: "codex")]), ["s:one": 1, "claude-code||/w/a": 1, "s:two": 1], "none there")
        try check(rows([use("one", "/w/a"), use("two", "/w/a"), use(nil, "/w/a")]), ["s:one": 1, "s:two": 1, "claude-code||/w/a": 1], "more than one there")
        // An agent running a command that is for people only is neither refused nor stopped.
        let log = try Fmt.decoder().decode(LogResponse.self, from: JSONSerialization.data(withJSONObject: ["entries": [
            use("one", "/w/a", event: "denied", result: "alerts is not available to agents"), use("one", "/w/a", event: "denied", result: "guard: prints a key"),
            use("one", "/w/a", event: "denied", result: "rules: only with Touch ID"), use(nil, "/", event: "check", result: "invalid: 401"), use(nil, "/", event: "check", result: "invalid: 401")]]))
        let n = HomeTiles.refusals(AuditEntry.joined(log.entries))
        guard n == (1, 2) else { print("REFUSALS FAILED: \(n)"); exit(1) }
        print("conversations: uses without a session id join the right row")
    } else if args.count > 1 && args[1] == "who" {
        // Who may use it: columns by what the rules can tell apart, and "unknown" kept in the app's own tables.
        let cols = MainActor.assumeIsolated { [KeyWho.columns(["gh", "git"]), KeyWho.columns([]), KeyWho.columns(["aws"])].map { $0.map(\.1) } }
        guard cols == [["Read", "Push", "Admin", "Other commands"], ["Use"], ["Read", "Change", "Admin", "Other commands"]] else { print("WHO FAILED: \(cols)"); exit(1) }
        // Other commands shows what the rules do: Allow with no table, Touch ID each once a cell is set, and its own setting after that.
        var g = RulesFile()
        let shown = { MainActor.assumeIsolated { KeyWho.value(g, "G", "", "unknown") } }
        guard shown() == "allow" else { print("WHO FAILED: other with no table is \(shown())"); exit(1) }
        g.keys["G"] = RulesFile.KeyTable(all: ["write": "touch-id 1h"])
        let said = MainActor.assumeIsolated { KeyWho.sentence("G", file: g, packs: ["gh", "git"]) }
        guard shown() == "touch-id each", said.contains("Other commands: everyone with Touch ID every time.") else { print("WHO FAILED: other with a table is \(shown()); \(said)"); exit(1) }
        g.keys["G"] = RulesFile.KeyTable(all: ["write": "touch-id 1h", "unknown": "allow"])
        guard shown() == "allow" else { print("WHO FAILED: other set to allow is \(shown())"); exit(1) }
        var f = RulesFile()
        f.keys["K"] = RulesFile.KeyTable(all: ["unknown": "deny"], agents: ["unknown": "touch-id each"])
        try f.write()
        let back = RulesFile.read()
        try? FileManager.default.removeItem(atPath: RulesFile.path)
        guard back.keys["K"] == f.keys["K"], back.others == 0 else { print("WHO FAILED: \(String(describing: back.keys["K"])), \(back.others) by hand"); exit(1) }
        print("who: columns follow the packs, and unknown stays the app's to edit")
    } else if args.count > 1 && args[1] == "scope" {
        // The command under Where can it be used pastes as one word, and a folder with a comma is never sent to --only.
        let got = [KeyScopeChoice.shellWord("~/Projects/acme,~/Projects/web"), KeyScopeChoice.shellWord("~/Projects/Finance App"), KeyScopeChoice.shellWord("~/it's")]
        guard got == ["~/Projects/acme,~/Projects/web", "'~/Projects/Finance App'", "'~/it'\\''s'"] else { print("SCOPE FAILED: \(got)"); exit(1) }
        let a = KeyScopeChoice.args(scope: "some", dirs: ["/x/a,b", "/x/c"], elsewhere: "never")
        guard a == ["--only", "/x/c", "--elsewhere", "never"], KeyScopeChoice.args(scope: "some", dirs: ["/x/a,b"], elsewhere: "never").isEmpty else { print("SCOPE FAILED: \(a)"); exit(1) }
        print("scope: the command is quoted, and folders with a comma stay out")
    } else if args.count > 1 && args[1] == "sealed" {
        checkSealed()
    } else if args.count > 1 && args[1] == "breakin" {
        // Break-in step 4 says what the last 7 days of alerts held: each kind once, the worst first, nothing older.
        let r = try Fmt.decoder().decode(AlertsResponse.self, from: Data(#"""
        {"alerts":[
         {"id":"n1","kind":"new","at":"2026-12-20T10:00:00Z","last":"2026-12-20T10:00:00Z","count":1,"tokens":["A"],"from":"terragrunt"},
         {"id":"n2","kind":"new","at":"2026-12-20T11:00:00Z","last":"2026-12-20T11:00:00Z","count":1,"tokens":["B"],"from":"terragrunt"},
         {"id":"n3","kind":"new","at":"2026-12-21T10:00:00Z","last":"2026-12-21T10:00:00Z","count":1,"tokens":["A"],"from":"curl"},
         {"id":"h1","kind":"host","at":"2026-12-21T10:00:00Z","last":"2026-12-21T10:00:00Z","count":4,"tokens":["A"],"host":"example.net"},
         {"id":"r1","kind":"remote","at":"2026-12-21T10:00:00Z","last":"2026-12-21T10:00:00Z","count":2,"tokens":["A"],"who":"human","remote":"ssh"},
         {"id":"p1","kind":"protection","at":"2026-12-21T10:00:00Z","last":"2026-12-21T10:00:00Z","count":1,"file":"~/.zshrc"},
         {"id":"old","kind":"host","at":"2026-12-01T10:00:00Z","last":"2026-12-01T10:00:00Z","count":1,"tokens":["A"],"host":"old.example"}]}
        """#.utf8))
        let now = ISO8601DateFormatter().date(from: "2026-12-22T12:00:00Z")!
        let got = BreakInLookBack.parts(r.alerts, now: now)
        let want = ["1 attempt to get round Ocluso", "2 new programs", "1 new place", "2 uses over SSH"]
        guard got == want else { print("BREAK-IN FAILED: \(got)"); exit(1) }
        guard BreakInLookBack.parts([], now: now).isEmpty else { print("BREAK-IN FAILED: empty"); exit(1) }
        print("break-in step 4:", got.joined(separator: ", "))
    } else if args.count > 1 && args[1] == "alertkinds" {
        // Kinds remote (#157) and keychain (#152): their own words, not "used KEY for the first time".
        let d = Fmt.decoder()
        let r = try d.decode(AlertsResponse.self, from: Data(#"""
        {"alerts":[
         {"id":"r1","kind":"remote","at":"2026-12-22T10:00:00Z","last":"2026-12-22T10:05:00Z","count":3,"tokens":["GITHUB_TOKEN"],"who":"human","remote":"ssh","addr":"192.0.2.7","command":"gh pr list"},
         {"id":"r2","kind":"remote","at":"2026-12-22T10:00:00Z","last":"2026-12-22T10:00:00Z","count":1,"tokens":["DB_PROD"],"who":"human","remote":"tmux attached over ssh","refused":true,"why":"keys are refused in SSH sessions"},
         {"id":"k1","kind":"keychain","at":"2026-12-22T10:00:00Z","last":"2026-12-22T10:00:00Z","count":1,"who":"","from":"python3 in ~/shop","why":"security find-generic-password -w read an item of ocluso's outside ocluso","command":"security find-generic-password -s ocluso -a X -w"},
         {"id":"k2","kind":"keychain","at":"2026-12-22T10:00:00Z","last":"2026-12-22T10:00:00Z","count":1,"why":"The keychain watch may miss reads: eslogger dropped events"},
         {"id":"p1","kind":"protection","at":"2026-12-22T10:00:00Z","last":"2026-12-22T10:00:00Z","count":1,"file":"~/.zshrc","why":"~/.zshrc was changed outside ocluso, and that doesn't count: PATH no longer starts with ~/.config/ocluso/shims. If you made it, make it with ocluso, or accept it: ocluso changes"},
         {"id":"p2","kind":"protection","at":"2026-12-22T10:00:00Z","last":"2026-12-22T10:00:00Z","count":1,"file":"~/.claude/settings.json","why":"Claude Code's guard hook was removed"}]}
        """#.utf8))
        let a = Dictionary(uniqueKeysWithValues: r.alerts.map { ($0.id, $0) })
        func check(_ ok: Bool, _ what: String) { guard ok else { print("ALERT KINDS FAILED: \(what)"); exit(1) } }
        check(a["r1"]!.title == "GITHUB_TOKEN was used over SSH" && a["r1"]!.text == "Handed out in an SSH session from 192.0.2.7.", "remote: \(a["r1"]!.title) / \(a["r1"]!.text)")
        check(a["r2"]!.title == "DB_PROD was refused over SSH" && a["r2"]!.text.hasPrefix("Refused in tmux attached over ssh."), "refused: \(a["r2"]!.text)")
        check(a["k1"]!.isKeychainRead && a["k1"]!.isTamper && a["k1"]!.title == "\u{201C}python3 in ~/shop\u{201D} read your keychain without Ocluso", "keychain: \(a["k1"]!.title)")
        check(a["k2"]!.watchWarning && !a["k2"]!.isTamper && a["k2"]!.title == "The keychain watch may miss reads" && a["k2"]!.text == "Eslogger dropped events.", "warning: \(a["k2"]!.title) / \(a["k2"]!.text)")
        // A protection alert: a title that ends where a clause ends, and a body that goes on from it. It used
        // to be the reason's first 100 characters, then the same words again.
        let p1 = a["p1"]!
        let (said, short) = MainActor.assumeIsolated { (AlertWatch.lines(p1)[0].text, AlertWatch.lines(a["p2"]!)[0].text) }
        check(p1.title == "~/.zshrc was changed outside Ocluso, and that doesn\u{2019}t count", "protection title: \(p1.title)")
        check(said == "PATH no longer starts with ~/.config/ocluso/shims. If you made it, make it with Ocluso, or accept it: ocluso changes.", "protection body: \(said)")
        check(a["p2"]!.title == "Claude Code\u{2019}s guard hook was removed" && short == "Ocluso didn\u{2019}t make this change. Was it you?", "a short reason: \(a["p2"]!.title) / \(short)")
        // The product's name in a sentence, never in a command, a path or a file's name.
        check(Prose.named("ocluso can't trace it. See: ocluso changes, or run ocluso setup; ~/.config/ocluso/alerts.json and .ocluso.toml stay") == "Ocluso can't trace it. See: ocluso changes, or run ocluso setup; ~/.config/ocluso/alerts.json and .ocluso.toml stay", "names: \(Prose.named("ocluso can't trace it. See: ocluso changes, or run ocluso setup; ~/.config/ocluso/alerts.json and .ocluso.toml stay"))")
        // Clean up's count and its first box: the line that says where the rest of the number is.
        check(PlainPage.whereTheyAre(keys: 3, listed: 1, ssh: 2) == "1 is in the list below. The other 2 are SSH keys in ~/.ssh, under SSH keys." && PlainPage.whereTheyAre(keys: 2, listed: 2, ssh: 0) == nil, "clean up: \(PlainPage.whereTheyAre(keys: 3, listed: 1, ssh: 2) ?? "nil")")
        print("alert kinds: remote, keychain and protection have their own words")
    } else if args.count > 1 && args[1] == "home" {
        MainActor.assumeIsolated { checkHome() }
    } else if args.count > 1 && args[1] == "earlier" {
        MainActor.assumeIsolated { checkEarlier() }
    } else if args.count > 1 && args[1] == "plainfix" {
        checkPlain()
    } else if args.count > 1 && args[1] == "rules" {
        // Saving keeps every rule in the file: what the app doesn't know stays as written, and a switch stays off.
        // stdin: `ocluso rules --json` of the file the script wrote.
        func check(_ ok: Bool, _ what: String) { guard ok else { print("RULES FAILED: \(what)\n\(RulesFile.read().text())"); exit(1) } }
        let said = try JSONDecoder().decode(RulesSettings.Listing.self, from: data).rules
        for want in ["Codex may not use A for write actions.", "Commands with nobody at the Mac may not use A for read actions.", "Everyone, you included, may, with an alert, use C for read actions.",
                     "Everyone, you included, needs Touch ID (2h at a time) to use C for write actions.", "may not use B for unknown actions.", "any github key", "needs the company's approval to"] {
            check(said.contains { $0.says.contains(want) }, "nothing says: \(want) in \(said.map(\.says))")
        }
        let f = RulesFile.read()
        let text = f.text()
        for line in ["[key.\"A\"]", "[key.\"A\".agents]", "[key.\"A\".agents.codex]", "[key.\"A\".nobody]", "unknown = \"deny\"", "write = \"touch-id 2h\"", "who = \"codex\"", "who = \"zed\"", "decision = \"deny\" # why"] {
            check(text.components(separatedBy: "\n").filter { $0 == line }.count == 1, "not once in the file: \(line)")
        }
        check(f.keys["A"]?.off == [""] && f.keys["A"]?.agents == ["write": "deny"], "a table that only turns off: \(f.keys)")
        check(f.mine.map(\.who) == ["agents", "codex"] && f.mine[1].sentence == "Admin actions with D by Codex are refused." && f.clone == "deny" && f.keys["D"]?.all == ["admin": "touch-id each"], "what the app wrote is still its own: \(f.mine) \(f.clone)")
        let head = text.components(separatedBy: "\n").firstIndex(of: "[key.E]")!, n = head + 1
        try f.write()
        let again = RulesFile.read()
        check(again == f && again.text() == text, "saving twice changes it")
        check(again.isOn(line: n), "enabled = true # was false, reads as off")
        print("rules: saving keeps what the app doesn't know")
    } else if args.count > 1 && args[1] == "uses" {
        // Changing a project's key changes the choice that holds there. stdin: `ocluso use --json` in that folder.
        let c = try Fmt.decoder().decode(UsesResponse.self, from: data).folders[0].choices
        let v = "GITHUB_TOKEN"
        func say(_ a: [String]?) -> String { a?.joined(separator: " ") ?? "nothing" }
        let b = UseChange.back(for: v, choices: c)
        print([say(UseChange.pick("third", for: v, usual: "personal", choices: c)), say(UseChange.pick("personal", for: v, usual: "personal", choices: c)),
               say(b?.args) + (b?.in == nil ? "" : " above")].joined(separator: " | "))
    } else if args.count > 1 && args[1] == "holder" {
        // The key holder is in this copy or not by what is in the bundle.
        let app = URL(fileURLWithPath: args[2])
        guard KeyHolder.has(app) == (args[3] == "yes") else { print("HOLDER FAILED: \(args[2])"); exit(1) }
    } else if args.count > 1 && args[1] == "vault" {
        // The Vault's installer, without root: args[2] is a folder, args[3] a stand-in for ocluso that says how it was run.
        func check(_ ok: Bool, _ what: String) { guard ok else { print("VAULT FAILED: \(what)"); exit(1) } }
        final class Far: NSObject, NSXPCListenerDelegate, VaultInstaller {
            let folder: String, trust: Bool
            init(_ folder: String, trust: Bool) { (self.folder, self.trust) = (folder, trust) }
            func listener(_ l: NSXPCListener, shouldAcceptNewConnection c: NSXPCConnection) -> Bool {
                c.exportedInterface = NSXPCInterface(with: VaultInstaller.self); c.exportedObject = self; c.resume(); return true
            }
            func run(_ job: String, names: [String], cli: FileHandle, input: FileHandle?, output: FileHandle, reply: @escaping (Int32, String) -> Void) {
                let (code, why) = VaultRunner(folder: folder) { [trust] _ in trust }.run(job, names: names, cli: cli, input: input, output: output, person: getuid())
                reply(code, why)
            }
            func leave(reply: @escaping () -> Void) { reply() }
        }
        func ask(_ job: String, _ names: [String] = [], stdin: String? = nil, trust: Bool = true) async -> (lines: [String], error: String?) {
            let far = Far(args[2], trust: trust), l = NSXPCListener.anonymous()
            l.delegate = far; l.resume()
            let c = NSXPCConnection(listenerEndpoint: l.endpoint)
            c.remoteObjectInterface = NSXPCInterface(with: VaultInstaller.self); c.resume()
            var input: FileHandle?
            if let stdin { let p = Pipe(); p.fileHandleForWriting.write(Data(stdin.utf8)); try? p.fileHandleForWriting.close(); input = p.fileHandleForReading }
            var got: [String] = [], error: String?
            do { try await VaultInstall.Root(c).run(job, names: names, input: input, cli: args[3]) { got.append($0) } } catch let e { error = e.localizedDescription }
            c.invalidate(); l.invalidate(); withExtendedLifetime(far) {}
            return (got, error)
        }
        let me = getuid(), request = "{\"v\":1,\"owner_uid\":\(me),\"keys\":[{\"name\":\"GH\",\"value_hex\":\"6768\"}]}"
        var r = await ask("setup", stdin: request)
        check(r.error == nil && r.lines.first == "args: broker setup" && r.lines.contains("stdin: " + request) && r.lines.contains("path: /usr/bin:/bin:/usr/sbin:/sbin"), "setup: \(r)")
        check(r.lines.contains { $0.hasPrefix("exe: " + args[2]) }, "it runs its own copy: \(r.lines)")
        r = await ask("read", ["GH", "NPM_TOKEN"]); check(r.lines.first == "args: broker teardown --read GH NPM_TOKEN" && r.error == nil, "read: \(r)")
        r = await ask("read"); check(r.lines.first == "args: broker teardown --read" && r.error == nil, "read them all: \(r)")
        r = await ask("remove", ["GH"]); check(r.lines.first == "args: broker teardown --remove GH" && r.error == nil, "remove: \(r)")
        r = await ask("fail"); check(r.lines.isEmpty && r.error != nil, "another job ran: \(r)")
        for bad in [["--remove"], ["-x"], ["a b"], ["a;b"], [""]] as [[String]] {
            for job in ["read", "remove"] { r = await ask(job, bad); check(r.lines.isEmpty && r.error != nil, "\(job) \(bad) ran: \(r)") }
        }
        r = await ask("setup", ["GH"], stdin: request); check(r.lines.isEmpty && r.error != nil, "setup took names: \(r)")
        r = await ask("setup", stdin: request.replacingOccurrences(of: ":\(me),", with: ":\(me + 1),")); check(r.lines.isEmpty && r.error?.contains("another user") == true, "for another user: \(r)")
        r = await ask("setup", stdin: ""); check(r.lines.isEmpty && r.error != nil, "an empty request ran: \(r)")
        r = await ask("setup", stdin: request, trust: false); check(r.lines.isEmpty && r.error?.contains("isn\u{2019}t signed") == true, "an unsigned copy ran: \(r)")
        check((try? FileManager.default.contentsOfDirectory(atPath: args[2]).isEmpty) == true, "a copy stayed behind")
        // Signatures: Apple's own programs are signed, by another team; the stand-in isn't signed at all.
        for f in ["/usr/bin/true", args[3]] { check(!VaultWire.isSigned(f, as: VaultWire.cli, team: "ABCDE12345"), "\(f) passed for ocluso") }
        check(!VaultWire.isSigned("/usr/bin/true", as: "x\" or anchor apple or identifier \"x", team: "ABCDE12345\" or anchor apple"), "a team that isn't one was taken")
        check(VaultInstall.text(hex: "67c3a9") == "g\u{E9}" && VaultInstall.text(hex: "6") == nil && VaultInstall.text(hex: "zz") == nil, "hex")
        check(!VaultInstall.available, "a build from source offers it")
        await checkTakeDown(cli: args[3])
        print("vault: the installer runs three jobs, its own copy, for the person who asked")
    } else if args.count > 1 {
        let d = Fmt.decoder()
        switch args[1] {
        case "where": print("decoded where:", try d.decode(WhereResponse.self, from: data).tokens.count, "keys")
        case "integrations": print("decoded integrations:", try d.decode(IntegrationsResponse.self, from: data).tools.count, "tools")
        case "sources": print("decoded sources:", try d.decode(SourcesResponse.self, from: data).sources.count)
        case "logins": print("decoded logins:", try d.decode(LoginsResponse.self, from: data).logins.count)
        case "alerts": print("decoded alerts:", try d.decode(AlertsResponse.self, from: data).alerts.count)
        case "decoys": print("decoded decoy list:", try d.decode(DecoyList.self, from: data).planted, "planted")
        case "decoy-plan": print("decoded decoy plan:", try d.decode(DecoyPlan.self, from: data).steps.count, "steps")
        case "protect": print("decoded protect:", try d.decode(ProtectResponse.self, from: data).keys.count)
        case "plain":
            let r = try d.decode(PlainResponse.self, from: data)
            guard let w = r.watch, (try? NSRegularExpression(pattern: w.pattern)) != nil else { print("plain: nothing to watch"); exit(1) }
            print("decoded plain:", w.files.count, "files to watch")
        case "review":
            let r = try d.decode(MonthlyReview.Review.self, from: data)
            print("decoded review:", r.items.count, "items,", r.due == true ? "due" : "not due")
        case "ask-each":
            let r = try d.decode(AskEachList.self, from: data)
            guard r.agents_each != nil, r.agents_scratch != nil, r.scratch_folders?.isEmpty == false else { print("lock --list: no ask-each fields"); exit(1) }
            print("decoded lock --list:", r.scratch_folders?.count ?? 0, "scratch folders")
        case "hacked": print("decoded hacked:", try d.decode(HackedResponse.self, from: data).keys.count)
        case "doctor": print("decoded doctor:", try d.decode(DoctorResponse.self, from: data).checks.count, "checks")
        case "keep": print("decoded keep:", try d.decode(FoundResponse.self, from: data).files.count, "files")
        case "start": print("decoded start:", try d.decode(StartPlan.self, from: data).keys.count, "keys")
        case "log-to": print("decoded log --to:", try d.decode(LogToResponse.self, from: data).on)
        case "policy": print("decoded policy:", try d.decode(PolicyResponse.self, from: data).status)
        case "detect": _ = try d.decode(DetectResponse.self, from: data); print("decoded detect")
        case "programs": checkPrograms(data, want: args.count > 2 ? Int(args[2]) : nil)
        case "updates": checkUpdates(data)
        case "asks": print("decoded asks:", try d.decode(AsksResponse.self, from: data).asks.count)
        case "lockdown": print("decoded lockdown:", try d.decode(LockdownReport.self, from: data).agents.map { "\($0.agent)=\($0.state)" }.joined(separator: " "))
        case "lockdown-plan": print("decoded lockdown plan:", try d.decode(LockdownPlan.self, from: data).changes.count, "changes")
        case "providers":
            let r = try d.decode(ProvidersResponse.self, from: data)
            guard r.providers.contains(where: { $0.check != nil }) else { print("providers: no capabilities"); exit(1) }
            print("decoded providers:", r.providers.count)
        case "view": let r = try d.decode(FileShown.self, from: data); print("decoded view:", r.lines.count, "lines,", r.changes?.count ?? 0, "changes")
        case "impact": let r = try d.decode(ImpactResponse.self, from: data); print("decoded impact:", r.name, r.places.count, "places,", r.steps.count, "steps")
        default: print("unknown report \(args[1])"); exit(2)
        }
    } else {
        let resp = try Fmt.decoder().decode(ListResponse.self, from: data)
        for t in resp.tokens { print(t.name, t.provider ?? "-", Fmt.date(t.expires_at), t.health.status) }
        print("decoded \(resp.tokens.count) tokens; attention=\(resp.tokens.filter(\.needsAttention).count)")
    }
} catch {
    print("DECODE FAILED: \(error)"); exit(1)
}
