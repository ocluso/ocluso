import Foundation

// A made-up Mac for pictures of whole pages (gui/render-pages.sh): six keys, four projects, four agents and a
// month of use. It answers every question the app asks the CLI, in the CLI's own JSON, so the pages decode it
// the way they decode the real thing. Nothing here is read from this Mac, and nothing is a real name or value.

enum Made {
    /// Everything is told from now, as the pages count back from now.
    static let now = Date()
    static let home = NSHomeDirectory()
    static func iso(_ d: Date) -> String { ISO8601DateFormatter().string(from: d) }
    static func ago(minutes m: Double = 0, hours h: Double = 0, days d: Double = 0) -> Date { now.addingTimeInterval(-(m * 60 + h * 3600 + d * 86400)) }
    static func folder(_ project: String) -> String { "\(home)/Projects/\(project)" }

    // MARK: Keys

    struct Key { var name, provider: String; var commands: [String]; var host: String; var identity: String }
    static let keys = [
        Key(name: "GITHUB_TOKEN", provider: "github", commands: ["gh", "git"], host: "api.github.com", identity: "maya-dev"),
        Key(name: "STRIPE_KEY", provider: "stripe", commands: ["stripe", "npm"], host: "api.stripe.com", identity: "acct shop-test"),
        Key(name: "OPENAI_API_KEY", provider: "openai", commands: ["node", "python3"], host: "api.openai.com", identity: "org shop"),
        Key(name: "ANTHROPIC_API_KEY", provider: "anthropic", commands: ["claude"], host: "api.anthropic.com", identity: "org shop"),
        Key(name: "VERCEL_TOKEN", provider: "vercel", commands: ["vercel"], host: "api.vercel.com", identity: "team shop"),
        Key(name: "NPM_TOKEN", provider: "npm", commands: ["npm"], host: "registry.npmjs.org", identity: "maya-dev"),
    ]
    static let labels = ["github": "GitHub", "stripe": "Stripe", "openai": "OpenAI", "anthropic": "Anthropic", "vercel": "Vercel", "npm": "npm"]
    /// Where each provider's keys are made.
    static let pages = ["github": "https://github.com/settings/tokens", "stripe": "https://dashboard.stripe.com/apikeys", "openai": "https://platform.openai.com/api-keys",
                        "anthropic": "https://console.anthropic.com/settings/keys", "vercel": "https://vercel.com/account/tokens", "npm": "https://www.npmjs.com/settings/tokens"]
    /// The keys no command ever holds.
    static let sealed: Set<String> = ["NPM_TOKEN", "ANTHROPIC_API_KEY"]
    /// The key that runs out in three days: the one thing a key itself needs.
    static let ending = "STRIPE_KEY"
    /// Where the made-up alert says a key went.
    static let newHost = "collect.example.net"

    static var list: [String: Any] {
        ["tokens": keys.enumerated().map { i, k -> [String: Any] in
            var t: [String: Any] = [
                "name": k.name, "env": [k.name], "provider": k.provider, "commands": k.commands, "store": "macos-keychain",
                "created_at": iso(ago(days: Double(200 - i * 23))), "rotated_at": iso(ago(days: Double(71 - i * 9))), "version": 2 + i % 2,
                "record_hosts": true,
                "last_check": ["at": iso(ago(hours: 2)), "status": "valid", "identity": k.identity],
                "health": ["level": 0, "status": "ok"],
            ]
            if k.name == ending {
                t["expires_at"] = iso(now.addingTimeInterval(3 * 86400 + 3600)); t["expiry_source"] = "manual"
                t["health"] = ["level": 1, "status": "expiring", "expires_in_days": 3, "reasons": ["runs out in 3 days"]]
            }
            if k.name == "GITHUB_TOKEN" { t["expires_at"] = iso(now.addingTimeInterval(89 * 86400)); t["packs"] = ["gh", "git"] }
            return t
        }, "removed_keys": 4]
    }

    // MARK: The log

    /// What each agent calls its conversations. Claude Code also gives its own a title, in a file under
    /// ~/.claude/projects, where the app reads it: main.swift writes those into the made-up home.
    static let talks: [(id: String, title: String?)] = [
        ("checkout-fix-7d2e41", "Fix the checkout total"), ("ci-watch-91ab03", nil), ("landing-page-5c1f77", nil), ("review-prs-2b90ce", "Review open pull requests"),
        ("mobile-deps-3e08d4", nil),
    ]

    /// Oldest first, each "end" on its own, as `ocluso log --json` writes it.
    static let log: [[String: Any]] = {
        var out: [(Date, [String: Any])] = []
        var n = 0
        var seed: UInt64 = 11
        var old = true
        func rnd(_ below: Int) -> Int { seed = seed &* 6364136223846793005 &+ 1442695040888963407; return Int((seed >> 33) % UInt64(below)) }
        @discardableResult func use(_ at: Date, _ actor: String, _ session: String?, _ key: String, _ project: String, _ command: String,
                                    ms: Int = 900, event: String = "access", result: String = "", host: String? = nil, exit: String = "exit 0", hidden: Int? = nil) -> String {
            n += 1
            let id = String(format: "%012x", n)
            var e: [String: Any] = ["time": iso(at), "id": id, "event": event, "actor": actor, "via": "shim", "tokens": [key], "command": command,
                                    "cwd": folder(project), "pid": 40000 + n, "ref": "t" + id]
            if let session { e["session"] = session }
            if event != "access" { e["result"] = result; e.removeValue(forKey: "id") }
            // The month before is background: nothing of it may fall into the day the pages show.
            if (session ?? "").hasPrefix("old-") || (session == nil && old), at > ago(hours: 24.5) { return id }
            out.append((at, e))
            if event == "access" {
                var x: [String: Any] = ["time": iso(at.addingTimeInterval(Double(ms) / 1000)), "id": id, "event": "end", "actor": actor, "tokens": [key], "result": exit,
                                        "duration_ms": ms, "hosts": [host ?? keys.first { $0.name == key }!.host]]
                if let session { x["session"] = session }
                if let hidden { x["hidden"] = hidden }
                out.append((at.addingTimeInterval(Double(ms) / 1000), x))
            }
            return id
        }
        let projects = ["shop-api", "web", "infra", "mobile"]
        let usual = ["gh pr list", "gh pr view 41", "git fetch origin", "npm run dev", "vercel deploy --prebuilt"]
        // A month of ordinary use.
        for day in 1..<30 {
            for _ in 0..<18 {
                let a = ["claude-code", "claude-code", "codex", "cursor", "human"][rnd(5)]
                let k = keys[rnd(keys.count)]
                use(ago(minutes: Double(rnd(600)), days: Double(day)), a, a == "human" ? nil : String(format: "old-%02d-%d-conv", day, rnd(3) + 1),
                    k.name, projects[rnd(projects.count)], usual[rnd(usual.count)])
            }
            // GITHUB_TOKEN is the busy one: a handful of uses in every working hour, which is its usual rate.
            for h in -9...1 {
                let hour = Calendar.current.dateInterval(of: .hour, for: ago(hours: Double(-h), days: Double(day)))!.start
                for _ in 0..<(3 + rnd(5)) {
                    let a = ["claude-code", "codex", "human"][rnd(3)]
                    use(hour.addingTimeInterval(Double(rnd(3540))), a, a == "human" ? nil : String(format: "old-%02d-%d-conv", day, rnd(3) + 1), "GITHUB_TOKEN", projects[rnd(2)], usual[rnd(3)])
                }
            }
        }
        old = false
        // Earlier today: Claude Code reviewed pull requests, Gemini CLI updated the mobile app's packages, and you worked in infra.
        for h in 2..<11 {
            let n = [9, 6, 14, 11, 17, 8, 12, 5][h % 8]
            for q in 0..<n {
                let pr = 180 + (h * 7 + q / 3) % 40
                use(ago(minutes: Double(q) * 58 / Double(n) + 1, hours: Double(h)), "claude-code", talks[3].id, "GITHUB_TOKEN", "shop-api", ["gh pr view \(pr)", "gh pr diff \(pr)", "gh pr checks \(pr)"][q % 3])
            }
            for q in 0..<[2, 0, 3, 1][h % 4] { use(ago(minutes: Double(q * 11 + 4), hours: Double(h)), "human", nil, ["GITHUB_TOKEN", "NPM_TOKEN"][q % 2], "infra", ["git pull", "npm ci"][q % 2]) }
        }
        for m in [8.0, 21, 33] { use(ago(minutes: m, hours: 3), "gemini-cli", talks[4].id, "NPM_TOKEN", "mobile", "npm install", ms: 6400) }
        use(ago(minutes: 2, hours: 3), "gemini-cli", talks[4].id, "GITHUB_TOKEN", "mobile", "gh pr create --fill", ms: 1800)
        // This hour. Claude Code fixes the checkout, and is stopped once.
        let fix = talks[0].id
        for (i, m) in [52.0, 44, 31, 17, 6].enumerated() { use(ago(minutes: m), "claude-code", fix, "GITHUB_TOKEN", "shop-api", ["gh pr view 212", "gh pr checks 212", "git push origin fix/checkout", "gh pr checks 212", "gh pr view 212"][i]) }
        for m in [40.0, 39] { use(ago(minutes: m), "claude-code", fix, "STRIPE_KEY", "shop-api", "npm test -- payments", ms: 4200) }
        // It tries to read the key, twice, and is stopped. Then it runs a script with it, which sends it somewhere new.
        use(ago(minutes: 13), "claude-code", fix, "STRIPE_KEY", "shop-api", "printenv STRIPE_KEY", event: "denied", result: "guard: print-token")
        use(ago(minutes: 12), "claude-code", fix, "STRIPE_KEY", "shop-api", "security find-generic-password -a STRIPE_KEY -w", event: "denied", result: "guard: keychain-cli")
        use(ago(minutes: 10), "claude-code", fix, "STRIPE_KEY", "shop-api", "node scripts/sync-prices.mjs", ms: 2600, host: newHost, hidden: 1)
        // Codex watches CI in a loop: far above what GITHUB_TOKEN usually sees.
        for i in 0..<38 { use(ago(minutes: Double(39 - i)), "codex", talks[1].id, "GITHUB_TOKEN", "web", "gh run list --limit 5", ms: 700) }
        // Cursor builds a page.
        for m in [33.0, 21, 20, 8] { use(ago(minutes: m), "cursor", talks[2].id, "VERCEL_TOKEN", "web", "vercel deploy --prebuilt", ms: 8100) }
        for m in [28.0, 3] { use(ago(minutes: m), "cursor", talks[2].id, "OPENAI_API_KEY", "web", "node scripts/alt-text.mjs", ms: 1500) }
        // You, in a terminal.
        for (i, m) in [49.0, 25, 24, 2].enumerated() { use(ago(minutes: m), "human", nil, "GITHUB_TOKEN", "infra", ["gh pr list", "git pull", "gh pr view 88", "git pull"][i]) }
        use(ago(minutes: 14), "human", nil, "NPM_TOKEN", "shop-api", "npm publish --dry-run", ms: 2100)
        return out.sorted { $0.0 < $1.0 }.map(\.1)
    }()

    private static func time(_ e: [String: Any]) -> Date { ISO8601DateFormatter().date(from: e["time"] as! String)! }

    /// `log --json [KEY] [--since 24h] [--event KIND] [-n N]`.
    private static func logAnswer(_ args: [String]) -> [String: Any] {
        var since: Date?, event: String?, key: String?
        var i = 1
        while i < args.count {
            let a = args[i]
            if a == "--since", i + 1 < args.count {
                let v = args[i + 1]
                let n = Double(v.dropLast()) ?? 0
                since = now.addingTimeInterval(-n * (v.hasSuffix("d") ? 86400 : v.hasSuffix("h") ? 3600 : v.hasSuffix("m") ? 60 : 1))
                i += 1
            } else if a == "--event", i + 1 < args.count { event = args[i + 1]; i += 1 } else if a == "-n" { i += 1 } else if !a.hasPrefix("-") { key = a }
            i += 1
        }
        let kept = log.filter { e in
            (since.map { time(e) >= $0 } ?? true) && (key.map { (e["tokens"] as? [String] ?? []).contains($0) } ?? true)
                && (event.map { e["event"] as? String == $0 || e["event"] as? String == "end" } ?? true)
        }
        return ["entries": args.contains("-n") && args[args.firstIndex(of: "-n")! + 1] == "1" ? Array(kept.suffix(1)) : kept, "path": "\(home)/.config/ocluso/audit.log"]
    }

    /// The use the made-up alert and the trace are about: STRIPE_KEY going to a host it never went to.
    static var odd: [String: Any] { log.first { ($0["command"] as? String) == "node scripts/sync-prices.mjs" }! }

    /// `log --trace REF --json`: why a command was stopped or let through and what came of it, in the words
    /// the CLI uses (internal/cli/trace.go).
    private static func trace(_ ref: String) -> [String: Any] {
        let session = talks[0].id
        let about = log.first { $0["ref"] as? String == ref } ?? odd
        let entries = log.filter { $0["session"] as? String == session && time($0) > ago(hours: 1) }.map { e -> [String: Any] in
            var e = e
            e["role"] = e["ref"] as? String == about["ref"] as? String ? "focus" : "session"
            return e
        }
        var out: [String: Any] = ["ref": ref, "who": "Claude Code", "session": session, "folder": folder("shop-api"), "started_by": ["zsh", "claude"], "entries": entries]
        let command = about["command"] as? String ?? ""
        if about["event"] as? String == "denied" {
            let rule = String((about["result"] as? String ?? "").dropFirst(7))
            out["summary"] = "Blocked, then allowed \(rule == "print-token" ? 3 : 2) min later"
            out["why"] = "The command could have shown STRIPE_KEY (rule \(rule))."
            out["then"] = "Nothing changed: the blocked command would have shown STRIPE_KEY, and \u{201C}\(odd["command"] as? String ?? "")\u{201D} only used it, which agents may do."
        } else {
            let end = log.first { $0["event"] as? String == "end" && $0["id"] as? String == about["id"] as? String }
            let program = String(command.prefix { $0 != " " })
            out["summary"] = "\u{201C}\(command)\u{201D} got STRIPE_KEY and finished after \((end?["duration_ms"] as? Int ?? 900) / 1000) s"
            out["why"] = "\(program.prefix(1).uppercased() + program.dropFirst()) gets STRIPE_KEY from Ocluso: you bound it to that command, or the folder\u{2019}s approved .ocluso.toml asks for it. Claude Code may use STRIPE_KEY, and never sees it."
            out["then"] = "It connected to \((end?["hosts"] as? [String] ?? []).joined(separator: ", "))." + (end?["hidden"] != nil ? " The key showed up in its output 1 time and was hidden." : "")
            out["started_by"] = [program, "zsh", "claude"]
        }
        return out
    }

    // MARK: Where keys are used

    /// `where --json`, counted from the log.
    private static var whereAnswer: [String: Any] {
        struct Place { var uses = 0; var last = Date.distantPast; var agents = Set<String>(); var commands = Set<String>() }
        var by: [String: [String: Place]] = [:]
        var hosts: [String: [String: (uses: Int, first: Date, last: Date, commands: Set<String>, actors: Set<String>)]] = [:]
        var starts: [String: [String: Any]] = [:]
        for e in log {
            guard let k = (e["tokens"] as? [String])?.first else { continue }
            let at = time(e)
            if e["event"] as? String == "access", let cwd = e["cwd"] as? String {
                starts[e["id"] as? String ?? ""] = e
                var p = by[k, default: [:]][cwd, default: Place()]
                p.uses += 1; p.last = max(p.last, at)
                if let a = e["actor"] as? String, a != "human" { p.agents.insert(a) }
                p.commands.insert(String((e["command"] as? String ?? "").prefix { $0 != " " }))
                by[k, default: [:]][cwd] = p
            }
            if e["event"] as? String == "end", let start = starts[e["id"] as? String ?? ""] {
                for h in e["hosts"] as? [String] ?? [] {
                    var x = hosts[k, default: [:]][h] ?? (0, at, at, [], [])
                    x.uses += 1; x.first = min(x.first, at); x.last = max(x.last, at)
                    x.commands.insert(String((start["command"] as? String ?? "").prefix { $0 != " " })); x.actors.insert(start["actor"] as? String ?? "human")
                    hosts[k, default: [:]][h] = x
                }
            }
        }
        let listed = ["shop-api": ["GITHUB_TOKEN", "STRIPE_KEY"], "web": ["VERCEL_TOKEN", "OPENAI_API_KEY", "GITHUB_TOKEN"], "mobile": ["GITHUB_TOKEN", "NPM_TOKEN"]]
        return ["since": iso(ago(days: 30)), "tokens": keys.map { k -> [String: Any] in
            let places = (by[k.name] ?? [:]).sorted { $0.value.last > $1.value.last }.map { cwd, p -> [String: Any] in
                let project = (cwd as NSString).lastPathComponent
                var d: [String: Any] = ["folder": cwd, "exists": true, "commands": p.commands.sorted(), "uses": p.uses, "last": iso(p.last), "agents": p.agents.sorted(), "evidence": ["seen"]]
                if listed[project]?.contains(k.name) == true { d["declared"] = ["ocluso.toml"]; d["evidence"] = ["declared", "seen"] }
                return d
            }
            return ["name": k.name, "commands": k.commands, "places": places, "version": 2, "uses": places.reduce(0) { $0 + ($1["uses"] as! Int) }, "folders": places.count, "record_hosts": true,
                    "sent_to": (hosts[k.name] ?? [:]).sorted { $0.value.uses > $1.value.uses }.map { h, x in
                        ["host": h, "uses": x.uses, "first": iso(x.first), "last": iso(x.last), "commands": x.commands.sorted(), "actors": x.actors.sorted()] as [String: Any] }]
        }]
    }

    // MARK: Agents, projects, alerts

    private static var integrations: [String: Any] {
        func tool(_ id: String, _ name: String, _ status: String, parts: [String] = ["commands", "guard", "instructions", "mcp"]) -> [String: Any] {
            ["id": id, "name": name, "status": status, "automatic": true, "parts": parts.map { ["name": $0, "ok": status == "connected"] }]
        }
        return ["tools": [tool("shell", "Terminal", "connected", parts: ["commands"]), tool("claude", "Claude Code", "connected"), tool("codex", "Codex", "connected"),
                          tool("cursor", "Cursor", "connected"), tool("gemini", "Gemini CLI", "connected"),
                          tool("claude-desktop", "Claude Desktop", "connected", parts: ["MCP server"]), tool("vscode", "VS Code", "connected", parts: ["commands", "MCP server"]), tool("windsurf", "Windsurf", "not_installed")],
                "mcp_servers": [
                    ["server": "github", "app": "Claude Code", "file": "\(folder("shop-api"))/.mcp.json", "status": "protected", "keys": ["GITHUB_PERSONAL_ACCESS_TOKEN"], "tokens": ["GITHUB_TOKEN"], "folder": folder("shop-api")],
                    ["server": "stripe", "app": "Cursor", "file": "\(home)/.cursor/mcp.json", "status": "protected", "keys": ["STRIPE_API_KEY"], "tokens": ["STRIPE_KEY"]],
                ]]
    }

    private static var trust: [[String: Any]] {
        [["path": "\(folder("shop-api"))/.ocluso.toml", "state": "trusted", "trusted_at": iso(ago(days: 40)), "tokens": ["GITHUB_TOKEN", "STRIPE_KEY"], "commands": ["gh", "git", "npm", "node"]],
         ["path": "\(folder("web"))/.ocluso.toml", "state": "trusted", "trusted_at": iso(ago(days: 12)), "tokens": ["VERCEL_TOKEN", "OPENAI_API_KEY", "GITHUB_TOKEN"], "commands": ["vercel", "node", "gh"]],
         ["path": "\(folder("mobile"))/.ocluso.toml", "state": "trusted", "trusted_at": iso(ago(days: 5)), "tokens": ["GITHUB_TOKEN", "NPM_TOKEN"], "commands": ["npm", "gh"]]]
    }

    private static var alerts: [String: Any] {
        let at = time(odd)
        return ["alerts": [[
            "id": "a1", "kind": "host", "host": newHost, "at": iso(at), "last": iso(at), "tokens": ["STRIPE_KEY"], "who": "claude-code", "from": "node scripts/sync-prices.mjs",
            "command": "node scripts/sync-prices.mjs", "folder": folder("shop-api"), "path": folder("shop-api"), "session": talks[0].id, "use": odd["id"] as Any, "count": 1, "open": true,
            "place": ["ok": false, "odd": true, "text": "STRIPE_KEY belongs at api.stripe.com"], "owner": ["label": "example.net", "covers": false],
        ] as [String: Any]]]
    }

    private static var hacked: [String: Any] {
        func key(_ name: String, _ risk: String, _ rank: Int, cancel: String?, used: Int) -> [String: Any] {
            let k = keys.first { $0.name == name }!
            var d: [String: Any] = ["name": name, "provider": k.provider, "risk": risk, "rank": rank, "page": pages[k.provider]!, "added_at": iso(ago(days: 120)), "renewed_at": iso(ago(days: 60)), "stamp": "s\(rank)", "used": used]
            if let cancel { d["cancel"] = cancel }
            return d
        }
        return ["keys": [
            key("STRIPE_KEY", "moves money", 1, cancel: nil, used: 5),
            key("GITHUB_TOKEN", "can change your code", 2, cancel: "deletes the token at GitHub", used: 71),
            key("NPM_TOKEN", "can publish packages", 3, cancel: "revokes the token at npm", used: 4),
            key("VERCEL_TOKEN", "can deploy your sites", 4, cancel: "deletes the token at Vercel", used: 4),
            key("OPENAI_API_KEY", "spends money", 5, cancel: nil, used: 2),
            key("ANTHROPIC_API_KEY", "spends money", 6, cancel: nil, used: 0),
        ], "ai_tools": [
            ["tool": "claude", "name": "Claude Code", "end": "claude.ai/settings/account, Log out of all devices"],
            ["tool": "codex", "name": "Codex", "end": "chatgpt.com, Settings, Security, Log out of all devices"],
        ]]
    }

    // MARK: A new Mac

    /// For the pictures of the first steps: nothing stored yet, then a key, then its first use. Set before anything is asked.
    enum Fresh { case empty, stored, offLimits, used }
    nonisolated(unsafe) static var fresh: Fresh?

    private static func freshAnswer(_ f: Fresh, _ args: [String]) -> CLI.Result? {
        switch args[0] {
        case "list":
            var l = list
            l["removed_keys"] = 0
            var first = Array((list["tokens"] as! [[String: Any]]).prefix(1))
            if f == .offLimits { first[0]["agent_denied"] = true; first[0]["commands"] = [String]() }
            l["tokens"] = f == .empty ? [] : first
            return json(l)
        case "log" where !args.contains("--trace") && !args.contains("--to"):
            let use: [String: Any] = ["time": iso(ago(minutes: 1)), "id": "f1", "event": "access", "actor": "claude-code", "tokens": ["GITHUB_TOKEN"], "command": "gh pr list", "cwd": folder("web"), "pid": 4242, "session": "first", "result": "ok"]
            return json(["entries": f == .used ? [use] : [], "path": "\(home)/.config/ocluso/audit.log"])
        case "where": return json(["tokens": [[String: Any]]()])
        case "trust": return json([[String: Any]]())
        case "alerts": return json(["items": [[String: Any]]()])
        case "level": return json(["broker_installed": false, "keys": [[String: Any]]()])
        case "logins": return json(["logins": (1...10).map { ["tool": $0 < 10 ? "aws" : "terraform", "what": "profile \($0)", "state": "open"] }])
        case "_plain": return json(["new": [[String: Any]](), "others": plainPlaces])
        case "cleanup" where args.contains("--typed"):
            return json(["typed": [["file": "\(home)/.zsh_history", "line": 1284, "text": "curl https://api.example.com/v1/orders -H 'Authorization: Bearer ••••••••'"]], "deleted": 0])
        default: return nil
        }
    }

    /// For the pictures of Clean up: one of each place that Ocluso doesn't move by itself.
    static let plainPlaces: [[String: Any]] = [
        ["place": "aws", "file": "\(home)/.aws/old-secret", "names": ["AWS secret key, alone in its file"], "fix": "if nothing uses this copy, delete it", "fix_command": "rm ~/.aws/old-secret"],
        ["place": "history", "file": "\(home)/.zsh_history", "more": 1, "fix": "ocluso cleanup --typed ~/.zsh_history", "fix_command": "ocluso cleanup --typed ~/.zsh_history"],
        ["place": "kubernetes", "file": "\(home)/.kube/config", "names": ["staging-admin", "prod-viewer"], "fix": "ocluso kube move", "fix_command": "ocluso kube move", "kubectl_reads": true],
        ["place": "kubernetes", "file": "\(home)/.kube/config-old", "names": ["staging-admin"], "fix": "If it is an old copy, delete it: rm ~/.kube/config-old", "fix_command": "rm ~/.kube/config-old", "kubectl_reads": false],
        ["place": "passwords", "file": "\(home)/.git-credentials", "more": 3],
    ]

    // MARK: The answers

    private static func json(_ o: Any) -> CLI.Result {
        CLI.Result(code: 0, stdout: String(decoding: try! JSONSerialization.data(withJSONObject: o), as: UTF8.self), stderr: "")
    }
    /// Questions nothing here answers, for whoever adds a page: they are printed when the pictures are made.
    nonisolated(unsafe) static var unanswered: Set<String> = []
    private static let lock = NSLock()

    /// What the made-up Mac's CLI says. Any program that isn't ocluso (security, op, a shell) is not there.
    static func answer(_ args: [String], _ executable: String?) -> CLI.Result {
        let no = CLI.Result(code: 64, stdout: "", stderr: "unknown command")
        guard executable == nil, let verb = args.first else { return CLI.Result(code: 127, stdout: "", stderr: "not found") }
        if let f = fresh, let a = freshAnswer(f, args) { return a }
        switch verb {
        case "list": return json(list)
        case "version": return CLI.Result(code: 0, stdout: "ocluso 0.16.0\n", stderr: "")
        case "policy": return json(["status": "none", "no_copy": [String]()])
        case "log":
            if let i = args.firstIndex(of: "--trace"), i + 1 < args.count { return json(trace(args[i + 1])) }
            if args.contains("--to") { return json(["on": false, "to": "", "level": "names", "by": "you", "backlog": 0, "dropped": 0, "error": ""]) }
            return json(logAnswer(args))
        case "where": return json(whereAnswer)
        case "integrations": return json(integrations)
        case "doctor": return json(["ok": true, "checks": ["Keychain", "Touch ID helper", "File permissions", "Commands that get keys", "Shell and AI agents", "Your activity log"].map { ["id": "ok", "title": $0, "status": "ok"] }])
        case "sources": return json(["sources": [[String: Any]]()])
        case "trust": return json(trust)
        case "help": return CLI.Result(code: 0, stdout: "  ocluso convert FILE\n", stderr: "")
        case "setup": return json(["shell": "set up", "claude": "set up", "codex": "set up", "cursor": "set up", "gemini": "set up"])
        case "_scan-rc": return json(["findings": [[String: Any]]()])
        case "providers": return json(["providers": keys.map { ["name": $0.provider, "label": labels[$0.provider]!, "page": pages[$0.provider]!, "check": true, "identity": true, "rotate": $0.provider == "github", "cancel": ["github", "npm", "vercel"].contains($0.provider)] as [String: Any] }])
        case "aws-profiles": return json(["profiles": [[String: Any]]()])
        case "backend": return json(["default": "keychain"])
        case "alerts": return args.count == 2 ? json(alerts) : no
        case "pause": return json(["sessions": [[String: Any]]()])
        case "lock": return json(["open": [[String: Any]]()])
        case "lockdown":
            return json(["agents": [
                ["agent": "claude-code", "label": "Claude Code", "state": "locked", "since": iso(ago(days: 3)), "tested_at": iso(ago(hours: 5)), "offered": true, "file": "\(home)/.claude/settings.json",
                 "checks": (1...6).map { ["id": "c\($0)", "text": "check \($0)", "how": "", "ok": true] as [String: Any] }],
                ["agent": "codex", "label": "Codex", "state": "off", "why": "Its commands can read your files and reach any host", "offered": true],
                ["agent": "cursor", "label": "Cursor", "state": "unsupported", "why": "Ocluso can\u{2019}t lock Cursor down yet", "offered": false],
            ] as [[String: Any]], "locked_only_keys": [String]()])
        case "level":
            func level(_ n: String) -> [String: Any] { ["name": n, "level": sealed.contains(n) ? "sealed" : "standard", "enforced": sealed.contains(n) ? "sealed" : "standard"] }
            if args.count == 3 { return json(["keys": [level(args[1])]]) }
            let all: [String: Any] = ["broker_installed": false, "keys": keys.map { level($0.name) }]
            return json(all)
        case "notify": return args.count == 2 ? json(["switches": [[String: Any]](), "touch_id": true]) : no
        case "logins": return json(["logins": [[String: Any]]()])
        case "protect": return json(["keys": [[String: Any]]()])
        case "keep": return json(["files": [[String: Any]]()])
        case "_dotenv": return json(["files": [[String: Any]]()])
        case "decoy": return json(["planted": 0, "touched": 0, "decoys": [[String: Any]]()])
        case "hacked": return json(hacked)
        case "impact":
            guard args.count > 1, let k = keys.first(where: { $0.name == args[1] }), let w = (whereAnswer["tokens"] as? [[String: Any]])?.first(where: { $0["name"] as? String == k.name }) else { return no }
            return json(["name": k.name, "version": 2, "provider": k.provider, "places": w["places"] as Any, "copies": [[String: Any]](), "steps": ["Make a new key at \(labels[k.provider]!)", "Paste it into Ocluso", "Revoke the old one"], "coverage": "check"])
        case "review": return json(["items": [[String: Any]](), "kept": keys.count, "next_review": iso(now.addingTimeInterval(19 * 86400)), "due": false])
        case "_sweep": return CLI.Result(code: 0, stdout: "", stderr: "")
        default:
            lock.lock(); unanswered.insert(args.prefix(3).joined(separator: " ")); lock.unlock()
            return no
        }
    }
}
