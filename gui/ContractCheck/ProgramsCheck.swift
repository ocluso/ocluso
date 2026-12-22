import Foundation

/// `ocluso programs --json`, and the log's own words about a program that was not the one remembered.
func checkPrograms(_ data: Data, want: Int) {
    func check(_ ok: Bool, _ what: String) { guard ok else { print("PROGRAMS FAILED: \(what)"); exit(1) } }
    guard let r = try? Fmt.decoder().decode(ProgramsResponse.self, from: data) else { print("PROGRAMS FAILED: can't decode \(String(decoding: data, as: UTF8.self))"); exit(1) }
    check(r.programs.count == want, "\(r.programs.count) programs, not \(want)")
    if let allowed = r.programs.first(where: \.by_you) { check(allowed.how == .allowed && !allowed.chip.own, "allowed by you: \(allowed)") }

    // How the next one is known, from what the CLI gives. The version folder is `versionDir` in internal/programs.
    func p(_ path: String, _ real: String? = nil, signer: String? = nil, byYou: Bool = false) -> ProgramsResponse.Program {
        .init(command: "x", path: path, real: real ?? path, signer: signer, since: Date(), by_you: byYou)
    }
    check(p("/opt/homebrew/bin/gh", "/opt/homebrew/Cellar/gh/2.83.0/bin/gh").how == .homebrew, "Homebrew")
    check(p("/usr/bin/git").how == .system && p("/Users/a/bin/git", "/usr/bin/git").how == .file && p("/usr/local/bin/git").how == .file, "part of macOS")
    check(p("/Users/a/.nvm/versions/node/v22.11.0/bin/npm").how == .versions && p("/Users/a/.local/share/mise/installs/node/22/bin/node").how == .file, "a version folder")
    check(p("/Users/a/.local/bin/vercel", signer: "ABCDE12345/com.example.cli").how == .signed && p("/Users/a/.local/bin/vercel", signer: "").how == .file, "signed")
    check(p("/opt/homebrew/bin/gh", "/opt/homebrew/Cellar/gh/2.83.0/bin/gh", byYou: true).how == .allowed, "allowed comes first")

    // A command with several programs shows the newest; one that only a key names has none yet.
    let old = ProgramsResponse.Program(command: "npm", path: "/a/v20.1.0/bin/npm", real: "/a/v20.1.0/bin/npm", since: Date(timeIntervalSince1970: 100), by_you: false)
    let new = ProgramsResponse.Program(command: "npm", path: "/a/v22.1.0/bin/npm", real: "/a/v22.1.0/bin/npm", since: Date(timeIntervalSince1970: 200), by_you: false)
    let rows = ProgramsPage.commands([old, new], tokens: [])
    check(rows.map(\.name) == ["npm"] && rows[0].programs.map(\.path) == [new.path, old.path], "the newest first: \(rows)")
    check(ProgramsPage.headline([]).0 == "No command gets a key yet." && ProgramsPage.headline(rows).0 == "1 command gets a key. Ocluso knows which program it is.", "headline")

    // The log's lines, as denyProgram and askProgram write them.
    func entry(_ event: String, _ result: String, command: String = "gh pr list") -> AuditEntry {
        let l: [String: Any] = ["time": "2026-12-20T10:00:00Z", "event": event, "actor": "human", "via": "shim", "tokens": ["GITHUB_TOKEN"], "command": command, "result": result]
        return try! Fmt.decoder().decode(LogResponse.self, from: JSONSerialization.data(withJSONObject: ["entries": [l]])).entries[0]
    }
    let no = ProgramAsk.read(entry("denied", "another program called gh: ~/code/tools/bin/gh is not the gh that had your keys before, /opt/homebrew/bin/gh (you said no)"))
    check(no?.command == "gh" && no?.path == "~/code/tools/bin/gh" && no?.kind == .another && no?.outcome == "You said no" && no?.canAllow == true && no?.keys == ["GITHUB_TOKEN"], "said no: \(String(describing: no))")
    let declined = ProgramAsk.read(entry("denied", "another program called gh: /opt/homebrew/Cellar/gh/2.83.0/bin/gh was changed since 2 Jan (the Touch ID prompt was declined)"))
    check(declined?.kind == .changed("2 Jan") && declined?.outcome == "Declined" && declined?.path == "/opt/homebrew/Cellar/gh/2.83.0/bin/gh", "declined: \(String(describing: declined))")
    let quiet = ProgramAsk.read(entry("denied", "another program called gh: ~/bin/gh is not the gh that had your keys before, /opt/homebrew/bin/gh, and nobody is asked in the background"))
    check(quiet?.outcome == "Nobody was asked" && quiet?.canAllow == true, "in the background: \(String(describing: quiet))")
    let tmp = ProgramAsk.read(entry("denied", "another program called gh: /private/tmp/x/gh is in a temporary folder, where any program could take its name"))
    check(tmp?.kind == .temporary && tmp?.canAllow == false && tmp?.outcome == "Got no key", "a temporary folder: \(String(describing: tmp))")
    let repo = ProgramAsk.read(entry("denied", "another program called terraform: ~/infra/bin/terraform is in the current repository, where any program could take its name", command: "terraform plan"))
    check(repo?.kind == .repository && repo?.command == "terraform" && repo?.canAllow == true, "the current repository: \(String(describing: repo))")
    let yes = ProgramAsk.read(entry("unlock", "approved from now on: ~/bin/vercel was changed since 2 Dec", command: "/Users/a/bin/vercel deploy"))
    check(yes?.allowed == true && yes?.command == "vercel" && yes?.outcome == "You said yes" && yes?.canAllow == false, "said yes: \(String(describing: yes))")
    check(ProgramAsk.read(entry("unlock", "approved from now on: ~/bin/vercel was changed since 2 Dec", command: "ocluso run -- vercel deploy"))?.command == "vercel"
        && ProgramAsk.read(entry("unlock", "approved from now on: ~/bin/vercel was changed since 2 Dec", command: "ocluso run vercel deploy"))?.command == "vercel"
        && ProgramAsk.read(entry("unlock", "approved from now on: ~/x/gh is not the gh that had your keys before, /opt/homebrew/bin/gh", command: "ocluso run -- env gh"))?.command == "gh", "the command of a yes")
    check(ProgramAsk.read(entry("denied", "guard: prints a key")) == nil && ProgramAsk.read(entry("unlock", "approved with Touch ID")) == nil, "other lines are not programs")
    let twice = ProgramAsk.list([entry("denied", "another program called gh: ~/bin/gh is not the gh that had your keys before, /opt/homebrew/bin/gh (you said no)"), entry("denied", "another program called gh: ~/bin/gh is not the gh that had your keys before, /opt/homebrew/bin/gh (you said no)", command: "gh pr view")])
    check(twice.count == 1 && twice[0].times == 2, "the same program twice is one row: \(twice)")
    print("decoded programs:", r.programs.count)
}
