import Foundation

/// `ocluso programs --json`, and the log's own words about a program that was not the one remembered.
func checkPrograms(_ data: Data, want: Int?) {
    func check(_ ok: Bool, _ what: String) { guard ok else { print("PROGRAMS FAILED: \(what)"); exit(1) } }
    guard let r = try? Fmt.decoder().decode(ProgramsResponse.self, from: data) else { print("PROGRAMS FAILED: can't decode \(String(decoding: data, as: UTF8.self))"); exit(1) }
    let known = r.programs ?? []
    if let want { check(known.count == want, "\(known.count) programs, not \(want)") }
    check(r.commands != nil, "no list of commands")
    // Every remembered program's command is in the list of commands, with a state the app has words for.
    let listed = ProgramsPage.commands(r)
    check(Set(known.map(\.command)).isSubset(of: Set(listed.map(\.name))), "a remembered command is not listed: \(listed.map(\.name))")
    check(listed.allSatisfy { ["same", "fits", "new", "asks", "refused", "missing"].contains($0.now.state) }, "a state the app doesn't know: \(listed.map(\.now.state))")
    if let allowed = known.first(where: \.allowed) { check(listed.first { $0.name == allowed.command }?.remembered.contains(where: \.allowed) == true, "allowed by you: \(allowed)") }

    // A command with several programs remembered: the newest first, and the one it is today is not among the others.
    let old = ProgramsResponse.Remembered(command: "npm", path: "/a/v20.1.0/bin/npm", real: "/a/v20.1.0/bin/npm", since: "2026-12-01T00:00:00Z", by_you: false)
    let new = ProgramsResponse.Remembered(command: "npm", path: "/a/v22.1.0/bin/npm", real: "/a/v22.1.0/bin/npm", since: "2026-12-02T00:00:00Z", by_you: false)
    func rows(_ state: String, how: String? = nil) -> [ProgramsPage.Command] {
        ProgramsPage.commands(ProgramsResponse(programs: [old, new], commands: [CommandProgram(command: "npm", keys: ["NPM_TOKEN"], path: new.path, real: new.real, state: state, how: how)]))
    }
    let same = rows("same", how: "checksum")
    check(same.map(\.name) == ["npm"] && same[0].remembered.map(\.path) == [new.path, old.path] && same[0].others.map(\.path) == [old.path] && same[0].keys == ["NPM_TOKEN"], "the newest first: \(same)")
    check(ProgramsPage.headline([]).text == "No command gets a key yet.", "headline, none")
    check(ProgramsPage.headline(same).text == "1 command gets a key. It is still the program Ocluso remembers." && ProgramsPage.headline(same).warn == nil, "headline, the same program")
    check(ProgramsPage.headline(rows("asks")).warn == "1 is another program now, and asks you first.", "headline, another program")
    check(ProgramsPage.headline(rows("new")).sub?.hasPrefix("Ocluso has not seen its program yet") == true, "headline, not seen yet")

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
    print("decoded programs:", known.count, "remembered,", listed.count, "commands")
}
