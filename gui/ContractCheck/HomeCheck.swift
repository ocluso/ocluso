import Foundation

/// What Home may say and keep, without a window.
@MainActor func checkHome() {
    func check(_ ok: Bool, _ what: String) { guard ok else { print("HOME FAILED: \(what)"); exit(1) } }

    // What the app shows of a refusal is for a person: the CLI's instructions to an agent stay out of the window.
    let refused = "ocluso: first-time setup is not available to AI agents (detected: claude-code). Ask the user to run it.\n\nHow to use tokens with ocluso (values are never readable, only usable):\n  \u{2022} Just run the command that needs the token"
    let said = CLI.Result.forPeople(refused)
    check(!said.contains("How to use tokens") && !said.contains("Just run the command"), "a refusal shows the CLI's words to agents: \(said)")
    check(said.contains("Claude Code") && said.contains("Dock or Finder"), "a refusal doesn't say what to do: \(said)")
    check(CLI.Result.forPeople("ocluso: no key named X\n") == "ocluso: no key named X", "an ordinary error is changed: \(CLI.Result.forPeople("ocluso: no key named X\n"))")
    check(CLI.Result(code: 1, stdout: "", stderr: "ocluso: decoy is not available to AI agents (detected: codex). Ask the user to run it.\n\nHow to use tokens with ocluso").message.hasPrefix("Ocluso was started from Codex"), "the message of a refused command")
    // Break-in says why a key replaced earlier is already done.
    check(BreakIn.words("24h") == "in the last 24 hours" && BreakIn.words("7d") == "in the last 7 days", "Break-in's words for its range")
    // A picked key or row that left the map is let go; one still there stays.
    let h = HomeState.shared
    (h.row, h.key) = ("s:one", "GH"); h.keep(rows: ["s:one"], keys: ["GH", "NPM"]); check(h.row == "s:one" && h.key == "GH", "let go of what is there")
    h.keep(rows: ["s:one"], keys: ["NPM"]); check(h.row == "s:one" && h.key == nil, "a key that left the map stays picked")
    h.keep(rows: [], keys: []); check(h.row == nil, "a row that left the map stays open")
    // No all clear before the log is read, or when it can't be.
    for day in [TokenStore.DayState.loading, .unreadable("x")] {
        let says = HomeTiles.dayWords(day, stopped: 0, refused: 0).0
        check(!says.contains("No key") && !HomeOverview.headline(needs: 0, checked: true, day: day).contains("in order"), "all clear while \(day): \(says)")
    }
    check(HomeTiles.dayWords(.unreadable("x"), stopped: 0, refused: 0).1 && HomeTiles.dayWords(.read, stopped: 0, refused: 0).0 == "No key was refused", "the tile's words")
    check(HomeOverview.headline(needs: 0, checked: true, day: .read) == "Everything is in order." && HomeOverview.headline(needs: 0, checked: false, day: .read) != "Everything is in order.", "the headline")
    // The first steps on a new Mac: each ticks for its own reason, and none before it is known.
    func plan(_ agents: [String] = ["Claude Code"], keys: Int = 0, used: String? = nil, found: FirstStepsPlan.Found? = .init(keys: 21, logins: 10, places: 9), reviewed: Bool = false) -> FirstStepsPlan {
        FirstStepsPlan(installed: ["Claude Code"], connected: agents, keys: keys, used: used, found: found, reviewed: reviewed)
    }
    check(plan([]).next == .agents && plan().next == .key && plan(keys: 1).next == .use && plan(keys: 1, used: "x").next == .review && plan(keys: 1, used: "x", reviewed: true).finished, "the order of the first steps")
    check(plan().headline.contains("aren\u{2019}t protected yet") && !plan([]).headline.contains("connected"), "the first steps' headline: \(plan([]).headline)")
    check(!plan(keys: 1, used: "x", found: nil).finished && plan(keys: 1, used: "x", found: .init()).finished, "the last step ticks before Ocluso has looked, or not when nothing is found")
    check(!FirstStepsPlan(installed: [], connected: [], keys: 0, used: nil, found: nil, reviewed: false).steps[0].done
        && FirstStepsPlan(installed: [], connected: [], keys: 0, used: nil, found: .init(), reviewed: false).steps[0].done, "a Mac without agents")
    check(plan(keys: 0, used: "x").steps[1].done, "a key that was used and deleted counts as never stored")
    check(plan().steps[3].says == "Any program can read 21 keys and 10 logins. 9 more places to look at." && FirstStepsPlan.says(.init(keys: 1)) == "Any program can read 1 key." && FirstStepsPlan.says(.init(places: 1)) == "1 place to look at.", "what was found: \(plan().steps[3].says)")
    check(["logins", "ssh", "env-~/x"].allSatisfy(FirstStepsPlan.covers) && !FirstStepsPlan.covers("missing-~/x"), "what the last step stands for")
    // They start only on a Mac without keys, never after an update on one that has some.
    let token = try! Fmt.decoder().decode(ListResponse.self, from: Data(#"{"tokens":[{"name":"A","env":["A"],"provider":"github","commands":["gh"],"store":"macos-keychain","health":{"level":0,"status":"ok"}}]}"#.utf8)).tokens
    check(FirstSteps.starts(tokens: []) && !FirstSteps.starts(tokens: token), "who gets the first steps")
    // What to try is something the key allows: never "ask Claude Code" for a key it can't have.
    func key(_ name: String, _ more: String = "") -> Token {
        try! Fmt.decoder().decode(ListResponse.self, from: Data(#"{"tokens":[{"name":"\#(name)","store":"macos-keychain","health":{"level":0,"status":"ok"}\#(more)}]}"#.utf8)).tokens[0]
    }
    let off = key("test", #","agent_denied":true"#), both = ["claude-code", "codex"]
    let mine = Trial.pick([off], agents: both)
    check(mine?.agent == nil && mine?.line == "ocluso run -t test -- true" && mine?.says(agents: true).contains("off-limits") == true, "a key off-limits to agents: \(String(describing: mine))")
    check(Trial.pick([key("A")], agents: both)?.line == "Run this: ocluso run -t A -- true" && Trial.pick([key("A")], agents: [])?.says(agents: false) == "Run this in a new terminal.", "a key anyone may use")
    check(Trial.pick([key("A", #","agent_denied":true,"agents_allowed":["codex"]"#)], agents: both)?.agent == "Codex" && Trial.pick([key("A", #","locked_only":true"#)], agents: both)?.agent == nil, "a key some may use")
    check(Trial.pick([key("GH", #","commands":["gh"],"agent_denied":true"#), key("B")], agents: both)?.key == "B" && Trial.pick([], agents: both) == nil, "a key an agent may use comes first")
    check(FirstStepsPlan(installed: ["Claude Code"], connected: ["Claude Code"], keys: 1, trial: mine, used: nil, found: nil, reviewed: false).steps[2].says.contains("run this yourself"), "step 3 for such a key")
    // Only an agent that can have a guard is told that it is off.
    func tool(_ parts: [IntegrationsResponse.Part]?) -> IntegrationsResponse.Tool { .init(id: "x", name: "X", status: "connected", parts: parts) }
    check(tool([.init(name: "commands", ok: true), .init(name: "guard", ok: false)]).guardOff, "a guard that is off isn't noticed")
    check(![tool([.init(name: "guard", ok: true)]), tool([.init(name: "MCP server", ok: true)]), tool([.init(name: "commands", ok: true), .init(name: "MCP server", ok: true)]), tool(nil)].contains(where: \.guardOff), "an agent that can't have a guard needs a look")
    // Warnings can be hidden, and come back when they say something else. Failures can't be.
    typealias C = DoctorResponse.Check
    let warn = C(id: "claude-hooks", title: "Claude Code", status: "warn", detail: "a"), fail = C(id: "shims", title: "Commands", status: "fail", detail: "b")
    let tips = SetupFix.tips([warn, fail]), hidden = Set(tips.map(\.id))
    check(tips.count == 2 && !tips[0].shows(hidden: hidden) && tips[1].shows(hidden: hidden) && tips[1].bad, "hiding: \(tips.map(\.id))")
    check(SetupFix.tips([fail, warn]).contains { $0.id == tips[0].id }, "a hidden warning comes back when another is found")
    check(SetupFix.tips([C(id: "claude-hooks", title: "Claude Code", status: "warn", detail: "new")])[0].shows(hidden: hidden), "a warning that changed stays hidden")
    check(SetupFix.tips([C(id: "claude-hooks", title: "Claude Code", status: "fail", detail: "a")])[0].shows(hidden: hidden), "a warning that became a failure stays hidden")
    check(Set(SetupFix.tips([warn, warn]).map(\.id)).count == 2, "two rows with one id")
    let gone = (1...3).map { C(id: "values", title: "K\($0)", status: "fail", detail: "it has no stored value") }
    check(SetupFix.tips(gone).count == 1 && SetupFix.tips(gone)[0].shows(hidden: [SetupFix.tips(gone)[0].id]), "three keys without a value can be hidden")
    // A worktree counts as its repository, wherever an agent keeps it; other folders of agents are no project.
    ActivityTask.moved = ["~/.codex/worktrees/ab/shop": "~/Projects/shop"]
    for (f, want) in ["~/.codex/worktrees/ab/shop/src": "~/Projects/shop", "~/Projects/api/.claude/worktrees/x/src": "~/Projects/api", "~/Projects/api/src": "~/Projects/api",
                      "~/.claude/worktrees/x": Lanes.scratch, "~/.codex/worktrees/cd/gone": Lanes.scratch, "/tmp/x/.claude/worktrees/y": Lanes.scratch, "/tmp/a": Lanes.scratch] {
        check(Lanes.folder(of: f, roots: ["~/Projects/api", "~/Projects/api/.claude/worktrees/x"]) == want, "\(f) belongs to \(Lanes.folder(of: f, roots: ["~/Projects/api"])), not \(want)")
    }
    // Counts beside two lines that meet at one key don't cover each other.
    let to = CGPoint(x: 150, y: 100), at = HomeLanes.places([(CGPoint(x: 0, y: 90), to, 60), (CGPoint(x: 6, y: 110), to, 9), (CGPoint(x: 6, y: 100), to, 12)])
    let boxes = at.compactMap { $0 }.map { CGRect(x: $0.x - 9, y: $0.y - 7, width: 18, height: 14) }
    check(boxes.count == 3 && !boxes.indices.contains { i in boxes.indices.contains { $0 > i && boxes[i].insetBy(dx: 2, dy: 0).intersects(boxes[$0].insetBy(dx: 2, dy: 0)) } }, "counts cover each other: \(at)")
    print("home: nothing stays picked, says all clear or stays hidden when it shouldn't")
}
