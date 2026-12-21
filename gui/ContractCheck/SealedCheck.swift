import Foundation

/// Tools that get a sealed key itself, and the key holder's own lines in the log.
func checkSealed() {
    func check(_ ok: Bool, _ what: String) { guard ok else { print("SEALED FAILED: \(what)"); exit(1) } }
    // What `holder list --json` says, with tools named and without.
    struct List: Decodable { var keys: [SealedState.Held] }
    let l = try! Fmt.decoder().decode(List.self, from: Data(#"{"keys":[{"name":"GH","kind":"token","policy":{"hosts":["api.github.com"]},"raw":["terraform","packer"],"added":"2026-12-20T10:00:00Z"},{"name":"B","kind":"token"}]}"#.utf8)).keys
    check(l[0].raw == ["terraform", "packer"] && l[1].raw == nil, "holder list: \(l)")
    // Each command says how it gets the key; a tool named for the key shows although it isn't one of its commands.
    let w = SealedOnKey.ways(commands: ["gh", "terraform", "tofu"], raw: ["terraform", "packer"])
    check(w.map(\.0) == ["gh", "terraform", "tofu", "packer"] && w.map(\.1) == [.app, .itself, .refused, .itself], "ways: \(w)")
    // --raw takes the whole list; none left is --no-raw.
    check(SealedOnKey.policy("GH", raw: ["terraform", "tofu"]) == ["holder", "policy", "GH", "--raw", "terraform,tofu"] && SealedOnKey.policy("GH", raw: []) == ["holder", "policy", "GH", "--no-raw"], "policy")

    // Named for the key, curl gets it itself, and can be refused again.
    check(SealedOnKey.ways(commands: ["curl", "gh"], raw: ["curl"]).map(\.1) == [.itself, .app] && SealedOnKey.ways(commands: ["curl"], raw: []).map(\.1) == [.app], "curl")

    // One run is one line and one use, whatever the holder wrote beside it. pid is the ocluso that ran it.
    func line(_ at: Int, _ event: String, via: String, pid: Int = 100, key: String = "GH", command: String = "terraform plan", result: String? = nil, id: String? = nil) -> [String: Any] {
        ["time": "2026-12-21T10:\(String(format: "%02d", at / 60)):\(String(format: "%02d", at % 60))Z", "event": event, "actor": "human", "via": via, "tokens": [key], "command": command, "result": result, "id": id, "pid": pid].compactMapValues { $0 }
    }
    func entries(_ l: [[String: Any]]) -> [AuditEntry] {
        AuditEntry.joined(try! Fmt.decoder().decode(LogResponse.self, from: JSONSerialization.data(withJSONObject: ["entries": l])).entries)
    }
    func holders(_ l: [AuditEntry]) -> [String] { l.filter { $0.via == "holder" }.map(\.event) }
    let gave = "the key itself, to terraform (/opt/homebrew/bin/terraform), approved with Touch ID", got = "approved with Touch ID; the key itself, from the key holder"
    let run = entries([line(10, "unlock", via: "holder", result: gave), line(11, "access", via: "shim", result: got, id: "a1"), line(20, "end", via: "shim", result: "exit 0", id: "a1")])
    check(run.count == 1 && run[0].gotKeyItself && run[0].exit == "exit 0" && HistoryPage.result(run[0], kind: .use).0 == "got the key itself", "a run with the key itself: \(run)")
    // A key given out never hides behind another use of it: not a gh through the gateway, nor another run that got it.
    let beside = entries([line(10, "access", via: "shim", command: "gh pr list", id: "a1"), line(15, "unlock", via: "holder", pid: 7, result: gave)])
    check(holders(beside) == ["unlock"], "a key given out beside gh: \(beside)")
    check(holders(entries([line(10, "access", via: "shim", command: "gh pr list", id: "a1"), line(15, "unlock", via: "holder", result: gave)])) == ["unlock"], "the same process, but a use that didn't get the key itself")
    check(holders(entries([line(9, "unlock", via: "holder", pid: 7, result: gave), line(10, "unlock", via: "holder", result: gave), line(11, "access", via: "shim", result: got, id: "a1")])) == ["unlock"], "two given out, one run")
    let twice = entries([line(9, "unlock", via: "holder", result: gave), line(10, "unlock", via: "holder", result: gave), line(11, "access", via: "shim", result: got, id: "a1")])
    check(holders(twice) == ["unlock"], "two given out to one process, one run: \(twice)")
    // Touch ID for the command's other keys may take a while.
    check(holders(entries([line(10, "unlock", via: "holder", result: gave), line(100, "access", via: "run", result: got, id: "a1")])).isEmpty, "a slow answer")

    // A command may open several gateways; another process's stays, also in the same second.
    let gh = entries([line(10, "gateway", via: "holder", command: "open-gh -> api.github.com"), line(10, "gateway", via: "holder", command: "open-git -> github.com"), line(10, "access", via: "shim", command: "gh pr list", id: "a2"), line(12, "end", via: "holder")])
    check(gh.count == 1 && !gh[0].gotKeyItself, "a run through the holder: \(gh)")
    check(holders(entries([line(10, "gateway", via: "holder", pid: 7, command: "open-http -> api.github.com"), line(10, "access", via: "shim", command: "gh pr list", id: "a2")])) == ["gateway"], "a gateway of another process")
    // ocluso logs the ssh that asked for a signature, the holder ocluso's agent: one for one.
    let ssh = entries([line(10, "sign", via: "holder", pid: 50, key: "K"), line(10, "access", via: "ssh", pid: 60, key: "K", command: "ssh host", result: "signed in the key holder"), line(12, "sign", via: "holder", pid: 7, key: "K")])
    check(holders(ssh) == ["sign"] && ssh.count == 2, "signatures: \(ssh)")

    // What stays says what it is, and is no use.
    let alone = entries([line(10, "access", via: "shim", key: "OTHER", id: "a3"), line(11, "gateway", via: "holder", command: "open-http -> api.github.com"), line(300, "unlock", via: "holder", result: gave), line(400, "sign", via: "holder", key: "ssh-ed25519")])
    check(holders(alone) == ["sign", "unlock", "gateway"] && alone.filter { $0.event == "access" }.count == 1, "requests without a command: \(alone.map(\.event))")
    check(HistoryPage.kind(alone[1], newHosts: []) == .touch && HistoryPage.result(alone[1], kind: .touch).0 == "Got the key itself" && TraceLine.say(alone[0]) == "The key holder signed with ssh-ed25519", "their words")
    // A refusal both wrote is one; one only the holder wrote stays.
    let no = entries([line(10, "denied", via: "holder", result: "holder: declined"), line(10, "denied", via: "shim", result: "not approved"), line(12, "denied", via: "holder", pid: 7, result: "holder: declined")])
    check(no.count == 2 && holders(no) == ["denied"], "refusals: \(no.map { ($0.via, $0.time) })")
    // The count on a command is ocluso's own refusals of the key itself, for this key and tool; a pause or a rule isn't one.
    let day = entries([line(1, "denied", via: "shim", command: "tofu plan", result: "tofu needs the key itself"), line(100, "denied", via: "cli", command: "ocluso run -t GH -- tofu plan", result: "tofu needs the key itself"),
                       line(200, "denied", via: "shim", command: "tofu plan", result: "paused: this conversation"), line(300, "denied", via: "shim", key: "B", command: "tofu plan", result: "tofu needs the key itself"),
                       line(400, "access", via: "shim", command: "gh pr list", id: "a9")])
    check(SealedOnKey.count("tofu", key: "GH", in: day) == (0, 2) && SealedOnKey.count("gh", key: "GH", in: day) == (1, 0), "counts")
    check(HistoryPage.result(day.last!, kind: .stopped).0 == "Needs the key itself", "a refusal in words: \(HistoryPage.result(day.last!, kind: .stopped).0)")
    check(SealedOnKey.warning("tofu").hasPrefix("Weaker than Sealed: the key is in tofu while it runs"), "the warning")
    print("sealed: one run is one line, and a request to the holder without a command shows")
}
