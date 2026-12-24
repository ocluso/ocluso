import Foundation

/// Taking the Vault down loses no key, and what may go where can't be changed on the way.
@MainActor func checkTakeDown(cli: String) {
    func check(_ ok: Bool, _ what: String) { guard ok else { print("VAULT FAILED: \(what)"); exit(1) } }
    func key(_ n: String, stored: Bool, moved: Bool) -> String { #"{"name":"\#(n)","hosts":[],"in_policy":true,"stored":\#(stored),"moved":\#(moved)}"# }
    func status(_ k: [String]) -> BrokerStatus { try! JSONDecoder().decode(BrokerStatus.self, from: Data(#"{"installed":true,"answering":true,"up_to_date":true,"keys":[\#(k.joined(separator: ","))]}"#.utf8)) }
    // ocluso's list was lost or is older: a stored key counts and is named, whether it was moved or not.
    let st = status([key("A", stored: true, moved: true), key("LOST", stored: true, moved: false), key("COPY", stored: true, moved: false), key("GONE", stored: false, moved: true), key("RULE", stored: false, moved: false)])
    check(st.held == ["A", "COPY", "GONE", "LOST"], "held: \(st.held)")
    let says = st.takesDown(here: ["COPY"])
    check(says.contains("lost track of LOST:") && says.contains("COPY is in your keychain too") && !says.contains("RULE"), "the question: \(says)")
    check(!status([key("LOST", stored: true, moved: false)]).takesDown(here: []).contains("no key"), "it says there is no key while there is one")
    // Nothing goes while a key is left, or one without a value wasn't given up; both by name.
    let read = try! JSONDecoder().decode(VaultKeys.self, from: Data(#"{"keys":[{"name":"A","value_hex":"61"},{"name":"LOST","value_hex":"62"}],"missing":["GONE"]}"#.utf8))
    check(read.stops(back: ["A"], without: ["GONE"])?.contains("LOST is not back yet") == true, "a stored key that isn't back doesn't stop it")
    check(read.stops(back: ["A", "LOST"], without: [])?.contains("no value for GONE") == true, "a missing value isn't named")
    check(read.stops(back: ["A", "LOST"], without: ["GONE"]) == nil, "it stops although everything is back")
    // Which keys can move: those in the login keychain, by the names the CLI gives it; nothing kept elsewhere.
    func token(_ more: String) -> Token { try! Fmt.decoder().decode(Token.self, from: Data(#"{"name":"A","health":{"level":0,"status":"ok"}\#(more)}"#.utf8)) }
    for (more, can) in ["": true, #","store":"macos-keychain""#: true, #","store":"1password""#: false, #","store":"touch-id""#: false, #","store":"broker""#: false, #","store":"macos-keychain","login":"gh""#: false,
                        #","store":"vault","from":"vault://x""#: false, #","aws_profile":"p""#: false, #","store":"macos-keychain","short_lived":true"#: false] {
        check(VaultSheet.can(token(more)) == can, "a key with \(more.isEmpty ? "no store" : more) \(can ? "can\u{2019}t" : "can") move")
    }
    // The policy: on stdin, byte for byte, and in no file.
    check(VaultInstall.exporting(["A"]) == ["broker", "export", "--policy", "-", "A"], "export: \(VaultInstall.exporting(["A"]))")
    let policy = try! JSONEncoder().encode(["A": VaultPolicy(hosts: ["api.github.com"])])
    let (out, p) = try! VaultInstall.start(VaultInstall.exporting(["A"]), stdin: policy, cli: cli)
    let got = String(data: (try? out.readToEnd()) ?? Data(), encoding: .utf8) ?? ""
    p.waitUntilExit()
    check(got.contains("args: broker export --policy - A") && got.contains("stdin: " + String(data: policy, encoding: .utf8)!), "what export got: \(got)")
}
