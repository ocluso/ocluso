import Foundation

/// What Clean up and Report read about a file: who else can read it, and which part of the fix is a command.
func checkPlain() {
    func check(_ ok: Bool, _ what: String) { guard ok else { print("PLAIN FAILED: \(what)"); exit(1) } }
    func spot(_ json: String) -> PlainResponse.Spot { try! Fmt.decoder().decode(PlainResponse.Spot.self, from: Data(json.utf8)) }

    // A spot as `_plain` sends it with `fix_command`: the words stay words, the command is the field.
    let s = spot(#"{"place":"aws","file":"/Users/u/.aws/old_secret","names":["AWS secret key, alone in its file"],"fix":"if nothing uses this copy, delete it","fix_command":"rm ~/.aws/old_secret","others_can_read":true,"keep_out":"chmod 600 ~/.aws/old_secret"}"#)
    check(s.fix_command == "rm ~/.aws/old_secret" && s.others_can_read == true && s.keep_out == "chmod 600 ~/.aws/old_secret" && s.kubectl_reads == nil, "the new fields: \(s)")
    check(Fix.command(s.fix, given: s.fix_command) == "rm ~/.aws/old_secret", "fix_command is the command")
    check(Fix.command(s.keep_out) == "chmod 600 ~/.aws/old_secret", "keep_out is a command")

    // An ocluso that sends no `fix_command`: a command is taken from `fix` only where `fix` holds one.
    let old = spot(#"{"place":"kubernetes","file":"/Users/u/.kube/config.old","names":["prod"],"fix":"If it is an old copy, delete it: rm ~/.kube/config.old","kubectl_reads":false}"#)
    check(old.fix_command == nil && old.others_can_read == nil && old.kubectl_reads == false, "without the new fields: \(old)")
    check(Fix.command(old.fix, given: old.fix_command) == "rm ~/.kube/config.old", "the command after the words")
    check(Fix.command("ocluso kube move", given: nil) == "ocluso kube move" && Fix.command("ocluso kube move", given: "") == "ocluso kube move", "a fix that is a command")
    check(Fix.command("if nothing uses this copy, delete it", given: nil) == nil && Fix.command(nil, given: nil) == nil, "advice is not a command")
    // The field wins over what `fix` looks to hold.
    check(Fix.command("Move them: ocluso logins move aws", given: "ocluso cleanup") == "ocluso cleanup", "fix_command comes first")

    // The same on a line of `report --json`.
    let i = try! Fmt.decoder().decode(ReportPage.Full.Place.Item.self, from: Data(#"{"where":"/Users/u/.aws/old_secret","keys":1,"others_can_read":true,"keep_out":"chmod 600 ~/.aws/old_secret","fix":"if nothing uses this copy, delete it","fix_command":"rm ~/.aws/old_secret"}"#.utf8))
    check(Fix.command(i.fix, given: i.fix_command) == "rm ~/.aws/old_secret" && i.others_can_read == true, "report: \(i)")
    print("plain: fix_command is read, and advice is never taken for a command")
}
