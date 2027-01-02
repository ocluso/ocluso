import Foundation

/// `ocluso _update`, and the line in Needs you that comes of it.
@MainActor func checkUpdates(_ data: Data) {
    func check(_ ok: Bool, _ what: String) { guard ok else { print("UPDATES FAILED: \(what)"); exit(1) } }
    guard let r = try? Fmt.decoder().decode(UpdateInfo.self, from: data) else { print("UPDATES FAILED: can't decode \(String(decoding: data, as: UTF8.self))"); exit(1) }
    check(!r.on && r.by_env == true && r.latest == nil && !r.current.isEmpty, "off by the variable: \(r)")
    check(Updates.tip(nil) == nil && Updates.tip(r) == nil, "a tip while it is off")
    func tip(_ by: String, _ command: String?, on: Bool = true, latest: String? = "0.17.0") -> Tip? {
        Updates.tip(UpdateInfo(on: on, current: "0.16.1", latest: latest, by: by, command: command))
    }
    check(tip("cask", "x", latest: nil) == nil && tip("cask", "x", on: false) == nil, "a tip with nothing to tell")
    let cask = tip("cask", "brew upgrade --cask ocluso-app"), zip = tip("app", nil), source = tip("source", "git pull && ./install.sh")
    check(cask?.id == "update-0.17.0" && cask?.title == "Ocluso 0.17.0 is out" && cask?.short == "You have 0.16.1" && cask?.command == "brew upgrade --cask ocluso-app" && cask?.hideable == true, "cask: \(String(describing: cask))")
    check(zip?.command == nil && zip?.button == "Open download page" && zip?.text.contains("Ocluso.zip") == true, "zip: \(String(describing: zip))")
    check(source?.text.contains("the folder you cloned") == true && source?.button == "Copy command", "source: \(String(describing: source))")
    print("updates: a newer version is one line, with what updates this copy")
}
