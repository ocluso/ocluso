import SwiftUI

// The main places besides Keys and Activity: what needs you, who may use what, and the folders that ask for keys.

extension TokenStore {
    /// Approved project files first by state, then folders whose .ocluso.toml nobody approved yet.
    var projects: [ProjectInfo] {
        var out: [String: ProjectInfo] = [:]
        for r in trusted ?? [] where r.config_file != true {
            let env = r.refs != nil
            // The list names the project file itself; the page is about its folder.
            let dir = r.path.hasSuffix("/" + ".ocluso.toml") || env ? (r.path as NSString).deletingLastPathComponent : r.path
            let p = ProjectInfo(path: Folder.short(env ? r.path : dir), kind: env ? "env" : "folder", state: r.state, since: r.trusted_at.flatMap { $0 > Date(timeIntervalSince1970: 0) ? $0 : nil },
                                tokens: r.tokens ?? [], commands: r.commands ?? [], notStored: r.not_stored ?? [], notSetUp: r.not_set_up ?? [])
            out[p.path] = p
        }
        // A folder that declares keys in .ocluso.toml but isn't on the list waits for you.
        for e in places?.tokens ?? [] {
            for pl in e.places ?? [] where pl.declared?.contains("ocluso.toml") == true && !pl.isUnknown {
                let f = Folder.short(pl.folder)
                var p = out[f] ?? ProjectInfo(path: f, state: pl.isGone ? "missing" : "untrusted")
                if !p.tokens.contains(e.name) { p.tokens.append(e.name) }
                for c in pl.commands ?? [] where !p.commands.contains(c) { p.commands.append(c) }
                out[f] = p
            }
        }
        let order = ["untrusted": 0, "changed": 1, "trusted": 2, "missing": 3]
        return out.values.sorted { (order[$0.state] ?? 4, $0.path) < (order[$1.state] ?? 4, $1.path) }
    }
}
