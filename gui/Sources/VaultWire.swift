import Foundation
import Security

// What the app and the Vault's installer share. The installer (gui/VaultHelper) is a small program that macOS
// installs for the app with SMJobBless, after its own admin password window, and that runs as root. It takes
// itself away when the install is done, so nothing of it stays. See docs/BROKER.md, "In the app".

/// What the installer does for the app, over XPC. Files go as handles, so root never follows a path the person's
/// programs could change, and a key's value only ever passes through a pipe.
@objc protocol VaultInstaller {
    /// Runs one of `VaultRunner.jobs` with `cli`, the app's own ocluso. `input` is its stdin, `output` its stdout.
    /// The reply has its exit code and, if it failed, a line about why.
    func run(_ job: String, names: [String], cli: FileHandle, input: FileHandle?, output: FileHandle, reply: @escaping (Int32, String) -> Void)
    /// The app is done: the installer removes itself.
    func leave(reply: @escaping () -> Void)
}

enum VaultWire {
    static let label = "dev.ocluso.installer", app = "dev.ocluso.app", cli = "dev.ocluso.cli"

    /// Signed by the same team with a Developer ID, as this program. build-app.sh writes the same into both property lists.
    static func requirement(_ identifier: String, team: String) -> String {
        "identifier \"\(identifier)\" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"\(team)\""
    }

    /// The team that signed this running program; nil for a build from source.
    static let team: String? = {
        var code: SecCode?, still: SecStaticCode?, info: CFDictionary?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code, SecCodeCopyStaticCode(code, [], &still) == errSecSuccess, let still,
              SecCodeCopySigningInformation(still, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let t = (info as? [String: Any])?[kSecCodeInfoTeamIdentifier as String] as? String, isTeam(t) else { return nil }
        return t
    }()
    static func isTeam(_ t: String) -> Bool { t.range(of: "^[A-Z0-9]{10}$", options: .regularExpression) != nil }

    /// Whether the file at `path` is whole and signed as `identifier` by `team`.
    static func isSigned(_ path: String, as identifier: String, team: String) -> Bool {
        var code: SecStaticCode?, need: SecRequirement?
        guard isTeam(team), SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess, let code,
              SecRequirementCreateWithString(requirement(identifier, team: team) as CFString, [], &need) == errSecSuccess, let need else { return false }
        return SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSStrictValidate), need) == errSecSuccess
    }
}

/// The installer's work: one job at a time, with a copy of ocluso that only root can write and that is checked after copying.
struct VaultRunner {
    /// A folder only this user (root) can enter.
    var folder: String
    /// Whether the copy may run.
    var trusted: (String) -> Bool

    /// The only things it runs. Each is `ocluso broker …`, whose root half reads and writes nothing of the person's.
    static func arguments(_ job: String, names: [String]) -> [String]? {
        switch job {
        case "setup" where names.isEmpty: return ["broker", "setup"]
        // Reads every key the Vault holds; the names are those it should have.
        case "read" where names.allSatisfy(isName): return ["broker", "teardown", "--read"] + names
        // The names are the keys that are back. ocluso, as root, looks in the Vault's keychain and refuses if it holds another.
        case "remove" where names.allSatisfy(isName): return ["broker", "teardown", "--remove"] + names
        default: return nil
        }
    }
    static func isName(_ n: String) -> Bool { n.range(of: "^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$", options: .regularExpression) != nil }

    /// `person` is who the app runs as: a setup is for them and nobody else.
    func run(_ job: String, names: [String], cli: FileHandle, input: FileHandle?, output: FileHandle, person: uid_t) -> (Int32, String) {
        defer { try? output.close() } // the app reads until everybody has let go of it
        guard let args = Self.arguments(job, names: names) else { return (2, "not something the installer does") }
        var request: Data?
        if job == "setup" {
            guard let d = input.flatMap(Self.readAll), let o = try? JSONSerialization.jsonObject(with: d) as? [String: Any], let uid = o["owner_uid"] as? Int else { return (2, "no setup request arrived") }
            guard uid == Int(person), person != 0 else { return (2, "the request is for another user") }
            request = d
        }
        let dir = folder + "/ocluso-installer." + UUID().uuidString, exe = dir + "/ocluso", fm = FileManager.default
        defer { try? fm.removeItem(atPath: dir) }
        do {
            try fm.createDirectory(atPath: dir, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
            guard fm.createFile(atPath: exe, contents: try cli.readToEnd(), attributes: [.posixPermissions: 0o700]) else { return (1, "could not copy ocluso") }
        } catch { return (1, error.localizedDescription) }
        guard trusted(exe) else { return (3, "this copy of ocluso isn\u{2019}t signed by the app\u{2019}s team, so it wasn\u{2019}t run") }
        let p = Process(), err = Pipe(), inp = Pipe()
        p.executableURL = URL(fileURLWithPath: exe)
        p.arguments = args
        p.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": getuid() == 0 ? "/var/root" : dir, "LC_ALL": "C"]
        p.currentDirectoryURL = URL(fileURLWithPath: "/")
        p.standardInput = request == nil ? FileHandle.nullDevice : inp
        p.standardOutput = output
        p.standardError = err
        do { try p.run() } catch { return (1, error.localizedDescription) }
        if let request {
            try? inp.fileHandleForWriting.write(contentsOf: request)
            try? inp.fileHandleForWriting.close()
        }
        let said = (try? err.fileHandleForReading.readToEnd()).flatMap { String(data: $0, encoding: .utf8) } ?? ""
        p.waitUntilExit()
        return (p.terminationStatus, p.terminationStatus == 0 ? "" : String(said.trimmingCharacters(in: .whitespacesAndNewlines).suffix(400)))
    }

    /// Up to 16 MB; nil if there is more, or nothing.
    private static func readAll(_ h: FileHandle) -> Data? {
        var out = Data()
        while let d = try? h.read(upToCount: 1 << 16), !d.isEmpty {
            out += d
            if out.count > 16 << 20 { return nil }
        }
        return out.isEmpty ? nil : out
    }
}
