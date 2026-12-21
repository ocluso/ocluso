import Foundation

// dev.ocluso.installer: installs the Vault for Ocluso.app, as root. macOS puts it in
// /Library/PrivilegedHelperTools after the person typed an admin password in macOS's own window (SMJobBless), and
// only for an app signed by the same team. It answers that app alone, runs three fixed jobs of the app's own
// ocluso (VaultRunner), and removes itself when the app is done or gone. docs/BROKER.md, "In the app".

signal(SIGPIPE, SIG_IGN)

final class Installer: NSObject, NSXPCListenerDelegate {
    private let queue = DispatchQueue(label: "jobs") // one at a time
    private var open = 0, lastSeen = Date()
    private var timer: DispatchSourceTimer?
    private let team: String

    init(team: String) {
        self.team = team
        super.init()
        // Nobody left it: the app quit or crashed. A job still running ends first.
        let t = DispatchSource.makeTimerSource(queue: .main)
        t.schedule(deadline: .now() + 30, repeating: 30)
        t.setEventHandler { [weak self] in if let self, self.open == 0, Date().timeIntervalSince(self.lastSeen) > 90 { self.queue.async { Self.removeItself() } } }
        t.resume()
        timer = t
    }

    func listener(_ l: NSXPCListener, shouldAcceptNewConnection c: NSXPCConnection) -> Bool {
        // Who may connect is checked before this, by the listener's requirement.
        let person = c.effectiveUserIdentifier
        guard person != 0 else { return false }
        c.exportedInterface = NSXPCInterface(with: VaultInstaller.self)
        c.exportedObject = Session(person: person, team: team, queue: queue)
        let gone = { [weak self] in DispatchQueue.main.async { self?.open -= 1; self?.lastSeen = Date() } }
        c.invalidationHandler = { gone() }
        DispatchQueue.main.async { self.open += 1 }
        c.resume()
        return true
    }

    /// Its two files, then the job itself, which ends this process.
    static func removeItself() {
        try? FileManager.default.removeItem(atPath: "/Library/LaunchDaemons/\(VaultWire.label).plist")
        try? FileManager.default.removeItem(atPath: "/Library/PrivilegedHelperTools/\(VaultWire.label)")
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        p.arguments = ["bootout", "system/\(VaultWire.label)"]
        try? p.run()
        p.waitUntilExit()
        exit(0)
    }
}

final class Session: NSObject, VaultInstaller {
    let person: uid_t, team: String, queue: DispatchQueue
    init(person: uid_t, team: String, queue: DispatchQueue) { (self.person, self.team, self.queue) = (person, team, queue) }

    func run(_ job: String, names: [String], cli: FileHandle, input: FileHandle?, output: FileHandle, reply: @escaping (Int32, String) -> Void) {
        queue.async { [person, team] in
            let runner = VaultRunner(folder: "/private/var/root") { VaultWire.isSigned($0, as: VaultWire.cli, team: team) }
            let (code, why) = runner.run(job, names: names, cli: cli, input: input, output: output, person: person)
            reply(code, why)
        }
    }

    func leave(reply: @escaping () -> Void) {
        queue.async {
            reply()
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) { Installer.removeItself() }
        }
    }
}

// Built from source, or run by hand: it does nothing.
guard getuid() == 0, let team = VaultWire.team else {
    FileHandle.standardError.write(Data("\(VaultWire.label) is run by macOS for Ocluso.app; it does nothing by itself\n".utf8))
    exit(1)
}
let installer = Installer(team: team)
let listener = NSXPCListener(machServiceName: VaultWire.label)
listener.setConnectionCodeSigningRequirement(VaultWire.requirement(VaultWire.app, team: team))
listener.delegate = installer
listener.resume()
RunLoop.main.run()
