import CoreServices
import SwiftUI

/// Mirrors `ocluso _plain`: what appeared in plain text since the last look. Places and names, never a value.
struct PlainResponse: Codable {
    struct Spot: Codable, Hashable, Identifiable {
        var id: String { place + "|" + file }
        var place: String // shell_files | history | env_files | config_files | saved_commands | mcp | kubernetes | programs | passwords
        var file: String  // for programs: aws, docker…
        var names: [String]?
        var more: Int? // keys without a name
        var fix: String?

        var count: Int { (names?.count ?? 0) + (more ?? 0) }
        var isLogin: Bool { place == "programs" || place == "kubernetes" }
        var what: String { Fmt.count(count, isLogin ? "login" : "key") }
        /// "shop/.env", "~/.zshrc", "aws"
        var at: String {
            if place == "programs" { return file }
            return Outside.name(Folder.short(file), max: 60)
        }
    }
    struct Watch: Codable { var files: [String]; var folders: [String]; var pattern: String }
    var new: [Spot]
    var others: [Spot]
    var watch: Watch?
}

/// Tells the user when a key appears in plain text. The CLI does the looking and remembers what it saw;
/// this only notices that a file changed. Of the user's own files it compares the date every ten seconds.
/// In project folders macOS says what changed, so a busy build costs next to nothing.
@MainActor final class PlainWatch: ObservableObject {
    static let shared = PlainWatch()

    /// The user's choice, kept by ocluso where agents can't change it (`ocluso notify plain`).
    var on: Bool { SafetySwitches.shared.on("plain") }
    /// The switch changed, here or in a terminal.
    func switched() async {
        objectWillChange.send()
        await look(tell: false) // what appeared while it was off is on Clean up, and no news
    }
    /// What no other part of the app knows about: kubeconfig, history, config files. For Clean up.
    @Published private(set) var others: [PlainResponse.Spot] = []

    private var dates: [String: Date] = [:] // of the files that exist
    private var files: [String] = []
    private var folders: [String] = []
    private var pattern: NSRegularExpression?
    private var stream: FSEventStreamRef?
    private var changed: Set<String> = []
    private var looked: [String: Date] = [:] // when a changed file was last looked at
    private var lastFull = Date.distantPast
    private var looking = false
    private var timer: Timer?

    /// A history file or an agent's settings change all the time: not more than one look a minute.
    private static let pause: TimeInterval = 60
    private static let again: TimeInterval = 3600

    func start() {
        guard timer == nil else { return }
        let t = Timer(timeInterval: 10, repeats: true) { _ in MainActor.assumeIsolated { PlainWatch.shared.tick() } }
        t.tolerance = 5
        RunLoop.main.add(t, forMode: .common)
        timer = t
        Task { await look(tell: on) } // also what appeared while the app was closed
    }

    private func tick() {
        guard on, !looking else { return }
        let now = Date()
        // A project ocluso hasn't seen before is only found by a full look.
        if now.timeIntervalSince(lastFull) > Self.again { Task { await look(tell: true) }; return }
        for f in files {
            let d = Self.date(f)
            if d != dates[f] { dates[f] = d; changed.insert(f) }
        }
        // Not while somebody is still writing.
        let due = changed.filter { f in
            now.timeIntervalSince(looked[f] ?? .distantPast) > Self.pause && now.timeIntervalSince(Self.date(f) ?? .distantPast) > 2
        }
        guard !due.isEmpty else { return }
        changed.subtract(due)
        for f in due { looked[f] = now }
        Task { await look(at: due.sorted(), tell: true) }
    }

    /// The folders ocluso knows changed. Called after the app reloaded them.
    func known(_ now: [String]) {
        guard on, !looking, lastFull != .distantPast, Date().timeIntervalSince(lastFull) > Self.pause else { return }
        let new = now.contains { f in
            let p = Folder.full(f)
            return f != "~" && !Folder.isPrivate(p) && !Folder.isScratch(p) && !folders.contains { p == $0 || p.hasPrefix($0 + "/") }
        }
        if new, now != lastKnown { lastKnown = now; Task { await look(tell: true) } }
    }
    private var lastKnown: [String] = []

    private static func date(_ f: String) -> Date? { try? FileManager.default.attributesOfItem(atPath: (f as NSString).resolvingSymlinksInPath)[.modificationDate] as? Date }

    /// Without files: at everything.
    private func look(at some: [String] = [], tell: Bool) async {
        while looking { try? await Task.sleep(for: .milliseconds(200)) }
        looking = true
        defer { looking = false }
        let began = Date()
        if some.isEmpty { lastFull = began }
        guard let r = await CLI.run(["_plain"] + some, timeout: 120).json(PlainResponse.self) else { return } // an older CLI
        if r.others != others { others = r.others; TokenStore.shared.objectWillChange.send() }
        if let w = r.watch {
            files = w.files
            dates = Dictionary(w.files.compactMap { f in Self.date(f).map { (f, $0) } }, uniquingKeysWith: { a, _ in a })
            changed.formUnion(dates.filter { $0.value >= began }.keys) // written during the look
            pattern = try? NSRegularExpression(pattern: w.pattern)
            if w.folders != folders || stream == nil { folders = w.folders; listen() }
        }
        if !on { stop() }
        guard !r.new.isEmpty else { return }
        if tell { self.tell(r.new) }
        // Home and Clean up should say the same.
        await TokenStore.shared.refreshSetup()
        await TokenStore.shared.refreshReports()
    }

    // MARK: Project folders

    private func stop() {
        guard let s = stream else { return }
        FSEventStreamStop(s); FSEventStreamInvalidate(s); FSEventStreamRelease(s)
        stream = nil
    }

    private func listen() {
        stop()
        guard !folders.isEmpty else { return }
        let heard: FSEventStreamCallback = { _, _, _, paths, _, _ in
            let all = unsafeBitCast(paths, to: NSArray.self) as? [String] ?? []
            MainActor.assumeIsolated { PlainWatch.shared.heard(all) }
        }
        let flags = FSEventStreamCreateFlags(kFSEventStreamCreateFlagFileEvents | kFSEventStreamCreateFlagUseCFTypes | kFSEventStreamCreateFlagIgnoreSelf)
        guard let s = FSEventStreamCreate(nil, heard, nil, folders as CFArray, FSEventStreamEventId(kFSEventStreamEventIdSinceNow), 3, flags) else { return }
        FSEventStreamSetDispatchQueue(s, .main)
        if FSEventStreamStart(s) { stream = s } else { FSEventStreamInvalidate(s); FSEventStreamRelease(s) }
    }

    private func heard(_ paths: [String]) {
        guard on, let pattern else { return }
        for p in paths where !p.contains("/node_modules/") && !p.contains("/.git/") {
            if pattern.firstMatch(in: p, range: NSRange(p.startIndex..., in: p)) != nil { changed.insert(p) }
        }
    }

    // MARK: Telling

    /// Not what the app just wrote itself, nor what the user doesn't want to be reminded of on Home.
    private func wanted(_ s: PlainResponse.Spot) -> Bool {
        let hidden = TokenStore.shared.hiddenTips
        switch s.place {
        case "shell_files": if hidden.contains("rc") { return false }
        case "mcp": if hidden.contains("mcp") { return false }
        case "programs": if hidden.contains("logins") { return false }
        case "env_files": if hidden.contains(where: { $0.hasPrefix("env-") && (s.file as NSString).deletingLastPathComponent == Folder.full(String($0.dropFirst(4))) }) { return false }
        default: break
        }
        return Self.date(s.file).map { !TokenStore.shared.isOwn($0) } ?? true
    }

    private func tell(_ all: [PlainResponse.Spot]) {
        let new = all.filter(wanted)
        if new.count > 3 { // a burst, such as a new checkout, is one notification
            Notifier.post(id: "plain", title: "\(new.reduce(0) { $0 + $1.count }) new keys in plain text", body: "In \(new.prefix(3).map(\.at).joined(separator: ", ")) and \(new.count - 3) more. Any program can read them, AI agents included.", plain: "")
            return
        }
        for s in new {
            let t = Self.text(s)
            Notifier.post(id: "plain-\(s.id)", title: t.title, body: t.body, plain: s.place == "env_files" ? s.file : s.place)
        }
    }

    static func text(_ s: PlainResponse.Spot) -> (title: String, body: String) {
        let names = (s.names ?? []).map { Outside.name($0, max: 50) }
        let list = names.prefix(3).joined(separator: ", ") + (names.count > 3 ? " and \(names.count - 3) more" : "")
        let it = s.count == 1 ? "it" : "them"
        let lead = s.place == "programs" ? "\(s.file): \(list)" : list.isEmpty ? "In \(s.at)" : "\(list) in \(s.at)"
        return ("\(s.count == 1 ? "A new" : "\(s.count) new") \(s.isLogin ? "login" : "key")\(s.count == 1 ? "" : "s") in plain text", "\(lead). Any program can read \(it), AI agents included.")
    }

    /// The notification was clicked.
    func open(_ what: String) {
        let store = TokenStore.shared
        Nav.shared.go(.clean)
        switch what {
        case "shell_files": store.show(sheet: .importRC)
        case let p where p.hasPrefix("/") && store.canConvert: store.show(sheet: .convert(URL(fileURLWithPath: p)))
        default: store.show()
        }
    }
}
