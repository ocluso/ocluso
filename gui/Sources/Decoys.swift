import SwiftUI

// Decoy keys (DECOYS.md; canvas "Moment · decoy hit" and "Moment · decoy setup"): fake keys that look
// real, which nothing legitimate uses. The CLI plants them, watches for them and pauses an agent that
// touches one; the app shows them on Keys, marks the lane on Home, and opens the alert as its own page.

/// Mirrors `ocluso decoy list --json`. Names and places only: the CLI keeps no value, and never shows one.
struct DecoyList: Codable, Hashable {
    struct Row: Codable, Hashable, Identifiable {
        var id: String
        var place: String // projects | history | aws | files
        var file: String // with ~
        var names: [String]
        var kinds: [String]
        var at: Date
        var state: String // there | gone | changed
        var touched: Int
        var last_touched: Date?
    }
    var planted: Int
    var touched: Int
    var offered: Date?
    var decoys: [Row]
}

/// Mirrors `ocluso decoy plant --dry-run --json`: every file and line before anything is written.
struct DecoyPlan: Codable, Hashable {
    struct Step: Codable, Hashable, Identifiable {
        var id: String { place + "|" + (file ?? "") }
        var place: String
        var file: String?
        var line: Int?
        var lines: Int?
        var shown: String? // the values cut short
        var skip: String? // why not
    }
    var steps: [Step]
}

enum Decoys {
    /// The signal a log entry names: "signal 2: …".
    static func signal(_ e: AuditEntry) -> Int {
        guard let r = e.result, r.hasPrefix("signal "), let n = Int(r.dropFirst(7).prefix(1)) else { return 0 }
        return n
    }
    /// Only an agent opening a decoy file: logged, and a quiet mark on its lane.
    static func quiet(_ e: AuditEntry) -> Bool { signal(e) == 1 && !(e.result ?? "").contains("searched") }
    /// The file in "signal 1: opened a decoy file: ~/shop/.env.backup".
    static func file(_ e: AuditEntry) -> String {
        guard let r = e.result, let i = r.range(of: ": ", options: .backwards) else { return "a decoy" }
        let f = String(r[i.upperBound...]).components(separatedBy: ";").first ?? ""
        return f.isEmpty ? "a decoy" : Outside.name(f, max: 80)
    }

    /// One step of what happened, in words.
    static func says(_ e: AuditEntry) -> String {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let cmd = e.command.map { Outside.text($0.replacingOccurrences(of: home + "/", with: "~/"), max: 120) } ?? ""
        if e.event == "pause" { return "Ocluso stopped it and paused this conversation\u{2019}s keys." }
        switch signal(e) {
        case 1 where quiet(e): return "\(Lanes.who(e)) opened \(file(e)). That file holds only decoys."
        case 1: return "It then searched for more keys" + (cmd.isEmpty ? "." : ": \(cmd)")
        case 2: return "\(Lanes.who(e)) used a decoy key in a command" + (cmd.isEmpty ? "." : ": \(cmd).") + " It was refused before it ran."
        case 3: return "A decoy key was in a request to an AI provider. Ocluso replaced it before it went out."
        case 4: return "Something tried to commit a decoy key. The commit was stopped."
        case 5: return "A decoy key showed in what a command printed" + (cmd.isEmpty ? "." : ": \(cmd)")
        case 7: return "\(Lanes.who(e)) asked the keychain for a decoy key" + (cmd.isEmpty ? "." : ": \(cmd).") + " It was refused before it ran."
        default: return "A decoy was touched."
        }
    }

    static func placeName(_ p: String) -> String {
        ["projects": "Project", "history": "Shell history", "aws": "AWS profile", "files": "File", "keychain": "Keychain"][p] ?? p
    }
}

/// What is planted. Read again when an alert comes, since an alert may mean a decoy was touched.
@MainActor final class DecoyWatch: ObservableObject {
    static let shared = DecoyWatch()
    @Published private(set) var list: DecoyList?
    @Published private(set) var failed: String?
    @Published var busy = false

    func refresh() async {
        let r = await CLI.run(["decoy", "list", "--json"], timeout: 20)
        if let l = r.json(DecoyList.self) { list = l; failed = nil } else { failed = r.message }
    }

    func remove() async {
        busy = true
        defer { busy = false }
        let r = await CLI.run(["decoy", "remove", "--all"], timeout: 30)
        if !r.ok { TokenStore.shared.failed(r.message) }
        await refresh()
    }

    func test() async {
        let r = await CLI.run(["decoy", "test"], timeout: 20)
        if !r.ok { TokenStore.shared.failed(r.message) }
        await AlertWatch.shared.refresh()
    }
}

// MARK: - Keys: the Decoys card

/// "4 planted · none touched", each place, Remove and Test (canvas Keys, DECOYS.md "In the app").
struct DecoysCard: View {
    /// A fixed list, for the previews; nil reads the CLI.
    var fixed: DecoyList?
    @ObservedObject private var watch = DecoyWatch.shared
    @ObservedObject private var alerts = AlertWatch.shared
    @State private var planting = false
    @State private var confirmRemove = false

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                Image(systemName: "scope").foregroundStyle(touched ? Palette.red : Palette.faint).accessibilityHidden(true)
                Text("Decoys").font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).accessibilityAddTraits(.isHeader)
                Text(summary).font(.ui(size: 11.5)).foregroundStyle(touched ? Palette.red : Palette.soft)
                Spacer(minLength: 8)
                if let l = list, l.planted > 0 {
                    Button("Test") { Task { await watch.test() } }.buttonStyle(PillButton())
                        .help("Shows a harmless alert, so you know what a real one looks like")
                    Button("Remove\u{2026}") { confirmRemove = true }.buttonStyle(PillButton()).disabled(watch.busy)
                    Button("Plant More\u{2026}") { planting = true }.buttonStyle(PillButton())
                } else {
                    Button("Plant Decoys\u{2026}") { planting = true }.buttonStyle(MintButton())
                }
            }
            if let l = list, !l.decoys.isEmpty {
                VStack(spacing: 0) {
                    ForEach(Array(l.decoys.enumerated()), id: \.element.id) { i, d in row(d).frame(maxWidth: .infinity).overlay(alignment: .top) { if i > 0 { Divider() } } }
                }
            } else if list != nil {
                Text("Off. Fake keys that catch whatever uses them.")
                    .font(.ui(size: 11.5)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
            } else if let f = watch.failed {
                Text(f).font(.ui(size: 11.5)).foregroundStyle(Palette.faint)
            }
        }
        .padding(.horizontal, 16).padding(.vertical, 14)
        .background(Palette.box, in: Palette.card)
        .overlay(Palette.card.strokeBorder(touched ? Palette.red.opacity(0.5) : Palette.separator))
        .task { if fixed == nil { await watch.refresh() } }
        .onChange(of: alerts.items) { if fixed == nil { Task { await watch.refresh() } } }
        .sheet(isPresented: $planting) { DecoySetupSheet { planting = false } }
        .confirmationDialog("Take every decoy out?", isPresented: $confirmRemove) {
            Button("Remove Them") { Task { await watch.remove() } }
        } message: {
            Text("Ocluso removes exactly what it put in. A file that changed since is left alone, and named.")
        }
    }

    private var list: DecoyList? { fixed ?? watch.list }
    private var touched: Bool { (list?.touched ?? 0) > 0 }
    private var summary: String {
        guard let l = list, l.planted > 0 else { return "" }
        return "\(l.planted) planted \u{00B7} " + (l.touched == 0 ? "none touched" : "\(l.touched) touched")
    }

    private func row(_ d: DecoyList.Row) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(Decoys.placeName(d.place)).font(.ui(size: 11.5)).foregroundStyle(Palette.faint).frame(width: 96, alignment: .leading)
            Text(Outside.name(d.file, max: 120)).font(.mono(size: 11.5)).foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.middle)
            Text(d.names.map { Outside.name($0, max: 40) }.joined(separator: ", ")).font(.mono(size: 11.5)).foregroundStyle(Palette.faint).lineLimit(1)
            Spacer(minLength: 8)
            Group {
                if d.touched > 0, let t = d.last_touched {
                    Text("touched \(Fmt.ago(t))").foregroundStyle(Palette.red)
                } else if d.state == "gone" {
                    Text("not there any more").foregroundStyle(Palette.faint)
                } else if d.state == "changed" {
                    Text(d.place == "keychain" ? "another value is there now" : "the file changed since").foregroundStyle(Palette.faint)
                } else {
                    Text("untouched").foregroundStyle(Palette.green)
                }
            }
            .font(.ui(size: 11.5)).fixedSize()
        }
        .padding(.vertical, 7)
    }
}

// MARK: - Plant decoy keys

/// Every file and line first, each with a tick; skipped places say why (canvas "Moment · decoy setup").
struct DecoySetupSheet: View {
    var preset: DecoyPlan? // for the previews
    let done: () -> Void
    @ObservedObject private var watch = DecoyWatch.shared
    @State private var plan: DecoyPlan?
    @State private var failed: String?
    @State private var off: Set<String> = []
    @State private var working = false
    @State private var answer: String?

    init(preset: DecoyPlan? = nil, done: @escaping () -> Void) {
        self.preset = preset
        self.done = done
        _plan = State(initialValue: preset)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Plant decoy keys").font(.ui(size: 24, weight: .bold)).accessibilityAddTraits(.isHeader)
            Text("Fake keys that look real, where malware and curious agents look first. Nothing real uses them, so anything that does is caught; an agent that does is paused. They work nowhere, and you can take them all out again.")
                .font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
            Group {
                if let plan {
                    VStack(spacing: 0) {
                        ForEach(Array(plan.steps.enumerated()), id: \.element.id) { i, s in step(s).overlay(alignment: .top) { if i > 0 { Divider() } } }
                    }
                    .padding(.horizontal, 14).padding(.vertical, 4)
                    .background(Palette.box, in: Palette.card).overlay(Palette.card.strokeBorder(Palette.separator))
                } else if let failed {
                    Text(failed).font(.ui(size: 13)).foregroundStyle(Palette.red)
                } else {
                    HStack(spacing: 8) { ProgressView().controlSize(.small); Text("Looking for places\u{2026}").foregroundStyle(Palette.soft) }
                }
            }
            HStack(spacing: 10) {
                if let answer {
                    Text(answer).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.green)
                    Spacer()
                    Button("Done", action: done).buttonStyle(MainButton()).keyboardShortcut(.defaultAction)
                } else {
                    Button(picked.isEmpty ? "Plant" : "Plant \(Fmt.count(picked.count, "decoy"))") { Task { await plant() } }
                        .buttonStyle(MainButton()).disabled(picked.isEmpty || working).keyboardShortcut(.defaultAction)
                    Button("Show a Test Alert") { Task { await watch.test(); answer = "A test alert was shown. Nothing was planted." } }.buttonStyle(MainButton(strong: false))
                    Spacer()
                    Button("Cancel", action: done).buttonStyle(LinkButton()).keyboardShortcut(.cancelAction)
                }
            }
            Text("Never in a file git tracks, a file a framework loads by itself (.env, .env.local), or a line that\u{2019}s already there. Same as ocluso decoy plant. The AWS profile and files on the Desktop are asked for one by one, in the terminal: ocluso decoy plant aws")
                .font(.ui(size: 11.5)).foregroundStyle(Palette.faint).fixedSize(horizontal: false, vertical: true)
        }
        .padding(24).frame(width: 720)
        .task { if let preset { plan = preset } else { await load() } }
    }

    private var ready: [DecoyPlan.Step] { plan?.steps.filter { $0.skip == nil && $0.file != nil } ?? [] }
    private var picked: [DecoyPlan.Step] { ready.filter { !off.contains($0.id) } }

    private func step(_ s: DecoyPlan.Step) -> some View {
        let ok = s.skip == nil && s.file != nil
        let on = ok && !off.contains(s.id)
        return HStack(alignment: .firstTextBaseline, spacing: 12) {
            Button { if on { off.insert(s.id) } else { off.remove(s.id) } } label: {
                RoundedRectangle(cornerRadius: 5, style: .continuous).fill(on ? Palette.mintFill : .clear)
                    .overlay(RoundedRectangle(cornerRadius: 5, style: .continuous).strokeBorder(on ? Palette.mintFill : Palette.separator, lineWidth: 1.5))
                    .overlay { if on { Image(systemName: "checkmark").font(.ui(size: 10, weight: .bold)).foregroundStyle(Palette.onMint) } }
                    .frame(width: 18, height: 18)
            }
            .buttonStyle(.plain).disabled(!ok)
            .accessibilityLabel(Outside.name(s.file ?? s.place, max: 120)).accessibilityAddTraits(on ? [.isSelected] : []).accessibilityHint("Plant a decoy here")
            Text(Outside.name(tilde(s.file ?? Decoys.placeName(s.place)), max: 120)).font(.mono(size: 13)).foregroundStyle(Palette.ink).frame(width: 260, alignment: .leading).lineLimit(1).truncationMode(.middle)
            Text(line(s)).font(.mono(size: 11.5)).foregroundStyle(Palette.faint).lineLimit(1).truncationMode(.tail).frame(maxWidth: .infinity, alignment: .leading)
            Text(ok ? (s.place == "projects" ? "git ignores it \u{2713}" : "one line appended") : Outside.text((s.skip ?? "").components(separatedBy: ": ").first ?? "", max: 90))
                .font(.ui(size: 11.5)).foregroundStyle(ok ? Palette.green : Palette.faint).lineLimit(1).fixedSize()
                .help(Outside.text(s.skip ?? "", max: 300))
        }
        .padding(.vertical, 9).opacity(ok ? 1 : 0.6)
    }

    /// The first line that holds a value, cut short as the CLI gives it.
    private func line(_ s: DecoyPlan.Step) -> String {
        let l = (s.shown ?? "").split(separator: "\n").map(String.init).filter { !$0.hasPrefix("#") && !$0.hasPrefix("[") && !$0.hasPrefix("Keys from") }
        let first = l.first.map { Outside.text($0.replacingOccurrences(of: #"^: [0-9]+:[0-9]+;"#, with: "", options: .regularExpression), max: 60) } ?? ""
        return l.count > 1 ? first + " +\(l.count - 1)" : first
    }

    private func tilde(_ p: String) -> String {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        return p.hasPrefix(home + "/") ? "~" + p.dropFirst(home.count) : p
    }

    private func load() async {
        let r = await CLI.run(["decoy", "plant", "projects", "history", "--dry-run", "--json"], timeout: 30)
        if let p = r.json(DecoyPlan.self) { plan = p } else { failed = r.message }
    }

    private func plant() async {
        working = true
        defer { working = false }
        let steps = picked
        var args = ["decoy", "plant"]
        let projects = steps.filter { $0.place == "projects" }
        if !projects.isEmpty { args.append("projects") }
        if steps.contains(where: { $0.place == "history" }) { args.append("history") }
        for p in projects { if let f = p.file { args += ["--in", (f as NSString).deletingLastPathComponent] } }
        let r = await CLI.run(args + ["--yes"], timeout: 60)
        await watch.refresh()
        if r.ok { answer = "\(Fmt.count(steps.count, "decoy")) planted. Keys \u{2192} Decoys lists them, and Remove takes them out." } else { failed = r.message }
    }
}

// MARK: - The alert

/// A decoy was touched (canvas "Moment · decoy hit"): who, which decoy, where, what it tried, and the answers.
struct DecoyHitPage: View {
    let alert: AlertsResponse.Item
    /// The log, for the previews; nil is the store's.
    var entries: [AuditEntry]?
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @ObservedObject private var names = SessionNames.shared
    @State private var answer: String?
    @State private var working = false

    private var d: AlertsResponse.Item.Decoy? { alert.decoy }
    private var paused: Bool { d?.paused == true }
    private var who: String {
        let n = alert.name
        guard alert.isAgent, let s = names.name(alert.session) else { return n }
        return "\(n) \u{00B7} \(Outside.name(s, max: 40))"
    }

    var body: some View { Scroll { content } }

    var content: some View {
            VStack(alignment: .leading, spacing: 14) {
                VStack(alignment: .leading, spacing: 6) {
                    Text((d?.test == true ? "TEST \u{00B7} " : "DECOY KEY USED \u{00B7} ") + alert.at.formatted(date: .omitted, time: .shortened))
                        .font(.ui(size: 11.5, weight: .semibold)).foregroundStyle(Palette.red)
                    (Text(d?.test == true ? "This is what a decoy alert looks like." : "\(who) \(d?.signal == 1 ? "went looking for keys" : "used a decoy key")." + (paused ? " " : ""))
                        + Text(paused ? "Its conversation is paused." : "").foregroundColor(Palette.faint))
                        .font(.ui(size: 24, weight: .bold)).tracking(-0.2).foregroundStyle(Palette.ink).fixedSize(horizontal: false, vertical: true)
                        .accessibilityAddTraits(.isHeader)
                    Text(d?.test == true
                         ? "Nothing was touched. A real alert names who touched which decoy, where, and what it tried."
                         : "Nothing real uses a decoy, so something here went looking for keys. Your real keys weren\u{2019}t handed out, and nothing was revoked.")
                        .font(.ui(size: 13)).foregroundStyle(Palette.soft).frame(maxWidth: 820, alignment: .leading).fixedSize(horizontal: false, vertical: true)
                }
                if d?.test != true { steps }
                facts
                actions
            }
            .page()
    }

    /// What happened, from the log: the decoy entries of this conversation around the alert.
    private var steps: some View {
        let from = alert.at.addingTimeInterval(-30 * 60), to = alert.last.addingTimeInterval(60)
        let list = (entries ?? store.activity).filter { e in
            (e.event == "decoy" || e.event == "pause" && e.via == "decoy") && e.time >= from && e.time <= to
                && (alert.session == nil ? e.session == nil : e.session == alert.session)
        }.sorted { ($0.time, $0.event == "pause" ? 1 : 0) < ($1.time, $1.event == "pause" ? 1 : 0) }
        return VStack(alignment: .leading, spacing: 0) {
            if list.isEmpty {
                stepRow(at: alert.at, red: true, text: alert.text)
            } else {
                ForEach(Array(list.enumerated()), id: \.element.id) { i, e in
                    stepRow(at: e.time, red: !Decoys.quiet(e), text: Decoys.says(e)).overlay(alignment: .top) { if i > 0 { Divider() } }
                }
            }
        }
        .padding(.horizontal, 18).padding(.vertical, 8)
        .frame(maxWidth: 900, alignment: .leading)
        .background(Palette.box, in: Palette.card).overlay(Palette.card.strokeBorder(Palette.red.opacity(0.5)))
    }

    private func stepRow(at: Date, red: Bool, text: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(at.formatted(.dateTime.hour().minute().second())).font(.ui(size: 11.5)).monospacedDigit().foregroundStyle(Palette.faint).frame(width: 70, alignment: .leading)
            EventMarks.Glyph(kind: red ? .decoy : .decoyQuiet).frame(width: 14)
            Text(text).font(.ui(size: 13)).foregroundStyle(Palette.ink).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
            Spacer(minLength: 0)
        }
        .padding(.vertical, 7).frame(maxWidth: .infinity, alignment: .leading)
    }

    /// Which decoy, where, and who is behind it.
    private var facts: some View {
        Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 4) {
            if let d, d.test != true {
                if !d.file.isEmpty { row("Decoy", Outside.name(d.file, max: 200) + (d.names?.isEmpty == false ? " (\(d.names!.map { Outside.name($0, max: 40) }.joined(separator: ", ")))" : ""), mono: true) }
            }
            if let c = alert.command, !c.isEmpty { row("Tried", Outside.text(c, max: 300), mono: true) }
            if let f = alert.path ?? alert.folder, !f.isEmpty { row("Folder", Outside.name(f, max: 200), mono: true) }
            if let c = alert.chain, !c.isEmpty { row("Started by", c.map { Outside.name($0, max: 40) }.joined(separator: " \u{2190} ")) }
            row("When", alert.at.formatted(date: .abbreviated, time: .standard))
        }
    }

    private func row(_ k: String, _ v: String, mono: Bool = false) -> some View {
        GridRow(alignment: .firstTextBaseline) {
            Text(k).font(.ui(size: 11.5)).foregroundStyle(Palette.faint)
            Text(v).font(mono ? .mono(size: 13) : .ui(size: 13)).foregroundStyle(Palette.soft).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
        }
    }

    private var actions: some View {
        HStack(spacing: 10) {
            if let answer {
                Text(answer).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.green)
            } else if d?.test == true {
                Button("Got It") { Task { await AlertWatch.shared.ok([alert.id]); nav.close() } }.buttonStyle(MainButton(strong: false))
            } else {
                if paused, let s = alert.session {
                    Button("Keep It Paused") { Task { await AlertWatch.shared.ok([alert.id]); answer = "Kept paused. Its keys are refused until you resume it." } }
                        .buttonStyle(MainButton(strong: false))
                    Button("Resume It, This Was Me Testing") { Task { await resume(s) } }.buttonStyle(MainButton(strong: false)).disabled(working)
                } else {
                    Button("That\u{2019}s Fine") { Task { await AlertWatch.shared.ok([alert.id]); answer = "Noted. The decoy stays where it is." } }
                        .buttonStyle(MainButton(strong: false))
                }
                Button("Think Someone Got In?") { nav.go(.breakIn) }.buttonStyle(RedButton())
                    .help("Break-in: revoke the real keys it could have reached, and replace them. Ocluso never does this by itself")
            }
            Spacer(minLength: 8)
            if let s = alert.session, alert.isAgent { MapLink(title: "Open the conversation") { nav.open(.conversation("s:" + s)) } }
        }
    }

    private func resume(_ session: String) async {
        working = true
        defer { working = false }
        let r = await CLI.run(["resume", "--session", session])
        guard r.ok else { return TokenStore.shared.failed(r.message) }
        await AlertWatch.shared.ok([alert.id])
        answer = "Resumed. The decoy stays where it is."
    }
}

/// The one red button: Break-in, from a decoy alert (canvas "Moment · decoy hit").
struct RedButton: ButtonStyle {
    func makeBody(configuration c: Configuration) -> some View {
        c.label.font(.ui(size: 13, weight: .semibold)).lineLimit(1).fixedSize()
            .padding(.horizontal, 12).frame(minHeight: 28)
            .foregroundStyle(.white)
            .background(Palette.red, in: Theme.shape)
            .opacity(c.isPressed ? 0.75 : 1)
            .contentShape(Rectangle())
    }
}
