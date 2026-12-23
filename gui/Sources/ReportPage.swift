import SwiftUI
import UniformTypeIdentifiers

/// Keys → Report, words first: what `ocluso report` found on this Mac. A headline that states the result, the
/// keys any program can read (the number Clean up and Home say), what else the report found, what is fine in a
/// quieter box, then the weeks, the numbers to share and Save as PDF. It reads only. The weekly history is kept
/// by the app: counts, never names.
struct ReportPage: View {
    var preview: (Full, Summary, [Week])? // the previews' numbers, instead of the CLI's
    @EnvironmentObject private var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @State private var full: Full?
    @State private var sum: Summary?
    @State private var sumText = ""
    @State private var failed: String?
    @State private var copied = false
    @State private var looking = false
    /// The row of the last box that is open in place.
    @State private var open: String? = ReportPage.previewOpen
    /// For pictures.
    nonisolated(unsafe) static var previewOpen: String?
    nonisolated(unsafe) static var previewWeeks: [Week]?

    struct Full: Decodable {
        struct Place: Decodable, Identifiable { struct Item: Decodable, Hashable { var `where`: String; var names: [String]?; var keys: Int; var others_can_read: Bool?; var keep_out: String?; var fix: String?; var fix_command: String?; var note: String? }; var id: String; var title: String; var keys: Int; var items: [Item]?; var fix: String?; var temporary: Bool? }
        var total: Int; var places: [Place]?; var removed_keys: Int?; var folders_looked_in: Int?
    }
    struct Summary: Decodable { var plain_text_keys: Int; var removed_keys: Int?; var stored_keys: Int?; var overdue_keys: Int?; var ai_agents: Int?; var ai_agents_guarded: Int? }
    struct Week: Codable, Hashable { var id: String; var plain: Int; var stored: Int; var at: Date }

    /// One file the report names, with the kind of place it is.
    private struct Finding: Identifiable { let id: String; let place: Full.Place; let item: Full.Place.Item }

    /// The places Clean up and Home count, and Ocluso moves: shell files, .env files and MCP settings.
    private static let counted: Set<String> = ["shell_files", "env_files", "mcp"]

    var body: some View {
        Scroll {
            VStack(alignment: .leading, spacing: 16) {
                if let f = full {
                    let p = store.plainKeys
                    let keys = p.shell + p.env + p.mcp + p.files // what the tab and Home count
                    let all = (f.places ?? []).flatMap { pl in (pl.items ?? []).enumerated().map { Finding(id: "\(pl.id)|\($0.offset)", place: pl, item: $0.element) } }
                    let mine = all.filter { Self.counted.contains($0.place.id) }, rest = all.filter { !Self.counted.contains($0.place.id) }
                    MapHeadline(text: Self.headline(stored: store.tokens.count, calm: keys == 0 && rest.isEmpty), warn: Self.warn(keys: keys, rest: rest.count))
                    if keys > 0 || !mine.isEmpty { readable(mine, files: p.files) }
                    if !rest.isEmpty { elsewhere(rest, places: f.places ?? []) }
                    needs
                    fine(f)
                    more(f)
                    foot(f)
                    PageHint("report", "Save as PDF to share it. The PDF holds numbers only; this page names keys and places, never a key itself.")
                } else if let e = failed {
                    Blank(title: "The report couldn\u{2019}t be read", text: e) { Button("Try Again") { Task { await load() } }.buttonStyle(HomeButton()) }
                } else {
                    ProgressView("Looking on this Mac\u{2026}").controlSize(.small)
                }
            }
            .page()
        }
        .task { if let p = preview { full = p.0; sum = p.1; sumText = "{ \"plain_text_keys\": \(p.0.total), … }" } else { await load() } }
    }

    // MARK: Words

    /// "6 keys in Ocluso.", and when nothing at all was found, "None in plain text."
    static func headline(stored: Int, calm: Bool) -> String {
        (stored == 0 ? "No key in Ocluso yet." : "\(Fmt.count(stored, "key")) in Ocluso.") + (calm ? " None in plain text." : "")
    }

    /// The amber part: the number Clean up and Home say, or that there is something else to look at.
    static func warn(keys: Int, rest: Int) -> String? {
        if keys > 0 { return keys == 1 ? "1 key is still in plain text." : "\(keys) keys are still in plain text." }
        return rest == 0 ? nil : "Some sign-ins and copies are still in files."
    }

    /// What kind of place a file is, in a word or two.
    private static func kind(_ p: Full.Place) -> String {
        switch p.id {
        case "shell_files": "Shell file"
        case "terminal": "This terminal"
        case "history": "Shell history"
        case "env_files": ".env file"
        case "config_files": "Config file"
        case "saved_commands": "Saved by Claude Code"
        case "mcp": "MCP settings"
        case "programs": "A tool\u{2019}s own sign-in"
        case "kubernetes": "Kubernetes"
        case "aws": "AWS"
        case "aws_temporary": "Ends by itself"
        default: Outside.name(p.title, max: 40)
        }
    }

    /// The places by name, for the sentence that lists those with nothing in them.
    private static let looked = ["shell_files": "shell files", "history": "shell history", "env_files": ".env files", "config_files": "other config files",
                                 "saved_commands": "commands Claude Code saved", "mcp": "MCP settings", "programs": "tools\u{2019} own sign-in files",
                                 "kubernetes": "Kubernetes logins", "aws": "~/.aws"]

    // MARK: What needs you

    /// The keys Clean up moves: a line per file, and the one button that goes there.
    private func readable(_ rows: [Finding], files: Int) -> some View {
        VStack(spacing: 0) {
            HStack(spacing: 12) {
                Text(rows.count + files == 1 ? "Any program you start can read this. Clean up moves it into Ocluso, and what used it goes on working."
                     : "Any program you start can read these. Clean up moves them into Ocluso, and what used them goes on working.")
                    .font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true).frame(maxWidth: .infinity, alignment: .leading)
                Button("Clean up") { nav.go(.clean) }.buttonStyle(HomeButton(strong: true))
            }
            .padding(.horizontal, 16).padding(.vertical, 12)
            ForEach(rows) { r in Hairline(); row(r, tone: Palette.amberFill) }
            if files > 0 {
                Hairline()
                sentence(Text(Fmt.count(files, "key file")).fontWeight(.semibold).foregroundColor(Palette.ink) + Text(" on this Mac that any program can read. Clean up lists \(files == 1 ? "it" : "them").").foregroundColor(Palette.soft), tone: Palette.amberFill)
                    .padding(.horizontal, 16).padding(.vertical, 10)
            }
        }
        .background(Palette.box, in: HomeTiles.shape)
        .overlay(HomeTiles.shape.strokeBorder(Palette.separator))
    }

    /// What else the report found: sign-ins that tools keep for themselves, copies, history. Each says what puts it right.
    private func elsewhere(_ rows: [Finding], places: [Full.Place]) -> some View {
        let n = places.filter { !Self.counted.contains($0.id) && $0.temporary != true }.reduce(0) { $0 + $1.keys }
        return VStack(spacing: 0) {
            Text(n == 0 ? "Temporary keys, which end by themselves." : "The report also found \(n) in other places: sign-ins that tools keep for themselves, copies and history.")
                .font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true).frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 16).padding(.vertical, 12)
            ForEach(rows) { r in Hairline(); row(r, tone: r.place.temporary == true ? Palette.track : Palette.amberFill) }
        }
        .background(Palette.box, in: HomeTiles.shape)
        .overlay(HomeTiles.shape.strokeBorder(Palette.separator))
    }

    /// A dot and one sentence.
    private func sentence(_ words: Text, tone: Color) -> some View {
        HStack(spacing: 12) {
            Circle().fill(tone).frame(width: 9, height: 9).accessibilityHidden(true)
            words.font(.ui(size: 13)).lineLimit(2).fixedSize(horizontal: false, vertical: true).frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    /// One file: what is in it and where, then who else can read it and the command that puts it right.
    private func row(_ f: Finding, tone: Color) -> some View {
        let r = f.item, login = f.place.id == "programs" || f.place.id == "kubernetes"
        let names = (r.names ?? []).map { Outside.text($0, max: 60) } // set apart by their weight, so they need no quotes
        let what = names.isEmpty ? Fmt.count(r.keys, login ? "login" : "key") : names.prefix(3).joined(separator: ", ") + (names.count > 3 ? " and \(names.count - 3) more" : "")
        let name = Text(what).font(names.isEmpty || login ? .ui(size: 13, weight: .semibold) : .mono(size: 13, weight: .semibold)).foregroundColor(Palette.ink)
        let place = Text(" in " + Outside.name(Folder.short(r.where), max: 80)).foregroundColor(Palette.soft)
        return VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 12) {
                sentence(name + place, tone: tone).help(Folder.short(r.where))
                if nav.width >= 900 { Text(Self.kind(f.place)).font(.ui(size: 11.5)).foregroundStyle(Palette.faint).lineLimit(1).fixedSize().help(Outside.name(f.place.title, max: 120)) }
            }
            VStack(alignment: .leading, spacing: 4) {
                if r.others_can_read == true { SaidLine(text: "Other users of this Mac can read it." + (r.keep_out.map { " Keep them out: \(Outside.text($0, max: 200))" } ?? ""), warn: true, command: Fix.command(r.keep_out)) }
                if let n = r.note, !n.isEmpty { SaidLine(text: KeyWords.sentence(Outside.text(n, max: 300))) }
                // A fix that is advice ("if nothing uses this copy, delete it") is said in words; only a command is copied.
                let c = Fix.command(r.fix, given: r.fix_command)
                if let fix = r.fix, !fix.isEmpty, fix != c { SaidLine(text: KeyWords.sentence(Outside.text(fix, max: 300)), command: c.flatMap { fix.contains($0) ? $0 : nil }) }
                if let c, r.fix?.contains(c) != true || r.fix == c { SaidLine(text: "Fix: \(Outside.text(c, max: 200))", command: c) }
            }
            .padding(.leading, 21)
        }
        .padding(.horizontal, 16).padding(.vertical, 10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .contain)
    }

    /// What the report's numbers say needs you besides files: keys past their time, and agents without a guard.
    @ViewBuilder private var needs: some View {
        let late = sum?.overdue_keys ?? 0, off = max((sum?.ai_agents ?? 0) - (sum?.ai_agents_guarded ?? 0), 0)
        if late > 0 || off > 0 {
            VStack(spacing: 0) {
                if late > 0 {
                    need(Fmt.count(late, "key"), late == 1 ? "has expired, was refused or is overdue for replacing." : "have expired, were refused or are overdue for replacing.", button: "Open Keys") { nav.go(.vault) }
                }
                if off > 0 {
                    if late > 0 { Hairline() }
                    need(Fmt.count(off, "AI agent"), off == 1 ? "isn\u{2019}t guarded yet." : "aren\u{2019}t guarded yet.", button: "Open Agents") { nav.go(.integrations) }
                }
            }
            .background(Palette.box, in: HomeTiles.shape)
            .overlay(HomeTiles.shape.strokeBorder(Palette.separator))
        }
    }

    private func need(_ name: String, _ says: String, button: String, act: @escaping () -> Void) -> some View {
        HStack(spacing: 12) {
            sentence(Text(name).fontWeight(.semibold).foregroundColor(Palette.ink) + Text(" " + says).foregroundColor(Palette.soft), tone: Palette.amberFill)
            Button(button, action: act).buttonStyle(HomeButton()).accessibilityLabel("\(button): \(name) \(says)")
        }
        .padding(.horizontal, 16).padding(.vertical, 6).frame(minHeight: S(48))
        .accessibilityElement(children: .contain)
    }

    // MARK: What is fine

    /// A quieter box: what the report counted and found nothing wrong with. No button in it.
    @ViewBuilder private func fine(_ f: Full) -> some View {
        let lines = fineLines(f)
        if !lines.isEmpty {
            VStack(alignment: .leading, spacing: 7) {
                ForEach(lines, id: \.self) { l in
                    HStack(alignment: .firstTextBaseline, spacing: 10) {
                        Image(systemName: "checkmark").font(.ui(size: 10, weight: .bold)).foregroundStyle(Palette.green).frame(width: 11).accessibilityHidden(true)
                        Text(l).font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
            .padding(.horizontal, 16).padding(.vertical, 12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .overlay(HomeTiles.shape.strokeBorder(Palette.separator))
            .accessibilityElement(children: .combine).accessibilityLabel("What is fine: " + lines.joined(separator: " "))
        }
    }

    private func fineLines(_ f: Full) -> [String] {
        var out: [String] = []
        if let s = sum {
            if let n = s.stored_keys, n > 0, (s.overdue_keys ?? 0) == 0 { out.append("\(Fmt.count(n, "key")) kept in Ocluso. None has expired, was refused or is overdue for replacing.") }
            if let a = s.ai_agents, a > 0, s.ai_agents_guarded == a { out.append(a == 1 ? "The AI agent here is guarded." : "All \(a) AI agents here are guarded.") }
        }
        let removed = f.removed_keys ?? sum?.removed_keys ?? 0
        if removed > 0 { out.append("\(Fmt.count(removed, "key")) taken out of files so far.") }
        let clean = (f.places ?? []).filter { $0.keys == 0 }.compactMap { Self.looked[$0.id] }
        if !clean.isEmpty { out.append("Nothing found in " + clean.formatted(.list(type: .and)) + ".") }
        return out
    }

    // MARK: The weeks, the numbers, the PDF

    /// Three rows, one button each. The first two open in place.
    private func more(_ f: Full) -> some View {
        let w = preview?.2 ?? Self.previewWeeks ?? Self.weeks()
        return VStack(spacing: 0) {
            line("weeks", "Over 12 weeks", Self.weeksSay(w), button: w.count > 1 ? "Show" : nil) { chart(w) }
            Hairline()
            line("numbers", "The numbers", "Numbers only: no key, name, file, folder or computer. The same as ocluso report --summary.", button: "Show") { numbers }
            Hairline()
            line("pdf", "Save it", "One page: the counts, the weeks and those numbers.", button: "Save as PDF\u{2026}", act: { savePDF() }) { EmptyView() }
        }
        .background(Palette.box, in: HomeTiles.shape)
        .overlay(HomeTiles.shape.strokeBorder(Palette.separator))
    }

    /// "In plain text: 14 on 3 Oct, 7 now." The report's own count, which has sign-ins in it too.
    static func weeksSay(_ w: [Week]) -> String {
        guard w.count > 1, let a = w.first, let b = w.last else { return "The report\u{2019}s counts are kept by week, from this week on." }
        return "The report counted \(a.plain) in plain text on \(a.at.formatted(.dateTime.day().month(.abbreviated))) and \(b.plain) now. In Ocluso: \(a.stored) then, \(b.stored) now."
    }

    private func line<Inside: View>(_ id: String, _ title: String, _ says: String, button: String?, act: (@MainActor () -> Void)? = nil, @ViewBuilder inside: () -> Inside) -> some View {
        let isOpen = open == id, wide = nav.width >= 900
        return VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: wide ? .center : .top, spacing: 12) {
                let name = Text(title).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink)
                let words = Text(says).font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
                if wide { name.frame(width: S(170), alignment: .leading); words.frame(maxWidth: .infinity, alignment: .leading) }
                else { VStack(alignment: .leading, spacing: 2) { name; words }.frame(maxWidth: .infinity, alignment: .leading) }
                if let button {
                    Button(isOpen ? "Close" : button) { if let act { act() } else { withMotion { open = isOpen ? nil : id } } }
                        .buttonStyle(HomeButton()).disabled(full == nil).accessibilityLabel("\(isOpen ? "Close" : button), \(title)")
                }
            }
            .padding(.horizontal, 16).padding(.vertical, 8).frame(minHeight: S(48))
            if isOpen { inside().padding(.horizontal, 16).padding(.bottom, 16).transition(.opacity) }
        }
        .accessibilityElement(children: .contain)
    }

    /// 12 weeks of the report's count against what is stored. Opened from its row.
    private func chart(_ w: [Week]) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            let most = CGFloat(max(1, w.map { max($0.plain, $0.stored) }.max() ?? 1))
            DrawnIn { t in
                HStack(alignment: .bottom, spacing: 8) {
                    ForEach(0..<12, id: \.self) { i in
                        let x = i >= 12 - w.count ? w[i - (12 - w.count)] : nil
                        HStack(alignment: .bottom, spacing: 2) {
                            RoundedRectangle(cornerRadius: 2).fill(x == nil ? Palette.track : Palette.amberFill).frame(width: 9, height: x.map { max(2, CGFloat($0.plain) / most * 70 * t) } ?? 2)
                            RoundedRectangle(cornerRadius: 2).fill(x == nil ? Palette.track : Palette.mintFill).frame(width: 9, height: x.map { max(2, CGFloat($0.stored) / most * 70 * t) } ?? 2)
                        }
                        .frame(maxWidth: .infinity)
                        .help(x.map { "\($0.at.formatted(.dateTime.day().month())): \($0.plain) in plain text, \($0.stored) in Ocluso" } ?? "")
                    }
                }
                .frame(height: 72, alignment: .bottom)
            }
            .accessibilityElement().accessibilityLabel("Keys in plain text and in Ocluso, by week").accessibilityValue(w.map { "\($0.at.formatted(.dateTime.day().month())): \($0.plain) plain, \($0.stored) stored" }.joined(separator: "; "))
            HStack(spacing: 14) {
                HStack(spacing: 5) { RoundedRectangle(cornerRadius: 2).fill(Palette.amberFill).frame(width: 8, height: 8); Text("in plain text") }
                HStack(spacing: 5) { RoundedRectangle(cornerRadius: 2).fill(Palette.mintFill).frame(width: 8, height: 8); Text("in Ocluso") }
                Spacer()
                if let a = w.first, let b = w.last { Text("\(a.at.formatted(.dateTime.day().month(.abbreviated))) to \(b.at.formatted(.dateTime.day().month(.abbreviated)))") }
            }
            .font(.ui(size: 11.5)).foregroundStyle(Palette.faint)
        }
        .padding(14).background(Palette.window, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
    }

    /// The shareable numbers as the CLI prints them, and the button that copies them.
    private var numbers: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(sumText.isEmpty ? "\u{2026}" : sumText).font(.mono(size: 11.5)).foregroundStyle(Palette.soft).textSelection(.enabled)
                .padding(12).frame(maxWidth: .infinity, alignment: .leading).background(Palette.window, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            Button(copied ? "Copied" : "Copy") {
                NSPasteboard.general.clearContents(); NSPasteboard.general.setString(sumText, forType: .string)
                copied = true
                Task { try? await Task.sleep(for: .seconds(2)); copied = false }
            }
            .buttonStyle(HomeButton()).disabled(sumText.isEmpty).accessibilityLabel(copied ? "Copied" : "Copy the numbers")
        }
    }

    /// Where the report looked, and the way to make it look again.
    private func foot(_ f: Full) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 4) {
            Text("Looked in shell files and history, MCP settings, known sign-in files\(f.folders_looked_in.map { " and \(Fmt.count($0, "project folder"))" } ?? ""). Not the whole disk, and nothing was changed.")
                .foregroundStyle(Palette.faint).fixedSize(horizontal: false, vertical: true)
            if preview == nil {
                Button(looking ? "Looking\u{2026}" : "Look again") { Task { await load() } }.buttonStyle(.plain).foregroundStyle(Palette.mint).disabled(looking).fixedSize()
            }
        }
        .font(.ui(size: 11.5))
    }

    // MARK: Data

    private func load() async {
        failed = nil
        looking = true
        defer { looking = false }
        let r = await CLI.run(["report", "--json"], timeout: 60)
        guard let f = r.json(Full.self) else { if full == nil { failed = r.message }; return }
        full = f
        let s = await CLI.run(["report", "--summary", "--json"], timeout: 60)
        sum = s.json(Summary.self)
        if sum != nil, let obj = try? JSONSerialization.jsonObject(with: Data(s.stdout.utf8)), let d = try? JSONSerialization.data(withJSONObject: obj, options: [.prettyPrinted, .sortedKeys]) {
            sumText = String(decoding: d, as: UTF8.self)
        }
        Self.record(plain: f.total, stored: sum?.stored_keys ?? 0)
    }

    private static let key = "reportWeeks"
    static func weeks() -> [Week] {
        (UserDefaults.standard.data(forKey: key).flatMap { try? JSONDecoder().decode([Week].self, from: $0) } ?? []).suffix(12)
    }
    private static func record(plain: Int, stored: Int) {
        let cal = Calendar(identifier: .iso8601), now = Date()
        let id = "\(cal.component(.yearForWeekOfYear, from: now))-\(cal.component(.weekOfYear, from: now))"
        var w = weeks().filter { $0.id != id }
        w.append(Week(id: id, plain: plain, stored: stored, at: now))
        UserDefaults.standard.set(try? JSONEncoder().encode(Array(w.suffix(12))), forKey: key)
    }

    // MARK: PDF

    @MainActor private func savePDF() {
        guard let f = full else { return }
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "ocluso-report-\(Date().formatted(.iso8601.year().month().day())).pdf"
        panel.allowedContentTypes = [.pdf]
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let p = store.plainKeys
        Self.writePDF(movable: p.shell + p.env + p.mcp + p.files, total: f.total, sum: sum, weeks: Self.weeks(), text: sumText, to: url)
    }

    /// The PDF's line of counts. It states both numbers: the keys Ocluso can move, which is the page's headline and
    /// what Clean up and Home count, and everything the report found, which the numbers below it hold.
    static func pdfCounts(movable: Int, total: Int, sum: Summary?) -> String {
        let plain = total > movable
            ? "\(Fmt.count(movable, "key")) in plain text that Ocluso can move (\(total) found in all, counting sign-ins that tools keep for themselves, copies and history)"
            : "\(total) in plain text"
        return "\(plain) \u{00B7} \(sum?.stored_keys ?? 0) in Ocluso \u{00B7} \(sum?.removed_keys ?? 0) taken out of files \u{00B7} \(sum?.ai_agents_guarded ?? 0) of \(sum?.ai_agents ?? 0) AI agents guarded"
    }

    /// The page Save as PDF writes, to a file. Apart from the panel that asks where, this is all of it.
    @MainActor static func writePDF(movable: Int, total: Int, sum: Summary?, weeks: [Week], text: String, to url: URL) {
        let renderer = ImageRenderer(content: PDFSheet(counts: pdfCounts(movable: movable, total: total, sum: sum), weeks: weeks, text: text))
        renderer.render { size, draw in
            var box = CGRect(origin: .zero, size: size)
            guard let pdf = CGContext(url as CFURL, mediaBox: &box, nil) else { return }
            pdf.beginPDFPage(nil); draw(pdf); pdf.endPDFPage(); pdf.closePDF()
        }
    }
}

/// What Save as PDF writes: the counts and the shareable JSON, on white.
private struct PDFSheet: View {
    let counts: String
    let weeks: [ReportPage.Week]
    let text: String
    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("ocluso report").font(.ui(size: 24, weight: .bold))
            Text(Date().formatted(date: .long, time: .shortened)).font(.ui(size: 11.5)).foregroundStyle(.secondary)
            Text(counts).font(.ui(size: 13)).fixedSize(horizontal: false, vertical: true)
            if weeks.count > 1 { Text("By week: " + weeks.map { "\($0.at.formatted(.dateTime.day().month())): \($0.plain) plain, \($0.stored) stored" }.joined(separator: " · ")).font(.ui(size: 11.5)) }
            Text(text).font(.ui(size: 11.5, design: .monospaced))
            Text("Numbers only: no key, name, file, folder or computer. The same as ocluso report --summary.").font(.ui(size: 10)).foregroundStyle(.secondary)
        }
        .padding(40).frame(width: 612, alignment: .leading).background(.white).foregroundStyle(.black)
        .environment(\.colorScheme, .light)
    }
}
