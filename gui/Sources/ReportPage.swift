import SwiftUI
import UniformTypeIdentifiers

/// Keys → Report, as the canvas's Reports board draws it: how many keys are still in plain text, the counts,
/// where they are, 12 weeks of plain against stored, and the numbers to share (`ocluso report [--summary]`).
/// It reads only. The weekly history is kept by the app: counts, never names.
struct ReportPage: View {
    var preview: (Full, Summary, [Week])? // the previews' numbers, instead of the CLI's
    @ObservedObject private var nav = Nav.shared
    @State private var full: Full?
    @State private var sum: Summary?
    @State private var sumText = ""
    @State private var failed: String?
    @State private var copied = false

    struct Full: Decodable {
        struct Place: Decodable, Identifiable { struct Item: Decodable, Hashable { var `where`: String; var names: [String]?; var keys: Int; var others_can_read: Bool?; var keep_out: String?; var fix: String?; var note: String? }; var id: String; var title: String; var keys: Int; var items: [Item]?; var fix: String? }
        var total: Int; var places: [Place]?; var removed_keys: Int?
    }
    struct Summary: Decodable { var plain_text_keys: Int; var removed_keys: Int?; var stored_keys: Int?; var overdue_keys: Int?; var ai_agents: Int?; var ai_agents_guarded: Int? }
    struct Week: Codable, Hashable { var id: String; var plain: Int; var stored: Int; var at: Date }

    var body: some View {
        Scroll {
            VStack(alignment: .leading, spacing: 20) {
                if let f = full {
                    VStack(alignment: .leading, spacing: 4) {
                        (Text(f.total == 0 ? "No key is in plain text. " : f.total == 1 ? "1 key is still in plain text. " : "\(f.total) keys are still in plain text. ").foregroundColor(Palette.ink)
                         + Text(trend(f.total)).foregroundColor(Palette.faint))
                            .font(.ui(size: 24, weight: .semibold)).accessibilityAddTraits(.isHeader)
                    }
                    tiles(f)
                    if f.total > 0 { list(f) }
                    history
                    share
                } else if let e = failed {
                    Blank(title: "The report couldn't be read", text: e) { Button("Try Again") { Task { await load() } }.buttonStyle(MainButton()) }
                } else {
                    ProgressView("Looking on this Mac…").controlSize(.small)
                }
            }
            .padding(.horizontal, 28).padding(.vertical, 20)
            .frame(maxWidth: S(1120), alignment: .leading).frame(maxWidth: .infinity)
        }
        .task { if let p = preview { full = p.0; sum = p.1; sumText = "{ \"plain_text_keys\": \(p.0.total), … }" } else { await load() } }
    }

    // MARK: Parts

    private func tiles(_ f: Full) -> some View {
        HStack(spacing: 12) {
            tile("In plain text", f.total, "any program can read them", f.total == 0 ? Palette.green : Palette.amber)
            tile("Taken out of files", f.removed_keys ?? sum?.removed_keys ?? 0, "since you started", Palette.green)
            tile("In ocluso", sum?.stored_keys ?? 0, (sum?.overdue_keys ?? 0) == 0 ? "" : "\(sum!.overdue_keys!) overdue for replacing", Palette.ink)
            tile("AI agents", sum?.ai_agents ?? 0, sum.map { ($0.ai_agents_guarded ?? 0) == ($0.ai_agents ?? 0) ? "all guarded" : "\($0.ai_agents_guarded ?? 0) guarded" } ?? "", Palette.ink)
        }
    }

    private func tile(_ k: String, _ v: Int, _ sub: String, _ tone: Color) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(k).font(.ui(size: 12)).foregroundStyle(Palette.faint)
            Text("\(v)").font(.ui(size: 24, weight: .semibold)).monospacedDigit().foregroundStyle(tone)
            Text(sub.isEmpty ? " " : sub).font(.ui(size: 11.5)).foregroundStyle(Palette.faint)
        }
        .padding(14).frame(maxWidth: .infinity, alignment: .leading)
        .background(Palette.card.fill(Palette.box)).overlay(Palette.card.strokeBorder(Palette.separator))
        .accessibilityElement(children: .combine)
    }

    private func list(_ f: Full) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .firstTextBaseline) {
                Text("Still in plain text").font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink)
                Spacer()
                MapLink(title: "Clean up") { nav.go(.clean) }
            }
            VStack(spacing: 0) {
                ForEach(Array((f.places ?? []).flatMap { p in (p.items ?? []).map { (p.title, $0) } }.enumerated()), id: \.offset) { i, r in
                    VStack(alignment: .leading, spacing: 5) {
                        HStack(alignment: .firstTextBaseline, spacing: 12) {
                            Text((r.1.names ?? []).isEmpty ? Fmt.count(r.1.keys, "key") : r.1.names!.joined(separator: "  ")).font(.system(size: 12.5, weight: .medium, design: .monospaced)).foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.tail)
                            Spacer(minLength: 8)
                            Text(Folder.short(r.1.`where`)).font(.ui(size: 12)).foregroundStyle(Palette.faint).lineLimit(1).truncationMode(.middle)
                            Text(r.0).font(.ui(size: 12)).foregroundStyle(Palette.amber).lineLimit(1).frame(width: 170, alignment: .trailing)
                        }
                        if r.1.others_can_read == true { said("Other users of this Mac can read it." + (r.1.keep_out.map { " Keep them out: \(Outside.text($0, max: 200))" } ?? ""), warn: true, command: r.1.keep_out) }
                        if let n = r.1.note, !n.isEmpty { said(KeyWords.sentence(Outside.text(n, max: 300)), warn: false, command: nil) }
                        if let f = r.1.fix, !f.isEmpty { said("Fix: \(Outside.text(f, max: 200))", warn: false, command: f) }
                    }
                    .padding(.horizontal, 14).padding(.vertical, 9)
                    .overlay(alignment: .top) { if i > 0 { Palette.separator.frame(height: 1) } }
                }
            }
            .background(Palette.card.fill(Palette.box)).overlay(Palette.card.strokeBorder(Palette.separator))
        }
    }

    /// A line under a file: what else the report says about it, and the command that puts it right.
    private func said(_ text: String, warn: Bool, command: String?) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Text(text).font(.ui(size: 12)).foregroundStyle(warn ? Palette.amber : Palette.soft).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
            Spacer(minLength: 8)
            if let c = command, !c.isEmpty {
                Button("Copy") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(c, forType: .string)
                    TokenStore.shared.succeeded("Copied. Paste it in a terminal: \(Outside.text(c, max: 200))")
                }
                .buttonStyle(.plain).font(.ui(size: 12)).foregroundStyle(Palette.mint).help("Copy the command: \(Outside.text(c, max: 400))").accessibilityLabel("Copy the command \(Outside.text(c, max: 200))")
            }
        }
    }

    private var history: some View {
        let w = preview?.2 ?? Self.weeks()
        return VStack(alignment: .leading, spacing: 8) {
            Text("Over 12 weeks").font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink)
            VStack(alignment: .leading, spacing: 8) {
                let most = CGFloat(max(1, w.map { max($0.plain, $0.stored) }.max() ?? 1))
                HStack(alignment: .bottom, spacing: 8) {
                    ForEach(0..<12, id: \.self) { i in
                        let x = i >= 12 - w.count ? w[i - (12 - w.count)] : nil
                        HStack(alignment: .bottom, spacing: 2) {
                            RoundedRectangle(cornerRadius: 2).fill(x == nil ? Palette.track : Palette.amberFill).frame(width: 9, height: x.map { max(2, CGFloat($0.plain) / most * 70) } ?? 2)
                            RoundedRectangle(cornerRadius: 2).fill(x == nil ? Palette.track : Palette.mintFill).frame(width: 9, height: x.map { max(2, CGFloat($0.stored) / most * 70) } ?? 2)
                        }
                        .frame(maxWidth: .infinity)
                        .help(x.map { "\($0.at.formatted(.dateTime.day().month())): \($0.plain) in plain text, \($0.stored) in ocluso" } ?? "")
                    }
                }
                .frame(height: 72, alignment: .bottom)
                .accessibilityElement().accessibilityLabel("Keys in plain text and in ocluso, by week").accessibilityValue(w.map { "\($0.at.formatted(.dateTime.day().month())): \($0.plain) plain, \($0.stored) stored" }.joined(separator: "; "))
                HStack(spacing: 14) {
                    HStack(spacing: 5) { RoundedRectangle(cornerRadius: 2).fill(Palette.amberFill).frame(width: 8, height: 8); Text("in plain text") }
                    HStack(spacing: 5) { RoundedRectangle(cornerRadius: 2).fill(Palette.mintFill).frame(width: 8, height: 8); Text("in ocluso") }
                    Spacer()
                    Text(w.count < 2 ? "Counts from this week on" : "\(w.first!.plain) → \(w.last!.plain) in plain text")
                }
                .font(.ui(size: 11.5)).foregroundStyle(Palette.faint)
            }
            .padding(14).background(Palette.card.fill(Palette.box)).overlay(Palette.card.strokeBorder(Palette.separator))
        }
    }

    private var share: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .firstTextBaseline) {
                Text("Share it").font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink)
                Text("Numbers only: no key, name, file, folder or computer.").font(.ui(size: 12)).foregroundStyle(Palette.faint)
                Spacer()
                Button(copied ? "Copied" : "Copy") {
                    NSPasteboard.general.clearContents(); NSPasteboard.general.setString(sumText, forType: .string)
                    copied = true
                    Task { try? await Task.sleep(for: .seconds(2)); copied = false }
                }
                .buttonStyle(PillButton()).disabled(sumText.isEmpty)
                Button("Save as PDF…") { savePDF() }.buttonStyle(PillButton()).disabled(full == nil)
            }
            Text(sumText.isEmpty ? "…" : sumText).font(.system(size: 11.5, design: .monospaced)).foregroundStyle(Palette.soft).textSelection(.enabled)
                .padding(12).frame(maxWidth: .infinity, alignment: .leading).background(Palette.field, in: RoundedRectangle(cornerRadius: 8))
        }
    }

    // MARK: Data

    private func load() async {
        failed = nil
        let r = await CLI.run(["report", "--json"], timeout: 60)
        guard let f = r.json(Full.self) else { failed = r.message; return }
        full = f
        let s = await CLI.run(["report", "--summary", "--json"], timeout: 60)
        sum = s.json(Summary.self)
        if sum != nil, let obj = try? JSONSerialization.jsonObject(with: Data(s.stdout.utf8)), let d = try? JSONSerialization.data(withJSONObject: obj, options: [.prettyPrinted, .sortedKeys]) {
            sumText = String(decoding: d, as: UTF8.self)
        }
        Self.record(plain: f.total, stored: sum?.stored_keys ?? 0)
    }

    /// "Down from 14 in October." from the first week kept.
    private func trend(_ now: Int) -> String {
        guard let first = (preview?.2 ?? Self.weeks()).first, first.plain != now, Date().timeIntervalSince(first.at) > 86_400 * 6 else { return "" }
        return (now < first.plain ? "Down from " : "Up from ") + "\(first.plain) in \(first.at.formatted(.dateTime.month(.wide)))."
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
        let renderer = ImageRenderer(content: PDFSheet(total: f.total, sum: sum, weeks: Self.weeks(), text: sumText))
        renderer.render { size, draw in
            var box = CGRect(origin: .zero, size: size)
            guard let pdf = CGContext(url as CFURL, mediaBox: &box, nil) else { return }
            pdf.beginPDFPage(nil); draw(pdf); pdf.endPDFPage(); pdf.closePDF()
        }
    }
}

/// What Save as PDF writes: the counts and the shareable JSON, on white.
private struct PDFSheet: View {
    let total: Int
    let sum: ReportPage.Summary?
    let weeks: [ReportPage.Week]
    let text: String
    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("ocluso report").font(.system(size: 22, weight: .bold))
            Text(Date().formatted(date: .long, time: .shortened)).font(.system(size: 11)).foregroundStyle(.secondary)
            Text("\(total) in plain text · \(sum?.stored_keys ?? 0) in ocluso · \(sum?.removed_keys ?? 0) taken out of files · \(sum?.ai_agents_guarded ?? 0) of \(sum?.ai_agents ?? 0) AI agents guarded").font(.system(size: 13))
            if weeks.count > 1 { Text("By week: " + weeks.map { "\($0.at.formatted(.dateTime.day().month())): \($0.plain) plain, \($0.stored) stored" }.joined(separator: " · ")).font(.system(size: 11)) }
            Text(text).font(.system(size: 11, design: .monospaced))
            Text("Numbers only: no key, name, file, folder or computer. The same as ocluso report --summary.").font(.system(size: 10)).foregroundStyle(.secondary)
        }
        .padding(40).frame(width: 612, alignment: .leading).background(.white).foregroundStyle(.black)
        .environment(\.colorScheme, .light)
    }
}
