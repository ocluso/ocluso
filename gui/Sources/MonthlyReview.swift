import SwiftUI

/// The monthly review on Agents, from `ocluso review --json`: approvals, keys and agents nothing used for a
/// month, open windows, and agents that get keys in temporary folders without asking. Each has its action
/// and Keep (leave it out for 90 days); Tidy all runs every action; Done says you are through for the month.
struct MonthlyReview: View {
    @EnvironmentObject var store: TokenStore
    /// With nothing to tidy, say so in one line. Without it, nothing shows then.
    var quiet = false
    /// Made-up items, for pictures: nothing is asked of the CLI.
    var preview: Review?
    @State private var review: Review?
    @State private var open = false // opens by itself when the review is due
    @State private var settled: [String: String] = [:] // id -> what was done
    @State private var working = false
    @State private var error: String?

    struct Review: Decodable {
        struct Item: Decodable, Identifiable {
            var id: String; var kind: String; var what: String; var why: String
            var command: String?; var argv: [String]?; var action: String?
        }
        var items: [Item]; var kept: Int?; var next_review: Date?; var due: Bool?
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            if let r = review, !r.items.isEmpty || (r.due == true && !quiet) {
                let left = r.items.filter { settled[$0.id] == nil }
                VStack(alignment: .leading, spacing: 8) {
                    Button { open.toggle() } label: {
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                Text("Monthly review · " + (left.isEmpty ? "all done" : "\(left.count) to look at")).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink)
                                Image(systemName: open ? "chevron.down" : "chevron.right").font(.ui(size: 10, weight: .semibold)).foregroundStyle(Palette.faint)
                            }
                            Text("What nothing used lately, and access still open." + (r.due == true ? "" : next(r).map { " " + $0 } ?? ""))
                                .font(.ui(size: 11.5)).foregroundStyle(Palette.faint).fixedSize(horizontal: false, vertical: true)
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain).accessibilityLabel(open ? "Fold the monthly review" : "Open the monthly review")
                    if open {
                        VStack(spacing: 0) {
                            ForEach(Array(r.items.enumerated()), id: \.element.id) { i, item in
                                row(item).overlay(alignment: .top) { if i > 0 { Palette.separator.frame(height: 1) } }
                            }
                            Palette.separator.frame(height: 1)
                            HStack(spacing: 10) {
                                if let e = error { InlineError(text: e) }
                                else { Text([next(r) ?? (left.isEmpty ? "Nothing to tidy." : ""), (r.kept ?? 0) > 0 ? "\(r.kept ?? 0) kept for later." : ""].filter { !$0.isEmpty }.joined(separator: " ")).font(.ui(size: 13)).foregroundStyle(Palette.faint) }
                                Spacer()
                                if working { ProgressView().controlSize(.small) }
                                if !left.isEmpty, left.contains(where: { $0.argv != nil }) {
                                    Button("Tidy all \(left.count)") { Task { for i in left { await act(i) } } }.buttonStyle(PillButton()).disabled(working)
                                }
                                Button("Done for this month") { Task { await done() } }.buttonStyle(MintButton()).disabled(working)
                            }
                            .padding(.horizontal, 14).padding(.vertical, 10)
                        }
                        .background(Palette.card.fill(Palette.box))
                        .overlay(Palette.card.strokeBorder(Palette.separator))
                    }
                }
            } else if quiet, let r = review {
                HStack(spacing: 4) {
                    Text("Monthly review: nothing to tidy." + (r.next_review.flatMap { $0 > Date() ? $0 : nil }.map { " Next on \($0.formatted(.dateTime.day().month(.wide)))." } ?? ""))
                        .foregroundStyle(Palette.faint)
                    if r.due == true {
                        Button("Done for this month") { Task { await done() } }.buttonStyle(.plain).foregroundStyle(Palette.mint).disabled(working)
                            .help("Ocluso looks again in a month")
                    }
                    if let e = error { InlineError(text: e) }
                }
                .font(.ui(size: 11.5))
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .task { if let p = preview { review = p; open = p.due == true } else { await load(); open = review?.due == true } }
    }

    /// "Next review on 18 January." while that is still to come.
    private func next(_ r: Review) -> String? {
        r.next_review.flatMap { $0 > Date() ? $0 : nil }.map { "Next review on \($0.formatted(.dateTime.day().month(.wide)))." }
    }

    /// What a row says once its button worked: "Taken back", "Closed".
    static func doneWords(_ i: Review.Item) -> String {
        switch i.action {
        case "Take back": "Taken back"
        case "Delete": "Deleted from ocluso"
        case "Close": "Closed"
        case "Disconnect": "Disconnected"
        default: "Done"
        }
    }

    private func row(_ i: Review.Item) -> some View {
        HStack(alignment: .center, spacing: 12) {
            VStack(alignment: .leading, spacing: 3) {
                Text(i.what).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink)
                Text(i.why).font(.ui(size: 11.5)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
                if let c = i.command, settled[i.id] == nil { Text(c).font(.ui(size: 11.5, design: .monospaced)).foregroundStyle(Palette.faint).textSelection(.enabled) }
            }
            Spacer(minLength: 10)
            if let s = settled[i.id] {
                Text(s == "Done" ? Self.doneWords(i) : s).font(.ui(size: 13, weight: .medium)).foregroundStyle(s.hasPrefix("Kept") ? Palette.faint : Palette.green)
            } else {
                Button("Keep") { Task { await keep(i) } }.buttonStyle(PillButton()).disabled(working).help("It's fine: leave it out of the review for 90 days")
                if i.argv != nil { Button(i.action ?? "Tidy") { Task { await act(i) } }.buttonStyle(MintButton()).disabled(working) }
            }
        }
        .padding(.horizontal, 14).padding(.vertical, 11)
    }

    private func load() async {
        review = await CLI.run(["review", "--json"], timeout: 30).json()
    }

    private func act(_ i: Review.Item) async {
        guard let a = i.argv, settled[i.id] == nil else { return }
        working = true
        defer { working = false }
        let r = await store.perform(a)
        if r.ok { settled[i.id] = i.kind == "scratch" ? "Asks each time now" : "Done"; error = nil } else { error = r.message }
    }

    private func keep(_ i: Review.Item) async {
        working = true
        defer { working = false }
        let r = await store.perform(["review", "--keep", i.id])
        if r.ok { settled[i.id] = "Kept, asked again in 90 days"; error = nil } else { error = r.message }
    }

    private func done() async {
        working = true
        defer { working = false }
        let r = await store.perform(["review", "--done"])
        if r.ok { await load(); settled = [:] } else { error = r.message }
    }
}
