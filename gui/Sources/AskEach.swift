import SwiftUI

/// "Ask each time" (#66): in a folder you chose, or in scratch folders, every AI agent asks for Touch ID at each
/// use of any key. You in a terminal aren't asked, no approval lasts, and agents can't turn it off.
/// Mirrors the part of `ocluso lock --list --json` that says where.
struct AskEachList: Decodable, Equatable {
    var agents_each: [String]?
    var agents_scratch: Bool?
    var scratch_folders: [String]?

    static func load() async -> AskEachList? { await CLI.run(["lock", "--list", "--json"], timeout: 10).json() }

    /// The chosen folder that holds this one, if any. Both are full paths.
    func folder(_ full: String) -> String? {
        (agents_each ?? []).filter { full == $0 || full.hasPrefix($0 + "/") }.max { $0.count < $1.count }
    }
    /// What `lock --scratch --agents` covers.
    func scratch(_ full: String) -> Bool {
        (scratch_folders ?? ["/tmp", "/private/tmp", "/var/tmp", "/var/folders", "/private/var/folders"]).contains { full == $0 || full.hasPrefix($0 + "/") }
    }

    /// Turns it on or off for one place: a folder (full path), or nil for the scratch folders.
    /// On needs no question; off asks for Touch ID, as lowering a level does.
    static func args(_ folder: String?, on: Bool) -> [String] {
        ["lock"] + (folder.map { [$0] } ?? ["--scratch"]) + ["--agents"] + (on ? [] : ["--off"])
    }
}

/// One place on the agent's page: a project or folder it worked in, or the scratch folders together.
struct AskEachPlace: Identifiable, Hashable {
    var id: String { folder ?? "scratch" }
    var folder: String? // full path; nil = the scratch folders
    var uses: Int       // by this agent today
    var on: Bool
    var title: String { folder.map(Folder.name) ?? "Temporary folders" }
    var path: String { folder.map(Folder.short) ?? "/tmp and the like" }

    /// Today's conversations of one agent, by place, busiest first; places that already ask come too.
    static func from(_ talks: [LaneData], roots: [String], list: AskEachList?) -> [AskEachPlace] {
        var uses: [String: Int] = [:] // "" = scratch
        for l in talks where !l.folder.isEmpty {
            let full = Folder.full(l.folder)
            if list?.scratch(full) ?? Lanes.isScratch(full) { uses["", default: 0] += l.total; continue }
            // The chosen folder it is in, else its project.
            let key = list?.folder(full) ?? Folder.full(Lanes.folder(of: l.folder, roots: roots))
            uses[key, default: 0] += l.total
        }
        if list?.agents_scratch == true { uses["", default: 0] += 0 }
        for f in list?.agents_each ?? [] { uses[f, default: 0] += 0 }
        return uses.map { k, n in
            AskEachPlace(folder: k.isEmpty ? nil : k, uses: n, on: k.isEmpty ? list?.agents_scratch == true : list?.agents_each?.contains(k) == true)
        }
        .sorted { ($0.uses, $1.title) > ($1.uses, $0.title) }
    }
}

/// The section on an agent's page: where it worked today, and a switch per place.
struct AskEachSection: View {
    let actor: String
    let talks: [LaneData]
    @EnvironmentObject var store: TokenStore
    @State private var list: AskEachList?
    @State private var working: String?
    @State private var error: String?

    var body: some View {
        AskEachRows(places: AskEachPlace.from(talks, roots: store.roots, list: list), agent: Agents.label(actor), working: working, error: error) { p, on in
            Task { await set(p, on: on) }
        }
        .task { list = await AskEachList.load() }
    }

    private func set(_ p: AskEachPlace, on: Bool) async {
        working = p.id
        defer { working = nil }
        let r = await store.perform(AskEachList.args(p.folder, on: on))
        error = r.ok ? nil : r.message
        list = await AskEachList.load()
    }
}

/// The rows themselves, without the CLI, so they can be drawn with made-up places.
struct AskEachRows: View {
    let places: [AskEachPlace]
    let agent: String
    var working: String?
    var error: String?
    let set: (AskEachPlace, Bool) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                Text("Where it works").font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).accessibilityAddTraits(.isHeader)
                InfoDot("With Ask each time, every AI agent working there asks for Touch ID at each use of any key, and no approval lasts. You in a terminal aren't asked. Turning it off takes Touch ID.")
            }
            if places.isEmpty {
                Text("\(agent) used no key in a folder today.").font(.ui(size: 13)).foregroundStyle(Palette.faint)
            } else {
                VStack(spacing: 0) {
                    ForEach(Array(places.enumerated()), id: \.element.id) { i, p in
                        row(p).overlay(alignment: .top) { if i > 0 { Palette.separator.frame(height: 1) } }
                    }
                }
                .background(Palette.card.fill(Palette.box))
                .overlay(Palette.card.strokeBorder(Palette.separator))
            }
            if let e = error { InlineError(text: e) }
        }
    }

    private func row(_ p: AskEachPlace) -> some View {
        HStack(spacing: 12) {
            Image(systemName: p.folder == nil ? "clock.arrow.circlepath" : "folder").font(.ui(size: 13)).foregroundStyle(Palette.soft).frame(width: 16).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 1) {
                Text(p.title).font(p.folder == nil ? .ui(size: 13, weight: .semibold) : .mono(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.middle)
                Text(p.path).font(.ui(size: 11.5)).foregroundStyle(Palette.faint).lineLimit(1).truncationMode(.middle)
            }
            Spacer(minLength: 8)
            Text(p.uses == 0 ? "not today" : Fmt.count(p.uses, "use") + " today").font(.ui(size: 11.5)).foregroundStyle(Palette.faint).fixedSize()
            HStack(spacing: 8) {
                Spacer(minLength: 0)
                if working == p.id { ProgressView().controlSize(.small) }
                else if p.on {
                    StateChip(text: "Asks each time")
                    Button("Stop") { set(p, false) }.buttonStyle(LinkButton(quiet: true)).help("AI agents get keys here as before. Asks for Touch ID")
                } else {
                    Button("Ask each time") { set(p, true) }.buttonStyle(HomeButton())
                        .help("Every AI agent here asks for Touch ID at each use of a key")
                }
            }
            .frame(width: S(180), alignment: .trailing)
            .disabled(working != nil)
        }
        .padding(.horizontal, 14).padding(.vertical, 9)
        .accessibilityElement(children: .contain)
    }
}

/// On a project's page: one switch for the whole project.
struct AskEachProject: View {
    let folder: String // short
    @EnvironmentObject var store: TokenStore
    @State private var list: AskEachList?
    @State private var working = false
    @State private var error: String?

    var body: some View {
        let full = Folder.full(folder)
        let on = list?.agents_each?.contains(full) == true
        let inside = on ? nil : list?.folder(full) // asks already, from a folder above
        HStack(spacing: 8) {
            if working { ProgressView().controlSize(.small) }
            if let up = inside {
                StateChip(text: "Agents ask each time").help("Set on \(Folder.short(up))")
            } else if on {
                StateChip(text: "Agents ask each time")
                Button("Stop") { Task { await set(full, false) } }.buttonStyle(LinkButton(quiet: true)).disabled(working)
                    .help("AI agents get keys here as before. Asks for Touch ID")
            } else if list != nil {
                Button("Make agents ask each time") { Task { await set(full, true) } }.buttonStyle(HomeButton()).disabled(working)
                    .help("Every AI agent in this project asks for Touch ID at each use of a key. You in a terminal aren't asked")
            }
        }
        .popover(isPresented: Binding(get: { error != nil }, set: { if !$0 { error = nil } })) {
            Text(error ?? "").font(.ui(size: 13)).foregroundStyle(Palette.ink).fixedSize(horizontal: false, vertical: true).padding(14).frame(width: 300, alignment: .leading)
        }
        .task { list = await AskEachList.load() }
    }

    private func set(_ full: String, _ on: Bool) async {
        working = true
        defer { working = false }
        let r = await store.perform(AskEachList.args(full, on: on))
        error = r.ok ? nil : r.message
        list = await AskEachList.load()
    }
}
