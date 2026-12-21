import SwiftUI

/// Search (APP_DESIGN.md §11, canvas "Extras · search"): a panel under the toolbar's field, never a page that
/// takes over. Keys, folders, agents, things to do and activity; an empty field shows what was open lately and a
/// few things to do. A pasted key is recognised, never searched, shown or kept.
struct SearchPopover: View {
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    var preview = false // for renders: no field to take the keyboard

    var body: some View {
        let groups = nav.groups, selected = nav.selected
        VStack(alignment: .leading, spacing: 0) {
            if nav.searchFolded { field.padding(.bottom, 4) }
            if let c = nav.caught { paste(c) }
            if groups.isEmpty, nav.caught == nil {
                (Text("Nothing found. ").foregroundColor(Palette.soft) + Text("Paste a key to add it.").foregroundColor(Palette.faint))
                    .font(.ui(size: 13)).padding(.horizontal, 10).padding(.top, 14).padding(.bottom, 12)
            }
            ForEach(groups) { g in
                Text(g.title.uppercased()).font(.ui(size: 10.5, weight: .semibold)).tracking(0.4).foregroundStyle(Palette.faint)
                    .padding(.horizontal, 10).padding(.top, 8).padding(.bottom, 3).accessibilityAddTraits(.isHeader)
                ForEach(g.items, id: \.self) { i in SearchRow(item: i, selected: i == selected, replacing: nav.caught != nil) }
            }
            HStack(spacing: 14) {
                Text("↑↓ move"); Text("↩ open"); Text("Esc close")
                Spacer(minLength: 0)
            }
            .font(.ui(size: 11)).foregroundStyle(Palette.faint)
            .padding(.horizontal, 10).padding(.top, 8).padding(.bottom, 4)
            .overlay(alignment: .top) { Palette.separator.frame(height: 1) }
            .padding(.top, 4)
            .accessibilityHidden(true)
        }
        .padding(6)
        .frame(width: min(440, max(300, nav.width - 40)))
        .background(Palette.raised, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(Palette.separator))
        .shadow(color: .black.opacity(0.28), radius: 18, y: 10)
        .accessibilityElement(children: .contain).accessibilityLabel("Search results")
    }

    /// Where the toolbar has no room for the field, it is here.
    private var field: some View {
        HStack(spacing: 8) {
            Image(systemName: "magnifyingglass").font(.system(size: 11, weight: .semibold)).foregroundStyle(Palette.faint).accessibilityHidden(true)
            if preview { Text(nav.query.isEmpty ? nav.searchPrompt : nav.query).font(.ui(size: 13)).foregroundStyle(Palette.soft); Spacer() }
            else { SearchField(text: $nav.query, prompt: nav.searchPrompt, focus: nav.focusSearch).frame(height: 18) }
            Text("⌘F").font(.ui(size: 11)).foregroundStyle(Palette.faint)
        }
        .padding(.horizontal, 10).frame(height: 30)
        .background(Palette.field, in: RoundedRectangle(cornerRadius: 7, style: .continuous))
    }

    private func paste(_ c: Nav.Caught) -> some View {
        HStack(spacing: 10) {
            (Text(c.label.map { "Looks like \(Self.article($0)) \($0) key. " } ?? "Looks like a key. ") + Text("It isn\u{2019}t searched or kept until you add it.").foregroundColor(Palette.soft))
                .font(.ui(size: 13)).foregroundStyle(Palette.ink).fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
            Button(c.name.map { "Add as \($0)" } ?? "Add\u{2026}") { nav.addCaught() }.buttonStyle(MintButton()).lineLimit(1).fixedSize()
        }
        .padding(10)
        .background(Palette.mintBg, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(Palette.mintEdge))
        .padding(.vertical, 4)
    }
    static func article(_ s: String) -> String { "AEIOU".contains(s.prefix(1).uppercased()) ? "an" : "a" }
}

/// One thing found: an icon, its name, and a word on it at the end.
private struct SearchRow: View {
    let item: Nav.Item
    let selected: Bool
    var replacing = false
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @State private var over = false

    var body: some View {
        let l = look
        Button { nav.openFound(item) } label: {
            HStack(spacing: 10) {
                Image(systemName: l.icon).font(.ui(size: 12)).foregroundStyle(selected ? Palette.onMint : Palette.faint).frame(width: 18)
                Text(l.title).font(l.mono ? .mono(size: 12.5) : .ui(size: 13)).lineLimit(1).truncationMode(.middle)
                Spacer(minLength: 8)
                Text(l.sub).font(.ui(size: 12)).foregroundStyle(selected ? Palette.onMint : l.warn ? Palette.amber : Palette.faint).lineLimit(1).layoutPriority(1)
            }
            .foregroundStyle(selected ? Palette.onMint : Palette.ink)
            .padding(.horizontal, 10).frame(minHeight: S(31))
            .background(selected ? Palette.mintFill : over ? Palette.field : .clear, in: RoundedRectangle(cornerRadius: 6, style: .continuous))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain).onHover { over = $0 }
        .contextMenu { if case .key(let n) = item, let t = store.tokens.first(where: { $0.name == n }) { MenuItems(entries: nav.actions(t)) } }
        .accessibilityLabel(l.sub.isEmpty ? l.title : "\(l.title), \(l.sub)").accessibilityAddTraits(selected ? [.isButton, .isSelected] : .isButton)
    }

    private var look: (icon: String, title: String, sub: String, mono: Bool, warn: Bool) {
        switch item {
        case .key(let n):
            guard let t = store.tokens.first(where: { $0.name == n }) else { return ("key", n, "", true, false) }
            if replacing { return ("key", n, "replace it with this?", true, false) }
            if t.needsAttention { return ("key", n, KeyWords.short(t), true, true) }
            return ("key", n, ([KeyWords.providerName(t)].compactMap { $0 } + [(t.commands ?? []).prefix(3).joined(separator: " ")]).filter { !$0.isEmpty }.joined(separator: " \u{00B7} "), true, false)
        case .folder(let f): return ("folder", Folder.short(f), store.knownFolders.first { $0.folder == f }.map { Fmt.count($0.keys.count, "key") } ?? "", true, false)
        case .command(let c): return (nav.commands.first { $0.title == c }?.symbol ?? "return", c, nav.commands.first { $0.title == c }?.shortcut ?? "", false, false)
        case .task(let id):
            guard let t = store.tasks.first(where: { $0.id == id }) else { return ("arrow.up.right", "", "", true, false) }
            let e = t.entries.first
            return ("arrow.up.right", e?.command.map { ConversationPage.short($0, max: 60) } ?? t.title, [e?.tokens?.first, Fmt.ago(t.last)].compactMap { $0 }.joined(separator: " \u{00B7} "), true, false)
        case .tool(let id):
            let t = store.tools.first { $0.id == id }
            return (id == "shell" ? "terminal" : "sparkles", id == "shell" ? "Terminal" : t?.name ?? id, IntegrationWords.tool(t?.status ?? ""), false, ["partial", "missing"].contains(t?.status ?? ""))
        case .server(let id):
            let s = store.integrations?.mcp_servers?.first { $0.id == id }
            let at = s?.folder.flatMap { $0.isEmpty ? nil : Folder.name($0) } ?? s?.appName
            return ("server.rack", [s?.title, at].compactMap { $0 }.joined(separator: " \u{00B7} "), IntegrationWords.server(s?.status ?? ""), false, s?.status == "exposed")
        case .health: return ("gearshape", "Your setup", "\(Fmt.count(store.problems.count, "thing")) to fix", false, true)
        default: return ("circle", "", "", false, false)
        }
    }
}
