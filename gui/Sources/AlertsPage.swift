import SwiftUI

/// Alerts (APP_DESIGN.md "More pages", canvas "Alerts"): open and answered, grouped as today (one program, key and
/// company make one alert with one answer), each with its check and the same answers as the New place page.
struct AlertsPage: View {
    @EnvironmentObject var store: TokenStore
    @ObservedObject private var watch = AlertWatch.shared
    @ObservedObject private var nav = Nav.shared
    @State private var show = "Open"
    @State private var answered: [AlertsResponse.Item]?

    var body: some View {
        let open = groups(watch.items)
        Scroll {
            VStack(alignment: .leading, spacing: 14) {
                VStack(alignment: .leading, spacing: 6) {
                    (Text("Alerts ") + Text("· \(open.isEmpty ? "none open" : "\(open.count) open")").foregroundColor(Palette.faint).fontWeight(.regular))
                        .font(.ui(size: 23, weight: .bold)).foregroundStyle(Palette.ink).accessibilityAddTraits(.isHeader)
                    Text("Hosts of one program, one key and one company make one alert, so one answer covers them all.")
                        .font(.ui(size: 13)).foregroundStyle(Palette.soft)
                }
                SettingsChoice(options: [("Open", "Open"), ("Answered", "Answered")], value: $show)
                if show == "Open" {
                    if open.isEmpty { Text("Nothing to answer. New places and first uses show up here.").font(.ui(size: 12.5)).foregroundStyle(Palette.faint) }
                    ForEach(open, id: \.first!.id) { g in card(g) }
                } else {
                    let done = (answered ?? []).filter { $0.open == false }
                    if answered == nil { ProgressView().controlSize(.small) }
                    else if done.isEmpty { Text("No alert has been answered yet.").font(.ui(size: 12.5)).foregroundStyle(Palette.faint) }
                    VStack(spacing: 0) {
                        ForEach(Array(groups(done).enumerated()), id: \.element.first!.id) { i, g in
                            if i > 0 { Rectangle().fill(Palette.separator).frame(height: 1) }
                            answeredRow(g)
                        }
                    }
                    .background(Palette.box, in: Palette.card).overlay(Palette.card.strokeBorder(Palette.separator))
                    .opacity(done.isEmpty ? 0 : 1)
                }
                HStack(spacing: 4) {
                    Text("Ocluso learned for three days before the first alert, and only sees what goes through it.").foregroundStyle(Palette.faint)
                    SettingsLink { Text("Alert settings").foregroundStyle(Palette.mint) }.buttonStyle(.plain)
                        .simultaneousGesture(TapGesture().onEnded { UserDefaults.standard.set("alerts", forKey: "settingsTab") })
                }
                .font(.ui(size: 12))
            }
            .page()
        }
        .task(id: show) {
            guard show == "Answered", answered == nil else { return }
            answered = await CLI.run(["alerts", "--all", "--json"], timeout: 20).json(AlertsResponse.self)?.alerts ?? []
        }
    }

    /// Alerts of one group together, newest first; an alert without a group alone.
    private func groups(_ items: [AlertsResponse.Item]) -> [[AlertsResponse.Item]] {
        var out: [[AlertsResponse.Item]] = []
        var at: [String: Int] = [:]
        for a in items.sorted(by: { $0.at > $1.at }) {
            if let g = a.group, let i = at[g] { out[i].append(a) } else { at[a.group ?? a.id] = out.count; out.append([a]) }
        }
        return out
    }

    private func card(_ g: [AlertsResponse.Item]) -> some View {
        let a = g[0]
        return VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .firstTextBaseline) {
                HistoryMark(kind: ["refused", "touch-id", "protection"].contains(a.kind) ? .stopped : a.kind == "host" ? .newPlace : .asked)
                Text(g.count > 1 ? "\(a.program) reached \(g.count) new \(Outside.name(a.owner?.label ?? "", max: 30)) addresses" : a.title)
                    .font(.ui(size: 14, weight: .semibold)).foregroundStyle(Palette.ink).fixedSize(horizontal: false, vertical: true)
                Spacer()
                Text(a.at.formatted(date: .abbreviated, time: .shortened)).font(.ui(size: 11.5)).foregroundStyle(Palette.faint)
                if a.kind == "host" || a.kind == "new" { MapLink(title: "Open") { nav.open(.alert(a.id)) } }
            }
            if g.count > 1 { AlertGroupDetail(items: g).padding(.leading, -40).padding(.trailing, -14) }
            else { AlertDetail(item: a).padding(.leading, -40).padding(.trailing, -14) }
        }
        .padding(16)
        .background(Palette.box, in: Palette.card)
        .overlay(Palette.card.strokeBorder(a.kind == "host" ? Palette.blue.opacity(0.5) : ["refused", "touch-id", "protection"].contains(a.kind) ? Palette.red.opacity(0.5) : Palette.amberEdge))
    }

    private func answeredRow(_ g: [AlertsResponse.Item]) -> some View {
        let a = g[0]
        return HStack(spacing: 14) {
            Text("\(g.count)").font(.ui(size: 18, weight: .semibold)).foregroundStyle(Palette.soft).frame(width: 34, alignment: .leading)
            VStack(alignment: .leading, spacing: 2) {
                Text(g.count > 1 ? "\(a.program) reached new \(Outside.name(a.owner?.label ?? "", max: 30)) addresses" : a.title)
                    .font(.ui(size: 13)).foregroundStyle(Palette.ink).lineLimit(2)
                Text(a.last.formatted(date: .abbreviated, time: .shortened)).font(.ui(size: 11.5)).foregroundStyle(Palette.faint)
            }
            Spacer()
            Text("Answered").font(.ui(size: 12.5)).foregroundStyle(Palette.green)
        }
        .padding(.horizontal, 16).padding(.vertical, 11)
    }
}
