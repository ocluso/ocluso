import SwiftUI

/// A conversation opened in place on Home: its last commands, the one reason if it is unusual, and what you
/// can do about it. On a card it also draws the page's one line: this conversation's hour and the keys it reached.
struct HomeRowOpen: View {
    let row: HomeRow
    let now: Date
    /// Where "its last commands" starts.
    let since: Date
    /// Draw its bars and the keys it reached. The lanes draw them themselves, so there it is false.
    var lines = false
    @EnvironmentObject private var store: TokenStore
    @ObservedObject private var pause = PauseState.shared
    @ObservedObject private var nav = Nav.shared

    struct Command: Identifiable { let id: String; let count: String; let ago: String; let tone: Color }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            if lines { line.padding(.bottom, 10) }
            ForEach(Self.commands(row, since: since, now: now)) { q in
                HStack(spacing: 14) {
                    Text(q.id).font(.mono(size: 13)).foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.middle).frame(maxWidth: 330, alignment: .leading).help(q.id)
                    Text(q.count).foregroundStyle(q.tone).monospacedDigit().fixedSize().frame(width: S(80), alignment: .leading)
                    Text(q.ago).foregroundStyle(Palette.faint).fixedSize()
                    Spacer(minLength: 0)
                }
                .font(.ui(size: 13)).frame(height: S(24))
            }
            let why = why
            if lines, !why.isEmpty { Text(why).font(.ui(size: 13)).foregroundStyle(Palette.amber).fixedSize(horizontal: false, vertical: true).padding(.top, 4) }
            HStack(spacing: 8) {
                if !row.isYou, let s = row.lane.session {
                    let paused = pause.sessions.contains(s)
                    Button(paused ? "Resume its keys" : "Pause its keys") { Task { await pause.toggle(s) } }
                        .buttonStyle(HomeButton(strong: lines && row.hot != nil && !paused)).disabled(pause.working || pause.all != nil)
                        .help(pause.all != nil ? "All agents are paused" : paused ? "It gets keys again" : "It gets no key until you resume it. Terminals keep working")
                }
                Button(row.isYou ? "Open in History" : "Open conversation") { row.open() }.buttonStyle(HomeButton(strong: !lines || row.isYou || row.hot == nil))
                if !lines { Text(why).font(.ui(size: 13)).foregroundStyle(Palette.amber).lineLimit(2).padding(.leading, 6) }
            }
            .padding(.top, 8)
        }
    }

    // MARK: The one line

    /// Its hour as bars, a line to each key it reached, and the key with what it was used for this hour.
    private var line: some View {
        let top = Array(row.lane.reach.filter { $0.value.uses + $0.value.stopped + $0.value.asking > 0 }
            .sorted { ($0.value.uses, $1.key) > ($1.value.uses, $0.key) }.prefix(3))
        let boxH = S(40), gap: CGFloat = 6
        let height = max(CGFloat(top.count) * boxH + CGFloat(max(top.count - 1, 0)) * gap, S(34))
        return DrawnIn { t in HStack(spacing: 0) {
            UseBars(slots: row.lane.slots, span: .hour, now: now).frame(height: S(28)).scaleEffect(x: 1, y: t, anchor: .bottom).frame(minWidth: 60, maxWidth: .infinity)
                .accessibilityHidden(true)
            Canvas { ctx, size in
                for i in top.indices {
                    let y = CGFloat(i) * (boxH + gap) + boxH / 2, hot = row.hot?.key == top[i].key, none = top[i].value.uses == 0
                    let asks = none && top[i].value.asking > 0
                    var p = Path()
                    p.move(to: CGPoint(x: 2, y: size.height / 2))
                    p.addCurve(to: CGPoint(x: size.width, y: y), control1: CGPoint(x: size.width * 0.55, y: size.height / 2), control2: CGPoint(x: size.width * 0.45, y: y))
                    ctx.stroke(p.trimmedPath(from: 0, to: t), with: .color(hot || asks ? Palette.amberFill : none ? Palette.red : Palette.line),
                               style: StrokeStyle(lineWidth: hot ? 3 : 1.5, lineCap: .round, dash: none ? [3, 4] : []))
                }
            }
            .frame(width: S(56), height: height).accessibilityHidden(true)
            VStack(spacing: gap) {
                ForEach(top, id: \.key) { k, v in
                    let hot = row.hot?.key == k, asks = v.uses == 0 && v.asking > 0 // Home only counts a request that still waits
                    Button { nav.open(.key(k)) } label: {
                        VStack(alignment: .leading, spacing: 1) {
                            Text(k).font(.mono(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.middle)
                            Text(said(k, v, hot: hot)).font(.ui(size: 11.5)).foregroundStyle(hot || asks ? Palette.amber : v.uses == 0 ? Palette.red : Palette.faint).lineLimit(1)
                        }
                        .padding(.horizontal, 10).frame(maxWidth: .infinity, minHeight: boxH, maxHeight: boxH, alignment: .leading)
                        .background(Palette.window, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                        .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(hot || asks ? Palette.amberFill : Palette.separator))
                        .modifier(Pulse(on: asks))
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain).help("Open \(k)")
                    .accessibilityLabel("\(k), \(said(k, v, hot: hot))")
                }
            }
            .frame(width: S(210))
        } }
    }

    private func said(_ k: String, _ v: Reach, hot: Bool) -> String {
        if v.uses == 0 { return v.asking > 0 ? "asking now" : "stopped or refused" }
        let all = store.usesThisHour(k, now: now)
        return all > v.uses ? "\(Fmt.count(all, "use")) this hour, \(v.uses) from here" : "\(Fmt.count(v.uses, "use")) this hour"
    }

    // MARK: Words

    /// One reason, if it is unusual.
    private var why: String {
        guard let h = row.hot, row.lane.session.map({ !pause.sessions.contains($0) }) ?? true else { return "" }
        return Lanes.loop(row.entries) ?? "\(h.uses) uses of \(h.key), usually \(Usual.said(Usual.shared.usual(h.key, at: now) ?? 0)) in this hour."
    }

    /// Its last three commands: how often, and when last.
    static func commands(_ r: HomeRow, since: Date, now: Date) -> [Command] {
        var order: [String] = [], by: [String: [AuditEntry]] = [:]
        for e in r.entries where e.time >= since { // newest first
            let c = MinutePopover.command(e)
            if by[c] == nil { order.append(c) }
            by[c, default: []].append(e)
        }
        return order.prefix(3).map { c in
            let all = by[c]!, no = all.filter { $0.event == "denied" }, asks = all.contains { $0.event == "request" }
            let word = no.contains { ($0.result ?? "").hasPrefix("guard: ") } ? "stopped" : "refused"
            let count = asks ? "asking" : no.isEmpty ? "\(all.count)×" : no.count == 1 ? word : "\(word) \(no.count)×"
            return Command(id: c, count: count, ago: ago(all[0].time, now), tone: asks ? Palette.amber : no.isEmpty ? Palette.soft : Palette.red)
        }
    }

    static func ago(_ d: Date, _ now: Date) -> String {
        let m = Int(now.timeIntervalSince(d) / 60)
        return m < 1 ? "now" : "\(m) min ago"
    }
}

/// The one thing a page tells you that you can do, until you put it away. One per page, remembered for good.
struct PageHint: View {
    let text: String
    @AppStorage private var done: Bool
    init(_ id: String, _ text: String) {
        self.text = text
        _done = AppStorage(wrappedValue: false, "hint." + id)
    }
    var body: some View {
        if !done {
            HStack(spacing: 10) {
                Image(systemName: "lightbulb").font(.ui(size: 13)).foregroundStyle(Palette.mint).accessibilityHidden(true)
                Text(text).font(.ui(size: 13)).foregroundStyle(Palette.ink).fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 8)
                Button("Got it") { withMotion(.easeOut(duration: 0.2)) { done = true } }.buttonStyle(.plain)
                    .font(.ui(size: 13, weight: .medium)).foregroundStyle(Palette.mint)
            }
            .padding(.horizontal, 14).padding(.vertical, 10)
            .background(Palette.mintBg, in: HomeTiles.shape)
            .overlay(HomeTiles.shape.strokeBorder(Palette.mintEdge))
            .accessibilityElement(children: .contain)
            .transition(.opacity)
        }
    }

    /// Whether any hint was put away, and the way to bring them all back (Settings › General).
    static var anyDone: Bool { UserDefaults.standard.dictionaryRepresentation().contains { $0.key.hasPrefix("hint.") && ($0.value as? Bool) == true } }
    static func showAll() {
        for k in UserDefaults.standard.dictionaryRepresentation().keys where k.hasPrefix("hint.") { UserDefaults.standard.removeObject(forKey: k) }
    }
}
