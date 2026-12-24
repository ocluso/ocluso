import SwiftUI

// A key's page, words first (decided 21 Dec 2026): what is unusual and its one action, one picture of who used
// it and where it went, then three lines that each say a setting and open it.

/// "Codex in web has used it 46 times this hour. The same call every 60 seconds since 12:38." and Pause.
struct KeyHotBar: View {
    let token: Token
    let now: Date
    @EnvironmentObject private var store: TokenStore
    @ObservedObject private var pause = PauseState.shared

    var body: some View {
        if let h = HotTalk.now(store, now: now).first(where: { $0.key == token.name }) {
            let paused = h.session.map(pause.sessions.contains) ?? false
            let mine = store.activity.filter { $0.time >= now.addingTimeInterval(-3600) && Lanes.conversationID($0) == h.lane }
            HStack(spacing: 12) {
                Circle().fill(Palette.amberFill).frame(width: 9, height: 9).accessibilityHidden(true)
                (Text(h.title).fontWeight(.semibold).foregroundColor(Palette.ink)
                 + Text(paused ? " is paused. It used this key \(h.uses) times this hour." : " has used it \(h.uses) times this hour." + (Lanes.loop(mine).map { " " + $0 } ?? "")).foregroundColor(Palette.soft))
                    .font(.ui(size: 13)).fixedSize(horizontal: false, vertical: true).frame(maxWidth: .infinity, alignment: .leading)
                if let s = h.session {
                    Button(paused ? "Resume its keys" : "Pause its keys") { Task { await pause.toggle(s) } }
                        .buttonStyle(HomeButton(strong: !paused)).disabled(pause.working || pause.all != nil)
                        .help(pause.all != nil ? "All agents are paused" : paused ? "It gets keys again" : "It gets no key until you resume it. Terminals keep working")
                }
            }
            .padding(.horizontal, 16).padding(.vertical, 10)
            .background(Palette.box, in: HomeTiles.shape)
            .overlay(HomeTiles.shape.strokeBorder(Palette.amberEdge))
            .accessibilityElement(children: .contain)
            .task { await pause.refresh() }
        }
    }
}

/// The page's one picture: who used the key today, the key, and where it went. A line is as thick as its share.
/// Under 720 points the places become chips below.
struct KeyLine: View {
    let key: String
    /// The last 24 hours and the last hour, each by who used it.
    let day: LaneData
    let hour: LaneData?
    let hosts: [KeyHost]
    /// How many times its usual rate this hour, when far above it.
    let times: Double?
    let width: CGFloat
    /// An agent waits for your answer about this key now. A request you answered stays in the day's log.
    var waiting = false
    var openHost: ((KeyHost) -> Void)?

    private var people: [(who: String, reach: Reach)] {
        day.reach.map { (who: $0.key, reach: $0.value) }
            .sorted { a, b in (a.who == "You · Terminal" ? 1 : 0, -a.reach.uses, a.who) < (b.who == "You · Terminal" ? 1 : 0, -b.reach.uses, b.who) }
    }

    var body: some View {
        let who = Array(people.prefix(5)), places = Array(hosts.sorted { ($0.new ? 1 : 0, $0.uses, $1.host) > ($1.new ? 1 : 0, $1.uses, $0.host) }.prefix(5))
        let wide = width >= 720 && !places.isEmpty
        let hot = times == nil ? nil : hour?.reach.max { ($0.value.uses, $1.key) < ($1.value.uses, $0.key) }?.key
        let boxH = S(44), gap: CGFloat = 8
        let rows = max(who.count, wide ? places.count : 0, 1)
        let height = max(CGFloat(rows) * (boxH + gap) - gap, S(64))
        let y = { (i: Int, n: Int) -> CGFloat in (height - (CGFloat(n) * (boxH + gap) - gap)) / 2 + CGFloat(i) * (boxH + gap) + boxH / 2 }
        let most = max(who.map(\.reach.uses).max() ?? 1, 1), mostOut = max(places.map(\.uses).max() ?? 1, 1)
        DrawnIn { t in VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 0) {
                VStack(spacing: gap) {
                    ForEach(who, id: \.who) { p in
                        let asks = asks(p.reach), amber = hot == p.who || asks
                        box(p.who, said(p.reach, hot: hot == p.who ? hour?.reach[p.who]?.uses : nil), mono: false,
                            tone: amber ? Palette.amber : p.reach.uses == 0 && p.reach.stopped > 0 ? Palette.red : Palette.faint, edge: amber ? Palette.amberFill : Palette.separator, height: boxH)
                            .modifier(Pulse(on: asks))
                    }
                }
                .frame(width: min(S(210), width * 0.3))
                Canvas { ctx, size in
                    for (i, p) in who.enumerated() {
                        let none = p.reach.uses == 0, asks = asks(p.reach)
                        curve(&ctx, size, from: y(i, who.count), to: height / 2, colour: hot == p.who || asks ? Palette.amberFill : none ? (p.reach.stopped > 0 ? Palette.red : Palette.line) : Palette.mintFill,
                              width: none ? 1.5 : 1.5 + 3 * CGFloat(p.reach.uses) / CGFloat(most), dashed: none, t: min(1, t * 2))
                    }
                }
                .frame(minWidth: 30, maxWidth: 110).frame(height: height).accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 3) {
                    Text(key).font(.mono(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(2).truncationMode(.middle)
                    Text(Fmt.count(day.total, "use") + " today" + (day.stopped > 0 ? " \u{00B7} \(day.stopped) stopped" : "")).font(.ui(size: 11.5)).foregroundStyle(Palette.soft).lineLimit(1)
                }
                .padding(.horizontal, 14).frame(width: min(S(200), width * 0.34), height: S(64), alignment: .leading)
                .background(Palette.mintBg, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(Palette.mintFill))
                .accessibilityElement(children: .combine)
                if wide {
                    Canvas { ctx, size in
                        for (i, h) in places.enumerated() {
                            curve(&ctx, size, from: height / 2, to: y(i, places.count), colour: h.new ? Palette.blue : Palette.line,
                                  width: h.uses == 0 ? 1.5 : 1.5 + 3 * CGFloat(h.uses) / CGFloat(mostOut), dashed: h.new, t: max(0, t * 2 - 1))
                        }
                    }
                    .frame(minWidth: 30, maxWidth: 110).frame(height: height).accessibilityHidden(true)
                    VStack(spacing: gap) {
                        ForEach(places) { h in
                            Button { openHost?(h) } label: {
                                box(h.host, h.new ? "new place" + (h.uses > 0 ? " \u{00B7} \(Fmt.count(h.uses, "use"))" : "") : Fmt.count(h.uses, "use") + " today", mono: true,
                                    tone: h.new ? Palette.blue : Palette.faint, edge: h.new ? Palette.blue.opacity(0.6) : Palette.separator, height: boxH)
                            }
                            .buttonStyle(.plain).allowsHitTesting(openHost != nil && h.alert != nil).help(h.alert == nil ? h.host : "Open the alert about \(h.host)")
                            .accessibilityAddTraits(h.alert == nil ? .isStaticText : .isButton)
                        }
                    }
                    .frame(width: S(210))
                }
                Spacer(minLength: 0)
            }
            let left = wide ? Array(hosts.filter { h in !places.contains { $0.host == h.host } }) : hosts
            if !left.isEmpty { HostChips(hosts: left, open: openHost) }
        } }
    }

    /// `t` is how much of it is drawn: who used it reaches the key first, then the key reaches its places.
    private func curve(_ ctx: inout GraphicsContext, _ size: CGSize, from: CGFloat, to: CGFloat, colour: Color, width: CGFloat, dashed: Bool, t: CGFloat) {
        var p = Path()
        p.move(to: CGPoint(x: 1, y: from))
        p.addCurve(to: CGPoint(x: size.width - 1, y: to), control1: CGPoint(x: size.width * 0.55, y: from), control2: CGPoint(x: size.width * 0.45, y: to))
        ctx.stroke(p.trimmedPath(from: 0, to: t), with: .color(colour), style: StrokeStyle(lineWidth: width, lineCap: .round, dash: dashed ? [3, 4] : []))
    }

    private func box(_ name: String, _ says: String, mono: Bool, tone: Color, edge: Color, height: CGFloat) -> some View {
        VStack(alignment: .leading, spacing: 1) {
            Text(name).font(mono ? .mono(size: 13) : .ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).lineLimit(1).truncationMode(.middle)
            Text(says).font(.ui(size: 11.5)).foregroundStyle(tone).lineLimit(1)
        }
        .padding(.horizontal, 12).frame(maxWidth: .infinity, minHeight: height, maxHeight: height, alignment: .leading)
        .background(Palette.window, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(edge))
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
    }

    /// It never used the key today, asked for it, and still waits.
    private func asks(_ r: Reach) -> Bool { r.uses == 0 && r.asking > 0 && waiting }

    private func said(_ r: Reach, hot: Int?) -> String {
        if r.uses == 0 { return asks(r) ? "asking now" : r.stopped > 0 ? "stopped or refused" : "asked for it today" }
        return Fmt.count(r.uses, "use") + " today" + (hot.map { " \u{00B7} \($0) this hour" } ?? "") + (r.stopped > 0 ? " \u{00B7} \(r.stopped) stopped" : "")
    }
}

// MARK: - The three lines

/// Five steps, as many filled as the level is high.
struct LevelMeter: View {
    let level: String
    var body: some View {
        let n = (LevelPicker.levels.firstIndex { $0.id == level } ?? -1) + 1
        HStack(spacing: 4) {
            ForEach(0..<5, id: \.self) { i in Capsule(style: .circular).fill(i < n ? Palette.mintFill : Palette.track).frame(width: 20, height: 5) }
        }
        .accessibilityElement().accessibilityLabel(n > 0 ? "Level \(n) of 5" : "")
    }
}

/// Who may use it, Where, How careful: each one sentence and one button that opens it in place.
struct KeySettings: View {
    let token: Token
    @EnvironmentObject private var store: TokenStore
    @ObservedObject private var nav = Nav.shared
    @ObservedObject private var sealed = SealedState.shared
    @State private var open: String?
    @State private var file = RulesFile.read()
    @Environment(\.accessibilityReduceMotion) private var still

    var body: some View {
        let level = sealed.levels.first { $0.name == token.name }
        VStack(alignment: .leading, spacing: 0) {
            row("who", "Who may use it", Text(Self.who(token, file: file)), button: "Change\u{2026}") {
                KeyWho(token: token)
                KeyWhen(token: token)
                if token.commands?.isEmpty == false { KeyCommands(token: token) }
            }
            Hairline()
            row("where", "Where", Self.place(token), button: "Change\u{2026}") { KeyWhere(token: token) }
            Hairline()
            row("level", "How careful", Text(level.map { Self.careful($0, kept: token.keptIn) } ?? ""), warn: level.map { $0.enforced != nil && $0.enforced != $0.level } ?? false,
                art: level.map { AnyView(LevelMeter(level: $0.level)) }, button: level?.level == "standard" ? "Raise\u{2026}" : "Change\u{2026}") {
                KeyLevelControl(token: token)
                SealedOnKey(token: token)
            }
        }
        .background(Palette.box, in: HomeTiles.shape)
        .overlay(HomeTiles.shape.strokeBorder(Palette.separator))
        .environment(\.inKeyRow, true)
        .task(id: token.name) { await sealed.refresh() }
        .onAppear { if let r = nav.keyRow { open = r; nav.keyRow = nil } }
        .onChange(of: nav.showLevel) { open = "level" }
        .onChange(of: open) { file = RulesFile.read(); Task { await sealed.refresh() } } // what was just changed
    }

    private func row<Editor: View>(_ id: String, _ title: String, _ says: Text, warn: Bool = false, art: AnyView? = nil, button: String, @ViewBuilder editor: () -> Editor) -> some View {
        let isOpen = open == id
        return VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 12) {
                Text(title).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink).frame(width: S(124), alignment: .leading).accessibilityAddTraits(.isHeader)
                says.font(.ui(size: 13)).foregroundStyle(warn ? Palette.amber : Palette.soft).lineLimit(3).fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
                if let art, nav.width >= 620 { art }
                Button(isOpen ? "Done" : button) { withAnimation(still ? nil : .easeOut(duration: 0.18)) { open = isOpen ? nil : id } }
                    .buttonStyle(HomeButton()).accessibilityLabel(isOpen ? "Done with \(title)" : "\(button) \(title)")
            }
            .padding(.horizontal, 16).padding(.vertical, 8).frame(minHeight: S(48))
            if isOpen {
                VStack(alignment: .leading, spacing: 14) { editor() }
                    .padding(.horizontal, 2).padding(.bottom, 12)
            }
        }
    }

    // MARK: Words

    /// "You, and every agent you connected. No limits."
    static func who(_ t: Token, file: RulesFile) -> String {
        let allowed = (t.agents_allowed ?? []).map(Agents.label)
        let people = t.agent_denied != true ? "You, and every agent you connected." : allowed.isEmpty ? "Only you. No agent gets it." : "You, and only \(allowed.formatted(.list(type: .and)))."
        let limits = file.handWritten(t.name) ? "Its rules are set by hand in rules.toml." : KeyWho.sentence(t.name, file: file, packs: t.packs ?? [])
        let times = file.mine.filter { $0.key == t.name && !$0.when.isEmpty }.count
        return people + " " + limits + (times == 0 ? "" : times == 1 ? " One time rule." : " \(times) time rules.")
    }

    /// "Every project. Given to gh and git."
    static func place(_ t: Token) -> Text {
        let only = t.only ?? []
        let first = only.isEmpty ? "Every project. " : "Only in \(only.map(Folder.name).formatted(.list(type: .and))). Anywhere else it \(t.elsewhere == "touch-id" ? "asks first" : "is refused"). "
        return Text(first) + given(t)
    }

    /// "Given to gh and git.", with the commands in the command font.
    static func given(_ t: Token) -> Text {
        if t.key_file?.isSSH == true { return Text("Used by ssh and git, by themselves.") }
        guard let c = t.commands, !c.isEmpty else { return Text("Only with ") + Text("ocluso run").font(.mono(size: 13)) + Text(".") }
        var out = Text("Given to ")
        let shown = Array(c.prefix(4))
        for (i, x) in shown.enumerated() {
            if i > 0 { out = out + Text(i == shown.count - 1 && c.count <= 4 ? " and " : ", ") }
            out = out + Text(x).font(.mono(size: 13))
        }
        return out + Text(c.count > 4 ? " and \(c.count - 4) more." : ".")
    }

    /// "Standard: in your keychain. Its commands get it without asking."
    static func careful(_ l: SealedState.Level, kept: String = "your keychain") -> String {
        if let e = l.enforced, e != l.level {
            return "Set to \(LevelPicker.title(l.level)), but that can\u{2019}t work here yet, so " + (e == "refused" ? "commands are refused." : e == "ask" ? "it asks with \(Sensor.has ? "Touch ID" : "your Mac password")." : "it is at \(LevelPicker.title(e)).")
        }
        switch l.level {
        case "standard": return "Standard: in \(kept). Its commands get it without asking."
        case "ask": return "Ask: \(Sensor.has ? "Touch ID" : "your Mac password") before it is used."
        case "never-handed-out": return "Never handed out: commands get a stand-in or a one-hour key, not the real one."
        case "sealed": return "Sealed: stays inside the Ocluso app on this Mac. No command ever holds it."
        case "vault": return "Vault: kept by another macOS user. The strongest."
        default: return LevelPicker.title(l.level)
        }
    }
}

private struct InKeyRow: EnvironmentKey { static let defaultValue = false }
extension EnvironmentValues {
    /// Inside one of a key page's three lines: an editor draws without its own title and box.
    var inKeyRow: Bool {
        get { self[InKeyRow.self] }
        set { self[InKeyRow.self] = newValue }
    }
}
