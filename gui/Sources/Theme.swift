import SwiftUI

/// The app's look: neutral surfaces, hairlines and small corners. Colour is kept for what it
/// means: a state, who did it, the one button to press.
enum Theme {
    /// `strong` is used instead while Increase Contrast is on in the Mac's accessibility settings.
    private static func dynamic(_ light: UInt32, _ dark: UInt32, strong: (light: UInt32, dark: UInt32)? = nil) -> Color {
        Color(nsColor: NSColor(name: nil) { a in
            switch a.bestMatch(from: [.aqua, .darkAqua, .accessibilityHighContrastAqua, .accessibilityHighContrastDarkAqua]) {
            case .accessibilityHighContrastAqua: return ns(strong?.light ?? light)
            case .accessibilityHighContrastDarkAqua: return ns(strong?.dark ?? dark)
            case .darkAqua: return ns(dark)
            default: return ns(light)
            }
        })
    }
    static func ns(_ hex: UInt32) -> NSColor {
        NSColor(srgbRed: CGFloat(hex >> 16 & 0xFF) / 255, green: CGFloat(hex >> 8 & 0xFF) / 255, blue: CGFloat(hex & 0xFF) / 255, alpha: 1)
    }
    static func hex(_ h: UInt32) -> Color { Color(nsColor: ns(h)) }

    static let bg = dynamic(0xFFFFFF, 0x0D0E0F)      // pages
    static let paper = dynamic(0xFFFFFF, 0x111314)   // sheets
    static let pane = dynamic(0xF6F7F7, 0x121415)    // the sidebar, quiet parts of a page
    static let field = dynamic(0xF3F5F5, 0x17191B)   // what you type into
    static let raised = dynamic(0xFFFFFF, 0x1B1E20)  // plain buttons, chips
    static let line = dynamic(0xE1E5E5, 0x25292B, strong: (0x6B7775, 0x8A9997))
    static let edge = dynamic(0xCFD5D5, 0x33383B, strong: (0x4C5655, 0xA9B5B3)) // around what can be pressed
    static let ink = dynamic(0x0C1011, 0xF1F3F3)
    static let soft = dynamic(0x566061, 0xA0A7A8, strong: (0x2E3937, 0xD0DBD9))
    static let faint = dynamic(0x657071, 0x8B9394, strong: (0x2E3937, 0xD0DBD9)) // labels over columns, hints
    static let accent = dynamic(0x0A7566, 0x5EEAD4, strong: (0x054F45, 0x8AF5E3)) // links, and what is happening now
    static let fill = dynamic(0x14B8A6, 0x5EEAD4)    // the main button: mint in both themes (APP_DESIGN §4)
    static let onFill = dynamic(0x04201C, 0x04201C)  // text on it: 6.9:1 light, 11.6:1 dark
    static let selection = dynamic(0xE9F1F0, 0x1A2221)
    static let hover = dynamic(0xF3F5F5, 0x17191B)
    static let good = dynamic(0x0A7F6E, 0x2CC4AE, strong: (0x075B4F, 0x7BE6D6))
    static let warn = dynamic(0x9A5800, 0xF5B04C, strong: (0x6E4000, 0xFFCB94))
    static let bad = dynamic(0xBF2317, 0xFF8E84, strong: (0x8F1309, 0xFFB4AD))

    // Who did it, in the charts. A stopped attempt also has its own shape.
    static let agent = dynamic(0x0A8F7C, 0x2CC4AE)
    static let you = dynamic(0x2F6FE4, 0x6FA3F7)
    static let blocked = dynamic(0xCC4116, 0xF0714A)

    static let corner: CGFloat = 6
    static let shape = RoundedRectangle(cornerRadius: corner, style: .continuous)

    /// Text and the rows it sits in grow together. Set in Settings.
    static let textSizes: [(id: Int, name: String, scale: CGFloat)] = [(0, "Standard", 1.1), (1, "Large", 1.22), (2, "Larger", 1.36)]
    nonisolated(unsafe) static var scale: CGFloat = scale(UserDefaults.standard.integer(forKey: "textSize"))
    static func scale(_ id: Int) -> CGFloat { textSizes.first { $0.id == id }?.scale ?? textSizes[0].scale }
}

/// A length that grows with the text size.
func S(_ x: CGFloat) -> CGFloat { (x * Theme.scale).rounded() }

extension Font {
    /// The system font, at the text size chosen in Settings.
    ///
    /// Five sizes, and no others (decided 22 Dec 2026): 24 a page's headline, 17 a section's title, 13 body,
    /// 11.5 secondary, 10 a small label. An icon may take the size that sits right beside its text.
    /// Monospaced is for a key's name, a command, a path or a host: not for a sentence, an agent's name, a time
    /// or a count. It is drawn a little smaller so it looks the same size as the text beside it.
    static func ui(size: CGFloat, weight: Font.Weight = .regular, design: Font.Design = .default) -> Font {
        .system(size: size * Theme.scale * (design == .monospaced ? 0.94 : 1), weight: weight, design: design)
    }
}

/// A part of a page with a hairline around it. `tint` colours the edge of the one that matters.
struct Card: ViewModifier {
    var tint: Color?
    @Environment(\.colorSchemeContrast) private var contrast
    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: 8, style: .continuous)
        content.background(Theme.bg, in: shape).clipShape(shape)
            .overlay(shape.strokeBorder(tint ?? Theme.line, lineWidth: contrast == .increased ? 1.5 : 1).allowsHitTesting(false))
    }
}
extension View {
    func card(tint: Color? = nil) -> some View { modifier(Card(tint: tint)) }
    /// Every page has the same margins, and lines up with the bar on top.
    func page(_ width: CGFloat = 1120) -> some View {
        padding(.horizontal, 28).padding(.top, 20).padding(.bottom, 32)
            .frame(maxWidth: S(width), alignment: .leading).frame(maxWidth: .infinity)
    }
}

/// A hairline between rows.
struct Hairline: View {
    var body: some View { Rectangle().fill(Theme.line).frame(height: 1).accessibilityHidden(true) }
}

/// The top of a page: what it is, one line about it, and what you can do with all of it.
struct PageTop<Trailing: View>: View {
    let title: String
    var text = ""
    @ViewBuilder var trailing: Trailing
    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .bottom, spacing: 12) { words.layoutPriority(1); Spacer(minLength: 12); HStack(spacing: 8) { trailing }.fixedSize() }
            VStack(alignment: .leading, spacing: 12) { words; HStack(spacing: 8) { trailing } }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
    private var words: some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title).font(.ui(size: 24, weight: .semibold)).tracking(-0.3).foregroundStyle(Theme.ink).lineLimit(2).fixedSize(horizontal: false, vertical: true).accessibilityAddTraits(.isHeader)
            if !text.isEmpty { Text(text).font(.ui(size: 13)).foregroundStyle(Theme.soft).frame(idealWidth: 320, alignment: .leading).fixedSize(horizontal: false, vertical: true) }
        }
    }
}
extension PageTop where Trailing == EmptyView {
    init(title: String, text: String = "") { self.init(title: title, text: text) { EmptyView() } }
}

/// The name of a part of a card.
struct Eyebrow: View {
    let text: String
    var body: some View { Text(text).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Theme.ink).lineLimit(1).accessibilityAddTraits(.isHeader) }
}

/// The mark from the icon: an "o" behind blinds, the middle slat in mint.
struct Mark: View {
    var size: CGFloat = 20
    var body: some View {
        ZStack(alignment: .top) {
            // Sixteenths, so that the slats' edges are sharp at 16, 24, 32...
            ForEach(Array([(0, 6), (8, 3), (13, 3)].enumerated()), id: \.offset) { i, s in
                Rectangle().fill(i == 1 ? Theme.accent : Theme.ink).frame(height: size * CGFloat(s.1) / 16).offset(y: size * CGFloat(s.0) / 16)
            }
        }
        .frame(width: size, height: size, alignment: .top).clipShape(Circle()).accessibilityHidden(true)
    }
}

/// How much of a key's time is used up. Dashed when nobody knows its end.
struct LifeBar: View {
    let spent: Double?
    var tint = Theme.soft
    var height: CGFloat = 4
    var body: some View {
        GeometryReader { g in
            if let f = spent {
                ZStack(alignment: .leading) {
                    Rectangle().fill(Theme.line)
                    Rectangle().fill(tint).frame(width: max(g.size.width * f, 2))
                }
            } else {
                Path { p in p.move(to: CGPoint(x: 0, y: height / 2)); p.addLine(to: CGPoint(x: g.size.width, y: height / 2)) }.stroke(Theme.edge, style: StrokeStyle(lineWidth: 1, dash: [3, 3]))
            }
        }
        .frame(height: height).accessibilityHidden(true)
    }
}

extension Token {
    /// From 0, just replaced, to 1, run out. nil if it has no end.
    var lifeSpent: Double? {
        guard let end = ends else { return nil }
        guard end > Date() else { return 1 }
        guard let from = lastRotated, end > from else { return 0.5 }
        return min(max(Date().timeIntervalSince(from) / end.timeIntervalSince(from), 0.02), 1)
    }
}

// MARK: - Controls

/// A button. `strong` is the one main button on a page.
struct MainButton: ButtonStyle {
    var strong = true
    func makeBody(configuration c: Configuration) -> some View { ButtonFace(c: c, strong: strong, size: 12.5, pad: 11, height: 28) }
}

/// The same, smaller, inside a row.
struct PillButton: ButtonStyle {
    var strong = false
    func makeBody(configuration c: Configuration) -> some View { ButtonFace(c: c, strong: strong, size: 12, pad: 9, height: 24) }
}

private struct ButtonFace: View {
    let c: ButtonStyleConfiguration
    let strong: Bool
    let size: CGFloat, pad: CGFloat, height: CGFloat
    @Environment(\.isEnabled) private var enabled
    @State private var over = false
    var body: some View {
        c.label
            .font(.ui(size: size, weight: .medium)).lineLimit(1).fixedSize()
            .padding(.horizontal, S(pad)).frame(minHeight: S(height))
            .foregroundStyle(strong ? Theme.onFill : Theme.ink)
            .background(strong ? Theme.fill : (over ? Theme.hover : Theme.raised), in: Theme.shape)
            .overlay { if !strong { Theme.shape.strokeBorder(Theme.edge) } }
            .opacity(enabled ? (c.isPressed ? 0.75 : (over && strong ? 0.9 : 1)) : 0.45)
            .contentShape(Rectangle()).contentShape(.focusEffect, Theme.shape)
            .onHover { over = $0 }
    }
}

/// Symbol button.
struct IconButton: ButtonStyle {
    func makeBody(configuration c: Configuration) -> some View { Face(c: c) }
    private struct Face: View {
        let c: ButtonStyleConfiguration
        @Environment(\.isEnabled) private var enabled
        @State private var over = false
        var body: some View {
            c.label
                .font(.ui(size: 13, weight: .medium)).foregroundStyle(over ? Theme.ink : Theme.soft)
                .frame(width: S(28), height: S(28))
                .background(over || c.isPressed ? Theme.hover : .clear, in: Theme.shape)
                .opacity(enabled ? 1 : 0.4)
                .contentShape(Rectangle()).contentShape(.focusEffect, Theme.shape)
                .onHover { over = $0 }
        }
    }
}

/// A link in text's clothes: "All 9 keys ›".
struct LinkButton: ButtonStyle {
    var quiet = false
    func makeBody(configuration c: Configuration) -> some View {
        c.label.font(.ui(size: 11.5, weight: .medium)).foregroundStyle(quiet ? Theme.soft : Theme.accent).lineLimit(1).opacity(c.isPressed ? 0.6 : 1).contentShape(Rectangle())
    }
}

/// What a text field looks like on a page or a sheet.
struct FieldLook: ViewModifier {
    var on = false // has the keyboard
    func body(content: Content) -> some View {
        content.textFieldStyle(.plain).font(.ui(size: 13)).foregroundStyle(Theme.ink).padding(.horizontal, 10).frame(minHeight: S(32))
            .background(Theme.field, in: Theme.shape).overlay(Theme.shape.strokeBorder(on ? Theme.accent : Theme.edge, lineWidth: on ? 1.5 : 1).allowsHitTesting(false))
    }
}

/// A vertically scrolling page.
struct Scroll<Content: View>: View {
    @ViewBuilder var content: Content
    var body: some View { ScrollView(.vertical) { content.frame(maxWidth: .infinity, alignment: .topLeading) } }
}

/// Heading above a group of rows, with room for a detail at the end.
struct Heading<Trailing: View>: View {
    let text: String
    var detail = ""
    @ViewBuilder var trailing: Trailing
    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(text).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Theme.ink).accessibilityAddTraits(.isHeader)
            Spacer(minLength: 8)
            if !detail.isEmpty { Text(detail).font(.ui(size: 11.5)).foregroundStyle(Theme.soft).monospacedDigit() }
            trailing
        }
        .lineLimit(1)
    }
}
extension Heading where Trailing == EmptyView {
    init(text: String, detail: String = "") { self.init(text: text, detail: detail) { EmptyView() } }
}

/// A centred message for empty, loading and failed pages.
struct Blank<Actions: View>: View {
    let title: String
    var text = ""
    var failed = false
    @ViewBuilder var actions: Actions
    var body: some View {
        VStack(spacing: 12) {
            if failed { Image(systemName: "exclamationmark.triangle").font(.ui(size: 20)).foregroundStyle(Theme.warn).accessibilityHidden(true) } else { Mark(size: 24) }
            VStack(spacing: 5) {
                Text(title).font(.ui(size: 17, weight: .semibold)).foregroundStyle(Theme.ink).accessibilityAddTraits(.isHeader)
                if !text.isEmpty { Text(text).font(.ui(size: 13)).foregroundStyle(Theme.soft).textSelection(.enabled) }
            }
            .multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 8) { actions }
        }
        .frame(maxWidth: S(400)).padding(24)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

extension Blank where Actions == EmptyView {
    init(title: String, text: String = "", failed: Bool = false) { self.init(title: title, text: text, failed: failed) { EmptyView() } }
}
