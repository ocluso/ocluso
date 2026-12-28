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

    // The same colours as Palette, under the names the sheets, the menu bar panel and the older pages use. There is one
    // set: a sheet has the page's surface, and "works" is one green wherever it is said.
    static let bg = Palette.window
    static let paper = Palette.window
    static let pane = Palette.box        // a quiet part of a page
    static let field = Palette.field     // what you type into
    static let raised = Palette.field    // a chip, a tick box
    static let hover = Palette.field
    static let line = Palette.separator
    static let edge = Palette.edge       // around what can be pressed
    static let ink = Palette.ink
    static let soft = Palette.soft
    static let faint = Palette.faint     // labels over columns, hints
    static let accent = Palette.mint     // links, and what is happening now
    static let good = Palette.green
    static let warn = Palette.amber
    static let bad = Palette.red
    static let selection = dynamic(0xE9F1F0, 0x1A2221)

    // Who did it, in the charts. A stopped attempt also has its own shape.
    static let agent = dynamic(0x0A8F7C, 0x2CC4AE)
    static let you = dynamic(0x2F6FE4, 0x6FA3F7)
    static let blocked = dynamic(0xCC4116, 0xF0714A)

    static let shape = Palette.control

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
    /// Four sizes, and no others (decided 28 Dec 2026): 24 a page's headline, 17 a section's title, 13 body, 11.5
    /// secondary. Headings are semibold, never bold, with the system's own letter-spacing. An icon is 10 beside or inside
    /// a control, else 13, 17 or 24. Monospaced is for a key's name (`Said` finds them in a sentence), a command, a path
    /// or a host: not for a sentence, an agent's name, a time or a count. It is drawn a little smaller so it looks the
    /// same size as the text beside it.
    static func ui(size: CGFloat, weight: Font.Weight = .regular, design: Font.Design = .default) -> Font {
        .system(size: size * Theme.scale * (design == .monospaced ? 0.94 : 1), weight: weight, design: design)
    }
}

extension View {
    /// Every page has the same margins, and lines up with the tabs on top.
    func page(_ width: CGFloat = 1120) -> some View {
        padding(.horizontal, Space.page).padding(.top, Space.page).padding(.bottom, Space.foot)
            .frame(maxWidth: S(width), alignment: .leading).frame(maxWidth: .infinity)
    }
}

/// A sentence, with each key's name in it in the code font: a key is a key at a glance. A name is what looks like a
/// variable, GITHUB_TOKEN; `key` is one that may not. `size` and `weight` are
/// the sentence's own.
func Said(_ s: String, key: String? = nil, size: CGFloat = 13, weight: Font.Weight = .regular) -> Text {
    let names = s.ranges(of: #/\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\b/#) + (key.map { $0.isEmpty ? [] : s.ranges(of: $0) } ?? [])
    var out = Text(""), at = s.startIndex
    for r in names.sorted(by: { $0.lowerBound < $1.lowerBound }) where r.lowerBound >= at {
        out = out + Text(s[at..<r.lowerBound]) + Text(s[r]).font(.mono(size: size, weight: weight))
        at = r.upperBound
    }
    return out + Text(s[at...])
}

/// A link's words with where it leads: a chevron goes on in the app, ↗ leaves it for the browser. One text, arrow and
/// all: as two views, a button's label is two buttons to a screen reader.
func Onward(_ s: String, leaves: Bool = false) -> Text {
    Text(s + "\u{00A0}") + Text(Image(systemName: leaves ? "arrow.up.right" : "chevron.right")).font(.ui(size: 10, weight: .semibold)).accessibilityLabel("")
}

/// A hairline between rows. In a card it runs from edge to edge: `out` is the card's inset, where the rows are inside it.
struct Hairline: View {
    var out: CGFloat = 0
    var body: some View { Rectangle().fill(Palette.separator).frame(height: 1).padding(.horizontal, -out).accessibilityHidden(true) }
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
        VStack(alignment: .leading, spacing: 4) {
            Said(title, size: 24, weight: .semibold).font(.ui(size: 24, weight: .semibold)).foregroundStyle(Theme.ink).lineLimit(2).fixedSize(horizontal: false, vertical: true).accessibilityAddTraits(.isHeader)
            if !text.isEmpty { Said(text).font(.ui(size: 13)).foregroundStyle(Theme.soft).frame(idealWidth: 320, alignment: .leading).fixedSize(horizontal: false, vertical: true) }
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
    func makeBody(configuration c: Configuration) -> some View { ButtonFace(c: c, role: strong ? .main : .plain) }
}

/// The same, smaller, inside a row.
struct PillButton: ButtonStyle {
    var strong = false
    func makeBody(configuration c: Configuration) -> some View { ButtonFace(c: c, role: strong ? .main : .plain, size: .small) }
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
        content.textFieldStyle(.plain).font(.ui(size: 13)).foregroundStyle(Theme.ink).padding(.horizontal, 12).frame(minHeight: S(32))
            .fieldBox(on: on)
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
            if failed { Image(systemName: "exclamationmark.triangle.fill").font(.ui(size: 24)).foregroundStyle(Palette.red).accessibilityHidden(true) } else { Mark(size: 24) }
            VStack(spacing: 4) {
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
