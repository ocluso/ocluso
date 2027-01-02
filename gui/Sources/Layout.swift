import SwiftUI

// The measures every page shares: gaps, corners, edges, and the few parts drawn from them. docs/DESIGN-SYSTEM.md says why.
// gui/check-contract.sh fails on a gap, a corner or an edge that is not one of these.

/// Gaps and insets: 2, 4, 6, 8, 12, 16, 24, 32, and no others. The closer two things belong, the smaller the gap; the
/// larger the container, the wider its margin. Written as numbers in the pages; these are what the numbers mean.
enum Space {
    static let line: CGFloat = 2    // a name and the line under it
    static let word: CGFloat = 6    // an icon and its word
    static let near: CGFloat = 8    // things side by side: buttons, a mark and its name
    static let row: CGFloat = 12    // rows, cards in a grid, the inside of a control
    static let box: CGFloat = 16    // the inside of a card, and from one card to the next
    static let page: CGFloat = 24   // the margin of a page, a sheet and the tabs above them
    static let foot: CGFloat = 32   // under the last thing on a page
}

/// Corners. A shape inside another has the outer corner less the gap between them: a segment's 6 is its group's 8 less 2.
enum Corner {
    static let mark: CGFloat = 4     // a tick box, a word in a box
    static let segment: CGFloat = 6  // a chip, and the chosen one of a few
    static let control: CGFloat = 8  // what can be pressed or typed in, and a box inside a card
    static let card: CGFloat = 12    // a card
}

/// Edges: 1 at rest, 1.5 on what is chosen or has the keyboard.
enum EdgeWidth {
    static let rest: CGFloat = 1
    static let on: CGFloat = 1.5
}

/// A card: a box of its own on the page, with a hairline around it. `edge` colours the one that matters.
private struct Boxed: ViewModifier {
    let edge: Color
    @Environment(\.colorSchemeContrast) private var contrast
    func body(content: Content) -> some View {
        content.background(Palette.box, in: Palette.card)
            .overlay(Palette.card.strokeBorder(edge, lineWidth: contrast == .increased ? EdgeWidth.on : EdgeWidth.rest).allowsHitTesting(false))
    }
}

/// What you type in: it always has an edge, mint while it has the keyboard.
private struct FieldBox: ViewModifier {
    let on: Bool
    func body(content: Content) -> some View {
        content.background(Palette.field, in: Palette.control)
            .overlay(Palette.control.strokeBorder(on ? Palette.mint : Palette.edge, lineWidth: on ? EdgeWidth.on : EdgeWidth.rest).allowsHitTesting(false))
    }
}

/// The chosen one of a few: raised out of its group.
struct SelectedSegment: View {
    @Environment(\.colorScheme) private var scheme
    var body: some View {
        Palette.segment.fill(scheme == .dark ? Color.white.opacity(0.12) : Color.white)
            .overlay(Palette.segment.strokeBorder(scheme == .dark ? Color.white.opacity(0.18) : Color.black.opacity(0.12), lineWidth: 0.5))
            .shadow(color: .black.opacity(0.2), radius: 1, y: 1)
    }
}

extension View {
    func boxed(edge: Color = Palette.separator) -> some View { modifier(Boxed(edge: edge)) }
    func fieldBox(on: Bool = false) -> some View { modifier(FieldBox(on: on)) }
    /// One of a few choices, 26 high; the chosen one is raised.
    func segment(_ on: Bool, inset: CGFloat = 12) -> some View {
        font(.ui(size: 11.5, weight: .medium)).foregroundStyle(on ? Palette.ink : Palette.faint).lineLimit(1)
            .padding(.horizontal, S(inset)).frame(minHeight: S(26)).background { if on { SelectedSegment() } }.contentShape(Rectangle())
    }
    /// The box a group of segments sits in. In the toolbar it has no edge, as its neighbours have none.
    func segmentGroup(edge: Bool = true) -> some View {
        padding(2).background(Palette.field, in: Palette.control)
            .overlay(Palette.control.strokeBorder(edge ? Palette.separator : .clear).allowsHitTesting(false))
    }
}

/// Every button with a face. It has a fill or an edge, so it never looks like a label, and it answers the pointer,
/// the press, the keyboard and being off in the same way wherever it is.
struct ButtonFace: View {
    enum Role { case main, plain, danger, time }
    enum Size { case regular, small, toolbar } // 28 high, 24 in a row, 28 at every text size
    let c: ButtonStyleConfiguration
    var role = Role.plain
    var size = Size.regular
    @Environment(\.isEnabled) private var enabled
    @State private var over = false
    var body: some View {
        let h: CGFloat = size == .small ? 24 : 28, pad: CGFloat = size == .small ? 8 : 12
        c.label.font(size == .toolbar ? .system(size: 13, weight: .medium) : .ui(size: size == .small ? 11.5 : 13, weight: .medium)).lineLimit(1).fixedSize()
            .padding(.horizontal, size == .toolbar ? pad : S(pad)).frame(minHeight: size == .toolbar ? h : S(h))
            .foregroundStyle(ink)
            .background(fill, in: Palette.control)
            .overlay { if role == .plain, over || c.isPressed { Palette.control.fill(Color.primary.opacity(c.isPressed ? 0.12 : 0.06)) } }
            .overlay { if role == .plain { Palette.control.strokeBorder(Palette.edge) } }
            .opacity(enabled ? (role == .plain ? 1 : c.isPressed ? 0.8 : over ? 0.92 : 1) : 0.45)
            .contentShape(Rectangle()).contentShape(.focusEffect, Palette.control)
            .onHover { over = $0 }
    }
    private var fill: Color {
        switch role { case .main: Palette.mintFill; case .plain: Palette.field; case .danger: Palette.red; case .time: Palette.blue }
    }
    private var ink: Color {
        switch role { case .main: Palette.onMint; case .plain: Palette.ink; case .danger: Palette.onRed; case .time: Palette.onBlue }
    }
}
