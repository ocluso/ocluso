import SwiftUI

/// The colours of the A + C design (APP_DESIGN.md §4), in both themes.
///
/// The frame uses the system's own colours, so dark, light and Increase Contrast work without our code.
/// The lower text levels are the design's own: the system's tertiary label is under 4.5:1 on a box.
/// Everything else here is for data and states only: bars, lines, marks, and the mint accent.
enum Palette {
    // MARK: Frame

    static let window = Color(nsColor: .windowBackgroundColor)
    /// The toolbar band, as the canvas draws it.
    static let toolbar = dynamic(0xF2F2F4, 0x2A2A2B)
    /// Grouped boxes: the timeline, need cards, Simple rows.
    static let box = dynamic(0xF7F7F9, 0x262628, strong: (0xFFFFFF, 0x1E1E1E))
    static let separator = Color(nsColor: .separatorColor)
    static let field = Color(nsColor: .quaternarySystemFill)
    static let ink = Color(nsColor: .labelColor)
    static let soft = dynamic(0x3C3C43, 0xC7C7CC, strong: (0x1D1D1F, 0xF2F2F7))
    static let faint = dynamic(0x6C6C70, 0xA1A1A6, strong: (0x3C3C43, 0xD1D1D6))
    /// Times on an axis.
    static let dim = dynamic(0x6C6C70, 0x98989D, strong: (0x3C3C43, 0xD1D1D6))

    // MARK: Data

    /// An ordinary bar, and its empty track.
    static let bar = dynamic(0x8E8E93, 0x8E8E93, strong: (0x5A5A5F, 0xB8B8BD))
    static let track = dynamic(0xD1D1D6, 0x3A3A3C, strong: (0x8E8E93, 0x6C6C70))
    /// An ordinary flow line.
    static let line = dynamic(0x6C6C70, 0xA1A1A6)
    /// Quiet: nothing happened.
    static let quiet = dynamic(0xC7C7CC, 0x48484A)

    /// The accent: the main button, links, ticks, selection, the current step, what is in use now.
    static let mint = dynamic(0x0A7566, 0x5EEAD4, strong: (0x054F45, 0x8AF5E3))
    static let mintFill = dynamic(0x14B8A6, 0x5EEAD4)
    /// A panel over the page.
    static let raised = dynamic(0xFFFFFF, 0x2C2C2E)
    static let mintBg = dynamic(0xE8FAF6, 0x0F2E2A)
    static let mintEdge = dynamic(0x8FDCCF, 0x1F5C54)
    /// Text on the mint fill: 6.9:1 light, 11.6:1 dark.
    static let onMint = Theme.hex(0x04201C)

    /// Needs you: counts, asking, waiting, ends soon, far above usual. Nothing else.
    static let amber = dynamic(0xA34A04, 0xFFB340, strong: (0x7A3700, 0xFFCB94))
    static let amberFill = dynamic(0xF59E0B, 0xF5A524)
    static let amberBg = dynamic(0xFFF8EB, 0x33280F)
    static let amberEdge = dynamic(0xF3C77A, 0x6B4E14)

    /// Refused, stopped, paused.
    static let red = dynamic(0xC4321F, 0xFF6961, strong: (0x8F1309, 0xFFB4AD))
    /// A new place, the Time Machine, time rules.
    static let blue = dynamic(0x0060DF, 0x409CFF, strong: (0x0048A8, 0x8CC4FF))
    /// Working, done.
    static let green = dynamic(0x1D7A3A, 0x30D158, strong: (0x145A2A, 0x7BE495))

    // MARK: Shapes

    static let small = RoundedRectangle(cornerRadius: 6, style: .continuous)
    static let card = RoundedRectangle(cornerRadius: 10, style: .continuous)

    /// `strong` is used while Increase Contrast is on.
    static func dynamic(_ light: UInt32, _ dark: UInt32, strong: (light: UInt32, dark: UInt32)? = nil) -> Color {
        Color(nsColor: NSColor(name: nil) { a in
            switch a.bestMatch(from: [.aqua, .darkAqua, .accessibilityHighContrastAqua, .accessibilityHighContrastDarkAqua]) {
            case .accessibilityHighContrastAqua: return Theme.ns(strong?.light ?? light)
            case .accessibilityHighContrastDarkAqua: return Theme.ns(strong?.dark ?? dark)
            case .darkAqua: return Theme.ns(dark)
            default: return Theme.ns(light)
            }
        })
    }
}

extension Font {
    /// SF Mono, for key names, folders and commands, at the chosen text size.
    static func mono(size: CGFloat, weight: Font.Weight = .regular) -> Font { .ui(size: size, weight: weight, design: .monospaced) }
}
