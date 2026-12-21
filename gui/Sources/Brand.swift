import AppKit

/// The ocluso mark: an "o" with blinds closing over it. Drawn in code so the
/// menu bar, the app, the icon generator (gui/make-icon.sh) and the approval
/// window (touchid/window.swift) share one shape.
enum Brand {
    static let ink = NSColor(srgbRed: 0x0B / 255, green: 0x10 / 255, blue: 0x12 / 255, alpha: 1)
    static let paper = NSColor(srgbRed: 0xF2 / 255, green: 0xF6 / 255, blue: 0xF6 / 255, alpha: 1)
    static let mint = NSColor(srgbRed: 0x5E / 255, green: 0xEA / 255, blue: 0xD4 / 255, alpha: 1)

    /// Slats from top to bottom, as fractions of the height.
    static let slats: [(CGFloat, CGFloat)] = [(0, 20.0 / 52), (26.0 / 52, 37.0 / 52), (43.0 / 52, 1)]

    /// Draws into a y-up context. `accent` fills the middle slat.
    static func drawMark(in r: NSRect, color: NSColor, accent: NSColor) {
        NSGraphicsContext.saveGraphicsState()
        NSBezierPath(ovalIn: r).addClip()
        for (i, s) in slats.enumerated() {
            (i == 1 ? accent : color).setFill()
            NSRect(x: r.minX, y: r.maxY - s.1 * r.height, width: r.width, height: (s.1 - s.0) * r.height).fill()
        }
        NSGraphicsContext.restoreGraphicsState()
    }

    /// The mark in the menu bar, its slats on whole points so their edges are sharp.
    /// One colour while all is quiet. The middle slat turns mint while an agent
    /// uses a key, and an amber dot says something needs you.
    static func menuBar(live: Bool, dot: Bool, paused: Bool = false) -> NSImage {
        let image = NSImage(size: NSSize(width: 18, height: 18), flipped: false) { _ in
            let plain = !live && !dot && !paused
            // Drawn anew for each menu bar: macOS picks light or dark by the wallpaper behind it.
            let dark = NSAppearance.currentDrawing().bestMatch(from: [.aqua, .darkAqua]) == .darkAqua
            let color: NSColor = plain ? .black : (dark ? .white : .black.withAlphaComponent(0.85))
            NSGraphicsContext.saveGraphicsState()
            NSBezierPath(ovalIn: NSRect(x: 1, y: 1, width: 16, height: 16)).addClip()
            for (i, s) in [(11, 6), (6, 3), (1, 3)].enumerated() {
                (live && i == 1 ? (dark ? mint : NSColor(srgbRed: 0x0A / 255, green: 0x8F / 255, blue: 0x7C / 255, alpha: 1)) : color).setFill()
                NSRect(x: 0, y: s.0, width: 18, height: s.1).fill()
            }
            NSGraphicsContext.restoreGraphicsState()
            if paused { // all agents paused: a red bar across the mark, so it reads without colour too
                let bar = NSBezierPath()
                bar.move(to: NSPoint(x: 2, y: 3)); bar.line(to: NSPoint(x: 16, y: 15))
                NSGraphicsContext.current?.compositingOperation = .clear
                bar.lineWidth = 4.5; bar.stroke()
                NSGraphicsContext.current?.compositingOperation = .sourceOver
                NSColor(srgbRed: dark ? 1 : 0.77, green: dark ? 0.41 : 0.2, blue: dark ? 0.38 : 0.12, alpha: 1).setStroke()
                bar.lineWidth = 2; bar.lineCapStyle = .round; bar.stroke()
            }
            guard dot else { return true }
            let r = NSRect(x: 11, y: 11, width: 7, height: 7)
            NSGraphicsContext.current?.compositingOperation = .clear // a gap between dot and mark
            NSBezierPath(ovalIn: r.insetBy(dx: -1.5, dy: -1.5)).fill()
            NSGraphicsContext.current?.compositingOperation = .sourceOver
            (dark ? NSColor(srgbRed: 1, green: 0.70, blue: 0.28, alpha: 1) : NSColor(srgbRed: 0.85, green: 0.45, blue: 0, alpha: 1)).setFill()
            NSBezierPath(ovalIn: r).fill()
            return true
        }
        image.cacheMode = .never
        image.isTemplate = !live && !dot && !paused
        return image
    }
}
