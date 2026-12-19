import SwiftUI

/// An icon from the design canvas, drawn from its own SVG path data in a 24-point grid and stroked like the
/// canvas does (round caps and joins). Reads M, L, H, V, C, S, A and Z, absolute and relative.
struct SVGIcon: View {
    let d: String
    var lineWidth: CGFloat = 1.8
    var body: some View {
        SVGShape(d: d).stroke(style: StrokeStyle(lineWidth: lineWidth, lineCap: .round, lineJoin: .round))
            .aspectRatio(1, contentMode: .fit)
            .accessibilityHidden(true)
    }
}

struct SVGShape: Shape {
    let d: String

    func path(in rect: CGRect) -> Path {
        let k = min(rect.width, rect.height) / 24
        let base = Self.parse(d)
        return base.applying(CGAffineTransform(scaleX: k, y: k).concatenating(CGAffineTransform(translationX: rect.minX, y: rect.minY)))
    }

    /// The canvas's icon paths, by name.
    enum Canvas {
        static let shield = "M12 3 4 6v6c0 4.5 3.4 8.3 8 9 4.6-.7 8-4.5 8-9V6z"
        static let folder = "M3 6.5A1.5 1.5 0 0 1 4.5 5H10l2 2h7.5A1.5 1.5 0 0 1 21 8.5v9a1.5 1.5 0 0 1-1.5 1.5h-15A1.5 1.5 0 0 1 3 17.5z"
        static let rules = "M4 6h16M4 12h10M4 18h6M17 15l2 2 3-4"
        static let bell = "M6 8a6 6 0 0 1 12 0c0 7 3 8 3 8H3s3-1 3-8m4 12a2 2 0 0 0 4 0"
        static let appearance = "M12 3a9 9 0 1 0 0 18V3z M12 3a9 9 0 0 1 0 18"
        static let logs = "M4 4h16v12H4z M8 20h8 M12 16v4 M8 9l3 3 5-5"
        static let gear = "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z M19 12h2M3 12h2M12 3v2M12 19v2M17 7l1.5-1.5M5.5 18.5 7 17M17 17l1.5 1.5M5.5 5.5 7 7"
    }

    // MARK: Parsing

    static func parse(_ d: String) -> Path {
        var tokens = tokenize(d)
        var p = Path()
        var cur = CGPoint.zero, start = CGPoint.zero, lastControl: CGPoint?
        var cmd: Character = "M"
        func num() -> CGFloat { tokens.isEmpty ? 0 : CGFloat(Double(tokens.removeFirst()) ?? 0) }
        func nextIsNumber() -> Bool { tokens.first.map { $0.first.map { !$0.isLetter } ?? false } ?? false }
        while !tokens.isEmpty {
            if let c = tokens.first?.first, c.isLetter { cmd = c; tokens.removeFirst() }
            let rel = cmd.isLowercase
            func pt() -> CGPoint { let x = num(), y = num(); return rel ? CGPoint(x: cur.x + x, y: cur.y + y) : CGPoint(x: x, y: y) }
            switch cmd.uppercased().first! {
            case "M":
                cur = pt(); start = cur; p.move(to: cur); lastControl = nil
                cmd = rel ? "l" : "L" // pairs after a move are lines
            case "L": cur = pt(); p.addLine(to: cur); lastControl = nil
            case "H": let x = num(); cur = CGPoint(x: rel ? cur.x + x : x, y: cur.y); p.addLine(to: cur); lastControl = nil
            case "V": let y = num(); cur = CGPoint(x: cur.x, y: rel ? cur.y + y : y); p.addLine(to: cur); lastControl = nil
            case "C":
                let c1 = pt(), c2 = pt(), e = pt()
                p.addCurve(to: e, control1: c1, control2: c2); cur = e; lastControl = c2
            case "S":
                let c1 = lastControl.map { CGPoint(x: 2 * cur.x - $0.x, y: 2 * cur.y - $0.y) } ?? cur
                let c2 = pt(), e = pt()
                p.addCurve(to: e, control1: c1, control2: c2); cur = e; lastControl = c2
            case "A":
                let rx = num(), ry = num(), rot = num(), large = num() != 0, sweep = num() != 0
                let e = pt()
                arc(&p, from: cur, to: e, rx: rx, ry: ry, rotation: rot, large: large, sweep: sweep)
                cur = e; lastControl = nil
            case "Z":
                p.closeSubpath(); cur = start; lastControl = nil
                if nextIsNumber() { cmd = "L" }
            default:
                _ = num() // an unknown command: skip its number
            }
        }
        return p
    }

    /// Splits "M12 3 4 6v6c0 4.5-3.4.7" into commands and numbers.
    private static func tokenize(_ d: String) -> [String] {
        var out: [String] = [], cur = ""
        func flush() { if !cur.isEmpty { out.append(cur); cur = "" } }
        for ch in d {
            if ch.isLetter && ch != "e" { flush(); out.append(String(ch)) }
            else if ch == "," || ch == " " || ch == "\n" { flush() }
            else if ch == "-" { if !cur.isEmpty && cur.last != "e" { flush() }; cur.append(ch) }
            else if ch == "." { if cur.contains(".") { flush() }; cur.append(ch) }
            else { cur.append(ch) }
        }
        flush()
        // Arc flags may run together ("0 01 0" is common), but the canvas writes them apart, so nothing more is needed.
        return out
    }

    /// An SVG elliptical arc as cubic curves (the endpoint-to-centre conversion from the SVG spec).
    private static func arc(_ p: inout Path, from a: CGPoint, to b: CGPoint, rx: CGFloat, ry: CGFloat, rotation: CGFloat, large: Bool, sweep: Bool) {
        guard rx > 0, ry > 0, a != b else { p.addLine(to: b); return }
        let phi = rotation * .pi / 180, cosP = cos(phi), sinP = sin(phi)
        let dx = (a.x - b.x) / 2, dy = (a.y - b.y) / 2
        let x1 = cosP * dx + sinP * dy, y1 = -sinP * dx + cosP * dy
        var rx = abs(rx), ry = abs(ry)
        let lambda = (x1 * x1) / (rx * rx) + (y1 * y1) / (ry * ry)
        if lambda > 1 { rx *= sqrt(lambda); ry *= sqrt(lambda) }
        let num = rx * rx * ry * ry - rx * rx * y1 * y1 - ry * ry * x1 * x1
        let den = rx * rx * y1 * y1 + ry * ry * x1 * x1
        var coef = sqrt(max(0, num / den))
        if large == sweep { coef = -coef }
        let cx1 = coef * rx * y1 / ry, cy1 = -coef * ry * x1 / rx
        let cx = cosP * cx1 - sinP * cy1 + (a.x + b.x) / 2, cy = sinP * cx1 + cosP * cy1 + (a.y + b.y) / 2
        func angle(_ ux: CGFloat, _ uy: CGFloat, _ vx: CGFloat, _ vy: CGFloat) -> CGFloat {
            let s: CGFloat = ux * vy - uy * vx < 0 ? -1 : 1
            let dot = (ux * vx + uy * vy) / (sqrt(ux * ux + uy * uy) * sqrt(vx * vx + vy * vy))
            return s * acos(min(1, max(-1, dot)))
        }
        let t1 = angle(1, 0, (x1 - cx1) / rx, (y1 - cy1) / ry)
        var dt = angle((x1 - cx1) / rx, (y1 - cy1) / ry, (-x1 - cx1) / rx, (-y1 - cy1) / ry)
        if !sweep && dt > 0 { dt -= 2 * .pi } else if sweep && dt < 0 { dt += 2 * .pi }
        let n = Int(ceil(abs(dt) / (.pi / 2)))
        let step = dt / CGFloat(n)
        let kappa = 4 / 3 * tan(step / 4)
        var t = t1
        for _ in 0..<n {
            let c0 = cos(t), s0 = sin(t), c1 = cos(t + step), s1 = sin(t + step)
            func map(_ x: CGFloat, _ y: CGFloat) -> CGPoint { CGPoint(x: cx + rx * x * cosP - ry * y * sinP, y: cy + rx * x * sinP + ry * y * cosP) }
            p.addCurve(to: map(c1, s1), control1: map(c0 - kappa * s0, s0 + kappa * c0), control2: map(c1 + kappa * s1, s1 - kappa * c1))
            t += step
        }
    }
}
