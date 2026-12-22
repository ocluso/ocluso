import SwiftUI

// First run, step 1 (decided 21 Dec 2026): what the app is for, as a picture of the problem and of the fix,
// before it asks for anything.

/// "Your keys are in files any program can read." The picture, three things it means for you, and the limit.
struct WhatItDoes: View {
    let wide: Bool
    @EnvironmentObject private var store: TokenStore

    var body: some View {
        let place = Token.storeLabel(store.defaultStore)
        VStack(alignment: .leading, spacing: 20) {
            Text("Your keys are in files any program can read.\nOcluso moves them into \(place), and your tools work as before.")
                .font(.ui(size: 24, weight: .bold)).tracking(-0.3).foregroundStyle(Palette.ink).fixedSize(horizontal: false, vertical: true).accessibilityAddTraits(.isHeader)
            Group {
                if wide {
                    HStack(alignment: .top, spacing: 14) {
                        Today().frame(maxWidth: S(350)) // its labels are short: the other side needs the room
                        Image(systemName: "arrow.right").font(.ui(size: 17)).foregroundStyle(Palette.faint).padding(.top, S(86)).accessibilityHidden(true)
                        WithOcluso(place: place).frame(maxWidth: .infinity)
                    }
                } else {
                    VStack(alignment: .leading, spacing: 16) {
                        Today()
                        Image(systemName: "arrow.down").font(.ui(size: 17)).foregroundStyle(Palette.faint).frame(maxWidth: .infinity).accessibilityHidden(true)
                        WithOcluso(place: place)
                    }
                }
            }
            .padding(.horizontal, 20).padding(.vertical, 20)
            .background(Palette.box, in: HomeTiles.shape)
            .overlay(HomeTiles.shape.strokeBorder(Palette.separator))
            let promises = Group {
                promise("Nothing to learn", "You type the same commands. Ocluso gives each one its key.")
                promise("Your agents keep working", "Claude Code, Codex and Cursor run the commands. Ocluso doesn\u{2019}t show them a key.")
                promise("You see what happened", "Which agent used which key, and what was stopped.")
            }
            if wide { HStack(alignment: .top, spacing: 12) { promises }.fixedSize(horizontal: false, vertical: true) } else { VStack(spacing: 10) { promises } }
            Text(Seatbelt.text + " For the keys that matter most, Ocluso can ask for \(Sensor.has ? "Touch ID" : "your Mac password").")
                .font(.ui(size: 11.5)).foregroundStyle(Palette.faint).fixedSize(horizontal: false, vertical: true)
        }
    }

    private func promise(_ title: String, _ text: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink)
            Text(text).font(.ui(size: 13)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
        }
        .padding(.horizontal, 16).padding(.vertical, 14)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .background(Palette.box, in: HomeTiles.shape)
        .overlay(HomeTiles.shape.strokeBorder(Palette.separator))
        .accessibilityElement(children: .combine)
    }
}

/// A small box of the picture: a name, and a second line where it says what it gets.
private struct PictureBox: View {
    let title: String
    var says = ""
    var mono = false
    var fill = Palette.window
    var edge = Palette.separator
    var tone = Palette.faint
    var height: CGFloat
    var body: some View {
        VStack(alignment: .leading, spacing: 1) {
            Text(title).font(mono ? .mono(size: 13, weight: .medium) : .ui(size: 13)).foregroundStyle(Palette.ink).lineLimit(1).minimumScaleFactor(0.8)
            if !says.isEmpty { Text(says).font(.ui(size: 11.5)).foregroundStyle(tone).lineLimit(1).minimumScaleFactor(0.8) }
        }
        .padding(.horizontal, 12).frame(maxWidth: .infinity, minHeight: height, maxHeight: height, alignment: .leading)
        .background(fill, in: RoundedRectangle(cornerRadius: 9, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 9, style: .continuous).strokeBorder(edge))
    }
}

/// A file that holds a key: its name, and the line with the key in it.
private struct FileBox: View {
    let line: String
    let bad: Bool
    let height: CGFloat
    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(".env").font(.mono(size: 11.5)).foregroundStyle(Palette.faint)
            Text(line).font(.mono(size: 11.5, weight: .medium)).foregroundStyle(bad ? Palette.red : Palette.ink).lineLimit(1).minimumScaleFactor(0.7)
        }
        .padding(.horizontal, 12).frame(maxWidth: .infinity, minHeight: height, maxHeight: height, alignment: .leading)
        .background(Palette.window, in: RoundedRectangle(cornerRadius: 9, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 9, style: .continuous).strokeBorder(bad ? Palette.red.opacity(0.7) : Palette.separator))
    }
}

private func heading(_ title: String, _ sub: String) -> some View {
    VStack(alignment: .leading, spacing: 2) {
        Text(title).font(.ui(size: 13, weight: .semibold)).foregroundStyle(Palette.ink)
        Text(sub).font(.ui(size: 11.5)).foregroundStyle(Palette.faint).fixedSize(horizontal: false, vertical: true)
    }
}

/// Today: the key sits in a file, and everything you run can read it.
private struct Today: View {
    var body: some View {
        let h = S(36), gap: CGFloat = 8, total = 3 * h + 2 * gap
        VStack(alignment: .leading, spacing: 12) {
            heading("Today", "Anything you run can read your keys")
            DrawnIn { t in HStack(spacing: 0) {
                FileBox(line: "STRIPE_KEY=sk_live_\u{2026}", bad: true, height: S(58))
                Canvas { ctx, size in
                    for i in 0..<3 {
                        let y = CGFloat(i) * (h + gap) + h / 2
                        var p = Path()
                        p.move(to: CGPoint(x: 0, y: size.height / 2))
                        p.addCurve(to: CGPoint(x: size.width, y: y), control1: CGPoint(x: size.width * 0.55, y: size.height / 2), control2: CGPoint(x: size.width * 0.45, y: y))
                        ctx.stroke(p.trimmedPath(from: 0, to: t), with: .color(Palette.red), style: StrokeStyle(lineWidth: 1.5, lineCap: .round, dash: [4, 4]))
                    }
                }
                .frame(width: S(44), height: total)
                VStack(spacing: gap) {
                    PictureBox(title: "Your AI agent", height: h)
                    PictureBox(title: "An npm package", height: h)
                    PictureBox(title: "Any other program", height: h)
                }
            } }
        }
        .accessibilityElement().accessibilityLabel("Today: a key in a .env file can be read by your AI agent, an npm package and any other program you run.")
    }
}

/// With Ocluso: the file holds a name, the key goes to the command that needs it, and the agent sees the result.
private struct WithOcluso: View {
    let place: String
    var body: some View {
        let file = S(58), keeps = S(40), gap: CGFloat = 10, total = file + gap + keeps
        let box = (total - gap) / 2
        VStack(alignment: .leading, spacing: 12) {
            heading("With Ocluso", "Each key goes only to the command that needs it")
            // The fix draws after the problem.
            DrawnIn(delay: 0.45) { t in HStack(spacing: 0) {
                VStack(spacing: gap) {
                    FileBox(line: "STRIPE_KEY=ocluso://\u{2026}", bad: false, height: file)
                    PictureBox(title: "\(place) holds it", fill: Palette.mintBg, edge: Palette.mintFill, height: keeps)
                }
                Canvas { ctx, size in
                    func curve(_ from: CGFloat, _ to: CGFloat) -> Path {
                        var p = Path()
                        p.move(to: CGPoint(x: 0, y: from))
                        p.addCurve(to: CGPoint(x: size.width, y: to), control1: CGPoint(x: size.width * 0.55, y: from), control2: CGPoint(x: size.width * 0.45, y: to))
                        return p
                    }
                    // The file's name leads to the agent, which gets no key; the key goes from its holder to the command.
                    ctx.stroke(curve(file / 2, box + gap + box / 2).trimmedPath(from: 0, to: t), with: .color(Palette.line), style: StrokeStyle(lineWidth: 1.5, lineCap: .round))
                    ctx.stroke(curve(file + gap + keeps / 2, box / 2).trimmedPath(from: 0, to: t), with: .color(Palette.mintFill), style: StrokeStyle(lineWidth: 3, lineCap: .round))
                }
                .frame(width: S(44), height: total)
                VStack(spacing: gap) {
                    PictureBox(title: "npm run dev", says: "gets the key", mono: true, edge: Palette.mintFill, tone: Palette.mint, height: box)
                    PictureBox(title: "Your AI agent", says: "sees only [REDACTED]", height: box)
                }
            } }
        }
        .accessibilityElement().accessibilityLabel("With Ocluso: the .env file holds a name, \(place) holds the key, the command npm run dev gets it, and your AI agent sees only the word REDACTED where the key would be.")
    }
}
