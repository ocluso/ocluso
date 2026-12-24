// The window that asks: who wants which key, for what, and for how long.
// Apple draws the fingerprint in it and reads the finger; this file only says
// what it is about. A password is typed into the system's own window, never here.
import AppKit
import LocalAuthentication
import LocalAuthenticationEmbeddedUI
import SwiftUI

/// What the window says. ocluso has cut and cleaned these texts: a command and
/// a folder can be an agent's words.
struct Ask: Decodable {
    var who: String
    var keys: [String]?
    var title: String?   // instead of "WHO wants to give KEY to PROGRAM"
    var program: String? // what gets the key
    var itself: Bool?    // a held key: the program gets the key itself, not only its use
    var path: String?    // where the program is, in full
    var before: String?  // where the program of that name was before
    var command, folder: String?
    var host: String?    // a host a command wants to connect to
    var covers: String?  // what else a yes for it covers
    var adviser, advice: String? // what Claude or Gemini makes of it: an opinion, and labelled as one
    var from: Int32?     // the process that asks, if that isn't the program that started this one (the key holder)
    var offers: [Double]? // seconds an approval may last, to choose from; none: this once only
    var usual: Double?   // the one of them shown first
    var preset: Bool?    // the longer one is chosen already, as the user's settings say
    var cut: Bool?       // the command is longer than shown; ocluso then offers this once only
}

extension Ask {
    /// The same in few words, for the system's password window: "ocluso-touch-id is trying to …".
    func short(_ full: String) -> String {
        guard let k = keys, !k.isEmpty else { return full }
        let what = k.count > 2 ? "\(k.count) keys" : k.joined(separator: " and ")
        return "let \(who.prefix(1).lowercased() == "a" && who.contains(" ") ? who.prefix(1).lowercased() + who.dropFirst() : who) give \(what)\(itself == true ? " itself" : "") to \(program ?? "a program")\(path.map { ", the program \($0)" } ?? "")"
    }
}

private func dynamic(_ light: UInt32?, _ dark: UInt32) -> Color { // nil: nothing is drawn
    func ns(_ h: UInt32) -> NSColor { NSColor(srgbRed: CGFloat(h >> 16 & 0xFF) / 255, green: CGFloat(h >> 8 & 0xFF) / 255, blue: CGFloat(h & 0xFF) / 255, alpha: 1) }
    return Color(nsColor: NSColor(name: nil) { $0.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua ? ns(dark) : light.map(ns) ?? .clear })
}

/// The app's colours (gui/Sources/Theme.swift).
private enum Look {
    static let paper = dynamic(0xFFFFFF, 0x111314), field = dynamic(0xF3F5F5, 0x17191B), raised = dynamic(0xFFFFFF, 0x1B1E20)
    static let line = dynamic(0xE1E5E5, 0x25292B), edge = dynamic(0xCFD5D5, 0x33383B)
    static let ink = dynamic(0x0C1011, 0xF1F3F3), soft = dynamic(0x566061, 0xA0A7A8)
    static let accent = dynamic(0x0A7566, 0x5EEAD4), iconEdge = dynamic(nil, 0x33383B) // or the icon would blend into a dark window
    static let warn = dynamic(0x9A4A00, 0xFFB340)
}

func spoken(_ seconds: Double) -> String {
    let m = Int((seconds / 60).rounded()), h = m / 60, rest = m % 60
    func unit(_ n: Int, _ s: String) -> String { "\(n) \(s)\(n == 1 ? "" : "s")" }
    return [h > 0 ? unit(h, "hour") : nil, rest > 0 || h == 0 ? unit(max(rest, h == 0 ? 1 : 0), "minute") : nil].compactMap { $0 }.joined(separator: " ")
}

final class AskState: ObservableObject {
    @Published var long = false      // it lasts, for `seconds`
    @Published var seconds = 0.0
    @Published var password = false  // no finger can be read: the button is all there is
    @Published var waiting = false   // the system's window is open
}

struct AskWindow: View {
    let ask: Ask
    let icon: NSImage?
    @ObservedObject var state: AskState
    let finger: NSView?
    let cancel: () -> Void
    let password: () -> Void

    private var keys: [String] { ask.keys ?? [] }
    private var listed: Bool { keys.count > 2 || ask.title != nil && !keys.isEmpty } // not all in the title
    private var title: Text {
        if let t = ask.title { return Text(t) }
        let what = Text(keys.count > 2 ? "\(keys.count) keys" : keys.joined(separator: " and ")).foregroundColor(Look.accent).fontWeight(.medium)
        return Text("\(ask.who) wants to give\n") + what + Text(ask.itself == true ? " itself" : "") + Text(ask.program.map { " to \($0)" } ?? " to a program")
    }

    var body: some View {
        VStack(spacing: 16) {
            HStack(spacing: 0) {
                tile { if let i = icon { Image(nsImage: i).resizable().frame(width: 44, height: 44) } else { symbol("terminal", Look.ink) } }
                Rectangle().fill(Look.edge).frame(width: 40, height: 1)
                ocluso
                if ask.program != nil {
                    Rectangle().fill(Look.edge).frame(width: 40, height: 1)
                    tile { symbol("chevron.left.forwardslash.chevron.right", Look.ink) }
                }
            }
            .accessibilityHidden(true)
            title.font(.system(size: 16)).foregroundColor(Look.ink).multilineTextAlignment(.center).lineSpacing(3).lineLimit(5)
                .fixedSize(horizontal: false, vertical: true).accessibilityAddTraits(.isHeader)
            if ask.command != nil || ask.folder != nil || ask.path != nil || ask.host != nil || listed {
                VStack(alignment: .leading, spacing: 7) {
                    if listed { row(keys.count == 1 ? "Key" : "Keys", keys.joined(separator: ", "), mono: false) }
                    if let h = ask.host { row("Host", h, mono: true) }
                    if let c = ask.covers {
                        Text(c).font(.system(size: 12)).foregroundColor(Look.soft).fixedSize(horizontal: false, vertical: true)
                    }
                    if let p = ask.path { row(ask.before == nil ? "Program" : "Now", p, mono: true) }
                    if let b = ask.before { row("Before", b, mono: true) }
                    if let c = ask.command { row("Command", c, mono: true) }
                    if ask.cut == true {
                        Text("This command is longer than shown, and the rest can't be checked here. It can only be allowed this once.")
                            .font(.system(size: 12)).foregroundColor(Look.warn).fixedSize(horizontal: false, vertical: true)
                    }
                    if let f = ask.folder { row("Folder", f, mono: true) }
                    if let a = ask.advice, let by = ask.adviser {
                        row(by, a, mono: false)
                        Text("An opinion, and it can be wrong. The answer is yours.")
                            .font(.system(size: 12)).foregroundColor(Look.soft).fixedSize(horizontal: false, vertical: true)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 12).padding(.vertical, 10)
                .background(Look.field, in: corner(8)).overlay(corner(8).strokeBorder(Look.line))
            }
            if let times = ask.offers, !times.isEmpty {
                HStack(spacing: 2) {
                    choice("Just this once", false).frame(width: 122)
                    choice("\(spoken(state.seconds)), until the screen locks", true, menu: times)
                }
                .padding(2).background(Look.field, in: corner(7)).overlay(corner(7).strokeBorder(Look.line)).disabled(state.waiting)
                .accessibilityElement(children: .contain).accessibilityLabel("How long")
            }
            HStack(spacing: 9) {
                Button(ask.command == nil ? "Cancel" : "Don't allow", action: cancel).buttonStyle(Plain()).keyboardShortcut(.cancelAction)
                Spacer(minLength: 0)
                if state.password || finger == nil {
                    Button(state.waiting ? "Waiting…" : "Allow with password…", action: password).buttonStyle(Plain()).disabled(state.waiting)
                } else {
                    Button("Use password…", action: password).buttonStyle(.plain).font(.system(size: 12)).foregroundColor(Look.soft).fixedSize().disabled(state.waiting)
                    Text("Allow with Touch ID").font(.system(size: 13.5)).foregroundColor(Look.ink).fixedSize()
                    Finger(view: finger!).frame(width: 32, height: 32)
                }
            }
        }
        .padding(22).frame(width: 430).background(Look.paper).clipShape(corner(16)).overlay(corner(16).strokeBorder(Look.edge))
    }

    /// The app's icon, drawn: this program has no bundle to take it from. Proportions of gui/icon/main.swift.
    private var ocluso: some View {
        let side: CGFloat = 52, shape = corner(side * 0.225)
        let mark = NSImage(size: NSSize(width: side * 0.62, height: side * 0.62), flipped: false) { Brand.drawMark(in: $0, color: Brand.paper, accent: Brand.mint); return true }
        return Image(nsImage: mark).frame(width: side, height: side).background(Color(nsColor: Brand.ink), in: shape).overlay(shape.strokeBorder(Look.iconEdge))
    }
    private func corner(_ r: CGFloat) -> RoundedRectangle { RoundedRectangle(cornerRadius: r, style: .continuous) }
    private func symbol(_ name: String, _ c: Color) -> some View { Image(systemName: name).font(.system(size: 21)).foregroundColor(c) }
    private func tile<V: View>(@ViewBuilder _ v: () -> V) -> some View { v().frame(width: 52, height: 52).background(Look.raised, in: corner(12)).overlay(corner(12).strokeBorder(Look.edge)) }
    /// A path or command is shown in full: ocluso has cut it already, and says so (`cut`).
    private func row(_ name: String, _ value: String, mono: Bool) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(name).font(.system(size: 12.5)).foregroundColor(Look.soft).frame(width: 62, alignment: .leading)
            Text(value).font(.system(size: 12, design: mono ? .monospaced : .default)).foregroundColor(Look.ink).lineLimit(mono ? nil : 9).fixedSize(horizontal: false, vertical: true)
        }
        .accessibilityElement(children: .combine)
    }
    /// One side of the switch. With more than one time, the arrow opens a menu of them.
    private func choice(_ name: String, _ long: Bool, menu times: [Double] = []) -> some View {
        let on = state.long == long
        return HStack(spacing: 0) {
            Button { state.long = long } label: {
                Text(name).font(.system(size: 12.5, weight: on ? .medium : .regular)).foregroundColor(on ? Look.ink : Look.soft).lineLimit(1)
                    .frame(maxWidth: .infinity, minHeight: 26).contentShape(Rectangle())
            }
            .buttonStyle(.plain).accessibilityAddTraits(on ? .isSelected : [])
            if times.count > 1 {
                Rectangle().fill(Look.edge).frame(width: 1, height: 14)
                Button { pick(times) } label: {
                    Image(systemName: "chevron.up.chevron.down").font(.system(size: 9.5, weight: .semibold)).foregroundColor(Look.soft).frame(width: 26, height: 26).contentShape(Rectangle())
                }
                .buttonStyle(.plain).accessibilityLabel("Other times")
            }
        }
        .background { if on { corner(5).fill(Look.raised).overlay(corner(5).strokeBorder(Look.edge)) } }
    }

    private func pick(_ times: [Double]) {
        let m = NSMenu()
        for t in times {
            let i = TimeItem(title: spoken(t), action: #selector(TimeItem.chosen), keyEquivalent: "")
            i.target = i
            i.state = t == state.seconds ? .on : .off
            i.run = { [state] in state.seconds = t; state.long = true }
            m.addItem(i)
        }
        m.popUp(positioning: m.items.first { $0.state == .on }, at: NSEvent.mouseLocation, in: nil)
    }

    private struct Plain: ButtonStyle {
        func makeBody(configuration c: Configuration) -> some View {
            c.label.font(.system(size: 13)).foregroundColor(Look.ink).padding(.horizontal, 14).frame(height: 30)
                .background(Look.raised, in: RoundedRectangle(cornerRadius: 6, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).strokeBorder(Look.edge)).opacity(c.isPressed ? 0.7 : 1)
        }
    }
    private struct Finger: NSViewRepresentable {
        let view: NSView
        func makeNSView(context: Context) -> NSView { view }
        func updateNSView(_ v: NSView, context: Context) {}
    }
}

private final class TimeItem: NSMenuItem {
    var run: () -> Void = {}
    @objc func chosen() { run() }
}

/// The icon of the app this was started from: Claude, Terminal, Cursor. Looked up
/// from the processes above `from`, or above this one, so an agent can't choose it.
/// nil if no app is found, or the process is gone: better none than a wrong one.
func startedFrom(_ from: Int32?) -> NSImage? {
    var pid = from ?? getppid()
    for _ in 0..<40 where pid > 1 {
        if let app = NSRunningApplication(processIdentifier: pid), app.activationPolicy == .regular, let i = app.icon { return i }
        var info = kinfo_proc(), size = MemoryLayout<kinfo_proc>.stride
        var mib = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
        guard sysctl(&mib, 4, &info, &size, nil, 0) == 0, size > 0 else { return nil }
        pid = info.kp_eproc.e_ppid
    }
    return nil
}

private final class Panel: NSPanel {
    override var canBecomeKey: Bool { true }
}

/// Shows the window and waits. `evaluate` starts the question on a context;
/// `done` gets the context that was approved and how long for, or the error.
/// It never returns: `done` ends the program.
func askInWindow(_ ask: Ask, reason: String, evaluate: @escaping (LAContext, _ password: String?, @escaping (Error?) -> Void) -> Void, done: @escaping (LAContext, Double, Error?) -> Never) -> Never {
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory) // no Dock icon, no menu bar
    let state = AskState()
    let offers = ask.offers ?? []
    state.seconds = ask.usual.flatMap { offers.contains($0) ? $0 : nil } ?? offers.first ?? 0
    state.long = ask.preset == true && state.seconds > 0
    let context = LAContext()
    context.touchIDAuthenticationAllowableReuseDuration = 0 // unlocking the Mac a moment ago doesn't count
    var current = context
    let finger: NSView? = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) ? LAAuthenticationView(context: context, controlSize: .small) : nil
    var over = false
    var panel: NSPanel?
    func end(_ c: LAContext, _ e: Error?) {
        guard !over else { return }
        over = true
        done(c, state.long ? state.seconds : 0, e)
    }
    func password() {
        guard !state.waiting else { return }
        state.waiting = true
        // Another context without the view, so that the system shows its own window.
        let c = LAContext()
        c.touchIDAuthenticationAllowableReuseDuration = 0
        let text = ask.short(reason)
        c.localizedReason = text
        current = c
        context.invalidate()
        panel?.orderOut(nil) // one window at a time
        evaluate(c, text) { e in
            DispatchQueue.main.async {
                let code = (e as NSError?).flatMap { $0.domain == LAError.errorDomain ? LAError.Code(rawValue: $0.code) : nil }
                guard e != nil, code != .userCancel, code != .appCancel, code != .systemCancel else { return end(c, e) }
                // It couldn't ask for the password alone: the system's usual window has it behind a button.
                let usual = LAContext()
                usual.touchIDAuthenticationAllowableReuseDuration = 0
                usual.localizedReason = text
                current = usual
                evaluate(usual, nil) { e in DispatchQueue.main.async { end(usual, e) } }
            }
        }
    }
    let view = AskWindow(ask: ask, icon: startedFrom(ask.from), state: state, finger: finger,
                         cancel: { end(current, NSError(domain: LAError.errorDomain, code: LAError.userCancel.rawValue)) }, password: password)
    let host = NSHostingView(rootView: view)
    let p = Panel(contentRect: NSRect(origin: .zero, size: host.fittingSize), styleMask: [.borderless, .nonactivatingPanel], backing: .buffered, defer: false)
    panel = p
    p.contentView = host
    p.isOpaque = false
    p.backgroundColor = .clear
    p.hasShadow = true
    p.level = .modalPanel
    p.hidesOnDeactivate = false
    p.isMovableByWindowBackground = true
    p.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
    p.title = "Ocluso"
    p.setAccessibilityLabel("Ocluso asks")
    let screen = NSScreen.screens.first { $0.frame.contains(NSEvent.mouseLocation) } ?? NSScreen.main
    if let f = screen?.visibleFrame { p.setFrameOrigin(NSPoint(x: f.midX - p.frame.width / 2, y: f.midY - p.frame.height / 2 + f.height * 0.08)) }
    #if TESTS
    if let path = ProcessInfo.processInfo.environment["OCLUSO_TEST_PICTURE"] { // draws the window off the screen and asks nothing
        p.appearance = NSAppearance(named: ProcessInfo.processInfo.environment["OCLUSO_TEST_DARK"] != nil ? .darkAqua : .aqua)
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) {
            if let b = host.bitmapImageRepForCachingDisplay(in: host.bounds) {
                host.cacheDisplay(in: host.bounds, to: b)
                try? b.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: path))
            }
            end(context, NSError(domain: LAError.errorDomain, code: LAError.userCancel.rawValue))
        }
        app.run()
    }
    #endif
    DispatchQueue.main.async {
        app.activate(ignoringOtherApps: true)
        p.makeKeyAndOrderFront(nil)
        guard finger != nil else { state.password = true; return }
        evaluate(context, nil) { e in
            DispatchQueue.main.async {
                guard !state.waiting else { return } // the password was chosen instead
                let c = (e as NSError?).flatMap { $0.domain == LAError.errorDomain ? LAError.Code(rawValue: $0.code) : nil }
                // Too many wrong fingers, or the lid was closed: the password is left.
                if let c, [.authenticationFailed, .biometryLockout, .biometryNotAvailable, .biometryNotEnrolled, .userFallback].contains(c) { state.password = true; return }
                end(context, e)
            }
        }
    }
    app.run()
    exit(1)
}
