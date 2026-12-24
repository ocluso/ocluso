import SwiftUI

// Motion (decided 21 Dec 2026): what you open slides in, and its lines draw themselves once. All of it is off
// when the Mac says to reduce motion.

/// Runs a change with an animation, or without one when the Mac reduces motion.
@MainActor func withMotion(_ animation: Animation = .easeOut(duration: 0.18), _ change: () -> Void) {
    if NSWorkspace.shared.accessibilityDisplayShouldReduceMotion { change() } else { withAnimation(animation, change) }
}

/// Draws its content in once when it appears: the content gets a number that goes from 0 to 1, to trim its
/// lines and grow its bars with. With Reduce Motion it is 1 from the start.
struct DrawnIn<Content: View>: View {
    var delay: Double = 0
    /// How long the drawing takes.
    var duration: Double = 0.5
    @ViewBuilder let content: (CGFloat) -> Content
    @State private var t: CGFloat = 0
    @Environment(\.accessibilityReduceMotion) private var still
    /// For pictures: a fixed point of the drawing, so a half-drawn line can be looked at.
    nonisolated(unsafe) static var previewAt: CGFloat? { get { Preview.at } set { Preview.at = newValue } }

    var body: some View {
        Step(t: Preview.at ?? (still ? 1 : t), content: content)
            .onAppear {
                guard !still, Preview.at == nil else { t = 1; return }
                withAnimation(.easeOut(duration: duration).delay(delay)) { t = 1 }
            }
    }

    private struct Step: View, Animatable {
        var t: CGFloat
        let content: (CGFloat) -> Content
        var animatableData: CGFloat { get { t } set { t = newValue } }
        var body: some View { content(t) }
    }
}

/// Kept outside the generic type, which can hold no stored statics.
private enum Preview { nonisolated(unsafe) static var at: CGFloat? }

/// A card you can click rises a little under the pointer.
struct Lift: ViewModifier {
    var on = true
    @State private var over = false
    @Environment(\.accessibilityReduceMotion) private var still
    func body(content: Content) -> some View {
        content
            .offset(y: on && over && !still ? -2 : 0)
            .shadow(color: .black.opacity(on && over ? 0.12 : 0), radius: 6, y: 3)
            .animation(still ? nil : .easeOut(duration: 0.12), value: over)
            .onHover { over = $0 }
    }
}

/// A soft amber ring that grows out of what waits for your answer right now and fades, out and back in two
/// seconds, for as long as it waits. Only for that: an agent's request you have not answered. Nothing is drawn
/// when the Mac reduces motion.
struct Pulse: ViewModifier {
    var on = true
    /// The corner radius of what it is put on.
    var radius: CGFloat = 8
    @Environment(\.accessibilityReduceMotion) private var still
    /// How far the ring grows.
    static let reach: CGFloat = 6
    /// For pictures: a fixed point of the pulse, from 0 to 1. A picture can't move.
    nonisolated(unsafe) static var previewAt: CGFloat?
    /// For pictures: keys drawn as asked for now. The made-up homes have no agent waiting.
    nonisolated(unsafe) static var previewAsked: Set<String> = []

    func body(content: Content) -> some View {
        content.background { if on, !still || Self.previewAt != nil { Ring(radius: radius) } }
    }

    /// Whether an agent waits for your answer about this key right now. A request stays in the day's log after
    /// you answered it, so the log alone can't say.
    @MainActor static func waiting(_ key: String, _ store: TokenStore) -> Bool {
        previewAsked.contains(key) || store.asks.contains { $0.name == key }
    }

    private struct Ring: View {
        let radius: CGFloat
        @State private var t: CGFloat = 0
        var body: some View {
            Step(t: Pulse.previewAt ?? t, radius: radius)
                .allowsHitTesting(false).accessibilityHidden(true)
                .onAppear {
                    guard Pulse.previewAt == nil else { return }
                    withAnimation(.easeOut(duration: 1).repeatForever(autoreverses: true)) { t = 1 }
                }
        }
    }

    /// The ring at one moment: it starts at the edge, full amber and no width, and ends 6 points out, clear.
    private struct Step: View, Animatable {
        var t: CGFloat
        let radius: CGFloat
        var animatableData: CGFloat { get { t } set { t = newValue } }
        var body: some View {
            let w = Pulse.reach * t
            RoundedRectangle(cornerRadius: radius + w / 2, style: .continuous)
                .stroke(Palette.amberFill.opacity(0.7 * (1 - t)), lineWidth: w)
                .padding(-w / 2)
        }
    }
}
