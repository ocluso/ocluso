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
    @ViewBuilder let content: (CGFloat) -> Content
    @State private var t: CGFloat = 0
    @Environment(\.accessibilityReduceMotion) private var still
    /// For pictures: a fixed point of the drawing, so a half-drawn line can be looked at.
    nonisolated(unsafe) static var previewAt: CGFloat? { get { Preview.at } set { Preview.at = newValue } }

    var body: some View {
        Step(t: Preview.at ?? (still ? 1 : t), content: content)
            .onAppear {
                guard !still, Preview.at == nil else { t = 1; return }
                withAnimation(.easeOut(duration: 0.5).delay(delay)) { t = 1 }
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
