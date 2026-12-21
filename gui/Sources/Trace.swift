import SwiftUI

/// Mirrors `ocluso log --trace REF --json`. The CLI works out the answer; the app shows it.
struct TraceResponse: Decodable {
    var ref: String
    var summary: String
    var why: String
    var then: String?
    var fix: String?
    var who: String
    var session: String?
    var folder: String?
    var flags: [Flag]?
    var started_by: [String]? // the programs behind the command, nearest first
    var unknown: String?      // one of them that may be an AI tool ocluso took for you
    var entries: [AuditEntry] // oldest first, with "end" entries

    /// Something in the session worth a look: what happened and why it stands out. Not a verdict.
    struct Flag: Decodable, Hashable {
        var kind: String
        var level: String // warn | note
        var text: String
        var ref: String?
    }
}

// MARK: - What happened


// MARK: - The session on a line of time

/// Two or more views of one thing, one shown at a time.
struct ViewSwitch: View {
    let choices: [String]
    @Binding var picked: Int
    var body: some View {
        HStack(spacing: 2) {
            ForEach(Array(choices.enumerated()), id: \.offset) { i, c in
                let on = picked == i
                Button { picked = i } label: {
                    Text(c).font(.ui(size: 12.5, weight: on ? .semibold : .medium)).foregroundStyle(on ? Theme.ink : Theme.soft).monospacedDigit()
                        .padding(.horizontal, 12).frame(minHeight: S(26))
                        .background { if on { RoundedRectangle(cornerRadius: 4, style: .continuous).fill(Theme.raised).strokeBorder(Theme.edge) } }
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain).accessibilityAddTraits(on ? .isSelected : [])
            }
        }
        .padding(2).background(Theme.field, in: Theme.shape).overlay(Theme.shape.strokeBorder(Theme.line))
        .fixedSize()
    }
}
