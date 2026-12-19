import AppKit
import SwiftUI

// Writes every preview in LanePreviews.gallery as a PNG, light and dark: gui/render-previews.sh [folder].
@main
struct RenderPreviews {
    @MainActor static func main() {
        let out = URL(fileURLWithPath: CommandLine.arguments.dropFirst().first ?? "build/previews")
        try? FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
        _ = NSApplication.shared
        for (name, width, view) in LanePreviews.gallery {
            for (theme, scheme, look) in [("light", ColorScheme.light, NSAppearance.Name.aqua), ("dark", .dark, .darkAqua)] {
                NSApp.appearance = NSAppearance(named: look)
                let r = ImageRenderer(content: view.frame(width: width).environment(\.colorScheme, scheme))
                r.scale = 2
                var png: Data?
                NSAppearance(named: look)!.performAsCurrentDrawingAppearance {
                    if let cg = r.cgImage { png = NSBitmapImageRep(cgImage: cg).representation(using: .png, properties: [:]) }
                }
                let file = out.appendingPathComponent("\(name) · \(theme).png")
                if let png { try? png.write(to: file); print(file.path) } else { print("could not render \(name)") }
            }
        }
    }
}
