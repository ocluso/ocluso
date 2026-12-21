import ServiceManagement
import SwiftUI

/// The key holder (Contents/Resources/ocluso-holder): a login item of the app,
/// registered from the plist inside the signed bundle, so nothing in the
/// user's own folders says what runs. See docs/HOLDER.md.
enum KeyHolder {
    static let service = SMAppService.agent(plistName: "dev.ocluso.holder.plist")

    static var on: Bool { service.status == .enabled }
    /// This copy of the app has it: one built without it may not. Looked up in the bundle, because macOS says "not found"
    /// also of a login item that was never turned on.
    static let inBundle = has(Bundle.main.bundleURL)
    static func has(_ app: URL) -> Bool {
        ["Contents/Library/LaunchAgents/dev.ocluso.holder.plist", "Contents/Resources/ocluso-holder"].allSatisfy { FileManager.default.fileExists(atPath: app.appendingPathComponent($0).path) }
    }
    static var available: Bool { inPreview || inBundle }
    nonisolated(unsafe) static var inPreview = false // renders show its states without the signed app

    static func set(_ on: Bool) throws {
        if on { try service.register() } else { try service.unregister() }
    }

    static var statusLine: String {
        guard available else { return "Not in this copy of the app. Ocluso.app from the website has it." }
        switch service.status {
        case .enabled: return "On. Keys you move into it can\u{2019}t be read by other programs, only used for their allowed hosts."
        case .requiresApproval: return "Waiting for you to allow it in System Settings \u{2192} General \u{2192} Login Items."
        default: return "Off. Keys stay in your login keychain, where shims hand them to commands."
        }
    }
}

/// Settings → Access: one line; Sealed is turned on and off in Keys › Sealed and Vault.
struct KeyHolderSettings: View {
    var body: some View {
        SettingsGroup(title: "Sealed and Vault") {
            SettingsRow(label: "Keys other programs can\u{2019}t read") {
                Button("Open") { TokenStore.shared.show(); Nav.shared.go(.sealed) }.buttonStyle(PillButton())
            }
        }
    }
}
