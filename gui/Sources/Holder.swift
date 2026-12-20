import ServiceManagement
import SwiftUI

/// The key holder (Contents/Resources/ocluso-holder): a login item of the app,
/// registered from the plist inside the signed bundle, so nothing in the
/// user's own folders says what runs. See docs/HOLDER.md.
enum KeyHolder {
    static let service = SMAppService.agent(plistName: "dev.ocluso.holder.plist")

    static var on: Bool { service.status == .enabled }

    static func set(_ on: Bool) throws {
        if on { try service.register() } else { try service.unregister() }
    }

    static var statusLine: String {
        switch service.status {
        case .enabled: return "On. Keys you move into it can\u{2019}t be read by other programs, only used for their allowed hosts."
        case .requiresApproval: return "Waiting for you to allow it in System Settings \u{2192} General \u{2192} Login Items."
        case .notFound: return "Not in this copy of the app. Ocluso.app from the website has it."
        default: return "Off. Keys stay in your login keychain, where shims hand them to commands."
        }
    }
}

/// Settings → Access → Key holder.
struct KeyHolderSettings: View {
    @State private var on = KeyHolder.on
    @State private var saved = KeyHolder.on
    @State private var error: String?
    @State private var line = KeyHolder.statusLine

    var body: some View {
        SettingsGroup(title: "Key holder (preview)") {
            SettingsRow(label: "Keep chosen keys out of other programs\u{2019} reach", help: error ?? line) {
                SettingsSwitch(label: "Key holder", on: $on)
            }
            if KeyHolder.service.status == .requiresApproval {
                SettingsRow(label: "Allow it in Login Items") {
                    Button("Open System Settings") { SMAppService.openSystemSettingsLoginItems() }.buttonStyle(PillButton())
                }
            }
            SettingsRow(label: "Move a key in", help: "In Terminal: ocluso holder move NAME --host HOST. If macOS ever asks whether another program may use \u{201C}ocluso holder\u{201D} items, click Deny: the holder never needs you to allow anything.")
        }
        .onChange(of: on) { _, v in
            guard v != saved else { return }
            do {
                try KeyHolder.set(v)
                saved = v
                error = nil
            } catch {
                self.error = error.localizedDescription
                on = saved
            }
            line = KeyHolder.statusLine
        }
    }
}
