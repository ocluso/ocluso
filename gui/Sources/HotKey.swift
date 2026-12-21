import AppKit
import Carbon.HIToolbox

/// Control-Option-O from anywhere. Carbon's hot keys need no Accessibility permission.
@MainActor
final class HotKey: ObservableObject {
    static let shared = HotKey()
    static let label = "⌃⌥O"
    /// False while on if another app already has the shortcut.
    @Published private(set) var active = false
    /// VoiceOver's own commands start with Control-Option, so it goes first.
    @Published private(set) var voiceOver = false
    private var watch: NSKeyValueObservation?
    private var key: EventHotKeyRef?
    private var handler: EventHandlerRef?

    func update(on: Bool) {
        if let k = key { UnregisterEventHotKey(k); key = nil }
        active = false
        voiceOver = NSWorkspace.shared.isVoiceOverEnabled
        if watch == nil {
            watch = NSWorkspace.shared.observe(\.isVoiceOverEnabled) { _, _ in Task { @MainActor in HotKey.shared.update(on: TokenStore.shared.shortcutOn) } }
        }
        guard on, !voiceOver else { return }
        if handler == nil {
            var spec = EventTypeSpec(eventClass: OSType(kEventClassKeyboard), eventKind: UInt32(kEventHotKeyPressed))
            InstallEventHandler(GetApplicationEventTarget(), { _, _, _ in
                Task { @MainActor in HotKey.shared.pressed() }
                return noErr
            }, 1, &spec, nil, &handler)
        }
        let id = EventHotKeyID(signature: OSType(0x4F434C55), id: 1) // "OCLU"
        active = RegisterEventHotKey(UInt32(kVK_ANSI_O), UInt32(controlKey | optionKey), id, GetApplicationEventTarget(), 0, &key) == noErr
    }

    /// Opens the window ready to type, or puts it away if it is already in front.
    func pressed() {
        if NSApp.isActive, let w = Nav.mainWindow, w.isKeyWindow, w.attachedSheet == nil { return NSApp.hide(nil) }
        let nav = Nav.shared
        nav.summoned = true
        TokenStore.shared.show()
        nav.openSearch()
    }
}
