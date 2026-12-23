import SwiftUI

struct AppCommands: Commands {
    @ObservedObject var store: TokenStore
    /// The open key's level when nothing may copy it ("sealed", "vault"). From the app: a menu isn't rebuilt for what it watches itself.
    let outLevel: String?

    @ObservedObject private var nav = Nav.shared
    @AppStorage(ViewMode.key) private var viewMode = ViewMode.standard
    @AppStorage(ViewMode.hintKey) private var simpleHintDone = false

    var body: some Commands {
        let noCLI = store.loadState == .cliMissing
        let inSheet = store.presenting
        CommandGroup(replacing: .newItem) {
            Button("Add Key…") { store.show(sheet: .add) }.keyboardShortcut("n").disabled(noCLI || inSheet)
            Button("Add AWS Profile…") { store.show(sheet: .awsProfile) }.disabled(noCLI || inSheet || store.awsProfiles.isEmpty)
            Button("New SSH Key…") { store.show(sheet: .newSSH(old: nil, name: nil, resume: nil)) }.disabled(noCLI || inSheet)
            Divider()
            if store.canConvert {
                Button("Set Up Project…") { if let url = Self.chooseProject() { store.show(sheet: .setUpProject(url)) } }.disabled(noCLI || inSheet)
            }
            Menu("Import") {
                if store.canConvert {
                    Button(".env File…") { if let url = Self.chooseFile("Choose a .env file") { store.show(sheet: .convert(url)) } }.keyboardShortcut("o").disabled(noCLI || inSheet)
                }
                Button("From a File…") { if let url = Self.chooseFile() { store.show(sheet: .importFile(url)) } }.disabled(noCLI || inSheet)
                Button("Key File…") { if let url = Self.chooseFile("Choose an SSH key, .pem, .p8, .p12 or service account") { store.show(sheet: .keep(path: url.path, replacing: nil)) } }.disabled(noCLI || inSheet)
                Button("Shell Files…") { store.show(sheet: .importRC) }.disabled(noCLI || inSheet)
            }
            Divider()
            Button("Connect Agents…") { store.show(sheet: .agents) }.disabled(noCLI || inSheet)
            Button("Send Activity to a Log Tool…") { store.show(sheet: .sendLog) }.disabled(noCLI || inSheet || store.logTo == nil)
            Button("Set Up This Mac…") { SetupRun.shared.reopen() }.disabled(noCLI || inSheet)
        }
        CommandGroup(after: .textEditing) {
            Button("Find") { store.show(); nav.openSearch() }.keyboardShortcut("f").disabled(inSheet)
        }
        CommandGroup(before: .sidebar) {
            ForEach(Nav.Section.allCases) { sec in
                Button(sec.rawValue) { store.show(); nav.go(section: sec) }.keyboardShortcut(sec.shortcut).disabled(inSheet)
            }
            Divider()
            Button("History") { store.show(); nav.go(.activity) }.keyboardShortcut("5").disabled(inSheet)
            Button("Alerts") { store.show(); nav.go(.alerts) }.keyboardShortcut("6").disabled(inSheet)
            Button("Clean Up") { store.show(); nav.go(.clean) }.keyboardShortcut("7").disabled(inSheet)
            Button("Break-In") { store.show(); nav.go(.breakIn) }.keyboardShortcut("8").disabled(inSheet)
            Divider()
            Button(viewMode == .simple ? "Show Timeline and Lines" : "Hide Timeline and Lines") { viewMode = viewMode == .simple ? .detailed : .simple; simpleHintDone = true }
                .keyboardShortcut("s", modifiers: [.command, .shift]).disabled(inSheet)
            Divider()
            Button("Larger Text") { store.textSize = min(store.textSize + 1, Theme.textSizes.count - 1) }.keyboardShortcut("+").disabled(inSheet || store.textSize == Theme.textSizes.count - 1)
            Button("Smaller Text") { store.textSize = max(store.textSize - 1, 0) }.keyboardShortcut("-").disabled(inSheet || store.textSize == 0)
            Divider()
            Button("Refresh") { Task { await store.retry() } }.keyboardShortcut("r")
            Divider()
        }
        CommandGroup(replacing: .help) {
            Button("Ocluso Help") { NSWorkspace.shared.open(URL(string: "https://ocluso.example.com/docs.html")!) }.keyboardShortcut("?")
            Button("What's New in Ocluso") { NSWorkspace.shared.open(URL(string: "https://github.com/DeeAjayi/ocluso/releases")!) }
            Divider()
            Button("Report a Problem…") { NSWorkspace.shared.open(URL(string: "https://github.com/DeeAjayi/ocluso/issues/new")!) }
        }
        // SwiftUI may not have updated this menu when a shortcut is pressed, so
        // the items look up the selected key themselves instead of being disabled.
        CommandMenu("Key") {
            Button("Replace…") { key { if $0.canReplace { store.show(.key($0.name), sheet: .rotate($0)) } } }.keyboardShortcut("r", modifiers: [.command, .shift])
            Button("Check") { key { t in if !store.busy { Task { await store.check(t.name) } } } }.keyboardShortcut("k")
            // A Sealed or Vault key can't be copied: its level stands where the shortcut was.
            if let level = outLevel {
                Button("Copy for \(Clipboard.seconds) Seconds") {}.badge(Text(LevelPicker.title(level))).disabled(true)
            } else {
                Button("Copy for \(Clipboard.seconds) Seconds") { key { t in if store.canCopy(t) { Task { await store.copy(t) } } } }.keyboardShortcut("c", modifiers: [.command, .shift])
            }
            Button("Edit…") { key { store.show(.key($0.name), sheet: .edit($0)) } }.keyboardShortcut("i") // as Get Info; ⌘E is the system's "Use Selection for Find"
            Divider()
            Button("Level…") { key { t in store.show(.key(t.name)); nav.showLevel += 1 } }.keyboardShortcut("l", modifiers: [.command, .shift])
            Divider()
            Button("More Actions…") { nav.popUpActions() }.keyboardShortcut("a", modifiers: [.command, .shift]) // ⌘. is the system's Cancel
            Button("Check All Keys") { if !store.busy, !store.tokens.isEmpty { Task { await store.check() } } }.keyboardShortcut("k", modifiers: [.command, .shift])
            Divider()
            Button("Delete…") { key { store.show(.key($0.name)); store.deleting = $0 } }
        }
    }

    /// Runs `f` with the selected key, unless a sheet is open.
    private func key(_ f: (Token) -> Void) {
        guard !store.presenting, store.loadState != .cliMissing, let t = nav.selectedToken else { return NSSound.beep() }
        f(t)
    }

    static func chooseFile(_ message: String = "Choose .npmrc, ~/.aws/credentials or a .env file") -> URL? {
        let p = NSOpenPanel()
        p.message = message
        p.showsHiddenFiles = true
        p.directoryURL = FileManager.default.homeDirectoryForCurrentUser
        return p.runModal() == .OK ? p.url : nil
    }

    static func chooseProject() -> URL? {
        let p = NSOpenPanel()
        p.message = "Choose the project's folder"
        p.prompt = "Choose"
        p.canChooseFiles = false
        p.canChooseDirectories = true
        return p.runModal() == .OK ? p.url : nil
    }
}
