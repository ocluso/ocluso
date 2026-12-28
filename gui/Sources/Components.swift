import SwiftUI

// MARK: - A key's state in words

@MainActor enum KeyWords {
    /// What is wrong, for a list row: "Runs out in 9 days".
    static func short(_ t: Token) -> String {
        if t.isInvalid { return "Doesn't work any more" }
        if let e = t.expires_at, t.ends == e { return left(e, t.health.expires_in_days, "Runs out", "Ran out") }
        if let due = t.health.rotation_due { return left(due, t.health.rotation_in_days, "Replace", "Was due") }
        return t.health.reasons?.first.map(sentence) ?? "Needs a look"
    }

    private static func left(_ d: Date, _ days: Int?, _ ahead: String, _ past: String) -> String {
        let n = days ?? Int((d.timeIntervalSinceNow / 86400).rounded())
        if d <= Date() { return n == 0 ? "\(past) today" : "\(past) \(Fmt.count(-n, "day")) ago" }
        return n == 0 ? "\(ahead) today" : (n == 1 ? "\(ahead) tomorrow" : "\(ahead) in \(n) days")
    }

    /// What to do about it, for a notification: one short line.
    static func advice(_ t: Token) -> String {
        if t.isInvalid { return "\(KeyWords.sentence(provider(t))) refuses it." }
        if let k = t.key_file { return k.isSSH ? "Make a new SSH key." : "Get a new file, then replace it." }
        return t.canReplace ? "Replace it before commands fail." : t.isElsewhere ? "Change it in \(t.storeLabel)." : "Sign in again."
    }

    private static func provider(_ t: Token) -> String { providerName(t) ?? "its provider" }
    static func providerName(_ t: Token) -> String? { ["", "custom", "jwt"].contains(t.provider ?? "") ? nil : ProviderStyle.info(t.provider).label }

    /// The quiet text at the end of a list row.
    static func trailing(_ t: Token) -> String {
        if t.isUnverified { return t.last_check?.status == "error" ? "couldn't check" : (hasCheck(t) ? "not checked" : "no check") }
        return t.ends.map(Fmt.short) ?? ""
    }
    /// It could be checked, but the last check did not say it works.
    static func unconfirmed(_ t: Token) -> Bool { hasCheck(t) && t.last_check?.status != "valid" }
    static func hasCheck(_ t: Token) -> Bool { t.check != nil || !["", "custom"].contains(t.provider ?? "") }

    /// The one status line on the key's page.
    static func status(_ t: Token) -> (word: String, rest: String, color: Color) {
        if let k = t.key_file { return (k.label, (k.id.map { $0.isEmpty ? "" : " " + Outside.text($0, max: 60) } ?? "") + ", kept in Ocluso", Theme.ink) }
        guard let c = t.last_check else {
            return ("Not checked yet", hasCheck(t) ? "" : ". Choose its provider under Edit", Theme.soft)
        }
        let when = ", checked \(Fmt.ago(c.at))"
        switch c.status {
        case "valid":
            if let e = t.expires_at, e <= Date() { return ("Ran out", " since the last check, \(Fmt.ago(c.at))", Theme.bad) }
            return ("Works", (c.identity.map { $0.isEmpty ? "" : " as \($0)" } ?? "") + when, Theme.good)
        case "invalid": return ("Doesn't work", c.message.map { ": \($0)" } ?? "", Theme.bad)
        default: return ("Couldn't be checked", c.message.map { ": \(plain($0, t))" } ?? "", Theme.soft)
        }
    }

    /// Go's network errors, for people.
    static func plain(_ message: String, _ t: Token) -> String {
        let offline = ["dial tcp", "no such host", "connection refused", "network is unreachable", "timeout", "deadline exceeded"]
        return offline.contains { message.contains($0) } ? "\(provider(t)) didn't answer. Are you online?" : message
    }

    nonisolated static func sentence(_ s: String) -> String { s.prefix(1).uppercased() + s.dropFirst() }

    static func agents(_ t: Token) -> String {
        guard let some = t.agents else { return "Can use it, not print it" }
        return some.isEmpty ? "Off-limits" : "Only \(some.map(Agents.label).formatted(.list(type: .and))), without being shown it"
    }

    /// Everything VoiceOver should say for a row.
    static func spoken(_ t: Token) -> String {
        "\(t.name), " + (t.needsAttention ? "needs you: \(short(t))" : (t.isUnverified ? trailing(t) : "works" + (t.ends.map { ", until \(Fmt.long($0))" } ?? "")))
    }
}

// MARK: - Provider marks

enum ProviderStyle {
    /// Where to create a new key. Only for the provider's own site: `api_url`
    /// is editable metadata, so never build a link from it.
    @MainActor static func tokenPage(_ t: Token) -> URL? {
        guard (t.api_url ?? "").isEmpty else { return nil }
        if let page = ProviderInfo.all.first(where: { $0.name == t.provider })?.page { return URL(string: page) }
        return nil
    }

    /// A colour people know the service by, and its initials. No logos.
    private static let marks: [String: (String, String, UInt32)] = [
        "github": ("GitHub", "GH", 0x24292F), "gitlab": ("GitLab", "GL", 0xE2512A), "openai": ("OpenAI", "O", 0x0F8F73),
        "anthropic": ("Anthropic", "A", 0xC8623F), "gemini": ("Gemini", "G", 0x2F6FE4), "aws": ("AWS", "aws", 0xB85C00),
        "jwt": ("JWT", "jwt", 0x7A2F8F), "custom": ("Custom check", "", 0x586A6D), "cloudflare": ("Cloudflare", "CF", 0xD9650B),
        "vercel": ("Vercel", "V", 0x171717), "netlify": ("Netlify", "N", 0x0E7F86), "digitalocean": ("DigitalOcean", "DO", 0x0B62E0),
        "heroku": ("Heroku", "H", 0x6B3FA0), "render": ("Render", "R", 0x5A2FD6), "supabase": ("Supabase", "S", 0x1E8A5B),
        "neon": ("Neon", "N", 0x0B8F5F), "terraform": ("HCP Terraform", "TF", 0x6D3FD1), "pulumi": ("Pulumi", "P", 0xB8459A),
        "npm": ("npm", "npm", 0xC22A2A), "circleci": ("CircleCI", "CI", 0x2B3440), "buildkite": ("Buildkite", "BK", 0x128A55),
        "snyk": ("Snyk", "SN", 0x43397D), "postman": ("Postman", "PM", 0xDE5425), "sentry": ("Sentry", "SE", 0x4B2E74),
        "datadog": ("Datadog", "DD", 0x632CA6), "docker": ("Docker Hub", "DH", 0x1D63ED), "azure": ("Azure", "AZ", 0x0078D4), "tailscale": ("Tailscale", "TS", 0x3A3F45),
        "pagerduty": ("PagerDuty", "PD", 0x04803A), "slack": ("Slack", "SL", 0x4A154B),
        "linear": ("Linear", "L", 0x4F5BD0), "notion": ("Notion", "N", 0x2F2B29), "figma": ("Figma", "F", 0xD8452B),
        "airtable": ("Airtable", "AT", 0x1A74C9), "asana": ("Asana", "AS", 0xD9484A), "stripe": ("Stripe", "S", 0x5B52E8),
        "sendgrid": ("SendGrid", "SG", 0x1578B8), "resend": ("Resend", "R", 0x1C1C1E), "typesafe": ("TypeSafe", "TS", 0x2A5FB0),
        "huggingface": ("Hugging Face", "HF", 0xA66A00), "openrouter": ("OpenRouter", "OR", 0x5560C8), "groq": ("Groq", "GQ", 0xD94A2B),
        "mistral": ("Mistral", "M", 0xD8560B), "xai": ("xAI", "xAI", 0x1A1A1D), "deepseek": ("DeepSeek", "DS", 0x3D5BEA),
        "cohere": ("Cohere", "CO", 0x39594D), "replicate": ("Replicate", "RE", 0x28242B), "elevenlabs": ("ElevenLabs", "11", 0x232323),
    ]

    /// The provider's own mark, where there is one to use.
    static func slug(_ p: String?) -> String? {
        guard let p else { return nil }
        let other = ["gemini": "googlegemini", "mistral": "mistralai", "jwt": "jsonwebtokens"]
        let s = other[p] ?? p
        return BrandIcons.paths[s] == nil ? nil : s
    }

    @MainActor static func info(_ p: String?) -> (label: String, letters: String, color: UInt32) {
        if let m = marks[p ?? ""] { return (m.0, m.1, m.2) }
        let label = ProviderInfo.all.first { $0.name == p }?.label ?? p ?? ""
        return (label.isEmpty || label == "none" ? "Key" : label, String(label.prefix(2)).uppercased(), 0x4F6266)
    }
}

/// The provider's own mark in ink, or its initials. From 34 points on it sits in a box of its own.
struct ProviderMark: View {
    let provider: String?
    var name = "" // its initial stands in when the provider is unknown
    var size: CGFloat = 22
    var body: some View {
        let i = ProviderStyle.info(provider)
        let letters = provider == nil || provider == "none" ? String(name.prefix(1)).uppercased() : i.letters
        Glyph(size: size) {
            if let slug = ProviderStyle.slug(provider), let mark = BrandIcons.image(slug) {
                Image(nsImage: mark).resizable().renderingMode(.template).scaledToFit()
            } else if letters.isEmpty {
                Image(systemName: "key").resizable().scaledToFit().fontWeight(.medium)
            } else {
                Text(letters).font(.system(size: size * (letters.count > 2 ? 0.34 : (letters.count > 1 ? 0.42 : 0.56)), weight: .bold)).fixedSize()
            }
        }
        .foregroundStyle(Theme.ink)
    }
}

/// A key's mark: its provider's, or what kind of file it is.
struct KeyMark: View {
    let token: Token?
    var name = ""
    var size: CGFloat = 22
    var body: some View {
        if let k = token?.key_file { SymbolMark(symbol: KeyFileInfo.symbol(k.kind), tint: Theme.ink, size: size) } else { ProviderMark(provider: token?.provider, name: token?.name ?? name, size: size) }
    }
}

/// Centres a mark; large ones get a hairline box.
private struct Glyph<Content: View>: View {
    let size: CGFloat
    @ViewBuilder var content: Content
    var body: some View {
        let boxed = size >= 34
        content.frame(width: size * (boxed ? 0.5 : 0.68), height: size * (boxed ? 0.5 : 0.68))
            .frame(width: size, height: size)
            .background { if boxed { RoundedRectangle(cornerRadius: 8, style: .continuous).fill(Theme.raised).strokeBorder(Theme.line) } }
            .accessibilityHidden(true)
    }
}

/// A symbol in the place of a mark, for things that are not keys.
struct SymbolMark: View {
    let symbol: String
    var tint = Theme.soft
    var size: CGFloat = 22
    var body: some View {
        Glyph(size: size) { Image(systemName: symbol.replacingOccurrences(of: ".fill", with: "")).font(.system(size: size * (size >= 34 ? 0.42 : 0.62), weight: .medium)) }.foregroundStyle(tint)
    }
}

/// The icon of an agent's own app, from the copy on this Mac: the maker's logo where BrandIcons may not have it.
enum AppIcons {
    /// The app of each agent. OpenAI's app is Codex's too.
    static let ids: [String: [String]] = ["codex": ["com.openai.codex"], "vscode": ["com.microsoft.VSCode", "com.microsoft.VSCodeInsiders"], "claude-desktop": ["com.anthropic.claudefordesktop"],
                                          "antigravity": ["com.google.antigravity", "com.google.antigravity-ide"], "grok": ["com.anysphere.sand"], "kiro": ["dev.kiro.desktop"], "goose": ["com.block.goose"]]
    @MainActor private static var found: [String: NSImage?] = [:]
    @MainActor static func image(_ actor: String) -> NSImage? {
        if let i = found[actor] { return i }
        let url = (ids[actor] ?? []).lazy.compactMap { NSWorkspace.shared.urlForApplication(withBundleIdentifier: $0) }.first
        let i = url.map { NSWorkspace.shared.icon(forFile: $0.path) }
        found[actor] = i
        return i
    }
}

/// Who did something: you, or an agent. An agent has its maker's logo, else its app's icon, else two letters.
struct ActorMark: View {
    let actor: String
    var size: CGFloat = 22
    var body: some View {
        switch actor {
        case "human": symbol("person", Theme.you)
        case "check": symbol("checkmark", Theme.good)
        case "claude-code": claude
        case "claude-desktop": if AppIcons.image(actor) != nil { app("CD") } else { claude }
        case "cursor": mark("cursor")
        case "gemini-cli": mark("googlegemini")
        case "windsurf": mark("windsurf")
        case "copilot": mark("githubcopilot")
        case "zed": mark("zedindustries")
        case "junie": mark("jetbrains")
        case "cline": mark("cline")
        case "opencode": mark("opencode")
        case "qwen-code": mark("qwen")
        case "codex": app("CX")
        case "vscode": app("VS")
        case "grok": app("GK")
        case "antigravity": app("AG")
        case "kiro": app("KI")
        case "goose": app("GO")
        case "devin": letters("D")
        case "amp": letters("AM") // Simple Icons' "amp" is AMP the web page format
        case "augment": letters("AU")
        default: symbol("sparkles", Theme.agent)
        }
    }
    private var claude: some View { mark("claude", Color(nsColor: NSColor(name: nil) { $0.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua ? Theme.ns(0xE08A6A) : Theme.ns(0xB9552F) })) }
    /// App icons have a margin of their own, so they take more of the square than a bare mark.
    @ViewBuilder private func app(_ s: String) -> some View {
        if let i = AppIcons.image(actor) { Image(nsImage: i).resizable().interpolation(.high).frame(width: size * 0.92, height: size * 0.92).frame(width: size, height: size).accessibilityHidden(true) } else { letters(s) }
    }
    private func symbol(_ n: String, _ tint: Color) -> some View { Glyph(size: size) { Image(systemName: n).font(.system(size: size * (size >= 34 ? 0.42 : 0.6), weight: .medium)) }.foregroundStyle(tint) }
    @ViewBuilder private func mark(_ slug: String, _ tint: Color = Theme.ink) -> some View {
        if let m = BrandIcons.image(slug) { Glyph(size: size) { Image(nsImage: m).resizable().renderingMode(.template).scaledToFit() }.foregroundStyle(tint) }
    }
    private func letters(_ s: String) -> some View { Glyph(size: size) { Text(s).font(.system(size: size * 0.42, weight: .bold)).fixedSize() }.foregroundStyle(Theme.ink) }
}

// MARK: - Layout helpers

struct InlineError: View {
    let text: String
    var body: some View {
        Label(text, systemImage: "exclamationmark.triangle.fill").foregroundStyle(Theme.bad).font(.callout)
            .lineLimit(6).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
    }
}

/// A command or name in a list of facts.
struct Chip: View {
    let text: String
    var body: some View {
        Text(text).font(.ui(size: 13, design: .monospaced)).lineLimit(1).truncationMode(.middle)
            .padding(.horizontal, 6).padding(.vertical, 2)
            .background(Theme.field, in: RoundedRectangle(cornerRadius: 4, style: .continuous))
            .foregroundStyle(Theme.ink)
    }
}

struct ChipRow: View {
    let items: [String]
    var body: some View { FlowLayout(spacing: 5) { ForEach(items, id: \.self) { Chip(text: $0) } } }
}

struct FlowLayout: Layout {
    var spacing: CGFloat = 6
    /// Items wider than the line are offered the line's width, so they can truncate.
    private func size(_ s: LayoutSubview, _ maxW: CGFloat) -> CGSize {
        let sz = s.sizeThatFits(.unspecified)
        return sz.width > maxW ? s.sizeThatFits(ProposedViewSize(width: maxW, height: nil)) : sz
    }
    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let maxW = proposal.width ?? .infinity
        var x: CGFloat = 0, y: CGFloat = 0, rowH: CGFloat = 0, widest: CGFloat = 0
        for s in subviews {
            let sz = size(s, maxW)
            if x > 0 && x + sz.width > maxW { x = 0; y += rowH + spacing; rowH = 0 }
            x += sz.width + spacing
            rowH = max(rowH, sz.height)
            widest = max(widest, x - spacing)
        }
        return CGSize(width: min(widest, maxW), height: y + rowH)
    }
    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        var x = bounds.minX, y = bounds.minY, rowH: CGFloat = 0
        for s in subviews {
            let sz = size(s, bounds.width)
            if x > bounds.minX && x + sz.width > bounds.maxX + 0.5 { x = bounds.minX; y += rowH + spacing; rowH = 0 }
            s.place(at: CGPoint(x: x, y: y), proposal: ProposedViewSize(sz))
            x += sz.width + spacing
            rowH = max(rowH, sz.height)
        }
    }
}

/// A command the user can copy (commands only - never values).
struct CommandSnippet: View {
    let command: String
    @State private var copied = false
    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(command).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
            Button {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(command, forType: .string)
                copied = true
                DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { copied = false }
            } label: {
                Text(copied ? "Copied" : "Copy").font(.ui(size: 11.5, weight: .semibold)).foregroundStyle(Theme.accent)
            }
            .buttonStyle(.plain).help("Copy this command").accessibilityLabel(copied ? "Copied" : "Copy command")
        }
        .font(.ui(size: 13, design: .monospaced)).foregroundStyle(Theme.ink)
        .padding(.horizontal, 10).padding(.vertical, 7)
        .background(Theme.field, in: Theme.shape)
        .overlay(Theme.shape.strokeBorder(Theme.line))
    }
}


/// "GITHUB_TOKEN is on the clipboard. Clears in 0:23"
struct ClipboardCountdown: View {
    let hold: ClipboardHold
    var body: some View {
        Text("\(hold.name) copied. Clears in ")
            + Text(timerInterval: Date()...max(Date(), hold.until), countsDown: true).monospacedDigit()
    }
}
