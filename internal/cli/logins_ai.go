package cli

import (
	"os"
	"path/filepath"
	"regexp"

	"github.com/DeeAjayi/ocluso/internal/config"
)

// The logins of AI coding tools. The malware that came in through Vite's dev
// server in December 2026 (CVE-2026-140097) looked for these first. All three
// tools renew their login and write the new one back, so ocluso can't keep a
// copy. It shows them, and names the tool's own better place if it has one.

const loginClaude, loginCodex, loginGemini = "claude", "codex", "gemini"

type aiLogin struct {
	tool, name, path, why string
	// What lasts is counted: a login's refresh token or a key. Access tokens
	// end within hours, and count only if there is nothing else.
	lasting, short *regexp.Regexp
}

func aiLogins() []aiLogin {
	home := config.Home()
	in := func(env, dir, file string) string {
		return filepath.Join(untilde(firstNonEmpty(os.Getenv(env), filepath.Join(home, dir))), file)
	}
	return []aiLogin{
		// https://code.claude.com/docs/en/authentication
		// On a Mac the file is only there if the keychain refused, as over SSH.
		{loginClaude, "Claude Code", in("CLAUDE_CONFIG_DIR", ".claude", ".credentials.json"),
			"Claude Code renews it and writes the new one back, so a copy in ocluso would stop working. On a Mac: /logout, then /login in a terminal that isn't over SSH, and it goes to the keychain. On Linux it has no other place: /logout on computers where you don't need it",
			regexp.MustCompile(`"refreshToken"\s*:\s*"([^"]{8,})"`), regexp.MustCompile(`"accessToken"\s*:\s*"([^"]{8,})"`)},
		// https://learn.chatgpt.com/docs/auth, and codex-rs/login/src/auth/storage.rs:
		// a login kept in the keyring deletes the file.
		{loginCodex, "Codex", in("CODEX_HOME", ".codex", "auth.json"),
			"Codex renews it and writes the new one back, so a copy in ocluso would stop working. Better: cli_auth_credentials_store = \"keyring\" at the top of its config.toml, then codex login, which puts it in the keychain and deletes this file",
			regexp.MustCompile(`"(?:refresh_token|OPENAI_API_KEY|personal_access_token|bedrock_api_key)"\s*:\s*"([^"]{8,})"`), regexp.MustCompile(`"access_token"\s*:\s*"([^"]{8,})"`)},
		// packages/core/src/code_assist/oauth-credential-storage.ts: with the
		// variable, the next start moves the file's login and deletes the file.
		{loginGemini, "Gemini CLI", in("GEMINI_CLI_HOME", "", filepath.Join(".gemini", "oauth_creds.json")),
			"Gemini CLI renews it and writes the new one back, so a copy in ocluso would stop working. Better: export GEMINI_FORCE_ENCRYPTED_FILE_STORAGE=true in your shell file, then start gemini, which moves it to the keychain and deletes this file",
			regexp.MustCompile(`"refresh_token"\s*:\s*"([^"]{8,})"`), regexp.MustCompile(`"access_token"\s*:\s*"([^"]{8,})"`)},
	}
}

// values returns the secrets in the tool's file, for counting only.
func (l aiLogin) values() (out []string) {
	b := readPlain(l.path, 4<<20)
	for _, re := range []*regexp.Regexp{l.lasting, l.short} {
		for _, m := range re.FindAllSubmatch(b, -1) {
			out = append(out, string(m[1]))
		}
		if len(out) > 0 {
			break
		}
	}
	return out
}

func leftAILogins(tool string) (out []*login) {
	for _, l := range aiLogins() {
		if l.tool == tool && len(l.values()) > 0 {
			out = append(out, &login{Tool: tool, What: tilde(l.path), State: "left", Why: l.why})
		}
	}
	return out
}
