package cli

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"syscall"

	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/dotenv"
)

// The logins of AI coding tools. The malware that came in through Vite's dev
// server in December 2026 (CVE-2026-140097) looked for these first. All of
// them renew their login and write the new one back, so ocluso can't keep a
// copy. It shows them, and names the tool's own better place if it has one.

const (
	loginClaude, loginCodex, loginGemini      = "claude", "codex", "gemini"
	loginOpencode, loginOpenClaw, loginHermes = "opencode", "openclaw", "hermes"
)

type aiLogin struct {
	tool, name, path, why string
	// What lasts is counted: a login's refresh token or a key. Access tokens
	// end within hours, and count only if there is nothing else. The first
	// group that matched is the secret.
	lasting, short *regexp.Regexp
	// A database is read in parts, with its -wal file, where the newest
	// writes wait. It also holds the tool's conversations, so it can be big:
	// only the text around these words is searched.
	db []string
	// A .env file: its variables whose names say they hold a secret.
	env bool
}

const (
	opencodeWhy = "opencode renews it and writes the new one back, so a copy in ocluso would stop working. It has no keychain option: opencode auth logout on computers where you don't need it"
	openclawWhy = "OpenClaw renews its logins and writes them back, so a copy in ocluso would stop working. Its API keys can live elsewhere: openclaw secrets audit --check lists those in plain text, and openclaw secrets configure --apply moves them"
	oldOpenClaw = "Older versions of OpenClaw kept logins here, and the current one doesn't use this file. Run openclaw doctor --fix, which imports what it still can, then delete this file and any archive it leaves"
	hermesWhy   = "Hermes renews it and writes the new one back, so a copy in ocluso would stop working. It has no keychain option: hermes logout on computers where you don't need it"
	hermesEnv   = "Hermes reads its API keys from this file before your environment. Take a key's line out, and give it to Hermes through ocluso: ocluso add NAME --for hermes"
)

var (
	jsonAccess   = regexp.MustCompile(`"access"\s*:\s*"([^"]{8,})"`)
	jsonAccessTk = regexp.MustCompile(`"access_token"\s*:\s*"([^"]{8,})"`)
	// opencode: {"type":"oauth","refresh":...}, and {"type":"api","key":...}
	// in auth.json or {"type":"key","key":...} in its database.
	opencodeLasting = regexp.MustCompile(`"refresh"\s*:\s*"([^"]{8,})"` +
		`|"type"\s*:\s*"(?:api|key)"\s*,\s*"key"\s*:\s*"([^"]{8,})"|"key"\s*:\s*"([^"]{8,})"\s*,\s*"type"\s*:\s*"(?:api|key)"` +
		`|"type"\s*:\s*"wellknown"[^{}]*?"token"\s*:\s*"([^"]{8,})"`)
	// OpenClaw: profiles of "type" oauth (refresh), api_key (key) or token
	// (token); "key" and "token" only beside their type, as other rows of
	// its database use the same words. apiKey is the oldest format.
	openclawLasting = regexp.MustCompile(`"refresh"\s*:\s*"([^"]{8,})"|"apiKey"\s*:\s*"([^"]{8,})"` +
		`|"type"\s*:\s*"(?:api_key|token)"[^{}]*?"(?:key|token)"\s*:\s*"([^"]{8,})"|"(?:key|token)"\s*:\s*"([^"]{8,})"[^{}]*?"type"\s*:\s*"(?:api_key|token)"`)
	opencodeWords = []string{`"refresh"`, `"key"`, `"token"`, `"access"`}
	openclawWords = []string{`"refresh"`, `"apiKey"`, `"key"`, `"token"`, `"access"`}
	hermesLasting = regexp.MustCompile(`"(?:refresh_token|agent_key|api_key)"\s*:\s*"([^"]{8,})"`)
)

func aiLogins() []aiLogin {
	home := config.Home()
	dir := func(env, d string) string { return untilde(firstNonEmpty(os.Getenv(env), filepath.Join(home, d))) }
	in := func(env, d, file string) string { return filepath.Join(dir(env, d), file) }
	out := []aiLogin{
		// https://code.claude.com/docs/en/authentication
		// On a Mac the file is only there if the keychain refused, as over SSH.
		{tool: loginClaude, name: "Claude Code", path: in("CLAUDE_CONFIG_DIR", ".claude", ".credentials.json"),
			why:     "Claude Code renews it and writes the new one back, so a copy in ocluso would stop working. On a Mac: /logout, then /login in a terminal that isn't over SSH, and it goes to the keychain. On Linux it has no other place: /logout on computers where you don't need it",
			lasting: regexp.MustCompile(`"refreshToken"\s*:\s*"([^"]{8,})"`), short: regexp.MustCompile(`"accessToken"\s*:\s*"([^"]{8,})"`)},
		// https://learn.chatgpt.com/docs/auth, and codex-rs/login/src/auth/storage.rs:
		// a login kept in the keyring deletes the file.
		{tool: loginCodex, name: "Codex", path: in("CODEX_HOME", ".codex", "auth.json"),
			why:     "Codex renews it and writes the new one back, so a copy in ocluso would stop working. Better: cli_auth_credentials_store = \"keyring\" at the top of its config.toml, then codex login, which puts it in the keychain and deletes this file",
			lasting: regexp.MustCompile(`"(?:refresh_token|OPENAI_API_KEY|personal_access_token|bedrock_api_key)"\s*:\s*"([^"]{8,})"`), short: jsonAccessTk},
		// packages/core/src/code_assist/oauth-credential-storage.ts: with the
		// variable, the next start moves the file's login and deletes the file.
		{tool: loginGemini, name: "Gemini CLI", path: in("GEMINI_CLI_HOME", "", filepath.Join(".gemini", "oauth_creds.json")),
			why:     "Gemini CLI renews it and writes the new one back, so a copy in ocluso would stop working. Better: export GEMINI_FORCE_ENCRYPTED_FILE_STORAGE=true in your shell file, then start gemini, which moves it to the keychain and deletes this file",
			lasting: regexp.MustCompile(`"refresh_token"\s*:\s*"([^"]{8,})"`), short: jsonAccessTk},
	}

	// github.com/anomalyco/opencode: packages/util/src/global-roots.ts puts it
	// under XDG_DATA_HOME, packages/cli/src/database-path.ts names the
	// database, and packages/core/src/database/migration/*_import_legacy_credentials.ts
	// copies auth.json into it without deleting the file. Neither is encrypted.
	data := filepath.Join(dir("XDG_DATA_HOME", filepath.Join(".local", "share")), "opencode")
	db := filepath.Join(data, "opencode.db")
	if v := os.Getenv("OPENCODE_DB"); v != "" && v != ":memory:" {
		db = v
		if !filepath.IsAbs(v) {
			db = filepath.Join(data, v)
		}
	}
	out = append(out,
		aiLogin{tool: loginOpencode, name: "opencode", path: db, why: opencodeWhy, lasting: opencodeLasting, short: jsonAccess, db: opencodeWords},
		aiLogin{tool: loginOpencode, name: "opencode", path: filepath.Join(data, "auth.json"), why: opencodeWhy + ". Newer versions keep logins in opencode.db and no longer read this file: once opencode auth list shows yours, delete it",
			lasting: opencodeLasting, short: jsonAccess})

	// github.com/openclaw/openclaw: docs/concepts/oauth.md, "Storage".
	state := dir("OPENCLAW_STATE_DIR", ".openclaw")
	out = append(out, aiLogin{tool: loginOpenClaw, name: "OpenClaw", path: filepath.Join(state, "state", "openclaw.sqlite"), why: openclawWhy, lasting: openclawLasting, short: jsonAccess, db: openclawWords})
	for _, p := range glob(filepath.Join(state, "agents", "*", "agent", "openclaw-agent.sqlite")) {
		out = append(out, aiLogin{tool: loginOpenClaw, name: "OpenClaw", path: p, why: openclawWhy, lasting: openclawLasting, short: jsonAccess, db: openclawWords})
	}
	old := append([]string{filepath.Join(state, "credentials", "oauth.json")}, glob(filepath.Join(state, "agents", "*", "agent", "auth-profiles.json"))...)
	for _, p := range old {
		out = append(out, aiLogin{tool: loginOpenClaw, name: "OpenClaw", path: p, why: oldOpenClaw, lasting: openclawLasting, short: jsonAccess})
	}

	// github.com/NousResearch/hermes-agent: hermes_cli/auth.py and
	// hermes_constants.py; CONTRIBUTING.md names both files. A profile has
	// its own of each.
	hermes := dir("HERMES_HOME", ".hermes")
	for _, d := range append([]string{hermes}, glob(filepath.Join(hermes, "profiles", "*"))...) {
		out = append(out,
			aiLogin{tool: loginHermes, name: "Hermes", path: filepath.Join(d, "auth.json"), why: hermesWhy, lasting: hermesLasting, short: jsonAccessTk},
			aiLogin{tool: loginHermes, name: "Hermes", path: filepath.Join(d, ".env"), why: hermesEnv, env: true})
	}
	return out
}

func glob(pattern string) []string {
	m, _ := filepath.Glob(pattern)
	sort.Strings(m)
	return m
}

// values returns the secrets in the tool's file, for counting only.
func (l aiLogin) values() (out []string) {
	if l.env {
		for _, e := range dotenv.Parse(string(readPlain(l.path, 1<<20))) {
			if e.Var != "" && len(e.Value) >= 8 && secretVar(e.Var) {
				out = append(out, e.Value)
			}
		}
		return out
	}
	files := []string{l.path}
	if l.db != nil {
		files = append(files, l.path+"-wal")
	}
	found := make([][]string, 2)
	for _, f := range files {
		for i, v := range findIn(f, []*regexp.Regexp{l.lasting, l.short}, l.db) {
			found[i] = append(found[i], v...)
		}
	}
	if len(found[0]) > 0 {
		return found[0]
	}
	return found[1]
}

// findIn returns, for each pattern, the first matching group of each match
// in the file. In a database, only the text around one of the words is
// searched, and the file is read once for all patterns.
func findIn(path string, res []*regexp.Regexp, words []string) [][]string {
	out := make([][]string, len(res))
	first := func(r int, b []byte, m []int) {
		for i := 2; i < len(m); i += 2 {
			if m[i] < m[i+1] {
				out[r] = append(out[r], string(b[m[i]:m[i+1]]))
				return
			}
		}
	}
	if words == nil {
		b := readPlain(path, 4<<20)
		for r, re := range res {
			for _, m := range re.FindAllSubmatchIndex(b, -1) {
				first(r, b, m)
			}
		}
		return out
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return out
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return out
	}
	// The parts overlap, so that a login cut in two is whole in the next;
	// one seen twice has the same place in the file.
	const part, overlap, around, most = 8 << 20, 64 << 10, 4 << 10, 2 << 30
	seen := make([]map[int64]bool, len(res))
	for r := range seen {
		seen[r] = map[int64]bool{}
	}
	buf := make([]byte, part+overlap)
	have, base := 0, int64(0)
	for base < most {
		n, err := io.ReadFull(f, buf[have:])
		b := buf[:have+n]
		// Where the words are, with what is around them. Each alternative
		// of the patterns has one of the words.
		var spans [][2]int
		for _, w := range words {
			for i := 0; ; {
				j := bytes.Index(b[i:], []byte(w))
				if j < 0 {
					break
				}
				spans = append(spans, [2]int{max(0, i+j-around), min(len(b), i+j+around)})
				i += j + len(w)
			}
		}
		sort.Slice(spans, func(i, j int) bool { return spans[i][0] < spans[j][0] })
		for k := 0; k < len(spans); {
			lo, hi := spans[k][0], spans[k][1]
			for k++; k < len(spans) && spans[k][0] <= hi; k++ {
				hi = max(hi, spans[k][1])
			}
			for r, re := range res {
				for _, m := range re.FindAllSubmatchIndex(b[lo:hi], -1) {
					if at := base + int64(lo+m[0]); !seen[r][at] {
						seen[r][at] = true
						first(r, b[lo:hi], m)
					}
				}
			}
		}
		if err != nil || len(b) <= overlap {
			break
		}
		have = copy(buf, b[len(b)-overlap:])
		base += int64(len(b) - overlap)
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
