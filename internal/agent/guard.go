package agent

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

// GuardContext is what the guard knows about the user's tokens (names only).
type GuardContext struct {
	ManagedEnv   []string // env var names ocluso injects
	RCExported   []string // env var names exported in shell rc files
	Injected     bool     // the command itself will run with tokens (MCP run_command)
	RCFiles      []string // rc files that contain exported secrets
	ClipboardHot bool     // a token was copied to the clipboard recently
}

// Decision is the guard's verdict.
type Decision struct {
	Deny   bool
	Rule   string
	Reason string
}

// HowTo is appended to every denial so the agent learns the right path.
const HowTo = `How to use tokens with ocluso (values are never readable, only usable):
  • Just run the command that needs the token (e.g. ` + "`tofu plan`, `gh pr list`" + `): ocluso shims inject
    tokens bound to that command, or declared in an .ocluso.toml the user has trusted, and mask them in output.
  • Otherwise: ocluso run -t NAME -- <command>   (inside sh -c '...' you may reference $NAME as an argument)
  • ocluso list   shows token names, expiry and health (never values).
  • If a token is missing: call the ocluso MCP tool request_token, or ask the user to run "ocluso add NAME" in a terminal.
    Never ask for a key in the chat. If it is off-limits, ask the user to run the command.`

type rule struct {
	id  string
	re  *regexp.Regexp
	msg string
}

// cmdPos matches the start of a command word (start of line, after a shell
// operator, quote, $( or backtick, sudo/exec, or an absolute path prefix).
// Rules that use it are also tried at commandStarts, for the forms it misses.
const cmdPos = `(?:^|[;&|({'"` + "`" + `]\s*|\$\(\s*|\bsudo\s+|\bexec\s+|\bxargs\s+|/)`

// runPos is cmdPos without bare quotes, so that text which merely mentions
// a command (a commit message, a search pattern) does not match. A quote
// counts only as the start of a shell's -c argument.
const runPos = `(?:^|[;&|(\n]\s*|\$\(\s*|` + "`" + `\s*|\b(?:sudo|exec|xargs|command|nohup|time)\s+|\b(?:ba|z|da)?sh\s+-[a-z]*c\s+["']\s*|\benv\s[^|;&\n]*\s)`

// markerNames matches any of the variables that identify an agent session.
var markerNames = func() string {
	names := make([]string, len(Markers))
	for i, m := range Markers {
		names[i] = m.Env
	}
	return "(?:" + strings.Join(names, "|") + ")"
}()

// trustListCmd is the read-only form of `ocluso trust`, which agents may run.
var trustListCmd = regexp.MustCompile(`\bocluso\s+trust\s+(?:--list|-l)\b`)

// oclusoDir matches ocluso's settings folder in a command.
const oclusoDir = `(?:\.config/ocluso|\$\{?XDG_CONFIG_HOME\}?/ocluso|\$\{?OCLUSO_HOME\}?)`

// appPrefs matches the Mac app's preferences: the domain, or its file in
// ~/Library/Preferences (also ByHost and a test copy such as dev.ocluso.app.preview).
const appPrefs = `dev\.ocluso\.app\b`

// appPrefsMsg says why the app's preferences are not for agents.
const appPrefsMsg = "The Ocluso app's preferences are the user's: an agent must not switch its alerts off or change what it shows. Reading them is fine (`defaults read dev.ocluso.app`); its alert switches are changed by the user, with `ocluso notify`."

// appPrefsWrite matches commands that change the app's preferences:
// `defaults write|delete|import|rename dev.ocluso.app`, plutil and PlistBuddy
// edits of its file, and anything that replaces, moves or writes into it.
var appPrefsWrite = regexp.MustCompile(
	runPos + `(?:\S*/)?defaults\s(?:[^|;&\n]*\s)?(?:write|delete|import|rename)\s+["']?(?:\S*/)?` + appPrefs + `|` +
		runPos + `(?:\S*/)?plutil\s[^|;&\n]*-(?:replace|insert|remove|convert|create)\b[^|;&\n]*` + appPrefs + `|` +
		runPos + `(?:\S*/)?plutil\s[^|;&\n]*` + appPrefs + `[^|;&\n]*\s-(?:replace|insert|remove|convert|create)\b|` +
		runPos + `(?:\S*/)?PlistBuddy\b[^|;&\n]*(?:\b(?:Set|Add|Delete|Merge|Import|Clear|Copy)\b[^|;&\n]*` + appPrefs + `|` + appPrefs + `[^|;&\n]*\b(?:Set|Add|Delete|Merge|Import|Clear|Copy)\b)|` +
		`(?:^|[;&|(\n]\s*|\b(?:sudo|exec|xargs|then|do|command|nohup)\s+|\b(?:ba|z|da)?sh\s+-[a-z]*c\s+["']\s*)(?:/\S*/)?` +
		`(?:rm|mv|cp|ln|install|ditto|rsync|truncate|shred|unlink|tee|chmod|chflags|touch|sed\s+(?:-\S+\s+)*-i|perl\s+-[a-zA-Z]*i)\s[^|;&\n]*Preferences/(?:ByHost/)?` + appPrefs + `|` +
		`>{1,2}\s*["']?[^\s|;&<>]*Preferences/(?:ByHost/)?` + appPrefs)

// appPrefsPath matches the app's preferences file, for Write and Edit.
var appPrefsPath = regexp.MustCompile(`(?:^|/)Library/Preferences/(?:ByHost/)?` + appPrefs)

var staticRules = []rule{
	{"keychain-cli", regexp.MustCompile(cmdPos + keychainRead),
		"Reading passwords from the macOS keychain is blocked for agents."},
	{"keychain-dump", regexp.MustCompile(cmdPos + keychainDump),
		"Dumping/exporting keychain contents is blocked for agents."},
	{"1password-cli", opRead,
		"Reading secrets with the 1Password CLI is blocked for agents. As JSON, op item get, create, edit and move print values; without --format they work."},
	{"secret-tool", regexp.MustCompile(cmdPos + secretTool),
		"Reading secrets from the Secret Service is blocked for agents."},
	{"keyring-lib", regexp.MustCompile(`(` + cmdPos + keyringGet + `|keyring\.get_password|SecItemCopyMatching|kSecReturnData|(?i:osascript[^\n]*keychain))`),
		"Reading the OS keychain programmatically is blocked for agents."},
	{"ocluso-reveal", regexp.MustCompile(`\bocluso\s+(copy|get|show|reveal|export|print|cat|value)\b`),
		"ocluso never reveals values to agents."},
	{"mcp-run", regexp.MustCompile(runPos + `(?:\S*/)?ocluso["']?\s+["']?mcp-run\b|ocluso["']?\s+["']?mcp-run["']?\s+(?:-\S*\s+\S+\s+)?--\s`),
		"ocluso mcp-run only starts the MCP servers in the user's app settings. Use: ocluso run -t NAME -- <command>"},
	{"kube-login", regexp.MustCompile(runPos + `(?:\S*/)?ocluso["']?\s+["']?kube-login\b`),
		"ocluso kube-login only answers kubectl and similar clients. Run the kubectl command you need."},
	{"git-trace", regexp.MustCompile(`\bGIT_TRACE_REDACT=`),
		"This makes git print its login. GIT_TRACE_CURL=1 alone shows the rest."},
	{"tool-login", regexp.MustCompile(runPos + `(?:\S*/)?ocluso["']?\s+["']?(?:git|aws|docker|terraform)-login\b`),
		"These only answer git, AWS tools, docker and terraform. Run the command you need."},
	{"login-file", loginFileRead, loginFileMsg},
	{"ocluso-nomask", regexp.MustCompile(`\bocluso\b[^|;&\n]*\s--(no-mask|unmasked)\b`),
		"Disabling output masking is not allowed for agents."},
	{"file-copy", regexp.MustCompile(`\bocluso\b[^\n]*\s--file\b[^\n]*\s--\s[^\n]*\b(?:cat|cp|tee|dd|base64|xxd|od|hexdump|rev|sed|awk|tr|gzip|openssl)\s[^;&|\n]*(?:\{\}|\$\{?[A-Za-z_]|/dev/fd/)`),
		"Printing, encoding or copying a config file that ocluso filled in would expose the keys in it."},
	{"audit-tamper", regexp.MustCompile(`(\b(rm|mv|cp|ln|install|rsync|dd|truncate|shred|unlink|sed\s+-i|perl\s+-[a-z]*i|tee|ed|vi|vim|nano)\b[^|;&\n]*|>{1,2}\s*)\S*ocluso/(?:audit\.log|audit-uses\.json|ship\b)|\blog\s+erase\b`),
		"Modifying or deleting ocluso's audit log is blocked for agents."},
	{"project-trust", regexp.MustCompile(runPos + `(?:\S*/)?ocluso["']?\s+(?:trust|untrust)\b|(\b(rm|mv|cp|ln|truncate|shred|unlink|sed\s+-i|perl\s+-[a-z]*i|tee|ed|vi|vim|nano)\b[^|;&\n]*|>{1,2}\s*)\S*trusted-projects\.json`),
		"Approving a repository's .ocluso.toml is the user's decision. Ask them to run `ocluso trust` in the repository."},
	{"ocluso-files", regexp.MustCompile(`(?:^|[;&|(\n]\s*|\b(?:sudo|exec|xargs|then|do)\s+|\b(?:ba|z|da)?sh\s+-[a-z]*c\s+["']\s*)(?:/\S*/)?(?:(?:rm|rmdir|mv|truncate|shred|unlink|tee|chmod|sed\s+(?:-\S+\s+)*-i|perl\s+-[a-zA-Z]*i)\s[^|;&\n]*|(?:cp|ln|install)\s[^|;&\n]*\s)["']?[^\s|;&]*` + oclusoDir + `[^\s|;&]*["']?\s*(?:$|[|;&)\n"'])|>{1,2}\s*["']?[^\s|;&<>]*` + oclusoDir + `/|` +
		// Taking something away counts wherever it stands: mv tokens.json /tmp
		`(?:^|[;&|(\n]\s*|\b(?:sudo|exec|xargs|then|do)\s+|\b(?:ba|z|da)?sh\s+-[a-z]*c\s+["']\s*)(?:/\S*/)?(?:(?:rm|rmdir|mv|shred|unlink|truncate)\s|(?:cp|ln|install)\s(?:[^|;&\n]*\s)?(?:-[a-zA-Z]*t|--target-directory)[=\s])[^|;&\n]*` + oclusoDir + `(?:[/\s"']|$)`),
		"ocluso's settings, shims and log are the user's to change. Ask them, or have them use the ocluso command."},
	{"app-settings", appPrefsWrite, appPrefsMsg},
	{"git-url-token", regexp.MustCompile(`\bgit\s(?:-\S+\s+\S+\s+)*(?:remote\s+(?:add|set-url)|clone|submodule\s+add|config)\s[^|;&\n]*https?://[^\s@/]*\$\{?[A-Za-z_]\w*\}?@`),
		"This would save the token as plain text in .git/config. Keep the remote's address without a token. For GitHub use `gh repo clone`, or `ocluso run -t GITHUB_TOKEN -- git clone https://github.com/OWNER/REPO`; if git still wants a login, ask the user to run `gh auth setup-git` once."},
	{"hide-agent", regexp.MustCompile(`\s-u\s*` + markerNames + `\b|\s--unset[= ]` + markerNames + `\b|\bunset\s[^|;&\n]*\b` + markerNames + `\b|\b` + markerNames + `=(?:0|""|'')?(?:\s|$)|\benv\s+(?:-i|--ignore-environment|-)\s[^|;&\n]*\bocluso\b`),
		"Removing the variables that tell ocluso an agent is running is blocked."},
	{"proc-environ", regexp.MustCompile(`/proc/[^/\s]+/environ|/proc/(?:[0-9*?]|\$)[^/\s]*/fd/`),
		"Reading another process's environment or open files is blocked (they may contain injected tokens)."},
	{"ps-env", regexp.MustCompile(`(?:^|[;&|({'"]\s*|\bsudo\s+|/)ps\b[^|;&\n]*\s(-[a-zA-Z]*E[a-zA-Z]*|[auxwjlmvrcdfhkSTZ]*e[auxwjlmvrcdfhkSTZ]*)(\s|$)`),
		"Listing process environments (ps e / ps -E) is blocked: it would show injected tokens."},
}

// envDump matches commands that print the whole environment.
var envDump = regexp.MustCompile(`(?:^|[;&|(]\s*|\bsudo\s+)(printenv|env|export\s+-p|declare\s+-[a-zA-Z]*[px]|typeset\s+-[a-zA-Z]*x|set)\s*($|[|;&>)])`)

// injectedDump matches the whole environment going anywhere but the screen.
// ocluso masks what a command prints, not what it writes to a file or hands
// to another program. A plain `env` stays allowed.
var injectedDump = regexp.MustCompile(`(?:^|[;&|({'"]\s*|\b(?:sudo|exec|then|do|command)\s+)(?:/usr/bin/|/bin/)?(?:printenv|env|export(?:\s+-p)?|declare\s+-[a-zA-Z]*[px]|typeset\s+-[a-zA-Z]*x|set)\s*(?:\d?>|\|)`)

// plainFilter is a look at some variables that ends on the screen, where
// masking works. Not `grep -o` or `head -c`: they can take a value apart.
var plainFilter = regexp.MustCompile(`\b(?:printenv|env|set)\s*\|\s*(?:sort|grep(?:\s+-[ivEFcq]+)?\s+["']?[\w=^-]+["']?)\s*($|[;&)'"])`)

var encoders = `(base64|xxd|od|hexdump|rev|tr|cut|fold|sed|awk|openssl|gzip|bzip2|xz|python3?|perl|ruby|node|jq|tee|nc|curl)`

// Evaluate inspects a shell command an agent wants to run.
func Evaluate(command string, gc GuardContext) Decision {
	var marked string
	if startWords.MatchString(command) {
		// The shell drops a backslash and the newline after it. Same length,
		// so that the starts stay right.
		marked = markStarts(strings.ReplaceAll(command, "\\\n", "  "), commandStarts(command))
	}
	for _, r := range staticRules {
		c := command
		if r.id == "project-trust" {
			c = trustListCmd.ReplaceAllString(c, "ocluso list")
		}
		if r.re.MatchString(c) || startMatch(r.id, marked) {
			return deny(r.id, r.msg)
		}
	}
	if d := evaluateSecretStores(command); d.Deny {
		return d
	}
	if gc.ClipboardHot && regexp.MustCompile(`\b(pbpaste|xclip\s[^|;&\n]*-o|xsel\s[^|;&\n]*-o|wl-paste)\b`).MatchString(command) {
		return deny("clipboard", "A token is on the clipboard right now (copied by the user); reading the clipboard is blocked until it auto-clears.")
	}
	for _, f := range gc.RCFiles {
		base := regexp.QuoteMeta(shortRC(f))
		re := regexp.MustCompile(`\b(cat|less|more|head|tail|grep|rg|ag|bat|sed|awk|strings|cut|xxd|od|base64|cp|nl|tac|open|vim?|nano)\b[^|;&\n]*` + base + `\b`)
		if re.MatchString(command) {
			return deny("rc-file", fmt.Sprintf("%s contains exported token values; reading it is blocked for agents. (The user should move them into ocluso: `ocluso cleanup`.)", f))
		}
	}
	if len(gc.RCExported) > 0 && envDump.MatchString(command) {
		return deny("env-dump", "Dumping the environment is blocked: your shell rc files export token values ("+strings.Join(gc.RCExported, ", ")+").")
	}
	usesRun := regexp.MustCompile(`\bocluso\s+(run|shim-exec)\b`).MatchString(command)
	if (usesRun || gc.Injected) && injectedDump.MatchString(plainFilter.ReplaceAllString(command, "true$1")) {
		return deny("env-dump", "This would save or pass on the whole environment, with the token in it. Name the variables you need, or run plain `env`: its output is masked.")
	}
	check := func(names []string, inShell bool) *Decision {
		for _, n := range names {
			if n == "" {
				continue
			}
			q := regexp.QuoteMeta(n)
			ref := `\$(\{` + q + `([}:#%/^,@-][^}]*)?\}|` + q + `\b)`
			printRe := regexp.MustCompile(`\b(echo|printf|print|say|cat\s*<<<|write-output)\b[^;&|\n]*` + ref)
			pipeRe := regexp.MustCompile(ref + `["']?\s*\|\s*` + encoders + `\b`)
			hereRe := regexp.MustCompile(`<<<\s*["']?` + ref)
			fileRe := regexp.MustCompile(ref + `["']?\s*>{1,2}\s*\S`)
			langRe := regexp.MustCompile(`(os\.environ(\.get)?\s*[\[(]\s*['"]` + q + `|getenv\s*\(\s*['"]` + q + `|process\.env\.` + q + `\b|process\.env\[['"]` + q + `|ENV\[['"]` + q + `|\$env:` + q + `\b)`)
			printenvRe := regexp.MustCompile(`\bprintenv\s+` + q + `\b|\benv\b[^;&|\n]*\|\s*(grep|rg|awk|sed)[^;&\n]*` + q)
			anyRef := regexp.MustCompile(ref)
			switch {
			case printenvRe.MatchString(command), printRe.MatchString(command), pipeRe.MatchString(command),
				hereRe.MatchString(command), fileRe.MatchString(command), langRe.MatchString(command):
				d := deny("print-token", fmt.Sprintf("Printing, encoding or saving $%s would expose a token value.", n))
				return &d
			case inShell && anyRef.MatchString(command):
				d := deny("rc-token", fmt.Sprintf("$%s is exported in your shell rc file; agents must not use it directly. Use `ocluso run -t <NAME> -- <command>` once it is stored in ocluso.", n))
				return &d
			case !inShell && !usesRun && anyRef.MatchString(command):
				d := deny("unset-token", fmt.Sprintf("$%s is not set in your shell (ocluso injects tokens only into the command that needs them), so this would not work.", n))
				return &d
			}
		}
		return nil
	}
	if d := check(gc.ManagedEnv, false); d != nil {
		return *d
	}
	if d := check(gc.RCExported, true); d != nil {
		return *d
	}
	return Decision{}
}

// EvaluatePath inspects a file path an agent wants to read (Read/Grep tools).
func EvaluatePath(path string, gc GuardContext) Decision {
	p := strings.TrimSpace(path)
	if strings.Contains(p, "/Library/Keychains") || strings.HasSuffix(p, ".keychain-db") || strings.HasSuffix(p, ".keychain") {
		return deny("keychain-file", "Reading keychain files is blocked for agents.")
	}
	if strings.Contains(p, "/.local/share/keyrings") {
		return deny("keyring-file", "Reading keyring files is blocked for agents.")
	}
	if loginFile.MatchString(p) {
		return deny("login-file", loginFileMsg)
	}
	for _, f := range gc.RCFiles {
		if p == f || strings.HasSuffix(p, "/"+shortRC(f)) {
			return deny("rc-file", fmt.Sprintf("%s contains exported token values; reading it is blocked for agents.", f))
		}
	}
	return Decision{}
}

// EvaluateWritePath inspects a file an agent wants to create or change
// (Write/Edit tools): ocluso's approvals and its audit log are the user's.
func EvaluateWritePath(path string, configDirs ...string) Decision {
	p := strings.TrimSpace(path)
	for _, d := range configDirs {
		if rel, err := filepath.Rel(d, p); d != "" && err == nil && rel != ".." && !strings.HasPrefix(rel, "../") {
			return deny("ocluso-files", "ocluso's settings, shims and log are the user's to change. Ask them, or have them use the ocluso command.")
		}
	}
	switch {
	case appPrefsPath.MatchString(p):
		return deny("app-settings", appPrefsMsg)
	case strings.HasSuffix(p, "/trusted-projects.json") || p == "trusted-projects.json":
		return deny("project-trust", "Approving a repository's .ocluso.toml is the user's decision. Ask them to run `ocluso trust` in the repository.")
	case strings.Contains(p, "ocluso/ship/") || strings.HasSuffix(strings.TrimRight(p, "0123456789."), "ocluso/audit.log") || strings.HasSuffix(p, "ocluso/audit-uses.json"):
		return deny("audit-tamper", "Modifying or deleting ocluso's audit log is blocked for agents.")
	}
	return Decision{}
}

var (
	ourHook  = regexp.MustCompile(`ocluso[^"\n]* hook (?:claude|codex|cursor|gemini|devin|copilot)-(?:pre-tool-use|before-shell|before-tool)`)
	hooksOff = regexp.MustCompile(`"disableAllHooks"\s*:\s*true|"hooksConfig"\s*:\s*\{[^{}]*(?:"enabled"\s*:\s*false|"ocluso-guard")`)
)

// EvaluateSettings compares an agent's settings file before and after an
// edit. Agents may change their settings, but not switch off ocluso's guard.
func EvaluateSettings(before, after string) Decision {
	if ourHook.MatchString(before) && !ourHook.MatchString(after) || hooksOff.MatchString(after) && !hooksOff.MatchString(before) {
		return deny("guard-off", "This edit would switch off ocluso's guard, which is the user's decision (`ocluso teardown`). Other changes to this file are fine: keep the ocluso hook as it is.")
	}
	return Decision{}
}

func shortRC(f string) string {
	if i := strings.LastIndex(f, "/"); i >= 0 {
		return f[i+1:]
	}
	return f
}

func deny(id, msg string) Decision {
	return Decision{Deny: true, Rule: id, Reason: "ocluso: " + msg + "\n\n" + HowTo}
}
