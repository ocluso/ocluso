package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/checks"
	"github.com/DeeAjayi/ocluso/internal/commitcheck"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/rcscan"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// Helping an agent get a key the right way: a hint when a command failed for
// want of one, and a stop when the user is about to paste one into the chat.

// askFor tells an agent how to get a missing key.
func askFor(name string) string {
	return fmt.Sprintf("Call the ocluso MCP tool request_token for %s (the user types it into a dialog), or ask the user to run `ocluso add %s` in a terminal. "+
		"Never ask for a key in the chat. Once it is stored, run the command again.", name, name)
}

// addCommand is the exact command that stores t the way it was asked for.
func addCommand(t *store.Token) string {
	c := "ocluso add " + t.Name
	if len(t.Env) != 1 || t.Env[0] != store.DefaultEnvName(t.Name) {
		c += " --env " + strings.Join(t.Env, ",")
	}
	if len(t.Commands) > 0 {
		c += " --for " + strings.Join(t.Commands, ",")
	}
	return c
}

// keyPage is where a key of this kind is made, "" if not known.
func keyPage(provider string, envs ...string) string {
	if provider == "" {
		usual := map[string]string{"GITHUB_TOKEN": "github", "GH_TOKEN": "github", "GITLAB_TOKEN": "gitlab", "OPENAI_API_KEY": "openai",
			"ANTHROPIC_API_KEY": "anthropic", "GEMINI_API_KEY": "gemini", "GOOGLE_API_KEY": "gemini", "AWS_SECRET_ACCESS_KEY": "aws", "AWS_ACCESS_KEY_ID": "aws"}
		for _, e := range envs {
			provider = firstNonEmpty(provider, usual[e])
			for _, p := range checks.All() {
				if provider == "" && contains(p.Envs, e) {
					provider = p.Name
				}
			}
		}
	}
	for _, p := range checks.All() {
		if p.Name == provider {
			return p.Page
		}
	}
	return ""
}

// --- a command failed ----------------------------------------------------------

const envKey = `([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*_(?:TOKEN|KEY|SECRET|PASSWORD|PAT))`

var (
	unsetRe = regexp.MustCompile("(?:^|[^A-Z0-9_])" + envKey + "[`'\"]? (?:environment variable |env var |variable )?(?:is |was |has )?(?:not set|not been set|unset|undefined|not defined|required|missing|empty|must be set|not found in (?:the )?environment)\\b")
	setItRe = regexp.MustCompile("(?i:missing (?:required )?(?:environment|env) variables?:?|(?:please )?(?:set|export|provide|define) (?:the |your |a )?(?:environment variable |env var )?)[ ]*[`'\"$]?" + envKey + "\\b")
	// Names of other things that end the same way.
	notAKeyRe  = regexp.MustCompile(`(?:^|_)(?:PRIMARY|FOREIGN|PUBLIC|PUBLISHABLE|UNIQUE|CACHE|SORT|PARTITION|IDEMPOTENCY)_`)
	loggedRe   = regexp.MustCompile(`not logged into any GitHub hosts|To get started with GitHub CLI, please run:\s+gh auth login|populate the GH_TOKEN environment variable`)
	gitHubRe   = regexp.MustCompile(`could not read (?:Username|Password) for 'https://(?:[^@'/]*@)?github\.com`)
	rejectedRe = regexp.MustCompile(`(?i)\bHTTP(?:/[0-9.]+)? 401\b|\b401 (?:Unauthorized|Bad credentials)|\bBad credentials\b|\b(?:invalid|incorrect|expired) (?:api key|access token|auth token)\b|\bExpiredToken\b|\bInvalidClientTokenId\b`)
	scopeRe    = regexp.MustCompile(`(?i)Resource not accessible by (?:personal access token|integration)|\bHTTP 403\b[^\n]*\bscope|token (?:does not have|lacks) the (?:required|necessary) (?:scopes?|permissions?)`)
	failedRe   = regexp.MustCompile(`(?i)\bexit(?:ed with)?[ _]?(?:code|status)?["']*\s*[:=]?\s*(?:code )?([1-9][0-9]{0,2})\b`)
	ourRunRe   = regexp.MustCompile(`^\S*ocluso\s+run\s[^|;&]*?\s--\s+`)
)

// keyOf names the key a program reads by itself, if there is only one. A
// program's own key lists it first in usualCommands (PULUMI_ACCESS_TOKEN for
// pulumi), ahead of the keys of services it only manages.
func keyOf(f *store.File, prog string) string {
	var mine, own, usual []string
	for _, t := range f.Tokens {
		if contains(t.Commands, prog) {
			mine = append(mine, t.Name)
		}
	}
	for n, cmds := range usualCommands {
		if n == "GH_TOKEN" || !contains(cmds, prog) {
			continue
		}
		usual = append(usual, n)
		if cmds[0] == prog {
			own = append(own, n)
		}
	}
	switch {
	case len(mine) == 1:
		return mine[0]
	case len(mine) == 0 && len(own) == 1:
		return own[0]
	case len(mine) == 0 && len(usual) == 1:
		return usual[0]
	}
	return ""
}

// keyHint says which key a failed command wanted and how to get it. The
// output may come from anywhere, so nothing of it is repeated but a name of
// capital letters.
func (a *App) keyHint(f *store.File, command, output string) (key, hint string) {
	command = ourRunRe.ReplaceAllString(strings.TrimSpace(command), "")
	prog, kind := programOf(command), ""
	if len(output) > 64<<10 {
		output = output[len(output)-64<<10:]
	}
	switch m := unsetRe.FindStringSubmatch(output); {
	case m != nil:
		key, kind = m[1], "unset"
	case prog == "gh" && loggedRe.MatchString(output):
		key, kind = "GITHUB_TOKEN", "unset"
	case prog == "git" && gitHubRe.MatchString(output):
		key, kind = "GITHUB_TOKEN", "git"
	case scopeRe.MatchString(output):
		key, kind = keyOf(f, prog), "scope"
	case rejectedRe.MatchString(output):
		key, kind = keyOf(f, prog), "rejected"
	default:
		if m := setItRe.FindStringSubmatch(output); m != nil {
			key, kind = m[1], "unset"
		}
	}
	if key == "" || len(key) > 64 || notAKeyRe.MatchString(key) {
		return "", ""
	}
	t := findToken(f, key)
	if t == nil && key == "GITHUB_TOKEN" {
		t = findToken(f, "GH_TOKEN")
	}
	switch {
	case t == nil:
		return key, "ocluso: this command needs " + key + ", which is not stored. " + askFor(key)
	case a.barred(t) != "":
		return t.Name, "ocluso: this command needs " + t.Name + ", which the user keeps from you. Ask them to run the command themselves."
	case kind == "scope":
		return t.Name, "ocluso: " + t.Name + " works but may not do this. Tell the user which permission is missing; they can change it at the provider. Never ask for a key in the chat."
	case kind == "rejected" && t.AWSProfile != "":
		return t.Name, "ocluso: the sign-in for " + t.Name + " has probably run out. Ask the user to run `ocluso login " + t.Name + "`, then run the command again."
	case kind == "rejected":
		return t.Name, "ocluso: the provider did not accept " + t.Name + ". Call the ocluso MCP tool check_tokens, and request_rotation if it is invalid (the user types the new key into a dialog), " +
			"or ask them to run `ocluso rotate " + t.Name + "`. Never ask for a key in the chat. Then run the command again."
	case kind == "git":
		// Not with `!gh auth git-credential`: that is our shim, which masks the key for an agent.
		return t.Name, "ocluso: git can use the stored " + t.Name + ". Run it as: ocluso run -t " + t.Name + " -- <the git command>. " +
			"If GitHub still wants a login, ask the user to run `gh auth setup-git` once, then try again."
	}
	return t.Name, "ocluso: " + t.Name + " is stored; this command just didn't get it. Run it as: ocluso run -t " + t.Name + " -- <command>"
}

// texts collects the strings in a hook's input field, whatever its shape.
func texts(v any) string {
	switch x := v.(type) {
	case string:
		var inner any
		if strings.HasPrefix(x, "{") && json.Unmarshal([]byte(x), &inner) == nil {
			return texts(inner)
		}
		return x
	case []any:
		var out []string
		for _, e := range x {
			out = append(out, texts(e))
		}
		return strings.Join(out, "\n")
	case map[string]any:
		var out []string
		for k, e := range x {
			if n, ok := e.(float64); ok && strings.HasPrefix(strings.ToLower(k), "exit") {
				out = append(out, fmt.Sprintf("Exit code: %d", int(n)))
				continue
			}
			out = append(out, texts(e))
		}
		sort.Strings(out)
		return strings.Join(out, "\n")
	}
	return ""
}

// hintOnce returns a hint for a failed command, at most once per key and
// session.
func (a *App) hintOnce(in map[string]any, failed bool) string {
	ti, _ := in["tool_input"].(map[string]any)
	command, _ := ti["command"].(string)
	session, _ := in["session_id"].(string)
	if session == "" {
		session, _ = in["conversation_id"].(string) // Cursor
	}
	var out string
	for _, k := range []string{"error", "error_message", "tool_response", "tool_output"} {
		out += "\n" + texts(in[k])
	}
	if command == "" || session == "" || !failed && !failedRe.MatchString(out) {
		return ""
	}
	f, err := a.load()
	if err != nil {
		return ""
	}
	// Started without ocluso where the .env has references: that explains more
	// than what the provider answered. Once per conversation and folder.
	cwd, _ := in["cwd"].(string)
	if adv := a.startAdvice(firstNonEmpty(cwd, a.workDir()), command, true, false); adv.text != "" && os.Getenv(noStartHint) == "" &&
		firstHint(session, "started without ocluso\x00"+adv.root, a.Now()) {
		return adv.text
	}
	key, hint := a.keyHint(f, command, out)
	if hint == "" || !firstHint(session, key, a.Now()) {
		return ""
	}
	return hint
}

// firstHint remembers what was said, without the session's real name. If it
// can't be remembered, nothing is said: better quiet than nagging.
func firstHint(session, key string, now time.Time) bool {
	h := sha256.Sum256([]byte(session + "\x00" + key))
	dir := filepath.Join(config.Dir(), "hints")
	if os.MkdirAll(dir, 0o700) != nil {
		return false
	}
	old, _ := os.ReadDir(dir)
	for _, e := range old {
		if fi, err := e.Info(); err == nil && now.Sub(fi.ModTime()) > 7*24*time.Hour {
			os.Remove(filepath.Join(dir, e.Name()))
		}
	}
	fh, err := os.OpenFile(filepath.Join(dir, hex.EncodeToString(h[:12])), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return false
	}
	return fh.Close() == nil
}

// --- a key in the chat ------------------------------------------------------------

// A locked keychain would hold up, and ask for a password at, every message.
// After one try without an answer it is left alone for ten minutes, and only
// known key formats are recognised.
func slowFile() string { return filepath.Join(config.Dir(), "hints", "keychain-slow") }

func keychainSlow(now time.Time) bool {
	fi, err := os.Stat(slowFile())
	return err == nil && now.Sub(fi.ModTime()) < 10*time.Minute
}

func markSlow() {
	if os.MkdirAll(filepath.Dir(slowFile()), 0o700) == nil {
		_ = os.WriteFile(slowFile(), nil, 0o600)
	}
}

// keyInPrompt returns what to tell a user whose message holds a key, "" if it
// doesn't. The message is neither stored nor repeated.
func (a *App) keyInPrompt(prompt, app string) string {
	if strings.Contains(prompt, commitcheck.AllowMark) || strings.HasPrefix(strings.TrimSpace(prompt), "<task-notification") {
		return ""
	}
	f, err := a.load()
	if err != nil {
		return ""
	}
	tokens, kinds := commitcheck.NewFinder(nil).Found([]byte(prompt))
	// Reading the keychain takes a moment, so only if something could be a key.
	for _, w := range strings.FieldsFunc(prompt, func(r rune) bool { return strings.ContainsRune(" \t\r\n\"'`,;()<>=", r) }) {
		if rcscan.Searchable(w) {
			q := quiet{}
			if !keychainSlow(a.Now()) {
				q = a.quietSecrets(f, time.Second)
				if q.slow {
					markSlow()
				}
			}
			tokens, kinds = commitcheck.NewFinder(commitcheck.Lines(q.secrets)).Found([]byte(prompt))
			f.Printed([]byte(prompt), func(_, _ int, name string) {
				if !contains(tokens, name) {
					tokens = append(tokens, name)
				}
			})
			break
		}
	}
	if len(tokens)+len(kinds) == 0 {
		return ""
	}
	a.audit(audit.Entry{Event: "denied", Via: "hook", Actor: "human", Tokens: tokens, Result: "a key in a message to " + app})
	out := "Ocluso stopped this message before it was sent: it contains "
	if len(tokens) > 0 {
		out += "your " + strings.Join(tokens, " and ") + ".\nThere is no need to paste it. " + app + " can use it without seeing it: just ask for what you want done."
	} else {
		out += "what looks like a key (" + strings.Join(kinds, ", ") + ").\nStore it instead, in a terminal: ocluso add NAME   (for example GITHUB_TOKEN)\nThen tell " + app + " it is there."
	}
	return out + "\n" + app + " may still keep the text in its history on this computer; to be safe, replace the key.\nNot a key? Send it again with " + commitcheck.AllowMark + " anywhere in the message."
}

// --- hooks of the newer tools ---------------------------------------------------------

var hookAgents = map[string]string{"claude-": "claude-code", "codex-": "codex", "cursor-": "cursor", "gemini-": "gemini-cli", "devin-": "devin", "copilot-": "copilot", "junie-": "junie"}

// moreHooks answers the hooks that aren't in cmdHook. They never fail: a
// broken hook must not stop anyone's work.
func (a *App) moreHooks(name string, in map[string]any) error {
	str := func(m map[string]any, k string) string { s, _ := m[k].(string); return s }
	say := func(v any) error { return json.NewEncoder(a.Stdout).Encode(v) }
	context := func(event string, failed bool) error {
		if h := a.hintOnce(in, failed); h != "" {
			return say(map[string]any{"hookSpecificOutput": map[string]any{"hookEventName": event, "additionalContext": h}})
		}
		return nil
	}
	ti, _ := in["tool_input"].(map[string]any)
	if ti == nil {
		ti = map[string]any{}
	}
	denied := func(d agentDecision, command string) {
		a.audit(audit.Entry{Event: "denied", Via: "hook", Command: command, Cwd: str(in, "cwd"), Result: "guard: " + d.Rule})
	}
	switch name {
	case "claude-prompt":
		if why := a.keyInPrompt(str(in, "prompt"), "Claude Code"); why != "" {
			return say(map[string]any{"decision": "block", "reason": why,
				"hookSpecificOutput": map[string]any{"hookEventName": "UserPromptSubmit", "suppressOriginalPrompt": true}})
		}
		return nil // anything printed here would go to Claude
	case "codex-prompt":
		if why := a.keyInPrompt(str(in, "prompt"), "Codex"); why != "" {
			return say(map[string]any{"decision": "block", "reason": why})
		}
		return nil
	case "gemini-prompt":
		if why := a.keyInPrompt(str(in, "prompt"), "Gemini CLI"); why != "" {
			return say(map[string]any{"decision": "deny", "reason": why})
		}
		return say(map[string]any{})
	case "cursor-prompt":
		if why := a.keyInPrompt(str(in, "prompt"), "Cursor"); why != "" {
			return say(map[string]any{"continue": false, "user_message": why})
		}
		return say(map[string]any{"continue": true})
	case "claude-session-end": // the conversation is over: its Touch ID windows go with it
		if a.session != "" {
			_, _ = a.closeConversation(a.session, "hook")
		}
		return nil
	case "claude-post-failure":
		return context("PostToolUseFailure", true)
	case "codex-post-tool-use":
		return context("PostToolUse", false)
	case "gemini-after-tool":
		if h := a.hintOnce(in, false); h != "" {
			return say(map[string]any{"hookSpecificOutput": map[string]any{"hookEventName": "AfterTool", "additionalContext": h}})
		}
		return say(map[string]any{})
	case "cursor-after-tool":
		if h := a.hintOnce(in, str(in, "failure_type") == "error"); h != "" {
			return say(map[string]any{"additional_context": h})
		}
		return say(map[string]any{})
	case "gemini-before-tool":
		d, what := a.judgeGemini(str(in, "tool_name"), ti, str(in, "cwd"))
		if d.Deny {
			denied(d, what)
			return say(map[string]any{"decision": "deny", "reason": d.Reason})
		}
		return say(map[string]any{})
	case "devin-pre-tool-use", "junie-pre-tool-use": // both take {"decision":"block"} for a command (docs.devin.ai, junie.jetbrains.com junie-cli-hooks)
		if d := a.evaluate(str(ti, "command")); d.Deny {
			denied(d, str(ti, "command"))
			return say(map[string]any{"decision": "block", "reason": d.Reason})
		}
		return nil
	case "copilot-pre-tool-use":
		args := ti // VS Code's older format
		switch x := in["toolArgs"].(type) {
		case string: // Copilot sends the arguments as JSON text
			json.Unmarshal([]byte(x), &args)
		case map[string]any:
			args = x
		}
		if d := a.evaluate(str(args, "command")); d.Deny {
			denied(d, str(args, "command"))
			return say(map[string]any{"permissionDecision": "deny", "permissionDecisionReason": d.Reason,
				"hookSpecificOutput": map[string]any{"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": d.Reason}})
		}
		return say(map[string]any{})
	}
	return errors.New("unknown hook " + name)
}
