package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/checks"
	"github.com/DeeAjayi/ocluso/internal/commitcheck"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/outgoing"
	"github.com/DeeAjayi/ocluso/internal/policy"
	"github.com/DeeAjayi/ocluso/internal/rcscan"
	"github.com/DeeAjayi/ocluso/internal/redact"
	"github.com/DeeAjayi/ocluso/internal/setup"
	"github.com/DeeAjayi/ocluso/internal/standin"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// The listener behind stand-ins, for companies: their own AI gateway and
// certificates, a check of what is sent, and rules set by the company.

// headerBlock lists headers that carry a sign-in or steer the connection.
var headerBlock = map[string]bool{"Authorization": true, "X-Api-Key": true, "X-Goog-Api-Key": true, "Api-Key": true, "Cookie": true, "Proxy-Authorization": true, "Host": true, "Content-Length": true,
	"Content-Encoding": true, "Transfer-Encoding": true, "Connection": true, "Upgrade": true, "Te": true, "Trailer": true, "Keep-Alive": true, "Proxy-Connection": true, "Expect": true, "Accept-Encoding": true}

// applyGateway applies --base-url, --ca-file and --header. Only people get
// here: edit refuses agents, and so does add for these options.
func (a *App) applyGateway(t *store.Token, p *args) error {
	if t.Incomplete() && p.str("base-url") == "" && (p.has("base-url") || p.has("header") || p.has("ca-file")) {
		return fmt.Errorf("the details of %s are lost. Set its address first: ocluso edit %s --base-url URL", t.Name, t.Name)
	}
	if p.has("base-url") {
		t.BaseURL = ""
		if s := p.str("base-url"); s != "" {
			u, err := standin.ParseBase(s)
			if err != nil {
				return usagef("--base-url: %v", err)
			}
			t.BaseURL, t.StandIn = u.String(), true
		}
	}
	if p.has("ca-file") {
		t.CAFile, t.CASum = "", ""
		if s := p.str("ca-file"); s != "" {
			abs, err := filepath.Abs(s)
			if err != nil {
				return err
			}
			b, err := os.ReadFile(abs)
			if err != nil {
				return err
			}
			t.CAFile, t.CASum = abs, sum(b)
		}
	}
	if p.has("header") {
		t.Headers = nil
		for _, h := range p.multi("header") {
			if h == "" {
				continue
			}
			h, err := gatewayHeader(h)
			if err != nil {
				return err
			}
			t.Headers = append(t.Headers, h)
		}
	}
	if t.BaseURL == "" && t.CAFile != "" {
		return usagef("--ca-file only goes with --base-url")
	}
	return nil
}

// gatewayHeader checks 'Name: value' and returns it tidied.
func gatewayHeader(h string) (string, error) {
	k, v, ok := strings.Cut(h, ":")
	k, v = http.CanonicalHeaderKey(strings.TrimSpace(k)), strings.TrimSpace(v)
	if !ok || v == "" || !validHeader(k, v) {
		return "", usagef("--header expects 'Name: value'")
	}
	if headerBlock[k] || strings.HasPrefix(k, "Sec-") {
		return "", usagef("--header can't set %s", k)
	}
	if len(commitcheck.NewFinder(nil).Keys([]byte(v))) > 0 {
		return "", usagef("the value of %s looks like a key. Headers are kept in plain text; store the key itself with ocluso", k)
	}
	return k + ": " + v, nil
}

func validHeader(k, v string) bool {
	for _, r := range k {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return k != "" && !strings.ContainsFunc(v, func(r rune) bool { return r < ' ' || r > '~' })
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// upstream says where requests with t go, and whom to trust there.
func upstream(p *standin.Provider, t *store.Token) (standin.Options, error) {
	var o standin.Options
	pol, st := policy.Current()
	if st.Err != nil {
		return o, fmt.Errorf("your company's policy file can't be read: %w. See: ocluso policy", st.Err)
	}
	to := p.Address()
	if t.BaseURL != "" {
		u, err := standin.ParseBase(t.BaseURL)
		if err != nil {
			return o, fmt.Errorf("%s: %w", t.Name, err)
		}
		to, o.Base = u, u
	}
	if !pol.Allows(to) {
		return o, fmt.Errorf("requests to %s are not allowed%s", to, pol.Ask())
	}
	ca, err := pol.CA()
	if err != nil {
		return o, err
	}
	o.CA = ca
	if t.CAFile != "" {
		b, err := os.ReadFile(t.CAFile)
		if err != nil {
			return o, fmt.Errorf("the certificate file for %s can't be read: %w", t.Name, err)
		}
		// Whoever can change the file could read the key.
		if sum(b) != t.CASum {
			return o, fmt.Errorf("the certificate file %s has changed. If that is right: ocluso edit %s --ca-file %s", printable(t.CAFile), t.Name, printable(t.CAFile))
		}
		o.CA = append(append(append([]byte{}, o.CA...), '\n'), b...)
	}
	for _, h := range t.Headers {
		k, v, _ := strings.Cut(h, ": ")
		if o.Headers == nil {
			o.Headers = http.Header{}
		}
		o.Headers.Add(k, v)
	}
	return o, nil
}

func (a *App) outgoingOption(v string) error {
	switch v {
	case "", "redact", "block":
		return nil
	case "off":
		if pol, _ := policy.Current(); pol.Outgoing != "" {
			return errors.New("--outgoing off is not allowed" + pol.Ask())
		}
		return a.refuseAgent("--outgoing off")
	}
	return usagef("--outgoing is redact, block or off")
}

// outgoingCheck prepares the search for keys in requests. Stored keys are
// read in the background, so the command starts at once, and only from stores
// that never ask the user. With "block", or a company's rule, a key that can't
// be searched for is a reason not to start.
func (a *App) outgoingCheck(f *store.File, mode string, have []redact.Secret) (check func() *outgoing.Checker, block bool, err error) {
	pol, _ := policy.Current()
	if mode == "off" && pol.Outgoing == "" {
		return nil, false, nil
	}
	block = mode == "block" || pol.Outgoing == "block"
	var q quiet
	get := sync.OnceValue(func() *outgoing.Checker {
		q = a.quietSecrets(f, quietWait)
		q.know(have)
		c := outgoing.New(q.secrets)
		c.Printed = printedIn(f)
		c.OnDecoy = a.decoyOutgoing("stand-in", strings.Fields(a.askFor))
		return c
	})
	if !block && pol.Outgoing == "" {
		var say sync.Once
		go get()
		return func() *outgoing.Checker {
			c := get()
			say.Do(func() {
				if missed := q.unsearched(f); len(missed) > 0 {
					a.eprintf("ocluso: note: requests are not searched for %s\n", shorten(missed, 4))
				}
			})
			return c
		}, false, nil
	}
	get()
	missed := q.failed
	if block {
		missed = q.unsearched(f)
	}
	if len(missed) > 0 {
		why := "ocluso could not read " + shorten(missed, 4) + " to look for it in requests"
		if len(q.failed) > 0 {
			return nil, false, errors.New(why + ". See: ocluso doctor")
		}
		if pol.Outgoing != "" {
			why += pol.Ask()
		}
		return nil, false, errors.New(why + " without asking you. Use it once, and ocluso recognises it from then on: ocluso run -t " + missed[0] + " -- true")
	}
	if rest := q.unsearched(f); len(rest) > 0 { // in 1Password, say: refusing would lock those people out
		a.eprintf("ocluso: note: requests are not searched for %s\n", shorten(rest, 4))
	}
	return get, block, nil
}

// know adds values that were read for the command itself.
func (q *quiet) know(have []redact.Secret) {
	without := func(l []string, n string) (out []string) {
		for _, x := range l {
			if x != n {
				out = append(out, x)
			}
		}
		return out
	}
	for _, s := range have {
		if rcscan.Searchable(s.Value) && !contains(q.names, s.Name) {
			q.secrets = append(q.secrets, s)
		}
		q.failed = without(q.failed, s.Name)
		for k, l := range q.asking {
			q.asking[k] = without(l, s.Name)
		}
	}
}

// unsearched names the keys nothing was looked for, not even a fingerprint.
func (q quiet) unsearched(f *store.File) []string {
	out := append([]string{}, q.failed...)
	for _, s := range sortedStores(q.asking) {
		for _, n := range q.asking[s] {
			if t := f.Get(n); t == nil || t.LastPrint == "" {
				out = append(out, n)
			}
		}
	}
	return out
}

func printedIn(f *store.File) func([]byte) []commitcheck.Found {
	return func(b []byte) (out []commitcheck.Found) {
		f.Printed(b, func(start, end int, name string) {
			out = append(out, commitcheck.Found{Start: start, End: end, Token: name})
		})
		return out
	}
}

// policyNeeds reports whether the company's rules want a stand-in for t. The
// provider in ocluso's settings is the user's to change, so the key's usual
// variable and, if known, its format count as well.
func policyNeeds(t *store.Token, value string) bool {
	pol, _ := policy.Current()
	if len(pol.RequireStandIn) == 0 {
		return false
	}
	for _, n := range []string{t.Provider, checks.Detect("", t.AllNames()...), checks.Detect(value)} {
		if pol.NeedsStandIn(t.Name, n) {
			return true
		}
	}
	return false
}

// sumUp logs how many requests a command sent, and tells the user which keys
// were in them. Never what else was in them.
func (a *App) sumUp(servers []*standin.Server, argv []string) {
	for _, s := range servers {
		x := s.Stats()
		if x.Requests == 0 {
			continue
		}
		var names []string
		for n := range x.Names {
			names = append(names, n)
		}
		sort.Strings(names)
		res := fmt.Sprintf("%s to %s", plural(int(x.Requests), "request"), s.Host())
		if x.Errors > 0 {
			res += fmt.Sprintf(", %d failed", x.Errors)
		}
		if len(names) > 0 {
			res += ", keys found: " + strings.Join(names, ", ")
			a.eprintf("ocluso: %s found in requests to %s and kept out of them (%d times)\n", strings.Join(names, ", "), s.Host(), x.Found)
		}
		if x.Unchecked > 0 {
			res += fmt.Sprintf(", %s not checked", plural(int(x.Unchecked), "WebSocket"))
			a.eprintf("ocluso: note: WebSocket traffic to %s is not checked for keys\n", s.Host())
		}
		program := ""
		if len(argv) > 0 {
			program = filepath.Base(strings.Fields(argv[0] + " ")[0])
		}
		a.audit(audit.Entry{ID: a.useID, Event: "gateway", Command: program, Result: res, Requests: x.Requests, Errors: x.Errors, Redactions: x.Found})
	}
}

// cmdGuardAI runs Claude Code, or another AI tool, with a stored API key
// through a stand-in, and checks first that its settings lead there. A
// Claude.ai login is not passed through ocluso, because Anthropic limits what
// other software may do with those (https://code.claude.com/docs/en/legal-and-compliance).
func (a *App) cmdGuardAI(in []string) (int, error) {
	p, err := parse(in, []spec{{"token", "t", kMulti}, {"outgoing", "", kString}}, true)
	if err != nil {
		return exitUsage, err
	}
	if len(p.after) == 0 {
		return exitUsage, usagef("usage: ocluso guard-ai -t NAME [--outgoing block] -- claude [ARGS...]")
	}
	if !p.has("token") {
		return exitUsage, usagef("guard-ai needs an API key of yours (-t NAME): ocluso does not handle Claude.ai logins, because Anthropic limits what other software may do with them")
	}
	mode := p.str("outgoing")
	if mode == "off" {
		return exitUsage, usagef("guard-ai is there to check what is sent; --outgoing is redact or block")
	}
	if err := otherClaudeRoute(p.after); err != nil {
		return exitErr, fmt.Errorf("not run: %w", err)
	}
	args := []string{"--stand-in", "--no-project"}
	for _, n := range p.multi("token") {
		args = append(args, "-t", n)
	}
	if mode != "" {
		args = append(args, "--outgoing", mode)
	}
	return a.cmdRun(append(append(args, "--"), p.after...))
}

// managedClaude is where a company puts settings for Claude Code:
// https://code.claude.com/docs/en/managed-settings
var managedClaude = func() string {
	if runtime.GOOS == "darwin" {
		return "/Library/Application Support/ClaudeCode/managed-settings.json"
	}
	return "/etc/claude-code/managed-settings.json"
}

const claudeHooksNote = "your company's settings switch off hooks in Claude Code, so ocluso can't check commands or pasted keys there. Keys still reach commands, and their output is masked"

// claudeHooksOff reports whether a company lets Claude Code run only its own
// hooks. Ocluso's are then in the settings and never run.
func claudeHooksOff() bool {
	b, err := os.ReadFile(managedClaude())
	var x struct{ AllowManagedHooksOnly, DisableAllHooks bool }
	return err == nil && json.Unmarshal(b, &x) == nil && (x.AllowManagedHooksOnly || x.DisableAllHooks) && !strings.Contains(string(b), "hook claude-pre-tool-use")
}

// markHooksOff corrects what the settings files alone say about Claude Code.
func markHooksOff(tools []setup.Tool) []setup.Tool {
	for i := range tools {
		if t := &tools[i]; t.ID == "claude" && t.Status == "connected" && claudeHooksOff() {
			for j := range t.Parts {
				if t.Parts[j].Name == "guard" {
					t.Parts[j].OK = false
				}
			}
			t.Status, t.Note = "partial", claudeHooksNote
		}
	}
	return tools
}

// otherClaudeRoute finds settings that send Claude Code somewhere else, past
// ocluso. Its settings files win over the environment.
func otherClaudeRoute(argv []string) error {
	for _, v := range []string{"CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX", "CLAUDE_CODE_USE_FOUNDRY", "ANTHROPIC_UNIX_SOCKET"} {
		if x := os.Getenv(v); x != "" && x != "0" && x != "false" {
			return fmt.Errorf("$%s sends Claude Code past ocluso", v)
		}
	}
	isClaude := false // also npx @anthropic-ai/claude-code, or a path to its script
	for i, w := range argv {
		isClaude = isClaude || filepath.Base(w) == "claude" && i < 4 || strings.Contains(w, "claude-code") && i < 6
	}
	if !isClaude {
		return nil
	}
	dir := firstNonEmpty(os.Getenv("CLAUDE_CONFIG_DIR"), filepath.Join(config.Home(), ".claude"))
	root := repoRoot(".")
	for _, f := range []string{managedClaude(), filepath.Join(dir, "settings.json"), filepath.Join(root, ".claude", "settings.json"), filepath.Join(root, ".claude", "settings.local.json"), ".claude/settings.json", ".claude/settings.local.json"} {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var x struct{ Env map[string]any }
		if json.Unmarshal(b, &x) != nil {
			continue // Claude Code says so itself
		}
		for _, v := range []string{"ANTHROPIC_BASE_URL", "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX", "CLAUDE_CODE_USE_FOUNDRY", "ANTHROPIC_UNIX_SOCKET"} {
			if s := fmt.Sprint(x.Env[v]); x.Env[v] != nil && s != "" && s != "0" && s != "false" {
				if f == managedClaude() {
					return fmt.Errorf("your company's Claude Code settings (%s) set %s, so its requests go there and not through ocluso", f, v)
				}
				return fmt.Errorf("%s sets %s, which sends Claude Code past ocluso. Take it out of there first", printable(tilde(f)), v)
			}
		}
	}
	return nil
}

// policyBroken stops every use of a key while the company's rules can't be
// read, or while activity that must be sent is lost.
func policyBroken() error {
	if _, st := policy.Current(); st.Err != nil {
		return fmt.Errorf("no key was used, because your company's policy file can't be read: %w. See: ocluso policy", st.Err)
	}
	return logRequired()
}

// copyRefused says why the company's policy keeps t off the clipboard.
func copyRefused(t *store.Token, value string) error {
	pol, st := policy.Current()
	if st.Err != nil {
		return fmt.Errorf("your company's policy file can't be read: %w. See: ocluso policy", st.Err)
	}
	if err := logRequired(); err != nil {
		return err
	}
	if policyNeeds(t, value) {
		return fmt.Errorf("%s may only be used through a stand-in%s", t.Name, pol.Ask())
	}
	return nil
}

func (a *App) cmdPolicy(in []string) error {
	p, err := parse(in, []spec{{"json", "", kBool}}, false)
	if err != nil {
		return err
	}
	pol, st := policy.Current()
	status, why := "none", ""
	switch {
	case st.Err != nil:
		status, why = "error", st.Err.Error()
	case st.Ignored != "":
		status, why = "ignored", st.Ignored
	case st.Exists:
		status = "active"
	}
	if p.has("json") {
		if pol.LogToken != "" {
			pol.LogToken = "(set)"
		}
		if pol.ApproveToken != "" {
			pol.ApproveToken = "(set)"
		}
		f, err := a.load()
		if err != nil {
			return err
		}
		noCopy := []string{} // for the app, which copies by itself
		for _, t := range f.Tokens {
			if copyRefused(t, "") != nil {
				noCopy = append(noCopy, t.Name)
			}
		}
		return json.NewEncoder(a.Stdout).Encode(map[string]any{"path": st.Path, "status": status, "reason": why, "policy": pol, "no_copy": noCopy})
	}
	switch status {
	case "none":
		a.printf("No company policy on this machine (it would be %s).\n", st.Path)
		return nil
	case "ignored":
		a.printf("%s is ignored: %s.\n", st.Path, why)
		return nil
	case "error":
		return exitError{exitErr, fmt.Sprintf("%s can't be used: %s.\nUntil it is fixed, ocluso gives no key to any command.", st.Path, why)}
	}
	a.printf("Your company set these rules (%s):\n", st.Path)
	rule := func(on bool, f string, args ...any) {
		if on {
			a.printf("  - "+f+"\n", args...)
		}
	}
	join := func(l []string) string { return printable(strings.Join(l, ", ")) }
	rule(len(pol.RequireStandIn) > 0, "programs never get the real key, only a stand-in: %s", join(pol.RequireStandIn))
	rule(len(pol.AllowedUpstreams) > 0, "stand-ins only send to: %s", join(pol.AllowedUpstreams))
	rule(pol.Outgoing == "redact", "keys are taken out of requests sent through a stand-in")
	rule(pol.Outgoing == "block", "requests with a key in them are refused, when sent through a stand-in")
	rule(len(pol.NoAgents) > 0, "AI agents may not use: %s", join(pol.NoAgents))
	if len(pol.Approve) > 0 {
		rule(true, "AI agents may use these only after a person approved it: %s. %s is asked, and told the key's name, your user name, the agent, the program, the time and this device's id", join(pol.Approve), printable(pol.ApproveAt))
	}
	rule(pol.ForbidNoMask, "--no-mask is not allowed")
	rule(len(pol.KeyFormats) > 0, "keys in %d formats of its own are found and masked like the ones ocluso knows (see them: ocluso formats)", len(pol.KeyFormats))
	rule(pol.CAFile != "", "extra certificates: %s", printable(pol.CAFile))
	if pol.LogTo != "" {
		level := firstNonEmpty(pol.LogLevel, "names")
		rule(true, "your activity is sent to %s (%s: %s; see it: ocluso log --to --preview)", printable(pol.LogTo), level, levelSays[level])
		rule(pol.LogRequired == "block", "no key is used while activity is lost unsent")
		if why := logProblem(); why != "" && pol.LogRequired != "" {
			a.printf("\nNow: %s.\n", why)
		}
	}
	if pol.Contact != "" {
		a.printf("Questions: %s\n", printable(pol.Contact))
	}
	return nil
}
