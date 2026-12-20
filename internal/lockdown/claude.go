package lockdown

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/DeeAjayi/ocluso/internal/setup"
)

// Claude Code: the settings under "sandbox" in ~/.claude/settings.json, as
// its docs name them (code.claude.com: sandboxing, settings-reference, read
// 19-20 Dec 2026). Sandboxed commands can't write outside the project; reads
// are open except for what denyRead hides; local sockets need allowUnixSockets.
// The docs say the keychain is not covered by the files hidden by default,
// which is why the keychain folder is denied here and the probe tests it.

func (e Env) claudePath(p string) string { return e.Tilde(p) }

func (e Env) claudeOps(src string) []setup.JSONOp {
	sb := func(p ...string) []string { return append([]string{"sandbox"}, p...) }
	var socks []any
	for _, s := range e.AllSockets() {
		socks = append(socks, e.claudePath(s))
	}
	var readable []string
	for _, r := range e.readable() {
		readable = append(readable, e.claudePath(r))
	}
	settings := filepath.Join(e.ClaudeDir, "settings.json")
	ops := []setup.JSONOp{
		{Path: sb("enabled"), Set: true},
		{Path: sb("failIfUnavailable"), Set: true},
		{Path: sb("allowUnsandboxedCommands"), Set: false},
		{Path: sb("excludedCommands"), Remove: true},
		{Path: sb("enableWeakerNestedSandbox"), Remove: true},
		{Path: sb("enableWeakerNetworkIsolation"), Remove: true},
		{Path: sb("network", "allowUnixSockets"), Set: socks},
		{Path: sb("network", "allowAllUnixSockets"), Set: false},
		{Path: sb("network", "allowMachLookup"), Remove: true},
		{Path: sb("filesystem", "disabled"), Remove: true},
		{Path: sb("filesystem", "denyRead"), Add: []string{e.claudePath(e.Keychains()), e.claudePath(e.ConfigDir)}},
		{Path: sb("filesystem", "allowRead"), Add: readable},
		{Path: sb("filesystem", "denyWrite"), Add: []string{e.claudePath(settings), e.claudePath(filepath.Join(e.ClaudeDir, "settings.local.json")), e.claudePath(e.ConfigDir)}},
		// Claude's own Read and Edit tools run outside the sandbox and follow
		// permission rules; these keep them off the keychain and the settings.
		{Path: []string{"permissions", "deny"}, Add: []string{"Read(" + ruleTilde(e, e.Keychains()) + "/**)", "Edit(" + ruleTilde(e, settings) + ")"}},
	}
	if v, ok, _ := setup.JSONAt(src, "sandbox"); ok {
		if p, _ := get(v, "credentials", "preset").(string); p == "none" {
			ops = append(ops, setup.JSONOp{Path: sb("credentials", "preset"), Remove: true})
		}
	}
	return ops
}

// ruleTilde writes a path for a permission rule: ~/ for the home folder, //
// for any other absolute path (a single / is the project's folder there).
func ruleTilde(e Env, p string) string {
	if t := e.Tilde(p); t != p {
		return t
	}
	return "/" + p
}

func claudeLock(e Env, before string) (string, []setup.JSONUndo, []string, error) {
	return setup.EditJSON(before, e.claudeOps(before))
}

// get walks parsed JSON (setup.ParseJSON) along keys.
func get(v any, keys ...string) any {
	for _, k := range keys {
		o, ok := v.(*setup.Obj)
		if !ok {
			return nil
		}
		v = o.M[k]
	}
	return v
}

func strs(v any) []string {
	l, _ := v.([]any)
	var out []string
	for _, x := range l {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// claudeFiles are the settings files that can loosen the sandbox for a
// conversation in cwd: the user's, the project's two, and the company's.
func (e Env) claudeFiles(cwd string) (user string, others []string) {
	user = filepath.Join(e.ClaudeDir, "settings.json")
	seen := map[string]bool{user: true}
	add := func(p string) {
		if !seen[p] {
			seen[p] = true
			others = append(others, p)
		}
	}
	for dir := cwd; dir != "" && filepath.IsAbs(dir); dir = filepath.Dir(dir) {
		if dir == e.Home || dir == "/" {
			break
		}
		add(filepath.Join(dir, ".claude", "settings.json"))
		add(filepath.Join(dir, ".claude", "settings.local.json"))
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			break // the project's root
		}
	}
	if e.ClaudeManaged != "" {
		add(e.ClaudeManaged)
	}
	return user, others
}

// claudeCheck says why Claude Code is no longer locked, or nothing.
func claudeCheck(e Env, cwd string) []Finding {
	user, others := e.claudeFiles(cwd)
	var out []Finding
	src, ok, err := read(user)
	if err != nil || !ok {
		return []Finding{{File: user, Why: fmt.Sprintf("%s is gone, so Claude Code's sandbox is off", e.Tilde(user))}}
	}
	doc, err := setup.ParseJSON([]byte(src))
	if err != nil {
		return []Finding{{File: user, Why: fmt.Sprintf("%s can't be read (%v)", e.Tilde(user), err)}}
	}
	sb := get(doc, "sandbox")
	need := func(key string, want bool, why string) {
		if v, ok := get(sb, key).(bool); !ok || v != want {
			out = append(out, Finding{File: user, Why: why + " in " + e.Tilde(user)})
		}
	}
	need("enabled", true, "sandbox.enabled is no longer true")
	need("failIfUnavailable", true, "sandbox.failIfUnavailable is no longer true")
	need("allowUnsandboxedCommands", false, "sandbox.allowUnsandboxedCommands is no longer false")
	have := func(key string, want []string) {
		got := map[string]bool{}
		for _, s := range strs(get(sb, "filesystem", key)) {
			got[e.expand(s)] = true
		}
		for _, w := range want {
			if !got[w] {
				out = append(out, Finding{File: user, Why: fmt.Sprintf("sandbox.filesystem.%s no longer has %s in %s", key, e.Tilde(w), e.Tilde(user))})
			}
		}
	}
	have("denyRead", []string{e.Keychains(), e.ConfigDir})
	have("denyWrite", []string{user, e.ConfigDir})
	out = append(out, e.claudeLoose(user, doc)...)
	for _, f := range others {
		s, ok, err := read(f)
		if !ok {
			continue
		}
		if err != nil {
			out = append(out, Finding{File: f, Why: fmt.Sprintf("%s can't be read (%v)", e.Tilde(f), err)})
			continue
		}
		d, err := setup.ParseJSON([]byte(s))
		if err != nil {
			out = append(out, Finding{File: f, Why: fmt.Sprintf("%s can't be read (%v)", e.Tilde(f), err)})
			continue
		}
		out = append(out, e.claudeLoose(f, d)...)
	}
	return out
}

// claudeLoose finds settings in one file that open the sandbox again. Lists
// from every file add up in Claude Code, and a project's settings win over
// the user's, so any file can loosen it.
func (e Env) claudeLoose(file string, doc any) []Finding {
	sb := get(doc, "sandbox")
	if sb == nil {
		return nil
	}
	var out []Finding
	say := func(f string, a ...any) {
		out = append(out, Finding{File: file, Why: fmt.Sprintf(f, a...) + " in " + e.Tilde(file)})
	}
	if v, ok := get(sb, "enabled").(bool); ok && !v {
		say("sandbox.enabled is false")
	}
	if v, ok := get(sb, "failIfUnavailable").(bool); ok && !v {
		say("sandbox.failIfUnavailable is false")
	}
	if v, ok := get(sb, "allowUnsandboxedCommands").(bool); ok && v {
		say("sandbox.allowUnsandboxedCommands is true")
	}
	if l := strs(get(sb, "excludedCommands")); len(l) > 0 {
		say("sandbox.excludedCommands lets %q run outside the sandbox", l[0])
	}
	for _, k := range []string{"enableWeakerNestedSandbox", "enableWeakerNetworkIsolation"} {
		if v, ok := get(sb, k).(bool); ok && v {
			say("sandbox.%s is true", k)
		}
	}
	if v, ok := get(sb, "filesystem", "disabled").(bool); ok && v {
		say("sandbox.filesystem.disabled is true")
	}
	if v, ok := get(sb, "network", "allowAllUnixSockets").(bool); ok && v {
		say("sandbox.network.allowAllUnixSockets is true")
	}
	ours := map[string]bool{}
	for _, s := range e.AllSockets() {
		ours[s] = true
	}
	for _, s := range strs(get(sb, "network", "allowUnixSockets")) {
		if !ours[e.expand(s)] {
			say("sandbox.network.allowUnixSockets opens %s, which isn't ocluso's", s)
		}
	}
	if l := strs(get(sb, "network", "allowMachLookup")); len(l) > 0 {
		say("sandbox.network.allowMachLookup opens %s", l[0])
	}
	if p, _ := get(sb, "credentials", "preset").(string); p == "none" {
		say(`sandbox.credentials.preset is "none"`)
	}
	ok := map[string]bool{}
	for _, r := range e.readable() {
		ok[r] = true
	}
	for _, s := range strs(get(sb, "filesystem", "allowRead")) {
		p := e.expand(s)
		if ok[p] {
			continue
		}
		// A broader folder doesn't open an exact denyRead entry (the docs);
		// an entry inside one does.
		if under(p, e.Keychains()) || under(p, e.ConfigDir) {
			say("sandbox.filesystem.allowRead opens %s", s)
		}
	}
	return out
}
