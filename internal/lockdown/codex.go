package lockdown

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/setup"
)

// Codex: a permission profile in ~/.codex/config.toml, made the default with
// default_permissions, and approval_policy = "never" so that a command the
// sandbox stops is not offered to run outside it (learn.chatgpt.com/codex:
// config reference, sandboxing, permissions; read 20 Dec 2026). Tried with
// `codex sandbox -P` (codex-cli 0.159): "/" = "read" with the keychain folder
// and ocluso's folder at "deny" blocks reading them, while "read" entries
// inside a denied folder open those files again; network.unix_sockets opens
// exactly the sockets listed, and only with features.network_proxy on (with
// it off and network enabled, every socket opens); the Codex folder at
// "read" can't be written.
//
// The TOML is edited as text, between marked lines, and read back with
// setup's TOML reader to make sure it says what lock down means.

const (
	tomlBegin   = "# ocluso lock down: begin (`ocluso lockdown off codex` undoes it)"
	tomlEnd     = "# ocluso lock down: end"
	featureMark = "  # ocluso lock down"
)

// topKeys are the top-level settings lock down owns while Codex is locked.
var topKeys = []string{"approval_policy", "default_permissions", "sandbox_mode"}

var (
	headerRe  = regexp.MustCompile(`^\s*\[`)
	topKeyRe  = regexp.MustCompile(`^\s*(approval_policy|default_permissions|sandbox_mode)\s*=`)
	featureRe = regexp.MustCompile(`^\s*\[\s*features\s*\]\s*(#.*)?$`)
	proxyRe   = regexp.MustCompile(`^\s*network_proxy\s*=`)
)

// tq writes s as a TOML basic string.
func tq(s string) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	return strings.TrimSpace(b.String())
}

// codexFilesystem is the profile's filesystem table, path -> access.
func (e Env) codexFilesystem() map[string]string {
	fs := map[string]string{"/": "read", e.Keychains(): "deny", e.ConfigDir: "deny", e.CodexHome: "read"}
	for _, r := range e.readable() {
		fs[r] = "read"
	}
	for _, t := range e.Tmp {
		fs[t] = "write"
	}
	return fs
}

func (e Env) codexSockets() map[string]string {
	m := map[string]string{}
	for _, s := range e.AllSockets() {
		m[s] = "allow"
	}
	return m
}

func sortedKeys(m map[string]string) []string {
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// codexTables is the block lock down adds at the end of config.toml.
func (e Env) codexTables(withFeatures bool) string {
	var b strings.Builder
	b.WriteString(tomlBegin + "\n")
	if withFeatures {
		b.WriteString("[features]\nnetwork_proxy = true\n\n")
	}
	pre := "permissions." + Profile
	fs := e.codexFilesystem()
	b.WriteString("[" + pre + ".filesystem]\n")
	for _, k := range sortedKeys(fs) {
		b.WriteString(tq(k) + " = " + tq(fs[k]) + "\n")
	}
	b.WriteString("\n[" + pre + `.filesystem.":workspace_roots"]` + "\n" + `"." = "write"` + "\n")
	b.WriteString("\n[" + pre + ".network]\nenabled = true\n")
	b.WriteString("\n[" + pre + ".network.unix_sockets]\n")
	ss := e.codexSockets()
	for _, k := range sortedKeys(ss) {
		b.WriteString(tq(k) + " = " + tq(ss[k]) + "\n")
	}
	b.WriteString(tomlEnd + "\n")
	return b.String()
}

// tomlLines splits src into lines and finds where the top-level keys end:
// the first table header outside a multi-line string.
func tomlLines(src string) (lines []string, topEnd int) {
	src = strings.ReplaceAll(src, "\r\n", "\n")
	if src != "" {
		lines = strings.Split(strings.TrimSuffix(src, "\n"), "\n")
	}
	in := ""
	for i, l := range lines {
		if in == "" && headerRe.MatchString(l) {
			return lines, i
		}
		for _, q := range []string{`"""`, `'''`} {
			if n := strings.Count(l, q); n%2 == 1 {
				if in == "" {
					in = q
				} else if in == q {
					in = ""
				}
			}
		}
	}
	return lines, len(lines)
}

func join(lines []string) string {
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\n") + "\n"
}

// stripOurs takes out lock down's own blocks and marked line, if any are left
// from an earlier lock (an unlock that didn't run).
func stripOurs(lines []string) []string {
	var out []string
	skip := false
	for _, l := range lines {
		switch {
		case l == tomlBegin:
			skip = true
		case l == tomlEnd:
			skip = false
		case skip, strings.HasSuffix(l, featureMark) && proxyRe.MatchString(l):
		default:
			out = append(out, l)
		}
	}
	return out
}

func codexLock(e Env, before string) (after string, top []string, feature string, err error) {
	lines, _ := tomlLines(before)
	if strings.Contains(before, tomlBegin) {
		lines = stripOurs(lines)
	}
	lines, topEnd := tomlLines(join(lines))
	var rest []string
	for i, l := range lines {
		if i < topEnd && topKeyRe.MatchString(l) {
			top = append(top, l)
			continue
		}
		rest = append(rest, l)
	}
	src := join(rest)
	for _, l := range rest {
		if t := strings.TrimSpace(l); strings.Contains(t, Profile) {
			return "", nil, "", fmt.Errorf("it already has %q, which ocluso would have to write; remove it, then lock again", t)
		}
	}
	// network_proxy goes into the user's own [features] table if there is one.
	withFeatures := true
	lines, _ = tomlLines(src)
	for i := 0; i < len(lines); i++ {
		if !featureRe.MatchString(lines[i]) {
			continue
		}
		withFeatures = false
		for j := i + 1; j < len(lines) && !headerRe.MatchString(lines[j]); j++ {
			if proxyRe.MatchString(lines[j]) {
				feature = lines[j]
				lines = append(lines[:j], lines[j+1:]...)
				break
			}
		}
		lines = append(lines[:i+1], append([]string{"network_proxy = true" + featureMark}, lines[i+1:]...)...)
		break
	}
	head := []string{tomlBegin, `approval_policy = "never"`, "default_permissions = " + tq(Profile), tomlEnd}
	body := join(append(head, lines...))
	if !strings.HasSuffix(body, "\n\n") {
		body += "\n"
	}
	after = body + e.codexTables(withFeatures)
	if why := e.codexWrong(after); why != "" {
		return "", nil, "", fmt.Errorf("ocluso couldn't write it safely (%s); nothing was changed", why)
	}
	return after, top, feature, nil
}

func codexUnlock(cur string, u *Undo) (string, error) {
	lines, _ := tomlLines(cur)
	var out []string
	featureAt := -1
	for _, l := range stripOurs(lines) {
		out = append(out, l)
		if featureRe.MatchString(l) {
			featureAt = len(out)
		}
	}
	if u.TOMLFeature != "" && featureAt >= 0 {
		out = append(out[:featureAt], append([]string{u.TOMLFeature}, out[featureAt:]...)...)
	}
	// The top-level keys lock down took out go back where top-level keys are
	// still sure to be top-level: first. One the user set again since stays.
	var back []string
	for _, l := range u.TOMLTop {
		k := topKeyRe.FindStringSubmatch(l)
		if k != nil && !hasTop(out, k[1]) {
			back = append(back, l)
		}
	}
	res := join(append(back, out...))
	if _, err := setup.ParseTOMLDoc(res); err != nil {
		return "", errors.New("it would not be valid TOML without lock down's settings; remove the lines between the ocluso markers by hand")
	}
	return res, nil
}

func hasTop(lines []string, key string) bool {
	_, end := tomlLines(join(lines))
	for _, l := range lines[:end] {
		if m := topKeyRe.FindStringSubmatch(l); m != nil && m[1] == key {
			return true
		}
	}
	return false
}

// codexWrong says what in config.toml doesn't lock Codex down, "" if it does.
func (e Env) codexWrong(src string) string {
	doc, err := setup.ParseTOMLDoc(src)
	if err != nil {
		return "it is not valid TOML"
	}
	if v, _ := get(doc, "approval_policy").(string); v != "never" {
		return fmt.Sprintf("approval_policy is %s, not \"never\"", show(get(doc, "approval_policy")))
	}
	if v, _ := get(doc, "default_permissions").(string); v != Profile {
		return fmt.Sprintf("default_permissions is %s, not %q", show(get(doc, "default_permissions")), Profile)
	}
	if v := get(doc, "sandbox_mode"); v != nil {
		return fmt.Sprintf("sandbox_mode is set to %s, over the locked permissions", show(v))
	}
	if v, ok := get(doc, "features", "network_proxy").(bool); !ok || !v {
		return "features.network_proxy is not true, so every local socket can be opened"
	}
	p := get(doc, "permissions", Profile)
	if p == nil {
		return "the " + Profile + " permissions are gone"
	}
	fs, ok := get(p, "filesystem").(*setup.Obj)
	if !ok {
		return "the " + Profile + " permissions have no filesystem table"
	}
	want := e.codexFilesystem()
	for _, k := range fs.Keys {
		if k == ":workspace_roots" || k == "glob_scan_max_depth" {
			continue
		}
		v, _ := fs.M[k].(string)
		if w, ok := want[k]; (!ok || w != v) && !tmpWrite(k, v) {
			return fmt.Sprintf("the %s permissions give %s %q", Profile, k, v)
		}
	}
	for k, w := range want {
		if v, _ := fs.M[k].(string); v != w && !tmpWrite(k, w) {
			return fmt.Sprintf("the %s permissions no longer give %s %q", Profile, k, w)
		}
	}
	if wr, ok := get(fs, ":workspace_roots").(*setup.Obj); ok {
		for _, k := range wr.Keys {
			if v, _ := wr.M[k].(string); v != "write" && v != "read" && v != "deny" {
				return fmt.Sprintf("the workspace permissions give %s %q", k, v)
			}
		}
	}
	if v, ok := get(p, "network", "enabled").(bool); !ok || !v {
		return "the " + Profile + " network table is not enabled, so ocluso's socket can't be reached"
	}
	for _, k := range []string{"dangerously_allow_all_unix_sockets", "dangerously_allow_non_loopback_proxy"} {
		if v, ok := get(p, "network", k).(bool); ok && v {
			return "network." + k + " is true"
		}
	}
	us, _ := get(p, "network", "unix_sockets").(*setup.Obj)
	ours := e.codexSockets()
	if us == nil {
		return "the " + Profile + " permissions list no sockets"
	}
	for _, k := range us.Keys {
		if v, _ := us.M[k].(string); v == "allow" && ours[k] == "" {
			return fmt.Sprintf("network.unix_sockets opens %s, which isn't ocluso's", k)
		}
	}
	return ""
}

func show(v any) string {
	if v == nil {
		return "not set"
	}
	if s, ok := v.(string); ok {
		return tq(s)
	}
	return fmt.Sprint(v)
}

// codexCheck says why Codex is no longer locked, or nothing.
func codexCheck(e Env, cwd string) []Finding {
	path := e.SettingsFile(Codex)
	src, ok, err := read(path)
	if err != nil || !ok {
		return []Finding{{File: path, Why: e.Tilde(path) + " is gone, so Codex's sandbox is its default again"}}
	}
	var out []Finding
	if why := e.codexWrong(src); why != "" {
		out = append(out, Finding{File: path, Why: why + " in " + e.Tilde(path)})
	}
	// A trusted project's .codex/config.toml is read over the user's.
	for dir := cwd; dir != "" && filepath.IsAbs(dir) && dir != e.Home && dir != "/"; dir = filepath.Dir(dir) {
		f := filepath.Join(dir, ".codex", "config.toml")
		s, ok, _ := read(f)
		if ok {
			doc, err := setup.ParseTOMLDoc(s)
			if err != nil {
				out = append(out, Finding{File: f, Why: e.Tilde(f) + " can't be read"})
				continue
			}
			for _, k := range append(topKeys, "permissions") {
				if get(doc, k) != nil {
					out = append(out, Finding{File: f, Why: fmt.Sprintf("%s sets %s over the locked settings", e.Tilde(f), k)})
				}
			}
			if v, ok := get(doc, "features", "network_proxy").(bool); ok && !v {
				out = append(out, Finding{File: f, Why: e.Tilde(f) + " turns features.network_proxy off"})
			}
		}
		if exists(filepath.Join(dir, ".git")) {
			break
		}
	}
	return out
}

// tmpWrite: a temporary folder that may be written. Which one $TMPDIR names
// can differ between the terminal and the app, so it isn't held to the letter.
func tmpWrite(path, access string) bool {
	return access == "write" && (under(path, "/private/tmp") || under(path, "/private/var/folders"))
}
