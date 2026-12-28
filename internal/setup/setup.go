// Package setup integrates ocluso with the user's shell and AI agents, and
// undoes that integration.
//
// Guarantees:
//   - Every change is computed first and can be shown as a diff (plan), and
//     is applied only after confirmation.
//   - Existing settings are kept: JSON files are edited structurally with key
//     order preserved; text files get a clearly marked block.
//   - Idempotent: planning again after applying yields no changes.
//   - Reversible with one command (teardown). If a file is unchanged since
//     ocluso wrote it, the original bytes are restored exactly; otherwise
//     only ocluso's block/keys are removed, keeping the user's later edits.
//     A file that setup made is deleted only if nothing else is in it.
//   - The copies it keeps of the originals hold no key in a known format. Such
//     a copy is never restored: ocluso's block/keys are removed instead.
//     Teardown deletes the copies it has no more use for.
package setup

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/ocluso/ocluso/internal/config"
	"github.com/ocluso/ocluso/internal/rcscan"
)

// Components that can be set up.
var Components = []string{"shell", "claude", "codex", "cursor", "claude-desktop", "gemini", "windsurf", "vscode", "opencode", "jetbrains", "zed", "cline", "amp", "goose"}

// Options for planning.
type Options struct {
	Home      string
	ConfigDir string // ocluso config dir (holds manifest, init script, backups)
	Bin       string // absolute path of the ocluso binary to reference
	Shell     string // $SHELL
	Only      []string
	// Skip names what this run leaves out though it is there, besides what
	// the manifest says to leave out (Manifest.Skip). Only "shell" is offered.
	Skip []string
	Now  time.Time
}

func (o Options) manifestPath() string { return filepath.Join(o.ConfigDir, "setup-manifest.json") }
func (o Options) initPath() string     { return filepath.Join(o.ConfigDir, "shell", "init.sh") }
func (o Options) shimDir() string      { return filepath.Join(o.ConfigDir, "shims") }
func (o Options) backupDir() string    { return filepath.Join(o.ConfigDir, "backups") }

// FileRecord is what the manifest remembers about one file.
type FileRecord struct {
	Component   string   `json:"component"`
	Kind        string   `json:"kind"`
	Created     bool     `json:"created"`
	Sep         string   `json:"sep,omitempty"`
	AfterSHA    string   `json:"after_sha"`
	Backup      string   `json:"backup,omitempty"`
	CreatedKeys []string `json:"created_keys,omitempty"`
	CreatedDirs []string `json:"created_dirs,omitempty"`
}

// Manifest records applied changes.
type Manifest struct {
	Version int                    `json:"version"`
	Bin     string                 `json:"bin"`
	Updated time.Time              `json:"updated"`
	Files   map[string]*FileRecord `json:"files"`
	// Skip is what the user chose to leave out: "shell" when ocluso is for
	// their AI agents only. A plain `ocluso setup` then doesn't connect it.
	Skip []string `json:"skip,omitempty"`
}

// Change is one planned file modification.
type Change struct {
	Path      string `json:"path"`
	Component string `json:"component"`
	Action    string `json:"action"` // create | modify | delete | restore
	Diff      string `json:"diff"`
	Note      string `json:"note,omitempty"`
	// For the one-line summary: the path as the user knows it (~/…), what
	// ocluso keeps in this file, and how many lines the change adds/removes.
	Display string `json:"display_path"`
	What    string `json:"what"`
	Added   int    `json:"added"`
	Removed int    `json:"removed"`
	// The file is as setup left it, so what differs is what this ocluso wants there.
	Untouched bool `json:"-"`
	before    string
	after     string
	existed   bool
	rec       *FileRecord
	t         target
}

// describe fills the summary fields of a change to target t.
func (o Options) describe(ch *Change, t target) {
	ch.Display, ch.What = o.rel(ch.Path), t.what()
	ch.Added, ch.Removed = countLines(splitLines(ch.before), splitLines(ch.after))
}

// countLines says how many lines were added and removed. A large file, such as
// ~/.claude.json, must not look rewritten because of one line.
func countLines(a, b []string) (added, removed int) {
	for len(a) > 0 && len(b) > 0 && a[0] == b[0] {
		a, b = a[1:], b[1:]
	}
	for len(a) > 0 && len(b) > 0 && a[len(a)-1] == b[len(b)-1] {
		a, b = a[:len(a)-1], b[:len(b)-1]
	}
	if len(a)*len(b) > maxDiff { // two changes far apart: compare without the order
		n := map[string]int{}
		for _, l := range a {
			n[l]++
		}
		for _, l := range b {
			n[l]--
		}
		for _, k := range n {
			added, removed = added+max(0, -k), removed+max(0, k)
		}
		return added, removed
	}
	for _, op := range lcsOps(a, b) {
		switch op[0] {
		case '+':
			added++
		case '-':
			removed++
		}
	}
	return added, removed
}

// what says, in a few words, what ocluso keeps in the file.
func (t target) what() string {
	base := filepath.Base(t.path)
	switch t.kind {
	case "owned":
		if base == "SKILL.md" {
			return "ocluso skill for Claude Code"
		}
		if base == "ocluso.json" {
			return "guard hook"
		}
		if base == "ocluso.instructions.md" {
			return "instructions for the agent"
		}
		return "shell integration script (shims on PATH, agent guards)"
	case "block-sh":
		if base == "config.toml" {
			return "MCP server entry"
		}
		return "one line that loads the shell integration"
	case "block-md":
		return "instructions for the agent"
	case "json-claude-settings", "json-codex-hooks":
		return "guard and session-start hooks"
	case "json-gemini":
		return "MCP server entry and guard hook"
	case "json-cursor-hooks", "json-devin-hooks", "json-junie-hooks":
		return "guard hook"
	case "yaml-goose":
		return "MCP server entry"
	}
	if strings.HasPrefix(t.kind, "json-mcp") {
		return "MCP server entry"
	}
	return "ocluso configuration"
}

func sha(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func readFile(p string) (string, bool, error) {
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	}
	return string(b), err == nil, err
}

// LoadManifest reads the manifest (nil if absent).
func LoadManifest(o Options) (*Manifest, error) {
	b, err := os.ReadFile(o.manifestPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	if m.Files == nil {
		m.Files = map[string]*FileRecord{}
	}
	return &m, nil
}

// Detected returns which agents appear to be installed.
func Detected(o Options) map[string]bool {
	has := func(dir, bin string) bool {
		if fi, err := os.Stat(filepath.Join(o.Home, dir)); err == nil && fi.IsDir() {
			return true
		}
		_, err := exec.LookPath(bin)
		return err == nil
	}
	out := map[string]bool{
		"shell":  true,
		"claude": has(".claude", "claude"),
		"codex":  has(".codex", "codex"),
		"cursor": has(".cursor", "cursor"),
	}
	for _, id := range Components[4:] {
		out[id] = o.moreDetected(id)
	}
	return out
}

func (o Options) wanted() map[string]bool {
	if len(o.Only) > 0 {
		w := map[string]bool{}
		for _, c := range o.Only {
			w[c] = true
		}
		return w
	}
	w := Detected(o)
	for _, c := range append(Skipped(o), o.Skip...) {
		delete(w, c)
	}
	return w
}

// Wanted is what a setup with these options connects: what --only names, or
// else what is found on this computer, less what the user left out.
func Wanted(o Options) map[string]bool { return o.wanted() }

// Skipped is what the user chose to leave out, as the manifest remembers it.
func Skipped(o Options) []string {
	if m, err := LoadManifest(o); err == nil && m != nil {
		return m.Skip
	}
	return nil
}

// LeftOut reports whether the user chose to leave comp out.
func LeftOut(o Options, comp string) bool {
	for _, c := range Skipped(o) {
		if c == comp {
			return true
		}
	}
	return false
}

// SetSkip remembers that comp is left out (skip) or is wanted again. A choice
// that is recorded already writes nothing.
func SetSkip(o Options, comp string, skip bool) error {
	man, err := LoadManifest(o)
	if err != nil {
		return err
	}
	if man == nil {
		if !skip {
			return nil
		}
		man = &Manifest{Version: 1, Bin: o.Bin, Files: map[string]*FileRecord{}}
	}
	var rest []string
	had := false
	for _, c := range man.Skip {
		if c == comp {
			had = true
			continue
		}
		rest = append(rest, c)
	}
	if had == skip {
		return nil
	}
	if skip {
		rest = append(rest, comp)
	}
	man.Skip = rest
	man.Updated = o.Now.UTC()
	b, _ := json.MarshalIndent(man, "", "  ")
	if err := os.MkdirAll(o.ConfigDir, 0o700); err != nil {
		return err
	}
	return writeAtomic(o.manifestPath(), string(b)+"\n", true)
}

// target is one file ocluso manages.
type target struct {
	component string
	path      string
	kind      string // owned | block-sh | block-md | json-claude-settings | json-codex-hooks | json-mcp… | json-cursor-hooks | json-gemini | json-devin-hooks
	owned     string // content for owned files
	body      string // block body
	mcpEnv    string // agent name for MCP env
}

func (o Options) rcFiles() []string {
	sh := filepath.Base(o.Shell)
	switch sh {
	case "bash":
		files := []string{filepath.Join(o.Home, ".bashrc")}
		// A login shell, which is what macOS terminals open, reads only the
		// first of these.
		for _, n := range []string{".bash_profile", ".bash_login", ".profile"} {
			p := filepath.Join(o.Home, n)
			if c, ok, _ := readFile(p); ok {
				if !strings.Contains(c, ".bashrc") {
					files = append(files, p)
				}
				return files
			}
		}
		if runtime.GOOS == "darwin" {
			files = append(files, filepath.Join(o.Home, ".bash_profile"))
		}
		return files
	case "fish":
		return nil
	default: // zsh is the macOS default
		return []string{filepath.Join(config.ZDotDir(o.Home), ".zshrc")}
	}
}

func (o Options) targets(component string) []target {
	H := func(p ...string) string { return filepath.Join(append([]string{o.Home}, p...)...) }
	switch component {
	case "shell":
		ts := []target{{component, o.initPath(), "owned", shellInit(o.shimDir()), "", ""}}
		for _, rc := range o.rcFiles() {
			ts = append(ts, target{component, rc, "block-sh", "", rcBlock(o.initPath()), ""})
		}
		if filepath.Base(o.Shell) == "fish" {
			ts = append(ts, target{component, H(".config", "fish", "conf.d", "ocluso.fish"), "owned", fishInit(o.shimDir()), "", ""})
		}
		return ts
	case "claude":
		ts := []target{
			{component, H(".claude", "CLAUDE.md"), "block-md", "", agentInstructions, ""},
			{component, H(".claude", "settings.json"), "json-claude-settings", "", "", ""},
			{component, H(".claude", "skills", "ocluso", "SKILL.md"), "owned", skillMD, "", ""},
		}
		if _, ok, _ := readFile(H(".claude.json")); ok {
			ts = append(ts, target{component, H(".claude.json"), "json-mcp", "", "", "claude-code"})
		}
		return ts
	case "codex":
		return []target{
			{component, H(".codex", "AGENTS.md"), "block-md", "", agentInstructions, ""},
			{component, H(".codex", "config.toml"), "block-sh", "", codexTOML(o.Bin), ""},
			{component, H(".codex", "hooks.json"), "json-codex-hooks", "", "", ""},
		}
	case "cursor":
		return []target{
			{component, H(".cursor", "mcp.json"), "json-mcp", "", "", "cursor"},
			{component, H(".cursor", "hooks.json"), "json-cursor-hooks", "", "", ""},
		}
	}
	return o.moreTargets(component)
}

// Codex gives a tool 60 seconds by default; the user needs longer to make a key.
func codexTOML(bin string) string {
	b, _ := json.Marshal(bin)
	return "[mcp_servers.ocluso]\ncommand = " + string(b) + "\nargs = [\"mcp\"]\nenv = { OCLUSO_AGENT = \"codex\" }\ntool_timeout_sec = 360"
}

// PlanSetup computes the changes `ocluso setup` would make.
func PlanSetup(o Options) ([]Change, error) {
	man, err := LoadManifest(o)
	if err != nil {
		return nil, err
	}
	want := o.wanted()
	var ts []target
	for _, comp := range Components {
		if want[comp] {
			ts = append(ts, o.targets(comp)...)
		}
	}
	if man != nil && len(o.Only) == 0 { // files added with `mcp add --file`: keep the entry current
		for _, p := range sortedFiles(man) {
			if c, _, _ := readFile(p); man.Files[p].Component == "mcp" && strings.Contains(c, `"ocluso"`) {
				ts = append(ts, target{"mcp", p, man.Files[p].Kind, "", "", ""})
			}
		}
	}
	return o.plan(ts)
}

func sortedFiles(man *Manifest) []string {
	var out []string
	for p := range man.Files {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func (o Options) plan(ts []target) ([]Change, error) {
	man, err := LoadManifest(o)
	if err != nil {
		return nil, err
	}
	var changes []Change
	for _, t := range ts {
		ch, skip, err := o.planOne(t, man)
		if err != nil {
			return nil, err
		}
		if !skip {
			changes = append(changes, ch)
		}
	}
	return changes, nil
}

// planOne works out the change to one file from what it holds now. skip is
// true when the file needs nothing.
func (o Options) planOne(t target, man *Manifest) (Change, bool, error) {
	before, existed, err := readFile(t.path)
	if err != nil {
		return Change{}, false, err
	}
	var prev *FileRecord
	if man != nil {
		prev = man.Files[t.path]
	}
	rec := &FileRecord{Component: t.component, Kind: t.kind, Created: !existed}
	if prev != nil {
		rec.Created, rec.Sep, rec.CreatedKeys, rec.CreatedDirs = prev.Created, prev.Sep, prev.CreatedKeys, prev.CreatedDirs
		// The original backup stays valid only if the file is exactly as we left it.
		if sha(before) == prev.AfterSHA {
			rec.Backup = prev.Backup
		}
	}
	after, note, err := o.applyTarget(t, before, existed, rec)
	if err != nil {
		return Change{}, false, fmt.Errorf("%s: %w", t.path, err)
	}
	if after == before && existed {
		return Change{}, true, nil
	}
	action := "modify"
	if !existed {
		action = "create"
		rec.CreatedDirs = missingDirs(filepath.Dir(t.path), o.Home)
	}
	ch := Change{Path: t.path, Component: t.component, Action: action,
		Diff: unifiedDiff(o.rel(t.path), before, after, existed), Note: note,
		before: before, after: after, existed: existed, rec: rec, t: t,
		Untouched: existed && prev != nil && sha(before) == prev.AfterSHA}
	o.describe(&ch, t)
	return ch, false, nil
}

// sameEdit reports whether two changes add and remove the same lines, in
// whatever else the file holds. Setup shows the user what ocluso will add
// or remove; a file an app rewrote meanwhile may still get exactly that.
func sameEdit(a, b Change) bool {
	edits := func(c Change) (map[string]int, map[string]int) {
		add, del := map[string]int{}, map[string]int{}
		old := map[string]int{}
		for _, l := range splitLines(c.before) {
			old[strings.TrimSpace(l)]++
		}
		nw := map[string]int{}
		for _, l := range splitLines(c.after) {
			nw[strings.TrimSpace(l)]++
		}
		for l, n := range nw {
			if d := n - old[l]; d > 0 {
				add[l] = d
			}
		}
		for l, n := range old {
			if d := n - nw[l]; d > 0 {
				del[l] = d
			}
		}
		return add, del
	}
	same := func(x, y map[string]int) bool {
		if len(x) != len(y) {
			return false
		}
		for k, v := range x {
			if y[k] != v {
				return false
			}
		}
		return true
	}
	aa, ad := edits(a)
	ba, bd := edits(b)
	return a.Action == b.Action && same(aa, ba) && same(ad, bd)
}

func (o Options) rel(p string) string {
	if r, err := filepath.Rel(o.Home, p); err == nil && !strings.HasPrefix(r, "..") {
		return "~/" + r
	}
	return p
}

func missingDirs(dir, home string) []string {
	var out []string
	for dir != home && dir != "/" && dir != "." {
		if _, err := os.Stat(dir); err == nil {
			break
		}
		out = append(out, dir)
		dir = filepath.Dir(dir)
	}
	return out
}

func (o Options) applyTarget(t target, before string, existed bool, rec *FileRecord) (string, string, error) {
	switch t.kind {
	case "owned":
		return t.owned, "", nil
	case "block-sh", "block-md":
		m := shMarkers
		if t.kind == "block-md" {
			m = mdMarkers
		}
		if t.component == "codex" && strings.Contains(before, "[mcp_servers.ocluso]") {
			if s, _ := findBlock(before, m); s < 0 {
				return before, "an [mcp_servers.ocluso] entry already exists; left unchanged", nil
			}
		}
		after, sep := upsertBlock(before, m, t.body)
		if filepath.Base(t.path) == "global_rules.md" && len([]rune(after)) > windsurfRules {
			return before, "your global rules are nearly at Windsurf's limit, so ocluso added nothing to them", nil
		}
		if sep != "" || rec.Sep == "" && !strings.Contains(before, "ocluso >>>") {
			rec.Sep = sep
		}
		return after, "", nil
	}
	if t.kind == "yaml-goose" { // whole lines, the rest of the file is untouched
		ck := newKeySet(rec.CreatedKeys)
		after, note, err := gooseAdd(before, o.Bin, ck)
		if err != nil {
			return "", "", err
		}
		rec.CreatedKeys = ck.list()
		return after, note, nil
	}
	// JSON kinds: byte-exact splicing, the rest of the file is untouched.
	parse := newJdoc
	if looseKind(t.kind) {
		parse = newLooseJdoc
	}
	d, err := parse(before)
	if err != nil {
		return "", "", fmt.Errorf("not valid JSON (%v); fix that first", err)
	}
	ck := newKeySet(rec.CreatedKeys)
	var note string
	switch t.kind {
	case "json-claude-settings":
		err = claudeSettingsAdd(d, o.Bin, ck)
	case "json-codex-hooks":
		if err = codexHooksAdd(d, o.Bin, ck); err == nil && d.src != before {
			note = "Codex skips new hooks until you approve them: run /hooks in Codex"
		}
	case "json-cursor-hooks":
		err = cursorHooksAdd(d, o.Bin, ck)
	case "json-devin-hooks", "json-junie-hooks":
		err = hooksAdd(d, t.kind, o.Bin, ck)
	case "json-gemini":
		if note, err = mcpAdd(d, t.kind, o.Bin, t.mcpEnv, ck); err == nil {
			err = hooksAdd(d, t.kind, o.Bin, ck)
		}
	default:
		note, err = mcpAdd(d, t.kind, o.Bin, t.mcpEnv, ck)
		if err == nil && note == "" && t.kind == "json-mcp-junie" && d.src != before {
			note = JetBrainsPaste(o.Bin)
		}
	}
	if err != nil {
		return "", "", err
	}
	rec.CreatedKeys = ck.list()
	return d.src, note, nil
}

// PlanTeardown computes the changes `ocluso teardown` would make.
func PlanTeardown(o Options) ([]Change, error) {
	man, err := LoadManifest(o)
	if err != nil {
		return nil, err
	}
	// Candidate files: manifest entries plus every file we could have touched
	// (so teardown works even if the manifest was lost).
	type cand struct {
		t   target
		rec *FileRecord
	}
	cands := map[string]*cand{}
	var order []string
	for _, comp := range Components {
		for _, t := range o.targets(comp) {
			if _, ok := cands[t.path]; !ok {
				cands[t.path] = &cand{t: t}
				order = append(order, t.path)
			}
		}
	}
	// Also every rc file we might have written for any shell.
	for _, sh := range []string{"zsh", "bash"} {
		oo := o
		oo.Shell = sh
		for _, rc := range oo.rcFiles() {
			if _, ok := cands[rc]; !ok {
				cands[rc] = &cand{t: target{"shell", rc, "block-sh", "", "", ""}}
				order = append(order, rc)
			}
		}
	}
	if man != nil {
		for p, r := range man.Files {
			if c, ok := cands[p]; ok {
				c.rec = r
			} else {
				cands[p] = &cand{t: target{r.Component, p, r.Kind, "", "", ""}, rec: r}
				order = append(order, p)
			}
		}
	}
	only := map[string]bool{}
	for _, c := range o.Only {
		only[c] = true
	}
	var changes []Change
	for _, p := range order {
		c := cands[p]
		if len(only) > 0 && !only[c.t.component] {
			continue
		}
		before, existed, err := readFile(p)
		if err != nil {
			return nil, err
		}
		if !existed {
			continue
		}
		after, del, action, err := o.revertTarget(c.t, c.rec, before)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		if !del && after == before {
			continue
		}
		ch := Change{Path: p, Component: c.t.component, Action: action, before: before, after: after, existed: true, rec: c.rec}
		if del {
			ch.Action = "delete"
			ch.Diff = unifiedDiff(o.rel(p), before, "", true)
			ch.after = ""
		} else {
			ch.Diff = unifiedDiff(o.rel(p), before, after, true)
		}
		o.describe(&ch, c.t)
		changes = append(changes, ch)
	}
	return changes, nil
}

// revertTarget returns the content after removing ocluso's changes.
func (o Options) revertTarget(t target, rec *FileRecord, before string) (after string, del bool, action string, err error) {
	// A file that setup made is not deleted because it is as setup left it: a
	// later setup may have written it again around what the user added. Below,
	// it goes only if nothing is left without ocluso's part.
	if rec != nil && !rec.Created && rec.Backup != "" && sha(before) == rec.AfterSHA {
		if b, err := os.ReadFile(rec.Backup); err == nil && !strings.Contains(string(b), rcscan.Blank) {
			return string(b), false, "restore", nil
		}
	}
	created := rec != nil && rec.Created
	switch t.kind {
	case "owned":
		// only delete owned files that are recognisably ours
		if strings.Contains(before, "ocluso") {
			return "", true, "delete", nil
		}
		return before, false, "", nil
	case "block-sh", "block-md":
		m := shMarkers
		if t.kind == "block-md" {
			m = mdMarkers
		}
		sep := ""
		if rec != nil {
			sep = rec.Sep
		}
		out, found := removeBlock(before, m, sep)
		if !found {
			return before, false, "", nil
		}
		if created && strings.TrimSpace(out) == "" {
			return "", true, "delete", nil
		}
		return out, false, "modify", nil
	}
	if t.kind == "yaml-goose" {
		var ck *keySet
		if rec != nil {
			ck = newKeySet(rec.CreatedKeys)
		}
		out, found := gooseRemove(before, ck)
		if !found {
			return before, false, "", nil
		}
		if created && strings.TrimSpace(out) == "" {
			return "", true, "delete", nil
		}
		return out, false, "modify", nil
	}
	parse := newJdoc
	if looseKind(t.kind) {
		parse = newLooseJdoc
	}
	d, perr := parse(before)
	if perr != nil {
		return before, false, "", nil // not ours to fix
	}
	var ck *keySet
	if rec != nil {
		ck = newKeySet(rec.CreatedKeys)
	}
	changed := false
	switch t.kind {
	case "json-claude-settings":
		changed = claudeSettingsRemove(d, ck)
	case "json-codex-hooks":
		changed = codexHooksRemove(d, ck)
	case "json-cursor-hooks":
		changed = cursorHooksRemove(d, ck)
	case "json-devin-hooks", "json-junie-hooks":
		changed = hooksRemove(d, t.kind, ck)
	case "json-gemini":
		changed = hooksRemove(d, t.kind, ck)
		changed = mcpRemove(d, t.kind, ck) || changed
	default:
		if strings.HasPrefix(t.kind, "json-mcp") {
			changed = mcpRemove(d, t.kind, ck)
		}
	}
	if !changed {
		return before, false, "", nil
	}
	// Compared as text: a comment in an otherwise empty file is the user's.
	if created && strings.Join(strings.Fields(d.src), "") == "{}" {
		return "", true, "delete", nil
	}
	return d.src, false, "modify", nil
}

// Apply writes planned changes. For setup it backs up originals and records
// a manifest; for teardown it removes manifest entries, and the backups that
// have no more use.
func Apply(o Options, changes []Change, isSetup bool) error {
	man, err := LoadManifest(o)
	if err != nil {
		return err
	}
	if man == nil {
		man = &Manifest{Version: 1, Files: map[string]*FileRecord{}}
	}
	// Apps write some of these files themselves (Claude Code rewrites
	// ~/.claude.json all the time), and the user may have taken a while to
	// answer. A file that changed is planned again from what it holds now: if
	// ocluso's own lines come out the same as the user saw, that is applied and
	// the app's change stays. Anything else stops, with nothing written.
	for i, c := range changes {
		now, ok, err := readFile(c.Path)
		if err == nil && ok == c.existed && now == c.before {
			continue
		}
		if err == nil && isSetup && c.t.path == c.Path {
			if nc, skip, perr := o.planOne(c.t, man); perr == nil && !skip && sameEdit(c, nc) {
				changes[i] = nc
				continue
			}
		}
		return fmt.Errorf("%s changed in the meantime, and ocluso's change there would now be different; nothing was written, run it again", c.Path)
	}
	stamp := o.Now.UTC().Format("20060102T150405Z")
	var createdDirs []string
	for _, c := range changes {
		if isSetup {
			if c.existed && c.rec.Backup == "" && !c.rec.Created {
				// Back up the pre-ocluso content (only if it has none of our changes).
				if !strings.Contains(c.before, "ocluso >>>") && !strings.Contains(c.before, " hook claude-") &&
					!strings.Contains(c.before, " hook codex-") && !strings.Contains(c.before, " hook cursor-") &&
					!strings.Contains(c.before, " hook gemini-") && !strings.Contains(c.before, " hook devin-") && !strings.Contains(c.before, " hook junie-") && !strings.Contains(c.before, `OCLUSO_AGENT: "goose"`) && !strings.Contains(c.before, `"ocluso"`) {
					bp := filepath.Join(o.backupDir(), stamp, rcscan.BackupName(o.Home, c.Path))
					if err := os.MkdirAll(filepath.Dir(bp), 0o700); err != nil {
						return err
					}
					// The file itself keeps its keys, so the copy needs none. Only a
					// file that setup replaces whole is nowhere else.
					keep := c.before
					if c.rec.Kind != "owned" {
						keep = rcscan.BlankKeys(keep)
					}
					if err := os.WriteFile(bp, []byte(keep), 0o600); err != nil {
						return err
					}
					c.rec.Backup = bp
				}
			}
			if err := writeAtomic(c.Path, c.after, c.existed); err != nil {
				return err
			}
			c.rec.AfterSHA = sha(c.after)
			man.Files[c.Path] = c.rec
			continue
		}
		if c.Action == "delete" {
			if err := os.Remove(c.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if c.rec != nil {
				for _, d := range c.rec.CreatedDirs { // deepest first
					os.Remove(d) // only succeeds if empty
				}
				createdDirs = append(createdDirs, c.rec.CreatedDirs...)
			} else if strings.HasSuffix(c.Path, filepath.Join("skills", "ocluso", "SKILL.md")) {
				os.Remove(filepath.Dir(c.Path))
			}
		} else if err := writeAtomic(c.Path, c.after, true); err != nil {
			return err
		}
		delete(man.Files, c.Path)
	}
	if !isSetup && len(o.Only) > 0 && len(man.Files) > 0 { // part of it stays
		b, _ := json.MarshalIndent(man, "", "  ")
		for _, d := range createdDirs {
			os.Remove(d)
		}
		if err := writeAtomic(o.manifestPath(), string(b)+"\n", true); err != nil {
			return err
		}
		o.dropUsedBackups(changes, nil)
		return nil
	}
	if !isSetup {
		os.Remove(filepath.Join(o.ConfigDir, "shell", "scrub"))
		// Everything ocluso added is gone; the manifest goes too.
		if err := os.Remove(o.manifestPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		rest := man
		if len(o.Only) > 0 {
			rest = nil
		}
		o.dropUsedBackups(changes, rest)
		// Directories setup created that are now empty (e.g. the config dir on
		// a fresh machine once the manifest is gone).
		for _, d := range createdDirs {
			os.Remove(d)
		}
		return nil
	}
	man.Bin = o.Bin
	man.Updated = o.Now.UTC()
	b, _ := json.MarshalIndent(man, "", "  ")
	if err := os.MkdirAll(o.ConfigDir, 0o700); err != nil {
		return err
	}
	return writeAtomic(o.manifestPath(), string(b)+"\n", false)
}

// dropUsedBackups deletes the backups of the files that teardown restored or
// cleaned, once each is seen to hold what teardown wrote. rest, if not nil, has
// the files teardown had nothing to do in; those without a trace of ocluso
// need no backup either. The backup of a file that is gone, deleted by the user
// or by teardown, may be its only copy and stays, like one that can't be
// deleted: the caller tells the user what is left (rcscan.Backups).
func (o Options) dropUsedBackups(changes []Change, rest *Manifest) {
	for _, c := range changes {
		if now, ok, err := readFile(c.Path); err == nil && ok && c.Action != "delete" && now == c.after {
			_ = rcscan.DropBackups(o.backupDir(), o.Home, c.Path)
		}
	}
	if rest != nil {
		for p := range rest.Files {
			if now, ok, err := readFile(p); err == nil && ok && !strings.Contains(now, "ocluso") {
				_ = rcscan.DropBackups(o.backupDir(), o.Home, p)
			}
		}
	}
	os.Remove(o.backupDir()) // only succeeds if empty
}

func writeAtomic(path, content string, existed bool) error {
	mode := os.FileMode(0o644)
	if fi, err := os.Stat(path); err == nil {
		mode = fi.Mode().Perm()
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".ocluso-tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(content); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	// Follow symlinks (dotfile managers): write through to the real file.
	if real, err := filepath.EvalSymlinks(path); err == nil && real != path {
		path = real
	}
	return os.Rename(tmp.Name(), path)
}

// Status reports, per component, whether ocluso's integration is present.
func Status(o Options) map[string]string {
	out := map[string]string{}
	for _, comp := range Components {
		installed, total := 0, 0
		for _, t := range o.targets(comp) {
			total++
			c, ok, _ := readFile(t.path)
			if !ok {
				continue
			}
			switch t.kind {
			case "owned":
				installed++
			case "block-sh", "block-md":
				if strings.Contains(c, "ocluso >>>") {
					installed++
				}
			default:
				if strings.Contains(c, "ocluso") {
					installed++
				}
			}
		}
		switch {
		case total == 0:
			out[comp] = "n/a"
		case installed == 0 && LeftOut(o, comp):
			out[comp] = "left out" // the user's choice, not something missing
		case installed == 0:
			out[comp] = "not set up"
		case installed == total:
			out[comp] = "set up"
		default:
			out[comp] = fmt.Sprintf("partial (%d/%d files)", installed, total)
		}
	}
	return out
}

// keySet tracks JSON key paths ocluso created.
type keySet struct{ m map[string]bool }

func newKeySet(l []string) *keySet {
	k := &keySet{m: map[string]bool{}}
	for _, s := range l {
		k.m[s] = true
	}
	return k
}
func (k *keySet) add(s string) {
	if k != nil {
		k.m[s] = true
	}
}

// has: with no manifest (nil set) we assume ocluso created empty containers.
func (k *keySet) has(s string) bool { return k == nil || k.m[s] }
func (k *keySet) list() []string {
	var out []string
	for s := range k.m {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
