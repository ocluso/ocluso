package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/commitcheck"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/project"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// A key that commit-check finds comes with a way to take it out of the commit
// and keep it: `ocluso convert` where convert would move that very line, the
// CI's own secret settings in a CI file, and the stdin or environment form for
// a password in a command. What it says holds names and paths, never a value,
// and nothing is changed here: convert shows its plan and asks first.

// fixer works out the fixes for one check.
type fixer struct {
	a        *App
	f        *store.File
	tr       *project.Trust
	top, cwd string
	movable  map[string]map[int]bool // file -> lines that convert would move
	convert  []string                // files to offer convert for, in order
}

// addFixes fills in Fix and FixCommand. top is the folder that the hits'
// paths are in. It returns the files that `ocluso convert` would fix.
func (a *App) addFixes(hits []commitcheck.Hit, f *store.File, top string) (convert []string) {
	x := &fixer{a: a, f: f, top: top, movable: map[string]map[int]bool{}}
	x.cwd, _ = os.Getwd()
	x.tr, _ = project.LoadTrust(config.TrustedProjects())
	for i := range hits {
		h := &hits[i]
		if h.Decoy || h.Line == 0 || top == "" {
			continue
		}
		h.Fix, h.FixCommand = x.fix(*h)
	}
	return x.convert
}

// offerFixes asks, in a terminal, whether to run convert for each file it
// would fix. Convert shows its plan and asks again before it writes.
func (a *App) offerFixes(files []string) {
	for _, path := range files {
		p := (&fixer{}).shown(path)
		if !a.confirm(fmt.Sprintf("\nMove the keys in %s into ocluso now? ocluso convert shows the change and asks before it writes.", p)) {
			continue
		}
		// In the middle of a commit, what is left to replace is only named.
		if err := a.convert([]string{path}); err != nil {
			a.eprintf("ocluso: %v\n", err)
			continue
		}
		_ = a.leadToReplace(false)
		a.movedNow = nil
		a.printf("Then: git add %s, and commit again.\n", p)
	}
}

func (x *fixer) fix(h commitcheck.Hit) (fix, command string) {
	if ci := commitcheck.CI(h.File); ci != "" {
		n := x.name(h)
		if h.Token == "" {
			n = firstNonEmpty(x.settingName(h), n)
		}
		return ciFix(ci, n, h.Token != "")
	}
	if commitcheck.CommandFile(h.File) {
		return x.commandFix(h)
	}
	abs := filepath.Join(x.top, filepath.FromSlash(h.File))
	if x.canMove(abs)[h.Line] {
		if !contains(x.convert, abs) {
			x.convert = append(x.convert, abs)
		}
		p := x.shown(abs)
		return fmt.Sprintf("ocluso convert %s keeps it in ocluso and leaves a placeholder in its place; it shows the change and asks first. Then: git add %s", p, p), "ocluso convert " + p
	}
	return "", ""
}

// canMove returns the lines of a file that `ocluso convert` would move. It
// reads the file as it is now, compares with no stored value, and so asks
// nothing of the keychain.
func (x *fixer) canMove(path string) map[int]bool {
	if m, ok := x.movable[path]; ok {
		return m
	}
	m := map[int]bool{}
	x.movable[path] = m
	if fi, err := os.Lstat(path); err != nil || !fi.Mode().IsRegular() || x.tr == nil || exampleRe.MatchString(path) {
		return m
	}
	doc, err := x.a.loadConfig(path)
	if err != nil {
		return m
	}
	if doc.kind == kindEnv {
		if !envNameRe.MatchString(filepath.Base(path)) {
			return m // notes and docs with NAME=value lines in them
		}
		v, err := x.a.viewDotenv(x.f, x.tr, path)
		if err != nil || v.file == nil || v.Problem != "" || v.file.Writable() != nil {
			return m
		}
		for _, p := range v.Plain {
			if p.Reason == "" {
				m[p.Line] = true
			}
		}
		return m
	}
	cc := x.a.planConfig(x.f, x.tr, &convertStore{a: x.a, names: map[string]string{}, planned: map[string]bool{}}, doc, nil, map[string]bool{})
	if cc.Error != "" {
		return m
	}
	for _, c := range cc.Changes {
		if c.Action == "store" || c.Action == "reuse" {
			m[c.Line] = true
		}
	}
	return m
}

// shown spells path for a command typed where commit-check runs.
func (x *fixer) shown(path string) string {
	if x.cwd == "" {
		x.cwd, _ = os.Getwd()
	}
	if rel, err := filepath.Rel(x.cwd, path); err == nil && !strings.HasPrefix(rel, "..") {
		return shellQuoteIf(rel)
	}
	return anywhere(path)
}

var (
	envNameOnlyRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	makeFileRe    = regexp.MustCompile(`(?i)(?:^|/)(?:gnu)?makefile(?:\.[^/]*)?$|\.mk$`)
)

var settingRe = regexp.MustCompile(`^\s*(?:-\s+)?(?:export\s+)?["']?([A-Za-z_][A-Za-z0-9_-]*)["']?\s*[:=]`)

// settingName is the name the line of a settings file gives its value, as
// the file is now: GH_TOKEN for "  GH_TOKEN: …". Only the name is read out.
func (x *fixer) settingName(h commitcheck.Hit) string {
	b, err := os.ReadFile(filepath.Join(x.top, filepath.FromSlash(h.File)))
	if err != nil {
		return ""
	}
	lines := strings.Split(string(b), "\n")
	if h.Line > len(lines) {
		return ""
	}
	m := settingRe.FindStringSubmatch(lines[h.Line-1])
	if m == nil {
		return ""
	}
	return strings.ReplaceAll(strings.ToUpper(m[1]), "-", "_")
}

// name is the variable a key could be kept and used under: the stored key's
// own name, or one made from what the key is.
func (x *fixer) name(h commitcheck.Hit) string {
	if h.Token != "" {
		return h.Token
	}
	k := strings.TrimSuffix(h.Kind, " in a command")
	switch k {
	case "registry password":
		return "REGISTRY_PASSWORD"
	case "ssh password":
		return "SSHPASS" // what sshpass -e reads
	case "MySQL password":
		return "MYSQL_PWD" // what mysql reads
	case "password for curl":
		return "CURL_PASSWORD"
	case "password in an address":
		return "DATABASE_URL"
	case "Authorization header":
		return "AUTH_TOKEN"
	}
	if envNameOnlyRe.MatchString(k) && strings.ToUpper(k) == k {
		return k
	}
	k = strings.TrimSuffix(strings.TrimLeft(k, "-"), " header")
	n := strings.Trim(notVarRe.ReplaceAllString(strings.ToUpper(k), "_"), "_")
	if n == "" || n[0] >= '0' && n[0] <= '9' {
		n = "KEY_" + n
	}
	return n
}

var notVarRe = regexp.MustCompile(`[^A-Z0-9]+`)

// commandFix says how a command gets the key from ocluso instead of from the
// line: from stdin or from its environment.
func (x *fixer) commandFix(h commitcheck.Hit) (fix, command string) {
	n := x.name(h)
	ref := "$" + n
	if makeFileRe.MatchString(h.File) {
		ref = "$$" + n // make's own $ comes first
	}
	k := strings.TrimSuffix(h.Kind, " in a command")
	var change string
	switch {
	case k == "registry password":
		change = fmt.Sprintf(`take out -p and the password, and give it on stdin: printf '%%s' "%s" | … login --password-stdin …`, ref)
	case k == "ssh password":
		change = "write sshpass -e in place of sshpass -p and the password: it reads $SSHPASS"
	case k == "MySQL password":
		change = "take the password and -p out: mysql reads $MYSQL_PWD"
	case k == "password in an address":
		change = fmt.Sprintf(`keep the whole address and write "%s" in its place`, ref)
	case h.Possible != "" && envNameOnlyRe.MatchString(k):
		change = fmt.Sprintf("take %s=… out of the line: the program reads $%s from its environment", k, k)
	default:
		change = fmt.Sprintf(`write "%s" in place of the value`, ref)
	}
	run := fmt.Sprintf("run it with ocluso run -t %s -- COMMAND", n)
	if h.Token != "" {
		return fmt.Sprintf("It is your stored %s: at %s %s, and %s.", n, hitPlace(h), change, run), ""
	}
	return fmt.Sprintf("Keep it in ocluso with ocluso add %s. Then at %s %s, and %s.", n, hitPlace(h), change, run), "ocluso add " + n
}

// ciFix says where a CI keeps its own secrets. A CI server runs without
// ocluso, so it can't fill in a placeholder.
func ciFix(ci, n string, stored bool) (fix, command string) {
	var where string
	switch ci {
	case "github":
		if strings.HasPrefix(n, "GITHUB_") { // GitHub keeps such names for itself
			n = "GH_" + strings.TrimPrefix(n, "GITHUB_")
		}
		where = fmt.Sprintf("write ${{ secrets.%s }} in its place, and set %s in the repository's Settings > Secrets and variables > Actions (or: gh secret set %s; when gh's key is protected, ocluso's GitHub rules ask for Touch ID for that, as for any change to secrets)", n, n, n)
		command = "gh secret set " + n
	case "gitlab":
		where = fmt.Sprintf("take the value out (jobs get $%s from the project), and set %s in the project's Settings > CI/CD > Variables, masked", n, n)
	case "circleci":
		where = fmt.Sprintf("take the value out, and set %s in the project's settings under Environment Variables, or in a context; jobs get $%s", n, n)
	default:
		where = fmt.Sprintf("take the value out, write $%s in its place, and set %s in your CI's secret settings", n, n)
	}
	fix = "A CI server runs without ocluso, so it keeps this key itself: " + where + "."
	if !stored {
		fix += " For a copy on this computer too: ocluso add " + n + "."
	}
	return fix, command
}
