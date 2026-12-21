package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/checks"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/dotenv"
	"github.com/DeeAjayi/ocluso/internal/keyring"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// importItem is one credential found in a file. The value never leaves this
// process except into the store.
type importItem struct {
	File     string `json:"file"`
	Line     int    `json:"line"`
	Name     string `json:"name"`
	Provider string `json:"provider,omitempty"`
	Action   string `json:"action"` // import | skip
	Reason   string `json:"reason,omitempty"`
	Cleaned  bool   `json:"cleaned,omitempty"` // with --clean: the value left the file
	Kept     string `json:"kept,omitempty"`    // with --clean: why it is still there
	value    string
	profile  string // AWS: whose key it is
	unfit    bool   // not a value that could be stored
}

// cmdImport copies credentials from .env files, .npmrc and ~/.aws/credentials
// into the store. The files are only changed with --clean, see import_clean.go.
func (a *App) cmdImport(in []string) error {
	if err := a.refuseAgent("importing credentials from files"); err != nil {
		return err
	}
	p, err := parse(in, []spec{{"dry-run", "n", kBool}, {"yes", "y", kBool}, {"json", "", kBool}, {"only", "", kMulti}, {"clean", "", kBool}}, false)
	if err != nil {
		return err
	}
	if p.has("json") && !p.has("dry-run") && !p.has("yes") {
		return usagef("--json needs --dry-run or --yes")
	}
	files, given := p.pos, len(p.pos) > 0
	if !given {
		files = []string{".env", filepath.Join(config.Home(), ".npmrc"), filepath.Join(config.Home(), ".aws", "credentials")}
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	items, srcs := []importItem{}, map[string]string{}
	for _, file := range files {
		abs, err := filepath.Abs(file)
		if err != nil {
			return err
		}
		fi, err := os.Stat(abs)
		if !given && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !fi.Mode().IsRegular() || fi.Size() > 1<<20 {
			return fmt.Errorf("%s is not a small text file", file)
		}
		b, err := os.ReadFile(abs)
		if err != nil {
			return err
		}
		if _, twice := srcs[abs]; twice && p.has("clean") {
			continue
		}
		srcs[abs] = string(b)
		items = append(items, parseCredentials(abs, string(b))...)
	}
	// Within one file the last assignment wins, as it does for the tools that read it.
	last := map[string]int{}
	for i, it := range items {
		if it.Action == "skip" {
			continue
		}
		key := it.File + "\x00" + it.Name
		if j, dup := last[key]; dup {
			items[j].Action, items[j].Reason = "skip", fmt.Sprintf("replaced by line %d", it.Line)
		}
		last[key] = i
	}
	seen := map[string]bool{}
	for i := range items {
		it := &items[i]
		if it.Action == "skip" {
			continue
		}
		t := &store.Token{Name: it.Name, Env: []string{store.DefaultEnvName(it.Name)}}
		it.Provider = checks.Detect(it.value, t.Env...)
		retired, at := f.Retired(it.value)
		switch {
		case retired != nil:
			it.Action, it.Reason = "skip", "an old value of "+retired.Name+", replaced on "+at.Local().Format("2 Jan 2006")
		case f.Locked(it.value) != nil: // a second copy would get round Touch ID
			it.Action, it.Reason = "skip", "ocluso has it behind Touch ID as "+f.Locked(it.value).Name
		case validName(it.Name) != nil:
			it.Action, it.Reason = "skip", "not a usable token name"
		case seen[it.Name]:
			it.Action, it.Reason = "skip", "already taken from another file"
		case f.Get(it.Name) != nil:
			it.Action, it.Reason = "skip", "ocluso already has "+it.Name
		case f.Conflict(t) != nil:
			it.Action, it.Reason = "skip", f.Conflict(t).Error()
		case len(p.multi("only")) > 0 && !contains(p.multi("only"), it.Name):
			it.Action, it.Reason = "skip", "not chosen"
		}
		seen[it.Name] = true
	}
	todo := 0
	for _, it := range items {
		if it.Action == "import" {
			todo++
		}
	}
	cl, leave := (*cleaning)(nil), 0
	if p.has("clean") {
		cl = &cleaning{a: a, items: items, srcs: srcs, only: p.multi("only"), dry: p.has("dry-run")}
		cl.run(false)
		leave = cl.count()
	}
	if !p.has("json") {
		for _, it := range items {
			a.printf("  %-7s %s:%d  %s", it.Action, tilde(it.File), it.Line, it.Name)
			if note := firstNonEmpty(it.Reason, it.Provider); note != "" {
				a.printf("  (%s)", note)
			}
			if it.Cleaned {
				a.printf("  leaves the file")
			} else if it.Kept != "" && it.Kept != it.Reason {
				a.printf("  stays in the file: %s", it.Kept)
			}
			a.printf("\n")
		}
		if len(items) == 0 {
			a.printf("No credentials found.\n")
		}
		if cl != nil {
			cl.explain()
		}
	}
	if !p.has("dry-run") && todo+leave > 0 {
		if !p.has("yes") {
			if !a.stdinTTY() {
				return errors.New("nothing imported: review with --dry-run, then re-run with --yes")
			}
			q := fmt.Sprintf("Import %s?", plural(todo, "token"))
			if leave > 0 && todo > 0 {
				q = fmt.Sprintf("Import %s, and take %s out of the files?", plural(todo, "token"), plural(leave, "value"))
			} else if leave > 0 {
				q = fmt.Sprintf("Take %s out of the files?", plural(leave, "value"))
			}
			if !a.confirm(q) {
				return errors.New("aborted")
			}
		}
		for i := range items {
			it := &items[i]
			if it.Action != "import" {
				continue
			}
			t := &store.Token{Name: it.Name, Env: []string{store.DefaultEnvName(it.Name)}, CreatedAt: a.Now().UTC()}
			where := ""
			if it.Cleaned && it.profile != "" { // as for every login, see keepLogin
				where = keyring.PlatformDefault()
			}
			if _, _, err := a.storeNewToken(t, it.value, where, true, "import"); err != nil {
				return fmt.Errorf("%s: %w", it.Name, err)
			}
			it.Action = "imported"
		}
		if cl != nil {
			cl.run(true)
			if !p.has("json") {
				if todo > 0 {
					a.printf("Imported %s.\n", plural(todo, "token"))
				}
				cl.report()
				a.hintProtect()
			}
		} else if !p.has("json") {
			a.printf("Imported %s. The files were not changed and still hold the values in plain text.\n", plural(todo, "token"))
			a.hintProtect()
		}
	}
	if p.has("json") {
		out := map[string]any{"items": items}
		if cl != nil {
			out["files"] = cl.files
		}
		return json.NewEncoder(a.Stdout).Encode(out)
	}
	return nil
}

var (
	dotenvRe   = regexp.MustCompile(`^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$`)
	secretName = regexp.MustCompile(`(?i)(TOKEN|SECRET|API_?KEY|ACCESS_KEY|PRIVATE_KEY|PASSWORD|PASSWD|CREDENTIAL|_PAT$|_KEY$)`)
	publicName = regexp.MustCompile(`(?i)^(NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_|PUBLIC_)|PUBLISHABLE|_(FILE|PATH|URL|ID|NAME|TTL)$`)
	dummyValue = regexp.MustCompile(`(?i)^(x+|\*+|<.*>|\.\.\.|changeme.*|your[-_ ].*|.*example.*|.*placeholder.*|replace[-_ ].*|todo|test|secret|password|none|null)$`)
	npmrcRe    = regexp.MustCompile(`^\s*//([^/:]+)[^=]*:_authToken\s*=\s*(.+?)\s*$`)
	iniHead    = regexp.MustCompile(`^\s*\[\s*([^\]]+?)\s*\]`)
	nonEnv     = regexp.MustCompile(`[^A-Z0-9]+`)
)

func suffix(s string) string {
	return strings.Trim(nonEnv.ReplaceAllString(strings.ToUpper(s), "_"), "_")
}

// parseCredentials finds credentials in file, by its name.
func parseCredentials(file, content string) []importItem {
	var out []importItem
	add := func(line int, name, value, problem string) {
		it := importItem{File: file, Line: line, Name: name, Action: "import", value: value}
		switch {
		case dotenv.IsRef(value):
			it.Action, it.Reason = "skip", "already kept in ocluso"
		case problem != "":
			it.Action, it.Reason = "skip", problem
		case len(value) < 8:
			it.Action, it.Reason = "skip", "too short to be a credential"
		case dummyValue.MatchString(value):
			it.Action, it.Reason = "skip", "looks like a placeholder"
		case validateValue(value) != nil:
			it.Action, it.Reason = "skip", "spans several lines"
		}
		it.unfit = it.Action == "skip"
		out = append(out, it)
	}
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	base := filepath.Base(file)
	switch {
	case base == ".npmrc":
		for i, l := range lines {
			m := npmrcRe.FindStringSubmatch(l)
			if m == nil {
				continue
			}
			name, problem := "NPM_TOKEN", ""
			if m[1] != "registry.npmjs.org" {
				name += "_" + suffix(m[1])
			}
			v := strings.Trim(m[2], `"'`)
			if strings.Contains(v, "${") {
				problem = "already read from the environment"
			}
			add(i+1, name, v, problem)
		}
	case base == "credentials" && filepath.Base(filepath.Dir(file)) == ".aws":
		type key struct {
			line        int
			name, value string
		}
		var keys []key
		profile, temporary := "", false
		flush := func() {
			for _, k := range keys {
				problem := ""
				if temporary {
					problem = "temporary credentials; add the profile instead: ocluso add NAME --aws-profile " + profile
				}
				if profile != "default" {
					k.name += "_" + suffix(profile)
				}
				add(k.line, k.name, k.value, problem)
				out[len(out)-1].profile = profile
			}
			keys, temporary = nil, false
		}
		for i, l := range lines {
			if m := iniHead.FindStringSubmatch(l); m != nil {
				flush()
				profile = m[1]
				continue
			}
			k, v, ok := strings.Cut(l, "=")
			k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
			switch {
			case !ok || profile == "":
			case k == "aws_access_key_id", k == "aws_secret_access_key":
				keys = append(keys, key{i + 1, strings.ToUpper(k), v})
			case k == "aws_session_token", k == "aws_security_token":
				temporary = true
			}
		}
		flush()
	default:
		for i, l := range lines {
			m := dotenvRe.FindStringSubmatch(l)
			if m == nil || strings.HasPrefix(strings.TrimSpace(l), "#") {
				continue
			}
			name := m[1]
			v, problem := dotenvValue(m[2])
			known := problem == "" && checks.Detect(v, name) != "" && checks.Detect(v, name) != "jwt"
			if v == "" && problem == "" || !known && (!secretName.MatchString(name) || publicName.MatchString(name)) {
				continue
			}
			add(i+1, name, v, problem)
		}
	}
	return out
}

// dotenvValue reads a .env value. Files differ in how they treat escapes and
// variables, so those are refused instead of guessed.
func dotenvValue(s string) (value, problem string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", ""
	}
	if q := s[0]; q == '"' || q == '\'' || q == '`' {
		end := strings.IndexByte(s[1:], q)
		if end < 0 {
			return "", "spans several lines"
		}
		v, rest := s[1:1+end], strings.TrimSpace(s[2+end:])
		if rest != "" && !strings.HasPrefix(rest, "#") {
			return "", "has text after the closing quote"
		}
		if q != '\'' && strings.ContainsAny(v, "$\\") {
			return "", "uses variables or escapes"
		}
		return v, ""
	}
	if i := strings.Index(s, " #"); i >= 0 {
		s = strings.TrimSpace(s[:i])
	}
	if strings.ContainsAny(s, "$\\`\"' ") {
		return "", "uses variables, quotes or spaces"
	}
	return s, ""
}
