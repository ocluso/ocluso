package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/ocluso/ocluso/internal/audit"
	"github.com/ocluso/ocluso/internal/conffile"
	"github.com/ocluso/ocluso/internal/config"
	"github.com/ocluso/ocluso/internal/dotenv"
	"github.com/ocluso/ocluso/internal/project"
	"github.com/ocluso/ocluso/internal/rcscan"
	"github.com/ocluso/ocluso/internal/setup"
	"github.com/ocluso/ocluso/internal/store"
)

// Putting keys back into the files they were taken out of, for `ocluso
// uninstall`. Only what the user approved is filled in: a file that somebody
// else changed could ask for any key. Each file is written in one step, after
// the text was read back and holds exactly the values it should.

// backItem is one thing that uninstall undoes.
type backItem struct {
	place string   // a file, or what else it is
	names []string // the variables, servers or keys, for the list
	do    func() error
	// why: it can't be undone here. fix is what the user can do about it.
	why, fix string
}

// putBack finds what still needs ocluso.
type putBack struct {
	a      *App
	f      *store.File
	tr     *project.Trust
	inGit  bool // also write into files that git has
	values map[string]string
	items  []backItem
}

func (b *putBack) add(it backItem) { b.items = append(b.items, it) }

// value reads a key once, however many files need it.
func (b *putBack) value(name string) (string, error) {
	if v, ok := b.values[name]; ok {
		return v, nil
	}
	b.a.want(name)
	v, err := b.a.loginValue(name)
	if err != nil {
		return "", err
	}
	if t := b.f.Get(name); t != nil {
		if err := copyRefused(t, v); err != nil {
			return "", err
		}
	}
	b.values[name] = v
	return v, nil
}

func (b *putBack) valuesOf(names []string) (map[string]string, error) {
	out := map[string]string{}
	for _, n := range names {
		v, err := b.value(n)
		if err != nil {
			return nil, err
		}
		out[n] = v
	}
	return out, nil
}

// blocked says why the keys called names can't be written into path.
func (b *putBack) blocked(path string, names []string) (why, fix string) {
	for _, n := range names {
		t := b.f.Get(n)
		switch {
		case t == nil:
			return displayName(n) + " is not stored any more", "put the key in the file yourself"
		case t.AWSProfile != "":
			return displayName(n) + " has no stored value", "put the key in the file yourself"
		case t.Store == brokerStore:
			return displayName(n) + " is in the Vault", "ocluso broker uninstall prints the script that brings it back; read it, then run it"
		case notPlain(t) != nil:
			return displayName(n) + " is not a key that fits in this file", "edit the file yourself"
		}
		if err := copyRefused(t, ""); err != nil {
			return err.Error(), "ask whoever looks after that policy"
		}
	}
	if !b.inGit && gitTracked(realPath(path)) {
		return "git has this file, so a plain key in it could end up in a commit", "to write it anyway: ocluso uninstall --in-git"
	}
	return "", ""
}

func (b *putBack) wrote(path, what string, names []string) {
	b.a.audit(audit.Entry{Event: "edit", Via: "cli", Tokens: names, Cwd: filepath.Dir(path), Result: "put keys back into " + path + what})
}

// --- .env ---------------------------------------------------------------------

func (b *putBack) envFiles() {
	for _, p := range sortedKeys(pathsOf(b.tr.EnvFiles)) {
		file, err := dotenv.Load(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		it := backItem{place: tilde(p)}
		if err != nil {
			it.why, it.fix = err.Error(), "look at the file yourself"
			b.add(it)
			continue
		}
		refs, err := file.Refs()
		if err != nil {
			it.why, it.fix = err.Error(), "correct that line, then run this again"
			b.add(it)
			continue
		}
		// An address, op://…, is for that manager's own tool too, so it stays.
		ready, _ := resolveRefs(refs, b.tr.EnvFiles[p].Uses, p, b.f)
		tokens, seen := map[int]string{}, map[string]bool{}
		for i, e := range file.Entries {
			if e.Token == "" || project.IsAddress(e.Token) {
				continue
			}
			tokens[i] = firstNonEmpty(ready[e.Var], e.Token)
			it.names = append(it.names, e.Var)
			seen[tokens[i]] = true
		}
		if len(tokens) == 0 {
			continue
		}
		names := keys(seen)
		if s := b.tr.EnvState(&project.EnvFile{Path: p, Refs: refs}); s != project.TrustOK {
			it.why, it.fix = "it "+trustWhy(s), "ocluso trust "+typedPath(p)+", then run this again"
		} else {
			it.why, it.fix = b.blocked(p, names)
		}
		it.do = func() error { return b.envFile(file, tokens, names) }
		b.add(it)
	}
}

func (b *putBack) envFile(file *dotenv.File, tokens map[int]string, names []string) error {
	vals, err := b.valuesOf(names)
	if err != nil {
		return err
	}
	put, known := map[int]string{}, []string{}
	for i, n := range tokens {
		put[i] = vals[n]
		known = append(known, vals[n])
	}
	out, err := file.PutBack(put)
	if err != nil {
		return err
	}
	if err := file.Write(out); err != nil { // refuses if the file changed since
		return err
	}
	b.a.keepChange(file.Path, "Put "+plural(len(put), "key")+" back into the file", file.Src, out, known)
	b.wrote(file.Path, "", names)
	if refs, err := dotenv.Refs(file.Path); err == nil && len(refs) == 0 {
		return project.UpdateTrust(config.TrustedProjects(), func(tr *project.Trust) error { tr.RevokeEnv(file.Path); return nil })
	}
	return nil
}

// pathsOf is for sortedKeys, whatever the map holds.
func pathsOf[T any](m map[string]T) map[string]string {
	out := map[string]string{}
	for k := range m {
		out[k] = k
	}
	return out
}

// --- other config files ---------------------------------------------------------

func (b *putBack) configFiles() {
	for _, p := range sortedKeys(pathsOf(b.tr.Files)) {
		if _, err := os.Lstat(p); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		it, grant := backItem{place: tilde(p)}, b.tr.Files[p]
		d, err := b.a.loadConfig(p)
		if err != nil {
			it.why, it.fix = err.Error(), "look at the file yourself"
			b.add(it)
			continue
		}
		req, err := d.request(b.f, grant, false)
		if err != nil {
			it.why, it.fix = err.Error(), "correct that line, then run this again"
			b.add(it)
			continue
		}
		vars := map[string]string{} // those the file really takes from ocluso
		for v, t := range req.Env {
			if d.takes(v) {
				vars[v] = t
			}
		}
		if len(req.Refs)+len(vars) == 0 {
			continue
		}
		seen := map[string]bool{}
		for _, m := range []map[string]string{req.Refs, vars} {
			for v, t := range m {
				it.names = append(it.names, strings.TrimPrefix(v, "TF_VAR_"))
				seen[t] = true
			}
		}
		sort.Strings(it.names)
		names := keys(seen)
		if s := b.tr.FileState(req); s != project.TrustOK {
			it.why, it.fix = "it "+trustWhy(s), "ocluso trust "+typedPath(p)+", then run this again"
		} else {
			it.why, it.fix = b.blocked(p, names)
		}
		it.do = func() error { return b.configFile(d, vars, names) }
		b.add(it)
	}
}

func (b *putBack) configFile(d *configDoc, vars map[string]string, names []string) error {
	vals, err := b.valuesOf(names)
	if err != nil {
		return err
	}
	byVar := map[string]string{}
	for v, t := range vars {
		byVar[v] = vals[t]
	}
	out, err := d.filledIn(byVar, vals)
	if err != nil {
		return err
	}
	if err := d.file.Write(out); err != nil { // refuses if the file changed since
		return err
	}
	b.wrote(d.path, "", names)
	return project.UpdateTrust(config.TrustedProjects(), func(tr *project.Trust) error { tr.RevokeEnv(d.path); return nil })
}

// takes reports whether the file has the text convert puts where a key was.
func (d *configDoc) takes(v string) bool {
	if d.kind == kindTfvars {
		for _, m := range tfMarkRe.FindAllStringSubmatch(d.file.Src, -1) {
			if m[1] == v {
				return true
			}
		}
		return false
	}
	for _, x := range d.conf.Values {
		if varEnd(x.Text, v) != "" || x.Text == v {
			return true
		}
	}
	return false
}

// varEnd returns the ${NAME} or ${NAME:?why} that text ends in, "" if none.
func varEnd(text, name string) string {
	return regexp.MustCompile(`\$\{` + regexp.QuoteMeta(name) + `(?::?\?[^{}]*)?\}$`).FindString(text)
}

// filledIn returns the file with plain keys in it: vars by variable, for the
// kinds a program fills in by itself, and tokens by name, for ocluso://NAME.
func (d *configDoc) filledIn(vars, tokens map[string]string) (string, error) {
	src := d.file.Src
	if d.kind == kindTfvars {
		var err error
		if src, err = unTfvars(src, vars); err != nil {
			return "", err
		}
	} else if len(vars) > 0 {
		swaps := map[int][2]string{}
		for i, x := range d.conf.Values {
			for v, val := range vars {
				if old := varEnd(x.Text, v); old != "" {
					if strings.ContainsAny(val, "$\"'`\\#\r\n") {
						return "", fmt.Errorf("line %d: the key for %s has characters that need care in this file", x.Line, v)
					}
					swaps[i] = [2]string{old, val}
				}
			}
		}
		var err error
		if src, err = d.conf.SwapText(swaps); err != nil {
			return "", err
		}
	}
	conf, err := conffile.Parse(d.conf.Format, src)
	if err != nil {
		return "", errors.New("the changed file would not read the same")
	}
	for v := range vars {
		still := regexp.MustCompile(`\$\{?` + regexp.QuoteMeta(v) + `(?:[^A-Za-z0-9_]|$)`)
		for _, x := range conf.Values {
			if d.kind != kindTfvars && (x.Text == v || still.MatchString(x.Text)) {
				return "", fmt.Errorf("line %d takes %s from a variable in another way", x.Line, v)
			}
		}
	}
	refs, err := conf.Refs()
	if err != nil || len(refs) == 0 {
		return src, err
	}
	out, _, err := conf.Fill(tokens)
	return out, err
}

// unTfvars turns the comments of rewriteTfvars into assignments again.
func unTfvars(src string, vars map[string]string) (string, error) {
	l := strings.Split(src, "\n")
	want := map[string]string{}
	for v, val := range vars {
		name := strings.TrimPrefix(v, "TF_VAR_")
		re := regexp.MustCompile(`^(\x{feff}?[ \t]*)# ` + regexp.QuoteMeta(name) + ` comes from ocluso as ` + regexp.QuoteMeta(v) + `([ \t]*(?:(?:#|//).*)?)$`)
		n := 0
		for i := range l {
			line, cr := strings.CutSuffix(l[i], "\r")
			m := re.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			if n++; n > 1 {
				return "", fmt.Errorf("%s is there twice", name)
			}
			l[i] = m[1] + name + " = " + conffile.Quoted(conffile.HCL, val) + m[2]
			if cr {
				l[i] += "\r"
			}
		}
		if n == 0 {
			return "", fmt.Errorf("the line of %s was changed", name)
		}
		want[name] = val
	}
	out := strings.Join(l, "\n")
	after, err := conffile.Parse(conffile.HCL, out)
	if err != nil {
		return "", errors.New("the changed file would not read the same")
	}
	for _, v := range after.Values {
		if val, ok := want[v.Path]; ok && v.Text == val {
			delete(want, v.Path)
		}
	}
	if len(want) > 0 {
		return "", errors.New("a key has characters that need care in this file")
	}
	return out, nil
}

// --- MCP servers ------------------------------------------------------------------

func (b *putBack) mcpServers() {
	for _, file := range setup.MCPFiles(config.Home()) {
		src, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		servers, err := setup.WrappedServers(file, string(src))
		if err != nil && strings.Contains(string(src), `"mcp-run"`) {
			b.add(backItem{place: tilde(file), why: "it has comments or a mistake in it, so ocluso can't edit it safely", fix: "take the comments out, then run this again"})
		}
		if err != nil || len(servers) == 0 {
			continue
		}
		var good []setup.MCPServer
		seen := map[string]bool{}
		it := backItem{place: tilde(file)}
		for _, s := range servers {
			one := backItem{place: tilde(file), names: []string{printable(s.Name)}, why: s.Reason, fix: "edit that server's entry yourself"}
			var names []string
			if ls := setup.Launches(string(src), s); one.why == "" && (len(ls) != 1 || !allowedMCP(b.f, ls[0].Argv, ls[0].Env)) {
				one.why, one.fix = "its entry is not as you approved it", "read it; if it is yours: ocluso mcp-keys approve, then run this again"
			} else if one.why == "" {
				names = setup.PlaceholdersOf(ls[0].Argv, ls[0].Env)
				one.why, one.fix = b.blocked(file, names)
			}
			if one.why != "" {
				b.add(one)
				continue
			}
			good = append(good, s)
			it.names = append(it.names, printable(s.Name))
			for _, n := range names {
				seen[n] = true
			}
		}
		if len(good) == 0 {
			continue
		}
		names := keys(seen)
		it.do = func() error { return b.mcpFile(file, string(src), good, names) }
		b.add(it)
	}
}

func (b *putBack) mcpFile(file, src string, servers []setup.MCPServer, names []string) error {
	vals, err := b.valuesOf(names)
	if err != nil {
		return err
	}
	out, err := setup.PutBackMCP(src, servers, vals)
	if err != nil {
		return err
	}
	if err := rcscan.ReplaceFile(realPath(file), src, out); err != nil {
		return err
	}
	known := []string{}
	for _, v := range vals {
		known = append(known, v)
	}
	b.a.keepChange(file, "Put the keys of "+plural(len(servers), "MCP server")+" back", src, out, append(known, knownIn(file, src)...))
	b.wrote(file, "", names)
	return nil
}

// --- shell files --------------------------------------------------------------------

func (b *putBack) shellFiles() {
	for _, file := range rcscan.Files(config.Home()) {
		marks, err := rcscan.Marked(file)
		if err != nil || len(marks) == 0 {
			continue
		}
		it, tokens := backItem{place: tilde(file)}, map[int]string{}
		seen := map[string]bool{}
		for i, m := range marks {
			t := b.f.Get(m.Name)
			if t == nil || !contains(t.Env, m.Name) {
				if x := b.f.ByEnv(m.Name); x != nil {
					t = x
				}
			}
			if t == nil {
				continue // deleted from ocluso since: nothing to put back
			}
			tokens[i], seen[t.Name] = t.Name, true
			it.names = append(it.names, m.Name)
		}
		if len(tokens) == 0 {
			continue
		}
		names := keys(seen)
		it.why, it.fix = b.blocked(file, names)
		it.do = func() error {
			vals, err := b.valuesOf(names)
			if err != nil {
				return err
			}
			var back []rcscan.Removal
			for i, n := range tokens {
				m := marks[i]
				m.Value = vals[n]
				back = append(back, m)
			}
			if err := rcscan.PutBack(file, back); err != nil {
				return err
			}
			b.wrote(file, "", names)
			return nil
		}
		b.add(it)
	}
}
