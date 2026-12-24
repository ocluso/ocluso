package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/dotenv"
	"github.com/DeeAjayi/ocluso/internal/project"
	"github.com/DeeAjayi/ocluso/internal/sources"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// convert --vault sets a project up for a whole team: it finds each key in a
// 1Password vault, or at a place in another secret manager such as
// vault://secret/team, and writes its address, which is safe to commit, where
// the value or the gap was.

// notThere says that a key was not found where --vault points.
func notThere(vault string) string {
	if isPlace(vault) {
		return "is not kept there"
	}
	return "is not in that vault"
}

// vaultIn names the secret manager that a --vault value points into.
func vaultIn(vault string) string {
	if isPlace(vault) {
		if s, err := sources.At(vault); err == nil {
			return s.Name
		}
		return "that secret manager"
	}
	return "1Password"
}

// findInVault looks the variables up. ask lets the user pick when several
// fields fit; otherwise those come back in unclear, with what they could be.
// The addresses are as the user's own entries need them (with ?account=).
func (a *App) findInVault(vault string, vars []string, ask bool) (found map[string]string, unclear map[string]string, err error) {
	found, unclear = map[string]string{}, map[string]string{}
	if len(vars) == 0 {
		return found, unclear, nil
	}
	var m *sources.Matches
	if isPlace(vault) {
		if _, err := sources.At(vault); err != nil {
			return nil, nil, usagef("%v", err)
		}
		m, err = sources.FindAt(vault, vars, a.sourceOptions())
	} else {
		m, err = sources.Find(vault, vars, a.sourceOptions())
	}
	if err != nil {
		return nil, nil, fmt.Errorf("nothing was changed: %s: %w", vaultIn(vault), err)
	}
	if len(m.Unread) > 0 { // not on stdout, which may be JSON
		a.eprintf("ocluso: warning: these items could not be read, so a key may be missing below: %s\n", strings.Join(m.Unread, ", "))
	}
	usable := func(ref string) bool { return project.CheckAddress(project.BareAddress(ref)) == nil }
	for _, x := range m.Found {
		if usable(x.Ref) {
			found[x.Name] = x.Ref
		} else {
			unclear[x.Name] = "its address in " + vaultIn(vault) + " has characters that can't be used; rename " + map[bool]string{true: "it there", false: "the item"}[isPlace(vault)]
		}
	}
	set := map[string]bool{}
	for v := range m.Ambiguous {
		set[v] = true
	}
	for _, v := range keys(set) {
		var could []string
		for _, x := range m.Ambiguous[v] {
			if usable(x.Ref) {
				could = append(could, x.Ref)
			}
		}
		if ask && len(could) > 0 && len(could) <= 20 {
			a.printf("\nWhich one is %s?\n", v)
			for i, r := range could {
				a.printf("  %d  %s\n", i+1, r)
			}
			if n, err := strconv.Atoi(a.choose("Number (Enter = leave it): ")); err == nil && n >= 1 && n <= len(could) {
				found[v] = could[n-1]
				continue
			}
		}
		unclear[v] = fmt.Sprintf("fits %d %s; run this in a terminal to choose", len(m.Ambiguous[v]), map[bool]string{true: "secrets there", false: "fields in that vault"}[isPlace(vault)])
		if ask {
			unclear[v] = "was left for you to decide"
		}
	}
	return found, unclear, nil
}

func (a *App) convertVault(p *args) error {
	ask := !p.has("yes") && !p.has("dry-run") && !p.has("json") && a.stdinTTY()
	f, err := a.load()
	if err != nil {
		return err
	}
	tr, err := project.LoadTrust(config.TrustedProjects())
	if err != nil {
		return fmt.Errorf("cannot read the trusted-projects list: %v (fix or delete %s)", err, config.TrustedProjects())
	}
	files := p.pos
	if len(files) == 0 {
		if files = envFilesAt(envDir(".")); len(files) == 0 {
			return fmt.Errorf("no .env or .env.local in %s. For a template to commit: ocluso convert --example --vault %s", printable(tilde(envDir("."))), shellQuote(p.str("vault")))
		}
	}
	only := p.multi("only")
	pl := &convertPlan{Files: []*convertFile{}, Others: []string{}}
	kinds, want := map[*convertChange]keyKind{}, map[string]bool{}
	for _, path := range files {
		if exampleRe.MatchString(path) {
			return fmt.Errorf("%s is a template; use: ocluso convert --example --vault %s", printable(path), shellQuote(p.str("vault")))
		}
		v, err := a.viewDotenv(f, tr, path)
		if err != nil {
			return err
		}
		if v.file == nil || v.Problem != "" {
			return fmt.Errorf("nothing was changed: %s", v.Problem)
		}
		cf := &convertFile{File: v.File, Changes: []*convertChange{}, Hazards: []string{}, InGit: v.InGit, trust: v.Trust, file: v.file}
		c := newClassifier(f, v.file, only)
		for i, e := range v.file.Entries {
			kind, why := c.look(e)
			if kind == notKey || len(only) > 0 && !contains(only, e.Var) {
				continue
			}
			ch := &convertChange{Var: e.Var, Action: "keep", Line: e.Line, Reason: why, entry: i, value: e.Value}
			if kind != keptKey {
				want[e.Var] = true
			}
			kinds[ch] = kind
			cf.Changes = append(cf.Changes, ch)
		}
		vars := []string{}
		for _, ch := range cf.Changes {
			vars = append(vars, ch.Var)
		}
		if all, byVar := envReaders(filepath.Dir(v.File), vars, contains(f.Settings.ExtraShims, "docker")); c.shims && len(vars) > 0 {
			cf.Hazards = append(cf.Hazards, all...)
			for _, ch := range cf.Changes {
				if ch.Hazard = byVar[ch.Var]; ch.Hazard != "" {
					cf.Hazards = append(cf.Hazards, ch.Hazard)
				} else if len(all) > 0 {
					ch.Hazard = all[0]
				}
			}
		}
		pl.Files = append(pl.Files, cf)
	}
	found, unclear, err := a.findInVault(p.str("vault"), keys(want), ask)
	if err != nil {
		return err
	}
	full, backend, n := map[string]string{}, sources.NewBackend(sources.ByID("op"), nil, a.sourceOptions()), 0
	for _, cf := range pl.Files {
		todo := 0
		for _, ch := range cf.Changes {
			ref := found[ch.Var]
			switch {
			case kinds[ch] == keptKey:
				continue
			case ch.Hazard != "" && p.has("yes") && !contains(only, ch.Var):
				ch.Reason = "could break something: " + ch.Hazard + ". Run this without --yes, or choose it with --only " + ch.Var
				continue
			case ref == "":
				ch.Reason = firstNonEmpty(unclear[ch.Var], notThere(p.str("vault"))+"; add it there, or keep it on this computer with: ocluso convert")
				continue
			case kinds[ch] == plainKey:
				// The value in the file is only given up if the vault has it.
				v, err := backend.Read(ref)
				if err != nil {
					ch.Reason = fmt.Sprintf("could not be compared with %s: %v", project.BareAddress(ref), err)
					continue
				}
				if v != ch.value {
					ch.Reason = "has another value than " + project.BareAddress(ref) + "; make them the same, then run this again"
					continue
				}
			}
			ch.Action, ch.From, ch.Reason = "vault", project.BareAddress(ref), ""
			full[ch.From] = ref
			todo++
		}
		if n += todo; todo > 0 {
			if err := cf.file.Writable(); err != nil {
				return fmt.Errorf("nothing was changed: %w", err)
			}
		}
	}
	if !p.has("json") {
		a.printf("%s found in %s:\n", plural(n, "key"), vaultIn(p.str("vault")))
		for _, cf := range pl.Files {
			a.printf("\n%s\n", shown(cf.File))
			for _, ch := range cf.Changes {
				what := ch.From
				if ch.Action == "keep" {
					what = "stays: it " + ch.Reason
				}
				a.printf("  %-28s %s\n", ch.Var, what)
			}
		}
		for _, cf := range pl.Files {
			for _, h := range cf.Hazards {
				a.printf("\nCAREFUL: %s.\n", h)
			}
		}
		if n > 0 {
			a.printf("\nThe file then says where each key is kept, which is safe to commit. No value is copied.\n")
		}
	}
	switch {
	case n == 0 || p.has("dry-run"):
	case !p.has("yes") && !a.stdinTTY():
		return errors.New("nothing changed: look at it with --dry-run, then run it again with --yes")
	case !p.has("yes") && !a.confirm("\nGo ahead?"):
		return errors.New("aborted; nothing changed")
	default:
		if err := a.applyVault(pl, full); err != nil {
			return err
		}
	}
	if p.has("json") {
		return json.NewEncoder(a.Stdout).Encode(pl)
	}
	if p.has("dry-run") {
		a.printf("\nDry run: nothing was changed.\n")
	} else if n > 0 {
		for _, cf := range pl.Files {
			for _, x := range cf.notes {
				a.printf("%s\n", x)
			}
		}
		a.printf("\nDone. For your team: ocluso convert --example --vault %s, then commit .env.example.\n", shellQuote(p.str("vault")))
		a.printStart(pl)
	}
	return nil
}

// applyVault writes the addresses, then approves each file the user now
// wrote and makes the entries.
func (a *App) applyVault(pl *convertPlan, full map[string]string) error {
	for _, cf := range pl.Files {
		set := map[int]string{}
		for _, ch := range cf.Changes {
			if ch.Action == "vault" {
				set[ch.entry] = ch.From
			}
		}
		if len(set) == 0 {
			continue
		}
		unlock, err := convertLock()
		if err != nil {
			return err
		}
		out, err := cf.file.Replace(set)
		if err == nil {
			dotenv.Tidy(cf.File)
			err = cf.file.Write(out)
		}
		unlock()
		if err != nil {
			return err
		}
		cf.Done = true
		if cf.InGit {
			cf.notes = append(cf.notes, shown(cf.File)+" is in git: keys that were in it stay in its history, so replace them at their provider.")
		}
		review := "Review and approve it: ocluso trust " + typedPath(cf.File)
		if cf.trust != "none" && cf.trust != project.TrustOK {
			cf.notes = append(cf.notes, shown(cf.File)+" already had references you have not approved. "+review)
			continue
		}
		rp, err := a.planRepo(cf.File, false, false)
		if err != nil {
			return err
		}
		if len(rp.files) != 1 || len(rp.files[0].env.Refs) == 0 {
			return errors.New(shown(cf.File) + " changed meanwhile. " + review)
		}
		refs, err := (&dotenv.File{Path: cf.File, Entries: dotenv.Parse(out)}).Refs()
		if err != nil || (&project.EnvFile{Path: cf.File, Refs: refs}).Digest() != rp.files[0].env.Digest() {
			return errors.New(shown(cf.File) + " changed meanwhile. " + review)
		}
		for _, k := range rp.keys {
			k.ref = full[k.addr]
		}
		if err := a.approveRepo(rp, rp.files, false); err != nil {
			return fmt.Errorf("the addresses are in %s, but it is not approved yet: %w\n  %s", shown(cf.File), err, review)
		}
		cf.trust = project.TrustOK
	}
	return nil
}

// exampleVault looks up the secrets of a template.
func (a *App) exampleVault(src, cur *dotenv.File, vault string, ask bool) (map[string]string, error) {
	want := map[string]bool{}
	for _, file := range []*dotenv.File{src, cur} {
		if file == nil {
			continue
		}
		c := newClassifier(&store.File{}, file, nil)
		for _, e := range file.Entries {
			if kind, _ := c.look(e); e.Var != "" && (kind != notKey || e.Token != "" && !project.IsAddress(e.Token)) && !project.UnsafeVar(e.Var) {
				want[e.Var] = true
			}
		}
	}
	found, unclear, err := a.findInVault(vault, keys(want), ask)
	if err != nil {
		return nil, err
	}
	for v := range want {
		if ref := found[v]; ref != "" {
			found[v] = project.BareAddress(ref)
			continue
		}
		a.printf("No address for %s: it %s.\n", v, firstNonEmpty(unclear[v], notThere(vault)))
	}
	return found, nil
}
