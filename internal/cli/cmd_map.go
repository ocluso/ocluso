package cli

import (
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// cmdMap shows or adds env var names a secret is injected as.
//
//	ocluso map                                   # all mappings
//	ocluso map github-work GITHUB_TOKEN          # always inject as $GITHUB_TOKEN too
//	ocluso map github-work GH_TOKEN --for gh     # ...and as $GH_TOKEN only for gh
func (a *App) cmdMap(in []string, remove bool) error {
	p, err := parse(in, []spec{{"for", "", kString}, {"json", "", kBool}}, false)
	if err != nil {
		return err
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	if len(p.pos) == 0 && !remove {
		return a.printMappings(f)
	}
	verb := map[bool]string{false: "map", true: "unmap"}[remove]
	if len(p.pos) < 2 {
		return usagef("usage: ocluso %s SECRET ENV_VAR [ENV_VAR...] [--for CMD]", verb)
	}
	if err := a.loosen("changing env var mappings"); err != nil {
		return err
	}
	name, envs, cmd := p.pos[0], p.pos[1:], p.str("for")
	if !remove {
		if err := refuseKeyName(envs...); err != nil {
			return err
		}
	}
	for _, e := range envs {
		if !store.ValidEnvName(e) {
			return usagef("invalid env var name %q", e)
		}
	}
	if cmd != "" && !store.ValidCommandName(cmd) {
		return usagef("invalid command name %q", cmd)
	}
	if t := f.Get(name); t != nil && t.AWSProfile != "" {
		return fmt.Errorf("%s stands for an AWS profile, so its variables are fixed", name)
	}
	var tok *store.Token
	err = a.update(func(f *store.File) error {
		t := f.Get(name)
		if t == nil {
			t = f.ByEnv(name)
		}
		if t == nil {
			return noToken(f, name)
		}
		for _, e := range envs {
			if cmd == "" {
				t.Env = toggle(t.Env, e, !remove)
			} else {
				if t.CommandEnv == nil {
					t.CommandEnv = map[string][]string{}
				}
				t.CommandEnv[cmd] = toggle(t.CommandEnv[cmd], e, !remove)
				if len(t.CommandEnv[cmd]) == 0 {
					delete(t.CommandEnv, cmd)
				}
			}
		}
		if len(t.Env) == 0 && len(t.CommandEnv) == 0 {
			return fmt.Errorf("%s needs at least one env var name", t.Name)
		}
		if err := f.Conflict(t); err != nil {
			return err
		}
		tok = t
		return nil
	})
	if err != nil {
		return err
	}
	a.audit(audit.Entry{Event: "edit", Via: "cli", Tokens: []string{tok.Name}, Command: cmdline(), Result: "env: " + tok.EnvSummary()})
	a.printf("%s is injected as $%s\n", tok.Name, strings.ReplaceAll(tok.EnvSummary(), ", ", ", $"))
	return nil
}

func toggle(l []string, v string, on bool) []string {
	var out []string
	for _, x := range l {
		if x != v {
			out = append(out, x)
		}
	}
	if on {
		out = append(out, v)
	}
	return out
}

func (a *App) printMappings(f *store.File) error {
	if len(f.Tokens) == 0 {
		a.printf("No tokens yet.\n")
		return nil
	}
	tw := tabwriter.NewWriter(a.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SECRET\tENV VAR\tWHEN")
	for _, t := range f.Tokens {
		for _, e := range t.Env {
			fmt.Fprintf(tw, "%s\t$%s\talways\n", t.Name, e)
		}
		for _, cmd := range sortedCmds(t.CommandEnv) {
			for _, e := range t.CommandEnv[cmd] {
				fmt.Fprintf(tw, "%s\t$%s\tonly for %s\n", t.Name, e, cmd)
			}
		}
	}
	tw.Flush()
	a.printf("\nAdd: ocluso map SECRET ENV_VAR [--for CMD]   ·   one-off: ocluso run -e ENV_VAR=SECRET -- CMD\n")
	return nil
}

func sortedCmds(m map[string][]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}
