package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/procscan"
	"github.com/DeeAjayi/ocluso/internal/rcscan"
)

// cmdUnset makes open terminals drop the variables of stored keys. A shell
// can't be changed from outside, so each one does it at its next prompt, with
// the hook that `ocluso setup` adds.
func (a *App) cmdUnset(in []string) error {
	if err := a.refuseAgent("unsetting variables in open terminals"); err != nil {
		return err
	}
	p, err := parse(in, nil, false)
	if err != nil {
		return err
	}
	if len(p.pos) == 0 {
		return usagef("usage: ocluso unset NAME...")
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	// Only variables of stored keys: a slip must not unset PATH everywhere.
	vars, tokens := map[string]bool{}, map[string]bool{}
	for _, n := range p.pos {
		n = strings.TrimPrefix(n, "$")
		if t := f.Get(n); t != nil {
			tokens[t.Name] = true
			for _, v := range t.AllNames() {
				vars[v] = true
			}
		} else if t := f.ByEnv(n); t != nil {
			tokens[t.Name], vars[n] = true, true
		} else {
			return noToken(f, n)
		}
	}
	if len(vars) == 0 {
		return errors.New("that key is not passed in a variable, so there is nothing to unset")
	}
	if !shellHas(hookUnset) {
		return errors.New("ocluso can't reach your open terminals: close them. For new ones, run: ocluso setup --only shell")
	}
	names := keys(vars)
	if err := appendScrub(names); err != nil {
		return err
	}
	a.audit(audit.Entry{Event: "cleanup", Via: "cli", Tokens: keys(tokens), Result: "asked open terminals to unset " + strings.Join(names, ", ")})

	a.printf("Press Enter in each open terminal to unset $%s. Close fish ones and any from before `ocluso setup`.\n", strings.Join(names, ", $"))
	again := []string{}
	for _, x := range rcscan.Scan(config.Home()) {
		if vars[x.Name] {
			again = append(again, fmt.Sprintf("%s:%d (%s)", tilde(x.File), x.Line, x.Name))
		}
	}
	if len(again) > 0 {
		a.printf("New terminals get it again from %s. To stop that: ocluso cleanup\n", strings.Join(again, ", "))
	}
	a.printRunning(procscan.Holding(names))
	a.printf("It may still be in your history: ocluso cleanup\n")
	return nil
}
