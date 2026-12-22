package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/record"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// `ocluso changes` shows what was changed in ocluso's own files outside
// ocluso, and how ocluso's record of them stands (record.go). `ocluso changes
// accept` makes the files as they are now count: a person's decision, with
// Touch ID where the Mac has it.

type outsideChange struct {
	File string `json:"file"`
	What string `json:"what"`
}

// outsideChanges compares the files as they are with the record.
func outsideChanges() ([]outsideChange, error) {
	r, err := record.Read(recordPath())
	if r == nil || err != nil {
		return nil, err
	}
	rec, err := r.Snapshot()
	if err != nil {
		return nil, err
	}
	now, err := asIs()
	if err != nil {
		return nil, err
	}
	var out []outsideChange
	add := func(file string, why []string) {
		for _, w := range why {
			out = append(out, outsideChange{tilde(file), w})
		}
	}
	for name, k := range now.Keys {
		rk, ok := rec.Keys[name]
		_, why := record.StricterKey(rk, ok && rk.Created.Equal(k.Created), k)
		for _, w := range why {
			add(config.TokensFile(), []string{name + ": " + w})
		}
	}
	_, why := record.StricterSettings(rec.Settings, now.Settings)
	add(config.TokensFile(), why)
	_, why = record.StricterAgents(rec.Agents, now.Agents)
	add(agentsFile(), why)
	_, why = record.StricterList(rec.Programs, now.Programs, func(string) string { return "a program was approved for a command" })
	add(programsFile(), why)
	_, why = record.StricterList(rec.Trusted, now.Trusted, func(string) string { return "a repository was approved" })
	add(config.TrustedProjects(), why)
	return out, nil
}

func (a *App) cmdChanges(in []string) error {
	p, err := parse(in, []spec{{"json", "", kBool}}, false)
	if err != nil {
		return err
	}
	switch {
	case len(p.pos) == 0:
		return a.showChanges(p.has("json"))
	case len(p.pos) == 1 && p.pos[0] == "accept" && !p.has("json"):
		return a.acceptChanges()
	}
	return usagef("usage: ocluso changes [--json], or: ocluso changes accept")
}

func (a *App) showChanges(asJSON bool) error {
	r, err := record.Read(recordPath())
	if err != nil {
		r = nil
	}
	state, why := recordCheck()
	list, err := outsideChanges()
	if err != nil {
		return err
	}
	if asJSON {
		v := map[string]any{"state": state, "why": why, "outside": append([]outsideChange{}, list...)}
		if r != nil {
			v["by"], v["at"] = r.By, r.At
		}
		return json.NewEncoder(a.Stdout).Encode(v)
	}
	switch {
	case r == nil && state == record.Fine:
		a.printf("ocluso has no record of your settings yet. It makes one the next time it reads them.\n")
	case r == nil:
		a.printf("ocluso's record of your settings %s. Until you accept the files as they are, AI agents get no keys.\n", why)
	default:
		a.printf("ocluso's record of your settings: made %s, %s.\n", r.At.Local().Format("2 Jan 2006 15:04"), vouched(r.By))
		switch state {
		case record.Broken:
			a.printf("It doesn't check out: %s. Until you accept the files as they are, AI agents get no keys.\n", why)
		case record.Unprovable:
			a.printf("This copy of ocluso can't ask the Touch ID helper, so only the record's checksum was checked.\n")
		default:
			a.printf("It checks out.\n")
		}
	}
	if len(list) == 0 {
		a.printf("Nothing that protects your keys was changed outside ocluso.\n")
		return nil
	}
	a.printf("Changed outside ocluso, and not in force:\n")
	for _, c := range list {
		a.printf("  %s: %s\n", c.File, c.What)
	}
	a.printf("To make them count: ocluso changes accept. Or make the change with ocluso, such as ocluso edit NAME --agents.\n")
	return nil
}

func vouched(by string) string {
	if by == record.ByHelper {
		return "vouched for by the Touch ID helper"
	}
	return "with a checksum only: this ocluso has no signed Touch ID helper, so a program that rewrote the record as well wouldn't be noticed"
}

// acceptChanges makes the files as they are the record.
func (a *App) acceptChanges() error {
	what := "accepting changes made outside ocluso"
	if err := a.loosen(what); err != nil {
		return err
	}
	list, _ := outsideChanges()
	state, _ := recordCheck()
	if len(list) == 0 && state != record.Broken {
		a.printf("Nothing to accept: the files are as ocluso recorded them.\n")
		return nil
	}
	if !a.alreadyAsked() {
		switch err := touchHereFn(); {
		case err == nil:
			if err := askWhoFn(a, what, "they let AI agents or other programs have more"); err != nil {
				return fmt.Errorf("nothing was accepted: %w", err)
			}
		case !a.stdinTTY():
			return errors.New("nothing was accepted: this needs you at a terminal, or Touch ID")
		case !a.confirm("ocluso: accept the files as they are now, with these changes?"):
			return errors.New("nothing was accepted")
		}
	}
	err := record.Locked(recordPath(), func() error {
		s, err := asIs()
		if err != nil {
			return err
		}
		_, err = record.Write(recordPath(), s, recordMAC, time.Now())
		return err
	})
	if err != nil {
		return fmt.Errorf("nothing was accepted: %w", err)
	}
	_ = a.update(func(f *store.File) error { f.Settings.Recorded = true; return nil })
	res := fmt.Sprintf("accepted %d change(s) made outside ocluso", len(list))
	a.audit(audit.Entry{Event: "edit", Via: "cli", Command: cmdline(), Result: res})
	for _, c := range list {
		a.printf("  accepted: %s: %s\n", c.File, c.What)
	}
	a.printf("The files as they are now count. ocluso's record of them was made again.\n")
	return nil
}
