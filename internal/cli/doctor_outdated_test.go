package cli

import (
	"fmt"
	"testing"

	"github.com/DeeAjayi/ocluso/internal/setup"
)

func TestOutdated(t *testing.T) {
	made := func(untouched bool, components ...string) (out []setup.Change) {
		for i, c := range components {
			out = append(out, setup.Change{Component: c, Display: fmt.Sprintf("~/%d", i), Untouched: untouched && i == 0})
		}
		return out
	}
	for _, c := range []struct {
		changes []setup.Change
		want    string
		tools   int
	}{
		{made(true, "shell", "claude", "claude", "codex", "gemini"), "ocluso was updated, but your shell and 3 AI tools still use the older setup (5 files)", 4},
		{made(true, "shell", "claude", "codex"), "ocluso was updated, but your shell and 2 AI tools still use the older setup (~/0, ~/1, ~/2)", 3},
		{made(true, "claude", "codex"), "ocluso was updated, but Claude Code and Codex still use the older setup (~/0, ~/1)", 2},
		{made(true, "claude", "claude"), "ocluso was updated, but Claude Code still uses the older setup (~/0, ~/1)", 1},
		{made(false, "claude", "claude", "codex", "codex"), "ocluso's part is missing or out of date for Claude Code and Codex (4 files)", 2},
	} {
		got, files := outdated(c.changes)
		n := 0
		for _, f := range files {
			n += len(f.Paths)
		}
		if got != c.want || len(files) != c.tools || n != len(c.changes) {
			t.Errorf("got  %s %+v\nwant %s", got, files, c.want)
		}
	}
}
