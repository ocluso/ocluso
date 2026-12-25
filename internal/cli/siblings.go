package cli

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/ocluso/ocluso/internal/config"
	"github.com/ocluso/ocluso/internal/store"
)

// families are commands people use side by side, so that linking one and
// forgetting another is an easy mistake.
var families = [][]string{
	{"terraform", "tofu", "terragrunt", "terramate", "cdktf"},
	{"npm", "npx", "pnpm", "pnpx", "yarn", "bun", "bunx"},
	{"aws", "sam", "cdk", "eksctl"},
	{"kubectl", "helm", "helmfile", "k9s"},
}

// siblings lists installed commands that belong with the ones t is linked to
// but don't get it themselves.
func siblings(t *store.Token) (out []string) {
	for _, fam := range families {
		linked := false
		for _, c := range t.Commands {
			linked = linked || contains(fam, c)
		}
		for _, c := range fam {
			if linked && !contains(t.Commands, c) && installed(c) {
				out = append(out, c)
			}
		}
	}
	return out
}

// installed looks for the real program, not our wrapper for it.
func installed(cmd string) bool {
	for _, d := range filepath.SplitList(os.Getenv("PATH")) {
		if !filepath.IsAbs(d) || physical(d) == physical(config.ShimDir()) {
			continue
		}
		if fi, err := os.Stat(filepath.Join(d, cmd)); err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 {
			return true
		}
	}
	return false
}

// hintSiblings offers them, with the command that links them.
func (a *App) hintSiblings(t *store.Token) {
	if s := siblings(t); len(s) > 0 && !a.Agent {
		a.printf("  Also installed, and not linked to %s: %s. Link: ocluso edit %s --for %s\n", t.Name, strings.Join(s, ", "), t.Name, strings.Join(append(append([]string{}, t.Commands...), s...), ","))
	}
}
