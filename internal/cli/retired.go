package cli

import "slices"

// retired says that a command is going away, and what does its job. It still
// runs, for one release, so that scripts have time to change. A script that
// reads --json gets nothing new on stderr either.
func (a *App) retired(cmd, instead string, args []string) {
	if slices.Contains(args, "--json") || slices.Contains(args, "--help") || slices.Contains(args, "-h") {
		return
	}
	a.eprintf("ocluso: %s is going away in the next release. Use instead: %s\n", cmd, instead)
}
