package cli

import (
	"strings"

	"github.com/DeeAjayi/ocluso/internal/store"
)

// How many keys ocluso has taken out of files where any program could read
// them. It is a number for the user, kept on this machine and sent nowhere.

// countRemoved counts the keys stored as names, whose plain-text copy was just
// removed. A key that lay in several files counts once, until it is replaced.
func (a *App) countRemoved(names []string) {
	_ = a.update(func(f *store.File) error { // a lost count must not fail the clean-up
		n := 0
		for _, name := range names {
			t := f.Get(name)
			if t == nil {
				continue
			}
			if !t.Cleaned {
				t.Cleaned = true
				n++
			}
			if t.ToReplace() && !contains(a.movedNow, name) {
				a.movedNow = append(a.movedNow, name)
			}
		}
		if n == 0 {
			return nil
		}
		if f.Settings.Removed == nil {
			f.Settings.Removed = &store.Removed{Since: a.Now().UTC()}
		}
		f.Settings.Removed.Keys += n
		a.removedNow += n
		a.removedAll = f.Settings.Removed.Keys
		return nil
	})
}

// removedKeys is the total so far.
func removedKeys(f *store.File) int {
	if f.Settings.Removed == nil {
		return 0
	}
	return f.Settings.Removed.Keys
}

// noteRemoved ends a command that took keys out of files.
func (a *App) noteRemoved(args []string) {
	if a.removedNow == 0 || contains(args, "--json") {
		return
	}
	a.printf("\n%s taken out of plain-text files", plural(a.removedNow, "key"))
	if a.removedAll > a.removedNow {
		a.printf(", %d so far", a.removedAll)
	}
	a.printf(". To tell others, without names: ocluso report --share\n")
}

// shareLine is safe to post: no names, no paths.
func shareLine(removed, left int) string {
	const yours = " Yours? https://deeajayi.github.io/ocluso/"
	switch {
	case removed > 0 && left == 0:
		return "Ocluso took " + plural(removed, "API key") + " out of plain-text files on my computer. None found now." + yours
	case removed > 0:
		return strings.Join([]string{"Ocluso took", plural(removed, "API key"), "out of plain-text files on my computer.", plural(left, "key"), "to go."}, " ") + yours
	case left == 0:
		return "My computer has no API keys lying around in plain text, checked with ocluso report." + yours
	}
	return plural(left, "API key") + " lying around in plain text on my computer, says ocluso report." + yours
}
