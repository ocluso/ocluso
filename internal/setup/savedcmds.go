package setup

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// "Yes, and don't ask again" makes Claude Code write the whole command it
// asked about into a settings file, with any key that was in it.

// SavedCommand is one entry of Claude Code's list of commands it may run
// without asking. Text can hold a key and must not be shown.
type SavedCommand struct {
	Text string
	Line int
}

// SavedCommandFiles are the existing settings files that can hold such a list:
// the user's own, and those of the given project folders. A file that is
// reached by two names counts once.
func SavedCommandFiles(home string, folders []string) []string {
	dirs := []string{filepath.Join(home, ".claude")}
	if d := os.Getenv("CLAUDE_CONFIG_DIR"); filepath.IsAbs(d) {
		dirs = append(dirs, d)
	}
	for _, f := range folders {
		dirs = append(dirs, filepath.Join(f, ".claude"))
	}
	seen := map[string]bool{}
	var out []string
	for _, d := range dirs {
		for _, name := range []string{"settings.local.json", "settings.json"} {
			real, err := filepath.EvalSymlinks(filepath.Join(d, name))
			if err != nil || seen[real] {
				continue
			}
			seen[real] = true
			if fi, err := os.Stat(real); err == nil && fi.Mode().IsRegular() {
				out = append(out, real)
			}
		}
	}
	return out
}

// allowed returns the list in src, and its node. The texts line up with the
// node's elements; one that isn't a string is empty.
func allowed(src string) ([]string, *jnode, error) {
	// This also refuses a file nested so deeply that reading it would fail.
	if _, err := relaxJSON(src); err != nil {
		return nil, nil, err
	}
	d, err := newJdoc(src)
	if err != nil {
		return nil, nil, errors.New("it is not valid JSON")
	}
	arr := d.at("permissions", "allow")
	if arr == nil || arr.kind != '[' {
		return nil, nil, nil
	}
	out := make([]string, len(arr.elems))
	for i, e := range arr.elems {
		if e.kind == '"' {
			_ = json.Unmarshal([]byte(d.src[e.start:e.end]), &out[i])
		}
	}
	return out, arr, nil
}

// SavedCommands lists what Claude Code may run without asking, as src says.
func SavedCommands(src string) ([]SavedCommand, error) {
	texts, arr, err := allowed(src)
	if err != nil {
		return nil, err
	}
	var out []SavedCommand
	line, at := 1, 0
	for i, t := range texts {
		start := arr.elems[i].start
		line += strings.Count(src[at:start], "\n")
		at = start
		if t != "" {
			out = append(out, SavedCommand{t, line})
		}
	}
	return out, nil
}

// DropSavedCommands returns src without the entries that drop names, and how
// many went. Every other byte stays.
func DropSavedCommands(src string, drop func(text string) bool) (string, int, error) {
	texts, arr, err := allowed(src)
	if err != nil || arr == nil {
		return src, 0, err
	}
	var b strings.Builder
	at, n, kept := 0, 0, false
	cut := func(from, to int) {
		b.WriteString(src[at:from])
		at = to
	}
	for i, t := range texts {
		e := arr.elems[i]
		if t == "" || !drop(t) {
			if !kept && n > 0 { // everything before it went
				cut(arr.elems[0].start, e.start)
			}
			kept = true
			continue
		}
		n++
		if kept { // with the comma before it
			cut(arr.elems[i-1].end, e.end)
		}
	}
	if n > 0 && !kept {
		cut(arr.start, arr.end)
		b.WriteString("[]")
	}
	b.WriteString(src[at:])
	return b.String(), n, nil
}
