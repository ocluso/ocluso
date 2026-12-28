package rcscan

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// HistoryFiles are the shell history files that exist. History keeps every
// command typed, including ones that carried a token.
func HistoryFiles(home string) []string {
	var cands []string
	if h := os.Getenv("HISTFILE"); filepath.IsAbs(h) {
		cands = append(cands, h)
	}
	if z := os.Getenv("ZDOTDIR"); filepath.IsAbs(z) {
		cands = append(cands, filepath.Join(z, ".zsh_history"))
	}
	// The session files are macOS Terminal's separate history per window.
	for _, g := range []string{".zsh_history", ".zhistory", ".histfile", ".bash_history",
		".local/share/fish/fish_history", ".zsh_sessions/*.history*", ".bash_sessions/*.history*"} {
		m, _ := filepath.Glob(filepath.Join(home, g))
		cands = append(cands, m...)
	}
	seen := map[string]bool{}
	var out []string
	for _, c := range cands {
		real, err := filepath.EvalSymlinks(c)
		if err != nil || seen[real] {
			continue
		}
		if fi, err := os.Stat(real); err != nil || !fi.Mode().IsRegular() {
			continue
		}
		seen[real] = true
		out = append(out, real)
	}
	return out
}

// HistoryHit says how many history entries in a file contain stored values.
// It never includes the entries themselves.
type HistoryHit struct {
	File    string   `json:"file"`
	Entries int      `json:"entries"`
	Tokens  []string `json:"tokens"`         // names of the tokens whose values were found
	Vars    []string `json:"vars,omitempty"` // variables those entries set to one of the values
}

var bashStampRe = regexp.MustCompile(`^#\d{9,}$`)

// entries groups a history file's lines into whole commands, so a multi-line
// one is kept or removed as a unit. It returns each line's entry number.
func entries(path string, lines []string) []int {
	stamped := len(lines) > 0 && bashStampRe.MatchString(lines[0])
	starts := func(i int) bool { return true } // plain bash: one line, one entry
	switch {
	case strings.HasSuffix(path, "fish_history"):
		starts = func(i int) bool { return strings.HasPrefix(lines[i], "- cmd:") }
	case stamped: // bash with HISTTIMEFORMAT: "#1700000000" precedes each command
		starts = func(i int) bool { return bashStampRe.MatchString(lines[i]) }
	case !strings.Contains(path, "bash"): // zsh joins a multi-line command with backslashes
		starts = func(i int) bool { return !strings.HasSuffix(lines[i-1], `\`) }
	}
	id := make([]int, len(lines))
	n := 0
	for i := range lines {
		if i > 0 && starts(i) {
			n++
		}
		id[i] = n
	}
	return id
}

// setsRe matches what is before a value that a command gives to a variable. Not
// --token=VALUE or ?key=VALUE.
var setsRe = regexp.MustCompile(`(?:^|[\s;&|(])([A-Za-z_][A-Za-z0-9_]*)=["']?$`)

// setTo adds the variables that line sets to exactly v.
func setTo(line, v string, vars map[string]bool) {
	for from := 0; ; {
		i := strings.Index(line[from:], v)
		if i < 0 {
			return
		}
		i += from
		from = i + len(v)
		if m := setsRe.FindStringSubmatch(line[:i]); m != nil && (from == len(line) || strings.IndexByte(" \t\"';&|)\\", line[from]) >= 0) {
			vars[m[1]] = true
		}
	}
}

// findHistory returns the lines to keep, and what was found in the others.
func findHistory(path string, lines []string, secrets map[string]string) (kept []string, hits HistoryHit) {
	id := entries(path, lines)
	hit, found, vars := map[int]bool{}, map[string]bool{}, map[string]bool{}
	for i, l := range lines {
		for name, v := range secrets {
			if Searchable(v) && containsValue(l, v) {
				hit[id[i]], found[name] = true, true
				setTo(l, v, vars)
			}
		}
	}
	for i, l := range lines {
		if !hit[id[i]] {
			kept = append(kept, l)
		}
	}
	return kept, HistoryHit{File: path, Entries: len(hit), Tokens: sorted(found), Vars: sorted(vars)}
}

func sorted(m map[string]bool) (out []string) {
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ScanHistory reports which history files contain any of the given values
// (token name -> value), and which files could not be read. Nothing is changed.
func ScanHistory(files []string, secrets map[string]string) (out []HistoryHit, unread []string) {
	for _, f := range files {
		lines, _, err := readLines(f)
		if err != nil {
			unread = append(unread, f)
			continue
		}
		if _, h := findHistory(f, lines, secrets); h.Entries > 0 {
			out = append(out, h)
		}
	}
	return out, unread
}

// CleanHistory deletes every entry containing one of the values from path and
// returns how many went. No copy of the deleted entries is kept.
func CleanHistory(path string, secrets map[string]string) (int, error) {
	lines, trailingNL, err := readLines(path)
	if err != nil {
		return 0, err
	}
	kept, h := findHistory(path, lines, secrets)
	if h.Entries == 0 {
		return 0, nil
	}
	return h.Entries, replaceFile(path, joinLines(lines, trailingNL), joinLines(kept, trailingNL))
}

// HistoryEntry is one command in a history file, with the line it starts at.
type HistoryEntry struct {
	Line int
	Text string
}

// split puts the entries that has says yes to apart from the lines of the rest.
// Any line of a command counts for all of it.
func split(path string, lines []string, has func(line string) bool) (hits []HistoryEntry, kept []string) {
	id := entries(path, lines)
	for i := 0; i < len(lines); {
		end, hit := i, false
		for ; end < len(lines) && id[end] == id[i]; end++ {
			hit = hit || has(lines[end])
		}
		if hit {
			hits = append(hits, HistoryEntry{i + 1, strings.Join(lines[i:end], "\n")})
		} else {
			kept = append(kept, lines[i:end]...)
		}
		i = end
	}
	return hits, kept
}

// FindEntries returns the commands in path with a line that has says yes to.
// They are as typed, so whoever shows them hides the keys first.
func FindEntries(path string, has func(line string) bool) ([]HistoryEntry, error) {
	lines, _, err := readLines(path)
	if err != nil {
		return nil, err
	}
	hits, _ := split(path, lines, has)
	return hits, nil
}

// DeleteEntries deletes those commands and returns how many went. No copy is kept.
func DeleteEntries(path string, has func(line string) bool) (int, error) {
	lines, trailingNL, err := readLines(path)
	if err != nil {
		return 0, err
	}
	hits, kept := split(path, lines, has)
	if len(hits) == 0 {
		return 0, nil
	}
	return len(hits), replaceFile(path, joinLines(lines, trailingNL), joinLines(kept, trailingNL))
}
