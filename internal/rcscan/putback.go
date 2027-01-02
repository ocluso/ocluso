package rcscan

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

// markRe matches the line that RemoveLines leaves where an assignment was.
var markRe = regexp.MustCompile(`^(\s*)(?::|true) # ([A-Za-z_][A-Za-z0-9_]*) is now in ocluso(\r?)$`)

// bareRe has only characters that no shell treats as special in a word.
var bareRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_./+=@%,-]*$`)

// Marked lists the assignments that RemoveLines took out of a startup file.
func Marked(path string) ([]Removal, error) {
	lines, _, err := readLines(path)
	if err != nil {
		return nil, err
	}
	var out []Removal
	for i, l := range lines {
		if m := markRe.FindStringSubmatch(l); m != nil {
			out = append(out, Removal{Line: i + 1, Name: m[2]})
		}
	}
	return out, nil
}

// PutBack writes assignments back where RemoveLines took them out, all or
// nothing. Each line must still be the mark for that variable.
func PutBack(path string, back []Removal) error {
	real, err := filepath.EvalSymlinks(path) // dotfiles: edit the target, keep the link
	if err != nil {
		return err
	}
	lines, trailingNL, err := readLines(real)
	if err != nil {
		return err
	}
	fish := strings.HasSuffix(path, ".fish")
	out := append([]string{}, lines...)
	for _, r := range back {
		if r.Line < 1 || r.Line > len(lines) {
			return fmt.Errorf("%s has changed since it was read", path)
		}
		m := markRe.FindStringSubmatch(lines[r.Line-1])
		if m == nil || m[2] != r.Name {
			return fmt.Errorf("%s:%d has changed since it was read", path, r.Line)
		}
		word, ok := shellWord(r.Value, fish)
		if !ok {
			return fmt.Errorf("%s:%d: the value of %s can't stand on one line", path, r.Line, r.Name)
		}
		set := "export " + r.Name + "=" + word
		if fish {
			set = "set -gx " + r.Name + " " + word
		}
		out[r.Line-1] = m[1] + set + m[3]
	}
	return replaceFile(real, joinLines(lines, trailingNL), joinLines(out, trailingNL))
}

// shellWord writes v so that the shell reads exactly v.
func shellWord(v string, fish bool) (string, bool) {
	for _, r := range v {
		if r < 0x20 || r == 0x7f {
			return "", false
		}
	}
	switch {
	case bareRe.MatchString(v):
		return v, true
	case fish: // in fish's single quotes, \ and ' take a backslash
		return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(v) + "'", true
	}
	return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'", true
}
