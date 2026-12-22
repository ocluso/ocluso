package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/commitcheck"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/keyformat"
	"github.com/DeeAjayi/ocluso/internal/policy"
	"github.com/DeeAjayi/ocluso/internal/rules"
)

// Key formats of a company's or the user's own (internal/keyformat): in the
// policy file's key_formats, and in rules.toml as [[format]]. They only add to
// what ocluso looks for, so rules.toml's count without `ocluso rules apply`.
// The applied copy's count too, where the file dropped or changed one since:
// a change to the file counts only where it is stricter. The company's can't
// be taken away or replaced by the user's.

// loadFormats reads the extra formats, once per process (keyformat.Extra).
func loadFormats() []keyformat.Format {
	list, _ := readFormats()
	return list
}

// readFormats returns the formats and what kept a file's formats out.
func readFormats() (list []keyformat.Format, problems []string) {
	pol, st := policy.Current()
	switch {
	case st.Err != nil:
		problems = append(problems, fmt.Sprintf("your company's policy file %s can't be read: %v", st.Path, st.Err))
	case st.Ignored != "":
		problems = append(problems, fmt.Sprintf("%s is ignored: %s", st.Path, st.Ignored))
	}
	for _, f := range pol.KeyFormats {
		f.Source, f.From = keyformat.Company, st.Path
		list = append(list, f)
	}
	home := config.Home()
	cur, err := rules.Load(rulesPath(), home)
	if err != nil {
		problems = append(problems, fmt.Sprintf("%s can't be read, so its formats aren't used: %v", tilde(rulesPath()), err))
	} else if cur != nil {
		list = append(list, cur.Formats...)
	}
	var pinned []byte
	if lock, _, _, err := policy.ReadRulesLock(os.Getuid()); err == nil && lock != nil {
		pinned = lock.Pub
	}
	if rec, err := readRecord(); err == nil && rec != nil && rec.valid(pinned) {
		if s, err := rules.Parse(rec.Content, rules.FileName+" as applied", home); err == nil {
			for _, f := range s.Formats {
				if !hasFormat(list, f) {
					f.Note = rules.FileName + " changed or dropped it since you applied it; it counts until ocluso rules apply"
					list = append(list, f)
				}
			}
		}
	}
	return list, problems
}

// hasFormat reports whether list has f, wherever it is written.
func hasFormat(list []keyformat.Format, f keyformat.Format) bool {
	f.From, f.Line = "", 0
	for _, x := range list {
		if x.Source != keyformat.Yours {
			continue
		}
		x.From, x.Line = "", 0
		if reflect.DeepEqual(x, f) {
			return true
		}
	}
	return false
}

type formatView struct {
	ID          string   `json:"id"`
	Label       string   `json:"label"`
	Source      string   `json:"source"` // company or yours
	File        string   `json:"file"`
	Line        int      `json:"line,omitempty"`
	Regex       string   `json:"regex"`
	Prefix      string   `json:"prefix,omitempty"` // the fixed text every key holds
	AnyCase     bool     `json:"any_case,omitempty"`
	Keywords    []string `json:"keywords,omitempty"`
	Entropy     float64  `json:"entropy,omitempty"`
	SecretGroup int      `json:"secret_group,omitempty"`
	Used        bool     `json:"used"`
	Problem     string   `json:"problem,omitempty"`
	Note        string   `json:"note,omitempty"`
}

type formatList struct {
	BuiltIn  int          `json:"built_in"`
	Formats  []formatView `json:"formats"`
	Problems []string     `json:"problems"`
}

var formatSpecs = []spec{{"json", "", kBool}, {"all", "", kBool}}

func (a *App) cmdFormats(in []string) error {
	p, err := parse(in, formatSpecs, false)
	if err != nil {
		return err
	}
	if len(p.pos) > 0 && p.pos[0] == "test" {
		if len(p.pos) == 1 {
			return usagef("usage: ocluso formats test FILE... [--all]")
		}
		return a.formatsTest(p.pos[1:], p.has("all"), p.has("json"))
	}
	if len(p.pos) > 0 {
		return usagef("usage: ocluso formats [--json]  |  ocluso formats test FILE... [--all]")
	}
	if p.has("all") {
		return usagef("--all goes with test: ocluso formats test FILE --all")
	}
	_, problems := readFormats()
	l := formatList{BuiltIn: len(commitcheck.Kinds()), Formats: []formatView{}, Problems: append([]string{}, problems...)}
	for _, f := range keyformat.All() {
		lead, fold := f.Lead()
		v := formatView{ID: f.ID, Label: f.Label(), Source: f.Source, File: f.From, Line: f.Line, Regex: f.Regex, Prefix: lead, AnyCase: fold,
			Keywords: f.Keywords, Entropy: f.Entropy, SecretGroup: f.SecretGroup, Used: f.Usable(), Problem: f.Problem, Note: f.Note}
		if f.Source == keyformat.Yours {
			v.File = filepath.Join(config.Dir(), strings.TrimSuffix(f.From, " as applied"))
			if v.Note != "" {
				v.Line = 0 // a line of the applied copy, not of the file
			}
		}
		l.Formats = append(l.Formats, v)
	}
	if p.has("json") {
		return json.NewEncoder(a.Stdout).Encode(l)
	}
	used := 0
	for _, v := range l.Formats {
		if v.Used {
			used++
		}
	}
	switch {
	case len(l.Formats) == 0:
		a.printf("ocluso knows %d key formats. There are no others here.\n", l.BuiltIn)
		a.printf("Add your own as [[format]] in %s, or your company in its policy file: see ocluso help formats.\n", tilde(rulesPath()))
	default:
		a.printf("ocluso knows %d key formats, and looks for %d more:\n", l.BuiltIn, used)
	}
	for _, v := range l.Formats {
		where := "your company's"
		if v.Source == keyformat.Yours {
			where = "yours, " + tilde(v.File)
			if v.Line > 0 {
				where += fmt.Sprintf(" line %d", v.Line)
			}
			if v.Note != "" {
				where += " as applied"
			}
		}
		label := "  " + printable(v.Label)
		if v.Label == v.ID {
			label = ""
		}
		a.printf("  %s%s  (%s)\n", printable(v.ID), label, where)
		if v.Problem != "" {
			a.printf("      not used: %s\n", printable(v.Problem))
		}
		if v.Note != "" {
			a.printf("      %s\n", printable(v.Note))
		}
	}
	for _, s := range l.Problems {
		a.printf("Note: %s.\n", printable(s))
	}
	if used > 0 {
		a.printf("Try them on a file: ocluso formats test FILE\n")
	}
	return nil
}

// formatHit is a key found by `ocluso formats test`. The key itself is never
// in it: only the fixed text every key of its format starts with.
type formatHit struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	Format string `json:"format"` // its id, or the name of a format ocluso knows
	Shown  string `json:"shown"`
	Length int    `json:"length"`
}

const maxTestFile = 10 << 20

// formatsTest runs the extra formats, and with all the ones ocluso knows too,
// over files, and says where each finds a key.
func (a *App) formatsTest(paths []string, all, asJSON bool) error {
	extra := keyformat.Extra()
	if len(extra) == 0 && !all {
		msg := "there are no extra formats to try. Add one as [[format]] in " + tilde(rulesPath()) + ", or try the formats ocluso knows with --all"
		if len(keyformat.All()) > 0 {
			msg = "none of the extra formats can be used; ocluso formats says why"
		}
		return errors.New(msg)
	}
	var find *commitcheck.Finder
	if all {
		find = commitcheck.NewFinder(nil)
	}
	mask := commitcheck.NewFinder(nil).Mask
	hits := []formatHit{}
	var skipped []string
	look := func(path string) {
		b, err := os.ReadFile(path)
		switch {
		case err != nil:
			skipped = append(skipped, mask(tilde(path))+": can't be read")
			return
		case len(b) > maxTestFile:
			skipped = append(skipped, mask(tilde(path))+": larger than 10 MB")
			return
		case bytes.IndexByte(b[:min(len(b), 8000)], 0) >= 0:
			return // not text
		}
		sc := bufio.NewScanner(bytes.NewReader(b))
		sc.Buffer(make([]byte, 0, 64<<10), maxTestFile)
		for n := 1; sc.Scan(); n++ {
			line := sc.Bytes()
			var found []keyformat.Span
			if all {
				for _, f := range find.Spans(line) {
					found = append(found, keyformat.Span{Start: f.Start, End: f.End, Format: byLabel(extra, f.Kind)})
				}
			} else {
				found = keyformat.Spans(line)
			}
			sort.Slice(found, func(i, j int) bool { return found[i].Start < found[j].Start })
			for _, s := range found {
				hits = append(hits, hitOf(mask(tilde(path)), n, line, s))
			}
		}
	}
	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil {
			skipped = append(skipped, mask(tilde(p))+": not found")
			continue
		}
		if !fi.IsDir() {
			look(p)
			continue
		}
		filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
			switch {
			case err != nil:
				return nil
			case d.IsDir() && (d.Name() == ".git" || d.Name() == "node_modules"):
				return filepath.SkipDir
			case d.Type().IsRegular():
				look(path)
			}
			return nil
		})
	}
	if asJSON {
		if err := json.NewEncoder(a.Stdout).Encode(map[string]any{"found": hits, "skipped": append([]string{}, skipped...)}); err != nil {
			return err
		}
	} else {
		for _, h := range hits {
			a.printf("%s:%d  %s  %s (%d characters)\n", printable(h.File), h.Line, printable(h.Format), printable(h.Shown), h.Length)
		}
		for _, s := range skipped {
			a.eprintf("ocluso: skipped %s\n", printable(s))
		}
	}
	if len(hits) == 0 {
		return exitError{exitErr, map[bool]string{true: "", false: "No key found."}[asJSON]}
	}
	return nil
}

// byLabel is the extra format with this label. One ocluso knows has only its
// name.
func byLabel(extra []*keyformat.Format, label string) *keyformat.Format {
	for _, f := range extra {
		if f.Label() == label {
			return f
		}
	}
	return &keyformat.Format{ID: label}
}

// hitOf shows a key as the fixed text its format starts with, and no more.
func hitOf(file string, n int, line []byte, s keyformat.Span) formatHit {
	key := string(line[s.Start:s.End])
	h := formatHit{File: file, Line: n, Format: s.Format.ID, Shown: "[REDACTED]", Length: len([]rune(key))}
	lead, fold := s.Format.Lead()
	if lead != "" && len(lead) < len(key) && (key[:len(lead)] == lead || fold && strings.EqualFold(key[:len(lead)], lead)) {
		h.Shown = key[:len(lead)] + h.Shown
	}
	return h
}
