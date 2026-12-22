package detectcompare

import (
	"fmt"
	"sort"
	"strings"
)

// Result is what each tool reported for each planted value.
type Result struct {
	Corpus *Corpus
	// By plant ID, what the tool called it. No entry: not found.
	Ocluso, Gitleaks map[string][]string
	GitleaksRan      bool
	GitleaksVersion  string
	// Findings on lines with nothing planted. Every such line is not a key.
	OclusoElsewhere, GitleaksElsewhere []Finding
}

// Compare matches each tool's findings to what was planted, by file and line.
// gitleaks is nil if Gitleaks was not run.
func Compare(c *Corpus, ocluso, gitleaks []Finding, gitleaksVersion string) *Result {
	r := &Result{Corpus: c, GitleaksRan: gitleaks != nil, GitleaksVersion: gitleaksVersion}
	r.Ocluso, r.OclusoElsewhere = match(c, ocluso)
	r.Gitleaks, r.GitleaksElsewhere = match(c, gitleaks)
	return r
}

func match(c *Corpus, found []Finding) (map[string][]string, []Finding) {
	by := map[string][]string{}
	var elsewhere []Finding
	for _, f := range found {
		hit := false
		for _, p := range c.Plants {
			if p.File == f.File && f.Line <= p.End && p.Line <= max(f.End, f.Line) {
				hit = true
				if !contains(by[p.ID], f.Label) {
					by[p.ID] = append(by[p.ID], f.Label)
				}
			}
		}
		if !hit {
			elsewhere = append(elsewhere, f)
		}
	}
	sortFindings(elsewhere)
	return by, elsewhere
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// Markdown is the table for people: which planted key each tool found, and
// what each flagged that is not a key. Counts are per kind on purpose: the
// mix of kinds is made up, so a total would mean nothing.
func (r *Result) Markdown() string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	w("# Detector comparison: ocluso and Gitleaks\n\n")
	w("Made-up files with made-up keys of real formats, generated from seed %d (`internal/detectcompare`). ", Seed)
	w("Each key is planted on a known line, so a tool either reports that line or misses it. ")
	w("This says which kinds of key each tool finds in these files. It is not a measure of how either does on real repositories, ")
	w("and the mix of kinds is chosen, so there is no total.\n\n")
	w("- **ocluso**: commit-check's finder on every file (as if all were committed), and the .env classifier on the .env files that `ocluso report` reads.\n")
	if r.GitleaksRan {
		w("- **Gitleaks** %s: `gitleaks dir` with its default rules.\n\n", r.GitleaksVersion)
	} else {
		w("- **Gitleaks**: not run. Give its path in GITLEAKS to compare.\n\n")
	}

	keys := r.Corpus.Keys()
	w("## By kind\n\n| Kind | Planted | ocluso found | Gitleaks found |\n|---|---|---|---|\n")
	var order []string
	count := map[string][3]int{}
	for _, p := range keys {
		n, ok := count[p.What]
		if !ok {
			order = append(order, p.What)
		}
		n[0]++
		if r.Ocluso[p.ID] != nil {
			n[1]++
		}
		if r.Gitleaks[p.ID] != nil {
			n[2]++
		}
		count[p.What] = n
	}
	sort.Strings(order)
	for _, k := range order {
		n := count[k]
		w("| %s | %d | %d | %s |\n", k, n[0], n[1], r.gitleaksCount(n[2]))
	}

	w("\n## Planted keys\n\n| File:line | Kind | ocluso | Gitleaks |\n|---|---|---|---|\n")
	for _, p := range keys {
		w("| `%s:%d` | %s | %s | %s |\n", p.File, p.Line, p.What, found(r.Ocluso[p.ID], "no"), r.gitleaksCell(p, "no"))
	}

	w("\n## Decoys: not keys\n\nA tool that flags one of these raises a false alarm.\n\n| File:line | What it is | ocluso | Gitleaks |\n|---|---|---|---|\n")
	for _, p := range r.Corpus.Plants {
		if p.Decoy {
			w("| `%s:%d` | %s | %s | %s |\n", p.File, p.Line, p.What, flagged(r.Ocluso[p.ID]), r.gitleaksDecoy(p))
		}
	}

	if len(r.OclusoElsewhere)+len(r.GitleaksElsewhere) > 0 {
		w("\n## Other lines flagged\n\nNothing is planted on these lines, so none of them is a key.\n\n| File:line | Tool | Called it |\n|---|---|---|\n")
		for _, x := range []struct {
			tool string
			fs   []Finding
		}{{"ocluso", r.OclusoElsewhere}, {"Gitleaks", r.GitleaksElsewhere}} {
			for _, f := range x.fs {
				w("| `%s:%d` | %s | %s |\n", f.File, f.Line, x.tool, label(f.Label))
			}
		}
	}
	return b.String()
}

func (r *Result) gitleaksCount(n int) string {
	if !r.GitleaksRan {
		return "not run"
	}
	return fmt.Sprint(n)
}

func (r *Result) gitleaksCell(p Plant, none string) string {
	if !r.GitleaksRan {
		return "not run"
	}
	return found(r.Gitleaks[p.ID], none)
}

func (r *Result) gitleaksDecoy(p Plant) string {
	if !r.GitleaksRan {
		return "not run"
	}
	return flagged(r.Gitleaks[p.ID])
}

func found(labels []string, none string) string {
	if len(labels) == 0 {
		return "**" + none + "**"
	}
	var l []string
	for _, x := range labels {
		l = append(l, label(x))
	}
	return "yes: " + strings.Join(l, ", ")
}

func flagged(labels []string) string {
	if len(labels) == 0 {
		return "no"
	}
	return "**false alarm**: " + strings.TrimPrefix(found(labels, ""), "yes: ")
}

// label keeps a tool's own words from breaking the table.
func label(s string) string {
	return "`" + strings.NewReplacer("|", "/", "`", "'", "\n", " ").Replace(s) + "`"
}
