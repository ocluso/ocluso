package detectcompare

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"sort"
	"strings"
)

// BaselineFile lists every planted key that ocluso finds, by ID and kind,
// without values. Relative to this package's folder.
const BaselineFile = "baseline.txt"

const baselineHead = `# Planted keys in internal/detectcompare/corpus that ocluso finds: file#kind or
# file#kind:name, then what the key is.
# TestDetectorCompare (internal/cli) fails when ocluso no longer finds one of them.
# Finding more is fine. To write this file again: make detector-baseline
`

// ReadBaseline returns ID -> kind.
func ReadBaseline(path string) (map[string]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for n := 1; sc.Scan(); n++ {
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		id, what, ok := strings.Cut(l, "\t")
		if !ok {
			return nil, fmt.Errorf("%s:%d: expected ID, a tab and the kind", path, n)
		}
		out[id] = what
	}
	return out, sc.Err()
}

// WriteBaseline writes the keys ocluso found now.
func (r *Result) WriteBaseline(path string) error {
	var lines []string
	for _, p := range r.Corpus.Keys() {
		if r.Ocluso[p.ID] != nil {
			lines = append(lines, p.ID+"\t"+p.What)
		}
	}
	sort.Strings(lines)
	return os.WriteFile(path, []byte(baselineHead+strings.Join(lines, "\n")+"\n"), 0o644)
}

// Check compares ocluso's finds with the baseline. lost are keys in it that
// ocluso no longer finds, each said in full; gained are keys found now that
// it doesn't list.
func (r *Result) Check(baseline map[string]string) (lost, gained []string) {
	planted := map[string]Plant{}
	for _, p := range r.Corpus.Keys() {
		planted[p.ID] = p
		if r.Ocluso[p.ID] != nil && baseline[p.ID] == "" {
			gained = append(gained, fmt.Sprintf("%s:%d %s", p.File, p.Line, p.What))
		}
	}
	for id, what := range baseline {
		p, ok := planted[id]
		switch {
		case !ok:
			lost = append(lost, fmt.Sprintf("%s (%s) is no longer in the corpus", id, what))
		case r.Ocluso[id] == nil:
			lost = append(lost, fmt.Sprintf("%s:%d %s (%s) is no longer found", p.File, p.Line, p.What, id))
		}
	}
	sort.Strings(lost)
	sort.Strings(gained)
	return lost, gained
}
