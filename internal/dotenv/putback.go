package dotenv

import (
	"fmt"
	"sort"
	"strings"
)

// PutBack returns the file with references, by entry index, replaced by plain
// values: the opposite of Replace. Quotes that are there stay; a value that
// needs some and has none gets them. A value that programs could still read
// differently is an error, which names the line and never the value. Every
// other byte stays as it is.
func (f *File) PutBack(values map[int]string) (string, error) {
	var idx []int
	for i := range values {
		idx = append(idx, i)
	}
	sort.Sort(sort.Reverse(sort.IntSlice(idx))) // from the end, so that earlier places stay right
	src := f.Src
	for _, i := range idx {
		e, v := f.Entries[i], values[i]
		if e.Token == "" {
			return "", fmt.Errorf("line %d holds no reference", e.Line)
		}
		done := false
		for _, q := range []string{"", "'", `"`} {
			next := src[:e.start] + q + v + q + src[e.end:]
			if sameBut(src, next, i, v) {
				src, done = next, true
				break
			}
		}
		if !done {
			return "", fmt.Errorf("line %d: the key has characters that programs read differently in a file like this", e.Line)
		}
	}
	return src, nil
}

// sameBut reports whether after reads like before, except that entry i now has
// the plain value v.
func sameBut(before, after string, i int, v string) bool {
	was, now := Parse(before), Parse(after)
	if len(was) != len(now) || v == "" || strings.ContainsAny(v, "\r\n") {
		return false
	}
	for n := range was {
		want := was[n]
		if n == i {
			want.Token, want.Value = "", v
		}
		want.start, want.end = now[n].start, now[n].end
		if now[n] != want {
			return false
		}
	}
	return true
}
