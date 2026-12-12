package fileview

import (
	"strings"
	"unicode/utf8"
)

const (
	maxLine = 2000 // runes shown of one line
	maxFull = 4000 // lines up to which a file is shown as a whole
	around  = 30   // lines kept on either side of a change in a longer one
	maxDiff = 4_000_000
)

// Line is one line of a file, with its keys blanked out.
type Line struct {
	N    int    `json:"n"`
	Text string `json:"text"`
}

// Lines returns the lines from to to (1-based, both included; 0, 0 for all) of
// src. src must have been through Blank.
func Lines(blanked string, from, to int) []Line {
	out := []Line{}
	for i, l := range split(blanked) {
		if n := i + 1; (from == 0 || n >= from) && (to == 0 || n <= to) {
			out = append(out, Line{n, short(l)})
		}
	}
	return out
}

// Count returns how many lines src has.
func Count(src string) int { return len(split(src)) }

// DiffLine is one line of a change: Op is " ", "-" or "+". Old and New are its
// numbers before and after; 0 where it isn't there.
type DiffLine struct {
	Op   string `json:"op"`
	Old  int    `json:"old,omitempty"`
	New  int    `json:"new,omitempty"`
	Text string `json:"text"`
}

// Change is what happens to a file. In a long file the lines far from any
// change are left out, so the numbers can jump.
type Change struct {
	Lines   []DiffLine `json:"lines"`
	Added   int        `json:"added"`
	Removed int        `json:"removed"`
}

// Diff compares two versions of a file, by what they really say, and returns
// them blanked.
func Diff(kind Kind, before, after string, known []string) *Change {
	a, b := split(before), split(after)
	ma, mb := split(Blank(kind, before, known)), split(Blank(kind, after, known))
	c := &Change{Lines: []DiffLine{}}
	if len(ma) != len(a) || len(mb) != len(b) { // can't happen; showing the wrong lines would be worse
		return c
	}
	i, j := 0, 0
	for _, op := range edits(a, b) {
		switch op {
		case ' ':
			c.Lines = append(c.Lines, DiffLine{" ", i + 1, j + 1, short(mb[j])})
			i, j = i+1, j+1
		case '-':
			c.Lines = append(c.Lines, DiffLine{Op: "-", Old: i + 1, Text: short(ma[i])})
			i, c.Removed = i+1, c.Removed+1
		case '+':
			c.Lines = append(c.Lines, DiffLine{Op: "+", New: j + 1, Text: short(mb[j])})
			j, c.Added = j+1, c.Added+1
		}
	}
	if len(c.Lines) > maxFull {
		c.Lines = near(c.Lines, around)
	}
	return c
}

// Trim keeps only the lines near a change, for keeping a record.
func (c *Change) Trim() *Change {
	return &Change{Lines: near(c.Lines, around), Added: c.Added, Removed: c.Removed}
}

func near(ls []DiffLine, n int) []DiffLine {
	keep := make([]bool, len(ls))
	for i, l := range ls {
		if l.Op != " " {
			for k := max(0, i-n); k <= min(len(ls)-1, i+n); k++ {
				keep[k] = true
			}
		}
	}
	out := []DiffLine{}
	for i, l := range ls {
		if keep[i] {
			out = append(out, l)
		}
	}
	return out
}

func split(s string) []string {
	if s == "" {
		return nil
	}
	ls := strings.Split(strings.TrimSuffix(s, "\n"), "\n")
	for i := range ls {
		ls[i] = strings.TrimSuffix(ls[i], "\r")
	}
	return ls
}

// short cuts a very long line, and shows tabs and control characters harmlessly.
func short(l string) string {
	l = strings.Map(func(r rune) rune {
		switch {
		case r == '\t':
			return r
		case r < 0x20 || r >= 0x7f && r < 0xa0 || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 || r == 0x200b || r == 0x200e || r == 0x200f:
			return utf8.RuneError
		}
		return r
	}, l)
	if utf8.RuneCountInString(l) > maxLine {
		return string([]rune(l)[:maxLine]) + "…"
	}
	return l
}

// edits returns the operations that turn a into b.
func edits(a, b []string) []byte {
	pre := 0
	for pre < len(a) && pre < len(b) && a[pre] == b[pre] {
		pre++
	}
	suf := 0
	for suf < len(a)-pre && suf < len(b)-pre && a[len(a)-1-suf] == b[len(b)-1-suf] {
		suf++
	}
	out := []byte(strings.Repeat(" ", pre))
	x, y := a[pre:len(a)-suf], b[pre:len(b)-suf]
	n, m := len(x), len(y)
	if n*m > maxDiff {
		out = append(out, strings.Repeat("-", n)+strings.Repeat("+", m)...)
		return append(out, strings.Repeat(" ", suf)...)
	}
	dp := make([][]int32, n+1)
	for i := range dp {
		dp[i] = make([]int32, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if x[i] == y[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else {
				dp[i][j] = max(dp[i+1][j], dp[i][j+1])
			}
		}
	}
	i, j := 0, 0
	for i < n || j < m {
		switch {
		case i < n && j < m && x[i] == y[j]:
			out = append(out, ' ')
			i, j = i+1, j+1
		case j == m || i < n && dp[i+1][j] >= dp[i][j+1]:
			out = append(out, '-')
			i++
		default:
			out = append(out, '+')
			j++
		}
	}
	return append(out, strings.Repeat(" ", suf)...)
}
