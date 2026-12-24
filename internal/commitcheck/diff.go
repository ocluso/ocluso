package commitcheck

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"strconv"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/decoy"
)

// Hit is a key in a line that would be committed.
type Hit struct {
	File  string `json:"file"`
	Line  int    `json:"line"`            // 0 in a binary file
	Token string `json:"token,omitempty"` // the stored token with this value
	Kind  string `json:"kind,omitempty"`  // what the key looks like, if it is not a stored one
	Old   bool   `json:"old,omitempty"`   // a value Token used to have
	// Possible says why it is only a possible key, which warns and lets the
	// commit through; "" for a sure one, which stops it.
	Possible string `json:"possible,omitempty"`
	// Fix says how to take the key out and keep it, and FixCommand is the
	// command that starts it, if there is one. Neither holds a value.
	Fix        string `json:"fix,omitempty"`
	FixCommand string `json:"fix_command,omitempty"`
	// Decoy: one of ocluso's decoys. Not in the JSON, which agents read: to
	// them it is a key like any other.
	Decoy     bool   `json:"-"`
	Placement string `json:"-"` // with Decoy: which one
	Name      string `json:"-"` // with Decoy: its variable
}

// Scan is the outcome of reading one diff.
type Scan struct {
	Hits    []Hit
	Allowed int // lines with a key that are marked ocluso:allow
}

// Split parts the hits into sure keys, which stop a commit, and possible ones,
// which only warn.
func (s Scan) Split() (sure, possible []Hit) {
	for _, h := range s.Hits {
		if h.Possible != "" && !h.Decoy {
			possible = append(possible, h)
		} else {
			sure = append(sure, h)
		}
	}
	return sure, possible
}

// AllowMark on a line says that what looks like a key there is meant to be committed.
const AllowMark = "ocluso:allow"

// chunk is how much of a very long line is looked at in one go.
const chunk = 1 << 20

// ReadDiff looks at the added lines of a patch made with diffArgs. old names
// the token that used to have a value ("" if none).
func (f *Finder) ReadDiff(r io.Reader, old func(value string) string) (Scan, error) {
	s := &scanner{f: f, old: old, r: bufio.NewReaderSize(r, chunk), seen: map[Hit]bool{}}
	err := s.run()
	s.endFile()
	return s.out, err
}

type scanner struct {
	f    *Finder
	old  func(string) string
	r    *bufio.Reader
	out  Scan
	seen map[Hit]bool

	// the file being read
	file    string
	binary  bool
	wide    bool // UTF-16
	hits    []Hit
	allowed map[int]bool
	pem     int  // the line of a private key header, if it was the last one read
	cmds    bool // the file holds commands: see commandFile
	pgp     int  // the line of a PGP private key header, if only armor lines came after it
	pgpLast int  // the last of those lines
	yaml    bool // the file is YAML
	secret  k8sSecret
}

var errDiff = errors.New("git printed a diff ocluso does not understand")

func (s *scanner) run() error {
	for {
		line, err := s.header()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		switch {
		case strings.HasPrefix(line, "diff --git "):
			s.endFile()
		case strings.HasPrefix(line, "+++ "):
			if s.file, err = fileName(line[4:]); err != nil {
				return err
			}
			s.cmds = commandFile(s.file)
			s.yaml = yamlFile(s.file)
		case strings.HasPrefix(line, "@@ "):
			del, start, add, ok := hunk(line)
			if !ok || s.file == "" {
				return errDiff
			}
			if err := s.hunk(del, start, add); err != nil {
				return err
			}
		}
	}
}

// header reads a line outside a hunk.
func (s *scanner) header() (string, error) {
	b, err := s.r.ReadSlice('\n')
	line := string(b)
	for err == bufio.ErrBufferFull {
		_, err = s.r.ReadSlice('\n')
	}
	if err == io.EOF && line != "" {
		err = nil
	}
	return strings.TrimSuffix(line, "\n"), err
}

// hunk reads exactly the lines the hunk header announced, so a committed line
// that looks like a diff header cannot confuse the reader.
func (s *scanner) hunk(del, line, add int) error {
	s.pem, s.pgp, s.secret = 0, 0, k8sSecret{}
	for del > 0 || add > 0 {
		c, err := s.r.ReadByte()
		if err != nil {
			return errDiff
		}
		switch c {
		case '+':
			if err := s.added(line); err != nil {
				return err
			}
			add--
			line++
			continue
		case '-':
			del--
		case ' ':
			del, add, line = del-1, add-1, line+1
		case '\n': // an empty context line, with diff.suppressBlankEmpty
			del, add, line = del-1, add-1, line+1
			continue
		case '\\': // "\ No newline at end of file"
		default:
			return errDiff
		}
		if _, err := s.header(); err != nil && err != io.EOF {
			return err
		}
	}
	return nil
}

// added looks at one added line, in pieces if it is enormous. The pieces
// overlap, so a key across two of them is found.
func (s *scanner) added(n int) error {
	var keep []byte
	for first := true; ; first = false {
		b, err := s.r.ReadSlice('\n')
		long := err == bufio.ErrBufferFull
		if err != nil && !long && err != io.EOF {
			return err
		}
		whole := first && !long
		if !whole {
			b = append(keep, b...)
			keep = append([]byte{}, b[max(0, len(b)-s.f.longest-256):]...)
		}
		s.look(b, n, whole)
		if !long {
			return nil
		}
	}
}

func (s *scanner) look(b []byte, n int, whole bool) {
	if n == 1 && (bytes.HasPrefix(b, []byte("\xff\xfe")) || bytes.HasPrefix(b, []byte("\xfe\xff"))) {
		s.wide = true
	}
	var found []span
	if bytes.IndexByte(b, 0) < 0 {
		found = s.f.find(b)
	} else {
		if !s.wide && !wide(b) { // a picture or a program
			s.binary = true
			found = s.f.find(b)
		}
		b = bytes.ReplaceAll(b, []byte{0}, nil)
		found = append(found, s.f.find(b)...)
	}
	if whole && n == 1 && shebangRe.Match(b) {
		s.cmds = true
	}
	// A test's password is committed on purpose.
	if whole && s.cmds && !s.binary && len(b) <= commandLine && !testPath.MatchString(s.file) {
		var known []Found
		for _, x := range found {
			known = append(known, Found{Start: x.start, End: x.end})
		}
		// A CI setting's own name says more than a header's.
		var more []Found
		if s.yaml {
			more = yamlPasswords(string(b), known)
		}
		more = append(more, passwords(string(b), append(known, more...))...)
		for _, x := range more {
			found = append(found, span{start: x.Start, end: x.End, kind: commandKind(x.Kind), possible: x.Possible})
		}
	}
	if whole && s.yaml && !s.binary && len(b) <= commandLine && !testPath.MatchString(s.file) {
		if x, ok := s.secret.line(b); ok && !overlaps(found, x) {
			found = append(found, x)
		}
	}
	var hits []Hit
	for _, x := range found {
		h := Hit{File: s.file, Line: n, Token: x.token, Kind: x.kind, Possible: x.possible}
		if x.kind != "" && !s.binary && s.old != nil {
			if t := s.old(string(b[x.start:x.end])); t != "" {
				h.Token, h.Old = t, true
			}
		}
		hits = append(hits, h)
	}
	if whole && !s.binary {
		if s.pem > 0 && s.pem == n-1 && pemBody.Match(b) && !placeholder(string(pemBody.FindSubmatch(b)[1]), true) {
			hits = append(hits, Hit{File: s.file, Line: s.pem, Kind: "private key"})
		}
		if pemHeader.Match(b) && !testPath.MatchString(s.file) {
			s.pem = n
		}
		if s.pgp > 0 && s.pgpLast == n-1 {
			switch {
			case pemBody.Match(b) && !placeholder(string(pemBody.FindSubmatch(b)[1]), true):
				hits = append(hits, Hit{File: s.file, Line: s.pgp, Kind: pgpKey})
				s.pgp = 0
			case pgpArmor.Match(b):
				s.pgpLast = n
			default:
				s.pgp = 0
			}
		}
		if pgpHeader.Match(b) && !testPath.MatchString(s.file) {
			s.pgp, s.pgpLast = n, n
		}
	}
	// A decoy is stopped even on a line marked to let keys through.
	var decoys []Hit
	for _, d := range s.f.decoys.Find(b) {
		decoys = append(decoys, Hit{File: s.file, Line: n, Kind: decoy.Label(d.Kind), Decoy: true, Placement: d.Placement, Name: d.Name})
	}
	if len(hits) > 0 && bytes.Contains(b, []byte(AllowMark)) {
		if s.allowed == nil {
			s.allowed = map[int]bool{}
		}
		s.allowed[n] = true
		hits = nil
	}
	s.hits = append(append(s.hits, hits...), decoys...)
}

// wide reports whether b is a line of UTF-16 text, which Windows tools write:
// every other byte is 0.
func wide(b []byte) bool {
	at := [2]int{}
	for i, c := range b {
		if c == 0 {
			at[i%2]++
		}
	}
	zeros := max(at[0], at[1])
	return min(at[0], at[1]) == 0 && zeros >= len(b)/2-1
}

// endFile records the hits of the file just read. In a binary file only
// stored values are certain enough, and line numbers mean nothing.
func (s *scanner) endFile() {
	for _, h := range s.hits {
		if s.binary {
			if h.Token == "" && !h.Decoy || h.Old {
				continue
			}
			h.Line = 0
		}
		if !s.seen[h] {
			s.seen[h] = true
			s.out.Hits = append(s.out.Hits, h)
		}
	}
	s.out.Allowed += len(s.allowed)
	s.file, s.binary, s.wide, s.hits, s.allowed, s.pgp, s.cmds, s.yaml, s.secret = "", false, false, nil, nil, 0, false, false, k8sSecret{}
}

// hunk parses "@@ -1,2 +3,4 @@".
func hunk(line string) (del, start, add int, ok bool) {
	p := strings.SplitN(line, " ", 5)
	if len(p) < 4 || p[3] != "@@" || !strings.HasPrefix(p[1], "-") || !strings.HasPrefix(p[2], "+") {
		return 0, 0, 0, false
	}
	_, del, ok1 := numbers(p[1][1:])
	start, add, ok2 := numbers(p[2][1:])
	return del, start, add, ok1 && ok2
}

func numbers(s string) (start, count int, ok bool) {
	a, b, two := strings.Cut(s, ",")
	start, err := strconv.Atoi(a)
	count = 1
	if err == nil && two {
		count, err = strconv.Atoi(b)
	}
	return start, count, err == nil && count >= 0
}

// fileName reads the name after "+++ ". Git writes a name with unusual
// characters like a C string, and puts a tab after one with spaces.
func fileName(s string) (string, error) {
	if !strings.HasPrefix(s, `"`) {
		return strings.TrimPrefix(strings.TrimSuffix(s, "\t"), "b/"), nil
	}
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		switch {
		case s[i] == '"':
			return strings.TrimPrefix(b.String(), "b/"), nil
		case s[i] != '\\':
			b.WriteByte(s[i])
		case i+3 < len(s) && s[i+1] >= '0' && s[i+1] <= '3':
			n, err := strconv.ParseUint(s[i+1:i+4], 8, 8)
			if err != nil {
				return "", errDiff
			}
			b.WriteByte(byte(n))
			i += 3
		default:
			i++
			k := -1
			if i < len(s) {
				k = strings.IndexByte(`abtnvfr"\`, s[i])
			}
			if k < 0 {
				return "", errDiff
			}
			b.WriteByte("\a\b\t\n\v\f\r\"\\"[k])
		}
	}
	return "", errDiff
}
