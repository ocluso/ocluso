// Package detectcompare compares ocluso's key detector with Gitleaks on a
// corpus of realistic, made-up files: .env files, scripts, CI settings,
// Kubernetes and Terraform files, a notebook and app settings. Every key in
// them is made up at test time from a fixed seed, so the repository holds no
// key and GitHub's push protection has nothing to refuse. The templates in
// corpus/ say where each key goes and what it is, which makes the expected
// answer known for every line.
//
// The results say which kinds of key each tool finds in these files. They are
// not a measure of how either tool does on real repositories.
package detectcompare

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

//go:embed all:corpus
var templates embed.FS

// Seed makes the same corpus on every run, so the baseline can name keys.
const Seed = 20261222

// Plant is one made-up value in the corpus, with where it ended up.
type Plant struct {
	ID    string `json:"id"`   // file#kind or file#kind:name: stable when lines move
	File  string `json:"file"` // relative to the corpus folder, with /
	Line  int    `json:"line"`
	End   int    `json:"end"` // the last line, for a value of several lines
	Kind  string `json:"kind"`
	What  string `json:"what"`
	Decoy bool   `json:"decoy"` // not a key: a tool that finds it raises a false alarm
}

// Corpus is a generated corpus on disk.
type Corpus struct {
	Root   string   // the folder the files are in; nothing else is there
	Files  []string // relative, with /
	Plants []Plant
}

// Keys are the planted keys, without the decoys.
func (c *Corpus) Keys() []Plant {
	var out []Plant
	for _, p := range c.Plants {
		if !p.Decoy {
			out = append(out, p)
		}
	}
	return out
}

// A placeholder in a template:
//
//	@@kind@@                  a made-up value of that kind
//	@@kind:name@@             the same, named, when a file has two of a kind
//	@@kind:name=What it is@@  with its own description in the table
//	@@text:name=What|value@@  a decoy written out in the template
var placeholderRe = regexp.MustCompile(`@@([a-z0-9-]+)(?::([A-Za-z0-9_.-]+))?(?:=([^|@]+))?(?:\|(.*?))?@@`)

// Generate writes the corpus into dir/corpus and a manifest of what is planted
// where into dir/manifest.json. It never writes a value into the manifest.
func Generate(dir string) (*Corpus, error) {
	c := &Corpus{Root: filepath.Join(dir, "corpus")}
	r := rand.New(rand.NewChaCha8(seed()))
	err := fs.WalkDir(templates, "corpus", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel := strings.TrimPrefix(path, "corpus/")
		src, err := templates.ReadFile(path)
		if err != nil {
			return err
		}
		out, plants, err := render(rel, string(src), r)
		if err != nil {
			return err
		}
		dst := filepath.Join(c.Root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(dst, []byte(out), 0o600); err != nil {
			return err
		}
		c.Files = append(c.Files, rel)
		c.Plants = append(c.Plants, plants...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	b, err := json.MarshalIndent(map[string]any{"seed": Seed, "plants": c.Plants}, "", "  ")
	if err != nil {
		return nil, err
	}
	return c, os.WriteFile(filepath.Join(dir, "manifest.json"), append(b, '\n'), 0o600)
}

func seed() (s [32]byte) {
	copy(s[:], fmt.Sprintf("ocluso detectcompare %d", Seed))
	return s
}

// render fills one template. A value of several lines keeps the indent of
// the line it starts on. One line holds one key at most, and never a key and
// a decoy: what a tool reports for a line is then about one thing.
func render(file, src string, r *rand.Rand) (string, []Plant, error) {
	var out strings.Builder
	var plants []Plant
	names := map[string]bool{}
	line := 1
	for _, l := range strings.SplitAfter(src, "\n") {
		indent := l[:len(l)-len(strings.TrimLeft(l, " \t"))]
		at := 0
		keys, decoys := 0, 0
		start := line
		for _, m := range placeholderRe.FindAllStringSubmatchIndex(l, -1) {
			get := func(i int) string {
				if m[2*i] < 0 {
					return ""
				}
				return l[m[2*i]:m[2*i+1]]
			}
			k, ok := kinds[get(1)]
			if !ok {
				return "", nil, fmt.Errorf("%s:%d: no kind %q", file, start, get(1))
			}
			name := get(1)
			if get(2) != "" {
				name += ":" + get(2)
			}
			if names[name] {
				return "", nil, fmt.Errorf("%s:%d: a second @@%s@@: give it a name, as in @@%s:NAME@@", file, start, name, get(1))
			}
			names[name] = true
			what := firstOf(get(3), k.what)
			v := get(4)
			if get(1) == "text" {
				if v == "" || what == "" {
					return "", nil, fmt.Errorf("%s:%d: @@text@@ needs =What it is|value", file, start)
				}
			} else {
				if v != "" {
					return "", nil, fmt.Errorf("%s:%d: only @@text@@ takes a value", file, start)
				}
				var err error
				if v, err = k.value(r); err != nil {
					return "", nil, err
				}
			}
			if k.decoy {
				decoys++
			} else {
				keys++
			}
			if keys > 1 || keys > 0 && decoys > 0 {
				return "", nil, fmt.Errorf("%s:%d: one key on a line, and no decoy beside it", file, start)
			}
			v = strings.ReplaceAll(v, "\n", "\n"+indent)
			out.WriteString(l[at:m[0]])
			p := Plant{ID: file + "#" + name, File: file, Line: line, Kind: get(1), What: what, Decoy: k.decoy}
			line += strings.Count(v, "\n")
			p.End = line
			plants = append(plants, p)
			out.WriteString(v)
			at = m[1]
		}
		out.WriteString(l[at:])
		if strings.HasSuffix(l, "\n") {
			line++
		}
	}
	if strings.Contains(out.String(), "@@") {
		return "", nil, fmt.Errorf("%s: a placeholder is left that was not understood", file)
	}
	return out.String(), plants, nil
}

func firstOf(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// Finding is one thing a tool reported: where, and what it called it.
type Finding struct {
	File      string // relative to the corpus folder, with /
	Line, End int    // End is Line for one line
	Label     string // what the tool says it is
}

func sortFindings(fs []Finding) {
	sort.Slice(fs, func(i, j int) bool {
		if fs[i].File != fs[j].File {
			return fs[i].File < fs[j].File
		}
		return fs[i].Line < fs[j].Line
	})
}
