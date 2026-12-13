// Package codekeys finds the environment variables a project's source code
// reads. It only looks at text: nothing is run, and no value is read.
package codekeys

import (
	"bytes"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// Use is the first place a variable is read.
type Use struct {
	Name string `json:"name"`
	File string `json:"file"` // relative to the folder
	Line int    `json:"line"`
}

var (
	codeRe = regexp.MustCompile(`(?i)\.(?:[cm]?[jt]sx?|vue|svelte|astro|py|rb|go|java|kts?|scala|groovy|rs|php|cs|exs?|swift|prisma|tf|tofu)$`)
	// Tests, examples and tools bring keys of their own that nobody needs to run the project.
	testRe = regexp.MustCompile(`(?i)(?:_test\.|\.test\.|\.spec\.|^test_|^conftest\.|\.d\.ts$|\.min\.js$|\.stories\.|^jest\.|^playwright\.|^cypress\.)`)
	skipRe = regexp.MustCompile(`(?i)^(?:\..*|node_modules|bower_components|vendor|third_party|venv|env|site-packages|target|dist|build|out|coverage|__pycache__|pods|tests?|testdata|__tests__|__mocks__|spec|e2e|fixtures?|examples?|samples?|demos?|docs?|generated)$`)

	// process.env.NAME, and env.NAME in a Worker
	dotRe = regexp.MustCompile(`\benv\??\.([A-Z][A-Z0-9_]{2,60})\b`)
	// os.getenv("NAME"), ENV['NAME'], env("NAME"), std::env::var("NAME"), ...
	callRe = regexp.MustCompile(`(?:\b(?:process\.env|Deno\.env\.get|Bun\.env|environ(?:\.get)?|[gG]etenv|LookupEnv|ENV(?:\.fetch)?|env::var(?:_os)?|option_env!|env!|env(?:\.(?:str|get))?|config|GetEnvironmentVariable|get_env|fetch_env!?|environment)|\$_ENV|\$_SERVER)\s*[(\[]\s*["']([A-Z][A-Z0-9_]{2,60})["']`)
	// const { NAME, OTHER: o } = process.env
	takeRe = regexp.MustCompile(`\{([^{}]{1,600})\}\s*(?:=\s*process\.env\b|from\s*["']\$env/)`)
	// Go: `env:"NAME,required"`
	tagRe = regexp.MustCompile("`[^`\n]*\\b(?:env|envconfig):\"([A-Z][A-Z0-9_]{2,60})[\",]")
	// Written, not read; or with a value to fall back on.
	setRe  = regexp.MustCompile(`^["'\])]*\s*(?:=[^=>]|(?:\|\||\?\?)\s*["'][^"'\s]+["'])`)
	elseRe = regexp.MustCompile(`^["']\s*,\s*["'][^"'\s]+["']`)
	dropRe = regexp.MustCompile(`\bdelete\s+[\w.]*$`)
	nameRe = regexp.MustCompile(`(?:^|[,\s])([A-Z][A-Z0-9_]{2,60})\b`)
	noteRe = regexp.MustCompile(`^\s*(?://|#|\*|/\*|--)`)
)

// Limits keep this short in any folder.
var (
	maxFiles = 4000
	maxSize  = int64(512 << 10)
	maxTime  = 800 * time.Millisecond
)

// Scan returns the variables that the code in dir reads and want accepts, in
// the order they are found. whole is false if there was more than it looked at.
func Scan(dir string, want func(name string) bool) (uses []Use, whole bool) {
	seen := map[string]bool{}
	end, left := time.Now().Add(maxTime), maxFiles
	whole = true
	_ = filepath.WalkDir(dir, func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			if e != nil && e.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if time.Now().After(end) {
			whole = false
			return filepath.SkipAll
		}
		if e.IsDir() {
			if path == dir {
				return nil
			}
			if skipRe.MatchString(e.Name()) {
				return filepath.SkipDir
			}
			if _, err := os.Lstat(filepath.Join(path, ".git")); err == nil { // another project
				return filepath.SkipDir
			}
			return nil
		}
		if !e.Type().IsRegular() || !codeRe.MatchString(e.Name()) || testRe.MatchString(e.Name()) {
			return nil
		}
		if left--; left < 0 {
			whole = false
			return filepath.SkipAll
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return nil
		}
		look := find
		if ext := strings.ToLower(filepath.Ext(path)); ext == ".tf" || ext == ".tofu" {
			look = findProviders
		}
		for _, u := range look(read(path)) {
			if !seen[u.Name] && want(u.Name) {
				seen[u.Name] = true
				u.File = rel
				uses = append(uses, u)
			}
		}
		return nil
	})
	return uses, whole
}

// read returns a regular file's text, without ever waiting for a pipe.
func read(path string) []byte {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || fi.Size() > maxSize {
		return nil
	}
	b, _ := io.ReadAll(io.LimitReader(f, maxSize))
	return b
}

func find(b []byte) (out []Use) {
	if !bytes.Contains(b, []byte("env")) && !bytes.Contains(b, []byte("ENV")) && !bytes.Contains(b, []byte("Env")) && !bytes.Contains(b, []byte("config(")) {
		return nil
	}
	n := 0
	for rest := b; len(rest) > 0; {
		var l []byte
		l, rest, _ = bytes.Cut(rest, []byte("\n"))
		n++
		if len(l) > 2000 || noteRe.Match(l) {
			continue
		}
		for _, re := range []*regexp.Regexp{dotRe, callRe, tagRe} {
			for _, m := range re.FindAllSubmatchIndex(l, -1) {
				if re != tagRe && setRe.Match(l[m[3]:]) || re == callRe && elseRe.Match(l[m[3]:]) || dropRe.Match(l[:m[0]]) {
					continue
				}
				out = append(out, Use{Name: string(l[m[2]:m[3]]), Line: n})
			}
		}
	}
	for _, m := range takeRe.FindAllSubmatchIndex(b, -1) {
		for _, x := range nameRe.FindAllSubmatchIndex(b[m[2]:m[3]], -1) {
			at := m[2] + x[2]
			out = append(out, Use{Name: string(b[at : m[2]+x[3]]), Line: 1 + bytes.Count(b[:at], []byte("\n"))})
		}
	}
	return out
}
