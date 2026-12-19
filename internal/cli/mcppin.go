package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/config"
)

// An MCP server started with npx, uvx and the like downloads its package at
// start. Without an exact version, each start runs whatever the registry
// serves that day, and it gets the keys ocluso approved for the command line.

var (
	exactSemver = regexp.MustCompile(`^v?\d+\.\d+\.\d+([-+][0-9A-Za-z.+-]+)?$`)
	exactPy     = regexp.MustCompile(`^[A-Za-z0-9._-]+(\[[A-Za-z0-9._,-]+\])?(==|@)\d+(\.\d+)*([a-z]+\d*)?(\.post\d+)?(\.dev\d+)?$`)
	gitCommit   = regexp.MustCompile(`[#@][0-9a-f]{40}$`)
)

// pkgLaunch is a package a server's command downloads and runs.
type pkgLaunch struct {
	spec   string // as written: "@acme/mcp", "acme-mcp==1.2.0"
	name   string // without a version
	python bool
}

// launchedPackage finds the package that argv downloads and runs, if any.
func launchedPackage(argv []string) (pkgLaunch, bool) {
	if len(argv) == 0 {
		return pkgLaunch{}, false
	}
	base, rest := filepath.Base(argv[0]), argv[1:]
	sub := func(words ...string) bool {
		if len(rest) < len(words) {
			return false
		}
		for i, w := range words {
			if rest[i] != w {
				return false
			}
		}
		rest = rest[len(words):]
		return true
	}
	switch {
	case base == "npx", base == "bunx", base == "pnpx",
		base == "pnpm" && sub("dlx"), base == "yarn" && sub("dlx"), base == "bun" && sub("x"), base == "npm" && (sub("exec") || sub("x")):
		return firstPackage(rest, []string{"-p", "--package"}, []string{"--registry", "--cache", "--userconfig", "-c", "--call", "-w", "--workspace"}, false)
	case base == "uvx", base == "uv" && sub("tool", "run"), base == "pipx" && sub("run"):
		return firstPackage(rest, []string{"--from", "--spec"}, []string{"--with", "-w", "--python", "-p", "--index", "--index-url", "--extra-index-url", "--pip-args", "--with-requirements", "-c", "--constraints"}, true)
	}
	return pkgLaunch{}, false
}

// firstPackage reads a launcher's arguments: a flag in from names the package,
// flags in skip take a value, and otherwise the first word is the package.
func firstPackage(args, from, skip []string, python bool) (pkgLaunch, bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if i+1 < len(args) {
				return pkgSpec(args[i+1], python), true
			}
			return pkgLaunch{}, false
		}
		if k, v, ok := strings.Cut(a, "="); ok && strings.HasPrefix(a, "-") {
			if contains(from, k) {
				return pkgSpec(v, python), true
			}
			continue
		}
		switch {
		case contains(from, a) && i+1 < len(args):
			return pkgSpec(args[i+1], python), true
		case contains(skip, a):
			i++
		case strings.HasPrefix(a, "-"):
		default:
			return pkgSpec(a, python), true
		}
	}
	return pkgLaunch{}, false
}

func pkgSpec(s string, python bool) pkgLaunch {
	p := pkgLaunch{spec: s, name: s, python: python}
	if python {
		if i := strings.IndexAny(s, "=<>~!@[;"); i > 0 {
			p.name = s[:i]
		}
		return p
	}
	s = strings.TrimPrefix(s, "npm:")
	if i := strings.LastIndex(s, "@"); i > 0 {
		p.name = s[:i]
	}
	return p
}

// pinned says whether a package always means the same code: an exact
// version, a git commit, or a file on this Mac.
func (p pkgLaunch) pinned() bool {
	s := p.spec
	switch {
	case strings.HasPrefix(s, ".") || strings.HasPrefix(s, "/") || strings.HasPrefix(s, "~") || strings.HasPrefix(s, "file:"):
		return true
	case strings.Contains(s, "://") || strings.HasPrefix(s, "git+") || strings.HasPrefix(s, "github:"):
		return gitCommit.MatchString(s)
	case p.python:
		return exactPy.MatchString(s) || strings.HasSuffix(s, ".whl")
	}
	s = strings.TrimPrefix(s, "npm:")
	i := strings.LastIndex(s, "@")
	return i > 0 && exactSemver.MatchString(s[i+1:])
}

// cachedNpmVersion is the version of name that npx last fetched, from npx's
// own cache, or "". It only reads files.
func cachedNpmVersion(name string) string {
	if name == "" || strings.Contains(name, "..") {
		return ""
	}
	dirs, _ := filepath.Glob(filepath.Join(config.Home(), ".npm", "_npx", "*", "node_modules"))
	best, newest := "", int64(0)
	for _, d := range dirs {
		f := filepath.Join(d, filepath.FromSlash(name), "package.json")
		fi, err := os.Stat(f)
		if err != nil || !fi.Mode().IsRegular() || fi.Size() > 1<<20 {
			continue
		}
		b, err := os.ReadFile(f)
		var pj struct{ Name, Version string }
		if err != nil || json.Unmarshal(b, &pj) != nil || pj.Name != name || !exactSemver.MatchString(pj.Version) {
			continue
		}
		if t := fi.ModTime().Unix(); t > newest {
			best, newest = pj.Version, t
		}
	}
	return best
}

// unpinnedReason says why a server's package isn't fixed, and how to fix it,
// or "" if it is fixed or isn't a downloaded package.
func unpinnedReason(argv []string) string {
	p, ok := launchedPackage(argv)
	if !ok || p.pinned() {
		return ""
	}
	pin := p.name + "@1.2.3"
	if p.python {
		pin = p.name + "==1.2.3"
	} else if v := cachedNpmVersion(p.name); v != "" {
		pin = p.name + "@" + v + " (the version npx has now)"
	}
	return "it starts " + printable(p.spec) + " without an exact version, so each start runs whatever the registry has then, with your keys. " +
		"Write the version in the file, such as " + printable(pin) + ", then approve it again"
}
