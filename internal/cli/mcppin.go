package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/fileview"
	"github.com/DeeAjayi/ocluso/internal/setup"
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
	at     int // which argument it is in, perhaps after "--package="
}

// pkgView is what integrations --json says about a server's package.
type pkgView struct {
	Spec   string `json:"spec"`
	Pinned bool   `json:"pinned"`
	Pin    string `json:"pin,omitempty"` // the package with an exact version, if one is known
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
	find := func(from, skip []string, python bool) (pkgLaunch, bool) {
		p, ok := firstPackage(rest, from, skip, python)
		p.at += len(argv) - len(rest)
		return p, ok
	}
	switch {
	case base == "npx", base == "bunx", base == "pnpx",
		base == "pnpm" && sub("dlx"), base == "yarn" && sub("dlx"), base == "bun" && sub("x"), base == "npm" && (sub("exec") || sub("x")):
		return find([]string{"-p", "--package"}, []string{"--registry", "--cache", "--userconfig", "-c", "--call", "-w", "--workspace"}, false)
	case base == "uvx", base == "uv" && sub("tool", "run"), base == "pipx" && sub("run"):
		return find([]string{"--from", "--spec"}, []string{"--with", "-w", "--python", "-p", "--index", "--index-url", "--extra-index-url", "--pip-args", "--with-requirements", "-c", "--constraints"}, true)
	}
	return pkgLaunch{}, false
}

// firstPackage reads a launcher's arguments: a flag in from names the package,
// flags in skip take a value, and otherwise the first word is the package.
func firstPackage(args, from, skip []string, python bool) (pkgLaunch, bool) {
	spec := func(i int, s string) (pkgLaunch, bool) {
		p := pkgSpec(s, python)
		p.at = i
		return p, true
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if i+1 < len(args) {
				return spec(i+1, args[i+1])
			}
			return pkgLaunch{}, false
		}
		if k, v, ok := strings.Cut(a, "="); ok && strings.HasPrefix(a, "-") {
			if contains(from, k) {
				return spec(i, v)
			}
			continue
		}
		switch {
		case contains(from, a) && i+1 < len(args):
			return spec(i+1, args[i+1])
		case contains(skip, a):
			i++
		case strings.HasPrefix(a, "-"):
		default:
			return spec(i, a)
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

var addressKeys = regexp.MustCompile(`://[^/\s]*@|\?[^#\s]*`)

// shown is the package as it may be printed: an address can have a key in it.
func (p pkgLaunch) shown() string {
	if !strings.Contains(p.spec, "://") {
		return p.spec
	}
	return addressKeys.ReplaceAllStringFunc(p.spec, func(s string) string {
		if s[0] == '?' {
			return ""
		}
		return "://"
	})
}

// pin is the package with the exact version npx has now, or "" if none is
// known without asking the network.
func (p pkgLaunch) pin() string {
	if p.python || p.pinned() {
		return ""
	}
	if v := cachedNpmVersion(p.name); v != "" {
		return p.name + "@" + v
	}
	return ""
}

// realCommand is the command of the server itself, without ocluso in front,
// and where it begins in argv.
func realCommand(argv []string) ([]string, int) {
	if len(argv) > 1 && filepath.Base(argv[0]) == "ocluso" && (argv[1] == "mcp-run" || argv[1] == "run") {
		for i, w := range argv {
			if w == "--" {
				return argv[i+1:], i + 1
			}
		}
		return nil, 0
	}
	return argv, 0
}

// packageOf describes the package a server downloads at start, or returns nil.
func packageOf(e setup.MCPEntry) *pkgView {
	cmd, _ := realCommand(e.Argv)
	p, ok := launchedPackage(cmd)
	if !ok {
		return nil
	}
	v := &pkgView{Spec: p.shown(), Pinned: p.pinned(), Pin: p.pin()}
	for _, k := range e.Keys { // an address can have a key in it
		if k.Value != "" {
			v.Spec = strings.ReplaceAll(v.Spec, k.Value, fileview.Dots)
		}
	}
	v.Spec = printable(v.Spec)
	return v
}

// unpinnedReason says why a server's package isn't fixed, and how to fix it,
// or "" if it is fixed or isn't a downloaded package.
func unpinnedReason(argv []string) string {
	p, ok := launchedPackage(argv)
	if !ok || p.pinned() {
		return ""
	}
	pin := p.name + "@1.2.3"
	if strings.Contains(p.spec, "://") {
		pin = "#" + strings.Repeat("0", 40) + " with the commit you want"
	} else if p.python {
		pin = p.name + "==1.2.3"
	} else if v := p.pin(); v != "" {
		pin = v + " (the version npx has now)"
	}
	return "it starts " + printable(p.shown()) + " without an exact version, so each start runs whatever the registry has then, with your keys. " +
		"Write the version in the file, such as " + printable(pin) + ", then approve it again"
}
