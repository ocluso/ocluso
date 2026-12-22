// Package rcscan finds tokens exported in shell startup files. Such exports
// leak into every process the shell starts - including every AI agent
// session. Scanning only reports. Lines are removed only by an explicit
// `ocluso cleanup` (see remove.go), and only when a line still holds
// exactly the value ocluso has stored.
package rcscan

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/DeeAjayi/ocluso/internal/commitcheck"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/decoy"
	"github.com/DeeAjayi/ocluso/internal/dotenv"
	"github.com/DeeAjayi/ocluso/internal/keyformat"
)

// Finding is one suspicious assignment. It never includes the value.
type Finding struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	Name   string `json:"name"`
	Kind   string `json:"kind"`   // literal | command-substitution | reference
	Reason string `json:"reason"` // why it was flagged
	// Possible says why a literal is only a possible key: its name says
	// secret, but its value has no known format. "" if it is sure.
	Possible string `json:"possible,omitempty"`
	// Value is used internally to compare with stored tokens; never serialised.
	Value string `json:"-"`
	// Trailing is true when more text follows the closing quote, as in
	// "abc"$X, so Value is not the whole value.
	Trailing bool `json:"-"`
}

// DefaultFiles are the startup files checked, relative to home.
var DefaultFiles = []string{
	".zshenv", ".zprofile", ".zshrc", ".zlogin",
	".bashrc", ".bash_profile", ".bash_login", ".profile",
	".config/fish/config.fish",
}

var (
	assignRe     = regexp.MustCompile(`^\s*(?:export\s+|declare\s+-x\s+|typeset\s+-x\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$`)
	fishRe       = regexp.MustCompile(`^\s*set\s+(?:-[a-zA-Z]+\s+)*([A-Za-z_][A-Za-z0-9_]*)\s+(.+)$`)
	fishExportRe = regexp.MustCompile(`\s-[a-zA-Z]*x`) // -x, -gx, -Ux…
	sourceRe     = regexp.MustCompile(`^\s*(?:source|\.)\s+["']?([^"'\s;]+)`)
	nameRe       = regexp.MustCompile(`(?i)(TOKEN|SECRET|API_?KEY|ACCESS_KEY|PRIVATE_KEY|PASSWORD|PASSWD|CREDENTIAL|_PAT$|^PAT_|AUTH(?:[^Oo]|$))`)
	valueRe      = regexp.MustCompile(`^(ghp_|github_pat_|gho_|ghs_|glpat-|sk-ant-|sk-proj-|sk-|xox[abpr]-|AKIA|ASIA|AIza|eyJ[A-Za-z0-9_-]+\.)`)
	benignRe     = regexp.MustCompile(`(?i)^(SSH_AUTH_SOCK|GPG_TTY|.*_TOKEN_PATH|.*_KEY_PATH|.*_FILE)$`)
)

// Scan checks the default files under home (following `source` one level).
func Scan(home string) []Finding {
	files := StartFiles(home)
	return ScanFiles(home, files)
}

// StartFiles lists the startup files there can be, without sourced ones.
func StartFiles(home string) (files []string) {
	for _, f := range DefaultFiles {
		files = append(files, filepath.Join(home, f))
	}
	if z := config.ZDotDir(home); z != home {
		for _, f := range []string{".zshenv", ".zprofile", ".zshrc", ".zlogin"} {
			files = append(files, filepath.Join(z, f))
		}
	}
	return files
}

// ScanFiles checks the given files.
func ScanFiles(home string, files []string) []Finding {
	out, _ := scanFiles(home, files)
	return out
}

// Files lists the startup files Scan reads, including sourced ones.
func Files(home string) []string {
	files := StartFiles(home)
	_, read := scanFiles(home, files)
	return read
}

func scanFiles(home string, files []string) (out []Finding, read []string) {
	seen := map[string]bool{}
	var scan func(path string, depth int)
	scan = func(path string, depth int) {
		// One file reached by two names (.bash_profile -> .bashrc) counts once.
		real, err := filepath.EvalSymlinks(path)
		if err != nil || seen[real] || depth > 1 {
			return
		}
		seen[real] = true
		// `source /dev/stdin <<<…` and password managers' pipes would block.
		f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			return
		}
		defer f.Close()
		if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || strings.HasPrefix(path, "/dev/") {
			return
		}
		read = append(read, path)
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 1<<20)
		ln := 0
		inBlock := false
		for sc.Scan() {
			ln++
			line := sc.Text()
			// Our own shell integration block contains no secrets.
			if strings.Contains(line, ">>> ocluso >>>") {
				inBlock = true
			}
			if inBlock {
				if strings.Contains(line, "<<< ocluso <<<") {
					inBlock = false
				}
				continue
			}
			trim := strings.TrimSpace(line)
			if trim == "" || strings.HasPrefix(trim, "#") {
				continue
			}
			if m := sourceRe.FindStringSubmatch(trim); m != nil {
				p := strings.Replace(m[1], "~", home, 1)
				p = strings.Replace(p, "$HOME", home, 1)
				p = strings.Replace(p, "${HOME}", home, 1)
				if !strings.Contains(p, "$") {
					if !filepath.IsAbs(p) {
						p = filepath.Join(home, p)
					}
					scan(p, depth+1)
				}
				continue
			}
			var name, val string
			if m := assignRe.FindStringSubmatch(trim); m != nil {
				name, val = m[1], m[2]
			} else if strings.HasSuffix(path, ".fish") {
				if m := fishRe.FindStringSubmatch(trim); m != nil && fishExportRe.MatchString(trim) {
					name, val = m[1], m[2]
				}
			}
			if name == "" {
				continue
			}
			if f, ok := classify(name, val); ok {
				f.File, f.Line = path, ln
				out = append(out, f)
			}
		}
	}
	for _, f := range files {
		scan(f, 0)
	}
	return out, read
}

func unquote(v string) string {
	v = strings.TrimSpace(v)
	// drop trailing comment for unquoted values
	if len(v) > 0 && v[0] != '"' && v[0] != '\'' {
		if i := strings.Index(v, " #"); i >= 0 {
			v = v[:i]
		}
		v = strings.TrimSpace(strings.TrimSuffix(v, ";"))
		return v
	}
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') {
		if j := strings.LastIndexByte(v, v[0]); j > 0 {
			return v[1:j]
		}
	}
	return v
}

func hasTrailing(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" || (v[0] != '"' && v[0] != '\'') {
		return false
	}
	rest := v[strings.LastIndexByte(v, v[0])+1:]
	return rest != "" && rest != ";" && !strings.HasPrefix(strings.TrimLeft(rest, " \t"), "#")
}

func classify(name, raw string) (Finding, bool) {
	if benignRe.MatchString(name) {
		return Finding{}, false
	}
	val := unquote(raw)
	if val == "" || dotenv.IsRef(val) || decoy.Known().Is(val) { // ocluso's own decoys are not keys

		return Finding{}, false
	}
	f := Finding{Name: name, Trailing: hasTrailing(raw)}
	switch {
	case strings.Contains(val, "$(") || strings.Contains(val, "`"):
		if (!nameRe.MatchString(name) || dotenv.SettingName(name)) && !strings.Contains(val, "security") && !strings.Contains(val, "secret-tool") && !strings.Contains(val, " op ") {
			return Finding{}, false
		}
		f.Kind = "command-substitution"
		f.Reason = "value fetched at shell start and exported: every process (and agent) inherits it"
	case strings.HasPrefix(val, "$") && !strings.ContainsAny(val[1:], " $"):
		return Finding{}, false // plain reference to another variable
	case valueRe.MatchString(val):
		f.Kind, f.Value = "literal", val
		f.Reason = "value has a known token format"
	case keyformat.In(val) != nil:
		f.Kind, f.Value = "literal", val
		f.Reason = "value has the format of " + keyformat.In(val).Label()
	case name == "AWS_SECRET_ACCESS_KEY" && len(val) == 40 && !strings.ContainsAny(val, " $"): // may contain "/"
		f.Kind, f.Value = "literal", val
		f.Reason = "AWS secret key"
	case nameRe.MatchString(name) && !dotenv.SettingName(name) && len(val) >= 8 && !strings.ContainsAny(val, " /$"):
		f.Kind, f.Value = "literal", val
		f.Reason = "variable name suggests a secret"
	default:
		return Finding{}, false
	}
	if f.Kind == "literal" {
		f.Possible = commitcheck.Possible(name, val, commitcheck.ByName)
	}
	return f, true
}

// LooksSecret reports whether a variable holds what Scan would call a key.
func LooksSecret(name, value string) bool {
	_, ok := Key(name, value)
	return ok
}

// Key is LooksSecret, and says why the key is only a possible one ("" if it
// is sure).
func Key(name, value string) (possible string, ok bool) {
	f, ok := classify(name, value)
	if !ok || f.Kind != "literal" || strings.ContainsAny(value, "\n ") {
		return "", false
	}
	return f.Possible, true
}

// FilesWithFindings returns the distinct files containing findings.
func FilesWithFindings(fs []Finding) []string {
	set := map[string]bool{}
	var out []string
	for _, f := range fs {
		if !set[f.File] {
			set[f.File] = true
			out = append(out, f.File)
		}
	}
	return out
}

// Names returns the distinct variable names found.
func Names(fs []Finding) []string {
	set := map[string]bool{}
	var out []string
	for _, f := range fs {
		if !set[f.Name] {
			set[f.Name] = true
			out = append(out, f.Name)
		}
	}
	return out
}

// InBlock reports whether the finding sits inside a function, `if` or loop,
// so it may apply only sometimes. It errs towards true.
func InBlock(f Finding) bool {
	lines, _, err := readLines(f.File)
	if err != nil || f.Line > len(lines) {
		return true
	}
	if l := lines[f.Line-1]; l != strings.TrimLeft(l, " \t") {
		return true
	}
	depth := 0
	for _, l := range lines[:f.Line-1] {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "#") {
			continue
		}
		depth += len(openRe.FindAllString(l, -1)) - len(closeRe.FindAllString(l, -1))
	}
	return depth != 0
}

var (
	openRe  = regexp.MustCompile(`(?:^|[\s;])\{(?:\s|$)|\)\s*\{$|(?:^|;\s*|&&\s*|\|\|\s*)(?:if|for|while|until|case|select)\s`)
	closeRe = regexp.MustCompile(`(?:^|[\s;])\}(?:[\s;]|$)|(?:^|[\s;])(?:fi|done|esac)(?:[\s;)]|$)`)
)
