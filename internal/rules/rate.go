package rules

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Rate: a rule can hold only when something happens too often.
//
//	rate = "5 repos / 10m"   distinct repositories, by their remote address
//	rate = "30 uses / 1h"    any use
//
// Counted per asker: per conversation for an AI agent, per terminal for a
// person. A sliding window: the use that makes N+1 is the one decided, and
// each one after it while the window holds.
type Rate struct {
	Text   string
	N      int
	Repos  bool // count distinct repositories, not uses
	Window time.Duration
}

// ParseRate reads "N repos / WINDOW" or "N uses / WINDOW".
func ParseRate(s string) (*Rate, error) {
	bad := fmt.Errorf("rate %q: say like \"5 repos / 10m\" or \"30 uses / 1h\"", s)
	left, right, ok := strings.Cut(s, "/")
	if !ok {
		return nil, bad
	}
	f := strings.Fields(left)
	if len(f) != 2 {
		return nil, bad
	}
	n, err := strconv.Atoi(f[0])
	if err != nil || n < 1 || n > 10000 {
		return nil, bad
	}
	r := &Rate{Text: strings.Join(strings.Fields(s), " "), N: n}
	switch f[1] {
	case "repos", "repo", "repositories":
		r.Repos = true
	case "uses", "use":
	default:
		return nil, bad
	}
	w, err := time.ParseDuration(strings.TrimSpace(right))
	if err != nil || w < time.Minute || w > 24*time.Hour {
		return nil, fmt.Errorf("rate %q: the window is from 1m to 24h", s)
	}
	r.Window = w
	return r, nil
}

// Actions a rule can name.
var actionNames = []string{"clone", "workflow"}

// IsAction reports whether a is the named action:
//
//	clone     git clone, gh repo clone, git fetch, git pull, git ls-remote
//	workflow  gh workflow run/enable, gh run rerun, and the same through gh api
func IsAction(name string, a Action) bool {
	words := positional(a.Program, a.Args)
	at := func(i int, w ...string) bool {
		if i >= len(words) {
			return false
		}
		for _, x := range w {
			if words[i] == x {
				return true
			}
		}
		return false
	}
	switch name {
	case "clone":
		switch a.Program {
		case "git":
			g := gitWords(a.Args)
			return len(g) > 0 && (g[0] == "clone" || g[0] == "fetch" || g[0] == "pull" || g[0] == "ls-remote")
		case "gh":
			return at(0, "repo") && at(1, "clone")
		}
	case "workflow":
		if a.Program != "gh" {
			return false
		}
		switch {
		case at(0, "workflow") && at(1, "run", "enable"), at(0, "run") && at(1, "rerun"):
			return true
		case at(0, "api"):
			for _, w := range words[1:] {
				if strings.Contains(w, "/actions/workflows/") && (strings.HasSuffix(w, "/dispatches") || strings.HasSuffix(w, "/enable")) ||
					strings.Contains(w, "/actions/runs/") && strings.Contains(w, "/rerun") {
					return true
				}
			}
		}
	}
	return false
}

// gitWords are git's words after its own options (-C dir, -c x=y).
func gitWords(args []string) []string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-C" || a == "-c" || a == "--git-dir" || a == "--work-tree" || a == "--namespace" || a == "--config-env":
			i++
		case strings.HasPrefix(a, "-"):
		default:
			return args[i:]
		}
	}
	return nil
}

// RepoOf names the repository a clone or fetch talks to, by its address
// ("github.com/o/r"). remote reads a remote's address from the repository in
// the command's folder. An address that can't be read is "" : the caller
// counts it as a new repository (fail closed).
func RepoOf(a Action, remote func(name string) string) string {
	switch a.Program {
	case "gh":
		w := positional("gh", a.Args)
		if len(w) >= 3 && w[0] == "repo" && w[1] == "clone" {
			r := w[2]
			if strings.Contains(r, "://") || strings.HasPrefix(r, "git@") {
				return NormalRepo(r)
			}
			if strings.Count(r, "/") == 1 {
				return "github.com/" + strings.ToLower(r)
			}
			if strings.Count(r, "/") == 2 { // host/owner/repo
				return strings.ToLower(r)
			}
		}
		return ""
	case "git":
		g := gitWords(a.Args)
		if len(g) == 0 {
			return ""
		}
		pos := positional("git", g[1:])
		switch g[0] {
		case "clone":
			if len(pos) > 0 {
				return NormalRepo(pos[0])
			}
		case "fetch", "pull", "ls-remote":
			name := "origin"
			if len(pos) > 0 {
				name = pos[0]
			}
			if strings.Contains(name, "://") || strings.Contains(name, ":") || strings.Contains(name, "/") {
				return NormalRepo(name)
			}
			if remote != nil {
				return NormalRepo(remote(name))
			}
		}
	}
	return ""
}

// NormalRepo writes an address the same way however it was given:
// https://github.com/O/R.git, git@github.com:O/R and ssh://git@github.com/O/R
// are all github.com/o/r. "" if it can't be read.
func NormalRepo(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	host, p := "", ""
	switch {
	case strings.Contains(s, "://"):
		u, err := url.Parse(s)
		if err != nil || u.Host == "" {
			return ""
		}
		host, p = u.Hostname(), u.Path
	case strings.Contains(s, ":") && !strings.HasPrefix(s, "/"): // scp-like: git@host:o/r
		h, rest, _ := strings.Cut(s, ":")
		if i := strings.LastIndex(h, "@"); i >= 0 {
			h = h[i+1:]
		}
		host, p = h, rest
	default:
		return "" // a local path, or something else
	}
	p = strings.Trim(strings.TrimSuffix(strings.TrimSuffix(p, "/"), ".git"), "/")
	if host == "" || p == "" {
		return ""
	}
	return strings.ToLower(host + "/" + p)
}

// Count is one use counted for a rate.
type Count struct {
	At   time.Time `json:"at"`
	Repo string    `json:"repo,omitempty"`
}

// Reached adds a use to the counts for one rule and one asker, drops what the
// window has left behind, and reports whether this use is over the rate.
func (r *Rate) Reached(counts []Count, now time.Time, repo string) (bool, []Count) {
	if r.Repos && repo == "" {
		b := make([]byte, 8)
		_, _ = rand.Read(b)
		repo = "unreadable:" + hex.EncodeToString(b)
	}
	var kept []Count
	for _, c := range counts {
		if now.Sub(c.At) < r.Window && !c.At.After(now) {
			kept = append(kept, c)
		}
	}
	kept = append(kept, Count{At: now, Repo: repo})
	n := len(kept)
	if r.Repos {
		seen := map[string]bool{}
		for _, c := range kept {
			seen[c.Repo] = true
		}
		n = len(seen)
	}
	return n > r.N, kept
}

var errNoAction = errors.New("action: say clone or workflow")
