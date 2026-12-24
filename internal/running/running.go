// Package running tells which running programs and Docker containers hold
// keys that ocluso didn't give them. It works with variable names only.
//
// ocluso marks what it starts with OCLUSO_ACTIVE, but anyone can set that
// variable. So a program counts as given its keys by ocluso only when the log
// shows a live ocluso process above it handing out those names, at a time that
// fits: after that process started (a PID can be used again) and before the
// program did.
package running

import (
	"bufio"
	"bytes"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/DeeAjayi/ocluso/internal/procscan"
)

// Use is one "access" entry of the log: process PID handed out keys that go
// by these variable names.
type Use struct {
	PID     int
	Time    time.Time
	Vars    map[string]bool
	Command string
}

// Kinds of holder.
const (
	NotGiven = "not_from_ocluso"
	Claims   = "says_ocluso"   // marked as ocluso's, but the log doesn't show it
	Given    = "from_ocluso"   // the log shows ocluso handing it every key it has
	Shell    = "open_terminal" // may have exported keys after it started; not visible
	// Unfilled: no key, but a reference (ocluso://NAME) where one should be. It
	// was started without ocluso by something that read a converted .env itself.
	Unfilled = "started_without_ocluso"
)

// Slack allows for clocks: Linux gives start times to the second.
const Slack = 2 * time.Second

// Holder is a program with keys in its environment, or an open terminal.
type Holder struct {
	PID   int      `json:"pid"`
	Name  string   `json:"name"`
	Kind  string   `json:"kind"`
	Vars  []string `json:"vars"`            // not given by ocluso
	Given []string `json:"given,omitempty"` // given by ocluso, as the log shows
	Refs  []string `json:"refs,omitempty"`  // hold a reference where a key should be
	By    int      `json:"by,omitempty"`    // the ocluso process the log shows
	Shell bool     `json:"shell,omitempty"`
	Dir   string   `json:"dir,omitempty"`
}

// Classify sorts the processes that hold a variable want accepts. Processes
// with no such variable are left out, except open terminals and programs that
// hold a reference where a key should be.
func Classify(procs []procscan.Process, uses []Use, want func(name string) bool) []Holder {
	byPID := map[int]*procscan.Process{}
	for i := range procs {
		byPID[procs[i].PID] = &procs[i]
	}
	byUse := map[int][]Use{}
	for _, u := range uses {
		byUse[u.PID] = append(byUse[u.PID], u)
	}
	out := []Holder{}
	for i := range procs {
		x := &procs[i]
		var held []string
		for _, n := range x.Env {
			if !strings.HasPrefix(n, "OCLUSO_") && want(n) {
				held = append(held, n)
			}
		}
		h := Holder{PID: x.PID, Name: x.Name, Shell: x.Shell, Vars: []string{}}
		for _, n := range x.Refs {
			if !strings.HasPrefix(n, "OCLUSO_") {
				h.Refs = append(h.Refs, n)
			}
		}
		if len(held) == 0 {
			// A terminal with references exported them itself (direnv, or
			// `source .env`): what it starts is listed, not the terminal.
			if x.Shell {
				h.Kind = Shell
				out = append(out, h)
			} else if len(h.Refs) > 0 {
				h.Kind = Unfilled
				out = append(out, h)
			}
			continue
		}
		given, by := givenTo(x, byPID, byUse)
		if by != 0 {
			for _, n := range x.Injected {
				given[n] = true
			}
		}
		for _, n := range held {
			if given[n] {
				h.Given = append(h.Given, n)
			} else {
				h.Vars = append(h.Vars, n)
			}
		}
		switch {
		case len(h.Vars) == 0:
			h.Kind, h.By = Given, by
		case x.Marked && by == 0:
			h.Kind = Claims
		default:
			h.Kind, h.By = NotGiven, by
		}
		out = append(out, h)
	}
	return out
}

// givenTo returns the names the log shows ocluso handing to x, and the ocluso
// process that did, 0 if none.
func givenTo(x *procscan.Process, byPID map[int]*procscan.Process, byUse map[int][]Use) (map[string]bool, int) {
	given, by := map[string]bool{}, 0
	seen := map[int]bool{}
	for c := x; c != nil && !seen[c.PID] && len(seen) < 100; c = byPID[c.PPID] {
		seen[c.PID] = true
		for _, u := range byUse[c.PID] {
			// The process with this PID now must be the one that wrote the
			// entry: it started before. A child it started came after. When
			// ocluso became the program (--no-mask, mcp-run), c is x.
			if c.Start.After(u.Time.Add(Slack)) || c != x && u.Time.After(x.Start.Add(Slack)) {
				continue
			}
			for n := range u.Vars {
				given[n] = true
			}
			if by == 0 {
				by = c.PID
			}
		}
	}
	return given, by
}

// Container is one Docker container, with the names of its variables.
type Container struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	State   string    `json:"state"` // running, exited, created, paused…
	Created time.Time `json:"created"`
	Dir     string    `json:"compose_dir,omitempty"` // the folder `docker compose` ran in
	Vars    []string  `json:"vars"`
	Given   bool      `json:"from_ocluso,omitempty"` // best effort: see Through
}

// Running reports whether the container is up.
func (c Container) Running() bool {
	return c.State == "running" || c.State == "paused" || c.State == "restarting"
}

// InspectFormat makes `docker inspect` print one line per container, and of
// its variables only the names of those with a value: the values never leave
// Docker.
const InspectFormat = `{{.Id}}	{{.Name}}	{{.State.Status}}	{{.Created}}	{{with .Config.Labels}}{{index . "com.docker.compose.project.working_dir"}}{{end}}	` +
	`{{range .Config.Env}}{{$kv := split . "="}}{{if ne . (print (index $kv 0) "=")}}{{index $kv 0}} {{end}}{{end}}`

var varRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// ParseInspect reads what InspectFormat printed.
func ParseInspect(out []byte) []Container {
	var cs []Container
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		f := strings.Split(sc.Text(), "\t")
		if len(f) != 6 || f[0] == "" {
			continue
		}
		c := Container{ID: f[0], Name: strings.TrimPrefix(f[1], "/"), State: f[2], Dir: f[4], Vars: []string{}}
		c.Created, _ = time.Parse(time.RFC3339Nano, f[3])
		if !filepath.IsAbs(c.Dir) {
			c.Dir = ""
		}
		for _, n := range strings.Fields(f[5]) {
			if varRe.MatchString(n) && !strings.HasPrefix(n, "OCLUSO_") && !contains(c.Vars, n) {
				c.Vars = append(c.Vars, n)
			}
		}
		sort.Strings(c.Vars)
		cs = append(cs, c)
	}
	return cs
}

// Through reports whether the log shows a `docker run`, `docker create` or
// `docker compose up` that got the container's keys from ocluso shortly
// before it was made. Best effort: the log doesn't name the container.
func Through(c Container, uses []Use) bool {
	if c.Created.IsZero() || len(c.Vars) == 0 {
		return false
	}
	for _, u := range uses {
		if !startsContainers(u.Command) || u.Time.After(c.Created.Add(Slack)) || c.Created.Sub(u.Time) > 24*time.Hour {
			continue
		}
		all := true
		for _, n := range c.Vars {
			all = all && u.Vars[n]
		}
		if all {
			return true
		}
	}
	return false
}

func startsContainers(cmd string) bool {
	f := strings.Fields(cmd)
	if len(f) < 2 {
		return false
	}
	switch filepath.Base(f[0]) {
	case "docker", "docker-compose", "podman", "podman-compose":
	default:
		return false
	}
	for _, w := range f[1:] {
		switch w {
		case "run", "create", "up":
			return true
		}
	}
	return false
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
