package cli

import (
	"context"
	"fmt"
	"io"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/commitcheck"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/procscan"
	"github.com/DeeAjayi/ocluso/internal/project"
	"github.com/DeeAjayi/ocluso/internal/rcscan"
	"github.com/DeeAjayi/ocluso/internal/runner"
	"github.com/DeeAjayi/ocluso/internal/running"
	"github.com/DeeAjayi/ocluso/internal/setup"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// Where `ocluso running` looks. Tests replace them.
var (
	runningProcs = procscan.All
	runningDir   = procscan.Dir
	dockerPath   = func() (string, error) { return runner.LookPath("docker", config.ShimDir()) } // never the shim: it could ask for a key
	// dockerWait is how long Docker may take to list its containers. It
	// answers at once when its daemon isn't running.
	dockerWait = 5 * time.Second
	// testProcRoot, in test builds, limits the list to what one process
	// started: the tests must not see this machine's programs. -1: no limit.
	testProcRoot = func() int { return -1 }
)

type runningProgram struct {
	running.Holder
	EnvFile string   `json:"env_file,omitempty"`      // a .env in its folder with keys in plain text
	EnvKeys int      `json:"env_file_keys,omitempty"` // how many
	Stored  bool     `json:"stored,omitempty"`        // one of Vars is a key ocluso keeps
	Fix     []string `json:"fix"`
}

// programGroup puts the helpers of one program together.
func programGroup(x runningProgram) string {
	return fmt.Sprint(x.Kind, "\x00", x.Stored, "\x00", x.Name, "\x00", strings.Join(x.Vars, ","), "\x00", strings.Join(x.Refs, ","))
}

type runningContainer struct {
	running.Container
	EnvFile string   `json:"env_file,omitempty"`
	EnvKeys int      `json:"env_file_keys,omitempty"`
	Fix     []string `json:"fix"`
}

type runningResult struct {
	Programs   []runningProgram   `json:"programs"`
	Terminals  []running.Holder   `json:"open_terminals"` // may have exported keys after they started
	Containers []runningContainer `json:"containers"`
	Docker     string             `json:"docker"` // checked | not_found | no_answer | unreadable
	// NotGiven counts the programs and containers holding keys ocluso didn't
	// give them: programs with a key that ocluso keeps, programs that claim
	// ocluso gave them their keys, and containers with a variable named like a
	// key. Helpers of one program count once.
	NotGiven int `json:"not_from_ocluso"`
	// Unfilled counts the programs started without ocluso that hold a reference
	// (ocluso://NAME) where a key should be. They hold no key, so they are not
	// in NotGiven. Helpers of one program count once.
	Unfilled int `json:"started_without_ocluso"`
}

func (a *App) cmdRunning(in []string) error {
	p, err := parse(in, []spec{{"json", "", kBool}}, false)
	if err != nil {
		return err
	}
	if len(p.pos) > 0 {
		return usagef("usage: ocluso running [--json]")
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	r := a.scanRunning(f)
	if p.has("json") {
		return a.printJSON(r)
	}
	a.printRunningResult(r)
	return nil
}

// scanRunning looks at the programs and containers now. It reads names and
// the log, never a key, so nothing asks for Touch ID.
func (a *App) scanRunning(f *store.File) runningResult {
	r := runningResult{Programs: []runningProgram{}, Terminals: []running.Holder{}, Containers: []runningContainer{}}
	stored := map[string]bool{} // variable name -> stored in ocluso
	for _, t := range f.Tokens {
		stored[t.Name] = true
		for _, n := range t.AllNames() {
			stored[n] = true
		}
	}
	want := func(n string) bool { return stored[n] || commitcheck.SecretName(n) }
	procs := runningProcs()
	uses, oldest := runningUses(f, time.Time{}, time.Time{})
	holders := running.Classify(procs, uses, want)
	// A program older than the log's newest files: look further back.
	if from := firstClaim(procs, holders); !from.IsZero() && (oldest.IsZero() || from.Before(oldest)) {
		older, _ := runningUses(f, from.Add(-time.Hour), firstNonZero(oldest, a.Now()))
		uses = append(older, uses...)
		holders = running.Classify(procs, uses, want)
	}
	if root := testProcRoot(); root >= 0 {
		holders = descendants(procs, holders, root)
	}
	exported := map[string]bool{}
	for _, x := range rcscan.Scan(config.Home()) {
		exported[x.Name] = true
	}
	tr, _ := project.LoadTrust(config.TrustedProjects())
	envAt := map[string][2]any{}
	dotenvIn := func(dir string) (string, int) {
		if dir == "" || dir == "/" {
			return "", 0
		}
		if x, ok := envAt[dir]; ok {
			return x[0].(string), x[1].(int)
		}
		file, n := "", 0
		for _, path := range envFilesListed(dir) {
			v, err := a.viewDotenv(f, tr, path)
			if err != nil || v.file == nil {
				continue
			}
			k := 0
			for _, x := range v.Plain {
				if x.Reason == "" {
					k++
				}
			}
			if k > 0 && file == "" {
				file = v.File
			}
			n += k
		}
		envAt[dir] = [2]any{file, n}
		return file, n
	}
	groups := map[string]bool{}
	for _, h := range holders {
		if h.Kind == running.Shell {
			r.Terminals = append(r.Terminals, h)
			continue
		}
		h.Dir = runningDir(h.PID)
		x := runningProgram{Holder: h, Fix: []string{}}
		if h.Kind == running.Unfilled {
			x.Fix = unfilledFix(h)
			if k := programGroup(x); !groups[k] {
				groups[k] = true
				r.Unfilled++
			}
		} else if h.Kind != running.Given {
			for _, n := range h.Vars {
				x.Stored = x.Stored || stored[n]
			}
			x.EnvFile, x.EnvKeys = dotenvIn(h.Dir)
			x.Fix = programFix(h, stored, exported, x.EnvFile, x.EnvKeys)
			// Variables named like a key that ocluso doesn't keep are often an
			// app's own login for its helpers: listed, not counted.
			if k := programGroup(x); (x.Stored || h.Kind == running.Claims) && !groups[k] {
				groups[k] = true
				r.NotGiven++
			}
		}
		r.Programs = append(r.Programs, x)
	}
	cs, state := dockerContainers()
	r.Docker = state
	for _, c := range cs {
		var held []string
		for _, n := range c.Vars {
			if want(n) {
				held = append(held, n)
			}
		}
		if len(held) == 0 {
			continue
		}
		c.Vars = held
		c.Given = running.Through(c, uses)
		x := runningContainer{Container: c, Fix: []string{}}
		x.EnvFile, x.EnvKeys = dotenvIn(c.Dir)
		x.Fix = containerFix(c, x.EnvFile, x.EnvKeys)
		if !c.Given {
			r.NotGiven++
		}
		r.Containers = append(r.Containers, x)
	}
	return r
}

// runningUses reads the log's "access" entries: the newest files, or with
// from set, the older ones from then to before. oldest is the earliest time read.
func runningUses(f *store.File, from, before time.Time) (uses []running.Use, oldest time.Time) {
	mcpVars := map[string][]string{} // token -> the variables approved MCP servers get it in
	for _, l := range f.Settings.MCP {
		for k, v := range l.Env {
			for _, m := range setup.PlaceholderRe.FindAllStringSubmatch(v, -1) {
				mcpVars[m[1]] = append(mcpVars[m[1]], k)
			}
		}
	}
	add := func(e audit.Entry) {
		if !e.Time.IsZero() && (oldest.IsZero() || e.Time.Before(oldest)) {
			oldest = e.Time
		}
		if e.Event != "access" || e.PID <= 0 || len(e.Tokens) == 0 {
			return
		}
		u := running.Use{PID: e.PID, Time: e.Time, Command: e.Command, Vars: map[string]bool{}}
		for _, n := range e.Tokens {
			u.Vars[n] = true
			if t := f.Get(n); t != nil {
				for _, v := range t.AllNames() {
					u.Vars[v] = true
				}
			}
			if e.Via == "mcp-server" {
				for _, v := range mcpVars[n] {
					u.Vars[v] = true
				}
			}
		}
		uses = append(uses, u)
	}
	if from.IsZero() {
		_ = audit.Each(add)
	} else {
		_ = audit.EachOlder(from, before, add)
	}
	return uses, oldest
}

// firstClaim is the earliest start of a program that says ocluso gave it its
// keys, or of a program above it.
func firstClaim(procs []procscan.Process, hs []running.Holder) (first time.Time) {
	byPID := map[int]procscan.Process{}
	for _, p := range procs {
		byPID[p.PID] = p
	}
	for _, h := range hs {
		if h.Kind != running.Claims {
			continue
		}
		for p, n := byPID[h.PID], 0; p.PID != 0 && n < 100; p, n = byPID[p.PPID], n+1 {
			if !p.Start.IsZero() && (first.IsZero() || p.Start.Before(first)) {
				first = p.Start
			}
		}
	}
	return first
}

func firstNonZero(t, or time.Time) time.Time {
	if t.IsZero() {
		return or
	}
	return t
}

// descendants keeps the holders that process root started, directly or not.
func descendants(procs []procscan.Process, hs []running.Holder, root int) []running.Holder {
	parent := map[int]int{}
	for _, p := range procs {
		parent[p.PID] = p.PPID
	}
	var out []running.Holder
	for _, h := range hs {
		for pid, n := parent[h.PID], 0; pid > 1 && n < 100; pid, n = parent[pid], n+1 {
			if pid == root {
				out = append(out, h)
				break
			}
		}
	}
	return out
}

func programFix(h running.Holder, stored, exported map[string]bool, envFile string, envKeys int) []string {
	var fix, unstored, known []string
	for _, n := range h.Vars {
		if stored[n] {
			known = append(known, n)
		} else {
			unstored = append(unstored, n)
		}
	}
	if h.Kind == running.Claims {
		fix = append(fix, "Something set OCLUSO_ACTIVE itself. What started it: ps -o ppid=,command= -p "+fmt.Sprint(h.PID))
		then := "replace its keys at the provider"
		if len(known) > 0 {
			then += ", then: ocluso rotate " + strings.Join(known, ", ocluso rotate ")
		}
		return append(fix, fmt.Sprintf("If you don't know it: kill %d, and %s", h.PID, then))
	}
	for _, n := range unstored {
		fix = append(fix, "Not in ocluso yet: ocluso add "+n)
	}
	fix = append(fix, "Restart it through ocluso (ocluso run -- COMMAND), from a terminal that doesn't have $"+strings.Join(h.Vars, " or $"))
	var rc []string
	for _, n := range h.Vars {
		if exported[n] {
			rc = append(rc, "$"+n)
		}
	}
	if len(rc) > 0 {
		fix = append(fix, "Your shell files set "+strings.Join(rc, ", ")+", so every new terminal has it: ocluso cleanup --dry-run")
	}
	if envKeys > 0 {
		fix = append(fix, fmt.Sprintf("%s has %s in plain text: cd %s && ocluso convert --dry-run", tilde(envFile), plural(envKeys, "key"), cdArg(dirOf(envFile))))
	}
	return fix
}

// unfilledFix is for a program that has a reference where a key should be.
func unfilledFix(h running.Holder) []string {
	in := ""
	if h.Dir != "" && h.Dir != "/" {
		in = "cd " + cdArg(h.Dir) + " && "
	}
	return []string{"Stop it and start it again as: " + in + "ocluso run -- COMMAND"}
}

func containerFix(c running.Container, envFile string, envKeys int) []string {
	var fix []string
	if envKeys > 0 {
		fix = append(fix, fmt.Sprintf("%s has %s in plain text: cd %s && ocluso convert --dry-run", tilde(envFile), plural(envKeys, "key"), cdArg(dirOf(envFile))))
	}
	switch {
	case !c.Running():
		fix = append(fix, "The key stays in the container's settings until it is removed: docker rm "+shellQuoteIf(c.Name))
	case c.Given:
	case c.Dir != "":
		fix = append(fix, "Recreate it with its keys from ocluso: cd "+shellQuote(tilde(c.Dir))+" && docker compose up -d --force-recreate (after convert, or with ocluso run -- in front)")
	default:
		fix = append(fix, "Recreate it with the key from ocluso: ocluso run -- docker run -e "+strings.Join(c.Vars, " -e ")+" …")
	}
	if c.Running() {
		fix = append(fix, "Docker keeps such a key in the container's settings while it exists. Compose secrets put it in a file under /run/secrets instead")
	}
	return fix
}

// cdArg is dir for the shell, short where that is safe.
func cdArg(dir string) string {
	if t := tilde(dir); strings.HasPrefix(t, "~/") && shellQuoteIf(t[2:]) == t[2:] {
		return t
	}
	return shellQuoteIf(dir)
}

func dirOf(path string) string {
	if i := strings.LastIndexByte(path, '/'); i > 0 {
		return path[:i]
	}
	return "."
}

// dockerContainers asks Docker for its containers, running and stopped, if
// it answers quickly. Docker prints the names of their variables, never the
// values (see running.InspectFormat).
func dockerContainers() ([]running.Container, string) {
	bin, err := dockerPath()
	if err != nil {
		return nil, "not_found"
	}
	ask := func(wait time.Duration, args ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(context.Background(), wait)
		defer cancel()
		c := exec.CommandContext(ctx, bin, args...)
		c.Stdin, c.Stderr = nil, io.Discard
		return c.Output()
	}
	ids, err := ask(dockerWait, "ps", "-a", "-q", "--no-trunc")
	if err != nil {
		return nil, "no_answer"
	}
	list := strings.Fields(string(ids))
	if len(list) == 0 {
		return nil, "checked"
	}
	out, err := ask(10*time.Second, append([]string{"inspect", "--type", "container", "--format", running.InspectFormat}, list...)...)
	cs := running.ParseInspect(out)
	if len(cs) == 0 && err != nil {
		return nil, "unreadable"
	}
	sort.Slice(cs, func(i, j int) bool { return cs[i].Name < cs[j].Name })
	return cs, "checked"
}

func (a *App) printRunningResult(r runningResult) {
	type group struct {
		x    runningProgram
		pids []int
		dirs []string
		fix  []string
	}
	var order []string
	groups := map[string]*group{}
	given := map[string]bool{}
	for _, x := range r.Programs {
		if x.Kind == running.Given {
			given[printable(x.Name)] = true
			continue
		}
		k := programGroup(x)
		g := groups[k]
		if g == nil {
			g = &group{x: x}
			groups[k] = g
			order = append(order, k)
		}
		g.pids = append(g.pids, x.PID)
		if x.Dir != "" && x.Dir != "/" && !contains(g.dirs, x.Dir) {
			g.dirs = append(g.dirs, x.Dir)
		}
		for _, f := range x.Fix {
			if !contains(g.fix, f) {
				g.fix = append(g.fix, f)
			}
		}
	}
	show := func(title string, which func(runningProgram) bool, fixes bool) {
		var gs []*group
		for _, k := range order {
			if which(groups[k].x) {
				gs = append(gs, groups[k])
			}
		}
		if len(gs) == 0 {
			return
		}
		a.printf("%s: %d\n", title, len(gs))
		for _, g := range gs {
			where := ""
			if len(g.dirs) > 0 {
				where = "  in " + printable(tilde(g.dirs[0]))
				if len(g.dirs) > 1 {
					where += fmt.Sprintf(" and %s", plural(len(g.dirs)-1, "other folder"))
				}
			}
			a.printf("  %s  %s  %s%s\n", printable(g.x.Name), pidList(g.pids), strings.Join(append(append([]string{}, g.x.Vars...), unfilledRefs(g.x)...), ", "), where)
			for _, f := range g.fix {
				if fixes || strings.Contains(f, "ocluso convert") {
					a.printf("      %s\n", printable(f))
				}
			}
		}
		a.printf("\n")
	}
	show("Programs holding keys ocluso didn't give them", func(x runningProgram) bool { return x.Kind == running.NotGiven && x.Stored }, true)
	show("Says it came from ocluso, but the log doesn't show it", func(x runningProgram) bool { return x.Kind == running.Claims }, true)
	other := func(x runningProgram) bool { return x.Kind == running.NotGiven && !x.Stored }
	show("Programs with other variables named like a key, which ocluso doesn't keep", other, false)
	for _, k := range order {
		if other(groups[k].x) {
			a.printf("  Often an app's own login for its helpers. If one is your key: ocluso add NAME, then restart the program through ocluso\n\n")
			break
		}
	}
	show("Started without ocluso: they have the text ocluso://… where a key should be", func(x runningProgram) bool { return x.Kind == running.Unfilled }, true)
	if r.Unfilled > 0 {
		a.printf("  From an IDE's run button, put that command in the run configuration, or start the program in the IDE's terminal.\n  A program that never uses those keys can stay as it is.\n\n")
	}
	var mine []string
	n := 0
	for _, c := range r.Containers {
		if c.Given {
			mine = append(mine, printable(c.Name))
			continue
		}
		if n == 0 {
			a.printf("Docker containers holding keys ocluso didn't give them: %d\n", countNotGiven(r.Containers))
		}
		n++
		a.printf("  %s (%s)  %s\n", printable(c.Name), printable(c.State), strings.Join(c.Vars, ", "))
		for _, f := range c.Fix {
			a.printf("      %s\n", printable(f))
		}
	}
	if n > 0 {
		a.printf("\n")
	}
	if r.NotGiven == 0 {
		a.printf("No program or container holds a key that ocluso didn't give it.\n\n")
	}
	if len(given) > 0 {
		a.printf("Got their keys from ocluso, as the log shows: %s\n", strings.Join(keys(given), ", "))
	}
	if len(mine) > 0 {
		a.printf("Containers started through ocluso, as far as the log shows (it doesn't name them): %s. Stopped ones keep the key in their settings until docker rm\n", strings.Join(mine, ", "))
	}
	if len(r.Terminals) > 0 {
		names := map[string]bool{}
		for _, t := range r.Terminals {
			names[printable(strings.TrimPrefix(t.Name, "-"))] = true
		}
		a.printf("Open terminals may still have keys they exported after they started, which can't be seen from outside: %d (%s). For a key you exported by hand: ocluso unset NAME\n",
			len(r.Terminals), strings.Join(keys(names), ", "))
	}
	switch r.Docker {
	case "no_answer":
		a.printf("Docker didn't answer, so its containers weren't checked.\n")
	case "unreadable":
		a.printf("Docker's containers could not be read.\n")
	}
	a.printf("\nNames only, never values, and nothing was changed. Not seen: keys a program read from a file, keys a terminal\nexported after it started, other users' programs, macOS's own (such as /bin/zsh), and containers while Docker isn't running.\n")
}

// unfilledRefs are the variables to show for a program started without
// ocluso; for any other, its keys are what matters.
func unfilledRefs(x runningProgram) []string {
	if x.Kind != running.Unfilled {
		return nil
	}
	return x.Refs
}

func countNotGiven(cs []runningContainer) (n int) {
	for _, c := range cs {
		if !c.Given {
			n++
		}
	}
	return n
}

func pidList(pids []int) string {
	sort.Ints(pids)
	var s []string
	for i, p := range pids {
		if i == 3 {
			return "pid " + strings.Join(s, ", ") + fmt.Sprintf(" and %d more", len(pids)-i)
		}
		s = append(s, fmt.Sprint(p))
	}
	return "pid " + strings.Join(s, ", ")
}

// runningCount is the number the report shows.
func (a *App) runningCount(f *store.File) int { return a.scanRunning(f).NotGiven }
