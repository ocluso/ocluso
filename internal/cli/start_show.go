package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/keyring"
	"github.com/DeeAjayi/ocluso/internal/setup"
	"github.com/DeeAjayi/ocluso/internal/store"
	"golang.org/x/term"
)

// What `start` shows: the keys it found, what became of them, and the proof.

// startRow is one key `start` found: where it lies, and who will get it.
type startRow struct{ name, where, to, value string }

func thisComputer() string {
	if runtime.GOOS == "darwin" {
		return "this Mac"
	}
	return "this computer"
}

// mcpApp names the app an MCP settings file belongs to.
func mcpApp(file string) string {
	for _, c := range setup.MCPConfigs(config.Home()) {
		if c.Path == file {
			return c.App
		}
	}
	return filepath.Base(file)
}

// startRows lists the keys that can move. A shell key nobody is known to use
// has a "?" until the user says.
func startRows(ks []*startKey, env *convertPlan, mcp []startMCP) (rows []startRow) {
	for _, k := range ks {
		if k.skip != "" {
			continue
		}
		to := strings.Join(k.commands, ", ")
		if to == "" {
			to = "?"
		}
		if k.asked {
			to = "only `ocluso run`"
		}
		rows = append(rows, startRow{k.Name, fmt.Sprintf("%s:%d", tilde(k.File), k.Line), to, k.Value})
	}
	if env != nil {
		for _, cf := range env.Files {
			for _, c := range cf.Changes {
				if c.Action == "store" || c.Action == "reuse" {
					rows = append(rows, startRow{c.Var, shown(cf.File), firstNonEmpty(env.Start, "this folder's app"), firstNonEmpty(c.value, c.Var)})
				}
			}
		}
	}
	for _, m := range mcp {
		for _, k := range m.srv.Keys {
			rows = append(rows, startRow{printable(k.Name), mcpApp(m.file) + " settings", "MCP server " + printable(m.srv.Name), k.Value})
		}
	}
	return rows
}

// countKeys counts a key that lies in several places once.
func countKeys(rows []startRow) int {
	seen := map[string]bool{}
	for _, r := range rows {
		seen[r.value] = true
	}
	return len(seen)
}

func (a *App) printStartRows(rows []startRow) {
	n, w := 0, 0
	for _, r := range rows {
		n, w = min(max(n, len(r.name)), 32), min(max(w, len(r.where)), 32)
	}
	for _, r := range rows {
		a.printf("  %-*s  %s  → %s\n", n, r.name, a.paint(a.Stdout, red, pad(r.where, w)), r.to)
	}
}

// confirmPlan asks once: "y", or "" for no. "d" lists the settings files
// first. also, when set, is one more way to say yes, answered with "a".
func (a *App) confirmPlan(changes []setup.Change, also string) string {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return ""
	}
	defer tty.Close()
	in := bufio.NewReader(tty)
	for {
		if also != "" { // one more way to say yes: each answer is spelled out
			fmt.Fprintf(tty, "\nGo ahead?  [y] yes   [a] %s   [d] list the settings files   [N] no: ", also)
		} else {
			more := ""
			if len(changes) > 0 {
				more = " (d lists the settings files)"
			}
			fmt.Fprintf(tty, "\nGo ahead?%s [y/N] ", more)
		}
		line, err := in.ReadString('\n')
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "y", "yes":
			return "y"
		case "a":
			if also != "" {
				return "a"
			}
		case "d":
			if err == nil && len(changes) > 0 {
				a.printf("\n")
				a.printSetupSummary(changes, true)
				continue
			}
		}
		return ""
	}
}

// answerFor reads --for NAME=COMMAND,...: who uses a key that no known
// program reads by itself. No command means `ocluso run` only.
func answerFor(opts []string) (map[string][]string, error) {
	out := map[string][]string{}
	for _, o := range opts {
		name, cmds, ok := strings.Cut(o, "=")
		if err := refuseKeyName(name, cmds); err != nil {
			return nil, err
		}
		if !ok || name == "" {
			return nil, usagef("--for takes NAME=COMMAND,... such as --for OPENAI_API_KEY=node")
		}
		out[name] = []string{}
		for _, c := range strings.Split(cmds, ",") {
			if c = strings.TrimSpace(c); c == "" {
				continue
			}
			if _, err := exec.LookPath(c); err != nil || !store.ValidCommandName(c) {
				return nil, fmt.Errorf("there is no command called %s here", printable(c))
			}
			out[name] = append(out[name], c)
		}
	}
	return out, nil
}

// startGuesses are the installed programs that usually run code with a key in it.
func startGuesses() (out []string) {
	for _, c := range []string{"node", "python3", "bun", "deno"} {
		if _, err := exec.LookPath(c); err == nil && len(out) < 3 {
			out = append(out, c)
		}
	}
	return out
}

func guessText() string {
	if g := startGuesses(); len(g) > 0 {
		return " For example " + strings.Join(g, ", ") + "."
	}
	return ""
}

// printResults says what became of each key.
func (a *App) printResults(f *store.File, names []string) {
	for _, v := range a.views(f) {
		if !contains(names, v.Name) {
			continue
		}
		mark, style, state := "✓", green, "stored"
		if c := v.LastCheck; c != nil {
			switch c.Status {
			case "valid":
				state = "works"
				if c.Identity != "" {
					state += ", as " + printable(c.Identity)
				}
			case "invalid":
				mark, style, state = "✗", red, "stored, but its provider rejects it. Replace it: ocluso rotate "+v.Name
			case "error":
				state = "stored; its provider could not be asked. Try later: ocluso check " + v.Name
			}
		}
		if d := v.Health.ExpiresInDays; d != nil && style == green {
			state += ", " + plural(*d, "day") + " left"
		}
		a.printf("%s %-24s %s\n", a.paint(a.Stdout, style, mark), v.Name, state)
	}
}

// showMasked runs a real command that prints a key, and shows what comes out.
// Nothing is shown unless that is exactly the placeholder.
func (a *App) showMasked(f *store.File, names []string) {
	bin, err := selfPath()
	if err != nil || !a.atTerminal() {
		return
	}
	for _, t := range f.Tokens {
		if !contains(names, t.Name) || !keyring.Quiet(firstNonEmpty(t.Store, keyring.PlatformDefault())) || t.KeyFile != nil || len(t.Env) == 0 {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		out, err := exec.CommandContext(ctx, bin, "run", "-t", t.Name, "--", "printenv", t.Env[0]).Output()
		cancel()
		if want := "[REDACTED:" + t.Name + "]"; err == nil && strings.TrimSpace(string(out)) == want {
			a.printf("\nIf a command prints a key, you and your AI agents see this:\n\n  $ printenv %s\n  %s\n", t.Env[0], a.paint(a.Stdout, green, want))
		}
		return
	}
}

// sourcePath is the path of a file to source, right from any folder.
func sourcePath(path string) string {
	if s := tilde(path); regexp.MustCompile(`^[~/][A-Za-z0-9_./-]*$`).MatchString(s) {
		return s
	}
	return shellQuote(path)
}

// firstKey takes a new user's first key: paste it, and ocluso knows the rest.
func (a *App) firstKey(check bool) (string, error) {
	a.printf("\n%s\n", a.paint(a.Stdout, bold, "Add your first key."))
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return "", err
	}
	defer tty.Close()
	value, err := func() (string, error) {
		defer quietInput(tty)()
		fmt.Fprint(tty, "Paste it here (input hidden), or press Enter to skip.\nIs it in 1Password, Vault or another secret manager? Paste its reference, like op://Private/GitHub/token: ")
		b, err := term.ReadPassword(int(tty.Fd()))
		fmt.Fprintln(tty)
		return strings.TrimSpace(string(b)), err
	}()
	if err != nil {
		return "", err
	}
	if value == "" {
		a.printf("Whenever you have one: ocluso add NAME\n")
		return "", nil
	}
	if err := validateValue(value); err != nil {
		return "", err
	}
	if err := a.refuseRetired(value); err != nil {
		return "", err
	}
	f, err := a.load()
	if err != nil {
		return "", err
	}
	d := detectKey(f, value, "")
	name, cmds := d.Name, d.Commands
	switch {
	case d.Source != "":
		a.printf("It stays in %s. Ocluso reads it there each time.\n", d.Source)
	case name != "":
		a.printf("That is a key for %s. Ocluso calls it %s.\n", d.Label, name)
	}
	for in := bufio.NewReader(tty); name == ""; {
		fmt.Fprint(tty, "What should it be called, for example MY_API_KEY? ")
		line, err := in.ReadString('\n')
		line = strings.TrimSpace(line)
		if err != nil || line == "" {
			return "", errors.New("no name, so the key was not stored. Add it with: ocluso add NAME")
		}
		if err := refuseKeyName(line); err != nil {
			return "", err
		}
		if d.Source == "" && strings.Contains(line, value) {
			return "", errors.New("that is the key itself, so nothing was stored. Choose a name: ocluso add NAME")
		}
		if err := validName(line); err != nil {
			a.printf("%v\n", err)
			continue
		}
		name = line
	}
	if kr, err := a.keyring(); d.Source == "" && err == nil && orphan(kr, name, value) {
		return "", fmt.Errorf("your keychain already holds another value called %s that ocluso has no record of, so nothing was stored. Choose another name: ocluso add NAME", name)
	}
	if len(cmds) == 0 {
		a.printf("Which commands use it?%s\n", guessText())
		fmt.Fprint(tty, "Enter = only `ocluso run`: ")
		cmds, _ = a.askCommands()
	}
	if d.Source != "" {
		if err := a.cmdAdd([]string{name, "--from", value, "--for", strings.Join(cmds, ",")}); err != nil {
			return "", err
		}
	} else {
		t := &store.Token{Name: name, Env: []string{store.DefaultEnvName(name)}, Commands: cmds, CreatedAt: a.Now().UTC()}
		if _, _, err := a.storeNewToken(t, value, "", true, "start"); err != nil {
			return "", err
		}
	}
	a.kr = nil
	if check {
		a.checkQuietly([]string{name})
	}
	if f, err = a.load(); err != nil {
		return "", err
	}
	a.printf("\n")
	a.printResults(f, []string{name})
	a.showMasked(f, []string{name})
	if len(cmds) == 0 {
		a.printf("\nUse it: ocluso run -t %s -- COMMAND\n", name)
	} else {
		a.printf("\n%s get%s it from now on.\n", strings.Join(cmds, ", "), map[bool]string{true: "s"}[len(cmds) == 1])
	}
	return name, nil
}

// checkQuietly asks the providers; printResults tells what they said.
func (a *App) checkQuietly(names []string) {
	b := *a
	b.Stdout = nopWriter{}
	b.kr = nil
	if _, err := b.runChecks(names, false, true); err != nil {
		a.eprintf("ocluso: warning: %v\n", err)
	}
}

// startedNames are the keys this run stored or linked, for the list at the end.
func startedNames(f *store.File, names []string, before map[string]bool, env *convertPlan) []string {
	out := slices.Clone(names)
	if env != nil {
		for _, cf := range env.Files {
			for _, c := range cf.Changes {
				if cf.Done && c.Token != "" && (c.Action == "store" || c.Action == "reuse") {
					out = append(out, c.Token)
				}
			}
		}
	}
	for _, n := range mcpNames(f) {
		if !before[n] {
			out = append(out, n)
		}
	}
	return out
}

// mcpNames are the keys MCP servers get through ocluso.
func mcpNames(f *store.File) (out []string) {
	for _, l := range f.Settings.MCP {
		out = append(out, placeholders(l)...)
	}
	return out
}
