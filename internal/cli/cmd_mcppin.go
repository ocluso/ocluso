package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/fileview"
	"github.com/DeeAjayi/ocluso/internal/rcscan"
	"github.com/DeeAjayi/ocluso/internal/setup"
)

// mcpPin is one server whose package gets an exact version.
type mcpPin struct {
	Server string `json:"server"`
	File   string `json:"file"`
	From   string `json:"from"`
	To     string `json:"to"`
	// ocluso won't start the changed command until the user approves it.
	NeedsApproval bool `json:"needs_approval"`
}

// pinMCP writes the version npx has now into a server's arguments, so that
// each start runs the same code. It changes that one argument and approves
// nothing.
func (a *App) pinMCP(p *args) error {
	if len(p.pos) != 2 || p.pos[1] == "" {
		return usagef("usage: ocluso mcp-keys pin SERVER [--file FILE] [--dry-run] [--yes] [--json]")
	}
	name := p.pos[1]
	if !p.has("dry-run") {
		if err := a.refuseAgent("changing MCP configs"); err != nil {
			return err
		}
	}
	files, err := mcpFiles(p)
	if err != nil {
		return err
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	type edited struct{ file, before, after string }
	pins, todo := []*mcpPin{}, []edited{}
	pinned, other := "", []string{}
	for i, file := range files {
		if contains(files[:i], file) {
			continue
		}
		b, err := os.ReadFile(file)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			other = append(other, err.Error())
			continue
		}
		cmds, err := setup.MCPCommands(tilde(file), string(b), name)
		if err != nil {
			other = append(other, err.Error())
			continue
		}
		src := string(b)
		for _, c := range cmds {
			cmd, skip := realCommand(c.Argv)
			pkg, ok := launchedPackage(cmd)
			if !ok {
				other = append(other, fmt.Sprintf("%s in %s doesn't download a package at start", name, tilde(file)))
				continue
			}
			if pkg.pinned() {
				pinned = pkg.shown()
				continue
			}
			if c.Reason != "" {
				return fmt.Errorf("%s: %s", printable(tilde(file)), c.Reason)
			}
			to := pkg.pin()
			if to == "" {
				example := ""
				if strings.Contains(pkg.spec, "://") { // it takes a commit, not a version
				} else if pkg.python {
					example = ", such as " + pkg.name + "==1.2.3"
				} else {
					example = ", such as " + pkg.name + "@1.2.3"
				}
				return fmt.Errorf("nothing changed: ocluso doesn't know which version of %s this computer has, and it doesn't ask the network. Write one by hand in %s%s", printable(pkg.shown()), printable(tilde(file)), printable(example))
			}
			i := skip + pkg.at
			if src, err = c.SetArg(src, i, strings.TrimSuffix(c.Argv[i], pkg.spec)+to); err != nil {
				return err
			}
			pin := &mcpPin{Server: name, File: file, From: pkg.spec, To: to}
			if l, ok := c.Launch(src); ok {
				pin.NeedsApproval = len(placeholders(l)) > 0 && !allowedMCP(f, l.Argv, l.Env)
			}
			pins = append(pins, pin)
		}
		if src != string(b) {
			todo = append(todo, edited{file, string(b), src})
		}
	}
	switch {
	case len(pins) > 0:
	case pinned != "":
		if !p.has("json") {
			a.printf("%s already starts an exact version: %s\n", printable(name), printable(pinned))
			return nil
		}
	case len(other) > 0:
		return fmt.Errorf("nothing changed: %s", printable(strings.Join(other, "; ")))
	default:
		return fmt.Errorf("no server called %q in these files (see `ocluso integrations`; another file: --file FILE)", name)
	}
	changes := []mcpFileChange{}
	out := func() error {
		if !p.has("json") {
			return nil
		}
		m := map[string]any{"servers": pins}
		if !a.Agent { // as for move
			m["files"] = changes
		}
		return json.NewEncoder(a.Stdout).Encode(m)
	}
	if !p.has("json") {
		for _, x := range pins {
			a.printf("%s in %s: %s becomes %s\n", printable(x.Server), printable(tilde(x.File)), printable(x.From), printable(x.To))
		}
	}
	if p.has("dry-run") || len(pins) == 0 {
		for _, x := range todo {
			kind := fileview.KindOf(x.file)
			if kind == "" {
				kind = fileview.Config
			}
			changes = append(changes, mcpFileChange{x.file, fileview.Diff(kind, x.before, x.after, knownIn(x.file, x.before))})
		}
		return out()
	}
	if !p.has("yes") {
		if !a.stdinTTY() {
			return errors.New("nothing changed: look at it with --dry-run, then run it again with --yes")
		}
		if !a.confirm("\nQuit the app first: an open one can write its old settings back.\nWrite this version into the file?") {
			return errors.New("aborted; nothing changed")
		}
	}
	var errs []error
	done := []*mcpPin{}
	for _, x := range todo {
		real, err := filepath.EvalSymlinks(x.file)
		if err == nil {
			err = rcscan.ReplaceFile(real, x.before, x.after)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", tilde(x.file), err))
			continue
		}
		for _, y := range pins {
			if y.File == x.file {
				done = append(done, y)
			}
		}
		if c := a.keepChange(x.file, "Wrote the exact version of "+name+"'s package", x.before, x.after, knownIn(x.file, x.after)); c != nil {
			changes = append(changes, mcpFileChange{x.file, c})
		}
		a.audit(audit.Entry{Event: "edit", Via: "cli", Result: "wrote the exact version of MCP server " + name + " in " + x.file})
	}
	pins = done
	if !p.has("json") && len(done) > 0 {
		a.printf("Done. Restart the app.\n")
		for _, x := range done {
			if x.NeedsApproval {
				fix := "ocluso mcp-keys approve"
				if !contains(setup.MCPFiles(config.Home()), x.File) {
					fix += " --file " + shellQuote(x.File)
				}
				a.printf("ocluso won't start the changed server until you approve it: %s\n", fix)
				break
			}
		}
	}
	return errors.Join(append(errs, out())...)
}
