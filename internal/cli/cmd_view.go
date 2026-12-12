package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/dotenv"
	"github.com/DeeAjayi/ocluso/internal/fileview"
	"github.com/DeeAjayi/ocluso/internal/setup"
)

const (
	viewMax   = 16 << 20 // bytes of a file that can be viewed; ~/.claude.json has megabytes
	viewLines = 4000     // lines shown at most
	viewNear  = 100      // lines kept around a server in a longer file
)

// fileSpan is a range of lines, both included.
type fileSpan struct {
	From int `json:"from"`
	To   int `json:"to"`
}

// fileShown is a settings file as `ocluso view` shows it: its keys are dots.
type fileShown struct {
	File    string            `json:"file"`
	Kind    fileview.Kind     `json:"kind"`
	Total   int               `json:"total"`           // lines in the file
	Focus   *fileSpan         `json:"focus,omitempty"` // the server asked for
	Lines   []fileview.Line   `json:"lines"`
	Changes []fileview.Record `json:"changes"` // what ocluso changed in it, the newest first
}

// cmdView shows a settings file with its keys blanked out. It is for people:
// an agent has its own ways to read a file, which the guard looks after.
func (a *App) cmdView(in []string) error {
	p, err := parse(in, []spec{{"server", "", kString}, {"folder", "", kString}, {"changes", "", kBool}, {"json", "", kBool}}, false)
	if err != nil {
		return err
	}
	if err := a.refuseAgent("viewing settings files"); err != nil {
		return err
	}
	if len(p.pos) != 1 {
		return usagef("usage: ocluso view FILE [--server NAME] [--changes] [--json]")
	}
	path, err := filepath.Abs(p.pos[0])
	if err != nil {
		return err
	}
	out := fileShown{File: path, Kind: fileview.KindOf(path), Lines: []fileview.Line{}, Changes: fileview.Records(config.ChangesDir(), physical(path))}
	if out.Kind == "" {
		return fmt.Errorf("ocluso can't tell where the keys in %s are, so it doesn't show it. It shows .env files, shell startup files, and settings in JSON, TOML or YAML", printable(tilde(path)))
	}
	src, err := readShown(path)
	gone := errors.Is(err, os.ErrNotExist) && len(out.Changes) > 0
	if err != nil && !gone {
		return err
	}
	blank := fileview.Blank(out.Kind, src, knownIn(path, src))
	out.Total = fileview.Count(src)
	if s := p.str("server"); s != "" {
		if from, to, ok := setup.MCPLines(path, src, s, p.str("folder")); ok {
			out.Focus = &fileSpan{from, to}
		}
	}
	from, to := 0, 0
	if out.Total > viewLines {
		if from, to = 1, viewLines; out.Focus != nil {
			from, to = max(1, out.Focus.From-viewNear), min(out.Focus.To+viewNear, out.Focus.From+viewLines)
		}
	}
	out.Lines = fileview.Lines(blank, from, to)
	if p.has("json") {
		return json.NewEncoder(a.Stdout).Encode(out)
	}
	if p.has("changes") {
		a.printChanges(out)
		return nil
	}
	a.printf("%s\n\n", printable(tilde(path)))
	for _, l := range out.Lines {
		if out.Focus == nil || l.N >= out.Focus.From && l.N <= out.Focus.To {
			a.printf("%5d  %s\n", l.N, l.Text)
		}
	}
	switch {
	case p.str("server") != "" && out.Focus == nil:
		a.eprintf("\nocluso: no server called %s was found in it, so this is the whole file\n", printable(p.str("server")))
	case out.Focus == nil && len(out.Lines) < out.Total:
		a.printf("\nThe first %d of %d lines.\n", len(out.Lines), out.Total)
	}
	if len(out.Changes) > 0 {
		a.printf("\nocluso changed it on %s. What changed: ocluso view %s --changes\n", out.Changes[0].At.Local().Format("2 Jan 2006"), typedPath(path))
	}
	return nil
}

func (a *App) printChanges(v fileShown) {
	if len(v.Changes) == 0 {
		a.printf("No change by ocluso to %s is on record.\n", printable(tilde(v.File)))
		return
	}
	for i, c := range v.Changes {
		if i > 0 {
			a.printf("\n")
		}
		a.printf("%s  %s\n", c.At.Local().Format("2 Jan 2006 15:04"), printable(c.What))
		a.printDiff(c.Change)
	}
}

// printDiff prints the lines that change, with three around them.
func (a *App) printDiff(c *fileview.Change) {
	const ctx = 3
	last := -1
	for i, l := range c.Lines {
		near := false
		for k := max(0, i-ctx); k <= min(len(c.Lines)-1, i+ctx); k++ {
			near = near || c.Lines[k].Op != " "
		}
		if !near {
			continue
		}
		if last >= 0 && i != last+1 {
			a.printf("       …\n")
		}
		last = i
		n := l.New
		if l.Op == "-" {
			n = l.Old
		}
		a.printf("%5d %s %s\n", n, l.Op, l.Text)
	}
}

// readShown reads a file to be shown. A pipe or a device, such as the one a
// password manager puts at .env, is never opened.
func readShown(path string) (string, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not an ordinary file", printable(tilde(path)))
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if fi, err = f.Stat(); err != nil || !fi.Mode().IsRegular() { // swapped since
		return "", fmt.Errorf("%s is not an ordinary file", printable(tilde(path)))
	}
	b, err := io.ReadAll(io.LimitReader(f, viewMax+1))
	switch {
	case err != nil:
		return "", err
	case len(b) > viewMax:
		return "", fmt.Errorf("%s is larger than %d MB", printable(tilde(path)), viewMax>>20)
	case strings.ContainsRune(string(b), 0):
		return "", fmt.Errorf("%s is not a text file", printable(tilde(path)))
	}
	return string(b), nil
}

// knownIn are the values in a file that ocluso's own readers take for keys, to
// be hidden whatever they look like.
func knownIn(path, src string) (out []string) {
	if servers, err := setup.ScanMCP(path); err == nil {
		for _, s := range servers {
			for _, k := range s.Keys {
				out = append(out, k.Value)
			}
		}
	}
	if fileview.KindOf(path) == fileview.Env {
		for _, e := range dotenv.Parse(src) {
			if strings.Contains(e.Value, "\n") {
				out = append(out, e.Value)
			}
		}
	}
	return out
}

// keepChange remembers what ocluso did to a file, with the keys blanked out,
// for `ocluso view FILE --changes`. A failure is not worth failing the change.
func (a *App) keepChange(path, what, before, after string, known []string) *fileview.Change {
	kind := fileview.KindOf(path)
	if kind == "" || before == after {
		return nil
	}
	c := fileview.Diff(kind, before, after, known)
	at := a.Now()
	if at.IsZero() {
		at = time.Now()
	}
	if err := fileview.Save(config.ChangesDir(), fileview.Record{At: at.UTC(), File: physical(path), What: what, Change: c}); err != nil {
		a.eprintf("ocluso: warning: the change to %s was made, but could not be remembered: %v\n", printable(tilde(path)), err)
	}
	return c
}
