package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/keyfile"
	"github.com/DeeAjayi/ocluso/internal/rcscan"
	"github.com/DeeAjayi/ocluso/internal/store"
	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
)

// keepPlan is what `keep` does with one file.
type keepPlan struct {
	*keyfile.Found
	Stored string   `json:"stored,omitempty"` // already in ocluso under this name
	Delete []string `json:"delete"`           // files that go afterwards
	Stubs  []string `json:"stubs,omitempty"`  // SSH: of these, the ones whose place the public half takes
	Stays  string   `json:"stays,omitempty"`  // why a file is not deleted
	data   []byte

	replaces string
}

func (a *App) cmdKeep(in []string) error {
	p, err := parse(in, []spec{{"find", "", kBool}, {"back", "", kString}, {"old", "", kBool}, {"name", "", kString}, {"replace", "", kString}, {"for", "", kMulti}, {"agents", "", kBool}, {"no-agents", "", kBool},
		{"remind", "", kString}, {"leave", "", kBool}, {"stdin", "", kBool}, {"dry-run", "n", kBool}, {"yes", "y", kBool}, {"json", "", kBool}}, false)
	if err != nil {
		return err
	}
	if err := a.refuseAgent("moving a key file"); err != nil {
		return err
	}
	switch {
	case p.has("find"):
		return a.keepFind(p)
	case p.has("back"):
		return a.keepBack(p)
	case len(p.pos) == 0:
		return usagef("usage: ocluso keep FILE...")
	case len(p.pos) > 1 && (p.has("name") || p.has("replace") || p.has("stdin")):
		return usagef("--name, --replace and --stdin go with one file")
	case p.has("agents") && p.has("no-agents"):
		return usagef("choose --agents or --no-agents")
	}
	var plans []*keepPlan
	for _, path := range p.pos {
		pl, err := a.planKeep(path, p)
		if err != nil {
			return err
		}
		plans = append(plans, pl)
	}
	if p.has("dry-run") {
		if p.has("json") {
			return a.printJSON(map[string]any{"files": plans})
		}
		for _, pl := range plans {
			a.printKeep(pl)
		}
		return nil
	}
	var pass struct{ Passphrase, Backup string }
	if p.has("stdin") {
		b, err := io.ReadAll(io.LimitReader(a.Stdin, 64<<10))
		if err != nil || json.Unmarshal(b, &pass) != nil {
			return errors.New(`--stdin expects {"passphrase": "...", "backup": "..."}`)
		}
	}
	for _, pl := range plans {
		if !p.has("yes") {
			a.printKeep(pl)
			if !a.stdinTTY() || !a.confirm("Do this?") {
				return errors.New("nothing was changed")
			}
		}
		if err := a.keep(pl, p, pass.Passphrase, pass.Backup); err != nil {
			return err
		}
	}
	return nil
}

func (a *App) printJSON(v any) error {
	enc := json.NewEncoder(a.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// planKeep looks at one file and decides, changing nothing.
func (a *App) planKeep(path string, p *args) (*keepPlan, error) {
	typed, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	abs := typed
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		abs = real
	}
	fd, b, err := keyfile.Read(abs)
	if err != nil {
		return nil, errors.New(printable(err.Error()))
	}
	switch {
	case fd == nil && keyfile.PGP(abs):
		return nil, pgpKey(path, abs)
	case fd == nil:
		return nil, fmt.Errorf("%s is not a key file ocluso knows. For a key that is one line of text: ocluso add NAME", printable(tilde(abs)))
	case fd.Kind == keyfile.SSH && fd.Several:
		return nil, fmt.Errorf("%s holds several private keys. Put each into a file of its own first", printable(tilde(abs)))
	case fd.Kind == keyfile.AWS && strings.Contains(fd.More, "several"):
		return nil, fmt.Errorf("%s holds the keys of several AWS users. Add the ones you need with: ocluso add NAME", printable(tilde(abs)))
	}
	// The same file again, next to it.
	if near, err := keyfile.Scan(filepath.Dir(abs)); err == nil {
		for _, n := range near {
			if n.Sum == fd.Sum {
				for _, c := range append(n.Copies, n.Path) {
					if c != abs {
						fd.Copies = append(fd.Copies, c)
					}
				}
			}
		}
	}
	pl := &keepPlan{Found: fd, Delete: []string{}, data: b}
	f, err := a.load()
	if err != nil {
		return nil, err
	}
	pl.Stored = storedAs(f, fd)
	if r := p.str("replace"); r != "" {
		t := f.Get(r)
		switch {
		case t == nil:
			return nil, noToken(f, r)
		case t.SSH() || fd.Kind == keyfile.SSH:
			return nil, fmt.Errorf("you need the old SSH key to put the new one on your servers. Take the new one in under its own name (ocluso keep %s), and delete %s when nothing needs it", typedPath(path), r)
		case t.KeyFile == nil || t.KeyFile.Kind != fd.Kind:
			return nil, fmt.Errorf("%s is not the same kind of key as this file (%s)", r, fd.Label)
		case pl.Stored != "":
			return nil, fmt.Errorf("this file is already in ocluso, as %s", pl.Stored)
		}
		fd.Name, pl.replaces = r, r
	} else if n := p.str("name"); n != "" && pl.Stored == "" {
		if err := errors.Join(refuseKeyName(n), validName(n)); err != nil {
			return nil, usagef("%v", err)
		}
		if f.Get(n) != nil {
			return nil, fmt.Errorf("%s already exists. Choose another name, or see: ocluso help keep", n)
		}
		fd.Name = n
	} else if fd.Kind != keyfile.AWS {
		base := fd.Name
		for i := 2; f.Get(fd.Name) != nil; i++ {
			fd.Name = fmt.Sprintf("%s%s%d", base, map[bool]string{true: "-", false: "_"}[fd.Kind == keyfile.SSH], i)
		}
	}
	if p.has("leave") {
		pl.Stays = "you asked to leave it"
		return pl, nil
	}
	if fd.More != "" {
		pl.Stays = fd.More
		return pl, nil
	}
	for _, x := range append([]string{abs}, fd.Copies...) {
		names := []string{x}
		if x == abs && typed != abs {
			names = append(names, typed)
		}
		by := mentions(names)
		fd.UsedBy = append(fd.UsedBy, by...)
		linked := x == abs && typed != abs
		if fd.Kind == keyfile.SSH {
			// The public half in its place is all that ssh needs there. Without any
			// file, `ssh -i` forgets the key altogether.
			if x == abs || len(by) > 0 {
				pl.Stubs = append(pl.Stubs, x)
			}
		} else if linked || len(by) > 0 {
			pl.Stays = tilde(firstNonEmpty(strings.Join(by[:min(1, len(by))], ""), typed)) + " still points at " + filepath.Base(x)
			continue
		}
		pl.Delete = append(pl.Delete, x)
	}
	return pl, nil
}

func exists(p string) bool { _, err := os.Lstat(p); return err == nil }

// storedAs is the name under which ocluso already has this key, or "".
func storedAs(f *store.File, fd *keyfile.Found) string {
	for _, t := range f.Tokens {
		if k := t.KeyFile; k != nil && (k.Sum == fd.Sum || fd.Print != "" && k.Print == fd.Print) {
			return t.Name
		}
	}
	return ""
}

// mentions returns the settings files that name one of paths.
func mentions(paths []string) (out []string) {
	home := config.Home()
	var forms []string
	for _, p := range paths {
		forms = append(forms, p)
		for _, h := range []string{home, realPath(home)} {
			if rest, ok := strings.CutPrefix(p, h+"/"); ok {
				forms = append(forms, h+"/"+rest, home+"/"+rest, "~/"+rest, "$HOME/"+rest, "${HOME}/"+rest, "%d/"+rest)
			}
		}
	}
	texts := sshTexts()
	for _, f := range append(rcscan.Files(home), filepath.Join(home, ".aws", "config"), filepath.Join(home, ".gitconfig"), filepath.Join(home, ".config", "git", "config")) {
		if b, err := os.ReadFile(f); err == nil {
			texts = append(texts, sshText{f, string(b)})
		}
	}
	for _, t := range texts {
		for _, x := range forms {
			if namesPath(t.text, x) {
				out = append(out, t.path)
				break
			}
		}
	}
	return out
}

func realPath(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return p
}

// namesPath finds path in text, but not as the start of a longer name.
func namesPath(text, path string) bool {
	for rest := text; ; {
		i := strings.Index(rest, path)
		if i < 0 {
			return false
		}
		rest = rest[i+len(path):]
		if rest == "" || !strings.ContainsAny(rest[:1], "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") && !strings.HasPrefix(rest, ".p") {
			return true
		}
	}
}

func (a *App) printKeep(pl *keepPlan) {
	a.printf("%s\n  %s", printable(tilde(pl.Path)), pl.Label)
	if pl.ID != "" {
		a.printf(" %s", printable(pl.ID))
	}
	if pl.Ends != nil {
		a.printf(", runs out %s", pl.Ends.Local().Format("2 January 2006"))
	} else if pl.Kind != keyfile.AWS {
		a.printf(", no end date in the file")
	}
	a.printf("\n")
	switch {
	case pl.Stored != "":
		a.printf("  ocluso already has it as %s\n", pl.Stored)
	case pl.replaces != "":
		a.printf("  takes the place of %s. The file before stays in ocluso: ocluso keep --back %s --old\n", pl.replaces, pl.replaces)
	case pl.Kind == keyfile.SSH:
		a.printf("  goes into ocluso as %s. ssh and git then ask ocluso to sign; no program gets the key\n", pl.Name)
		if !sshOn() {
			a.printf("  adds a few lines to ~/.ssh/config (undo: ocluso ssh off)\n")
		}
	case pl.Kind == keyfile.AWS:
		a.printf("  goes into ocluso as AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY\n")
	default:
		a.printf("  goes into ocluso as %s, off-limits to AI agents unless you add --agents\n", pl.Name)
	}
	for _, d := range pl.Delete {
		if contains(pl.Stubs, d) {
			a.printf("  leaves only its public half in %s\n", printable(tilde(d)))
			continue
		}
		a.printf("  deletes %s\n", printable(tilde(d)))
	}
	if pl.Stays != "" {
		a.printf("  stays on disk: %s\n", printable(pl.Stays))
	}
}

// askPassphrase reads a passphrase from the terminal.
func (a *App) askPassphrase(q string) (string, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return "", errors.New("no terminal to ask on")
	}
	defer tty.Close()
	defer quietInput(tty)()
	fmt.Fprint(tty, q)
	b, err := term.ReadPassword(int(tty.Fd()))
	fmt.Fprintln(tty)
	return string(b), err
}

// keep stores one file, proves that it can be used, and only then deletes it.
func (a *App) keep(pl *keepPlan, p *args, passphrase, backup string) error {
	if pl.Kind == keyfile.AWS {
		return a.keepAWS(pl, p)
	}
	what := fileBox{File: pl.data}
	info := &store.KeyFile{Kind: pl.Kind, Label: pl.Label, File: filepath.Base(pl.Path), From: pl.Path, ID: pl.ID, Binary: pl.Binary, Sum: pl.Sum}
	isSSH := pl.Kind == keyfile.SSH
	if isSSH {
		out, pub, err := keyfile.Unlock(pl.data, passphrase)
		if errors.Is(err, keyfile.ErrPassphrase) && passphrase == "" && !p.has("stdin") && a.stdinTTY() {
			if passphrase, err = a.askPassphrase("Passphrase of " + printable(filepath.Base(pl.Path)) + ": "); err != nil {
				return err
			}
			out, pub, err = keyfile.Unlock(pl.data, passphrase)
		}
		if errors.Is(err, keyfile.ErrPassphrase) {
			return exitError{exitErr, "ocluso: " + map[bool]string{true: "this key has a passphrase, which ocluso needs once", false: "that is not the key's passphrase"}[passphrase == ""] + ". Nothing was changed."}
		}
		if err != nil {
			return fmt.Errorf("%s: %s", printable(tilde(pl.Path)), printable(err.Error()))
		}
		what.Sign, info.Pub, info.Print = out, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))), ssh.FingerprintSHA256(pub)
		if backup == "" && pl.Stored == "" && !p.has("stdin") && !p.has("yes") && a.stdinTTY() {
			a.printf("A spare copy with a passphrase helps if your keychain is ever lost. Any ssh can read it.\n")
			for again := "-"; backup != again; {
				if backup, err = a.askPassphrase("Passphrase for the spare copy (Enter for none): "); err != nil || backup == "" {
					break
				}
				if again, err = a.askPassphrase("The same again: "); err != nil {
					break
				}
				if again != backup {
					a.printf("Those were different.\n")
				}
			}
			if err != nil {
				return err
			}
		}
	}
	// From here on alone: another `keep` could choose the same name.
	unlock, err := keepLock()
	if err != nil {
		return err
	}
	defer unlock()
	f, err := a.load()
	if err != nil {
		return err
	}
	pl.Print = info.Print
	pl.Stored = storedAs(f, pl.Found)
	name := pl.Name
	switch {
	case pl.Stored != "":
		name = pl.Stored
		t := f.Get(name)
		k, err := a.openBox(t, t.KeyFile.Box) // it may be the only good copy
		if err != nil {
			return fmt.Errorf("ocluso has this key as %s, but can't open it, so the file was left alone: %w", name, err)
		}
		if !isSSH && !bytes.Equal(k.File, pl.data) || isSSH && !bytes.Equal(k.Sign, what.Sign) && !sameSSH(k.Sign, info.Pub) {
			return fmt.Errorf("ocluso has %s, but it is not the same as this file, which was left alone", name)
		}
	case pl.replaces != "":
		if err := a.replaceKeyFile(name, what, info, pl); err != nil {
			return err
		}
	default:
		t := &store.Token{Name: name, Env: []string{firstNonEmpty(pl.Env, store.DefaultEnvName(name))}, Commands: p.multi("for"), CreatedAt: a.Now().UTC(), KeyFile: info,
			AgentDenied: p.has("no-agents") || !isSSH && !p.has("agents")}
		for _, c := range t.Commands {
			if !store.ValidCommandName(c) {
				return usagef("invalid command name %q", c)
			}
		}
		if isSSH && len(t.Commands) > 0 {
			return usagef("--for is not for SSH keys: ssh and git use them by themselves")
		}
		if pl.Ends != nil {
			t.ExpiresAt, t.ExpirySource = pl.Ends, "file"
		}
		if r := p.str("remind"); r != "" {
			d, err := parseDays(r)
			if err != nil {
				return usagef("%v", err)
			}
			t.RotateEveryDays = d
		}
		if f.Conflict(t) != nil { // a second service account: under a variable of its own
			t.Env = []string{store.DefaultEnvName(name)}
		}
		if err := f.Conflict(t); err != nil {
			return err
		}
		if err := a.storeKeyFile(t, what); err != nil {
			return err
		}
	}
	if (pl.Stored != "" || pl.replaces != "") && (p.has("agents") || p.has("no-agents")) {
		if err := a.update(func(f *store.File) error {
			if t := f.Get(name); t != nil {
				t.AgentDenied, t.AgentsAllowed = p.has("no-agents"), nil
			}
			return nil
		}); err != nil {
			return err
		}
	}
	var warn []string
	if isSSH {
		if backup != "" {
			if err := a.spareSSH(name, what.Sign, backup, pl.Path); err != nil {
				return fmt.Errorf("%s is in ocluso, but the spare copy could not be written, so the file was left alone: %s", name, printable(err.Error()))
			}
		}
		if err := a.sshSwitchOn(); err != nil {
			return fmt.Errorf("%s is in ocluso, but ssh can't reach it there, so the file was left alone: %w", name, err)
		}
		if h := sshElsewhere(append([]string{pl.Path}, pl.Copies...)); h != "" && len(pl.Delete) > 0 {
			pl.Delete, pl.Stays = nil, "the host "+h+" in ~/.ssh/config uses this key with another IdentityAgent. Take that line out, then run this again"
		}
		if err := signThroughOcluso(info.Pub, append([]string{pl.Path}, pl.Copies...)); err != nil && len(pl.Delete) > 0 {
			pl.Delete, pl.Stays = nil, "git signs your commits with it, and could not be told to ask ocluso: "+err.Error()
		}
		if len(pl.Delete) > 0 && !dropFromAgents(info.Pub) {
			warn = append(warn, "Your other SSH agent still has this key, so programs can use it there without ocluso. Remove it there too.")
		}
	}
	gone := a.deleteKept(pl, info.Pub)
	if len(gone) > 0 {
		a.countRemoved([]string{name})
	}
	if p.has("json") {
		return a.printJSON(map[string]any{"name": name, "deleted": gone, "stays": pl.Stays, "warnings": append([]string{}, warn...)})
	}
	a.printf("%s is in ocluso.", name)
	if len(gone) > 0 {
		a.printf(" %s gone from disk.", map[bool]string{true: "The key is", false: "The key and its copies are"}[len(gone) == 1])
	}
	a.printf("\n")
	if pl.Stays != "" {
		a.printf("  Still on disk: %s\n", printable(pl.Stays))
	}
	for _, w := range warn {
		a.printf("  %s\n", w)
	}
	if isSSH {
		a.printf("  ssh and git use it by themselves. Put the file back any time: ocluso keep --back %s\n", name)
	} else {
		a.printf("  Use it: ocluso run -t %s -- COMMAND {}   ({} becomes the path of a temporary copy)\n", name)
	}
	if len(gone) > 0 {
		a.printf("  Time Machine or your browser may still have a copy.\n")
	}
	return nil
}

func sameSSH(private []byte, pub string) bool {
	_, p, err := keyfile.Unlock(private, "")
	return err == nil && strings.TrimSpace(string(ssh.MarshalAuthorizedKey(p))) == pub
}

// deleteKept deletes what the plan says, if it is still what was looked at.
func (a *App) deleteKept(pl *keepPlan, pub string) []string {
	gone := []string{}
	for _, d := range pl.Delete {
		if now, _, err := keyfile.Read(d); err != nil || now == nil || now.Sum != pl.Sum {
			a.eprintf("ocluso: warning: %s changed just now and was left alone\n", printable(tilde(d)))
			continue
		}
		err := error(nil)
		if contains(pl.Stubs, d) && pub != "" {
			err = replaceFile(d, []byte(pub+"\n"))
		} else {
			err = os.Remove(d)
		}
		if err != nil {
			a.eprintf("ocluso: warning: not deleted: %s\n", printable(err.Error()))
			continue
		}
		gone = append(gone, d)
	}
	return gone
}

// replaceKeyFile gives t a new box. The one before stays until the next time.
func (a *App) replaceKeyFile(name string, k fileBox, info *store.KeyFile, pl *keepPlan) error {
	kr, err := a.keyring()
	if err != nil {
		return err
	}
	key, err := kr.Fetch(name)
	if err != nil {
		return err
	}
	b, err := json.Marshal(k)
	if err != nil {
		return err
	}
	info.Box = newBox(name)
	if err := keyfile.WriteBox(boxPath(info.Box), key, name, b); err != nil {
		return err
	}
	now, older := a.Now().UTC(), ""
	if err := a.update(func(f *store.File) error {
		t := f.Get(name)
		if t == nil || t.KeyFile == nil {
			return noToken(f, name)
		}
		older, info.Old = t.KeyFile.Old, t.KeyFile.Box
		t.KeyFile, t.Cleaned = info, false
		t.Renew(now)
		if t.ExpiresAt, t.ExpirySource = pl.Ends, ""; pl.Ends != nil {
			t.ExpirySource = "file"
		}
		return nil
	}); err != nil {
		os.Remove(boxPath(info.Box))
		return err
	}
	if err := a.proveKept(name, k); err != nil {
		return err
	}
	if older != "" {
		os.Remove(boxPath(older))
	}
	a.audit(audit.Entry{Event: "rotate", Via: "cli", Tokens: []string{name}})
	return nil
}

// keepAWS stores the two halves of an AWS key as ordinary keys.
func (a *App) keepAWS(pl *keepPlan, p *args) error {
	unlock, err := keepLock()
	if err != nil {
		return err
	}
	defer unlock()
	f, err := a.load()
	if err != nil {
		return err
	}
	names := []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"}
	for i, n := range names {
		t := &store.Token{Name: n, Env: []string{n}}
		if err := f.Conflict(t); err != nil || f.Get(n) != nil {
			return fmt.Errorf("you already have an AWS key in ocluso, so nothing was changed. To replace it: ocluso rotate %s", n)
		}
		if err := validateValue(pl.AWSKeys[i]); err != nil {
			return err
		}
	}
	for i, n := range names {
		t := &store.Token{Name: n, Env: []string{n}, Commands: p.multi("for"), CreatedAt: a.Now().UTC(), AgentDenied: p.has("no-agents")}
		if _, _, err := a.storeNewToken(t, pl.AWSKeys[i], "", true, "cli"); err != nil {
			return err
		}
	}
	if err := keyfile.SyncDir(config.Dir()); err != nil {
		return err
	}
	gone := a.deleteKept(pl, "")
	if len(gone) > 0 {
		a.countRemoved(names[1:])
	}
	if p.has("json") {
		return a.printJSON(map[string]any{"name": names[1], "deleted": gone, "stays": pl.Stays, "warnings": []string{}})
	}
	a.printf("%s and %s are in ocluso.", names[0], names[1])
	if pl.Stays != "" {
		a.printf(" The file stays: %s.", pl.Stays)
	} else if len(gone) > 0 {
		a.printf(" The file is gone.")
	}
	a.printf("\n")
	return nil
}

// spareSSH writes a copy with a passphrase next to where the key was.
func (a *App) spareSSH(name string, data []byte, passphrase, path string) error {
	b, err := keyfile.Lock(data, passphrase)
	if err != nil {
		return err
	}
	p := path + keyfile.BackupSuffix
	if exists(p) {
		return fmt.Errorf("%s already exists", tilde(p))
	}
	if err := os.WriteFile(p, b, 0o600); err != nil {
		return err
	}
	return a.update(func(f *store.File) error {
		if t := f.Get(name); t.SSH() {
			t.KeyFile.Backup = p
		}
		return nil
	})
}

// replaceFile puts data in path's place in one step, readable by the user only.
func replaceFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".ocluso-*") // 0600, as ssh wants it
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	if err = errors.Join(err, tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// isPub reports whether path holds nothing but a public SSH key.
func isPub(path string) bool {
	b, err := os.ReadFile(path)
	if err != nil || bytes.Contains(b, []byte("PRIVATE KEY")) {
		return false
	}
	_, _, _, rest, err := ssh.ParseAuthorizedKey(b)
	return err == nil && len(bytes.TrimSpace(rest)) == 0
}

// keepBack writes a key file back to disk, for life without ocluso.
func (a *App) keepBack(p *args) error {
	if !a.stdinTTY() && !p.has("yes") {
		return errors.New("this writes the key in plain text, so it needs a terminal, or --yes")
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	name := p.str("back")
	t := f.Get(name)
	if t == nil {
		return noToken(f, name)
	}
	if t.KeyFile == nil {
		return fmt.Errorf("%s is not a key file", name)
	}
	if err := copyRefused(t, ""); err != nil {
		return err
	}
	box := t.KeyFile.Box
	if p.has("old") {
		if box = t.KeyFile.Old; box == "" {
			return fmt.Errorf("%s has not been replaced, so there is no older file", name)
		}
		if len(p.pos) == 0 {
			return usagef("say where the old file should go: ocluso keep --back %s --old FILE", name)
		}
	}
	to := t.KeyFile.From
	if len(p.pos) == 1 {
		if to, err = filepath.Abs(p.pos[0]); err != nil {
			return err
		}
		if fi, err := os.Stat(to); err == nil && fi.IsDir() {
			to = filepath.Join(to, filepath.Base(t.KeyFile.File))
		}
	} else if len(p.pos) > 1 {
		return usagef("usage: ocluso keep --back NAME [FILE]")
	}
	a.askFor = "ocluso keep --back " + name
	k, err := a.openBox(t, box)
	if err != nil {
		return err
	}
	if exists(to) && !(t.SSH() && isPub(to)) {
		return fmt.Errorf("%s already exists. Say where else: ocluso keep --back %s FILE", printable(tilde(to)), name)
	}
	if err := replaceFile(to, k.File); err != nil {
		return errors.New(printable(err.Error()))
	}
	a.audit(audit.Entry{Event: "copy", Via: "cli", Tokens: []string{name}, Result: "written to " + tilde(to)})
	if p.has("json") {
		return a.printJSON(map[string]any{"name": name, "path": to})
	}
	a.printf("Wrote %s in plain text. ocluso keeps its copy too; to delete that: ocluso rm %s\n", printable(tilde(to)), name)
	return nil
}

// keepFind lists key files that lie around: downloads, and SSH keys that any
// program could copy.
func (a *App) keepFind(p *args) error {
	dirs := p.pos
	if len(dirs) == 0 {
		dirs = []string{filepath.Join(config.Home(), ".ssh"), filepath.Join(config.Home(), "Downloads")}
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	type item struct {
		*keyfile.Found
		Stored string  `json:"stored,omitempty"`
		Use    *sshUse `json:"use,omitempty"`
	}
	out, closed, texts := []item{}, []string{}, sshTexts()
	for _, d := range dirs {
		found, err := keyfile.Scan(d)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			closed = append(closed, d)
		}
		for _, x := range found {
			it := item{x, storedAs(f, x), nil}
			if x.Kind == keyfile.SSH {
				u := usesOf(x.Path, texts)
				for _, c := range x.Copies {
					u = u.with(usesOf(c, texts))
				}
				it.Use = &u
				if fi, err := os.Stat(x.Path); err == nil && fi.ModTime().Before(x.Added) {
					x.Added = fi.ModTime() // a key that came along from another computer is older than its file here
				}
			}
			out = append(out, it)
		}
	}
	if p.has("json") {
		return a.printJSON(map[string]any{"files": out, "unreadable": closed})
	}
	for _, d := range closed {
		a.printf("%s could not be read. macOS may have to allow your terminal to.\n", tilde(d))
	}
	if len(out) == 0 {
		a.printf("No key files found in %s.\n", strings.Join(tildes(dirs), " or "))
		return nil
	}
	var rows [][]cell
	for _, x := range out {
		state := cell{"any program can read it", yellow}
		if x.Stored != "" {
			state = cell{"also in ocluso as " + x.Stored, yellow}
		} else if x.Locked {
			state = cell{"has a passphrase", ""}
		}
		ends := "no end date"
		if x.Ends != nil {
			ends = "runs out " + fmtDate(x.Ends)
		}
		rows = append(rows, []cell{{printable(tilde(x.Path)), ""}, {x.Label, ""}, state, {ends, dim}, {ago(x.Added, time.Now()), dim}})
	}
	a.table([]string{"FILE", "WHAT", "", "ENDS", "FROM"}, rows)
	a.printf("\nTake one in: ocluso keep FILE\n")
	return nil
}

// pgpKey says where a PGP private key is best kept. gpg guards its own keys
// with a passphrase, and moves them to a card with keytocard (see "OpenPGP Key
// Management" in the GnuPG manual), so ocluso would only add a second copy.
func pgpKey(typed, abs string) error {
	f := printable(shellQuoteIf(typed))
	return fmt.Errorf("%s is a PGP private key. ocluso doesn't keep these: gpg keeps them better. Do one of these:\n"+
		"  - Keep it in gpg's keyring, with a passphrase: gpg --import %s, then gpg --edit-key KEYID and type passwd, then delete the file. gpg --list-secret-keys shows KEYID\n"+
		"  - Keep it offline: move the file to a drive you keep unplugged. gpg --export-secret-keys --armor KEYID writes such a copy again\n"+
		"  - Put it on a hardware key, such as a YubiKey: import it, then gpg --edit-key KEYID and type keytocard. It can't be read back from the card, so keep an offline copy first",
		printable(tilde(abs)), f)
}

func tildes(l []string) (out []string) {
	for _, p := range l {
		out = append(out, tilde(p))
	}
	return out
}
