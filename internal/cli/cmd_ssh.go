package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/ocluso/ocluso/internal/config"
)

// ssh finds ocluso through a few lines in ~/.ssh/config. They only count while
// `ocluso _ssh-ready` says that ocluso's agent is there, so without ocluso ssh
// works as if they weren't.

const sshBegin, sshEnd = "# >>> ocluso >>> keys kept in ocluso. Undo: ocluso ssh off", "# <<< ocluso <<<"

// withoutBlock takes ocluso's lines out of a config. It refuses a file in which
// they were cut up by hand, because what is between them may be the user's.
func withoutBlock(text string) (string, error) {
	var out []string
	in := false
	for _, l := range strings.SplitAfter(text, "\n") {
		begin, end := strings.HasPrefix(l, "# >>> ocluso >>>"), strings.HasPrefix(l, "# <<< ocluso <<<")
		if begin && in || end && !in {
			return "", errSSHCut
		}
		if !in && !begin {
			out = append(out, l)
		}
		in = (in || begin) && !end
	}
	if in {
		return "", errSSHCut
	}
	return strings.Join(out, ""), nil
}

var errSSHCut = errors.New("ocluso's lines in ~/.ssh/config are incomplete. Delete what is left of them (from \"# >>> ocluso\" to \"# <<< ocluso\"), then try again")

func sshConfig() string { return filepath.Join(config.Home(), ".ssh", "config") }
func sshSocket() string { return filepath.Join(config.Dir(), "ssh.sock") }
func sshNotes() string  { return filepath.Join(config.Dir(), "ssh.json") }

// sshSettings is what was true before ocluso came in.
type sshSettings struct {
	Upstream string `json:"upstream,omitempty"` // the agent ssh was told to ask for every host, such as 1Password's; "none": no agent
}

func readSSHNotes() (s sshSettings) {
	if b, err := os.ReadFile(sshNotes()); err == nil {
		_ = json.Unmarshal(b, &s)
	}
	return s
}

func sshOn() bool {
	b, err := os.ReadFile(sshConfig())
	return err == nil && strings.Contains("\n"+string(b), "\n# >>> ocluso >>>")
}

func (a *App) cmdSSH(in []string) error {
	if len(in) > 0 && contains([]string{"new", "add", "test", "use", "sign", "unadd"}, in[0]) {
		return a.sshWork(in[0], in[1:])
	}
	p, err := parse(in, []spec{{"json", "", kBool}, {"yes", "y", kBool}}, false)
	if err != nil {
		return err
	}
	if len(p.pos) > 1 {
		return usagef("usage: ocluso ssh [on | off]")
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	var held []string
	for _, t := range f.Tokens {
		if t.SSH() {
			held = append(held, t.Name)
		}
	}
	switch strings.Join(p.pos, "") {
	case "on":
		if err := a.refuseAgent("changing ~/.ssh/config"); err != nil {
			return err
		}
		if err := a.sshSwitchOn(); err != nil {
			return err
		}
		a.printf("ssh and git ask ocluso for the SSH keys it keeps.\n")
		return nil
	case "off":
		if err := a.refuseAgent("changing ~/.ssh/config"); err != nil {
			return err
		}
		if len(held) > 0 && !p.has("yes") {
			return fmt.Errorf("ocluso holds %s, and ssh could not use %s any more. First put it back (ocluso keep --back %s), or add --yes", shorten(held, 4), map[bool]string{true: "it", false: "them"}[len(held) == 1], held[0])
		}
		if err := editSSHConfig(func(s string) string { return s }, nil); err != nil {
			return err
		}
		stopSSHAgent()
		dropSigning()
		os.Remove(sshNotes())
		a.printf("Took ocluso out of ~/.ssh/config.\n")
		return nil
	case "":
	default:
		return usagef("usage: ocluso ssh [on | off]")
	}
	if p.has("json") {
		return a.printJSON(map[string]any{"on": sshOn(), "keys": append([]string{}, held...)})
	}
	if len(held) == 0 {
		a.printf("ocluso holds no SSH keys yet. See yours: ocluso keep --find   Take one in: ocluso keep ~/.ssh/id_ed25519\n")
		return nil
	}
	var rows [][]cell
	for _, n := range held {
		t := f.Get(n)
		rows = append(rows, []cell{{n, ""}, {t.KeyFile.Print, dim}, {ago(t.LastRotated(), a.Now()), ""}, {firstNonEmpty(t.AgentAccess(), "agents can use it"), ""}})
	}
	a.table([]string{"KEY", "FINGERPRINT", "ADDED", "AI AGENTS"}, rows)
	if !sshOn() {
		a.printf("\nssh is not connected, so it can't use them. Connect it: ocluso ssh on\n")
	}
	return nil
}

// sshLines are ocluso's lines. "Match all" ends the part that depends on ocluso.
func sshLines() (string, error) {
	self, err := selfPath()
	if err != nil {
		return "", err
	}
	switch {
	case strings.ContainsAny(self+sshSocket(), "\"'%\n\\"):
		return "", errors.New("the path of ocluso, or of its folder, has a character that ssh can't take")
	case strings.HasPrefix(self, "/Volumes/") || strings.Contains(self, "/AppTranslocation/"):
		return "", errors.New("this ocluso runs from a place that goes away. Install it first (the app belongs in Applications)")
	case len(sshSocket()) > 100:
		return "", fmt.Errorf("the folder %s has too long a path for an SSH agent", tilde(config.Dir()))
	}
	return fmt.Sprintf("%s\nMatch exec \"'%s' _ssh-ready\"\n  IdentityAgent \"%s\"\nMatch all\n%s\n", sshBegin, self, sshSocket(), sshEnd), nil
}

// sshSwitchOn adds ocluso's lines to ~/.ssh/config, or brings them up to date,
// and makes sure that ssh then really asks ocluso.
func (a *App) sshSwitchOn() error {
	block, err := sshLines()
	if err != nil {
		return err
	}
	if err := config.EnsureDir(); err != nil {
		return err
	}
	before := func(text string) error { // what ssh does without ocluso
		v := sshValue(text, "identityagent", sshProbe)
		if v == "SSH_AUTH_SOCK" || v == sshSocket() {
			v = ""
		}
		b, _ := json.Marshal(sshSettings{Upstream: v})
		return os.WriteFile(sshNotes(), b, 0o600)
	}
	asks := func(text string) error {
		if v := sshValue(text, "identityagent", sshProbe); v != sshSocket() {
			return fmt.Errorf("another setting decides which agent ssh asks (IdentityAgent %s)", printable(v))
		}
		return nil
	}
	err = editSSHConfig(func(s string) string { return placeLines(s, block) }, asks, before)
	if err != nil && !errors.Is(err, errSSHCut) { // an included file may set it for every host
		if e := editSSHConfig(func(s string) string { return block + s }, asks, before); e == nil {
			return nil
		}
	}
	return err
}

// placeLines puts block at the end, so that everything the user says about a
// host wins. If an IdentityAgent is set for every host, block goes just before
// that: what is said about single hosts above it still wins.
func placeLines(text, block string) string {
	lines := strings.SplitAfter(text, "\n")
	start, every := 0, true
	for i, l := range lines {
		f := strings.Fields(strings.Replace(l, "=", " ", 1))
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		switch strings.ToLower(f[0]) {
		case "host", "match":
			start, every = i, len(f) == 2 && (f[1] == "*" || strings.EqualFold(f[1], "all"))
		case "identityagent":
			if every {
				return strings.Join(lines[:start], "") + block + strings.Join(lines[start:], "")
			}
		}
	}
	if text != "" && !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	return text + block
}

const sshProbe = "ocluso-probe.invalid"

// sshValues asks ssh itself what it would do for host with this config.
func sshValues(text, key, host string) (out []string) {
	tmp, err := os.CreateTemp("", "ocluso-ssh-*")
	if err != nil {
		return nil
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.WriteString(text)
	if errors.Join(err, tmp.Close()) != nil {
		return nil
	}
	b, err := exec.Command("ssh", "-F", tmp.Name(), "-G", "--", host).Output()
	if err != nil {
		return nil
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, key+" "); ok {
			out = append(out, untilde(strings.Trim(v, `"`)))
		}
	}
	return out
}

func sshValue(text, key, host string) string {
	if v := sshValues(text, key, host); len(v) > 0 {
		return v[0]
	}
	return ""
}

func untilde(p string) string {
	if rest, ok := strings.CutPrefix(p, "~/"); ok {
		return filepath.Join(config.Home(), rest)
	}
	return p
}

type sshText struct{ path, text string }

// sshTexts returns ~/.ssh/config and the files it includes.
func sshTexts() (out []sshText) {
	seen := map[string]bool{}
	var read func(string, int)
	read = func(path string, depth int) {
		if seen[path] || depth > 8 || len(out) > 200 {
			return
		}
		seen[path] = true
		b, err := os.ReadFile(path)
		if err != nil {
			return
		}
		out = append(out, sshText{path, string(b)})
		for _, l := range strings.Split(string(b), "\n") {
			f := strings.Fields(strings.Replace(l, "=", " ", 1))
			if len(f) < 2 || !strings.EqualFold(f[0], "include") {
				continue
			}
			for _, g := range f[1:] {
				if g = untilde(strings.Trim(g, `"`)); !filepath.IsAbs(g) {
					g = filepath.Join(config.Home(), ".ssh", g)
				}
				more, _ := filepath.Glob(g)
				for _, m := range more {
					read(m, depth+1)
				}
			}
		}
	}
	read(sshConfig(), 0)
	return out
}

// sshElsewhere returns a host that uses one of these key files but asks
// another agent than ocluso, or "".
func sshElsewhere(paths []string) string {
	all := sshTexts()
	if len(all) == 0 {
		return ""
	}
	var hosts []string
	agents := 0
	for _, t := range all {
		for _, l := range strings.Split(t.text, "\n") {
			f := strings.Fields(strings.Replace(l, "=", " ", 1))
			if len(f) < 2 {
				continue
			}
			if strings.EqualFold(f[0], "identityagent") {
				agents++
			}
			for _, h := range f[1:] {
				if strings.EqualFold(f[0], "host") && !strings.ContainsAny(h, "*?!\"") {
					hosts = append(hosts, h)
				}
			}
		}
	}
	if agents < 2 { // only ocluso's
		return ""
	}
	for _, h := range hosts[:min(len(hosts), 100)] {
		if sshValue(all[0].text, "identityagent", h) == sshSocket() {
			continue
		}
		for _, v := range sshValues(all[0].text, "identityfile", h) {
			if contains(paths, realPath(v)) {
				return h
			}
		}
	}
	return ""
}

// editSSHConfig rewrites the file without ocluso's lines, changed by fn. A
// link (dotfiles) stays a link. Each check sees a text first: ok the new one,
// before the one without ocluso.
func editSSHConfig(fn func(string) string, ok func(string) error, before ...func(string) error) error {
	if err := config.EnsureDir(); err != nil {
		return err
	}
	l, err := os.OpenFile(filepath.Join(config.Dir(), "ssh-config.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer l.Close() // one change at a time
	if err := syscall.Flock(int(l.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	path := sshConfig()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	path = realPath(path)
	mode := os.FileMode(0o600)
	old, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if fi, err := os.Stat(path); err == nil {
		mode = fi.Mode().Perm()
	}
	plain, err := withoutBlock(string(old))
	if err != nil {
		return err
	}
	for _, f := range before {
		if err := f(plain); err != nil {
			return err
		}
	}
	now := fn(plain)
	if ok != nil {
		if err := ok(now); err != nil {
			return err
		}
	}
	if now == string(old) {
		return nil
	}
	if b, err := os.ReadFile(path); string(b) != string(old) || err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("~/.ssh/config was changed by another program just now, so it was left alone. Try again")
	}
	if err := replaceFile(path, []byte(now)); err != nil {
		return err
	}
	return os.Chmod(path, mode)
}

// healSSH brings the lines up to date when the ocluso they name is gone, as
// after an upgrade or a move.
func (a *App) healSSH() {
	b, err := os.ReadFile(sshConfig())
	if err != nil || a.Agent {
		return
	}
	_, rest, ok := strings.Cut(string(b), "Match exec \"'")
	bin, _, ok2 := strings.Cut(rest, "' _ssh-ready")
	if ok && ok2 && !exists(bin) {
		_ = a.sshSwitchOn()
	}
}

// Git signs commits with ssh-keygen, which doesn't read ~/.ssh/config. This
// small program stands in for it and lets it ask ocluso.

func signProgram() string { return filepath.Join(config.Dir(), "ssh-keygen") }

func gitGlobal(args ...string) string {
	b, _ := exec.Command("git", append([]string{"config", "--global"}, args...)...).Output()
	return strings.TrimSpace(string(b))
}

// signThroughOcluso sets that up if git signs with this key.
func signThroughOcluso(pub string, paths []string) error {
	key := gitGlobal("--get", "user.signingkey")
	if key == "" || gitGlobal("--get", "gpg.format") != "ssh" || gitGlobal("--get", "gpg.ssh.program") != "" {
		return nil
	}
	at := realPath(strings.TrimSuffix(untilde(key), ".pub"))
	literal := strings.Fields(strings.TrimPrefix(key, "key::"))
	if !contains(paths, at) && !(len(literal) > 1 && strings.Contains(pub, literal[1])) {
		return nil
	}
	if err := writeSignProgram(); err != nil {
		return err
	}
	gitGlobal("gpg.ssh.program", signProgram())
	if gitGlobal("--get", "gpg.ssh.program") != signProgram() {
		return errors.New("git's settings could not be changed")
	}
	return nil
}

func writeSignProgram() error {
	if _, err := sshLines(); err != nil { // the same rules for paths
		return err
	}
	self, err := selfPath()
	if err != nil {
		return err
	}
	script := fmt.Sprintf("#!/bin/sh\n# git signs commits through this, so that ocluso's SSH agent is asked.\nif '%s' _ssh-ready $$; then SSH_AUTH_SOCK='%s'; export SSH_AUTH_SOCK; fi\nexec ssh-keygen \"$@\"\n", self, sshSocket())
	if err := replaceFile(signProgram(), []byte(script)); err != nil {
		return err
	}
	return os.Chmod(signProgram(), 0o700)
}

func dropSigning() {
	if gitGlobal("--get", "gpg.ssh.program") == signProgram() {
		gitGlobal("--unset", "gpg.ssh.program")
	}
	os.Remove(signProgram())
}
