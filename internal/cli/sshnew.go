package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ocluso/ocluso/internal/audit"
	"github.com/ocluso/ocluso/internal/config"
	"github.com/ocluso/ocluso/internal/keyfile"
	"github.com/ocluso/ocluso/internal/store"
	"golang.org/x/crypto/ssh"
)

// SSH keys that ocluso makes itself. The private half is never a plain file:
// it goes from memory into its box. What ssh's and git's settings name is the
// public half, ~/.ssh/ocluso-NAME.pub.
//
//	ssh new       make one
//	ssh add       put its public half on a server, next to what is there
//	ssh test      sign in with it and nothing else
//	ssh use       name it in ~/.ssh/config, in place of another if asked to
//	ssh sign      let git sign commits with it
//	ssh unadd     take an old key off a server, signed in with the new one

// sshTo is where a key is used: "github.com", "web", "me@web.example.com:2222".
type sshTo struct {
	user, host, port string
	git              bool // everybody logs in there as "git"
}

var sshToRe = regexp.MustCompile(`^(?:([A-Za-z0-9_][A-Za-z0-9_.-]*)@)?([A-Za-z0-9][A-Za-z0-9_.-]*)(?::([0-9]{1,5}))?$`)

func parseTo(s string) (sshTo, error) {
	m := sshToRe.FindStringSubmatch(s)
	if m == nil {
		return sshTo{}, usagef("that is not a place to log in to. Write it like github.com or me@web.example.com")
	}
	to := sshTo{user: m[1], host: m[2], port: m[3]}
	if slices.Contains([]string{"github.com", "gitlab.com", "bitbucket.org"}, to.host) && (to.user == "" || to.user == "git") {
		to.user, to.git = "git", true
	}
	return to, nil
}

func (t sshTo) args() (out []string) {
	if t.user != "" {
		out = append(out, "-l", t.user)
	}
	if t.port != "" {
		out = append(out, "-p", t.port)
	}
	return append(out, "--", t.host)
}

// ownConfig makes ssh read this home's config. By itself it goes by the user
// database, which only differs from $HOME in tests and odd setups.
func ownConfig() []string {
	if u, err := user.Current(); err == nil && realPath(u.HomeDir) == realPath(config.Home()) {
		return nil
	}
	if exists(sshConfig()) {
		return []string{"-F", sshConfig()}
	}
	return []string{"-F", "/dev/null"}
}

// sshSays asks ssh what it would do for to, as lists of values by option.
func sshSays(to sshTo, conf []string) map[string][]string {
	cmd := exec.Command("ssh", append(append(append([]string{}, conf...), "-G"), to.args()...)...)
	cmd.Env = append(os.Environ(), sshProbing+"=1")
	b, err := cmd.Output()
	if err != nil {
		return nil
	}
	out := map[string][]string{}
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(l, " "); ok {
			out[k] = append(out[k], v)
		}
	}
	return out
}

func first(l []string) string {
	if len(l) == 0 {
		return ""
	}
	return l[0]
}

// githubHost is GitHub's published host key, so that a first login doesn't
// have to ask whether to trust whoever answers.
const githubHost = "github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n"

// onlyWith runs ssh to a place with one key and no other way in. It goes the
// way the user's settings go (address, port, jump hosts).
func (a *App) onlyWith(t *store.Token, to sshTo, command string) (out, log string, err error) {
	says := sshSays(to, ownConfig())
	if says == nil {
		return "", "", errors.New("ssh does not accept that address, or its settings have a mistake. See: ssh -G " + to.host)
	}
	block, err := sshLines()
	if err != nil {
		return "", "", err
	}
	dir, err := os.MkdirTemp("", "ocluso-ssh-*")
	if err != nil {
		return "", "", err
	}
	defer os.RemoveAll(dir)
	pub, known := filepath.Join(dir, "key.pub"), filepath.Join(dir, "known")
	conf := "Host " + to.host + "\n"
	set := func(k, v string) {
		if v != "" && v != "none" {
			conf += "  " + k + " " + v + "\n"
		}
	}
	set("HostName", first(says["hostname"]))
	set("User", first(says["user"]))
	set("Port", first(says["port"]))
	set("HostKeyAlias", first(says["hostkeyalias"]))
	set("UserKnownHostsFile", first(says["userknownhostsfile"]))
	set("StrictHostKeyChecking", first(says["stricthostkeychecking"]))
	if hops := first(says["proxyjump"]); hops != "" && hops != "none" {
		// A jump host is the user's own business: it gets their settings, not these.
		via, err := viaJump(hops)
		if err != nil {
			return "", "", err
		}
		set("ProxyCommand", via)
	} else {
		set("ProxyCommand", first(says["proxycommand"]))
	}
	conf += fmt.Sprintf("  IdentityFile \"%s\"\n  IdentitiesOnly yes\n  GlobalKnownHostsFile /etc/ssh/ssh_known_hosts \"%s\"\n", pub, known) + block
	if err := errors.Join(os.WriteFile(pub, []byte(t.KeyFile.Pub+"\n"), 0o600), os.WriteFile(known, []byte(githubHost), 0o600), os.WriteFile(filepath.Join(dir, "config"), []byte(conf), 0o600)); err != nil {
		return "", "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second) // Touch ID may have to ask
	defer cancel()
	// A jump host's ssh writes to the same stderr, so this one gets a log of its own.
	own := filepath.Join(dir, "log")
	args := []string{"-F", filepath.Join(dir, "config"), "-E", own, "-T", "-o", "BatchMode=yes", "-o", "PreferredAuthentications=publickey", "-o", "ControlPath=none", "-o", "ClearAllForwardings=yes", "-o", "ConnectTimeout=12", "-o", "LogLevel=VERBOSE", "--", to.host}
	if command != "" {
		args = append(args, command)
	}
	cmd := exec.CommandContext(ctx, "ssh", args...)
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &limited{&o, 64 << 10}, &limited{&e, 64 << 10}
	err = cmd.Run()
	b, _ := os.ReadFile(own)
	return o.String() + "\n" + e.String(), string(b[:min(len(b), 64<<10)]), err
}

var hopRe = regexp.MustCompile(`^(?:ssh://)?(?:([^@\s'"]+)@)?(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9_.-]+)(?::([0-9]+))?/?$`)

// viaJump is the ProxyCommand for a ProxyJump setting. It runs in the user's
// shell, so the brackets are quoted: zsh takes them for a pattern.
func viaJump(hops string) (string, error) {
	cmd := "ssh"
	for _, c := range ownConfig() {
		cmd += " " + shellQuote(c)
	}
	last := hops
	if i := strings.LastIndex(hops, ","); i > 0 {
		cmd, last = cmd+" -J "+shellQuote(hops[:i]), hops[i+1:]
	}
	m := hopRe.FindStringSubmatch(last)
	if m == nil || strings.HasPrefix(m[2], "-") {
		return "", errors.New("the jump host in your SSH settings can't be read: " + printable(last))
	}
	if m[1] != "" {
		cmd += " -l " + shellQuote(m[1])
	}
	if m[3] != "" {
		cmd += " -p " + m[3]
	}
	return cmd + " -W '[%h]:%p' -- " + strings.Trim(m[2], "[]"), nil
}

// limited keeps the first n bytes and drops the rest.
type limited struct {
	w io.Writer
	n int
}

func (l *limited) Write(p []byte) (int, error) {
	if k := min(len(p), l.n); k > 0 {
		l.n -= k
		_, _ = l.w.Write(p[:k])
	}
	return len(p), nil
}

var (
	sshInRe = regexp.MustCompile(`(?m)^Authenticated to .* using "publickey"`)
	hiRe    = regexp.MustCompile(`(?m)(?:^|\s)(?:Hi |Welcome to GitLab, @|logged in as )([A-Za-z0-9][A-Za-z0-9_/.-]*)`)
)

// letIn reports whether the host itself accepted the key. An older ssh may mix
// a jump host's log into its own, but ends with 255 if it got no further.
func letIn(log string, err error) bool {
	var exit *exec.ExitError
	if err != nil && (!errors.As(err, &exit) || exit.ExitCode() == 255 || exit.ExitCode() < 0) {
		return false
	}
	return sshInRe.MatchString(log)
}

// whyNot says in a line why a login failed.
func whyNot(log string, to sshTo) string {
	low := strings.ToLower(log)
	switch {
	case strings.Contains(low, "host key verification failed"):
		return "this Mac doesn't know " + to.host + " yet, or it changed. Log in once in a terminal, and check what ssh asks"
	case strings.Contains(low, "permission denied"), strings.Contains(low, "too many authentication failures"):
		return to.host + " doesn't accept the new key yet"
	case strings.Contains(low, "could not resolve"):
		return "there is no " + to.host + " on this network"
	case strings.Contains(low, "timed out"), strings.Contains(low, "refused"), strings.Contains(low, "unreachable"), strings.Contains(low, "no route"):
		return to.host + " doesn't answer"
	}
	lines := strings.Split(strings.TrimSpace(log), "\n")
	return firstNonEmpty(printable(lines[len(lines)-1]), "ssh could not log in")
}

// heldSSH finds an SSH key ocluso holds.
func (a *App) heldSSH(name string) (*store.Token, error) {
	f, err := a.load()
	if err != nil {
		return nil, err
	}
	t := f.Get(name)
	if t == nil {
		return nil, noToken(f, name)
	}
	if !t.SSH() {
		return nil, fmt.Errorf("%s is not an SSH key", name)
	}
	return t, nil
}

// What settings name is the private file's path, KeyFile.From. There is no
// private file: ssh finds the public half next to it (or in its place, for a
// key that `keep` took in) and asks ocluso. If the file is ever put back, the
// same settings go on working.

func madeHere(t *store.Token) bool { return filepath.Base(t.KeyFile.From) == "ocluso-"+t.Name }

func holdsPub(path string, t *store.Token) bool {
	b, err := os.ReadFile(path)
	return err == nil && isPub(path) && strings.Contains(string(b), strings.Fields(t.KeyFile.Pub)[1])
}

// pubFile is the file with the public half, for tools that want that.
func pubFile(t *store.Token) string {
	if holdsPub(t.KeyFile.From, t) {
		return t.KeyFile.From
	}
	return t.KeyFile.From + ".pub"
}

// needPub makes sure it is there.
func needPub(t *store.Token) (string, error) {
	p := pubFile(t)
	if holdsPub(p, t) {
		return p, nil
	}
	if exists(p) {
		return "", fmt.Errorf("%s is there already and holds something else", tilde(p))
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return "", err
	}
	return p, replaceFile(p, []byte(t.KeyFile.Pub+" ocluso-"+t.Name+"\n"))
}

// sshSpecs are the options of each verb. One that a verb would ignore, above
// all --dry-run, has to be refused.
var sshSpecs = map[string][]spec{
	"new":   {{"name", "", kString}, {"no-agents", "", kBool}, {"stdin", "", kBool}, {"json", "", kBool}},
	"add":   {{"batch", "", kBool}, {"json", "", kBool}},
	"test":  {{"json", "", kBool}},
	"use":   {{"instead-of", "", kString}, {"dry-run", "n", kBool}, {"yes", "y", kBool}, {"json", "", kBool}},
	"sign":  {{"dry-run", "n", kBool}, {"yes", "y", kBool}, {"json", "", kBool}},
	"unadd": {{"key", "", kString}, {"yes", "y", kBool}, {"json", "", kBool}},
}

// sshWork is `ocluso ssh new` and the steps after it.
func (a *App) sshWork(verb string, in []string) error {
	if err := a.refuseAgent("making or placing an SSH key"); err != nil {
		return err
	}
	p, err := parse(in, sshSpecs[verb], false)
	if err != nil {
		return err
	}
	want := map[string]int{"new": 1, "add": 2, "test": 2, "use": 2, "sign": 1, "unadd": 2}[verb]
	if len(p.pos) != want && !(verb == "new" && len(p.pos) == 0) {
		return usagef("usage: ocluso ssh %s", map[string]string{"new": "new [NAME]", "add": "add NAME HOST", "test": "test NAME HOST", "use": "use NAME HOST [--instead-of FILE]", "sign": "sign NAME", "unadd": "unadd NAME HOST --key FILE"}[verb])
	}
	if verb == "new" {
		return a.sshNew(p)
	}
	t, err := a.heldSSH(p.pos[0])
	if err != nil {
		return err
	}
	if verb == "sign" {
		return a.sshSign(t, p)
	}
	to, err := parseTo(p.pos[1])
	if err != nil {
		return err
	}
	switch verb {
	case "add":
		return a.sshAdd(t, to, p)
	case "test":
		return a.sshTest(t, to, p)
	case "use":
		return a.sshUseFor(t, to, p)
	}
	return a.sshUnadd(t, to, p)
}

func (a *App) sshNew(p *args) error {
	name := firstNonEmpty(firstNonEmpty(p.str("name"), strings.Join(p.pos, "")), "ssh-key")
	if err := errors.Join(refuseKeyName(name), validName(name)); err != nil {
		return usagef("%v", err)
	}
	var pass struct{ Backup string }
	if p.has("stdin") {
		b, err := io.ReadAll(io.LimitReader(a.Stdin, 64<<10))
		if err != nil || json.Unmarshal(b, &pass) != nil {
			return errors.New(`--stdin expects {"backup": "..."}`)
		}
	}
	// Whatever can go wrong should, before there is a key.
	if _, err := sshLines(); err != nil {
		return err
	}
	if b, err := os.ReadFile(sshConfig()); err == nil {
		if _, err := withoutBlock(string(b)); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	unlock, err := keepLock()
	if err != nil {
		return err
	}
	defer unlock()
	f, err := a.load()
	if err != nil {
		return err
	}
	for base, i := name, 2; f.Get(name) != nil || exists(filepath.Join(config.Home(), ".ssh", "ocluso-"+name)) || exists(filepath.Join(config.Home(), ".ssh", "ocluso-"+name+".pub")) || exists(filepath.Join(config.Home(), ".ssh", "ocluso-"+name+keyfile.BackupSuffix)); i++ {
		name = fmt.Sprintf("%s-%d", base, i)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	block, err := ssh.MarshalPrivateKey(key, "ocluso-"+name)
	if err != nil {
		return err
	}
	signer, err := ssh.NewPublicKey(key.Public())
	if err != nil {
		return err
	}
	b := pem.EncodeToMemory(block)
	t := &store.Token{Name: name, Env: []string{store.DefaultEnvName(name)}, CreatedAt: a.Now().UTC(), AgentDenied: p.has("no-agents")}
	from := filepath.Join(config.Home(), ".ssh", "ocluso-"+name)
	sum := sha256.Sum256(b)
	t.KeyFile = &store.KeyFile{Kind: keyfile.SSH, Label: "SSH key", File: filepath.Base(from), From: from, Sum: hex.EncodeToString(sum[:]), Pub: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer))), Print: ssh.FingerprintSHA256(signer)}
	if err := f.Conflict(t); err != nil {
		return err
	}
	if err := a.storeKeyFile(t, fileBox{File: b, Sign: b}); err != nil {
		return err
	}
	path, err := needPub(t)
	if err != nil {
		return err
	}
	warn := "" // the key is there now: an error would make the user make another
	if pass.Backup != "" {
		if err := a.spareSSH(name, b, pass.Backup, from); err != nil {
			warn = "the spare copy could not be written: " + printable(err.Error())
		}
	}
	if err := a.sshSwitchOn(); err != nil {
		warn = "ssh can't reach it yet: " + err.Error()
	}
	if p.has("json") {
		return a.printJSON(map[string]any{"name": name, "pub": t.KeyFile.Pub + " ocluso-" + name, "file": path, "warning": warn})
	}
	if warn != "" {
		a.eprintf("ocluso: warning: %s\n", warn)
	}
	a.printf("Made %s. The private half was never a plain file. The public half:\n\n%s ocluso-%s\n\n", name, t.KeyFile.Pub, name)
	a.printf("GitHub:    paste it at https://github.com/settings/ssh/new, then: ocluso ssh test %s github.com\nA server:  ocluso ssh add %s me@server\nThen:      ocluso ssh use %s HOST      Commits: ocluso ssh sign %s\n", name, name, name, name)
	return nil
}

// sshAdd signs in the way the user does today and adds the new key's line.
func (a *App) sshAdd(t *store.Token, to sshTo, p *args) error {
	line := t.KeyFile.Pub + " ocluso-" + t.Name
	blob := strings.Fields(t.KeyFile.Pub)[1]
	// For sh, whatever the login shell is. No single quotes in here.
	remote := "exec sh -c 'umask 077; d=$HOME/.ssh; f=$d/authorized_keys; mkdir -p \"$d\" && touch \"$f\" || exit 3; if ! grep -qF " + blob + " \"$f\"; then if [ -s \"$f\" ] && [ -n \"$(tail -c 1 \"$f\")\" ]; then echo >> \"$f\"; fi; echo \"" + line + "\" >> \"$f\"; fi; grep -qF " + blob + " \"$f\" && echo ocluso-added'"
	args := ownConfig()
	batch := p.has("batch") || !a.stdinTTY()
	if batch {
		args = append(args, "-o", "BatchMode=yes", "-o", "ConnectTimeout=12")
	}
	cmd := exec.Command("ssh", append(append(append(args, "-T", "-o", "ClearAllForwardings=yes"), to.args()...), remote)...)
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &limited{&o, 4 << 10}, &limited{&e, 16 << 10}
	if !batch {
		cmd.Stdin, cmd.Stderr = a.Stdin, a.Stderr
	}
	err := cmd.Run()
	if !strings.Contains(o.String(), "ocluso-added") {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() != 255 || err == nil {
			return fmt.Errorf("%s let you in, but its list of keys could not be changed. Add the public half there yourself", to.host)
		}
		if batch {
			return fmt.Errorf("could not log in to %s without asking you something. In a terminal: ocluso ssh add %s %s", to.host, t.Name, p.pos[1])
		}
		return fmt.Errorf("the key was not added to %s", to.host)
	}
	a.audit(audit.Entry{Event: "edit", Via: "cli", Tokens: []string{t.Name}, Result: "public half added to " + to.host})
	if p.has("json") {
		return a.printJSON(map[string]any{"added": true})
	}
	a.printf("%s accepts %s now. Check it: ocluso ssh test %s %s\n", to.host, t.Name, t.Name, p.pos[1])
	return nil
}

func (a *App) sshTest(t *store.Token, to sshTo, p *args) error {
	out, log, err := a.onlyWith(t, to, map[bool]string{true: "", false: "true"}[to.git])
	if err != nil && !errors.As(err, new(*exec.ExitError)) {
		return err
	}
	ok, who := letIn(log, err), ""
	if m := hiRe.FindStringSubmatch(out); ok && m != nil {
		who = m[1]
	}
	if p.has("json") {
		why := ""
		if !ok {
			why = whyNot(log+"\n"+out, to)
		}
		return a.printJSON(map[string]any{"ok": ok, "as": who, "why": why})
	}
	if !ok {
		return errors.New(whyNot(log+"\n"+out, to))
	}
	a.printf("%s lets you in with %s%s.\n", to.host, t.Name, map[bool]string{true: ", as " + who}[who != ""])
	return nil
}

// sshUseFor names the key for a host in ~/.ssh/config.
func (a *App) sshUseFor(t *store.Token, to sshTo, p *args) error {
	old := ""
	if o := p.str("instead-of"); o != "" {
		abs, err := filepath.Abs(untilde(o))
		if err != nil {
			return err
		}
		old = abs
	}
	file := tilde(t.KeyFile.From)
	if err := sameLogin(to); err != nil {
		return err
	}
	block, err := sshLines()
	if err != nil {
		return err
	}
	var plan []string
	second := false // the old key stays as a second choice
	edit := func(text string) string {
		out, pl := editHost(text, to, file, old)
		plan = pl
		return placeLines(out, block)
	}
	same := func(f, want string) bool {
		return want != "" && realPath(strings.TrimSuffix(f, ".pub")) == realPath(strings.TrimSuffix(want, ".pub"))
	}
	ok := func(text string) error {
		files := sshValues(text, "identityfile", to.host)
		if len(files) == 0 || !same(files[0], t.KeyFile.From) {
			return fmt.Errorf("another part of your SSH settings, or a file they include, decides which key ssh tries first for %s. Put this there yourself: IdentityFile %s", to.host, file)
		}
		if v := sshValue(text, "identityagent", to.host); v != sshSocket() {
			return fmt.Errorf("your SSH settings give %s an IdentityAgent of its own (%s), so ssh would not ask ocluso. Take that line out first", to.host, printable(v))
		}
		second = slices.ContainsFunc(files[1:], func(f string) bool { return same(f, old) })
		return nil
	}
	if p.has("dry-run") {
		b, err := os.ReadFile(sshConfig())
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		plain, err := withoutBlock(string(b))
		if err != nil {
			return err
		}
		if err := ok(edit(plain)); err != nil {
			return err
		}
		if p.has("json") {
			return a.printJSON(map[string]any{"changes": append([]string{}, plan...), "second": second})
		}
		a.printf("%s\n", strings.Join(plan, "\n"))
		return nil
	}
	if _, err := needPub(t); err != nil {
		return err
	}
	if !p.has("yes") {
		b, _ := os.ReadFile(sshConfig())
		plain, _ := withoutBlock(string(b))
		edit(plain)
		a.printf("~/.ssh/config:\n\n%s\n\n", strings.Join(plan, "\n"))
		if !a.stdinTTY() || !a.confirm("Change it?") {
			return errors.New("nothing was changed")
		}
	}
	if err := a.sshSwitchOn(); err != nil { // notes the agent used before
		return err
	}
	if err := editSSHConfig(edit, ok); err != nil {
		return err
	}
	a.audit(audit.Entry{Event: "edit", Via: "cli", Tokens: []string{t.Name}, Result: "used for " + to.host + " in ~/.ssh/config"})
	still := []string{} // hosts that go on using the old key
	if old != "" {
		still = append(still, usesOf(strings.TrimSuffix(old, ".pub"), sshTexts()).Hosts...)
	}
	if p.has("json") {
		return a.printJSON(map[string]any{"changes": append([]string{}, plan...), "second": second, "still": still})
	}
	a.printf("ssh uses %s for %s.\n", t.Name, to.host)
	if len(still) > 0 {
		a.printf("%s is still used for %s, so keep it until you have replaced it there too.\n", printable(tilde(old)), strings.Join(still, ", "))
	}
	if second {
		a.printf("If that fails it still tries %s, which a setting for several hosts names.\n", printable(tilde(old)))
	}
	return nil
}

// sameLogin refuses an address that logs in differently from what the user's
// settings say for that host: the key was tried for one login, and the change
// would count for another.
func sameLogin(to sshTo) error {
	if to.git {
		return nil
	}
	says := sshSays(sshTo{host: to.host}, ownConfig())
	me, _ := user.Current()
	has := hasPart(to.host)
	u, port := first(says["user"]), first(says["port"])
	if to.user != "" && u != to.user && (has || me == nil || u != me.Username) {
		return fmt.Errorf("in your SSH settings, %s logs in as %s, not as %s. Use the name your settings have: %s", to.host, printable(u), to.user, to.host)
	}
	if to.port != "" && port != to.port && (has || port != "22") {
		return fmt.Errorf("in your SSH settings, %s has port %s, not %s", to.host, printable(port), to.port)
	}
	return nil
}

// sshField splits a line of ssh's settings into its keyword and value.
func sshField(l string) (key, value string) {
	l = strings.TrimSpace(l)
	i := strings.IndexAny(l, " \t=")
	if i <= 0 || strings.HasPrefix(l, "#") {
		return "", ""
	}
	value = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l[i:]), "="))
	if !strings.HasPrefix(value, `"`) {
		if c := strings.Index(value, " #"); c >= 0 {
			value = strings.TrimSpace(value[:c])
		}
	} else if e := strings.Index(value[1:], `"`); e >= 0 && !strings.Contains(value[e+2:], `"`) {
		value = value[1 : e+1]
	}
	return strings.ToLower(l[:i]), value
}

func sshHosts(value string) (out []string) {
	for _, h := range strings.Fields(value) {
		out = append(out, strings.Trim(h, `"`))
	}
	return out
}

// hasPart reports whether ~/.ssh/config names this host.
func hasPart(host string) bool {
	b, _ := os.ReadFile(sshConfig())
	for _, l := range strings.Split(string(b), "\n") {
		if k, v := sshField(l); k == "host" && slices.Contains(sshHosts(v), host) {
			return true
		}
	}
	return false
}

// editHost names file as the first key for one host, and for no other. A part
// that is about this host alone is changed in place, and old's line gives way.
// Out of a part about several named hosts, this one gets a copy of its own.
// Otherwise it gets a new part, before all others, so that it counts.
func editHost(text string, to sshTo, file, old string) (out string, plan []string) {
	nl := "\n"
	if strings.Contains(text, "\r\n") {
		nl = "\r\n"
	}
	lines := strings.Split(strings.TrimSuffix(strings.ReplaceAll(text, "\r\n", "\n"), "\n"), "\n")
	if text == "" {
		lines = nil
	}
	finish := func(l []string) string { return strings.Join(l, nl) + nl }
	is := func(v, path string) bool {
		clean := func(p string) string {
			return realPath(untilde(strings.TrimSuffix(strings.ReplaceAll(p, "%d", config.Home()), ".pub")))
		}
		return path != "" && clean(v) == clean(path)
	}
	firstPart := len(lines)
	for i := range lines {
		k, v := sshField(lines[i])
		if k != "host" && k != "match" {
			continue
		}
		firstPart = min(firstPart, i)
		hosts := sshHosts(v)
		if k != "host" || !slices.Contains(hosts, to.host) {
			continue
		}
		end := i + 1
		for ; end < len(lines); end++ {
			if k, _ := sshField(lines[end]); k == "host" || k == "match" {
				break
			}
		}
		names := func(l string) bool { k, v := sshField(l); return k == "identityfile" && is(v, old) }
		rest := otherServers(text, to.host, hosts)
		alone := len(rest) == 0 // or only more names for the same login
		if !alone && !slices.ContainsFunc(lines[i+1:end], names) {
			break // a part of its own, in front, does it
		}
		part, indent, placed := []string{}, "  ", false
		plan = []string{"  " + strings.TrimSpace(lines[i])}
		for _, l := range lines[i+1 : end] {
			k, v := sshField(l)
			if k != "" {
				indent = l[:len(l)-len(strings.TrimLeft(l, " \t"))]
			}
			if k == "identityfile" {
				mine, gone := is(v, file), is(v, old)
				if !placed {
					part, placed = append(part, indent+"IdentityFile "+file), true
					if !mine {
						plan = append(plan, "+   IdentityFile "+file)
					}
				}
				if gone && !mine {
					plan = append(plan, "-   "+strings.TrimSpace(l))
				}
				if mine || gone {
					continue
				}
			}
			part = append(part, l)
		}
		if !placed {
			part = append([]string{indent + "IdentityFile " + file}, part...)
			plan = append(plan, "+   IdentityFile "+file)
		}
		if alone {
			return finish(slices.Concat(lines[:i+1], part, lines[end:])), plan
		}
		for len(part) > 0 && strings.TrimSpace(part[len(part)-1]) == "" {
			part = part[:len(part)-1]
		}
		plan[0] = "+ Host " + to.host + " (as before, in a part of its own)"
		plan = append(plan, "  Host "+strings.Join(rest, " ")+" (unchanged)")
		return finish(slices.Concat(lines[:i], []string{"Host " + to.host}, part, []string{"", "Host " + strings.Join(rest, " ")}, lines[i+1:])), plan
	}
	mine := []string{"Host " + to.host}
	if to.user != "" {
		mine = append(mine, "  User "+to.user)
	}
	if to.port != "" {
		mine = append(mine, "  Port "+to.port)
	}
	mine = append(mine, "  IdentityFile "+file)
	plan = nil
	for _, l := range mine {
		plan = append(plan, "+ "+l)
	}
	if firstPart < len(lines) {
		mine = append(mine, "")
	} else if len(lines) > 0 {
		mine = append([]string{""}, mine...)
	}
	return finish(slices.Concat(lines[:firstPart], mine, lines[firstPart:])), plan
}

// otherServers returns what else stands on a Host line, unless it is only more
// names for the same login.
func otherServers(text, host string, names []string) (others []string) {
	login := func(h string) string {
		return strings.Join([]string{sshValue(text, "hostname", h), sshValue(text, "port", h), sshValue(text, "user", h)}, "\n")
	}
	differs := false
	for _, n := range names {
		if n == host {
			continue
		}
		others = append(others, n)
		if !strings.HasPrefix(n, "!") && !differs {
			differs = strings.ContainsAny(n, "*?") || login(n) != login(host)
		}
	}
	if !differs {
		return nil
	}
	return others
}

// sshSign lets git sign commits with the key, and proves that it can.
func (a *App) sshSign(t *store.Token, p *args) error {
	if _, err := exec.LookPath("git"); err != nil {
		return errors.New("git is not installed")
	}
	want := [][2]string{{"gpg.format", "ssh"}, {"user.signingkey", pubFile(t)}, {"commit.gpgsign", "true"}, {"gpg.ssh.program", signProgram()}}
	plan := []string{}
	for _, w := range want {
		now := gitGlobal("--includes", "--get", w[0])
		if now == w[1] {
			continue
		}
		if now != "" {
			plan = append(plan, "- "+w[0]+" = "+printable(tilde(now)))
		}
		plan = append(plan, "+ "+w[0]+" = "+tilde(w[1]))
	}
	if p.has("dry-run") {
		if p.has("json") {
			return a.printJSON(map[string]any{"changes": plan})
		}
		a.printf("%s\n", strings.Join(plan, "\n"))
		return nil
	}
	if !p.has("yes") && len(plan) > 0 {
		a.printf("git's settings, for all your repositories:\n\n%s\n\n", strings.Join(plan, "\n"))
		if !a.stdinTTY() || !a.confirm("Change them?") {
			return errors.New("nothing was changed")
		}
	}
	if _, err := needPub(t); err != nil {
		return err
	}
	if err := writeSignProgram(); err != nil {
		return err
	}
	if err := a.proveSigning(t); err != nil { // before git depends on it
		return err
	}
	was := map[string]string{}
	for _, w := range want {
		was[w[0]] = gitGlobal("--get", w[0])
	}
	if was["user.signingkey"] != pubFile(t) { // for dropPub
		if err := a.update(func(f *store.File) error {
			if x := f.Get(t.Name); x != nil && x.KeyFile != nil {
				x.KeyFile.GitWas = was
			}
			return nil
		}); err != nil {
			return err
		}
	}
	before := map[string]string{}
	for _, w := range want {
		before[w[0]] = gitGlobal("--get-all", w[0])
		gitGlobal("--replace-all", w[0], w[1])
	}
	for _, w := range want { // what counts, also with files that ~/.gitconfig includes
		if gitGlobal("--includes", "--get", w[0]) == w[1] {
			continue
		}
		for k, v := range before {
			gitGlobal("--unset-all", k)
			for _, l := range strings.Split(v, "\n") {
				if l != "" {
					gitGlobal("--add", k, l)
				}
			}
		}
		return fmt.Errorf("another file that your git settings include sets %s. Change it there. Nothing was changed", w[0])
	}
	a.audit(audit.Entry{Event: "edit", Via: "cli", Tokens: []string{t.Name}, Result: "git signs commits with it"})
	if p.has("json") {
		return a.printJSON(map[string]any{"changes": plan, "ok": true})
	}
	a.printf("git signs your commits with %s. Add its public half to GitHub as a signing key: https://github.com/settings/ssh/new\n", t.Name)
	return nil
}

// proveSigning signs a text the way git does and checks the signature with
// ssh's own tool.
func (a *App) proveSigning(t *store.Token) error {
	dir, err := os.MkdirTemp("", "ocluso-ssh-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	text, who := filepath.Join(dir, "text"), filepath.Join(dir, "who")
	if err := errors.Join(os.WriteFile(text, []byte("ocluso\n"), 0o600), os.WriteFile(who, []byte("me "+t.KeyFile.Pub+"\n"), 0o600)); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, signProgram(), "-Y", "sign", "-n", "git", "-f", pubFile(t), text).CombinedOutput(); err != nil {
		return errors.New("a test signature failed: " + printable(strings.TrimSpace(string(out))))
	}
	c := exec.CommandContext(ctx, "ssh-keygen", "-Y", "verify", "-f", who, "-I", "me", "-n", "git", "-s", text+".sig")
	c.Stdin = strings.NewReader("ocluso\n")
	if out, err := c.CombinedOutput(); err != nil {
		return errors.New("a test signature was not good: " + printable(strings.TrimSpace(string(out))))
	}
	return nil
}

// sshUnadd takes another key off a server. It signs in with t alone, so t is
// known to work, and it never leaves a list without t in it.
func (a *App) sshUnadd(t *store.Token, to sshTo, p *args) error {
	path := untilde(p.str("key"))
	if path == "" {
		return usagef("say which key: --key ~/.ssh/id_rsa")
	}
	if to.git {
		return usagef("remove it on %s's own page", to.host)
	}
	blob := pubBlob(path)
	mine := strings.Fields(t.KeyFile.Pub)[1]
	switch {
	case blob == "":
		return fmt.Errorf("the public half of %s can't be read", printable(tilde(path)))
	case blob == mine:
		return errors.New("that is the new key itself")
	}
	if !p.has("yes") && (!a.stdinTTY() || !a.confirm(fmt.Sprintf("%s goes off the list of keys on %s. Go on?", printable(tilde(path)), to.host))) {
		return errors.New("nothing was changed")
	}
	// For sh, whatever the login shell is. No single quotes in here.
	remote := "exec sh -c 'umask 077; f=$HOME/.ssh/authorized_keys; grep -qF " + blob + " \"$f\" || { echo ocluso-absent; exit; }; [ -w \"$f\" ] || { echo ocluso-readonly; exit; }; t=$(mktemp \"$HOME/.ssh/ocluso.XXXXXX\") || { echo ocluso-readonly; exit; }; grep -vF " + blob + " \"$f\" > \"$t\"; if ! grep -qF " + mine + " \"$t\"; then rm -f \"$t\"; echo ocluso-unsafe; exit; fi; if cat \"$t\" > \"$f\" && cmp -s \"$t\" \"$f\"; then rm -f \"$t\"; echo ocluso-gone; else echo \"ocluso-broken $t\"; fi'"
	out, log, err := a.onlyWith(t, to, remote)
	left := "nothing was changed on " + to.host + ": "
	switch {
	case !letIn(log, err):
		return errors.New(whyNot(log+"\n"+out, to))
	case strings.Contains(out, "ocluso-gone"):
	case strings.Contains(out, "ocluso-absent"):
		return errors.New(left + "the old key is not in ~/.ssh/authorized_keys there. If it still works, the server allows it in some other way")
	case strings.Contains(out, "ocluso-readonly"):
		return errors.New(left + "you may not change ~/.ssh/authorized_keys there")
	case strings.Contains(out, "ocluso-unsafe"):
		return errors.New(left + "the new key is not in ~/.ssh/authorized_keys there, so this could lock you out")
	case strings.Contains(out, "ocluso-broken"):
		return fmt.Errorf("writing the list of keys on %s failed half way. Stay logged in there and copy the good list over ~/.ssh/authorized_keys. It is in ~/.ssh/ocluso.* on that server", to.host)
	default:
		return fmt.Errorf("%s gave no clear answer. Look at ~/.ssh/authorized_keys there", to.host)
	}
	a.audit(audit.Entry{Event: "edit", Via: "cli", Tokens: []string{t.Name}, Result: filepath.Base(path) + " removed from " + to.host})
	if p.has("json") {
		return a.printJSON(map[string]any{"removed": true})
	}
	a.printf("%s is no longer in the list of keys on %s.\n", printable(tilde(path)), to.host)
	return nil
}

// pubBlob is the public half of a key file, as it stands in a list of keys.
func pubBlob(path string) string {
	if fd, b, err := keyfile.Read(path); err == nil && fd != nil {
		if fd.Pub != "" {
			return first(strings.Fields(fd.Pub)[1:])
		}
		if _, pub, err := keyfile.Unlock(b, ""); err == nil {
			return first(strings.Fields(string(ssh.MarshalAuthorizedKey(pub)))[1:])
		}
	}
	for _, p := range []string{path, path + ".pub"} { // it has a passphrase, or is in ocluso already
		if b, err := os.ReadFile(p); err == nil && isPub(p) {
			if k, _, _, _, err := ssh.ParseAuthorizedKey(b); err == nil {
				return first(strings.Fields(string(ssh.MarshalAuthorizedKey(k)))[1:])
			}
		}
	}
	return ""
}

// dropPub cleans up after a key that `ssh new` made, when it goes: its public
// half, and the settings that name it. Without a key to name, ssh would not
// try the usual ones for that host either.
func (a *App) dropPub(t *store.Token) {
	if !t.SSH() {
		return
	}
	if k := gitGlobal("--get", "user.signingkey"); k != "" && strings.TrimSuffix(untilde(k), ".pub") == t.KeyFile.From && !exists(t.KeyFile.From) { // or every commit would fail
		was := t.KeyFile.GitWas
		if k := was["user.signingkey"]; strings.HasSuffix(k, ".pub") && !exists(untilde(k)) { // gone since, like this one
			was = nil
		}
		for _, k := range []string{"user.signingkey", "commit.gpgsign", "gpg.format", "gpg.ssh.program"} {
			if was[k] != "" {
				gitGlobal("--replace-all", k, was[k])
			} else {
				gitGlobal("--unset-all", k)
			}
		}
		if was["commit.gpgsign"] == "true" {
			a.eprintf("git signs your commits the way it did before %s.\n", t.Name)
		} else {
			a.eprintf("git no longer signs your commits: %s did that.\n", t.Name)
		}
	}
	if !madeHere(t) || exists(t.KeyFile.From) { // put back as a file, so still in use
		return
	}
	var hosts []string
	on := sshOn()
	block, err := sshLines()
	if err == nil {
		err = editSSHConfig(func(s string) string {
			hosts = nil
			now, out := "every host", []string{}
			for _, l := range strings.SplitAfter(s, "\n") {
				k, v := sshField(l)
				if k == "host" || k == "match" {
					now = v
				}
				if k == "identityfile" && strings.TrimSuffix(untilde(v), ".pub") == t.KeyFile.From {
					hosts = append(hosts, now)
					continue
				}
				out = append(out, l)
			}
			s = strings.Join(out, "")
			if on {
				s = placeLines(s, block)
			}
			return s
		}, nil)
	}
	if err != nil {
		a.eprintf("ocluso: warning: ~/.ssh/config may still name %s: %v\n", tilde(t.KeyFile.From), err)
	} else if len(hosts) > 0 {
		a.eprintf("~/.ssh/config no longer names a key of ocluso's for %s.\n", printable(strings.Join(hosts, ", ")))
	}
	if holdsPub(t.KeyFile.From+".pub", t) {
		os.Remove(t.KeyFile.From + ".pub")
	}
}
