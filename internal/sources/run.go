package sources

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"github.com/DeeAjayi/ocluso/internal/awsprofile"
	"github.com/DeeAjayi/ocluso/internal/redact"
	"github.com/DeeAjayi/ocluso/internal/runner"
)

// Options say where and how the tools run.
type Options struct {
	Home    string            // the tools run here: a repository's files must not steer them
	ShimDir string            // left out of PATH
	Extra   []string          // folders searched after PATH
	Waiting func(name string) // called when a tool takes a while
	Timeout time.Duration     // 0: the manager's own
	// Mint makes the key for a source that has no tool of its own.
	Mint func(ref string) (string, error)
}

// Backend reads the tokens kept in one manager. It implements
// keyring.Backend, but cannot write.
type Backend struct {
	src  *Source
	refs map[string]string // token name -> reference
	o    Options
	down map[string]error // signed out or not answering: ask only once
}

// NewBackend returns the backend for s. refs maps token names to references.
func NewBackend(s *Source, refs map[string]string, o Options) *Backend {
	return &Backend{src: s, refs: refs, o: o, down: map[string]error{}}
}

// one lets a single tool run at a time, so there is never more than one
// approval prompt on the screen.
var one sync.Mutex

func (b *Backend) Description() string { return b.src.Name }

// External tells keyring.Router to read this store only for real use.
func (b *Backend) External() string { return b.src.Name }

func (b *Backend) Set(name, _ string) error {
	return fmt.Errorf("%s is kept in %s, which ocluso only reads; change it there", name, b.src.Name)
}

// Delete has nothing to delete: the value is not ours.
func (b *Backend) Delete(string) error { return nil }

func (b *Backend) Get(name string) (string, error) {
	ref := b.refs[name]
	if s, err := Parse(ref); err != nil || s != b.src {
		return "", fmt.Errorf("%s has no valid reference; set it with: ocluso edit %s --from REFERENCE", name, name)
	}
	return b.Read(ref)
}

// Read asks the manager for the value behind ref.
func (b *Backend) Read(ref string) (string, error) {
	s, c, err := parse(ref)
	if err != nil {
		return "", err
	}
	if s.mint {
		if b.o.Mint == nil {
			return "", s.notInstalled()
		}
		return b.o.Mint(ref) // reads another key, so not under the lock
	}
	one.Lock()
	defer one.Unlock()
	key := c.signIn + " " + c.place
	if err := b.down[key]; err != nil {
		return "", err
	}
	v, err := s.read(c, b.o, words(ref))
	if Passing(err) {
		b.down[key] = err
	}
	return v, err
}

func (s *Source) read(c *call, o Options, names []string) (string, error) {
	out, err := s.do(c, o, names, nil, "")
	if err != nil {
		return "", err
	}
	v, err := c.value(out)
	if err != nil {
		return "", err
	}
	v = strings.TrimRight(v, "\r\n") // `echo key | tool` stores one, and $(...) drops it too
	if err := single(v); err != nil {
		return "", err
	}
	return v, nil
}

// single says why v can't be a key ocluso passes on, or nil.
func single(v string) error {
	switch {
	case v == "":
		return &Error{BadValue, "the value there is empty"}
	case strings.ContainsAny(v, "\r\n"):
		return &Error{BadValue, "the value there has several lines, and ocluso can only pass on and hide single-line keys; point to another field, or store it there as one line"}
	case strings.ContainsRune(v, 0):
		return &Error{BadValue, "the value there is not text"}
	}
	return nil
}

// do runs the tool once and returns what it printed. stdin is what it may
// read, nil for nothing. hide is text that must not show in an error, besides
// what the tool printed: a value that was sent to it.
func (s *Source) do(c *call, o Options, names []string, stdin []byte, hide string) ([]byte, error) {
	path := searchPath(o)
	bin := s.find(path)
	if bin == "" {
		return nil, s.notInstalled()
	}
	signIn := s.SignIn
	if c.signIn != "" {
		signIn = c.signIn
	}
	if filepath.Base(bin) == "bao" {
		signIn = "bao login"
	}
	env := s.environ(c, path)
	out, stderr, err := s.run(bin, c.args, env, o, stdin)
	if err != nil && c.old != nil && strings.Contains(strings.ToLower(stderr), "unknown command") {
		out, stderr, err = s.run(bin, c.old, env, o, stdin)
	}
	var known *Error
	if errors.As(err, &known) {
		return nil, err
	}
	if err != nil && c.none != nil && c.none(out, stderr) {
		return nil, &Error{NotFound, "nothing is kept there"}
	}
	if err != nil {
		printed := append(append([]byte{}, out...), "\n"+hide+"\n"+string(stdin)...)
		return nil, s.explain(stderr, printed, env, signIn, names, err)
	}
	return out, nil
}

func (s *Source) notInstalled() error {
	return &Error{NotInstalled, fmt.Sprintf("its command-line tool (%s) is not installed or not on PATH. First: %s", strings.Join(s.bins, " or "), s.install())}
}

// words returns the names in a reference, as the tool may repeat them.
func words(ref string) []string {
	_, rest, _ := strings.Cut(ref, "://")
	return append(strings.FieldsFunc(rest, func(r rune) bool { return strings.ContainsRune("/#?&=", r) }), ref, rest)
}

var opQuotedRe = regexp.MustCompile(`"[^"\n]*"|'op://[^'\n]*'`)

// matchText is error output to look for known texts in, without what the user
// called things: an item "Sign in with Apple" does not mean signed out. Only
// names that hold such a text are taken out, so "item" or "a" stay words.
func (s *Source) matchText(stderr string, names []string) string {
	low := strings.ToLower(stderr)
	if s.ID == "op" { // it quotes names, also those an ID stands for
		low = opQuotedRe.ReplaceAllString(low, `""`)
	}
	names = append([]string{}, names...)
	sort.Slice(names, func(i, j int) bool { return len(names[i]) > len(names[j]) })
	for _, n := range names {
		n = strings.ToLower(n)
		for _, l := range [][]string{s.noField, s.missing, s.forbidden, s.signedOut, s.vague, opNotConnected} {
			for _, t := range l {
				if strings.Contains(n, t) {
					low = strings.ReplaceAll(low, n, "…")
				}
			}
		}
	}
	return low
}

var opNotConnected = []string{"no accounts configured", "connecting to desktop app", "cannot connect to 1password app", "lostconnectiontoapp", "connectionreset"}

// explain turns a tool's error output into one clear sentence. names are the
// user's own names for things, which may turn up in it.
func (s *Source) explain(stderr string, out []byte, env []string, signIn string, names []string, err error) error {
	low := s.matchText(stderr, names)
	has := func(texts []string) bool {
		for _, t := range texts {
			if strings.Contains(low, t) {
				return true
			}
		}
		return false
	}
	switch {
	case has(s.noField):
		return &Error{NoField, "the secret has no such field; check the reference"}
	case s.ID == "bw" && strings.Contains(low, "more than one result"):
		return &Error{NotFound, "several items match that name; use the item's ID in the reference (find it with: bw list items --search NAME)"}
	case has(s.missing):
		return s.noSuch()
	case has(s.forbidden):
		return &Error{Forbidden, "you are signed in, but not allowed to read this secret. Ask whoever manages it for access"}
	case s.ID == "op" && has(opNotConnected):
		return &Error{SignedOut, "the 1Password CLI is not connected to the app. To fix it, " + opSetting + ". If it is on already, restart the app" + macPrivacy()}
	case has(s.signedOut) && s.ID == "op":
		return &Error{SignedOut, "it is locked or signed out, or the request was not approved. Unlock the 1Password app (or run: op signin), then try again"}
	case has(s.signedOut):
		return &Error{SignedOut, "not signed in, or the session has ended. Sign in with: " + signIn}
	case s.ID == "aws-sm" && (strings.Contains(low, "marked for deletion") || strings.Contains(low, "scheduled for deletion")):
		// AWS keeps the name for the days until the secret is gone for good.
		return &Error{Exists, "that secret is scheduled for deletion in AWS, so nothing can be read or kept under its name. Restore it there (aws secretsmanager restore-secret), or use another name"}
	case s.ID == "vault" && strings.Contains(low, "preflight capability check"):
		// What Vault 1.x and 2.x answer for a mount that is not there, even to a root token.
		return &Error{Forbidden, "Vault has no secrets engine at that mount, or your token may not use it. Check the first part of the reference; the mounts are listed by: vault secrets list"}
	case has(s.vague) && s.ID == "vault":
		return &Error{Forbidden, "permission denied: you have no access to this secret, or the session has ended. If other Vault keys fail too, sign in with: " + signIn}
	case has(s.vague):
		return s.noSuch()
	}
	msg := clean(stderr, out, env)
	switch {
	case msg == "":
		msg = filepath.Base(s.bins[0]) + " failed: " + err.Error()
	case strings.Contains(low, "must specify a region"):
		msg = "no AWS region is set; add it to the reference, like ?region=eu-west-1"
	case s.ID == "vault" && (strings.Contains(low, "connection refused") || strings.Contains(low, "no such host") || strings.Contains(low, "http response to https")):
		msg += " (is VAULT_ADDR set to your server?)"
	}
	return &Error{Failed, msg}
}

func (s *Source) noSuch() error {
	if s.ID == "op" {
		return &Error{NotFound, "there is no such vault or item, or you have no access to it; check the reference. " + otherAccount}
	}
	return &Error{NotFound, "there is no such secret; check the reference"}
}

// macPrivacy covers newer versions of macOS, which can keep a terminal from
// reaching the app (https://www.1password.dev/cli/app-integration/).
func macPrivacy() string {
	if runtime.GOOS != "darwin" {
		return ""
	}
	return ", and allow your terminal in System Settings > Privacy & Security > Files & Folders"
}

var ansiRe = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)
var credRe = regexp.MustCompile(`TOKEN|SECRET|SESSION|KEY|PASS|MFA|CREDENTIAL`)

// clean makes error output safe to show: one short line, without control
// characters, the tool's own credentials or anything it wrote to stdout.
func clean(stderr string, out []byte, env []string) string {
	var hide []redact.Secret
	add := func(v string) {
		if v = strings.TrimSpace(v); len(v) >= 6 {
			hide = append(hide, redact.Secret{Name: "value", Value: v})
		}
	}
	add(string(out))
	for _, l := range strings.Split(string(out), "\n") {
		add(l)
	}
	for _, kv := range env {
		if k, v, _ := strings.Cut(kv, "="); credRe.MatchString(k) {
			add(v)
		}
	}
	s := redact.String(ansiRe.ReplaceAllString(stderr, ""), hide)
	s = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case !unicode.IsGraphic(r) || unicode.Is(unicode.Cf, r) || r == unicode.ReplacementChar:
			return -1
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 240 {
		s = string(r[:240]) + "…"
	}
	return s
}

// run returns what the tool printed, up to the size of any real key.
func (s *Source) run(bin string, args, env []string, o Options, stdin []byte) ([]byte, string, error) {
	out := &limited{max: 1 << 20}
	stderr, err := s.exec(bin, args, env, o, stdin, out, 0)
	if err == nil && out.over {
		return nil, "", &Error{BadValue, "the value there is too large"}
	}
	return out.buf.Bytes(), stderr, err
}

// exec starts the tool without a terminal to ask on, so it answers or fails
// but never waits for typing. 1Password ties its approval to the terminal
// (https://www.1password.dev/cli/app-integration-security/), so it keeps the
// terminal and only loses the input. limit 0 is the manager's usual one.
func (s *Source) exec(bin string, args, env []string, o Options, stdin []byte, out io.Writer, limit time.Duration) (string, error) {
	if limit == 0 {
		limit = s.timeout
	}
	if o.Timeout > 0 {
		limit = o.Timeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = env
	cmd.Dir = "/"
	if fi, err := os.Stat(o.Home); err == nil && fi.IsDir() {
		cmd.Dir = o.Home
	}
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	errb := &limited{max: 64 << 10}
	cmd.Stdout, cmd.Stderr = out, errb
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: !s.keepTTY, Setpgid: s.keepTTY}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) } // and what it started
	cmd.WaitDelay = time.Second                                                          // a helper left behind may hold the pipe open

	// The tool is not in the terminal's foreground group, so Ctrl-C has to be
	// passed on. It must stop us too, or a shim would go on without the key.
	sigs := make(chan os.Signal, 1)
	for _, sig := range []os.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
		if !signal.Ignored(sig) {
			signal.Notify(sigs, sig)
		}
	}
	defer signal.Stop(sigs)
	if err := cmd.Start(); err != nil {
		return "", &Error{NotInstalled, fmt.Sprintf("its command-line tool (%s) could not be started", bin)}
	}
	if o.Waiting != nil {
		t := time.AfterFunc(3*time.Second, func() { o.Waiting(s.Name) })
		defer t.Stop()
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var err error
	select {
	case err = <-done:
	case sig := <-sigs:
		cancel()
		<-done
		signal.Stop(sigs)
		syscall.Kill(os.Getpid(), sig.(syscall.Signal))
		time.Sleep(time.Second)
		return "", &Error{TimedOut, "interrupted"}
	}
	if err != nil && ctx.Err() != nil {
		hint := "; try again, or run it yourself to see what it is waiting for"
		if s.ID == "op" {
			hint = "; if 1Password is asking for approval, approve it and try again"
		}
		return "", &Error{TimedOut, fmt.Sprintf("%s did not answer within %s%s", filepath.Base(bin), limit, hint)}
	}
	if errors.Is(err, exec.ErrWaitDelay) {
		err = nil // it finished; only a helper lingered
	}
	return errb.buf.String(), err
}

// limited keeps the first max bytes and drops the rest.
type limited struct {
	buf  bytes.Buffer
	max  int
	over bool
}

func (l *limited) Write(p []byte) (int, error) {
	n := len(p)
	if room := l.max - l.buf.Len(); n > room {
		p, l.over = p[:room], true
	}
	l.buf.Write(p)
	return n, nil
}

// searchPath is PATH without our shims, which would inject keys into the
// tool, and without relative folders, which a repository could fill.
func searchPath(o Options) []string {
	real := func(d string) string {
		if r, err := filepath.EvalSymlinks(d); err == nil {
			return r
		}
		return filepath.Clean(d)
	}
	var dirs []string
	for _, d := range append(filepath.SplitList(os.Getenv("PATH")), o.Extra...) {
		if filepath.IsAbs(d) && (o.ShimDir == "" || real(d) != real(o.ShimDir)) {
			dirs = append(dirs, d)
		}
	}
	return dirs
}

func (s *Source) find(path []string) string {
	bins := s.bins
	if s.ID == "vault" && os.Getenv("BAO_ADDR") != "" && os.Getenv("VAULT_ADDR") == "" {
		bins = []string{"bao", "vault"}
	}
	for _, b := range bins {
		for _, d := range path {
			p := filepath.Join(d, b)
			if fi, err := os.Stat(p); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
				return p
			}
		}
	}
	return ""
}

// Installed reports whether the manager's tool is there. It runs nothing.
func (s *Source) Installed(o Options) bool { return s.mint || s.find(searchPath(o)) != "" }

// Missing says which tool to install if the manager's is not there, or nil.
// It runs nothing: for asking before the user is asked for anything.
func (s *Source) Missing(o Options) error {
	if s.Installed(o) {
		return nil
	}
	return s.notInstalled()
}

// baseEnv is what any tool may see. Everything else is left out, because
// other tools' keys may be in the environment.
var baseEnv = []string{"HOME", "USER", "LOGNAME", "SHELL", "TMPDIR", "TERM", "TZ", "LANG", "LC_*", "XDG_*", "DISPLAY", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS",
	"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "no_proxy", "all_proxy",
	"SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS",
	"ASDF_DIR", "ASDF_DATA_DIR", "MISE_DATA_DIR", "MISE_CONFIG_DIR", "PYENV_ROOT", "VOLTA_HOME", "NIX_PROFILES", "__CF_USER_TEXT_ENCODING"}

// environ also leaves out the tool's own variables if an outer ocluso put
// them there: the user's sign-in counts, not a key meant for a command.
func (s *Source) environ(c *call, path []string) []string {
	skip := map[string]bool{}
	for _, n := range append(strings.Split(os.Getenv(runner.InjectedEnv), ","), c.drop...) {
		skip[n] = true
	}
	var out []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if allowed(k, baseEnv) || allowed(k, s.env) && !skip[k] {
			out = append(out, kv)
		}
	}
	out = append(out, s.setEnv...)
	return append(out, "PATH="+strings.Join(path, string(os.PathListSeparator)), awsprofile.NoInjectEnv+"=1", "AWS_PAGER=", "AWS_CLI_AUTO_PROMPT=off")
}

func allowed(name string, list []string) bool {
	ok := false
	for _, p := range list {
		if p == "!"+name {
			return false
		}
		ok = ok || p == name || strings.HasSuffix(p, "*") && strings.HasPrefix(name, strings.TrimSuffix(p, "*"))
	}
	return ok
}
