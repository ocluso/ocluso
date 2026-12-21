// Package runner executes a command with token values injected into ITS
// environment only (never the calling shell's), and masks those values in
// its output.
//
// Two modes:
//   - PTY mode (stdin and stdout are terminals): the child gets a real
//     pseudo-terminal so prompts, colours, line editing and hidden password
//     input behave exactly as without ocluso. Output passes through the
//     masking writer, which forwards prompts immediately.
//   - Pipe mode (agents, CI, redirects): stdin is inherited directly; stdout
//     and stderr are separate pipes, each masked.
package runner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/DeeAjayi/ocluso/internal/redact"
	"github.com/creack/pty"
	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

// Options configure Run.
type Options struct {
	Env     map[string]string // variables to inject (name -> value)
	Base    []string          // the environment to add them to; nil: this process's own
	Secrets []redact.Secret   // values to mask in output
	Hidden  *atomic.Int64     // if set, counts the values masked
	Mask    bool              // false: exec directly, no output filtering
	PTY     string            // "auto" (default), "always", "never"
	// ExcludePathDir is removed from PATH when resolving argv[0] (shim dir).
	ExcludePathDir string
	Path           string // if set, the program to start; argv[0] is then only its name
	Stdin          *os.File
	Stdout, Stderr io.Writer
	Dir            string
	Idle           time.Duration // redactor idle flush (tests)
	Pipes          []*Pipe       // needs Mask: this process has to stay to fill them
	RawStdout      bool          // mask only stderr
	Tap            io.Writer     // with Mask: sees the output before it is masked (decoys)
}

// ActiveEnv marks processes running under ocluso (used to avoid nested PTYs).
const ActiveEnv = "OCLUSO_ACTIVE"

// InjectedEnv lists the names of the variables ocluso injected, so that a
// secret manager's tool started further down does not get them.
const InjectedEnv = "OCLUSO_INJECTED"

// LookPath resolves name on PATH, skipping exclude (the shim directory).
func LookPath(name, exclude string) (string, error) {
	if strings.Contains(name, "/") {
		return name, nil
	}
	ex := cleanDir(exclude)
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if dir == "" {
			dir = "."
		}
		if ex != "" && cleanDir(dir) == ex {
			continue
		}
		p := filepath.Join(dir, name)
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", fmt.Errorf("%s: command not found", name)
}

func cleanDir(d string) string {
	if d == "" {
		return ""
	}
	if r, err := filepath.EvalSymlinks(d); err == nil {
		d = r
	}
	a, _ := filepath.Abs(d)
	return a
}

// Unset as a value in an injected environment removes the variable.
const Unset = "\x00unset"

// BuildEnv returns base with inject applied (replacing existing entries).
func BuildEnv(base []string, inject map[string]string) []string {
	out := make([]string, 0, len(base)+len(inject)+2)
	injected := map[string]bool{}
	for _, kv := range base {
		k, v, _ := strings.Cut(kv, "=")
		if k == InjectedEnv {
			for _, n := range strings.Split(v, ",") {
				injected[n] = true
			}
			continue
		}
		if _, ok := inject[k]; ok || k == ActiveEnv {
			continue
		}
		out = append(out, kv)
	}
	for k, v := range inject {
		delete(injected, k)
		if v != Unset {
			out = append(out, k+"="+v)
			injected[k] = k != "PATH" && !strings.HasPrefix(k, "OCLUSO_")
		}
	}
	var names []string
	for n, yes := range injected {
		if yes && n != "" {
			names = append(names, n)
		}
	}
	if len(names) > 0 {
		sort.Strings(names)
		out = append(out, InjectedEnv+"="+strings.Join(names, ","))
	}
	return append(out, ActiveEnv+"=1")
}

func isTTY(f *os.File) bool { return f != nil && term.IsTerminal(int(f.Fd())) }

// inForeground reports whether this process may change the terminal's
// settings. A background job (`npm run dev &`) that tries is suspended.
func inForeground(tty *os.File) bool {
	pg, err := unix.IoctlGetInt(int(tty.Fd()), unix.TIOCGPGRP)
	return err != nil || pg == syscall.Getpgrp()
}

// Run executes argv and returns its exit code (128+signal if killed).
func Run(argv []string, o Options) (int, error) {
	if len(argv) == 0 {
		return 2, errors.New("no command given")
	}
	if o.Stdin == nil {
		o.Stdin = os.Stdin
	}
	if o.Stdout == nil {
		o.Stdout = os.Stdout
	}
	if o.Stderr == nil {
		o.Stderr = os.Stderr
	}
	path, err := o.Path, error(nil)
	if path == "" {
		path, err = LookPath(argv[0], o.ExcludePathDir)
	}
	if err != nil {
		return 127, err
	}
	if o.Base == nil {
		o.Base = os.Environ()
	}
	env := BuildEnv(o.Base, o.Env)

	if !o.Mask {
		// Nothing to filter: become the command (perfect TTY behaviour).
		if o.Dir != "" {
			if err := os.Chdir(o.Dir); err != nil {
				return 1, err
			}
		}
		return 126, syscall.Exec(path, argv, env)
	}

	cmd := exec.Command(path, argv[1:]...)
	cmd.Args = argv
	cmd.Env = env
	cmd.Dir = o.Dir

	stdoutF, _ := o.Stdout.(*os.File)
	usePTY := o.PTY == "always" ||
		(o.PTY != "never" && os.Getenv(ActiveEnv) == "" && isTTY(o.Stdin) && isTTY(stdoutF) && inForeground(o.Stdin))
	if usePTY {
		return runPTY(cmd, o)
	}
	return runPipes(cmd, o)
}

func exitCode(err error, ps *os.ProcessState) (int, error) {
	if ps != nil {
		if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal()), nil
		}
		return ps.ExitCode(), nil
	}
	return 1, err
}

func pump(dst *redact.Writer, src io.Reader, done *sync.WaitGroup) {
	defer done.Done()
	buf := make([]byte, 32*1024)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			dst.Write(buf[:n])
		}
		if err != nil {
			return
		}
	}
}

func runPipes(cmd *exec.Cmd, o Options) (int, error) {
	cmd.Stdin = o.Stdin // inherited fd: interactive input goes straight to the child
	outR, outW, err := os.Pipe()
	if err != nil {
		return 1, err
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		return 1, err
	}
	cmd.Stdout, cmd.Stderr = outW, errW
	if o.RawStdout {
		cmd.Stdout = o.Stdout
	}
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	defer signal.Stop(sigs)
	finish, err := startWithPipes(cmd, o.Pipes, cmd.Start)
	if err != nil {
		outW.Close()
		errW.Close()
		return 126, err
	}
	outW.Close()
	errW.Close()
	mo := redact.NewWriter(o.Stdout, o.Secrets, o.Idle)
	var hidden atomic.Int64
	mo.Hidden = &hidden
	me := redact.NewWriter(o.Stderr, o.Secrets, o.Idle)
	me.Hidden = o.Hidden
	mo.Tap, me.Tap = o.Tap, o.Tap
	var wg sync.WaitGroup
	wg.Add(2)
	go pump(mo, outR, &wg)
	go pump(me, errR, &wg)

	// A terminal Ctrl-C already reaches the child (same process group);
	// forwarding it again would e.g. turn tofu's graceful stop into a hard kill.
	fromTerminal := isTTY(o.Stdin)
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case s := <-sigs:
				if s == syscall.SIGINT && fromTerminal {
					continue
				}
				if cmd.Process != nil {
					cmd.Process.Signal(s)
				}
			case <-stop:
				return
			}
		}
	}()
	werr := cmd.Wait()
	finish()
	close(stop)
	waitTimeout(&wg, 2*time.Second) // a daemonised grandchild may keep the pipe open
	mo.Close()
	me.Close()
	outR.Close()
	errR.Close()
	code, err := exitCode(werr, cmd.ProcessState)
	if o.Hidden != nil {
		o.Hidden.Add(hidden.Load())
	}
	if f, ok := o.Stdout.(*os.File); hidden.Load() > 0 && !(ok && isTTY(f)) {
		fmt.Fprintf(o.Stderr, "ocluso: WARNING: this output has [REDACTED:...] where a key was (%d). It is fine to read, but don't save or pass it on as data.\n", hidden.Load())
	}
	return code, err
}

func waitTimeout(wg *sync.WaitGroup, d time.Duration) {
	c := make(chan struct{})
	go func() { wg.Wait(); close(c) }()
	select {
	case <-c:
	case <-time.After(d):
	}
}

func runPTY(cmd *exec.Cmd, o Options) (int, error) {
	var ptmx *os.File
	finish, err := startWithPipes(cmd, o.Pipes, func() (err error) { ptmx, err = pty.Start(cmd); return err })
	if err != nil {
		return 126, err
	}
	defer ptmx.Close()
	if isTTY(o.Stdin) {
		_ = pty.InheritSize(o.Stdin, ptmx)
		if st, err := term.MakeRaw(int(o.Stdin.Fd())); err == nil {
			defer term.Restore(int(o.Stdin.Fd()), st)
		}
	}
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGWINCH, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigs)
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case s := <-sigs:
				if s == syscall.SIGWINCH {
					_ = pty.InheritSize(o.Stdin, ptmx)
				} else if cmd.Process != nil {
					cmd.Process.Signal(s)
				}
			case <-stop:
				return
			}
		}
	}()
	go func() { _, _ = io.Copy(ptmx, o.Stdin) }()
	mo := redact.NewWriter(o.Stdout, o.Secrets, o.Idle)
	mo.Hidden = o.Hidden
	mo.Tap = o.Tap
	var wg sync.WaitGroup
	wg.Add(1)
	go pump(mo, ptmx, &wg)
	werr := cmd.Wait()
	finish()
	close(stop)
	waitTimeout(&wg, 2*time.Second)
	mo.Close()
	return exitCode(werr, cmd.ProcessState)
}

// Capture runs argv (no TTY) and returns masked combined output. Used for
// custom checks and the MCP server.
func Capture(argv []string, env map[string]string, secrets []redact.Secret, dir string, timeout time.Duration, limit int) (string, int, error) {
	return CaptureContext(context.Background(), argv, env, secrets, dir, timeout, limit)
}

// CaptureContext is Capture that also stops (killing the whole process group)
// when ctx is cancelled; it then returns exit code 130.
func CaptureContext(ctx context.Context, argv []string, env map[string]string, secrets []redact.Secret, dir string, timeout time.Duration, limit int, hidden ...*atomic.Int64) (string, int, error) {
	path, err := LookPath(argv[0], "")
	if err != nil {
		return "", 127, err
	}
	cmd := exec.Command(path, argv[1:]...)
	cmd.Args = argv
	cmd.Env = BuildEnv(os.Environ(), env)
	cmd.Dir = dir
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	devnull, _ := os.Open(os.DevNull)
	defer devnull.Close()
	cmd.Stdin = devnull
	lw := &limitWriter{limit: limit}
	mw := redact.NewWriter(lw, secrets, time.Hour)
	if len(hidden) > 0 {
		mw.Hidden = hidden[0]
	}
	cmd.Stdout = mw
	cmd.Stderr = mw
	if err := cmd.Start(); err != nil {
		return "", 126, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var werr error
	select {
	case werr = <-done:
	case <-time.After(timeout):
		syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		<-done
		mw.Close()
		return lw.String() + "\n[ocluso: timed out]", 124, nil
	case <-ctx.Done():
		syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		<-done
		mw.Close()
		return lw.String() + "\n[ocluso: cancelled]", 130, nil
	}
	mw.Close()
	code, err := exitCode(werr, cmd.ProcessState)
	return lw.String(), code, err
}

type limitWriter struct {
	mu        sync.Mutex
	b         strings.Builder
	limit     int
	truncated bool
}

func (l *limitWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.limit > 0 && l.b.Len()+len(p) > l.limit {
		room := l.limit - l.b.Len()
		if room > 0 {
			l.b.Write(p[:room])
		}
		l.truncated = true
		return len(p), nil
	}
	l.b.Write(p)
	return len(p), nil
}

func (l *limitWriter) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.truncated {
		return l.b.String() + "\n[ocluso: output truncated]"
	}
	return l.b.String()
}
