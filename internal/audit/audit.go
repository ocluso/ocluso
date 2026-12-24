// Package audit records who used which token, when, and for what - never
// the value itself.
//
// Entries are JSON lines appended to ~/.config/ocluso/audit.log (0600,
// rotated at 10 MB to audit.log.1 and on to audit.log.9) and mirrored to the system log (macOS
// unified log / syslog) as a second copy that a process running as you can
// add to but not quietly rewrite:
//
//	log show --last 1d --predicate 'eventMessage CONTAINS "ocluso"'
package audit

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/syslog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/DeeAjayi/ocluso/internal/keyformat"
	"github.com/DeeAjayi/ocluso/internal/redact"
)

// Entry is one audit record.
type Entry struct {
	Time    time.Time `json:"time"`
	ID      string    `json:"id,omitempty"`     // links an "access" to its "end"
	Event   string    `json:"event"`            // access | end | denied | failed | read | check | copy | add | rotate | cancel | edit | remove | setup | teardown | pause | resume | keychain-read | keychain-watch
	Actor   string    `json:"actor"`            // "human" or the agent's name (claude-code, codex, cursor, mcp-client…)
	Client  string    `json:"client,omitempty"` // what an MCP client calls itself, e.g. "Zed 1.2"
	Via     string    `json:"via,omitempty"`    // run | shim | mcp | check | cli | gui | hook | watch
	Tokens  []string  `json:"tokens,omitempty"` // token NAMES
	Command string    `json:"command,omitempty"`
	Cwd     string    `json:"cwd,omitempty"`
	PID     int       `json:"pid,omitempty"`
	Parent  string    `json:"parent,omitempty"` // parent process name and pid, e.g. "zsh[123]"
	Chain   []string  `json:"chain,omitempty"`  // the programs behind it, nearest first: sh, node, npm install, zsh, Terminal
	// Remote: the command came in over SSH, and how: "ssh from 192.0.2.7",
	// "tmux attached over ssh", "ssh (only the variables say so)". The address
	// is what SSH_CONNECTION said, which a program can change.
	Remote string `json:"remote,omitempty"`
	// Session is the agent's own id for the conversation it runs in, when it
	// says so. It tells two sessions of one agent apart. Only level trace sends it.
	Session string `json:"session,omitempty"`
	// Project is the project an agent's conversation started in, and
	// InProject the folder's project when the use was in another one.
	Project    string `json:"project,omitempty"`
	InProject  string `json:"in_project,omitempty"`
	Result     string `json:"result,omitempty"` // exit code, check status, guard rule…
	DurationMS int64  `json:"duration_ms,omitempty"`
	Hidden     int64  `json:"hidden,omitempty"` // how often a value was masked in the output
	// Hosts the command connected to through ocluso's recorder ("end" of a use
	// of a key with --record-hosts): host, or host:port when not the usual one.
	Hosts []string `json:"hosts,omitempty"`
	// Earlier says which earlier yes let a use through with no new question:
	// "yes for ~/infra, open until 15:04" on an "access" (a Touch ID approval
	// that was still open), "yes for AWS's own services: new host …" on an
	// "end" (a key that asks before a new host). Empty for a use that was asked
	// about, and for keys that never ask. It stays on this machine: the copy
	// sent with `log --to` doesn't carry it.
	Earlier string `json:"earlier,omitempty"`
	// event "gateway": requests a command sent through ocluso. Counts only.
	Requests   int64 `json:"requests,omitempty"`
	Errors     int64 `json:"errors,omitempty"`
	Redactions int64 `json:"redactions,omitempty"`
	// Keys tells which key was behind a name. Only level trace sends it.
	Keys []Key `json:"keys,omitempty"`
	// Extra marks entries that did not exist when people agreed to the levels
	// names and full. Only level trace sends them.
	Extra bool `json:"extra,omitempty"`
}

// Key identifies a key without giving it away.
type Key struct {
	Name     string `json:"name"`
	Provider string `json:"provider,omitempty"`
	// Print is "sha256:" and the base64 of the key's SHA-256, as in GitHub's
	// audit log. Only for long random keys: anything else could be guessed.
	Print string `json:"print,omitempty"`
	// ID is public: an AWS access key id, or the fingerprint sshd logs.
	ID string `json:"id,omitempty"`
}

var sessionRe = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z_-]{7,63}$`)

// session is the id an agent gives its conversation, "" if it gives none or
// something that isn't a plain id.
func session() string { return SessionID() }

// SessionID is the id the agent that started this process gives its
// conversation, "" if it gives none or something that isn't a plain id.
func SessionID() string { return SessionFrom(os.Getenv) }

// SessionFrom is SessionID for another process's variables.
func SessionFrom(getenv func(string) string) string {
	for _, v := range []string{"CLAUDE_CODE_SESSION_ID", "CODEX_THREAD_ID"} {
		if s := PlainID(getenv(v)); s != "" {
			return s
		}
	}
	return ""
}

// PlainID returns s if it is a plain id, else "".
func PlainID(s string) string {
	if !sessionRe.MatchString(s) {
		return ""
	}
	return s
}

// MaxSize triggers rotation. With keepOld older files that is 100 MB at most:
// months for most people, and some weeks for somebody whose agents use keys
// thousands of times a day. Leaks are often found that late.
const (
	MaxSize = 10 << 20
	keepOld = 9
)

// files returns the log's files, oldest first. recent leaves out all but the
// newest two, which is enough for everything that runs often.
func files(recent bool) (out []string) {
	for i := keepOld; i > 0; i-- {
		if i == 1 || !recent {
			out = append(out, path+"."+strconv.Itoa(i))
		}
	}
	return append(out, path)
}

// rotate makes room if the file is full. One process at a time, and it looks
// again: a second one would push out what the first has just put away.
func rotate() {
	full := func() bool { fi, err := os.Stat(path); return err == nil && fi.Size() > MaxSize }
	if !full() {
		return
	}
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil || !full() {
		return
	}
	fs := files(false)
	for i := range fs[1:] {
		if _, err := os.Lstat(fs[i+1]); err == nil {
			if os.Rename(fs[i+1], fs[i]) != nil {
				return
			}
		}
	}
}

var path string

// SetPath sets the log file location (done once by the CLI).
func SetPath(p string) { path = p }

// Path returns the log file location.
func Path() string { return path }

// NewID returns a short random id.
func NewID() string {
	b := make([]byte, 6)
	rand.Read(b)
	return hex.EncodeToString(b)
}

var (
	shapes    = regexp.MustCompile(`(ghp_|github_pat_|gho_|ghs_|glpat-|sk-ant-|sk-proj-|sk-|xox[abpr]-|xoxe\.|AKIA|ASIA|AIza|eyJ|npm_|hf_|gsk_|xai-|r8_|figd_|ntn_|lin_api_|sbp_|napi_|nfp_|vcp_|cf[au]t_|do[op]_v1_|HRKU-|rnd_|pul-|bkua_|CCIPAT_|PMAK-|sntry[us]_|[sr]k_(?:live|test)_|SG\.)[A-Za-z0-9_.\-]{8,}`)
	authLike  = regexp.MustCompile(`(?i)((authorization|x-api-key|private-token|api[-_]?key|token|password|secret)\s*[:=]\s*(bearer\s+|basic\s+)?)("[^"]*"|'[^']*'|[^\s'"]+)`)
	maxCmdLen = 400
)

// MaskCommand removes known values and anything shaped like a credential.
func MaskCommand(cmd string, secrets []redact.Secret) string {
	if len(secrets) > 0 {
		cmd = redact.String(cmd, secrets)
	}
	cmd = shapes.ReplaceAllString(cmd, "[REDACTED]")
	cmd = keyformat.Mask(cmd, "[REDACTED]") // the company's and the user's own
	cmd = authLike.ReplaceAllStringFunc(cmd, func(m string) string {
		sub := authLike.FindStringSubmatch(m)
		v := strings.Trim(sub[4], `"'`)
		if strings.HasPrefix(v, "$") || strings.HasPrefix(v, "[REDACTED") || len(v) < 6 {
			return m
		}
		return sub[1] + "[REDACTED]"
	})
	if len(cmd) > maxCmdLen {
		cmd = cmd[:maxCmdLen] + "…"
	}
	return cmd
}

// Log appends e. Failures are silent: auditing must never break a command.
func Log(e Entry, secrets ...redact.Secret) {
	if path == "" {
		return
	}
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	if e.PID == 0 {
		e.PID = os.Getpid()
	}
	if e.Parent == "" {
		e.Parent = parentDesc()
	}
	if e.Cwd == "" {
		e.Cwd, _ = os.Getwd()
	}
	if e.Session == "" && e.Actor != "human" && e.Via != "watch" { // the watch writes about other processes
		e.Session = session()
	}
	e.Command = MaskCommand(e.Command, secrets)
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	b = append(b, '\n')
	_ = os.MkdirAll(filepath.Dir(path), 0o700)
	rotate()
	// O_APPEND writes below PIPE_BUF are atomic, so concurrent ocluso
	// processes don't interleave lines.
	if f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
		f.Write(b)
		f.Close()
	}
	if Ship != nil {
		Ship(e)
	}
	mirror(e, b)
}

// Ship, if set, gets every entry after it was written. It must be quick.
var Ship func(Entry)

// mirror sends the line to the system log. macOS no longer shows what Go's
// syslog package sends (seen on macOS 26), so the system's own tool does it
// there, with the text on stdin.
func mirror(e Entry, b []byte) {
	if testing.Testing() {
		return
	}
	if os.Getenv("OCLUSO_NO_SYSLOG") != "" && (optOutAlways || e.Actor == "" || e.Actor == "human") {
		return // an agent can't switch off the copy it can't edit
	}
	text := mark() + strings.TrimSpace(string(b))
	if runtime.GOOS == "darwin" {
		c := exec.Command("/usr/bin/logger", "-p", "auth.notice", "-t", "ocluso")
		c.Stdin = strings.NewReader(text)
		c.Env = []string{"PATH=/usr/bin:/bin"}
		c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		atMost(mirrorWait, func() { _ = c.Run() })
		return
	}
	atMost(mirrorWait, func() {
		if w, err := syslog.New(syslog.LOG_NOTICE|syslog.LOG_AUTH, "ocluso"); err == nil {
			w.Notice(text)
			w.Close()
		}
	})
}

// TestsOptOut keeps the tests away from the real system log.
func TestsOptOut() bool { return optOutAlways && os.Getenv("OCLUSO_NO_SYSLOG") != "" }

// mirrorWait is how long a command waits for the system log at most. It takes
// a few milliseconds, unless the computer is in trouble.
const mirrorWait = 150 * time.Millisecond

func atMost(d time.Duration, f func()) {
	done := make(chan struct{})
	go func() { f(); close(done) }()
	select {
	case <-done:
	case <-time.After(d):
	}
}

// mark starts each line. It names the log file by a hash, so that another
// user's or a test's entries are never taken for removed ones of this log.
func mark() string {
	h := sha256.Sum256([]byte(path))
	return "ocluso audit " + hex.EncodeToString(h[:4]) + " "
}

// System reads the lines of the system log's copy since t. They can't be
// changed or removed without administrator rights, only added to.
func System(t time.Time) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var c *exec.Cmd
	if runtime.GOOS == "darwin" {
		c = exec.CommandContext(ctx, "/usr/bin/log", "show", "--start", t.Local().Format("2006-01-02 15:04:05"), "--style", "ndjson", "--predicate", `process == "logger" AND eventMessage BEGINSWITH "`+mark()+`"`)
	} else {
		c = exec.CommandContext(ctx, "journalctl", "--since", t.Local().Format("2006-01-02 15:04:05"), "-t", "ocluso", "-o", "json", "--no-pager")
	}
	out, err := c.Output()
	if err != nil {
		return nil, err
	}
	return systemLines(out), nil
}

func systemLines(out []byte) (lines []string) {
	for _, l := range strings.Split(string(out), "\n") {
		var m struct {
			Mac   string `json:"eventMessage"`
			Linux string `json:"MESSAGE"`
		}
		if json.Unmarshal([]byte(l), &m) != nil {
			continue
		}
		if text, ok := strings.CutPrefix(m.Mac+m.Linux, mark()); ok {
			lines = append(lines, text)
		}
	}
	return lines
}

// Missing returns the entries that are in the system's copy but no longer in
// the file. Very long lines are cut short by the system, so the start counts.
func Missing(system []string) ([]Entry, error) {
	have := map[string]bool{}
	const n = 120 // holds the time to the microsecond and the id
	key := func(l string) string { return l[:min(len(l), n)] }
	for _, p := range files(true) {
		b, err := os.ReadFile(p)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		for _, l := range strings.Split(string(b), "\n") {
			have[key(l)] = true
		}
	}
	var out []Entry
	for _, l := range system {
		if have[key(l)] {
			continue
		}
		var e Entry
		if json.Unmarshal([]byte(l), &e) != nil {
			e = Entry{Event: "unreadable", Result: "cut short by the system log"}
		}
		out = append(out, e)
	}
	return out, nil
}

// Filter selects entries for Read.
type Filter struct {
	Since     time.Time
	Token     string
	AgentOnly bool
	Event     string
	Session   string // the start is enough
	ID        string // one use, from its start to its end
	Print     string // a key's print or public id
	Earlier   bool   // only what went through on an earlier yes
	Limit     int    // newest N; 0 = all
	Old       bool   // look in the older files too
}

// Match reports whether e passes the filter.
func (f Filter) Match(e Entry) bool {
	if !f.Since.IsZero() && e.Time.Before(f.Since) {
		return false
	}
	if f.AgentOnly && (e.Actor == "" || e.Actor == "human") {
		return false
	}
	if f.Event != "" && e.Event != f.Event || !strings.HasPrefix(e.Session, f.Session) || f.ID != "" && (e.ID == "" || !strings.HasPrefix(e.ID, f.ID)) {
		return false
	}
	if f.Earlier && e.Earlier == "" {
		return false
	}
	if f.Print != "" && !slices.ContainsFunc(e.Keys, func(k Key) bool { return k.Print == f.Print || k.ID == f.Print }) {
		return false
	}
	if f.Token != "" {
		found := false
		for _, t := range e.Tokens {
			found = found || t == f.Token
		}
		if !found {
			return false
		}
	}
	return true
}

// Each calls fn for the entries of the newest two files, oldest first. Lines
// that are damaged or absurdly long are skipped.
func Each(fn func(Entry)) error { return each(true, fn) }

func each(recent bool, fn func(Entry)) error {
	// The newest file is opened first: if the log rotates in between, the next
	// name then leads to the same file, which must not count twice.
	names := files(recent)
	var open []*os.File
	defer func() {
		for _, f := range open {
			f.Close()
		}
	}()
	for i := len(names) - 1; i >= 0; i-- {
		f, err := os.Open(names[i])
		if err != nil {
			if i == len(names)-1 && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			continue // the newer part is still worth having
		}
		fi, err := f.Stat()
		same := func(o *os.File) bool { x, err := o.Stat(); return err == nil && os.SameFile(x, fi) }
		if err != nil || slices.ContainsFunc(open, same) {
			f.Close()
			continue
		}
		open = append(open, f)
	}
	for _, fh := range slices.Backward(open) {
		scan(fh, fn)
	}
	return nil
}

// scan calls fn for each entry of fh. Lines that are damaged or absurdly long
// are skipped, and so is a last line without a newline: it is still being written.
func scan(fh *os.File, fn func(Entry)) {
	r := bufio.NewReaderSize(fh, 256<<10)
	for long := false; ; {
		line, err := r.ReadSlice('\n')
		var e Entry
		if err == nil && !long && json.Unmarshal(line, &e) == nil {
			fn(e)
		}
		long = errors.Is(err, bufio.ErrBufferFull)
		if err != nil && !long {
			return
		}
	}
}

// EachOlder calls fn for the entries of the older files, the ones Each leaves
// out, whose time is in [from, to), newest file first. It stops after the
// first file that starts before from: what is older was seen before. The
// files are all opened first, so a rotation meanwhile can't show one twice.
func EachOlder(from, to time.Time, fn func(Entry)) error {
	var open []*os.File
	defer func() {
		for _, f := range open {
			f.Close()
		}
	}()
	for i := 2; i <= keepOld; i++ {
		fh, err := os.Open(path + "." + strconv.Itoa(i))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		fi, err := fh.Stat()
		same := func(o *os.File) bool { x, err := o.Stat(); return err == nil && os.SameFile(x, fi) }
		if err != nil || slices.ContainsFunc(open, same) {
			fh.Close()
			continue
		}
		open = append(open, fh)
	}
	for _, fh := range open {
		var first time.Time
		scan(fh, func(e Entry) {
			t := e.Time
			if t.IsZero() {
				return
			}
			if first.IsZero() || t.Before(first) {
				first = t
			}
			if !t.Before(from) && t.Before(to) {
				fn(e)
			}
		})
		if !first.IsZero() && first.Before(from) {
			break
		}
	}
	return nil
}

// Read returns matching entries, oldest first.
func Read(f Filter) ([]Entry, error) {
	var out []Entry
	err := each(!f.Old, func(e Entry) {
		if f.Match(e) {
			out = append(out, e)
		}
	})
	if err != nil {
		return nil, err
	}
	if f.Limit > 0 && len(out) > f.Limit {
		out = out[len(out)-f.Limit:]
	}
	return out, nil
}
