package broker

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

// The separate-user install for the app (docs/BROKER.md, "In the app"): the
// same steps as the install and migrate scripts, run as root in one go, so
// that macOS asks for the admin password once. The app runs `ocluso broker
// setup` with its authorization and hands it a SetupRequest on stdin; values
// arrive hex-encoded on stdin, never on a command line. Progress goes out as
// one JSON object per line (Progress).

// SetupRequest is what the app hands `ocluso broker setup` on stdin.
type SetupRequest struct {
	V        int        `json:"v"`
	OwnerUID int        `json:"owner_uid"`         // the person the broker answers
	Service  string     `json:"service,omitempty"` // keychain service; "ocluso" if empty
	Keys     []SetupKey `json:"keys"`
	// KeychainWatch adds the keychain watch's LaunchDaemon too.
	KeychainWatch bool `json:"keychain_watch,omitempty"`
}

// SetupKey is one key to move: its value, hex-encoded, and where it may go.
type SetupKey struct {
	Name     string      `json:"name"`
	ValueHex string      `json:"value_hex"`
	Policy   TokenPolicy `json:"policy"`
}

// Progress is one line of what Setup, ReadKeys and Remove print. Step is
// user, files, keychain, daemon, policy or key (with Key); State is started,
// done or failed (with Error). The last line has Done, and for Setup the
// keys that moved and the ones that didn't. Never a value.
type Progress struct {
	Step   string   `json:"step,omitempty"`
	Key    string   `json:"key,omitempty"`
	State  string   `json:"state,omitempty"`
	Error  string   `json:"error,omitempty"`
	Done   bool     `json:"done,omitempty"`
	Moved  []string `json:"moved,omitempty"`
	Failed []string `json:"failed,omitempty"`
}

// Runner runs a script of ours as root: text, never a file a program running
// as the person could swap. stdin may be nil.
type Runner func(script string, stdin io.Reader, stdout, stderr io.Writer) error

// RunAsRoot is the Runner for a process that is root already: /bin/sh -c
// with a PATH of the system's own folders (an authorized tool may start with
// none).
func RunAsRoot(script string, stdin io.Reader, stdout, stderr io.Writer) error {
	cmd := exec.Command("/bin/sh", "-c", script)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "HOME=/var/root", "LC_ALL=C"}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	return cmd.Run()
}

var hexRe = regexp.MustCompile(`^(?:[0-9a-f]{2})+$`)

// Validate refuses a request Setup could not carry out exactly.
func (r SetupRequest) Validate() error {
	if r.V != 1 {
		return fmt.Errorf("this ocluso reads setup requests of version 1, not %d", r.V)
	}
	if r.OwnerUID <= 0 {
		return errors.New("owner_uid must be the person's uid, not root's")
	}
	seen := map[string]bool{}
	for _, k := range r.Keys {
		if err := ValidateToken(k.Name, k.Policy); err != nil {
			return err
		}
		if len(k.Policy.Hosts) == 0 {
			return fmt.Errorf("%s: name at least one host it may reach", k.Name)
		}
		if seen[k.Name] {
			return fmt.Errorf("%s is named twice", k.Name)
		}
		seen[k.Name] = true
		if !hexRe.MatchString(k.ValueHex) || len(k.ValueHex) > 1<<20 {
			return fmt.Errorf("%s: value_hex must be the value in lowercase hex", k.Name)
		}
	}
	return nil
}

// Setup installs the broker as plan says, writes each key's policy and moves
// each key into the daemon's keychain, reporting on out. The keys' copies in
// the person's login keychain are not touched: once a key moved, the person's
// own ocluso hands it over (ocluso broker handover). Run it again and it
// does no harm: every step checks what is there.
func Setup(plan InstallPlan, req SetupRequest, out io.Writer, run Runner) error {
	enc := json.NewEncoder(out)
	say := func(p Progress) { enc.Encode(p) }
	if err := req.Validate(); err != nil {
		say(Progress{Step: "request", State: "failed", Error: err.Error()})
		return err
	}
	plan.Names = nil
	plan.KeychainWatch = plan.KeychainWatch || req.KeychainWatch
	for _, k := range req.Keys {
		plan.Names = append(plan.Names, k.Name)
	}
	if err := plan.Validate(); err != nil {
		say(Progress{Step: "request", State: "failed", Error: err.Error()})
		return err
	}

	// The install script, its steps marked "== step: words".
	var errb bytes.Buffer
	pr, pw := io.Pipe()
	step := ""
	steps := make(chan struct{})
	go func() {
		defer close(steps)
		sc := bufio.NewScanner(pr)
		for sc.Scan() {
			line := sc.Text()
			if !strings.HasPrefix(line, "== ") {
				continue
			}
			name, _, _ := strings.Cut(strings.TrimPrefix(line, "== "), ":")
			if step != "" {
				say(Progress{Step: step, State: "done"})
			}
			step = name
			say(Progress{Step: step, State: "started"})
		}
		io.Copy(io.Discard, pr)
	}()
	err := run(plan.Script(), nil, pw, &errb)
	pw.Close()
	<-steps
	if err != nil {
		if step == "" {
			step = "user"
		}
		msg := lastLines(errb.String(), 3)
		if msg == "" {
			msg = err.Error()
		}
		say(Progress{Step: step, State: "failed", Error: msg})
		return fmt.Errorf("%s: %s", step, msg)
	}
	if step != "" {
		say(Progress{Step: step, State: "done"})
	}

	if len(req.Keys) == 0 {
		say(Progress{Done: true})
		return nil
	}
	say(Progress{Step: "policy", State: "started"})
	entries := map[string]TokenPolicy{}
	for _, k := range req.Keys {
		entries[k.Name] = k.Policy
	}
	if err := WritePolicyEntries(plan.Policy, entries); err != nil {
		say(Progress{Step: "policy", State: "failed", Error: err.Error()})
		return err
	}
	say(Progress{Step: "policy", State: "done"})

	var lines strings.Builder
	for _, k := range req.Keys {
		fmt.Fprintf(&lines, "%s %s\n", k.Name, k.ValueHex)
	}
	var got bytes.Buffer
	errb.Reset()
	err = run(render(daemonSideTmpl, plan), strings.NewReader(lines.String()), &got, &errb)
	ok := map[string]bool{}
	for _, l := range strings.Split(got.String(), "\n") {
		if n, found := strings.CutPrefix(l, "ok "); found {
			ok[n] = true
		}
	}
	end := Progress{Done: true}
	for _, k := range req.Keys {
		if ok[k.Name] {
			say(Progress{Step: "key", Key: k.Name, State: "done"})
			end.Moved = append(end.Moved, k.Name)
		} else {
			why := "not in the daemon's keychain afterwards"
			if err != nil {
				why = lastLines(errb.String(), 2)
			}
			say(Progress{Step: "key", Key: k.Name, State: "failed", Error: why})
			end.Failed = append(end.Failed, k.Name)
		}
	}
	say(end)
	if len(end.Failed) > 0 {
		return fmt.Errorf("%d key(s) did not move: %s", len(end.Failed), strings.Join(end.Failed, ", "))
	}
	return nil
}

// ReadKeys reads every key in the daemon's keychain, for the uninstall: name
// to value, hex-encoded. It asks the keychain itself what is there, so a key
// ocluso has lost track of is among them.
func ReadKeys(plan InstallPlan, run Runner) (map[string]string, error) {
	if err := plan.Validate(); err != nil {
		return nil, err
	}
	var out, errb bytes.Buffer
	if err := run(render(daemonReadTmpl, plan), nil, &out, &errb); err != nil {
		return nil, fmt.Errorf("could not read the daemon's keychain: %s", lastLines(errb.String(), 2))
	}
	keys := map[string]string{}
	for _, l := range strings.Split(out.String(), "\n") {
		if n, h, ok := strings.Cut(l, " "); ok && hexRe.MatchString(h) {
			keys[n] = h
		}
	}
	return keys, nil
}

// Remove takes the daemon away, with its copy of ocluso and its keychain.
// plan.Names are the keys that are safely back with the person; if the
// keychain holds any other, nothing is removed and the error names it. The
// policy, the log and the account stay, as with the uninstall script.
func Remove(plan InstallPlan, run Runner) error {
	if err := plan.Validate(); err != nil {
		return err
	}
	var errb bytes.Buffer
	if err := run(render(daemonRemoveTmpl, plan), nil, io.Discard, &errb); err != nil {
		return fmt.Errorf("could not remove the daemon: %s", lastLines(errb.String(), 2))
	}
	return nil
}

// WritePolicyEntries sets the policies of the given keys in the policy file
// at path, keeping every other key's, and leaves it root's and readable by
// all, as the install made it. The file is replaced in one rename, so the
// daemon never reads half of it.
func WritePolicyEntries(path string, entries map[string]TokenPolicy) error {
	p, err := Load(path)
	if err != nil {
		return err
	}
	if p.Tokens == nil {
		p.Tokens = map[string]TokenPolicy{}
	}
	for n, tp := range entries {
		p.Tokens[n] = tp
	}
	if err := p.validate(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(struct {
		Tokens map[string]TokenPolicy `json:"tokens"`
	}{p.Tokens}, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".broker-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.TrimSpace(strings.Join(lines, " "))
}
