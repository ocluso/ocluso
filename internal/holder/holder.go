// Package holder is ocluso's key holder inside the signed app: a process
// (cmd/ocluso-holder, shipped in Ocluso.app with hardened runtime) that keeps
// keys in a keychain file of its own, where each item trusts the holder alone,
// and uses them on a caller's behalf. Keys there are out of reach of
// `security find-generic-password` and of every other program running as the
// user, without a second macOS user or an administrator password. The design
// and its limits are in docs/HOLDER.md.
//
// The holder has two sockets:
//
//   - holder.sock speaks this package's Request/Reply: moving a key in and
//     back, its policy, listing, and SSH signing. One operation gives a value
//     out: "raw", for a tool the person named for that key, after Touch ID
//     each time. "back" writes the key into the login keychain from inside
//     the holder, after Touch ID.
//   - gateway.sock speaks internal/broker's protocol exactly (broker.Open),
//     so a caller can't tell holder from broker: "http" and "git" open a
//     loopback gateway with the key's allowed hosts.
//
// Both check the caller: same user, and when the holder is Developer ID
// signed, ocluso's CLI or app signed by the same team (as the Touch ID helper
// does since #54).
//
// This file and client.go are plain Go, so the CLI can use them; the parts
// that need the Security framework are in internal/holder/mac.
package holder

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/DeeAjayi/ocluso/internal/broker"
	"github.com/DeeAjayi/ocluso/internal/keyring"
	"golang.org/x/crypto/ssh"
)

// Kinds of key the holder keeps.
const (
	KindToken = "token" // an API key or token, used through the gateway
	KindSSH   = "ssh"   // an SSH private key, used to sign (ssh, git commits)
)

// Service is the keychain service of the holder's items, in its own keychain.
const Service = "ocluso-holder"

// Item is what one keychain item holds. The value and its policy are one
// item on purpose: the keychain lets another program delete an item, and
// plant one of its own, but a planted item can only carry its planter's own
// value, never widen the policy of a value it can't read.
type Item struct {
	Kind   string             `json:"kind"`
	Value  string             `json:"value"`
	Policy broker.TokenPolicy `json:"policy"`
	// Touch: Touch ID for every use. For SSH keys now; tokens refuse it until
	// the gateway can ask.
	Touch bool `json:"touch,omitempty"`
	// Raw names the tools that may have the value itself, each time with
	// Touch ID: tools no gateway can serve, such as terraform. Empty: none.
	Raw   []string  `json:"raw,omitempty"`
	Added time.Time `json:"added"`
}

// Encode is the item as stored.
func (it Item) Encode() ([]byte, error) { return json.Marshal(it) }

// DecodeItem reads a stored item. Unknown fields are an error: an item this
// holder doesn't fully understand is not used.
func DecodeItem(b []byte) (Item, error) {
	var it Item
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&it); err != nil {
		return Item{}, fmt.Errorf("unreadable holder item: %w", err)
	}
	if it.Kind != KindToken && it.Kind != KindSSH {
		return Item{}, fmt.Errorf("unreadable holder item: kind %q", it.Kind)
	}
	return it, nil
}

// Check refuses an item that would not do what it says.
func (it Item) Check(name string) error {
	if err := keyring.ValidateName(name); err != nil {
		return err
	}
	if it.Value == "" {
		return errors.New("an empty value")
	}
	switch it.Kind {
	case KindToken:
		if it.Touch {
			return errors.New("Touch ID for each use of a token in the holder isn't built yet; keep the key at Ask instead")
		}
		for _, tool := range it.Raw {
			if err := CheckRawTool(tool); err != nil {
				return err
			}
		}
		return checkPolicy(name, it.Policy)
	case KindSSH:
		if len(it.Raw) > 0 {
			return errors.New("an SSH key is never handed out, to any tool")
		}
		if _, err := ssh.ParseRawPrivateKey([]byte(it.Value)); err != nil {
			return fmt.Errorf("not an SSH private key the holder can use (a key with a passphrase can't be held): %v", err)
		}
		if len(it.Policy.Hosts) > 0 || len(it.Policy.Methods) > 0 || len(it.Policy.Paths) > 0 || it.Policy.Scheme != "" || it.Policy.Header != "" || it.Policy.GitUser != "" {
			return errors.New("an SSH key takes no hosts, methods, paths, scheme, header or git user")
		}
		return nil
	}
	return fmt.Errorf("unknown kind %q (token or ssh)", it.Kind)
}

var toolRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,62}$`)

// servedTools go through the gateway. runsAnything matches programs that run
// whatever code or command they are given, so naming one would give the key to
// any program: also with a version (python3.12, node-22) and in any case, as
// macOS file names ignore it. It can't be complete: the prompt shows the
// command, and that is what a person decides by.
var (
	servedTools  = []string{"gh", "git"}
	runsAnything = regexp.MustCompile(`(?i)^(?:` + strings.Join([]string{
		// shells, and what runs a command as someone or somewhere else
		`(?:ba|z|da|k|mk|pdk|a|tc|c|fi|pw|po|el|nu|xon)?sh|nu|busybox|toybox|sudo|doas|su|login|ssh|sshpass|autossh|mosh|chroot|security|ocluso`,
		// interpreters
		`pythonw?|pypy|ipython|nodejs|node|deno|bun|tsx|ts-node|ruby|irb|perl|php|luajit|lua|osascript|swift|tclsh|wish|expect|[gmn]?awk|java|jshell|groovy|kotlin|scala|dotnet|rscript|r|julia|elixir|iex|erl|escript|ghci|runghc`,
		`jupyter(?:-lab|-notebook)?|lldb|gdb`,
		// package runners, and tools that run a project's scripts
		`pip|pytest|py\.test|tox|nox|pre-commit|ansible(?:-playbook|-console|-pull)?`,
		`npm|npx|pnpm|pnpx|yarn|yarnpkg|bunx|corepack|nodemon|uv|uvx|pipx|pipenv|poetry|pdm|hatch|rye|conda|mamba|bundle|bundler|go|cargo|nix|nix-shell|mise|asdf|direnv`,
		// build and task runners
		`[gb]?make|cmake|ninja|just|task|rake|gradle|gradlew|mvn|ant|bazel|xcrun|xcodebuild`,
		// wrappers, also those that fill in secrets
		`dotenv|dotenvx|aws-vault|chamber|doppler|op|hyperfine|watchman`,
		`env|exec|command|eval|xargs|find|g?time|g?timeout|g?nice|renice|g?nohup|setsid|g?stdbuf|unbuffer|caffeinate|arch|script|watch|watchexec|entr|parallel|flock|launchctl|open|at|batch|crontab|tmux|screen|zellij|socat|ncat`,
		// what only prints: the environment, or a file such as /dev/stdin
		`printenv|cat`,
		// containers, editors and pagers with a shell inside
		`docker|docker-compose|podman|nerdctl|vim?|nvim|emacs|less|more|man`,
	}, "|") + `)(?:[-_]?v?[0-9][0-9.]*[dt]{0,2})?$`)
)

// CheckRawTool refuses a name that can't be in Item.Raw.
func CheckRawTool(tool string) error {
	switch {
	case !toolRe.MatchString(tool):
		return fmt.Errorf("%.40q is not the name of a tool, such as terraform", tool)
	case slices.Contains(servedTools, strings.ToLower(tool)):
		return fmt.Errorf("%s goes through the holder, so it needs no key itself", tool)
	case runsAnything.MatchString(tool):
		return fmt.Errorf("%s runs any program or code it is given, so it can't be given the key itself; name the tool that needs it", tool)
	}
	return nil
}

// checkPolicy has internal/broker judge a token's policy, so the holder
// accepts exactly what the broker does.
func checkPolicy(name string, tp broker.TokenPolicy) error {
	if len(tp.Hosts) == 0 {
		return errors.New("a token in the holder needs at least one allowed host")
	}
	if err := broker.ValidateToken(name, tp); err != nil {
		_, msg, ok := strings.Cut(err.Error(), ": ")
		if !ok {
			msg = err.Error()
		}
		return errors.New(msg)
	}
	return nil
}

// Dir is the holder's folder under home: its keychain and sockets. It is not
// under ocluso's config folder, which $OCLUSO_HOME can move: the holder
// finds home from the user database, the CLI from $HOME.
func Dir(home string) string {
	return filepath.Join(home, "Library", "Application Support", "ocluso-holder")
}

// SocketPath is holder.sock: moving keys, policies, signing.
func SocketPath(home string) string { return filepath.Join(Dir(home), "holder.sock") }

// GatewayPath is gateway.sock: internal/broker's protocol.
func GatewayPath(home string) string { return filepath.Join(Dir(home), "gateway.sock") }

// KeychainPath is the holder's own keychain file.
func KeychainPath(home string) string { return filepath.Join(Dir(home), "holder.keychain-db") }

// Request is one JSON line on holder.sock.
type Request struct {
	Op     string              `json:"op"` // status | list | put | policy | raw | back | remove | ssh-pub | ssh-sign
	Name   string              `json:"name,omitempty"`
	Kind   string              `json:"kind,omitempty"`
	Value  string              `json:"value,omitempty"` // put only
	Policy *broker.TokenPolicy `json:"policy,omitempty"`
	Touch  *bool               `json:"touch,omitempty"`
	Data   []byte              `json:"data,omitempty"`  // ssh-sign: what to sign
	Flags  uint32              `json:"flags,omitempty"` // ssh-sign: the agent protocol's flags
	// Test (put, tokens only): an https address at an allowed host. The key
	// goes in only if a GET there, through the holder's gateway, is answered
	// with a 2xx status. See Reply.Test.
	Test string `json:"test,omitempty"`
	// Raw (put, policy): the tools that may have the value itself (Item.Raw).
	// nil: no change; empty: none.
	Raw *[]string `json:"raw,omitempty"`
	// The rest is for raw, and what the person sees. The caller says all of it.
	Tool    string `json:"tool,omitempty"`    // the tool that gets the value
	Program string `json:"program,omitempty"` // the full path of the program the caller starts, called Tool
	Command string `json:"command,omitempty"` // the command line
	Folder  string `json:"folder,omitempty"`  // the full path of the folder it runs in
	Cut     bool   `json:"cut,omitempty"`     // Command is not all of it
}

// Question is what the person is asked. A caller's words in it are cleaned.
type Question struct {
	What  string // completes "WHO wants to …"
	Actor string // the AI agent that asks, "" for a person
	// The rest is set only when a tool is to get a key itself (raw).
	Key, Tool, Program, Command, Folder string
	Cut                                 bool // Command is not all of it
}

// Reply is the one-line answer.
type Reply struct {
	Error  string     `json:"error,omitempty"`
	Status *Status    `json:"status,omitempty"`
	Keys   []KeyInfo  `json:"keys,omitempty"`
	Pub    string     `json:"pub,omitempty"` // ssh-pub: an authorized_keys line
	Sig    *Signature `json:"sig,omitempty"`
	Test   *Tested    `json:"test,omitempty"` // put with Test: what came of it, also next to Error
	// Value answers "raw", and nothing else ever.
	Value string `json:"value,omitempty"`
	// Declined: a person was asked, and did not say yes.
	Declined bool `json:"declined,omitempty"`
}

// Tested is a test request made before a key went in.
type Tested struct {
	Method string `json:"method"`
	URL    string `json:"url"`
	Status int    `json:"status,omitempty"` // the HTTP status; 0: no answer, see Error
	OK     bool   `json:"ok"`
	Error  string `json:"error,omitempty"` // why it doesn't count, in words
}

// Status is what "status" tells.
type Status struct {
	Version  string `json:"version"`
	Team     string `json:"team,omitempty"` // "" when not Developer ID signed
	Checks   string `json:"checks"`         // how callers are checked, in words
	Keychain string `json:"keychain"`
	Gateway  string `json:"gateway,omitempty"`
	Keys     int    `json:"keys"`
}

// KeyInfo describes a held key without its value.
type KeyInfo struct {
	Name   string             `json:"name"`
	Kind   string             `json:"kind"`
	Policy broker.TokenPolicy `json:"policy"`
	Touch  bool               `json:"touch,omitempty"`
	Raw    []string           `json:"raw,omitempty"` // tools that may have the value itself, with Touch ID each time
	Added  time.Time          `json:"added"`
	Pub    string             `json:"pub,omitempty"` // SSH keys: the public half
	Error  string             `json:"error,omitempty"`
}

// Signature is an SSH signature as the agent protocol returns it.
type Signature struct {
	Format string `json:"format"`
	Blob   []byte `json:"blob"`
	Rest   []byte `json:"rest,omitempty"`
}
