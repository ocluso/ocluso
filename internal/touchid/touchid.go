// Package touchid keeps a value so that reading it needs the person at the
// Mac. The value is encrypted with a secret that only a key inside this Mac's
// Secure Enclave can work out again, and that key asks for Touch ID or the
// login password each time.
//
// No value is ever entrusted to a lock that was not opened once: NewLock has
// the user open it before there is anything in it.
package touchid

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/DeeAjayi/ocluso/internal/agent"
	"github.com/DeeAjayi/ocluso/internal/keyring"
)

// StoreName is the Store of tokens kept this way.
const StoreName = "touch-id"

// Wait is how long a prompt stays up.
const Wait = 60 * time.Second

const prefix = "ocluso-touch-id:1:"

// ErrDeclined means that the person said no or didn't answer.
type ErrDeclined struct{ Why string }

func (e ErrDeclined) Error() string { return e.Why }

// Backend stores sealed values in the OS keychain.
type Backend struct {
	Inner  keyring.Backend                // holds the sealed text
	Reason func(name, what string) string // the text in the system's own prompt
	Ask    func(name, what string) *Ask   // what ocluso's window says
	// Kept is told of a value whose approval lasts, because the person chose so.
	Kept   func(name, sum, value string, lasts time.Duration)
	Before func(name string) error      // may refuse before a prompt appears
	Asking func(name string)            // the prompt is about to appear
	After  func(name string, err error) // told how a prompt ended
	Locks  string                       // a file that makes prompts wait for each other
	Others func() []string              // the other copies of ocluso on this Mac: see Tieable
	ready  map[string]*Lock
	opened map[string]string // sealed texts this process saw open or made in a proven lock
	given  map[string]given  // values opened earlier, in a window that is still open
	mu     sync.Mutex        // the MCP server runs several commands at once

	tieOnce sync.Once
	tieErr  error
}

// given is a value opened earlier, and the sealed copy it came from.
type given struct{ sum, value string }

// Sum identifies a sealed copy, so that a value opened from it is not used
// once the key has been replaced. It says nothing about the value.
func Sum(sealed string) string {
	h := sha256.Sum256([]byte(sealed))
	return base64.RawStdEncoding.EncodeToString(h[:])
}

// Give hands this process a value that was opened earlier from the sealed
// copy with the given Sum. Get returns it without asking while the keychain
// still holds that copy. Whoever gives it must take it back (Take) when the
// approval it came from is over.
func (b *Backend) Give(name, sum, value string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.given == nil {
		b.given = map[string]given{}
	}
	b.given[name] = given{sum, value}
}

// Take forgets a given value.
func (b *Backend) Take(name string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.given, name)
}

func (b *Backend) Description() string { return "Touch ID on this Mac" }

// Asks tells the keyring router that reading prompts the user.
func (b *Backend) Asks() string { return "Touch ID" }

// Helper finds the program that talks to the Secure Enclave. It belongs to
// this very ocluso; PATH and the environment have no say.
func Helper() (string, error) {
	if p := testHelper(); p != "" {
		return p, nil
	}
	if runtime.GOOS != "darwin" {
		return "", errors.New("Touch ID keys need a Mac. On this system use --no-agents, or keep the key in a secret manager that asks you: ocluso sources")
	}
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	if r, err := filepath.EvalSymlinks(self); err == nil {
		self = r
	}
	if p := helperOf(self); p != "" {
		return p, nil
	}
	return "", errors.New("the Touch ID helper (ocluso-touch-id) is missing next to ocluso; reinstall ocluso. Your Touch ID keys are still there")
}

// helperOf is the helper that belongs to the ocluso at self, or "".
func helperOf(self string) string {
	dir := filepath.Dir(self)
	for _, p := range []string{filepath.Join(dir, "ocluso-touch-id"), filepath.Join(filepath.Dir(dir), "libexec", "ocluso-touch-id")} {
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 {
			return p
		}
	}
	return ""
}

type item struct {
	Blob []byte `json:"blob"`
	Eph  []byte `json:"eph"`
}

// Ask is what ocluso's own window says (touchid/window.swift). An agent can
// have written the command and the folder, so they must be cut and cleaned.
type Ask struct {
	Who     string   `json:"who"`
	Keys    []string `json:"keys,omitempty"`
	Title   string   `json:"title,omitempty"`   // instead of "WHO wants to give KEY to PROGRAM"
	Program string   `json:"program,omitempty"` // what gets the key
	Itself  bool     `json:"itself,omitempty"`  // a held key: PROGRAM gets the key itself, and the window says so
	Path    string   `json:"path,omitempty"`    // where PROGRAM is, in full
	Before  string   `json:"before,omitempty"`  // where the program of that name was before
	Command string   `json:"command,omitempty"`
	Folder  string   `json:"folder,omitempty"`
	// A question about a host a command wants to connect to (cli/hostask.go):
	// the host, what else a yes covers, and what Adviser (Claude, Gemini) makes
	// of it. An opinion, shown as one. A helper older than these fields leaves
	// them out.
	Host    string `json:"host,omitempty"`
	Covers  string `json:"covers,omitempty"`
	Adviser string `json:"adviser,omitempty"`
	Advice  string `json:"advice,omitempty"`
	// From is the process that asks, when that isn't this one: the key holder
	// asks for whoever is at its socket. The window shows that process's app,
	// or none if it finds none. 0: this process.
	From int `json:"from,omitempty"`
	// How long an approval may last, in seconds, for the person to choose
	// from. None: only this once.
	Offers []float64 `json:"offers,omitempty"`
	Usual  float64   `json:"usual,omitempty"`  // the one of them shown first
	Preset bool      `json:"preset,omitempty"` // that is chosen already, as the settings say
	// The command was longer than the window shows. What is cut off can't be
	// judged, so the window says so and offers this once only.
	Cut bool `json:"cut,omitempty"`
}

type request struct {
	Do     string  `json:"do"`
	Ask    *Ask    `json:"ask,omitempty"`
	Items  []item  `json:"items,omitempty"`
	Blob   []byte  `json:"blob,omitempty"`
	Eph    []byte  `json:"eph,omitempty"`
	Data   []byte  `json:"data,omitempty"` // what "sign" signs, and "mac" makes a check value of
	Reason string  `json:"reason,omitempty"`
	Socket string  `json:"socket,omitempty"` // "broker": where the broker listens
	ID     string  `json:"id,omitempty"`     // "broker": the request it asks about
	Wait   float64 `json:"wait,omitempty"`
	Quiet  bool    `json:"quiet,omitempty"`
	Plain  bool    `json:"plain,omitempty"`
	Tie    bool    `json:"tie,omitempty"` // "status": name the helper's own secret
	// "seal" and "unseal": the keychain item a Standard key's value belongs
	// to, and the value (seal) or its sealed copy (unseal). See seal.go.
	Service string `json:"service,omitempty"`
	Account string `json:"account,omitempty"`
	Value   []byte `json:"value,omitempty"`
	Sealed  string `json:"sealed,omitempty"`
}

type reply struct {
	Enclave bool     `json:"enclave"`
	Person  string   `json:"person"`
	Blob    []byte   `json:"blob"`
	Pub     []byte   `json:"pub"`
	Secret  []byte   `json:"secret"`
	Secrets [][]byte `json:"secrets"`
	Sig     []byte   `json:"signature"`
	OK      bool     `json:"ok"`
	For     float64  `json:"for"` // seconds the approval lasts; 0: this once
	Event   string   `json:"event"`
	Tie     string   `json:"tie"`  // names the helper's own secret; "": it can't tie keys to itself
	Seal    int      `json:"seal"` // the newest format of sealed values it opens; 0: none
	Sealed  string   `json:"sealed"`
	Value   []byte   `json:"value"`
	MAC     []byte   `json:"mac"` // "mac": the check value
	Error   string   `json:"error"`
	Detail  string   `json:"detail"`
}

func call(r request, limit time.Duration) (*reply, error) {
	bin, err := Helper()
	if err != nil {
		return nil, err
	}
	return callHelper(bin, r, limit)
}

func callHelper(bin string, r request, limit time.Duration) (*reply, error) {
	in, _ := json.Marshal(r)
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin)
	cmd.Env = helperEnv()
	cmd.Stdin = bytes.NewReader(in)
	out, err := cmd.Output()
	if ctx.Err() != nil {
		return nil, ErrDeclined{"nobody answered the Touch ID prompt"}
	}
	var o reply
	if err != nil || json.Unmarshal(out, &o) != nil {
		return nil, errors.New("the Touch ID helper did not work; see: ocluso doctor")
	}
	switch o.Error {
	case "":
		return &o, nil
	case "nobody":
		return nil, nobody(o.Detail)
	case "cancelled":
		return nil, ErrDeclined{"the Touch ID prompt was declined"}
	case "timeout":
		return nil, ErrDeclined{"nobody answered the Touch ID prompt"}
	case "no-enclave":
		return nil, ErrNoEnclave
	case "other-mac":
		return nil, ErrGone
	case "not-ocluso":
		return nil, ErrNotOcluso
	case "tied":
		return nil, ErrTied
	case "tie-secret":
		return nil, fmt.Errorf("%w (%s)", ErrTieSecret, o.Detail)
	case "sealed-damaged":
		return nil, ErrSealDamaged
	case "refused":
		return nil, fmt.Errorf("this Mac did not open the key (%s). If it came from another Mac or from before this one was erased, it can't be opened here", o.Detail)
	}
	return nil, fmt.Errorf("the Touch ID helper failed: %s", strings.TrimSpace(o.Error+" "+o.Detail))
}

// ErrNotOcluso means that a signed helper refused the program that started it:
// it answers only the ocluso it was installed with, signed by the same team.
var ErrNotOcluso = errors.New("the Touch ID helper answers only the ocluso it came with, signed by the same developer, and refused this one. Reinstall ocluso so the two match. Your Touch ID keys are still there")

// ErrGone means that the sealed value belongs to another Mac.
var ErrGone = errors.New("it was locked on another Mac, or before this one was erased, and can't be opened here")

func nobody(why string) error {
	switch why {
	case "locked":
		return keyring.ErrNotRead{Store: "Touch ID", Why: "needs Touch ID, and the screen is locked"}
	case "away":
		return keyring.ErrNotRead{Store: "Touch ID", Why: "needs Touch ID, and nobody has used this Mac for 10 minutes. Move the mouse and try again"}
	}
	return keyring.ErrNotRead{Store: "Touch ID", Why: "needs Touch ID, which works only at the Mac itself, not over SSH or from a background service"}
}

// ErrNoEnclave: this Mac can't ask for Touch ID at all.
var ErrNoEnclave = errors.New("this Mac has no Secure Enclave, which Touch ID keys need")

// Ready reports why a prompt can't be shown right now. It shows none.
func Ready() error {
	if _, err := Helper(); err != nil {
		return err
	}
	// The variables can be unset; the processes behind this one still lead to sshd.
	if os.Getenv("SSH_CONNECTION") != "" || os.Getenv("SSH_TTY") != "" || agent.RemoteHere().SSH {
		return nobody("ssh")
	}
	s, err := call(request{Do: "status"}, 10*time.Second)
	switch {
	case err != nil:
		return err
	case !s.Enclave:
		return ErrNoEnclave
	case s.Person != "":
		return nobody(s.Person)
	}
	return nil
}

// Lock is a Secure Enclave key plus the secret it was seen to give back.
type Lock struct{ blob, eph, secret []byte }

func derive(shared, eph []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, shared, eph, "ocluso-touch-id-1", 32)
}

// newLock makes a lock without trying it. With tie, only ocluso's signed
// helper can load its key.
func newLock(plain, tie bool) (*Lock, error) {
	k, err := call(request{Do: "new", Plain: plain}, 15*time.Second)
	if err != nil {
		return nil, err
	}
	pub, err := ecdh.P256().NewPublicKey(k.Pub)
	if err != nil || len(k.Blob) == 0 {
		return nil, errors.New("the Touch ID helper gave an unusable key")
	}
	e, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	shared, err := e.ECDH(pub)
	if err != nil {
		return nil, err
	}
	if tie {
		t, err := call(request{Do: "tie", Blob: k.Blob}, 15*time.Second)
		if err != nil {
			return nil, err
		}
		if !tied(t.Blob) {
			return nil, errors.New("the Touch ID helper gave an unusable key")
		}
		k.Blob = t.Blob
	}
	l := &Lock{blob: k.Blob, eph: e.PublicKey().Bytes()}
	l.secret, err = derive(shared, l.eph)
	return l, err
}

// Prepare has the user open a new lock for name, so that the next Set can
// store into it without asking. Call it before there is a value to lose.
func (b *Backend) Prepare(name string) error {
	if b.ready[name] != nil {
		return nil
	}
	if err := Ready(); err != nil {
		return err
	}
	l, err := newLock(false, b.tieable())
	if err != nil {
		return err
	}
	got, _, err := b.ask(name, "check that you can open ", l.blob, l.eph)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(got, l.secret) != 1 {
		return errors.New("the test opening gave a wrong result, so Touch ID was not used")
	}
	if b.ready == nil {
		b.ready = map[string]*Lock{}
	}
	b.ready[name] = l
	return nil
}

// ask shows the prompt. Prompts of several commands come one after another.
func (b *Backend) ask(name, what string, blob, eph []byte) (secret []byte, lasts time.Duration, err error) {
	q := request{Do: "open", Blob: blob, Eph: eph, Reason: b.Reason(name, what), Wait: Wait.Seconds()}
	if b.Ask != nil {
		q.Ask = b.Ask(name, what)
	}
	r, err := b.prompt([]string{name}, q)
	if err != nil {
		return nil, 0, err
	}
	if len(r.Secret) != 32 {
		return nil, 0, errors.New("the Touch ID helper gave no usable answer")
	}
	return r.Secret, chosen(q.Ask, r), nil
}

// chosen is how long the approval lasts: what was offered, or this once.
func chosen(q *Ask, r *reply) time.Duration {
	if q == nil || r.For <= 0 || !slices.Contains(q.Offers, r.For) {
		return 0
	}
	return time.Duration(r.For * float64(time.Second))
}

// prompt asks the person about names, through the hooks.
func (b *Backend) prompt(names []string, r request) (*reply, error) {
	name := strings.Join(names, ", ")
	if b.Before != nil {
		if err := b.Before(name); err != nil {
			return nil, err
		}
	}
	if b.Locks != "" {
		f, err := os.OpenFile(b.Locks, os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		for end := time.Now().Add(Wait); ; time.Sleep(100 * time.Millisecond) {
			if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err == nil {
				break
			}
			if time.Now().After(end) {
				return nil, keyring.ErrNotRead{Store: "Touch ID", Why: "needs Touch ID, and another prompt is still waiting for an answer"}
			}
		}
		if b.Before != nil { // the prompt before this one may have been declined
			if err := b.Before(name); err != nil {
				return nil, err
			}
		}
	}
	if b.Asking != nil {
		b.Asking(name)
	}
	out, err := call(r, Wait+10*time.Second)
	if b.After != nil {
		for _, n := range names {
			b.After(n, err)
		}
	}
	return out, err
}

// OpenAll asks once, with q in the window and reason in the system's prompt,
// and returns the values of names, which are kept behind Touch ID, the Sum of
// each sealed copy, and how long the approval lasts (0: this once).
// With no names it only asks: then label says what for, in the hooks.
func (b *Backend) OpenAll(names []string, label, reason string, q *Ask) (values, sums map[string]string, lasts time.Duration, err error) {
	if err := Ready(); err != nil {
		return nil, nil, 0, err
	}
	values, sums = map[string]string{}, map[string]string{}
	if len(names) == 0 {
		r, err := b.prompt([]string{label}, request{Do: "confirm", Ask: q, Reason: reason, Wait: Wait.Seconds()})
		if err == nil && !r.OK {
			err = errors.New("the Touch ID helper gave no usable answer")
		}
		if err != nil {
			return nil, nil, 0, err
		}
		return values, sums, chosen(q, r), nil
	}
	sealed := make([]string, len(names))
	boxes := make([][]byte, len(names))
	var items []item
	for i, n := range names {
		s, err := b.Inner.Get(n)
		if err != nil {
			return nil, nil, 0, fmt.Errorf("%s: %w", n, err)
		}
		blob, eph, box, err := split(s)
		if err != nil {
			return nil, nil, 0, fmt.Errorf("%s: %w", n, err)
		}
		sealed[i], boxes[i] = s, box
		items = append(items, item{blob, eph})
	}
	r, err := b.prompt(names, request{Do: "open", Items: items, Ask: q, Reason: reason, Wait: Wait.Seconds()})
	if err != nil {
		return nil, nil, 0, err
	}
	if len(r.Secrets) != len(names) {
		return nil, nil, 0, errors.New("the Touch ID helper gave no usable answer")
	}
	for i, n := range names {
		v, err := unseal(r.Secrets[i], n, boxes[i])
		if err != nil {
			return nil, nil, 0, err
		}
		sealed[i] = b.tieOpened(n, sealed[i])
		b.note(n, sealed[i])
		b.Give(n, Sum(sealed[i]), v)
		values[n], sums[n] = v, Sum(sealed[i])
	}
	return values, sums, chosen(q, r), nil
}

// Watch starts the helper's watcher. The channel closes when the screen locks
// or the watcher ends for any reason; stop ends it.
func Watch() (locked <-chan struct{}, stop func(), err error) {
	bin, err := Helper()
	if err != nil {
		return nil, nil, err
	}
	cmd := exec.Command(bin)
	cmd.Env = helperEnv()
	cmd.Stdin = strings.NewReader(`{"do":"watch"}`)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	ch := make(chan struct{})
	ready := make(chan bool, 1)
	go func() {
		defer close(ch)
		dec := json.NewDecoder(out)
		var first reply
		if dec.Decode(&first) != nil || first.Event != "watching" {
			ready <- false
			return
		}
		ready <- true
		var r reply
		_ = dec.Decode(&r) // anything, or the end, means: forget
	}()
	go func() { _ = cmd.Wait() }()
	select {
	case ok := <-ready:
		if !ok {
			_ = cmd.Process.Kill()
			return nil, nil, errors.New("the screen is locked, or the Touch ID helper can't tell")
		}
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		return nil, nil, errors.New("the Touch ID helper did not start watching")
	}
	return ch, func() { _ = cmd.Process.Kill() }, nil
}

func gcm(secret []byte) (cipher.AEAD, error) {
	c, err := aes.NewCipher(secret)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(c)
}

// seal encrypts value. The name is part of it: a sealed value moved to
// another name, whose prompt you might accept, does not open.
func (l *Lock) seal(name, value string) (string, error) {
	g, err := gcm(l.secret)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return join(l.blob, l.eph, g.Seal(nonce, nonce, []byte(value), []byte(name))), nil
}

func join(blob, eph, box []byte) string {
	e := base64.RawStdEncoding.EncodeToString
	return prefix + e(blob) + ":" + e(eph) + ":" + e(box)
}

func split(s string) (blob, eph, box []byte, err error) {
	rest, ok := strings.CutPrefix(s, prefix)
	p := strings.Split(rest, ":")
	if !ok || len(p) != 3 {
		return nil, nil, nil, errors.New("the stored Touch ID copy is damaged or from a newer ocluso")
	}
	var out [3][]byte
	for i := range p {
		if out[i], err = base64.RawStdEncoding.DecodeString(p[i]); err != nil || len(out[i]) == 0 {
			return nil, nil, nil, errors.New("the stored Touch ID copy is damaged")
		}
	}
	return out[0], out[1], out[2], nil
}

func unseal(secret []byte, name string, box []byte) (string, error) {
	g, err := gcm(secret)
	if err != nil {
		return "", err
	}
	if len(box) < g.NonceSize() {
		return "", errors.New("the stored Touch ID copy is damaged")
	}
	v, err := g.Open(nil, box[:g.NonceSize()], box[g.NonceSize():], []byte(name))
	if err != nil {
		return "", errors.New("the stored Touch ID copy is not " + name + "'s, or was changed")
	}
	return string(v), nil
}

// Set replaces name's value. The old one stays until the new one is stored in
// a lock the user has opened.
func (b *Backend) Set(name, value string) error {
	if err := b.Prepare(name); err != nil {
		return err
	}
	l := b.ready[name]
	s, err := l.seal(name, value)
	if err != nil {
		return err
	}
	unlock, err := b.writing(Wait)
	if err != nil {
		return err
	}
	defer unlock()
	before, berr := b.Inner.Get(name)
	if err := b.Inner.Set(name, s); err != nil {
		return err
	}
	// What is in the keychain now, opened with the secret the enclave gave.
	got, err := b.Inner.Get(name)
	if err == nil {
		var blob, eph, box []byte
		if blob, eph, box, err = split(got); err == nil {
			got, err = unseal(l.secret, name, box)
			if !bytes.Equal(blob, l.blob) || !bytes.Equal(eph, l.eph) || got != value {
				err = errors.New("it reads back differently")
			}
		}
	}
	if err != nil {
		if berr == nil {
			_ = b.Inner.Set(name, before)
		}
		return fmt.Errorf("the Touch ID copy could not be verified: %w", err)
	}
	b.note(name, s)
	return nil // the lock stays usable for name while this command runs
}

func (b *Backend) note(name, sealed string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.opened == nil {
		b.opened = map[string]string{}
	}
	b.opened[name] = sealed
}

// Proven reports whether the keychain still holds the very copy that this
// process stored or opened. Check it before giving up any other copy.
func (b *Backend) Proven(name string) bool {
	s, err := b.Inner.Get(name)
	b.mu.Lock()
	defer b.mu.Unlock()
	return err == nil && s != "" && b.opened[name] == s
}

// Get asks the user and returns the value.
func (b *Backend) Get(name string) (string, error) {
	s, err := b.Inner.Get(name)
	if err != nil {
		return "", err
	}
	b.mu.Lock()
	g, ok := b.given[name]
	b.mu.Unlock()
	if ok && g.sum == Sum(s) {
		b.note(name, s)
		return g.value, nil
	}
	blob, eph, box, err := split(s)
	if err != nil {
		return "", err
	}
	if err := Ready(); err != nil {
		return "", err
	}
	secret, lasts, err := b.ask(name, "", blob, eph)
	if err != nil {
		return "", err
	}
	v, err := unseal(secret, name, box)
	if err == nil {
		s = b.tieOpened(name, s)
		b.note(name, s)
		if lasts > 0 && b.Kept != nil {
			b.Give(name, Sum(s), v)
			b.Kept(name, Sum(s), v, lasts)
		}
	}
	return v, err
}

func (b *Backend) Delete(name string) error { return b.Inner.Delete(name) }

// --- signing ------------------------------------------------------------------
//
// ocluso's rules are signed with a key in the Secure Enclave that signs only
// after Touch ID or the login password. Checking a signature needs only the
// public key, so the rules are checked at every command without a prompt.

// NewSigner makes a signing key, tied to ocluso's helper where Tieable allows
// it. It asks nothing.
func NewSigner(others []string) (blob, pub []byte, err error) {
	if err := Ready(); err != nil {
		return nil, nil, err
	}
	r, err := call(request{Do: "new-signing"}, 20*time.Second)
	if err != nil {
		return nil, nil, err
	}
	if len(r.Blob) == 0 || len(r.Pub) != 65 {
		return nil, nil, errors.New("the Touch ID helper made no signing key; see: ocluso doctor")
	}
	if Tieable(others) == nil {
		if t, err := call(request{Do: "tie", Blob: r.Blob}, 15*time.Second); err == nil && tied(t.Blob) {
			return t.Blob, r.Pub, nil
		}
	}
	return r.Blob, r.Pub, nil
}

// Sign asks for Touch ID, with reason in the system's prompt, and signs data.
func Sign(blob, data []byte, reason string) ([]byte, error) {
	if err := Ready(); err != nil {
		return nil, err
	}
	r, err := call(request{Do: "sign", Blob: blob, Data: data, Reason: reason, Wait: Wait.Seconds()}, Wait+10*time.Second)
	if err != nil {
		return nil, err
	}
	if len(r.Sig) == 0 {
		return nil, errors.New("the Touch ID helper gave no signature")
	}
	return r.Sig, nil
}

// Verify checks a signature made by Sign, with the key's public half.
func Verify(pub, data, sig []byte) bool {
	k, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), pub)
	if err != nil {
		return false
	}
	h := sha256.Sum256(data)
	return ecdsa.VerifyASN1(k, h[:], sig)
}

// BrokerPresence asks the person, for the broker at socket, whether the
// request id may have its key (docs/BROKER.md, "Touch ID for the broker").
// The helper connects to the broker itself and gets the words to show from
// it; the broker checks the helper's signature and takes its answer. This
// program only starts it, and learns no more than whether it went through.
func BrokerPresence(socket, id string) error {
	_, err := call(request{Do: "broker", Socket: socket, ID: id, Wait: 60}, 100*time.Second)
	return err
}
