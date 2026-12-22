// Package policy reads the rules a company sets for ocluso on its machines.
//
// The file counts only if root owns it and nobody else can change it, or any
// folder above it. A file that counts but can't be understood stops commands
// that use keys: a rule that is skipped silently is worse than none.
package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"github.com/DeeAjayi/ocluso/internal/keyformat"
	"github.com/DeeAjayi/ocluso/internal/shiplog"
	"github.com/DeeAjayi/ocluso/internal/standin"
)

// Policy is the file. Every rule only takes something away.
type Policy struct {
	Version int    `json:"version"`
	Contact string `json:"contact,omitempty"` // who to ask, shown with a refusal
	// Providers, or key names with * as wildcard, that programs may only use
	// through a stand-in.
	RequireStandIn []string `json:"require_stand_in,omitempty"`
	// What to do with keys in requests to AI providers: redact or block.
	Outgoing string `json:"outgoing,omitempty"`
	// The only addresses stand-ins may send to, such as https://ai.corp.example
	AllowedUpstreams []string `json:"allowed_upstreams,omitempty"`
	// Key names, with * as wildcard, that AI agents may not use.
	NoAgents     []string `json:"no_agents,omitempty"`
	ForbidNoMask bool     `json:"forbid_no_mask,omitempty"`
	// Key names, with * as wildcard, that AI agents get only after a person
	// said yes at ApproveAt (docs/APPROVALS.md).
	Approve      []string `json:"approve,omitempty"`
	ApproveAt    string   `json:"approve_at,omitempty"`
	ApproveToken string   `json:"approve_token,omitempty"`
	// Extra root certificates for the company's gateway.
	CAFile string `json:"ca_file,omitempty"`
	// Where activity is sent (https:// or syslog+tls://), how much of it
	// (names or full), and the receiver's write-only token.
	LogTo    string `json:"log_to,omitempty"`
	LogLevel string `json:"log_level,omitempty"`
	LogToken string `json:"log_token,omitempty"`
	// When entries were given up unsent: warn, or block (no key is used).
	LogRequired string `json:"log_required,omitempty"`
	// The company's own key formats, in the shape of Gitleaks rules: found
	// and masked like the formats ocluso knows. One that can't be used is
	// skipped, and ocluso formats says why.
	KeyFormats []keyformat.Format `json:"key_formats,omitempty"`
}

// Path is where the file belongs.
func Path() string {
	if testPath != nil {
		if p := testPath(); p != "" {
			return p
		}
	}
	if runtime.GOOS == "darwin" {
		return "/Library/Application Support/Ocluso/policy.json"
	}
	return "/etc/ocluso/policy.json"
}

// testPath and testOwner are set only in test builds.
var (
	testPath  func() string
	testOwner func() (uid uint32, top string)
)

// Status is what was found.
type Status struct {
	Path    string
	Exists  bool
	Ignored string // why a file that is there does not count
	Err     error  // it counts, but can't be used
}

// Current returns the rules in force: an empty Policy if there are none. It
// reads the file each time, because the MCP server runs for days.
func Current() (*Policy, Status) { return Read(Path()) }

// Read reads the file at p.
func Read(p string) (*Policy, Status) {
	st := Status{Path: p}
	if _, err := os.Lstat(p); errors.Is(err, os.ErrNotExist) {
		return &Policy{}, st
	}
	st.Exists = true
	b, why, err := readOwned(p)
	if why != "" {
		st.Ignored = why
		return &Policy{}, st
	}
	if err != nil {
		st.Err = err
		return &Policy{}, st
	}
	var x Policy
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err = d.Decode(&x); err == nil {
		if _, e := d.Token(); e != io.EOF {
			err = errors.New("there is text after the end")
		}
	}
	if err == nil {
		err = x.check()
	}
	if err != nil {
		st.Err = fmt.Errorf("%w (is ocluso up to date?)", err)
		return &Policy{}, st
	}
	return &x, st
}

func (x *Policy) check() error {
	if x.Version != 1 {
		return errors.New(`"version" must be 1`)
	}
	if x.Outgoing != "" && x.Outgoing != "redact" && x.Outgoing != "block" {
		return errors.New(`"outgoing" must be redact or block`)
	}
	for _, l := range [][]string{x.RequireStandIn, x.NoAgents, x.Approve} {
		for _, p := range l {
			if _, err := path.Match(p, ""); err != nil || p == "" {
				return errors.New("a name pattern is not valid")
			}
		}
	}
	for _, u := range x.AllowedUpstreams {
		if v, err := url.Parse(u); err != nil || v.Scheme != "https" || v.Hostname() == "" || v.User != nil || v.RawQuery != "" || v.Fragment != "" {
			return errors.New(`"allowed_upstreams" must hold https addresses`)
		}
	}
	if x.LogTo != "" {
		if _, err := shiplog.ParseDest(x.LogTo); err != nil { // the same rules as where it is used
			return fmt.Errorf(`"log_to": %w`, err)
		}
	}
	if x.LogTo == "" && x.LogLevel+x.LogToken+x.LogRequired != "" {
		return errors.New(`"log_level", "log_token" and "log_required" need "log_to"`)
	}
	if x.LogLevel != "" && x.LogLevel != "names" && x.LogLevel != "full" && x.LogLevel != "trace" {
		return errors.New(`"log_level" must be names, full or trace`)
	}
	if x.LogRequired != "" && x.LogRequired != "warn" && x.LogRequired != "block" {
		return errors.New(`"log_required" must be warn or block`)
	}
	if strings.ContainsFunc(x.LogToken, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return errors.New(`"log_token" has a character that is not allowed`)
	}
	if x.ApproveAt == "" && (len(x.Approve) > 0 || x.ApproveToken != "") {
		return errors.New(`"approve" and "approve_token" need "approve_at"`)
	}
	if x.ApproveAt != "" {
		if _, err := standin.ParseBase(x.ApproveAt); err != nil {
			return errors.New(`"approve_at" must look like https://approve.example.com, without a user name, ? or #`)
		}
	}
	if strings.ContainsFunc(x.ApproveToken, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return errors.New(`"approve_token" has a character that is not allowed`)
	}
	if x.CAFile != "" && !filepath.IsAbs(x.CAFile) {
		return errors.New(`"ca_file" must be a full path`)
	}
	return nil
}

// readOwned reads a file that only root can have written. why says what is
// wrong with its owner or permissions.
func readOwned(p string) (b []byte, why string, err error) {
	var uid uint32
	top := "/"
	if testOwner != nil {
		uid, top = testOwner()
	}
	owned := func(fi os.FileInfo, what string) string {
		s, ok := fi.Sys().(*syscall.Stat_t)
		switch {
		case !ok || s.Uid != uid:
			return what + " does not belong to root"
		case fi.Mode().Perm()&0o022 != 0:
			return "others can change " + what
		}
		return ""
	}
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, syscall.ELOOP) {
		return nil, p + " is a link", nil
	}
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, "", err
	}
	if !fi.Mode().IsRegular() {
		return nil, p + " is not an ordinary file", nil
	}
	if why = owned(fi, p); why != "" {
		return nil, why, nil
	}
	for d := filepath.Dir(p); ; d = filepath.Dir(d) {
		di, err := os.Lstat(d)
		if err != nil {
			return nil, "", err
		}
		if di.Mode()&os.ModeSymlink != 0 {
			if di, err = os.Stat(d); err != nil { // /etc on macOS
				return nil, "", err
			}
		}
		if why = owned(di, d); why != "" {
			return nil, why, nil
		}
		if d == top || d == filepath.Dir(d) {
			break
		}
	}
	b, err = io.ReadAll(io.LimitReader(f, 1<<20))
	return b, "", err
}

// CA returns the company's extra certificates, or nil.
func (x *Policy) CA() ([]byte, error) {
	if x.CAFile == "" {
		return nil, nil
	}
	b, why, err := readOwned(x.CAFile)
	if why != "" {
		err = errors.New(why)
	}
	if err != nil {
		return nil, fmt.Errorf("the certificate file of your company's policy can't be used: %w", err)
	}
	return b, nil
}

func match(patterns []string, names ...string) bool {
	for _, p := range patterns {
		for _, n := range names {
			if ok, _ := path.Match(strings.ToLower(p), strings.ToLower(n)); ok && n != "" {
				return true
			}
		}
	}
	return false
}

// NeedsStandIn reports whether the key may only be used through a stand-in.
func (x *Policy) NeedsStandIn(name, provider string) bool {
	return match(x.RequireStandIn, name, provider)
}

// NotForAgents reports whether AI agents may not use the key.
func (x *Policy) NotForAgents(name string) bool { return match(x.NoAgents, name) }

// NeedsApproval reports whether AI agents get the key only after a person
// said yes.
func (x *Policy) NeedsApproval(name string) bool { return match(x.Approve, name) }

// Allows reports whether stand-ins may send to the https address u.
func (x *Policy) Allows(u *url.URL) bool {
	if len(x.AllowedUpstreams) == 0 {
		return true
	}
	host := func(u *url.URL) string {
		port := u.Port()
		if port == "" {
			port = "443"
		}
		return strings.ToLower(u.Hostname()) + ":" + port
	}
	for _, a := range x.AllowedUpstreams {
		v, err := url.Parse(a)
		if err != nil || host(v) != host(u) {
			continue
		}
		base := strings.TrimRight(v.Path, "/")
		if base == "" || u.Path == base || strings.HasPrefix(u.Path, base+"/") {
			return true
		}
	}
	return false
}

// Ask ends a refusal with who can change it.
func (x *Policy) Ask() string {
	if x.Contact != "" {
		return " (your company's policy; questions: " + x.Contact + ")"
	}
	return " (your company's policy; see: ocluso policy)"
}

// --- the rules lock --------------------------------------------------------------
//
// `ocluso rules lock` pins the public key that signs a user's rules in a file
// next to the company's, written once with the admin password. A program
// running as the user can then neither re-sign the rules with a key of its own
// nor delete them to go back to "no rules".

// RulesLock is the file.
type RulesLock struct {
	Version int    `json:"version"`
	Pub     []byte `json:"pub"` // the signing key's public half
}

// RulesLockPath is the user's lock file.
func RulesLockPath(uid int) string {
	return filepath.Join(filepath.Dir(Path()), fmt.Sprintf("rules-lock-%d.json", uid))
}

// ReadRulesLock reads the user's lock file. exists is false if there is none;
// why says why one that is there doesn't count (not owned by root).
func ReadRulesLock(uid int) (l *RulesLock, exists bool, why string, err error) {
	p := RulesLockPath(uid)
	if _, err := os.Lstat(p); errors.Is(err, os.ErrNotExist) {
		return nil, false, "", nil
	}
	b, why, err := readOwned(p)
	if why != "" || err != nil {
		return nil, true, why, err
	}
	var x RulesLock
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&x); err != nil || x.Version != 1 || len(x.Pub) != 65 {
		return nil, true, "", fmt.Errorf("%s can't be read", p)
	}
	return &x, true, "", nil
}
