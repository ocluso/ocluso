// Package store persists token METADATA (names, env var names, provider,
// dates, policy, last check result). It has no field that can hold a value
// by design: values live only in the keychain.
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/ocluso/ocluso/internal/jsonkeep"
)

// CustomCheck describes a user-defined validity check.
type CustomCheck struct {
	// Command runs via /bin/sh -c with the token (and With tokens) injected.
	// Exit status 0 means valid. Output is masked.
	Command string `json:"command,omitempty"`
	// URL is fetched with GET; 2xx = valid, 401/403 = invalid.
	URL string `json:"url,omitempty"`
	// Headers are "Name: template" where {{value}} is replaced at check time.
	Headers []string `json:"headers,omitempty"`
	// With lists other tokens to inject for Command (e.g. AWS key id + secret).
	With []string `json:"with,omitempty"`

	rest jsonkeep.Rest
}

// CheckResult is the outcome of the last validity check.
type CheckResult struct {
	At       time.Time `json:"at"`
	Status   string    `json:"status"` // valid | invalid | error | skipped
	Message  string    `json:"message,omitempty"`
	Identity string    `json:"identity,omitempty"` // e.g. GitHub login; never a value
	Scopes   []string  `json:"scopes,omitempty"`
	NoExpiry bool      `json:"no_expiry,omitempty"` // the provider says it never expires
	Accepted bool      `json:"accepted,omitempty"`  // not now, but at an earlier check of the same value
	Stopped  bool      `json:"stopped,omitempty"`   // accepted before, and its provider surely rejects it now
}

// Worked reports whether the provider is known to have accepted the key once.
func (c *CheckResult) Worked() bool { return c != nil && (c.Status == "valid" || c.Accepted) }

// Token is one named credential's metadata. The fields that 0.4 added are kept
// in a second file (see disk.go).
type Token struct {
	Name string   `json:"name"`
	Env  []string `json:"env"` // env var names it is injected as (always)
	// CommandEnv adds names for specific commands, e.g. {"gh": ["GH_TOKEN"]}:
	// the same secret is $GITHUB_TOKEN for tofu but also $GH_TOKEN for gh.
	CommandEnv    map[string][]string `json:"command_env,omitempty"`
	Provider      string              `json:"provider,omitempty"`       // github|gitlab|openai|anthropic|gemini|jwt|custom
	APIURL        string              `json:"api_url,omitempty"`        // override (GHE, self-hosted GitLab)
	Commands      []string            `json:"commands,omitempty"`       // shimmed commands it is injected into
	Store         string              `json:"store,omitempty"`          // where the value lives: macos-keychain|secret-service|1password ("" = platform keychain)
	AWSProfile    string              `json:"aws_profile,omitempty"`    // no stored value: temporary credentials for this AWS profile
	From          string              `json:"from,omitempty"`           // value kept in another secret manager: the reference (Store is its scheme)
	Repo          string              `json:"repo,omitempty"`           // with From: the repository's file whose approval made this entry; "" = the user's own
	KeptIn        string              `json:"kept_in,omitempty"`        // with Store touch-id: where a spare copy is (1password)
	LastPrint     string              `json:"last_print,omitempty"`     // with From or Touch ID: fingerprint of the value when the user last added or re-checked it
	BaseURL       string              `json:"base_url,omitempty"`       // with StandIn: the company gateway this key is for
	CAFile        string              `json:"ca_file,omitempty"`        // extra root certificates for BaseURL
	CASum         string              `json:"ca_sum,omitempty"`         // SHA-256 of CAFile when the user approved it
	Headers       []string            `json:"headers,omitempty"`        // "Name: value", not secret, added to requests through a stand-in
	Kube          *KubeLogin          `json:"kube,omitempty"`           // a Kubernetes login taken out of kubeconfig
	KeyFile       *KeyFile            `json:"key_file,omitempty"`       // the value opens a key file (see package keyfile)
	StandIn       bool                `json:"stand_in,omitempty"`       // commands never get the value, only a stand-in (see package standin)
	RecordHosts   bool                `json:"record_hosts,omitempty"`   // note which hosts commands connect to while they have it (see package hostlog)
	AskHosts      bool                `json:"ask_hosts,omitempty"`      // a command that has it reaches a host not in Hosts only after the person said yes
	Hosts         []string            `json:"hosts,omitempty"`          // with AskHosts: a host name, or "owner:NAME" for a company's own services (checks.HostOwner)
	ShortLived    bool                `json:"short_lived,omitempty"`    // commands get a key made from it that ends within the hour
	ReadOnly      bool                `json:"read_only,omitempty"`      // the user says it can't push or change anything (GitHub keys ocluso can't see the rights of)
	AskToPush     bool                `json:"ask_to_push,omitempty"`    // a GitHub key: ocluso's own rules ask before it pushes or changes anything (see cli/ghrules.go)
	Login         string              `json:"login,omitempty"`          // the sign-in of another program: gh, npm, aws:PROFILE, docker:HOST or terraform:HOST (see logins.go)
	LoginUser     string              `json:"login_user,omitempty"`     // with Login: the user name that goes with it
	LoginUndo     *LoginUndo          `json:"login_undo,omitempty"`     // with Login: how it was taken out of its file
	AgentDenied   bool                `json:"agent_denied,omitempty"`   // off-limits to every agent not in AgentsAllowed
	AgentsAllowed []string            `json:"agents_allowed,omitempty"` // set together with AgentDenied, so an ocluso that predates it refuses too
	Level         string              `json:"level,omitempty"`          // how careful, as chosen for this key (see level.go); "" = the floor
	VaultRaw      bool                `json:"vault_raw,omitempty"`      // at Vault, tools that need the key itself may have it, with Touch ID (ocluso broker raw)
	// LockedOnly: AI agents get it only while they are locked down and tested
	// (ocluso lockdown); people at a terminal are not affected.
	LockedOnly bool `json:"locked_only,omitempty"`
	// ShortPolicies: with ShortLived, a Cloudflare token's rights for the
	// tokens made from it, as Cloudflare writes policies. Read when it was
	// turned on. MakesKeys: Cloudflare said the token may create tokens.
	ShortPolicies json.RawMessage `json:"short_policies,omitempty"`
	MakesKeys     bool            `json:"makes_keys,omitempty"`
	// SignIn: with ShortLived, the value only opens a sign-in kept by ocluso
	// ("github": the Ocluso GitHub App, "gitlab": GitLab's OAuth), from which
	// commands get keys that end by themselves (cli/shortsignin.go).
	SignIn string `json:"sign_in,omitempty"`
	// Remote: what the key gets in an SSH session. RemoteAllow hands it out
	// without an alert, RemoteRefuse refuses it; "" follows Settings.Remote.
	Remote string `json:"remote,omitempty"`
	// Only: the folders (real paths) the key is given in, with what is under
	// them and their git worktrees. None: every folder.
	Only []string `json:"only,omitempty"`
	// Elsewhere says what happens outside Only: "" refuses the key, ElsewhereTouchID asks at each use.
	Elsewhere       string       `json:"elsewhere,omitempty"`
	Note            string       `json:"note,omitempty"`
	CreatedAt       time.Time    `json:"created_at"`
	RotatedAt       *time.Time   `json:"rotated_at,omitempty"`
	ExpiresAt       *time.Time   `json:"expires_at,omitempty"`
	ExpirySource    string       `json:"expiry_source,omitempty"` // provider|jwt|manual
	RotateEveryDays int          `json:"rotate_every_days,omitempty"`
	WarnDays        int          `json:"warn_days,omitempty"`
	Check           *CustomCheck `json:"check,omitempty"`
	LastCheck       *CheckResult `json:"last_check,omitempty"`
	CancelledAt     *time.Time   `json:"cancelled_at,omitempty"` // `ocluso hacked --cancel` had the provider cancel this value
	Cleaned         bool         `json:"cleaned,omitempty"`      // its value was taken out of a plain-text file
	Replaced        []Replaced   `json:"replaced,omitempty"`     // fingerprints of values rotated out
	Copies          []Copy       `json:"copies,omitempty"`       // places outside this machine that have the value too
	// ID stays the same while the key is replaced or moved to another store; a key
	// deleted and added again under the same name gets a new one. Put and
	// Update give it. It is this computer's: a key taken to another one gets another.
	ID string `json:"id,omitempty"`
	// Version counts the values, from 1, since this ocluso started counting:
	// a key from before then is version 1 until it is replaced.
	Version int `json:"version,omitempty"`
	// ReplaceNote: what is known about replacing a key that lay in plain text
	// (cli/cmd_replace.go). Nil means nothing is.
	ReplaceNote *ReplaceNote `json:"replace_note,omitempty"`

	rest, restExtra jsonkeep.Rest // fields of a newer ocluso (see disk.go)
}

// LoginUndo says how to put a login back into the file it was taken out of.
// The secret itself is not in it; a NUL byte stands where it was.
type LoginUndo struct {
	File string     `json:"file"`
	Sum  string     `json:"sum"` // SHA-256 of the file afterwards: if it fits, nobody touched it since
	Cuts []LoginCut `json:"cuts"`
}

// LoginCut puts Old back in place of the Len bytes at At.
type LoginCut struct {
	At  int    `json:"at"`
	Len int    `json:"len"`
	Old string `json:"old"`
}

// Copy is a place outside this machine that holds a token's value as well:
// one that ocluso can update (GitHub, Vercel, ...), or somewhere the user put it.
type Copy struct {
	Place  string    `json:"place"`            // "github:OWNER/REPO", "vercel:TEAM/PROJECT"..., or what the user calls it
	Secret string    `json:"secret,omitempty"` // the secret's name there. "" = put there by hand
	App    string    `json:"app,omitempty"`    // GitHub: actions (""), dependabot or codespaces
	Env    string    `json:"env,omitempty"`    // a deployment environment
	At     time.Time `json:"at"`               // when it was last known to be the current value
	Seen   string    `json:"seen,omitempty"`   // GitHub's own date of that change; elsewhere see cli/sites.go and send_kube.go
	Login  string    `json:"login,omitempty"`  // Vercel and the like: the token that signs in there
	Server string    `json:"server,omitempty"` // Kubernetes: the cluster's address
}

// ByHand reports whether only the user can update c.
func (c Copy) ByHand() bool { return c.Secret == "" }

// Same reports whether c and d are the same place.
func (c Copy) Same(d Copy) bool {
	if !c.ByHand() && !strings.HasPrefix(c.Place, "github:") { // capitals matter there
		return c.Place == d.Place && c.Secret == d.Secret && c.Env == d.Env
	}
	return strings.EqualFold(c.Place, d.Place) && c.ByHand() == d.ByHand() && strings.EqualFold(c.Secret, d.Secret) && c.App == d.App && strings.EqualFold(c.Env, d.Env)
}

func (c Copy) String() string {
	if c.ByHand() {
		return c.Place
	}
	s := c.Place + " (" + c.Secret
	if c.Env != "" {
		s += ", environment " + c.Env
	} else if c.App != "" {
		s += ", " + c.App
	}
	return s + ")"
}

// Old returns the copies that were made before the value last changed.
func (t *Token) Old() (out []Copy) {
	for _, c := range t.Copies {
		if c.At.Before(t.LastRotated()) {
			out = append(out, c)
		}
	}
	return out
}

// SetCopy adds c or replaces the record of the same place.
func (t *Token) SetCopy(c Copy) {
	for i := range t.Copies {
		if t.Copies[i].Same(c) {
			t.Copies[i] = c
			return
		}
	}
	t.Copies = append(t.Copies, c)
}

// KubeLogin describes a login that kubectl gets from `ocluso kube-login`.
type KubeLogin struct {
	User     string        `json:"user"`               // its name in kubeconfig
	Cert     string        `json:"cert,omitempty"`     // client-certificate-data (public); the value is then the private key
	Key      string        `json:"key_type,omitempty"` // PEM type of that key
	Box      string        `json:"box,omitempty"`      // set if the login is in a box, as key files are; the value is then the key to that
	Clusters []KubeCluster `json:"clusters"`           // where it may be sent
	Files    []string      `json:"files"`              // kubeconfig files it was taken out of
	// SA: "NAMESPACE/NAME" if the login is a service account's token, from
	// which kubectl can get one for the hour (cli/shortkube.go).
	SA string `json:"service_account,omitempty"`

	rest jsonkeep.Rest
}

// Whole reports whether the login is more than one value, so that a new one
// comes out of a kubeconfig file and can't be pasted.
func (l *KubeLogin) Whole() bool { return l != nil && (l.Cert != "" || l.Box != "") }

// KeyFile describes a file that is a key. Commands get a path to it, and an
// SSH key is never handed out at all: ocluso signs for ssh.
type KeyFile struct {
	Kind   string `json:"kind"` // see package keyfile
	Label  string `json:"label"`
	File   string `json:"file"`           // its name when it came
	From   string `json:"from,omitempty"` // and where it was
	ID     string `json:"id,omitempty"`
	Pub    string `json:"pub,omitempty"` // SSH: the public half
	Print  string `json:"print,omitempty"`
	Backup string `json:"backup,omitempty"` // SSH: a spare copy with a passphrase
	Binary bool   `json:"binary,omitempty"`
	Sum    string `json:"sum,omitempty"` // SHA-256 of the file, to recognise it
	Box    string `json:"box"`           // the encrypted file, in ocluso's folder
	Old    string `json:"old,omitempty"` // the box of the file this one replaced
	// GitWas: git's signing settings before this key took over, to put back.
	GitWas map[string]string `json:"git_was,omitempty"`

	rest jsonkeep.Rest
}

// SSH reports whether t is an SSH key that ocluso signs with.
func (t *Token) SSH() bool { return t != nil && t.KeyFile != nil && t.KeyFile.Pub != "" }

// KubeCluster is a cluster as a kubeconfig describes it.
type KubeCluster struct {
	Context    string `json:"context"`
	Server     string `json:"server"`
	ServerName string `json:"tls_server_name,omitempty"`
	Insecure   bool   `json:"insecure,omitempty"`
	CA         string `json:"ca,omitempty"` // SHA-256 of its certificate authority
	Proxy      string `json:"proxy,omitempty"`
}

// AllowsAgent reports whether the named agent may use t. Agents are
// recognised by what they say about themselves, so this keeps well-behaved
// agents apart; it is not a security boundary.
func (t *Token) AllowsAgent(name string) bool {
	if len(t.AgentsAllowed) > 0 {
		return contains(t.AgentsAllowed, name)
	}
	return !t.AgentDenied
}

// AgentAccess describes who may use t ("" = every agent).
func (t *Token) AgentAccess() string {
	switch {
	case len(t.AgentsAllowed) > 0:
		return "agents: only " + strings.Join(t.AgentsAllowed, ", ")
	case t.AgentDenied:
		return "off-limits to agents"
	}
	return ""
}

var agentNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9:._-]{0,47}$`)

// ValidAgentName reports whether s can name an agent, e.g. claude-code or mcp:zed.
func ValidAgentName(s string) bool { return agentNameRe.MatchString(s) }

// AWSProfileStore is the Store of tokens that have no stored value.
const AWSProfileStore = "aws-profile"

// EnvFor returns the env var names t is injected as when running cmd
// (cmd "" = only the names that always apply).
func (t *Token) EnvFor(cmd string) []string {
	out := append([]string{}, t.Env...)
	if cmd != "" {
		for _, e := range t.CommandEnv[cmd] {
			if !contains(out, e) {
				out = append(out, e)
			}
		}
	}
	return out
}

// AllNames returns every env var name t can be injected as.
func (t *Token) AllNames() []string {
	out := append([]string{}, t.Env...)
	for _, cmd := range sortedKeys(t.CommandEnv) {
		for _, e := range t.CommandEnv[cmd] {
			if !contains(out, e) {
				out = append(out, e)
			}
		}
	}
	return out
}

// EnvSummary renders e.g. "GITHUB_TOKEN, GH_TOKEN (gh)".
func (t *Token) EnvSummary() string {
	parts := append([]string{}, t.Env...)
	for _, cmd := range sortedKeys(t.CommandEnv) {
		for _, e := range t.CommandEnv[cmd] {
			parts = append(parts, e+" ("+cmd+")")
		}
	}
	return strings.Join(parts, ", ")
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// foldersMeet reports whether two keys kept to folders share one, or one is
// inside the other. A key for every folder (none) meets none: it gives way.
func foldersMeet(a, b []string) bool {
	in := func(x, y string) bool { return x == y || strings.HasPrefix(x, strings.TrimSuffix(y, "/")+"/") }
	for _, x := range a {
		for _, y := range b {
			if in(x, y) || in(y, x) {
				return true
			}
		}
	}
	return false
}

func overlaps(a, b []string) bool {
	for _, x := range a {
		if contains(b, x) {
			return true
		}
	}
	return false
}

func sortedKeys(m map[string][]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ElsewhereTouchID is Token.Elsewhere for a key that asks for Touch ID at each
// use outside its folders.
const ElsewhereTouchID = "touch-id"

// Conflict reports another token that would be injected under the same env
// var name as t for some command (two values for one variable). A key kept to
// some folders may share a variable with a key for every folder: in its
// folders it stands in for that one.
func (f *File) Conflict(t *Token) error {
	for _, o := range f.Tokens {
		if o.Name == t.Name {
			continue
		}
		if (len(t.Only) > 0 || len(o.Only) > 0) && !foldersMeet(t.Only, o.Only) {
			continue
		}
		// AWS profiles all use the same variables, so they, and a stored AWS
		// key, only conflict when one command would get both.
		if t.AWSProfile != "" || o.AWSProfile != "" {
			for _, c := range t.Commands {
				if contains(o.Commands, c) && overlaps(t.AllNames(), o.AllNames()) {
					return fmt.Errorf("%s already gets its AWS credentials from token %s", c, o.Name)
				}
			}
			continue
		}
		for _, e := range t.Env {
			if contains(o.AllNames(), e) {
				return fmt.Errorf("$%s is already used by token %s", e, o.Name)
			}
		}
		for cmd, envs := range t.CommandEnv {
			for _, e := range envs {
				if contains(o.EnvFor(cmd), e) {
					return fmt.Errorf("$%s for %s is already used by token %s", e, cmd, o.Name)
				}
			}
		}
	}
	return nil
}

// Ver is the number of the current value, 1 for a key never replaced.
func (t *Token) Ver() int { return max(t.Version, 1) }

// ReplaceNote is kept for a key whose value was in a plain-text file.
type ReplaceNote struct {
	// Left: the user said it needs no replacing, so it is not listed.
	Left bool `json:"left,omitempty"`
	// Old says what became of the value before the last replacement, if its
	// provider was not seen to refuse it: OldLive (it still worked) or
	// OldUnchecked (that could not be checked). "" once it is refused, or the
	// user says it is ended.
	Old string     `json:"old,omitempty"`
	At  *time.Time `json:"at,omitempty"`  // when Old was noted
	Why string     `json:"why,omitempty"` // with OldUnchecked: what stood in the way; never a value
}

const (
	OldLive      = "live"
	OldUnchecked = "unchecked"
)

// ToReplace reports whether t's value was taken out of a plain-text file and
// is still the same value: copies of it elsewhere work until it is replaced.
func (t *Token) ToReplace() bool {
	return t.Cleaned && (t.ReplaceNote == nil || !t.ReplaceNote.Left)
}

// OldKey is OldLive or OldUnchecked while the value before the last
// replacement is not known to be refused, else "".
func (t *Token) OldKey() string {
	if t.ReplaceNote == nil {
		return ""
	}
	return t.ReplaceNote.Old
}

// NoteOld records what became of the value that was just replaced. state ""
// means its provider refuses it now.
func (t *Token) NoteOld(state, why string, at time.Time) {
	if state == "" {
		if t.ReplaceNote != nil {
			if t.ReplaceNote.Old, t.ReplaceNote.At, t.ReplaceNote.Why = "", nil, ""; !t.ReplaceNote.Left {
				t.ReplaceNote = nil
			}
		}
		return
	}
	if t.ReplaceNote == nil {
		t.ReplaceNote = &ReplaceNote{}
	}
	t.ReplaceNote.Old, t.ReplaceNote.At, t.ReplaceNote.Why = state, &at, why
}

// Renew notes that the value was replaced at at.
func (t *Token) Renew(at time.Time) {
	t.RotatedAt = &at
	t.Version = t.Ver() + 1
}

// LastRotated is when the value was last set (rotation, else creation).
func (t *Token) LastRotated() time.Time {
	if t.RotatedAt != nil {
		return *t.RotatedAt
	}
	return t.CreatedAt
}

// LogTo is where the activity log is sent, besides staying here.
type LogTo struct {
	URL    string `json:"url"`
	Level  string `json:"level"` // names | full
	CAFile string `json:"ca_file,omitempty"`
	CASum  string `json:"ca_sum,omitempty"`
	// Where the receiver's token is kept. The sender has no variables to go by.
	Store   string `json:"store,omitempty"`
	Service string `json:"service,omitempty"`
}

// Removed counts the keys taken out of plain-text files. Numbers only.
type Removed struct {
	Keys  int       `json:"keys"`
	Since time.Time `json:"since"`
}

// Settings are global preferences.
type Settings struct {
	WarnDays   int      `json:"warn_days,omitempty"`   // default 14
	ExtraShims []string `json:"extra_shims,omitempty"` // shim these even if no token binds them
	// KeyOptional: commands that start without their key when it can't be had
	// (ocluso shims optional), "*" for all. Others stop.
	KeyOptional []string `json:"key_optional,omitempty"`
	// Kubernetes: contexts off-limits to agents, the shims that watch over
	// them, and extra programs that may sign in.
	KubeProtected []KubeCluster `json:"kube_protected,omitempty"`
	KubeShims     []string      `json:"kube_shims,omitempty"`
	KubeClients   []string      `json:"kube_clients,omitempty"`
	// KubeLost: contexts were protected, but the list of them is missing.
	KubeLost bool `json:"-"`

	Backend string `json:"backend,omitempty"`  // store for NEW tokens ("" = platform keychain)
	OPVault string `json:"op_vault,omitempty"` // 1Password vault ("" = op's default)
	// KeepAt: a place in another secret manager, such as vault://secret/team,
	// where new keys are kept instead ("" = in Backend). Logins, key files and
	// Touch ID keys still go to Backend.
	KeepAt string `json:"keep_at,omitempty"`
	// KeychainPlain: the person turned encryption of Standard keys off (ocluso
	// migrate --to keychain --plain), before an uninstall or a downgrade.
	KeychainPlain bool `json:"keychain_plain,omitempty"`
	// Repos: folder -> usual token or variable -> token to use there instead.
	Repos    map[string]map[string]string `json:"repos,omitempty"`
	MCP      []MCPLaunch                  `json:"mcp,omitempty"`       // servers `mcp-run` may start
	PrintKey string                       `json:"print_key,omitempty"` // random key for the fingerprints of replaced values
	Removed  *Removed                     `json:"removed,omitempty"`
	LogTo    *LogTo                       `json:"log_to,omitempty"`
	// CommitHooks: git hooks that run `ocluso commit-check` -> the folder they belong to.
	CommitHooks map[string]string `json:"commit_hooks,omitempty"`
	// Floor is the level every key has at least ("" = standard). New keys start there.
	Floor string `json:"floor,omitempty"`
	// Remote: what keys without a mark of their own get in an SSH session:
	// "" hands them out with an alert, RemoteRefuse refuses them.
	Remote string `json:"remote,omitempty"`
	// Notify holds the Mac app's safety switches: what it tells the user about.
	// They live here, not in the app's preferences, because agents can't
	// change this file and every change is logged (ocluso notify).
	Notify Notify `json:"notify,omitzero"`
	// UpdatesOff: ocluso doesn't look for new releases (ocluso updates off).
	UpdatesOff bool `json:"updates_off,omitempty"`
	// Paused: agents, or single agent conversations, that get no keys for now.
	// Kept in tokens-extra.json.
	Paused *Paused `json:"paused,omitempty"`
	// Review: the monthly review, when it was last finished and what was kept.
	Review *Review `json:"review,omitempty"`
	// SignInApps: the apps that sign-ins for short-lived keys go through, by
	// the address people sign in at, where they are not ocluso's own.
	SignInApps map[string]SignInApp `json:"sign_in_apps,omitempty"`
	// Recorded: ocluso keeps a record of these settings (internal/record).
	// Without one, a later ocluso knows that it went.
	Recorded bool `json:"recorded,omitempty"`
}

// SignInApp is a GitHub App or GitLab OAuth application that ocluso signs in
// through. Its client ID is no secret: the device flow needs none.
type SignInApp struct {
	Kind     string `json:"kind"`           // "github" or "gitlab"
	ClientID string `json:"client_id"`      // the app's client ID (GitHub) or application ID (GitLab)
	Name     string `json:"name,omitempty"` // a GitHub App's name in its address, github.com/apps/NAME
}

// What a key gets in an SSH session (Token.Remote, Settings.Remote).
const (
	RemoteAllow  = "allow"
	RemoteRefuse = "refuse"
)

// Notify is the Mac app's safety switches. The zero value is the default, so
// a file that never had them is safe: alerts on, plain-text alerts on, project
// notifications on, the Downloads watch off (it asks first).
type Notify struct {
	AlertsOff   bool `json:"alerts_off,omitempty"`   // new uses of keys, refused requests
	PlainOff    bool `json:"plain_off,omitempty"`    // a key appeared in plain text
	Downloads   bool `json:"downloads,omitempty"`    // key files that land in ~/Downloads
	ProjectsOff bool `json:"projects_off,omitempty"` // projects made, approved or withdrawn outside the app
	// FromApp: the app's old preferences were carried over once (ocluso notify --from-app).
	FromApp bool `json:"from_app,omitempty"`
}

// Review is the state of `ocluso review`.
type Review struct {
	Done *time.Time           `json:"done,omitempty"` // the user last finished it; the next one is a month later
	Kept map[string]time.Time `json:"kept,omitempty"` // item id -> until when it stays out of the review
}

// MCPLaunch is an approved MCP server start, with {{ocluso:NAME}} in place of keys.
type MCPLaunch struct {
	Argv []string          `json:"argv"`
	Env  map[string]string `json:"env,omitempty"` // only variables that hold a placeholder
}

// File is the on-disk document.
type File struct {
	Version  int      `json:"version"`
	Settings Settings `json:"settings"`
	Tokens   []*Token `json:"tokens"`

	kept kept
}

// DefaultWarnDays is used when neither token nor settings specify one.
const DefaultWarnDays = 14

// EffectiveWarnDays returns the warning window for t.
func (f *File) EffectiveWarnDays(t *Token) int {
	if t.WarnDays > 0 {
		return t.WarnDays
	}
	if f.Settings.WarnDays > 0 {
		return f.Settings.WarnDays
	}
	return DefaultWarnDays
}

// Get returns the token named name (case-sensitive) or nil.
func (f *File) Get(name string) *Token {
	for _, t := range f.Tokens {
		if t.Name == name {
			return t
		}
	}
	return nil
}

// Remove deletes the named token's metadata.
func (f *File) Remove(name string) bool {
	for i, t := range f.Tokens {
		if t.Name == name {
			f.Tokens = append(f.Tokens[:i], f.Tokens[i+1:]...)
			return true
		}
	}
	return false
}

// Put inserts or replaces t and keeps tokens sorted by name.
func (f *File) Put(t *Token) {
	for i, x := range f.Tokens {
		if x.Name == t.Name {
			if t.Copies == nil { // still out there, whatever happens here
				t.Copies = x.Copies
			}
			if t.ID == "" { // the same key, written again
				t.ID, t.Version = x.ID, max(t.Version, x.Version)
			}
			if LevelRank(x.Level) > LevelRank(t.Level) { // writing it again never lowers it
				t.Level = x.Level
			}
			f.Tokens[i] = t
			return
		}
	}
	if t.ID == "" {
		t.ID = newID()
	}
	if LevelRank(f.Settings.Floor) > LevelRank(t.Level) { // a new key starts at the floor
		t.Level = f.Settings.Floor
	}
	f.Tokens = append(f.Tokens, t)
	sort.Slice(f.Tokens, func(i, j int) bool { return f.Tokens[i].Name < f.Tokens[j].Name })
}

// ByEnv finds the token injected as env var name.
func (f *File) ByEnv(env string) *Token {
	for _, t := range f.Tokens {
		if t.AWSProfile == "" && contains(t.AllNames(), env) {
			return t
		}
	}
	return nil
}

// AllEnvNames lists every env var name tokens are injected as.
func (f *File) AllEnvNames() []string {
	var out []string
	for _, t := range f.Tokens {
		out = append(out, t.AllNames()...)
	}
	return out
}

// Commands returns every command bound by at least one token, plus extras.
func (f *File) Commands() []string {
	set := map[string]bool{}
	for _, t := range f.Tokens {
		for _, c := range t.Commands {
			set[c] = true
		}
	}
	for _, c := range append(append([]string{}, f.Settings.ExtraShims...), f.Settings.KubeShims...) {
		set[c] = true
	}
	out := make([]string, 0, len(set))
	for c := range set {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

var envRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
var cmdRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.+\-]*$`)

// ValidEnvName reports whether s is a usable environment variable name.
func ValidEnvName(s string) bool { return envRe.MatchString(s) }

// ValidCommandName reports whether s is a safe shim name.
func ValidCommandName(s string) bool { return cmdRe.MatchString(s) && len(s) < 64 }

// DefaultEnvName derives an env var name from a token name.
func DefaultEnvName(name string) string {
	up := strings.ToUpper(regexp.MustCompile(`[^A-Za-z0-9_]`).ReplaceAllString(name, "_"))
	if up == "" || (up[0] >= '0' && up[0] <= '9') {
		up = "T_" + up
	}
	return up
}

// ErrUnchanged from an update function means there is nothing to save.
var ErrUnchanged = errors.New("unchanged")

// TryUpdate is Update for something that can wait until next time: if another
// process is saving, it gives up at once and returns false.
func TryUpdate(path string, fn func(*File) error) (bool, error) {
	lf, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return false, err
	}
	defer lf.Close()
	if syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return false, nil
	}
	defer syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
	f, err := Load(path)
	if err != nil {
		return false, err
	}
	if err := fn(f); err != nil {
		return false, err
	}
	f.giveIDs()
	return true, Save(path, f)
}

// Update loads, applies fn and saves under an exclusive file lock, so the
// CLI, the GUI and background checks don't clobber each other.
func Update(path string, fn func(*File) error) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	lf, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lf.Close()
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
	f, err := Load(path)
	if err != nil {
		return err
	}
	if err := fn(f); err != nil {
		return err
	}
	f.giveIDs()
	return Save(path, f)
}

// giveIDs gives an id to keys from before ids, the first time anything is
// saved; Save itself leaves its argument as it is.
func (f *File) giveIDs() {
	for _, t := range f.Tokens {
		if t.ID == "" {
			t.ID = newID()
		}
	}
}
