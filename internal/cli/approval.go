package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/user"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ocluso/ocluso/internal/alerts"
	"github.com/ocluso/ocluso/internal/approve"
	"github.com/ocluso/ocluso/internal/audit"
	"github.com/ocluso/ocluso/internal/awsprofile"
	"github.com/ocluso/ocluso/internal/dialog"
	"github.com/ocluso/ocluso/internal/dotenv"
	"github.com/ocluso/ocluso/internal/keyring"
	"github.com/ocluso/ocluso/internal/policy"
	"github.com/ocluso/ocluso/internal/redact"
	"github.com/ocluso/ocluso/internal/runner"
	"github.com/ocluso/ocluso/internal/standin"
	"github.com/ocluso/ocluso/internal/store"
)

// The company rule "approve": an AI agent gets certain keys only after a
// person said yes (docs/APPROVALS.md).
//
// no_agents is checked by barred, next to each place that reads a key. This
// rule can't be: barred also answers questions that use no key. So it sits in
// the one function that all those places read keys with (keyring.Router.Fetch,
// and awsCreds for AWS profiles). A place that forgets about it asks, or
// refuses; it never skips the question.

// approveTimes is shorter in test builds only.
var approveTimes = func() (wait, poll time.Duration) { return 5 * time.Minute, 2 * time.Second }

const (
	// MCP clients give up on a call after a minute, unless told otherwise:
	// DEFAULT_REQUEST_TIMEOUT_MSEC in the official TypeScript SDK, and
	// tool_timeout_sec in Codex.
	approveMCP = 45 * time.Second
	// AWS's Go library, so also Terraform, gives a credential_process one minute:
	// https://pkg.go.dev/github.com/aws/aws-sdk-go-v2/credentials/processcreds#pkg-constants
	approveAWS = 50 * time.Second
	// sshd hangs up after two minutes: LoginGraceTime in sshd_config(5).
	approveSSH = 90 * time.Second
	// broker.Open gives up after 30 seconds.
	approveBroker = 25 * time.Second
)

// approvedEnv tells commands inside an approved one which variable already
// holds which key (DB_PROD=DB_PROD), so that nobody is asked twice. Believing
// it costs nothing: they get what is in that variable, not the key.
const approvedEnv = "OCLUSO_APPROVED"

// approveByEnv says, as a Unix time, until when an MCP client waits for the
// command this one is part of. It can only make the wait shorter.
const approveByEnv = "OCLUSO_APPROVE_BY"

// keyUse is what a question to a person needs to know about the command.
type keyUse struct {
	program string          // file name or path
	via     string          // for the log
	cluster *alerts.Cluster // where a Kubernetes login goes
	by      time.Time       // when whoever waits for the answer gives up, if known
	ctx     context.Context
	tick    func(float64, string)         // shows an MCP client that we are alive
	entry   func(audit.Entry) audit.Entry // adds who is asking, for the SSH agent
	open    *openAsks                     // where an unanswered question is kept, for MCP
	given   *approvals
}

// approvals are the keys a person allowed for one command.
type approvals struct {
	mu sync.Mutex
	m  map[string]approve.Request
}

func (x *approvals) has(name string) bool {
	if x == nil {
		return false
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	_, ok := x.m[name]
	return ok
}

func (x *approvals) add(name string, q approve.Request) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.m == nil {
		x.m = map[string]approve.Request{}
	}
	x.m[name] = q
}

// openAsks are questions of MCP calls that ended before the answer came. The
// same call again goes on with them. Only in memory.
type openAsks struct {
	mu sync.Mutex
	m  map[string][]approve.Request
}

func askID(name, command string) string { return name + "\x00" + command }

func (o *openAsks) put(id string, q approve.Request) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.m == nil {
		o.m = map[string][]approve.Request{}
	}
	for k, l := range o.m { // no approval lasts longer than an hour
		if at, err := time.Parse(time.RFC3339, l[0].At); err != nil || time.Since(at) > time.Hour {
			delete(o.m, k)
		}
	}
	o.m[id] = append(o.m[id], q)
}

func (o *openAsks) take(id string) (q approve.Request, ok bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	l := o.m[id]
	if len(l) == 0 {
		return q, false
	}
	if o.m[id] = l[1:]; len(l) == 1 {
		delete(o.m, id)
	}
	return l[0], true
}

// notApproved is a refusal. To callers it is a key that was left alone.
type notApproved struct {
	msg  string
	away bool // the server could not be asked
	// unanswered: the key is for this command once somebody says yes, and nobody
	// did. Otherwise it is not for this command at all.
	unanswered bool
}

func (e notApproved) Error() string { return e.msg }
func (e notApproved) Logged() bool  { return true } // for the broker, which logs refusals itself
func (e notApproved) Unwrap() error { return keyring.ErrNotRead{Why: e.msg} }

// needsApproval reports whether a person must say yes before the current
// agent gets the key.
func (a *App) needsApproval(name string) bool {
	pol, _ := policy.Current()
	return a.Agent && pol.NeedsApproval(name)
}

// unchecked is barred for checks, which are not worth a question either.
func (a *App) unchecked(t *store.Token) string {
	why := a.barred(t)
	if why == "" && a.needsApproval(t.Name) {
		pol, _ := policy.Current()
		why = "not read for a check by an agent: each use needs a person's approval" + pol.Ask()
	}
	return why
}

// allow is called before a key is read for use. It returns nil at once unless
// an agent asks and its keys are paused or the company's rule is for this key.
func (a *App) allow(name string) error {
	if err := a.remoteGate(name); err != nil { // before anything asks: nobody can answer there
		return err
	}
	if err := a.pauseGate(name); err != nil {
		return err
	}
	if err := a.lockedGate(name); err != nil {
		return err
	}
	if handled, err := a.scopeGate(name); err != nil {
		return err
	} else if !handled {
		if err := a.timedGate(name); err != nil {
			return err
		}
	}
	if !a.Agent {
		return nil
	}
	pol, st := policy.Current()
	if st.Err != nil {
		return firstErr(policyBroken(), st.Err)
	}
	if !pol.NeedsApproval(name) || a.use.given.has(name) {
		return nil
	}
	ask, other := a.askName(pol, name)
	if a.kr != nil && a.kr.Background {
		return notApproved{msg: name + " needs a person's approval each time, and nobody is asked in the background" + pol.Ask()}
	}
	if err := a.askApproval(pol, ask); err != nil {
		return err
	}
	if other != "" {
		a.use.given.add(other, approve.Request{})
	}
	return nil
}

// askName returns the name to ask about. The two halves of an AWS key are one
// key: people are asked once, for the secret half if the rule is for that one.
func (a *App) askName(pol *policy.Policy, name string) (ask, other string) {
	f, err := a.load()
	if err != nil {
		return name, ""
	}
	t := f.Get(name)
	o := awsOther(f, t)
	// Both must say so: a yes for one key is never one for a key it points at.
	if o == nil || o == t || awsOther(f, o) != t {
		return name, ""
	}
	for _, n := range append([]string{t.Name}, t.Env...) {
		if strings.HasPrefix(n, "AWS_ACCESS_KEY_ID") && pol.NeedsApproval(o.Name) {
			return o.Name, t.Name
		}
	}
	return t.Name, o.Name
}

// osUser goes by the user id, because the agent chooses the variables.
func osUser() string {
	id := strconv.Itoa(os.Getuid())
	if u, err := user.LookupId(id); err == nil && u.Username != "" {
		return u.Username
	}
	return "uid " + id
}

func spoken(d time.Duration) string {
	if d >= time.Minute && d%time.Minute == 0 {
		return plural(int(d/time.Minute), "minute")
	}
	return plural(int(d.Round(time.Second)/time.Second), "second")
}

func (a *App) askApproval(pol *policy.Policy, name string) error {
	use := a.use
	log := func(event, result string) {
		e := audit.Entry{Event: event, Via: firstNonEmpty(use.via, "cli"), Tokens: []string{name}, Command: a.asked(), Cwd: a.askDir, Result: result}
		if use.entry != nil {
			e = use.entry(e)
		}
		a.audit(e)
	}
	refuse := func(word, why string, away bool) error {
		log("denied", "approval "+word+": "+why)
		if word == "declined" {
			why = "declined " + why
		}
		return notApproved{msg: fmt.Sprintf("%s was not used: %s%s", name, why, pol.Ask()), away: away, unanswered: true}
	}
	ca, err := pol.CA()
	if err != nil {
		return refuse("unreachable", err.Error(), true)
	}
	srv, err := approve.Open(pol.ApproveAt, pol.ApproveToken, ca)
	if err != nil {
		return refuse("unreachable", err.Error(), true)
	}
	defer srv.Close()

	full, poll := approveTimes()
	wait := full
	const short = 3 * time.Second
	if !use.by.IsZero() {
		if wait = min(wait, time.Until(use.by)); wait < min(short, full) { // another key took the time
			return refuse("unanswered", "there was no time left to ask for it. Call this again with the same command and tokens", false)
		}
	}
	if by, err := strconv.ParseInt(os.Getenv(approveByEnv), 10, 64); err == nil {
		if left := time.Until(time.Unix(by, 0)); left > short { // otherwise that client waits longer, or is gone
			wait = min(wait, left)
		}
	}
	ctx := use.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()

	again, q := false, approve.Request{}
	if use.open != nil {
		q, again = use.open.take(askID(name, a.askFor))
	}
	if !again {
		x, err := companyQueue().Check()
		if err != nil {
			return refuse("unreachable", "this device's id can't be read: "+err.Error(), true)
		}
		q = approve.Request{ID: approve.NewID(), Device: x.Device, User: osUser(), Key: name, Agent: approve.Agent(a.AgentName),
			Program: approve.Program(firstNonEmpty(use.program, os.Args[0])), At: time.Now().UTC().Format(time.RFC3339)}
	}
	who := "whoever approves at " + strings.TrimPrefix(pol.ApproveAt, "https://")
	if pol.Contact != "" {
		who = printable(pol.Contact)
	}
	say := sync.OnceFunc(func() {
		a.eprintf("ocluso: an AI agent may use %s only after a person approved it. Waiting up to %s; who to ask: %s\n", name, spoken(wait), who)
	})
	// Not for an answer that is there at once, as for a key approved for an hour.
	first := time.AfterFunc(min(poll/2, time.Second), say)
	if use.tick != nil {
		stop := make(chan struct{})
		defer close(stop)
		go func() {
			t := time.NewTicker(5 * time.Second)
			defer t.Stop()
			for n := 0.0; ; n++ {
				use.tick(n, "waiting for a person to approve "+name)
				select {
				case <-t.C:
				case <-stop:
					return
				}
			}
		}()
	}
	sent := false
	ans, err := srv.Wait(ctx, q, poll, func() {
		sent = true
		if !again {
			log("approval", "asked")
		}
	})
	if !first.Stop() {
		say() // returns once it is printed
	}
	by := firstNonEmpty(printable(dialog.Clean(ans.By, 60)), "somebody")
	switch {
	case err != nil && ctx.Err() != nil && sent && use.open != nil:
		use.open.put(askID(name, a.askFor), q)
		return refuse("unanswered", "nobody has approved it yet. Tell the user to ask "+who+", then call this again with the same command and tokens: the question stays open for "+spoken(full), false)
	case err != nil && ctx.Err() != nil && sent && wait < full:
		return refuse("unanswered", "nobody approved it within "+spoken(wait)+", and the program asking can't wait longer. An approval for a while, not for one use, counts for the next try", false)
	case err != nil && ctx.Err() != nil && sent:
		return refuse("unanswered", "nobody approved it within "+spoken(wait), false)
	case err != nil && ctx.Err() != nil:
		return refuse("unreachable", "the server that asks for approval did not answer", true)
	case err != nil:
		return refuse("unreachable", printable(err.Error()), true)
	case again && ans.State == "expired": // the call came back too late
		return a.askApproval(pol, name)
	case ans.State == "declined":
		return refuse("declined", "by "+by+". Don't try again; talk to them first", false)
	case ans.State != "approved":
		return refuse("expired", "nobody approved it in time", false)
	}
	log("approval", "approved: by "+by)
	a.use.given.add(name, q)
	return nil
}

// keepOpen keeps the approvals of an MCP call that failed before its command
// started, for the next try.
func (a *App) keepOpen() {
	a.use.given.mu.Lock()
	defer a.use.given.mu.Unlock()
	for n, q := range a.use.given.m {
		if a.use.open != nil && q.ID != "" {
			a.use.open.put(askID(n, a.askFor), q)
		}
	}
	a.use.given.m = nil
}

// held returns what an outer command was already given for t, if a person
// would have to be asked for it: the key, a stand-in, or a key file's path.
func (a *App) held(t *store.Token) string {
	if !a.needsApproval(t.Name) {
		return ""
	}
	for _, p := range strings.Split(os.Getenv(approvedEnv), ",") {
		if n, v, ok := strings.Cut(p, "="); ok && n == t.Name && !dotenv.IsRef(os.Getenv(v)) {
			return os.Getenv(v)
		}
	}
	return ""
}

// keep passes on in the variables vars what the command around this one has.
func (r *resolved) keep(t *store.Token, value string, vars []string) {
	if t.Provider == "aws" || t.AWSProfile != "" { // a set, which is complete as it is
		for _, e := range awsprofile.EnvNames {
			if v := os.Getenv(e); v != "" {
				r.env[e] = v
			}
		}
	} else {
		for _, e := range vars {
			r.env[e] = value
		}
	}
	if t.KeyFile != nil {
		r.files = append(r.files, value)
	} else {
		r.secrets = append(r.secrets, redact.Secret{Name: t.Name, Value: value})
	}
	r.held = append(r.held, t.Name)
	if standin.Find(t.Provider) != nil && !standin.Is(value) {
		r.names = append(r.names, t.Name) // --stand-in can still hide it from this command
	}
}

// used names all keys the command has.
func (r *resolved) used() (out []string) {
	for _, n := range append(append(append(out, r.names...), r.held...), r.gated...) {
		if !contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// markApproved writes approvedEnv for the command that gets r.
func (a *App) markApproved(f *store.File, r *resolved) {
	var pairs []string
	for _, n := range r.used() {
		t := f.Get(n)
		if t == nil || !a.use.given.has(n) && !contains(r.held, n) {
			continue
		}
		var mine, other []string
		for k, v := range r.env {
			if v == "" || v == runner.Unset {
				continue
			}
			if contains(t.AllNames(), k) {
				mine = append(mine, k)
			}
			for _, s := range r.secrets {
				if s.Name == n && s.Value == v {
					other = append(other, k)
				}
			}
		}
		sort.Strings(mine)
		sort.Strings(other)
		if l := append(mine, other...); len(l) > 0 {
			pairs = append(pairs, n+"="+l[0])
		}
	}
	if len(pairs) == 0 {
		return
	}
	if outer := os.Getenv(approvedEnv); outer != "" {
		pairs = append(pairs, outer)
	}
	r.env[approvedEnv] = strings.Join(pairs, ",")
}

// sshNote tells an agent's ssh that a person may be asked: the SSH agent, which
// does the waiting, can't print anything there.
func (a *App) sshNote(f *store.File, facts sshFacts) {
	pol, _ := policy.Current()
	for _, t := range f.Tokens {
		if t.SSH() && !t.Incomplete() && a.needsApproval(t.Name) && a.barred(t) == "" && (&sshSession{facts: facts}).offered(t) {
			a.eprintf("ocluso: if this host wants %s, ssh waits up to %s for a person to approve it%s\n", t.Name, spoken(approveSSH), pol.Ask())
		}
	}
}

// approvalErr returns a refusal in its own words, or nil.
func approvalErr(err error) error {
	var no notApproved
	if errors.As(err, &no) {
		return no
	}
	return nil
}

func firstErr(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}
