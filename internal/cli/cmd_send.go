package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/keyring"
	"github.com/DeeAjayi/ocluso/internal/redact"
	"github.com/DeeAjayi/ocluso/internal/runner"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// `ocluso send` puts a key into GitHub's secrets and remembers every place
// outside this machine that has it, so that a replaced key is replaced there
// too. GitHub's own tool does the encryption and the sending; it gets the key
// through a pipe, never as an argument or in a file. The other places are in
// sendplaces.go.

var sendSpecs = []spec{{"as", "", kString}, {"app", "", kString}, {"env", "", kString}, {"login", "", kString}, {"all-branches", "", kBool}, {"by-hand", "", kString}, {"forget", "", kString}, {"force", "f", kBool}, {"dry-run", "n", kBool}, {"json", "", kBool}, {"server", "", kString}, {"yes", "y", kBool}}

func (a *App) cmdSend(in []string) error {
	if err := a.refuseAgent("sending a key to another place"); err != nil {
		return err
	}
	p, err := parse(in, sendSpecs, false)
	if err != nil {
		return err
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	if len(p.pos) == 0 && len(p.set) == 0 {
		a.listCopies(f)
		return nil
	}
	if len(p.pos) == 0 || len(p.pos) > 2 {
		return usagef("usage: ocluso send NAME github:OWNER/REPO. Other places: ocluso send --help")
	}
	t := f.Get(p.pos[0])
	if t == nil {
		return noToken(f, p.pos[0])
	}
	github := p.has("as") || p.has("app") || p.has("env")
	if p.has("login") || p.has("all-branches") {
		if len(p.pos) != 2 || siteOf(p.pos[1]) == nil {
			return usagef("--login and --all-branches go with a place such as gitlab:GROUP/PROJECT: ocluso send --help")
		}
	}
	switch {
	case p.has("by-hand") && p.has("forget"), (p.has("by-hand") || p.has("forget")) && len(p.pos) == 2, p.has("by-hand") && github:
		return usagef("give one place: github:OWNER/REPO, --by-hand PLACE or --forget PLACE")
	case p.has("forget"):
		return a.forgetCopy(t, p)
	case p.has("by-hand"):
		return a.noteCopy(t, p.str("by-hand"))
	case (p.has("dry-run") || p.has("json") || p.has("server")) && (len(p.pos) != 2 || !isK8s(p.pos[1])):
		return usagef("--dry-run is for Kubernetes: ocluso send %s k8s:CONTEXT/NAMESPACE/SECRET --dry-run", t.Name)
	case len(p.pos) == 2 && isK8s(p.pos[1]):
		return a.sendK8s(t, p)
	case len(p.pos) == 2 && siteOf(p.pos[1]) != nil:
		return a.sendSite(f, t, p)
	case len(p.pos) == 2:
		return a.sendNew(f, t, p)
	case github:
		return usagef("which repository? ocluso send %s github:OWNER/REPO", t.Name)
	}
	return a.sendAgain(f, t)
}

// sendable says why t's value can't be sent anywhere.
func sendable(t *store.Token) error {
	if t.AWSProfile != "" {
		return fmt.Errorf("%s stands for an AWS profile and has no stored value. GitHub Actions can sign in to AWS without a key (OIDC)", t.Name)
	}
	if t.Kube != nil {
		return fmt.Errorf("%s is a Kubernetes login, which ocluso only gives to kubectl and similar clients", t.Name)
	}
	if t.KeyFile != nil {
		return notPlain(t)
	}
	if t.ShortLived && t.Provider == "aws" {
		return fmt.Errorf("%s is only for making temporary keys. GitHub Actions can sign in to AWS without a key (OIDC). To send it anyway: ocluso edit %s --no-short-lived", t.Name, t.Name)
	}
	if t.ShortLived {
		return fmt.Errorf("%s is only for making keys that end within the hour; another place should get a key of its own. To send it anyway: ocluso edit %s --no-short-lived", t.Name, t.Name)
	}
	return copyRefused(t, "")
}

// valueToSend reads t's value, and when: a rotation after that moment makes
// the copy an old one.
func (a *App) valueToSend(t *store.Token, where string) (string, time.Time, error) {
	a.want(t.Name)
	if err := sendable(t); err != nil {
		return "", time.Time{}, err
	}
	kr, err := a.keyring()
	if err != nil {
		return "", time.Time{}, err
	}
	a.askFor = "ocluso send to " + where
	v, err := kr.Fetch(t.Name)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("cannot read %s from %s: %w", t.Name, storeLabel(kr.StoreName(t.Name)), err)
	}
	if err := copyRefused(t, v); err != nil {
		return "", time.Time{}, err
	}
	if isK8s(where) { // takes anything
		if v == "" {
			return "", time.Time{}, errors.New("its value is empty")
		}
		return v, a.Now().UTC(), nil
	}
	return v, a.Now().UTC(), validateSent(v)
}

func validateSent(v string) error {
	if strings.TrimRight(v, "\r\n") != v { // gh cuts these off
		return errors.New("its value ends with an empty line, which can get lost there")
	}
	if strings.Contains(v, "\n") || v == "" { // keys in other managers can have several lines
		if v == "" {
			return errors.New("its value is empty")
		}
		return nil
	}
	return validateValue(v)
}

// --- the list ---------------------------------------------------------------

func (a *App) listCopies(f *store.File) {
	n, old := 0, 0
	tw := tabwriter.NewWriter(a.Stdout, 0, 0, 2, ' ', 0)
	for _, t := range f.Tokens {
		late := t.Old()
		old += len(late)
		for _, c := range t.Copies {
			state := "up to date"
			if c.At.Before(t.LastRotated()) {
				state = "OLD VALUE"
			}
			if n++; n == 1 {
				fmt.Fprintln(tw, "KEY\tCOPY IN\tSINCE\tSTATE")
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", t.Name, printable(c.String()), fmtDate(&c.At), state)
		}
	}
	tw.Flush()
	if n == 0 {
		a.printf("No copies are noted. Put a key into GitHub's secrets: ocluso send NAME github:OWNER/REPO\n" +
			"Into a Kubernetes Secret: ocluso send NAME k8s:CONTEXT/NAMESPACE/SECRET\n" +
			"Into Vercel, Cloudflare, GitLab and others: ocluso send --help\n" +
			"Note one you pasted somewhere yourself: ocluso send NAME --by-hand Cursor\n")
		return
	}
	if old > 0 {
		a.printf("\nBring the old ones up to date: ocluso send NAME\n")
	}
}

// --- places only the user can change ------------------------------------------

func (a *App) noteCopy(t *store.Token, place string) error {
	place = strings.TrimSpace(place)
	switch {
	case looksLikeKey(place):
		return usagef("that looks like a key. Give the name of the place, such as Cursor")
	case place == "" || len(place) > 60 || printable(place) != place:
		return usagef("--by-hand needs the name of the place, such as Cursor (at most 60 characters)")
	case strings.HasPrefix(strings.ToLower(place), "github:"), isK8s(strings.ToLower(place)):
		return usagef("ocluso can do that one for you: ocluso send %s %s", t.Name, place)
	}
	c := store.Copy{Place: place, At: a.Now().UTC()}
	known := false
	if err := a.update(func(f *store.File) error {
		x := f.Get(t.Name)
		if x == nil {
			return noToken(f, t.Name)
		}
		for _, o := range x.Copies {
			known = known || o.Same(c)
		}
		x.SetCopy(c)
		return nil
	}); err != nil {
		return err
	}
	a.audit(audit.Entry{Event: "send", Via: "cli", Tokens: []string{t.Name}, Result: "noted: " + place})
	if s, at, err := parseSite(place); s != nil && err == nil && !known {
		a.printf("Ocluso can also send it there itself and keep it in step: ocluso send %s %s\n", t.Name, shellQuoteIf(at))
	}
	if known {
		a.printf("Noted: %s has the current %s.\n", place, t.Name)
		return nil
	}
	a.printf("Noted: %s has a copy of %s. Ocluso can't see or change it there; when you replace the key, it reminds you.\n", place, t.Name)
	return nil
}

func (a *App) forgetCopy(t *store.Token, p *args) error {
	want := strings.TrimSpace(p.str("forget"))
	if g, err := parseGitHub(want); err == nil && g.repo != "" {
		want = g.place()
	}
	if s, at, err := parseSite(want); s != nil && err == nil {
		want = at
	}
	var gone []store.Copy
	if err := a.update(func(f *store.File) error {
		x := f.Get(t.Name)
		if x == nil {
			return noToken(f, t.Name)
		}
		var keep []store.Copy
		gone = nil
		for _, c := range x.Copies {
			match := strings.EqualFold(c.Place, want) || strings.EqualFold(c.String(), want)
			match = match && (!p.has("as") || strings.EqualFold(c.Secret, p.str("as"))) && (!p.has("env") || strings.EqualFold(c.Env, p.str("env"))) &&
				(!p.has("app") || c.Env == "" && firstNonEmpty(c.App, "actions") == strings.ToLower(p.str("app")))
			if match {
				gone = append(gone, c)
			} else {
				keep = append(keep, c)
			}
		}
		if len(gone) == 0 {
			return fmt.Errorf("no copy of %s is noted there. All of them: ocluso send", t.Name)
		}
		if len(gone) > 1 {
			return fmt.Errorf("%s has %d copies there; say which one with --as, --app or --env. All of them: ocluso send", t.Name, len(gone))
		}
		x.Copies = keep
		return nil
	}); err != nil {
		return err
	}
	a.audit(audit.Entry{Event: "send", Via: "cli", Tokens: []string{t.Name}, Result: "forgot: " + gone[0].String()})
	a.printf("Ocluso no longer keeps track of %s in %s. The key itself is still there until you delete it there.\n", t.Name, printable(gone[0].String()))
	return nil
}

// --- GitHub ---------------------------------------------------------------------

type ghRepo struct{ host, repo string } // host "" = github.com

func (g ghRepo) place() string {
	if g.host != "" {
		return "github:" + g.host + "/" + g.repo
	}
	return "github:" + g.repo
}

func (g ghRepo) arg() string { return firstNonEmpty(g.host, "github.com") + "/" + g.repo }

var (
	ghPartRe   = regexp.MustCompile(`^[A-Za-z0-9_.][A-Za-z0-9_.-]*$`)
	ghHostRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*(\.[A-Za-z0-9-]+)+$`)
	ghSecretRe = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)
)

// parseGitHub reads github:OWNER/REPO, github:HOST/OWNER/REPO, "github" (this
// folder's repository) and a repository's web address.
func parseGitHub(s string) (ghRepo, error) {
	bad := errors.New("ocluso can't send keys there. It knows github:OWNER/REPO, k8s:CONTEXT/NAMESPACE/SECRET and places at " + siteNames() + ": ocluso send --help. For a place you change yourself: --by-hand PLACE")
	rest, ok := strings.CutPrefix(s, "github:")
	switch {
	case s == "github":
		return ghRepo{}, nil
	case !ok:
		if rest, ok = strings.CutPrefix(s, "https://github.com/"); !ok {
			return ghRepo{}, bad
		}
	}
	parts := strings.Split(strings.TrimSuffix(strings.TrimSuffix(rest, "/"), ".git"), "/")
	g := ghRepo{}
	if len(parts) == 3 {
		if !ghHostRe.MatchString(parts[0]) {
			return g, bad
		}
		if g.host = strings.ToLower(parts[0]); g.host == "github.com" {
			g.host = ""
		}
		parts = parts[1:]
	}
	if len(parts) != 2 {
		return g, bad
	}
	for _, x := range parts {
		if !ghPartRe.MatchString(x) || x == "." || x == ".." {
			return g, bad
		}
	}
	g.repo = strings.Join(parts, "/")
	return g, nil
}

// ghCLI runs GitHub's own tool with the user's login: the one gh has, or the
// key that ocluso gives to gh.
type ghCLI struct {
	path    string
	env     map[string]string
	secrets []redact.Secret
}

var ghLogins = []string{"GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN"}

func (a *App) ghCLI(f *store.File) (*ghCLI, error) {
	path, err := runner.LookPath("gh", config.ShimDir())
	if err != nil { // the app doesn't have the terminal's PATH
		for _, d := range []string{"/opt/homebrew/bin", "/usr/local/bin", "/home/linuxbrew/.linuxbrew/bin"} {
			if fi, e := os.Stat(filepath.Join(d, "gh")); e == nil && !fi.IsDir() {
				path, err = filepath.Join(d, "gh"), nil
				break
			}
		}
	}
	if err != nil {
		return nil, errors.New("this needs GitHub's own tool, gh: https://cli.github.com")
	}
	g := &ghCLI{path: path, env: map[string]string{"GH_PROMPT_DISABLED": "1", "GH_NO_UPDATE_NOTIFIER": "1", "NO_COLOR": "1",
		"GH_DEBUG": runner.Unset, "DEBUG": runner.Unset, "GODEBUG": runner.Unset, "GH_FORCE_TTY": runner.Unset, "CLICOLOR_FORCE": runner.Unset}}
	// Only what signs gh in, not every key that is linked to it.
	names, aliases := implicitTokens(f, nil, "gh", nil)
	sel := applyUses(f, ".", "gh", names, aliases, false, false)
	for _, v := range sel.clear {
		if contains(ghLogins, v) {
			g.env[v] = runner.Unset
		}
	}
	login, as := []string{}, map[string]string{}
	for _, n := range sel.names {
		if t := f.Get(n); t != nil && t.AWSProfile == "" {
			for _, v := range t.EnvFor("gh") {
				if contains(ghLogins, v) && !contains(login, n) {
					login = append(login, n)
				}
			}
		}
	}
	for v, n := range sel.aliases {
		if contains(ghLogins, v) {
			as[v] = n
			if !contains(login, n) {
				login = append(login, n)
			}
		}
	}
	if len(login) == 0 {
		return g, nil
	}
	r, err := a.resolveTokens(f, login, as, true, "gh")
	if err != nil {
		return nil, err
	}
	for _, s := range r.secrets {
		if t := f.Get(s.Name); t != nil {
			if err := copyRefused(t, s.Value); err != nil {
				return nil, err
			}
		}
	}
	a.audit(audit.Entry{Event: "access", Via: "send", Tokens: r.names, Command: "gh"}, r.secrets...)
	for k, v := range r.env {
		if contains(ghLogins, k) {
			g.env[k] = v
		}
	}
	g.secrets = r.secrets
	return g, nil
}

var httpCodeRe = regexp.MustCompile(`\(HTTP (\d{3})`)

// ghError is an answer from GitHub other than success.
type ghError struct {
	code string // "404"; "" if gh failed for another reason
	msg  string
}

func (e ghError) Error() string { return e.msg }

func (g *ghCLI) run(stdin string, argv ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, g.path, argv...)
	cmd.Env = runner.BuildEnv(os.Environ(), g.env)
	cmd.Stdin = strings.NewReader(stdin)
	cmd.WaitDelay = 2 * time.Second
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if err == nil {
		return out.Bytes(), nil
	}
	if ctx.Err() != nil {
		return nil, ghError{msg: "GitHub did not answer in time"}
	}
	hide := g.secrets
	if stdin != "" {
		hide = append([]redact.Secret{{Name: "key", Value: stdin}}, hide...)
	}
	msg := strings.TrimSpace(redact.String(errb.String(), hide))
	e := ghError{}
	if m := httpCodeRe.FindStringSubmatch(msg); m != nil {
		e.code = m[1]
	}
	if i := strings.IndexByte(msg, '\n'); i >= 0 {
		msg = msg[:i]
	}
	if len(msg) > 300 {
		msg = msg[:300] + "…"
	}
	e.msg = "gh: " + strings.TrimPrefix(firstNonEmpty(printable(msg), err.Error()), "gh: ")
	return nil, e
}

func (g *ghCLI) api(r ghRepo, path string, into any) error {
	b, err := g.run("", "api", "--hostname", firstNonEmpty(r.host, "github.com"), path)
	if err != nil {
		return err
	}
	if json.Unmarshal(b, into) != nil {
		return ghError{msg: "GitHub's answer could not be read"}
	}
	return nil
}

// changed is GitHub's date of the secret's last change, "" if there is none.
func (g *ghCLI) changed(r ghRepo, c store.Copy) (string, error) {
	path := "repos/" + r.repo + "/" + firstNonEmpty(c.App, "actions") + "/secrets/" + c.Secret
	if c.Env != "" {
		path = "repos/" + r.repo + "/environments/" + url.PathEscape(c.Env) + "/secrets/" + c.Secret
	}
	var out struct {
		UpdatedAt string `json:"updated_at"`
	}
	err := g.api(r, path, &out)
	var ge ghError
	if errors.As(err, &ge) && ge.code == "404" {
		return "", nil
	}
	if errors.As(err, &ge) && ge.code == "403" {
		return "", fmt.Errorf("your GitHub login may not manage the secrets of %s. A fine-grained token needs the Secrets permission (Environments for an environment), a classic one the repo scope. GitHub says: %s", r.repo, strings.TrimPrefix(ge.msg, "gh: "))
	}
	if err == nil && out.UpdatedAt == "" {
		return "", ghError{msg: "GitHub's answer could not be read"}
	}
	return out.UpdatedAt, err
}

// put stores value and returns c with the new dates.
func (g *ghCLI) put(r ghRepo, c store.Copy, before, value string, read time.Time) (store.Copy, error) {
	argv := []string{"secret", "set", c.Secret, "--repo", r.arg()}
	if c.Env != "" {
		argv = append(argv, "--env", c.Env)
	} else {
		argv = append(argv, "--app", firstNonEmpty(c.App, "actions"))
	}
	if _, err := g.run(value, argv...); err != nil {
		return c, err
	}
	c.At, c.Seen = read, ""
	// The date tells later whether somebody else changed it. It has to be a new
	// one: GitHub may still answer with the one before.
	for try := 0; try < 4 && c.Seen == ""; try++ {
		time.Sleep(time.Duration(try) * 500 * time.Millisecond)
		if after, err := g.changed(r, c); err == nil && after != before {
			c.Seen = after
		}
	}
	return c, nil
}

// putCopy sends value, which was t's at the time read, and notes the copy. One
// at a time: otherwise an old value could arrive last and pass for the new one.
func (a *App) putCopy(g *ghCLI, r ghRepo, name string, c store.Copy, before, value string, read time.Time) (store.Copy, error) {
	sent, err := a.whileCurrent(name, read, func() (store.Copy, error) { return g.put(r, c, before, value, read) })
	if err != nil && sent.Place == "" {
		return c, err
	}
	return sent, err
}

// whileCurrent sends what was the key's value at the time read, if it still is,
// and notes the copy.
func (a *App) whileCurrent(name string, read time.Time, send func() (store.Copy, error)) (store.Copy, error) {
	unlock, err := lockFile("send.lock")
	if err != nil {
		return store.Copy{}, err
	}
	defer unlock()
	f, err := a.load()
	if err != nil {
		return store.Copy{}, err
	}
	if t := f.Get(name); t == nil || t.LastRotated().After(read) {
		return store.Copy{}, errors.New("the key was changed by another command just now")
	}
	sent, err := send()
	if err != nil {
		return store.Copy{}, err
	}
	sent.At = read
	return sent, a.recordCopy(name, sent)
}

func (a *App) recordCopy(name string, c store.Copy) error {
	err := a.update(func(f *store.File) error {
		t := f.Get(name)
		if t == nil {
			return fmt.Errorf("%s was deleted from ocluso meanwhile", name)
		}
		t.SetCopy(c)
		return nil
	})
	a.audit(audit.Entry{Event: "send", Via: "cli", Tokens: []string{name}, Result: "sent: " + c.String()})
	if err != nil {
		return fmt.Errorf("%s is in %s now, but ocluso could not note that down: %w", name, c, err)
	}
	return nil
}

// sendNew is `ocluso send NAME github:OWNER/REPO`.
func (a *App) sendNew(f *store.File, t *store.Token, p *args) error {
	r, err := parseGitHub(p.pos[1])
	if err != nil {
		return usageError{err.Error()}
	}
	c := store.Copy{App: strings.ToLower(p.str("app")), Env: strings.TrimSpace(p.str("env")), Secret: strings.ToUpper(p.str("as"))}
	switch {
	case !contains([]string{"", "actions", "dependabot", "codespaces"}, c.App):
		return usagef("--app is actions, dependabot or codespaces")
	case c.Env != "" && c.App != "" && c.App != "actions":
		return usagef("--env is for GitHub Actions, so it doesn't go with --app %s", c.App)
	case p.has("env") && (c.Env == "" || len(c.Env) > 255 || printable(c.Env) != c.Env):
		return usagef("--env needs the name of a deployment environment")
	}
	if c.App == "actions" {
		c.App = ""
	}
	if c.Secret == "" {
		c.Secret = store.DefaultEnvName(t.Name)
		if len(t.Env) > 0 {
			c.Secret = strings.ToUpper(t.Env[0])
		}
	}
	if strings.HasPrefix(c.Secret, "GITHUB_") {
		return usagef("GitHub doesn't allow secrets that start with GITHUB_. Give it another name there: --as MY_%s", strings.TrimPrefix(c.Secret, "GITHUB_"))
	}
	if !ghSecretRe.MatchString(c.Secret) || looksLikeKey(p.str("as")) {
		return usagef("--as is the secret's name on GitHub: letters, digits and _")
	}
	if err := sendable(t); err != nil {
		return err
	}
	if !a.stdinTTY() && !p.has("yes") {
		return errors.New("nothing was sent: re-run with --yes, or in a terminal, where it can ask you")
	}
	g, err := a.ghCLI(f)
	if err != nil {
		return err
	}
	if r.repo == "" {
		if p.has("yes") { // in a fork gh may mean the original
			return fmt.Errorf("with --yes, name the repository: ocluso send %s github:OWNER/REPO", t.Name)
		}
		var here struct {
			Name string `json:"nameWithOwner"`
			URL  string `json:"url"`
		}
		b, err := g.run("", "repo", "view", "--json", "nameWithOwner,url")
		if err != nil || json.Unmarshal(b, &here) != nil {
			return fmt.Errorf("gh can't tell which GitHub repository this folder belongs to; name it: ocluso send %s github:OWNER/REPO", t.Name)
		}
		u, err := url.Parse(here.URL)
		if err != nil {
			return err
		}
		if r, err = parseGitHub("github:" + u.Hostname() + "/" + here.Name); err != nil {
			return err
		}
	}
	var repo struct {
		FullName   string `json:"full_name"`
		Visibility string `json:"visibility"`
		Private    bool   `json:"private"`
	}
	if err := g.api(r, "repos/"+r.repo, &repo); err != nil {
		var ge ghError
		if errors.As(err, &ge) && ge.code == "404" {
			return fmt.Errorf("there is no repository %s, or your GitHub login can't see it", r.repo)
		}
		return err
	}
	if full, err := parseGitHub("github:" + r.arg()[:len(r.arg())-len(r.repo)] + repo.FullName); err == nil && full.repo != "" {
		r = full // renamed, or typed with other capitals
	}
	c.Place = r.place()
	before, err := g.changed(r, c)
	if err != nil {
		return err
	}
	var known *store.Copy
	for i := range t.Copies {
		if t.Copies[i].Same(c) {
			known = &t.Copies[i]
		}
	}
	ours := known != nil && before != "" && known.Seen == before
	if !ours {
		kind := firstNonEmpty(repo.Visibility, map[bool]string{true: "private", false: "public"}[repo.Private])
		a.printf("%s goes to %s, a %s repository.\n", t.Name, printable(c.String()), printable(kind))
		switch {
		case c.App == "codespaces":
			a.printf("Everyone who can open a codespace there with write access can read it.\n")
		case c.Env != "":
			a.printf("Workflows that may use that environment can use it, and code they run can read it.\n")
		default:
			a.printf("Everyone who can push there can use it in a workflow, and code the workflow runs can read it.\n")
		}
		if before != "" {
			a.printf("There already is a secret with that name, changed on %s. It will be replaced; GitHub can't bring the old value back.\n", printable(strings.SplitN(before, "T", 2)[0]))
			if p.has("yes") && !p.has("force") {
				return errors.New("nothing was sent: to replace that secret without being asked, add --force")
			}
		}
		if !p.has("yes") && !a.confirm("Send it?") {
			return exitError{exitErr, "Nothing was sent."}
		}
	}
	v, read, err := a.valueToSend(t, c.Place)
	if err != nil {
		return err
	}
	if _, err := a.putCopy(g, r, t.Name, c, before, v, read); err != nil {
		return fmt.Errorf("sending %s: %w", t.Name, err)
	}
	a.printf("Sent %s to %s. When you replace the key with ocluso, that copy is replaced too.\n", t.Name, printable(c.String()))
	return nil
}

// refreshCopies replaces the old copies of t with value. It only
// reports problems: by then the new value is stored. left are the copies that
// still have an old value.
func (a *App) refreshCopies(f *store.File, t *store.Token, value string, read time.Time) (left []store.Copy) {
	var g *ghCLI
	var stop error
	signedIn := map[string]*siteAPI{}
	for _, c := range t.Old() {
		if c.ByHand() {
			left = append(left, c)
			continue
		}
		if isK8s(c.Place) {
			if changed, err := a.refreshK8s(t.Name, c, value, read); err != nil {
				again := "ocluso send " + t.Name
				if changed {
					again = sendAgainCmd(t.Name, c) + "   Or stop tracking it: " + forgetCmd(t.Name, c)
				}
				a.eprintf("ocluso: warning: the copy in %s was not updated: %v\n  Send it: %s\n", printable(c.String()), err, again)
				left = append(left, c)
			}
			continue
		}
		if siteOf(c.Place) != nil {
			if when, again, err := a.refreshSite(f, t, c, value, read, signedIn); err != nil {
				a.eprintf("ocluso: warning: the copy in %s was not updated: %v\n  Send it: %s\n", printable(c.String()), err, again)
				left = append(left, c)
			} else {
				a.printf("Updated the copy in %s. %s\n", printable(c.String()), printable(when))
			}
			continue
		}
		if g == nil && stop == nil {
			g, stop = a.ghCLI(f)
		}
		err := stop
		var r ghRepo
		if err == nil {
			r, err = parseGitHub(c.Place)
		}
		before := ""
		if err == nil {
			before, err = g.changed(r, c)
		}
		again := "ocluso send " + t.Name
		if err == nil && (before == "" || before != c.Seen) {
			// Somebody deleted it or put something else there: not ours to undo.
			err = errors.New("it was changed on GitHub since ocluso last sent it, by somebody else or by an attempt that was cut off")
			if c.Seen == "" {
				err = errors.New("ocluso can't tell whether somebody else changed it on GitHub")
			}
			if before == "" {
				err = errors.New("it isn't on GitHub any more, or your login can't see it")
			}
			again = sendAgainCmd(t.Name, c) + "   Or stop tracking it: " + forgetCmd(t.Name, c)
		}
		if err == nil {
			c, err = a.putCopy(g, r, t.Name, c, before, value, read)
		}
		if err != nil {
			a.eprintf("ocluso: warning: the copy in %s was not updated: %v\n  Send it: %s\n", printable(c.String()), err, again)
			left = append(left, c)
			continue
		}
		a.printf("Updated the copy in %s.\n", printable(c.String()))
	}
	return left
}

func copyOpts(c store.Copy) string {
	s := " --as " + c.Secret
	if isK8s(c.Place) {
		return s
	}
	if c.Env != "" {
		return s + " --env " + shellQuote(c.Env)
	}
	if siteOf(c.Place) != nil {
		return s
	}
	return s + " --app " + firstNonEmpty(c.App, "actions")
}

func sendAgainCmd(name string, c store.Copy) string {
	return "ocluso send " + name + " " + shellQuoteIf(c.Place) + copyOpts(c)
}

func forgetCmd(name string, c store.Copy) string {
	return "ocluso send " + name + " --forget " + shellQuoteIf(c.Place) + copyOpts(c)
}

// afterRotation brings the copies elsewhere in step with a new value, which was
// the current one at the time read.
func (a *App) afterRotation(name, value string, read time.Time, send bool) {
	f, err := a.load()
	if err != nil {
		return
	}
	t := f.Get(name)
	if t == nil || len(t.Old()) == 0 {
		return
	}
	if why := sendable(t); why != nil || copyRefused(t, value) != nil {
		send = false
	}
	if !send {
		a.printf("The old value is still in %s elsewhere. Update: ocluso send %s\n", plural(len(t.Old()), "copy"), name)
		return
	}
	for _, c := range a.refreshCopies(f, t, value, read) {
		if c.ByHand() {
			a.printf("%s still has the old value. Change it there, then run: ocluso send %s --by-hand %s\n", c.Place, name, shellQuote(c.Place))
		}
	}
}

// sendAgain is `ocluso send NAME`: what is old is brought up to date.
func (a *App) sendAgain(f *store.File, t *store.Token) error {
	if len(t.Copies) == 0 {
		a.printf("No copies of %s are noted. Put it into GitHub's secrets: ocluso send %s github:OWNER/REPO. Other places: ocluso send --help\n", t.Name, t.Name)
		return nil
	}
	old := t.Old()
	auto := ""
	for _, c := range old {
		if !c.ByHand() {
			auto = c.Place
		}
	}
	value, read := "", time.Time{}
	// A key kept in another place may have been replaced there unnoticed.
	if auto != "" || t.From != "" || t.Store == keyring.OnePasswordName {
		var err error
		if value, read, err = a.valueToSend(t, firstNonEmpty(auto, "its copies")); err != nil {
			return err
		}
		if f, err = a.load(); err != nil { // reading may have noticed a new value
			return err
		}
		if t = f.Get(t.Name); t == nil {
			return errors.New("the key was deleted meanwhile")
		}
		old = t.Old()
	}
	if len(old) == 0 {
		a.printf("All %s of %s are up to date.\n", plural(len(t.Copies), "noted copy"), t.Name)
		return nil
	}
	failed := 0
	for _, c := range a.refreshCopies(f, t, value, read) {
		switch {
		case !c.ByHand():
			failed++
		case a.stdinTTY() && a.confirm(fmt.Sprintf("%s: have you put the current %s there?", c.Place, t.Name)):
			if err := a.noteCopy(t, c.Place); err != nil {
				return err
			}
		default:
			a.printf("%s still has an old value. Change it there, then run: ocluso send %s --by-hand %s\n", c.Place, t.Name, shellQuote(c.Place))
		}
	}
	if failed > 0 {
		return exitError{exitErr, ""}
	}
	return nil
}

// copiesOf lists t's copies for people, "" if there are none.
func copiesOf(t *store.Token) string {
	var out []string
	for _, c := range t.Copies {
		out = append(out, printable(c.String()))
	}
	return strings.Join(out, ", ")
}
