package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ocluso/ocluso/internal/audit"
	"github.com/ocluso/ocluso/internal/config"
	"github.com/ocluso/ocluso/internal/keyfile"
	"github.com/ocluso/ocluso/internal/kubeconf"
	"github.com/ocluso/ocluso/internal/rcscan"
	"github.com/ocluso/ocluso/internal/runner"
	"github.com/ocluso/ocluso/internal/store"
)

// Kubernetes logins. `kube move` takes tokens and private keys out of
// kubeconfig files and leaves a command there, kube-login (see kubelogin.go),
// which kubectl runs when it needs the login.
//
// kubectl itself reads the files for us, offline: what it understands is what
// counts, and a change is saved only if kubectl sees exactly the one meant.

type kubeView struct {
	Clusters []struct {
		Name    string
		Cluster struct {
			Server     string
			ServerName string `json:"tls-server-name"`
			Insecure   bool   `json:"insecure-skip-tls-verify"`
			CAFile     string `json:"certificate-authority"`
			CAData     string `json:"certificate-authority-data"`
			Proxy      string `json:"proxy-url"`
		}
	}
	Contexts []struct {
		Name    string
		Context struct{ Cluster, User string }
	}
	Users []struct {
		Name string
		User map[string]any
	}
	Current string `json:"current-context"`
}

// kubectl runs the real kubectl, offline, with nothing of ours in between.
func kubectl(stdin []byte, args ...string) ([]byte, error) {
	bin, err := runner.LookPath("kubectl", config.ShimDir())
	if err != nil || !filepath.IsAbs(bin) {
		return nil, errors.New("kubectl is needed to read kubeconfig files, and it was not found")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = append(os.Environ(), "KUBERC=off")
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		if stdin != nil { // it can quote the file, which holds keys
			return nil, errors.New("kubectl can't read it")
		}
		return nil, errors.New(strings.TrimSpace(errb.String()))
	}
	return out.Bytes(), nil
}

// readKube has kubectl read the text of a kubeconfig file.
func readKube(text string) (*kubeView, map[string]any, error) {
	out, err := kubectl([]byte(text), "config", "view", "--raw", "-o", "json", "--kubeconfig", "/dev/stdin")
	if err != nil {
		return nil, nil, err
	}
	var v kubeView
	var all map[string]any
	if json.Unmarshal(out, &v) != nil || json.Unmarshal(out, &all) != nil {
		return nil, nil, errors.New("kubectl gave an unexpected answer")
	}
	return &v, all, nil
}

type kubeFile struct {
	path string // as named
	real string
	text string
	view *kubeView
	all  map[string]any
	err  error
}

// kubeFiles reads the files kubectl uses.
func kubeFiles(more ...string) []*kubeFile {
	paths := filepath.SplitList(os.Getenv("KUBECONFIG"))
	if len(paths) == 0 {
		paths = []string{filepath.Join(config.Home(), ".kube", "config")}
	}
	paths = append(paths, more...)
	var out []*kubeFile
	seen := map[string]bool{}
	for _, p := range paths {
		abs, err := filepath.Abs(p)
		if p == "" || err != nil {
			continue
		}
		real, err := filepath.EvalSymlinks(abs)
		if err != nil || seen[real] {
			continue
		}
		seen[real] = true
		k := &kubeFile{path: abs, real: real}
		out = append(out, k)
		fi, err := os.Stat(real)
		if err != nil || !fi.Mode().IsRegular() || fi.Size() > 8<<20 {
			k.err = errors.New("not an ordinary file")
			continue
		}
		b, err := os.ReadFile(real)
		if err != nil {
			k.err = err
			continue
		}
		k.text = string(b)
		k.view, k.all, k.err = readKube(k.text)
	}
	return out
}

// looksKube is a quick look at a file before kubectl is started for it.
var looksKube = regexp.MustCompile(`(?m)^(?:users|clusters|contexts):|"(?:users|clusters|contexts)"\s*:`)

// kubePlain finds logins in a kubeconfig without kubectl. Each group is one.
var kubePlain = regexp.MustCompile(`(?m)^\s*(?:token|password|client-key-data):\s*(\S{8,})`)

// otherKubeFiles finds kubeconfig files in ~/.kube that kubectl does not use
// now: copies and backups, whose logins stay in plain text long after anyone
// remembers them. cache and http-cache hold kubectl's own answers. Without
// withKubectl, the files are only looked at.
func otherKubeFiles(used []*kubeFile, withKubectl bool) []*kubeFile {
	dir := filepath.Join(config.Home(), ".kube")
	seen := map[string]bool{}
	for _, k := range used {
		seen[k.real] = true
	}
	var paths []string
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		if !e.IsDir() {
			paths = append(paths, p)
			continue
		}
		if e.Name() == "cache" || e.Name() == "http-cache" {
			continue
		}
		sub, _ := os.ReadDir(p)
		for _, x := range sub {
			if !x.IsDir() {
				paths = append(paths, filepath.Join(p, x.Name()))
			}
		}
	}
	var out []*kubeFile
	for _, p := range paths {
		real, err := filepath.EvalSymlinks(p)
		if err != nil || seen[real] || strings.HasSuffix(p, ".lock") || len(out) == 50 {
			continue
		}
		seen[real] = true
		text := string(readPlain(real, 8<<20))
		if !looksKube.MatchString(text) {
			continue
		}
		k := &kubeFile{path: p, real: real, text: text, err: errors.New("not read with kubectl")}
		if withKubectl {
			k.view, k.all, k.err = readKube(text)
		}
		out = append(out, k)
	}
	return out
}

// kubeOther is a kubeconfig file that kubectl does not use, with logins in
// plain text. It is never changed: only the user knows what the copy is for,
// and a copy nobody remembers is better deleted than moved.
type kubeOther struct {
	File          string   `json:"file"`
	Users         []string `json:"users"` // empty if kubectl could not read it
	Logins        int      `json:"logins"`
	OthersCanRead bool     `json:"others_can_read"`

	values []string
}

func (a *App) kubeOthers(used []*kubeFile, withKubectl bool) []*kubeOther {
	var out []*kubeOther
	for _, k := range otherKubeFiles(used, withKubectl) {
		o := &kubeOther{File: k.path, Users: []string{}, OthersCanRead: othersCanRead(k.real)}
		if k.view != nil {
			for _, u := range a.kubeUsers([]*kubeFile{k}) {
				if len(u.plain) > 0 {
					o.Users, o.values = append(o.Users, u.User), append(o.values, u.plain...)
				}
			}
			o.Logins = len(o.Users)
		} else {
			for _, m := range kubePlain.FindAllStringSubmatch(k.text, -1) {
				o.values = append(o.values, m[1])
			}
			o.Logins = len(o.values)
		}
		if o.Logins > 0 {
			out = append(out, o)
		}
	}
	return out
}

// othersCanRead reports whether another user of this computer could open the
// file: its group or everyone may read it, and every folder above it, up to
// and including the home folder, lets them through. Folders above home are
// the system's own. On a Mac every user is in the group staff; elsewhere a
// user's group is usually their own, so it doesn't count. Every place that
// says "other users can read it" asks this.
func othersCanRead(path string) bool { return othersCanReadIn(config.Home(), path) }

func othersCanReadIn(home, path string) bool {
	fi, err := os.Stat(path)
	if err != nil {
		return false
	}
	group := runtime.GOOS == "darwin"
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && !group && int(st.Gid) != os.Getgid() {
		group = true // a group that isn't the user's own
	}
	var dirs []os.FileMode
	for d := filepath.Dir(path); ; d = filepath.Dir(d) {
		di, err := os.Stat(d)
		if err != nil {
			return false
		}
		dirs = append(dirs, di.Mode().Perm())
		if d == home || d == filepath.Dir(d) {
			break
		}
	}
	return openTo(fi.Mode().Perm(), dirs, group)
}

// openTo: file is the file's mode, dirs those of the folders above it; group
// says whether the file's group holds other users.
func openTo(file os.FileMode, dirs []os.FileMode, group bool) bool {
	for _, shift := range []uint{3, 0} { // its group, everyone
		if shift == 3 && !group {
			continue
		}
		ok := file>>shift&4 != 0
		for _, d := range dirs {
			ok = ok && d>>shift&1 != 0
		}
		if ok {
			return true
		}
	}
	return false
}

// kubeOthersNote names the kubeconfig files kubectl does not use that hold
// logins, and what to do about them.
func (a *App) kubeOthersNote(others []*kubeOther) {
	if len(others) == 0 {
		return
	}
	a.printf("\nNot used by kubectl, but with logins in plain text (ocluso leaves these files alone):\n")
	var all, open []string
	for _, o := range others {
		what := plural(o.Logins, "login")
		if o.OthersCanRead {
			what += "; other users of this computer can read it"
			open = append(open, anywhere(o.File))
		}
		a.printf("  %-28s %s\n", printable(tilde(o.File)), what)
		all = append(all, anywhere(o.File))
	}
	them, copies := "they are old copies, delete them", "To keep one, make it yours alone"
	if len(all) == 1 {
		them, copies = "it is an old copy, delete it", "To keep it, make it yours alone"
	}
	a.printf("If %s: %s\n", them, printable("rm "+strings.Join(all, " ")))
	if len(open) > 0 {
		a.printf("%s: %s\n", copies, printable("chmod 600 "+strings.Join(open, " ")))
	}
}

// clustersOf returns where the contexts of a user point. Like kubectl, the
// first file that defines a name wins.
func clustersOf(files []*kubeFile, user string) []store.KubeCluster {
	type place struct {
		k *kubeFile
		i int
	}
	clusters := map[string]place{}
	for _, k := range files {
		if k.view == nil {
			continue
		}
		for i, c := range k.view.Clusters {
			if _, ok := clusters[c.Name]; !ok {
				clusters[c.Name] = place{k, i}
			}
		}
	}
	var out []store.KubeCluster
	seen := map[string]bool{}
	for _, k := range files {
		if k.view == nil {
			continue
		}
		for _, c := range k.view.Contexts {
			p, ok := clusters[c.Context.Cluster]
			if seen[c.Name] || !ok || c.Context.User != user {
				continue
			}
			seen[c.Name] = true
			x := p.k.view.Clusters[p.i].Cluster
			ca := []byte(nil)
			if x.CAData != "" {
				ca, _ = base64.StdEncoding.DecodeString(x.CAData)
			} else if x.CAFile != "" {
				f := x.CAFile
				if !filepath.IsAbs(f) {
					f = filepath.Join(filepath.Dir(p.k.path), f)
				}
				ca, _ = os.ReadFile(f)
			}
			out = append(out, store.KubeCluster{Context: c.Name, Server: x.Server, ServerName: x.ServerName, Insecure: x.Insecure, CA: digestCA(ca), Proxy: x.Proxy})
		}
	}
	return out
}

func digestCA(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// kubeUser is one login found in a file.
type kubeUser struct {
	File     string   `json:"file"`
	User     string   `json:"user"`
	Contexts []string `json:"contexts"`
	Status   string   `json:"status"` // exposed | protected | no_key | check
	Reason   string   `json:"reason,omitempty"`
	Token    string   `json:"token,omitempty"`

	f           *kubeFile
	want        map[string]string // the fields to take out
	plain       []string          // everything secret in the entry, also what can't be moved
	secret      kubeSecret        // what to store
	login       store.KubeLogin
	ours        bool // ocluso's command is there too, from an older login
	placeholder bool // its token is a stand-in, not a login
	expires     *time.Time
	clusters    []store.KubeCluster
}

func (a *App) kubeUsers(files []*kubeFile) []*kubeUser {
	var out []*kubeUser
	for _, k := range files {
		if k.view == nil {
			continue
		}
		tracked := gitTracked(k.real)
		for _, x := range k.view.Users {
			u := &kubeUser{File: k.path, User: x.Name, Contexts: []string{}, f: k, clusters: clustersOf(files, x.Name)}
			for _, c := range u.clusters {
				u.Contexts = append(u.Contexts, c.Context)
			}
			out = append(out, u)
			u.classify(x.User, tracked)
		}
	}
	return out
}

func (u *kubeUser) classify(m map[string]any, tracked bool) {
	has := func(k string) bool { return m[k] != nil && m[k] != "" }
	if tailscaleAuth(u.User, m) {
		u.Status, u.Reason, u.placeholder = "no_key", "nothing to protect: Tailscale signs you in", true
		return
	}
	for _, k := range []string{"token", "password", "client-key-data"} {
		if s, _ := m[k].(string); s != "" {
			u.plain = append(u.plain, s)
		}
	}
	secret := has("token") || has("password") || has("client-key-data")
	if n := kubeLoginName(m); n != "" {
		u.Status, u.Token = "protected", n
		if !secret {
			return
		}
		u.Token, u.ours = "", true // kubectl config set-credentials put a new one beside it
	}
	if !secret {
		u.Status = "no_key"
		switch {
		case has("exec"), has("auth-provider"):
			u.Reason = "signs in with a command"
		case has("client-key"):
			u.Status, u.Reason = "check", fmt.Sprintf("its private key is in the file %v; keep that private", m["client-key"])
		case has("tokenFile"):
			u.Status, u.Reason = "check", fmt.Sprintf("its token is in the file %v; keep that private", m["tokenFile"])
		}
		return
	}
	u.Status = "check"
	u.want = map[string]string{}
	for k, v := range m {
		if k == "exec" && u.ours {
			continue
		}
		s, ok := v.(string)
		if !kubeconf.Secrets[k] || !ok {
			u.Reason = "it also has the setting " + printable(k)
			if k == "password" || k == "username" {
				u.Reason = "kubectl can't get a user name and password from a command; ask for a token instead"
			}
			return
		}
		u.want[k] = s
	}
	u.login.User = u.User
	key, crt := u.want["client-key-data"], u.want["client-certificate-data"]
	switch {
	case u.want["token"] != "" && validateValue(u.want["token"]) != nil:
		u.Reason = "its token has several lines"
		return
	case (key == "") != (crt == ""):
		u.Reason = "it has only half of a certificate login"
		return
	}
	u.secret.Token = u.want["token"]
	if key != "" {
		// The keychain takes one short line, so keep the key without its
		// wrapping, if that can be put back exactly.
		raw, err := base64.StdEncoding.DecodeString(key)
		block, rest := pem.Decode(raw)
		if err != nil || block == nil || len(rest) > 0 || !bytes.Equal(pem.EncodeToMemory(block), raw) || len(block.Headers) > 0 {
			u.Reason = "its private key is in an unusual form"
			return
		}
		u.secret.Key, u.login.Key, u.login.Cert = base64.StdEncoding.EncodeToString(block.Bytes), block.Type, crt
		if b, _ := pem.Decode(decode64(crt)); b != nil {
			if c, err := x509.ParseCertificate(b.Bytes); err == nil {
				u.expires = &c.NotAfter
			}
		}
	}
	switch {
	case len(u.clusters) == 0:
		u.Reason = "no context uses it; delete it if it is old"
	case tracked:
		u.Reason = "the file is in git, where the old login would stay. Take the file out of git and get a new login"
	default:
		u.Status = "exposed"
	}
}

// tailscaleAuth is the user `tailscale configure kubeconfig` writes. Its
// token is a stand-in that only keeps kubectl from asking for a password:
// Tailscale's API server proxy knows who you are from your Tailscale
// identity. Moving it would protect nothing and put ocluso between kubectl
// and the cluster.
func tailscaleAuth(name string, m map[string]any) bool {
	return name == "tailscale-auth" && len(m) == 1 && m["token"] == "unused"
}

func decode64(s string) []byte { b, _ := base64.StdEncoding.DecodeString(s); return b }

// kubeLoginName returns the token a user's command asks us for, or "".
func kubeLoginName(m map[string]any) string {
	x, _ := m["exec"].(map[string]any)
	args, _ := x["args"].([]any)
	if len(args) == 2 && args[0] == "kube-login" {
		n, _ := args[1].(string)
		return n
	}
	return ""
}

func (a *App) cmdKube(in []string) error {
	sub := ""
	if len(in) > 0 && !strings.HasPrefix(in[0], "-") {
		sub, in = in[0], in[1:]
	}
	p, err := parse(in, []spec{{"context", "", kString}, {"dry-run", "n", kBool}, {"yes", "y", kBool}, {"json", "", kBool}, {"no-agents", "", kBool}, {"no-check", "", kBool}}, false)
	if err != nil {
		return err
	}
	if sub != "" {
		if err := a.refuseOrLoosen(sub == "unprotect" || sub == "allow" || sub == "restore", "changing Kubernetes logins"); err != nil {
			return err
		}
	}
	switch sub {
	case "":
		return a.kubeStatus(p)
	case "move":
		return a.kubeMove(p)
	case "restore":
		return a.kubeRestore(p)
	case "approve":
		return a.kubeApprove(p)
	case "protect", "unprotect":
		return a.kubeProtect(p, sub == "protect")
	case "allow":
		return a.kubeAllow(p)
	}
	return usagef("usage: ocluso kube [move [--context C] [--no-agents] [--no-check] [--dry-run] [--yes] | restore NAME | approve | protect CONTEXT | unprotect CONTEXT | allow PROGRAM] [--json]")
}

func (a *App) kubeStatus(p *args) error {
	f, err := a.load()
	if err != nil {
		return err
	}
	files := kubeFiles()
	users := a.kubeUsers(files)
	others := a.kubeOthers(files, true)
	names := []string{}
	for _, c := range f.Settings.KubeProtected {
		names = append(names, c.Context)
	}
	if p.has("json") {
		contexts, current := []string{}, ""
		for _, k := range files {
			if k.view == nil {
				continue
			}
			current = firstNonEmpty(current, k.view.Current)
			for _, c := range k.view.Contexts {
				if !contains(contexts, c.Name) {
					contexts = append(contexts, c.Name)
				}
			}
		}
		return json.NewEncoder(a.Stdout).Encode(map[string]any{"users": append([]*kubeUser{}, users...), "protected_contexts": names, "contexts": contexts, "current": current, "other_files": append([]*kubeOther{}, others...)})
	}
	if len(files) == 0 && len(others) == 0 {
		a.printf("No kubeconfig file found.\n")
		return nil
	}
	exposed := 0
	for _, k := range files {
		a.printf("%s\n", printable(tilde(k.path)))
		if k.err != nil {
			a.printf("  not read: %v\n", k.err)
		}
		for _, u := range users {
			if u.f != k {
				continue
			}
			what := map[string]string{"protected": "kept by ocluso as " + printable(u.Token), "exposed": "LOGIN IN PLAIN TEXT", "no_key": "no key in the file", "check": "left alone"}[u.Status]
			if u.placeholder {
				what = u.Reason
			} else if u.Reason != "" {
				what += ": " + u.Reason
			}
			a.printf("  %-28s %s\n", printable(u.User), what)
			if u.Status == "exposed" {
				exposed++
			}
		}
	}
	a.kubeOthersNote(others)
	if len(names) > 0 {
		a.printf("\nOff-limits to AI agents through ocluso: %s\n", printable(strings.Join(names, ", ")))
	}
	if f.Settings.KubeLost {
		a.printf("\nThe list of contexts that are off-limits to AI agents is missing, so agents can't use any cluster through ocluso.\nProtect them again: ocluso kube protect CONTEXT   None to protect: ocluso kube unprotect CONTEXT\n")
	}
	if exposed > 0 {
		a.printf("\n%s can be read by any program. Move them: ocluso kube move\n", plural(exposed, "login"))
	}
	return nil
}

func (a *App) kubeMove(p *args) error {
	if len(p.pos) > 0 {
		return usagef("usage: ocluso kube move [--context C] [--no-agents] [--no-check] [--dry-run] [--yes]")
	}
	var todo []*kubeUser
	known := false
	files := kubeFiles()
	if len(files) == 0 {
		where := filepath.Join(config.Home(), ".kube", "config")
		if k := os.Getenv("KUBECONFIG"); k != "" {
			where = k + " (from $KUBECONFIG)"
		}
		return fmt.Errorf("there is no kubeconfig file at %s", printable(tilde(where)))
	}
	for _, k := range files {
		if k.err != nil {
			a.printf("%s was left alone: %v\n", printable(tilde(k.path)), k.err)
		}
	}
	var last *kubeFile
	changed := false
	if !p.has("context") {
		var err error
		changed, err = a.offerForget(files, a.kubeUsers(files), a.stdinTTY() && !p.has("dry-run") && !p.has("yes"))
		if err != nil {
			return err
		}
		if changed {
			files = kubeFiles()
		}
	}
	var local []*kubeUser
	for _, u := range a.kubeUsers(files) {
		if p.has("context") && !contains(u.Contexts, p.str("context")) {
			continue
		}
		known = true
		if u.f != last && (u.Status == "exposed" || u.Status == "check") {
			last = u.f
			a.printf("%s\n", printable(tilde(u.f.path)))
		}
		if u.Status == "exposed" {
			// Try the edit now: the plan must not promise what can't be done.
			if _, err := kubeconf.SetExec(u.f.text, u.User, u.want, kubeconf.Exec{Replace: u.ours}); err != nil {
				u.Status, u.Reason = "check", err.Error()
			}
		}
		switch {
		case u.Status == "exposed" && localLogin(u):
			todo, local = append(todo, u), append(local, u)
		case u.Status == "exposed":
			todo = append(todo, u)
			a.printf("  %-28s for %s\n", printable(u.User), printable(strings.Join(u.Contexts, ", ")))
		case u.Status == "check":
			a.printf("  %-28s left alone: %s\n", printable(u.User), u.Reason)
		}
	}
	if len(local) > 0 { // test clusters: one line, however many
		var names []string
		for _, u := range local {
			names = append(names, u.Contexts...)
		}
		a.printf("  %-28s %s, for %s\n", "test clusters", plural(len(local), "login"), shortenText(printable(strings.Join(names, ", ")), 70))
	}
	if p.has("context") && !known {
		return fmt.Errorf("no context %s in your kubeconfig; see: kubectl config get-contexts", printable(p.str("context")))
	}
	var others []*kubeOther
	if !p.has("context") {
		others = a.kubeOthers(files, true)
	}
	if len(todo) == 0 {
		a.printf("Nothing to move.\n")
		a.kubeOthersNote(others)
		return nil
	}
	a.kubeOthersNote(others)
	a.printf("\nOcluso will store %s and leave a command in kubeconfig that kubectl runs to sign in.\n", plural(len(todo), "login"))
	if !p.has("no-check") {
		a.printf("Then your kubectl connects to one of these clusters once, to see that it works (--no-check: don't).\n")
	}
	if p.has("dry-run") {
		a.printf("Dry run: nothing was changed.\n")
		return nil
	}
	if !p.has("yes") {
		if !a.stdinTTY() {
			return errors.New("nothing changed: re-run with --yes")
		}
		if !a.confirm("Go ahead?") {
			if changed {
				return errors.New("aborted; no login was moved")
			}
			return errors.New("aborted; nothing changed")
		}
	}
	var failed []string
	before := map[*kubeFile]string{}
	for _, u := range todo {
		before[u.f] = u.f.text
	}
	var moved *kubeUser
	var names []string
	for _, u := range todo {
		name, err := a.moveKube(u, p.has("no-agents"))
		if err != nil {
			failed = append(failed, printable(u.User))
			a.eprintf("  %-28s not moved: %v\n", printable(u.User), err)
			continue
		}
		a.printf("  %-28s stored as %s\n", printable(u.User), name)
		if u.login.SA != "" {
			a.printf("  %-28s a service account's token that doesn't end. kubectl could get one for the hour instead: ocluso edit %s --short-lived\n", "", name)
		}
		names = append(names, name)
		if moved == nil {
			moved = u
		}
	}
	if moved != nil {
		// Files that were just right may still not work with this kubectl.
		works, why := "kubectl gets the login from ocluso now. That was not tried.", ""
		if !p.has("no-check") {
			works, why = tryKube(moved)
		}
		if why != "" {
			for k, text := range before {
				if k.text != text {
					if err := rcscan.ReplaceFile(k.real, k.text, text); err != nil {
						return fmt.Errorf("kubectl can't sign in through ocluso here (%s), and %s could not be put back: %w. Use: ocluso kube restore NAME", why, printable(tilde(k.path)), err)
					}
				}
			}
			return fmt.Errorf("kubectl can't sign in through ocluso here, so your kubeconfig is as it was: %s", why)
		}
		a.countRemoved(names)
		a.printf("\n%s To put a login back: ocluso kube restore NAME\nThe old logins were in plain text. If anyone could have read them, get new ones and run this again.\n", works)
	}
	if len(failed) > 0 {
		return fmt.Errorf("not moved: %s", strings.Join(failed, ", "))
	}
	return nil
}

// tryKube has kubectl sign in once with a login that was just moved. why is
// set only if that failed on our side; a cluster that is out of reach says
// nothing about it.
func tryKube(u *kubeUser) (works, why string) {
	_, err := kubectl(nil, "--context", u.Contexts[0], "--request-timeout=5s", "get", "--raw", "/version")
	switch {
	case err == nil:
		return "kubectl signed in to " + printable(u.Contexts[0]) + " with it.", ""
	case strings.Contains(err.Error(), "getting credentials") || strings.Contains(err.Error(), "executable "):
		return "", printable(strings.TrimSpace(strings.ReplaceAll(err.Error(), "\n", " ")))
	}
	return "kubectl gets the login from ocluso now (the cluster " + printable(u.Contexts[0]) + " did not answer properly, so that is all that could be tried).", ""
}

// moveKube stores one login, checks the store, and only then changes the file.
func (a *App) moveKube(u *kubeUser, noAgents bool) (string, error) {
	if u.login.Cert == "" {
		u.login.SA = kubeSA(u.secret.Token)
	}
	name, err := a.storeKube(u, noAgents)
	if err != nil {
		return "", err
	}
	a.kr = nil // reopen: it may have been built before this token
	f, err := a.load()
	if err != nil {
		return "", err
	}
	t := f.Get(name)
	if t == nil || t.Kube == nil {
		return "", fmt.Errorf("%s was changed by another command just now, so kubeconfig was not changed", name)
	}
	if got, err := a.fetchKube(t); err != nil || got != u.secret || t.Kube.Cert != u.login.Cert {
		return "", errors.New("the stored login could not be read back, so kubeconfig was not changed")
	}
	bin, err := selfPath()
	if err != nil {
		return "", err
	}
	e := kubeconf.Exec{Command: bin, Args: []string{"kube-login", name}, Replace: u.ours}
	if h := os.Getenv("OCLUSO_HOME"); h != "" {
		e.Env = [][2]string{{"OCLUSO_HOME", h}}
	}
	err = editKube(u.f, u.User, func(text string) (string, error) { return kubeconf.SetExec(text, u.User, u.want, e) }, func(m map[string]any) bool {
		x, _ := m["exec"].(map[string]any)
		return len(m) == 1 && kubeLoginName(m) == name && x["command"] == bin && x["provideClusterInfo"] == true && x["interactiveMode"] == "Never"
	})
	if err != nil {
		return "", fmt.Errorf("%w. It is stored as %s, and kubeconfig still has it too", err, name)
	}
	a.audit(audit.Entry{Event: "edit", Via: "cli", Tokens: []string{name}, Result: "login moved out of kubeconfig"})
	return name, nil
}

// refersTo reports whether the kubeconfig at path asks for the token. It looks
// at the text, so that it also works without kubectl, and says yes if it can't
// tell. But a file that is gone asks for nothing.
func refersTo(path, name string) bool {
	b, err := os.ReadFile(path)
	if err != nil {
		return !errors.Is(err, os.ErrNotExist)
	}
	return regexp.MustCompile(`kube-login(?s:.{0,200}?[^A-Za-z0-9_.-])` + regexp.QuoteMeta(name) + `(?:[^A-Za-z0-9_.-]|$)`).Match(b)
}

// replaces reports whether u is a new login in place of t: the same user of
// the same cluster in the same file, which no longer asks for t. Two clusters
// often both have a user called "default".
func (u *kubeUser) replaces(t *store.Token) bool {
	if t.Kube.User != u.User || !contains(t.Kube.Files, u.f.real) || (t.Kube.Cert == "") != (u.login.Cert == "") || (t.Kube.Box != "") != u.secret.boxed() {
		return false
	}
	same := false
	for _, a := range t.Kube.Clusters {
		for _, b := range u.clusters {
			same = same || sameServer(a.Server, b.Server)
		}
	}
	for _, p := range t.Kube.Files {
		if p == u.f.real {
			continue
		}
		// Not there now: it may be on a disk that is not plugged in.
		if _, err := os.Stat(p); err != nil || refersTo(p, t.Name) {
			return false
		}
	}
	if u.f.view == nil {
		return false
	}
	for _, x := range u.f.view.Users {
		if x.Name != u.User && kubeLoginName(x.User) == t.Name {
			return false
		}
	}
	return same
}

// storeKube stores u's login under a name of its own. The same login is
// stored once, and a new login for the same entry replaces the old one.
func (a *App) storeKube(u *kubeUser, noAgents bool) (string, error) {
	f, err := a.load()
	if err != nil {
		return "", err
	}
	var old *store.Token
	for _, t := range f.Tokens {
		if t.Kube == nil {
			continue
		}
		if s, err := a.fetchKube(t); err == nil && s == u.secret && t.Kube.Cert == u.login.Cert {
			u.login.Box = t.Kube.Box
			return t.Name, a.updateKube(t.Name, u, noAgents, true, nil)
		}
		if u.replaces(t) {
			old = t
		}
	}
	if old != nil && u.secret.boxed() {
		return old.Name, a.replaceKubeBox(old.Name, u, noAgents)
	}
	if old != nil {
		if _, err := a.rotateValue(old.Name, u.secret.plain(), nil, "cli"); err != nil {
			return "", err
		}
		return old.Name, a.updateKube(old.Name, u, noAgents, false, nil)
	}
	base := "kube-" + strings.Trim(strings.ToLower(notNameRe.ReplaceAllString(u.User, "-")), "-")
	if len(base) > 60 {
		base = base[:60]
	}
	for i := 1; i < 100; i++ {
		name := base
		if i > 1 {
			name = fmt.Sprintf("%s-%d", base, i)
		}
		l := u.login
		l.Clusters, l.Files = u.clusters, []string{u.f.real}
		t := &store.Token{Name: name, Env: []string{store.DefaultEnvName(name)}, CreatedAt: a.Now().UTC(), Kube: &l, AgentDenied: noAgents}
		if u.expires != nil {
			t.ExpiresAt, t.ExpirySource = u.expires, "provider"
		}
		if f.Get(name) != nil || f.Conflict(t) != nil {
			continue
		}
		value := u.secret.plain()
		if u.secret.boxed() {
			value = keyfile.NewKey()
			if l.Box, err = writeKubeBox(name, value, u.secret); err != nil {
				return "", err
			}
		}
		if _, _, err = a.storeNewToken(t, value, "", u.login.Cert == "" && l.Box == "", "cli"); err != nil && l.Box != "" {
			os.Remove(boxPath(l.Box))
		}
		return name, err
	}
	return "", errors.New("no free name")
}

func (a *App) updateKube(name string, u *kubeUser, noAgents, keep bool, first func(*store.Token)) error {
	return a.update(func(f *store.File) error {
		t := f.Get(name)
		if t == nil || t.Kube == nil {
			return fmt.Errorf("%s was changed by another command just now; try again", name)
		}
		if first != nil {
			first(t)
		}
		old := t.Kube.Clusters
		l := u.login
		l.Clusters, l.Files = u.clusters, append([]string{}, t.Kube.Files...)
		if !contains(l.Files, u.f.real) {
			l.Files = append(l.Files, u.f.real)
		}
		if keep {
			for _, c := range old {
				if !hasCluster(l.Clusters, c) {
					l.Clusters = append(l.Clusters, c)
				}
			}
		}
		t.Kube = &l
		if u.expires != nil {
			t.ExpiresAt, t.ExpirySource = u.expires, "provider"
		}
		if noAgents {
			t.AgentDenied, t.AgentsAllowed = true, nil
		}
		return nil
	})
}

func hasCluster(l []store.KubeCluster, c store.KubeCluster) bool {
	for _, x := range l {
		if x == c {
			return true
		}
	}
	return false
}

// editKube changes one user in a file. Nothing is saved unless kubectl then
// sees the change that was meant, and no other.
// lockKube takes the lock kubectl takes while it writes the file. Hold
// writing while the file is replaced; unlock when done.
func lockKube(k *kubeFile) (writing *sync.Mutex, unlock func(), err error) {
	lock, err := os.OpenFile(k.real+".lock", os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, nil, fmt.Errorf("the file is locked; if nothing is changing it, delete %s.lock", tilde(k.real))
	}
	lock.Close()
	// Ctrl-C must not leave the lock behind, or kubectl can't write any more.
	writing = &sync.Mutex{}
	sigs, done := make(chan os.Signal, 1), make(chan struct{})
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		select {
		case <-sigs:
			writing.Lock()
			os.Remove(k.real + ".lock")
			os.Exit(130)
		case <-done:
		}
	}()
	return writing, func() {
		signal.Stop(sigs)
		close(done)
		os.Remove(k.real + ".lock")
	}, nil
}

func editKube(k *kubeFile, user string, change func(string) (string, error), right func(map[string]any) bool) error {
	writing, unlock, err := lockKube(k)
	if err != nil {
		return err
	}
	defer unlock()
	text, err := change(k.text)
	if err != nil {
		return err
	}
	view, all, err := readKube(text)
	if err != nil {
		return fmt.Errorf("the change was not saved: %w", err)
	}
	blank := func(all map[string]any) map[string]any {
		users, _ := all["users"].([]any)
		for _, x := range users {
			if m, _ := x.(map[string]any); m["name"] == user {
				m["user"] = nil
			}
		}
		return all
	}
	ok := false
	for _, x := range view.Users {
		if x.Name == user {
			ok = right(x.User)
		}
	}
	_, before, err := readKube(k.text)
	if err != nil {
		return err
	}
	if !ok || !reflect.DeepEqual(blank(all), blank(before)) {
		return errors.New("the change was not saved, because kubectl would read the file differently")
	}
	writing.Lock()
	err = rcscan.ReplaceFile(k.real, k.text, text)
	writing.Unlock()
	if err != nil {
		return err
	}
	k.text = text // for the next user in this file
	return nil
}

// kubeFilesUsing returns the kubeconfig files that ask for t: those it was
// taken out of, wherever KUBECONFIG points now, and the current ones.
func kubeFilesUsing(t *store.Token) []string {
	paths := append([]string{}, t.Kube.Files...)
	for _, p := range append(filepath.SplitList(os.Getenv("KUBECONFIG")), filepath.Join(config.Home(), ".kube", "config")) {
		if r, err := filepath.EvalSymlinks(p); p != "" && err == nil && !contains(paths, r) {
			paths = append(paths, r)
		}
	}
	var out []string
	for _, p := range paths {
		if refersTo(p, t.Name) {
			out = append(out, p)
		}
	}
	return out
}

// notKube refuses a login that only kube-login may hand out, to a client that
// is about to use it for its own cluster.
func notKube(t *store.Token) error {
	if t.Kube == nil {
		return nil
	}
	return fmt.Errorf("%s is a Kubernetes login, which ocluso only gives to kubectl and similar clients. Run the kubectl command itself", t.Name)
}

// kubeRestore writes a login back into kubeconfig, for life without ocluso.
func (a *App) kubeRestore(p *args) error {
	if len(p.pos) != 1 {
		return usagef("usage: ocluso kube restore NAME")
	}
	if !a.stdinTTY() {
		return errors.New("restore writes the login in plain text, so it only runs in a terminal")
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	t := f.Get(p.pos[0])
	if t == nil || t.Kube == nil {
		return fmt.Errorf("%s is not a Kubernetes login; see: ocluso kube", printable(p.pos[0]))
	}
	var where []*kubeUser
	for _, u := range a.kubeUsers(kubeFiles(t.Kube.Files...)) {
		if u.Token == t.Name {
			where = append(where, u)
			a.printf("  %s in %s\n", printable(u.User), printable(tilde(u.File)))
		}
	}
	if len(where) == 0 {
		return fmt.Errorf("no kubeconfig file uses %s", t.Name)
	}
	if !a.confirm("Write this login back in plain text?") {
		return errors.New("aborted; nothing changed")
	}
	if err := a.kubeBack(t, where); err != nil {
		return err
	}
	a.printf("Written back. Ocluso still stores it too; delete that with: ocluso rm %s\n", t.Name)
	return nil
}

// kubeBack writes t's login into the kubeconfig entries where, in plain text.
func (a *App) kubeBack(t *store.Token, where []*kubeUser) error {
	s, err := a.fetchKube(t)
	if err != nil {
		return fmt.Errorf("cannot read %s: %w", t.Name, err)
	}
	var fields [][2]string
	if s.Key != "" {
		fields = [][2]string{{"client-certificate-data", t.Kube.Cert}, {"client-key-data", base64.StdEncoding.EncodeToString(s.keyPEM(t.Kube))}}
	}
	if s.Token != "" {
		fields = append(fields, [2]string{"token", s.Token})
	}
	for _, u := range where {
		err := editKube(u.f, u.User, func(text string) (string, error) { return kubeconf.SetSecrets(text, u.User, fields) }, func(m map[string]any) bool {
			ok := len(m) == len(fields)
			for _, kv := range fields {
				ok = ok && m[kv[0]] == kv[1]
			}
			return ok
		})
		if err != nil {
			return fmt.Errorf("%s: %w", printable(u.User), err)
		}
		for _, o := range where { // others may be in the same file
			if o.f.real == u.f.real {
				o.f.text = u.f.text
			}
		}
	}
	a.audit(audit.Entry{Event: "edit", Via: "cli", Tokens: []string{t.Name}, Result: "login written back to kubeconfig"})
	return nil
}

// kubeApprove accepts clusters that moved: a new address or certificate.
func (a *App) kubeApprove(p *args) error {
	f, err := a.load()
	if err != nil {
		return err
	}
	files := kubeFiles()
	now := map[string][]store.KubeCluster{}
	for _, u := range a.kubeUsers(files) {
		if t := f.Get(u.Token); u.Status == "protected" && t != nil && t.Kube != nil {
			for _, c := range u.clusters {
				if !hasCluster(t.Kube.Clusters, c) && !hasCluster(now[t.Name], c) {
					now[t.Name] = append(now[t.Name], c)
					ca := "its certificate as it is now"
					if c.CA == "" {
						ca = "the certificates this machine trusts"
					}
					if c.Insecure {
						ca = "ANY certificate (insecure-skip-tls-verify)"
					}
					if c.Proxy != "" {
						ca += ", through the proxy " + printable(c.Proxy)
					}
					a.printf("  %s  may be sent to  %s  with %s\n", t.Name, printable(c.Server), ca)
				}
			}
		}
	}
	if len(now) == 0 {
		a.printf("Nothing new: every kubeconfig entry points where it did before.\n")
		return nil
	}
	if !p.has("yes") && !a.confirm("Are these your clusters?") {
		return errors.New("aborted; nothing changed")
	}
	return a.update(func(f *store.File) error {
		for n, cs := range now {
			if t := f.Get(n); t != nil && t.Kube != nil {
				l := *t.Kube
				l.Clusters = append(append([]store.KubeCluster{}, l.Clusters...), cs...)
				t.Kube = &l
			}
		}
		return nil
	})
}

// kubeAllow lets one more program sign in with kube-login.
func (a *App) kubeAllow(p *args) error {
	if len(p.pos) != 1 || !filepath.IsAbs(p.pos[0]) {
		return usagef("usage: ocluso kube allow /full/path/of/PROGRAM (kubectl, helm, k9s and other well-known ones are allowed already)")
	}
	real, err := filepath.EvalSymlinks(p.pos[0])
	if err != nil {
		return err
	}
	if fi, err := os.Stat(real); err != nil || !fi.Mode().IsRegular() || fi.Mode()&0o111 == 0 {
		return fmt.Errorf("%s is not a program", printable(real))
	}
	if interpreter(real) {
		return fmt.Errorf("%s runs whatever it is told to, so allowing it would give your logins to every script", printable(real))
	}
	if why := badPlace(real); why != "" {
		return fmt.Errorf("%s is %s, where anything could replace it", printable(real), why)
	}
	if strings.Contains(real, "/Cellar/") || strings.Contains(real, "/Caskroom/") {
		real = p.pos[0] // Homebrew's versioned path is gone after an upgrade
	}
	if err := a.update(func(f *store.File) error {
		if !contains(f.Settings.KubeClients, real) {
			f.Settings.KubeClients = append(f.Settings.KubeClients, real)
		}
		return nil
	}); err != nil {
		return err
	}
	a.audit(audit.Entry{Event: "edit", Via: "cli", Result: "Kubernetes logins allowed for " + real})
	a.printf("%s may now sign in to your clusters.\n", printable(real))
	return nil
}

// kubeProtect keeps AI agents away from a cluster, as far as ocluso is asked.
func (a *App) kubeProtect(p *args, on bool) error {
	if len(p.pos) != 1 {
		return usagef("usage: ocluso kube protect CONTEXT | unprotect CONTEXT")
	}
	ctx := p.pos[0]
	var c store.KubeCluster
	if on {
		files := kubeFiles()
		found := false
		for _, k := range files {
			if k.view == nil {
				continue
			}
			for _, x := range k.view.Contexts {
				for _, y := range clustersOf(files, x.Context.User) {
					if y.Context == ctx && !found {
						c, found = y, true
					}
				}
			}
		}
		if !found {
			return fmt.Errorf("no context %s in your kubeconfig; see: kubectl config get-contexts", printable(ctx))
		}
	}
	var shims []string
	for _, tool := range []string{"kubectl", "helm"} {
		if _, err := runner.LookPath(tool, config.ShimDir()); err == nil {
			shims = append(shims, tool)
		}
	}
	was := false
	err := a.update(func(f *store.File) error {
		var keep []store.KubeCluster
		for _, x := range f.Settings.KubeProtected {
			if x.Context != ctx {
				keep = append(keep, x)
			} else {
				was = true
			}
		}
		if on {
			keep = append(keep, c)
		}
		was = was || f.Settings.KubeLost
		f.Settings.KubeProtected, f.Settings.KubeShims, f.Settings.KubeLost = keep, nil, false
		if len(keep) > 0 {
			f.Settings.KubeShims = shims
		}
		a.syncShims(f)
		return nil
	})
	if err != nil {
		return err
	}
	if !on && !was {
		return fmt.Errorf("%s was not protected", printable(ctx))
	}
	if !on {
		a.audit(audit.Entry{Event: "edit", Via: "cli", Result: "agents may use the Kubernetes context " + ctx})
		a.printf("AI agents may use %s again.\n", printable(ctx))
		return nil
	}
	a.audit(audit.Entry{Event: "edit", Via: "cli", Result: "Kubernetes context " + ctx + " is off-limits to agents"})
	a.printf("AI agents can't use %s (%s) through ocluso: not with kubectl or helm as they usually start them, and not with a login ocluso keeps.\n"+
		"An agent that calls kubectl by its full path with a login ocluso does not keep is not stopped. For that, give agents their own limited login.\n", printable(ctx), printable(c.Server))
	return nil
}

// removeKube stops `ocluso rm` from deleting the only copy of a login in use.
func removeKube(t *store.Token) error {
	if t.Kube == nil {
		return nil
	}
	if in := kubeFilesUsing(t); len(in) > 0 {
		return fmt.Errorf("%s still signs in with %s, and this is the only copy. First put it back with `KUBECONFIG=%s ocluso kube restore %s`, or delete that user: kubectl config delete-user NAME",
			printable(tilde(in[0])), t.Name, shellQuote(in[0]), t.Name)
	}
	return nil
}
