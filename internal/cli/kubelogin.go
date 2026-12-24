package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/DeeAjayi/ocluso/internal/alerts"
	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/policy"
	"github.com/DeeAjayi/ocluso/internal/store"
	"golang.org/x/term"
)

// kube-login is the one command that hands out a value, because kubectl has
// no other way to ask. What keeps that from being a `get` command:
//
//   - it only knows logins that `kube move` took out of a kubeconfig, where
//     any program could read them with `cat`. Other tokens are out of reach.
//   - the program asking must be a known Kubernetes client, not a script, a
//     shell or something in a temporary folder or the current repository.
//   - that client must be about to talk to a cluster the login belongs to.
//     `kubectl --server=https://elsewhere` and a kubeconfig from a stranger
//     get nothing.
//   - agents the key is off-limits to get nothing, and every use is logged.
//
// This is a seatbelt, not a lock. A program running as the user can write a
// kubeconfig whose command is a shell that becomes ocluso with its output sent
// elsewhere, or a program called kubectl. That is more work than `cat
// ~/.kube/config` was, and than asking the keychain directly, which stays
// possible too; see THREAT_MODEL.md.

// kubeClients are programs that sign in to clusters by themselves.
var kubeClients = map[string]bool{"kubectl": true, "helm": true, "k9s": true, "stern": true, "flux": true, "argocd": true, "istioctl": true, "cilium": true, "linkerd": true,
	"velero": true, "kubeseal": true, "oc": true, "popeye": true, "skaffold": true, "tilt": true, "argo": true, "tkn": true, "kn": true, "cmctl": true, "crossplane": true,
	"telepresence": true, "devspace": true, "eksctl": true, "kubescape": true, "trivy": true, "pluto": true, "kubent": true}

// versionRe matches what version managers add: kubectl1.35.3, kubectl-v1.35.
var versionRe = regexp.MustCompile(`[-_]?v?[0-9]+(?:\.[0-9]+)+$`)

// kubeClient reports whether a program with this file name is one of them, or
// a kubectl plugin.
func kubeClient(real string) bool {
	base := filepath.Base(real)
	return kubeClients[versionRe.ReplaceAllString(base, "")] || strings.HasPrefix(base, "kubectl-") && !interpreter(real)
}

var interpreterRe = regexp.MustCompile(`(?i)^(?:(?:ba|z|da|k|mk|a|tc|c|fi|pw|po|el|nu)?sh|python|perl|ruby|node|nodejs|bun|deno|php|lua|luajit|tclsh|wish|expect|[gmn]?awk|g?sed|osascript|swift|java|env|busybox|toybox|sudo|doas|su|xargs|find|g?make|git|ssh|socat|nc|ncat|curl|wget|vim?|nvim|emacs|less|more|man|screen|tmux|script|nohup|time|timeout|login|open|launchctl|ocluso)(?:-?[0-9.]*)$`)

// interpreter reports whether a program runs whatever it is told to.
func interpreter(real string) bool { return interpreterRe.MatchString(filepath.Base(real)) }

// testClientDir is set only in test builds, which run in a temporary folder.
var testClientDir = func() string { return "" }

const inRepository = "in the current repository"

// badPlace says why a program there proves nothing, or "".
func badPlace(exe string) string {
	if d := testClientDir(); d != "" && under(exe, d) {
		return ""
	}
	return firstNonEmpty(temporary(exe), inRepo(exe))
}

func under(exe, dir string) bool {
	dir = physical(dir)
	return dir != "/" && strings.HasPrefix(exe, strings.TrimRight(dir, "/")+"/")
}

func temporary(exe string) string {
	for _, d := range []string{os.TempDir(), "/tmp", "/var/tmp", "/private/tmp", "/private/var/tmp", "/private/var/folders", "/dev/shm", "/run/user"} {
		if under(exe, d) {
			return "in a temporary folder"
		}
	}
	return ""
}

func inRepo(exe string) string {
	// A Homebrew folder is a git repository too, but not the current one.
	root := envRoot(".")
	if _, err := os.Lstat(filepath.Join(root, ".git")); err == nil && under(exe, root) && !strings.Contains(exe, "/Cellar/") {
		return inRepository
	}
	return ""
}

// kubeParent checks that a Kubernetes client started us, and returns its path.
func kubeParent(extra []string) (string, error) {
	exe := parentExe(os.Getppid())
	if !filepath.IsAbs(exe) {
		return "", errors.New("the program asking could not be recognised")
	}
	real, err := filepath.EvalSymlinks(exe)
	if err != nil {
		return "", errors.New("the program asking could not be recognised")
	}
	if interpreter(real) {
		return "", fmt.Errorf("%s runs whatever it is told to, so it is not a Kubernetes client", printable(real))
	}
	for _, x := range extra {
		if r, err := filepath.EvalSymlinks(x); err == nil && r == real && badPlace(real) == "" {
			return real, nil
		}
	}
	if !kubeClient(real) {
		return "", fmt.Errorf("%s is not a Kubernetes client ocluso knows. If it is one you use: ocluso kube allow %s", printable(real), printable(real))
	}
	if why := badPlace(real); why != "" {
		return "", fmt.Errorf("%s is %s, so ocluso does not trust it", printable(real), why)
	}
	return real, nil
}

// execInfo is what a client tells the command about the cluster.
// https://kubernetes.io/docs/reference/access-authn-authz/authentication/#client-go-credential-plugins
type execInfo struct {
	APIVersion string `json:"apiVersion"`
	Spec       struct {
		Cluster *struct {
			Server     string `json:"server"`
			ServerName string `json:"tls-server-name"`
			Insecure   bool   `json:"insecure-skip-tls-verify"`
			CAData     []byte `json:"certificate-authority-data"`
			Proxy      string `json:"proxy-url"`
		} `json:"cluster"`
	} `json:"spec"`
}

func (a *App) cmdKubeLogin(in []string) error {
	if len(in) != 1 {
		return usagef("ocluso kube-login is for kubectl; see: ocluso kube")
	}
	// Clients read the answer from a pipe.
	out, ok := a.Stdout.(*os.File)
	if ok {
		fi, err := out.Stat()
		ok = err == nil && fi.Mode()&os.ModeNamedPipe != 0
	}
	if !ok {
		return errors.New("ocluso kube-login is for kubectl, not for people; see: ocluso kube")
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	t := f.Get(in[0])
	if t == nil || t.Kube == nil {
		return fmt.Errorf("%s is not a Kubernetes login kept by ocluso; see: ocluso kube", printable(in[0]))
	}
	deny := func(why string) error {
		a.audit(audit.Entry{Event: "denied", Via: "kube", Tokens: []string{t.Name}, Result: why})
		return errors.New(t.Name + " not given: " + why)
	}
	if why := a.barred(t); why != "" {
		return deny(why + ". Ask the user to run this command")
	}
	if err := policyBroken(); err != nil {
		return deny(err.Error())
	}
	if pol, _ := policy.Current(); pol.NeedsStandIn(t.Name, "kubernetes") {
		return deny("it may only be used through a stand-in, which Kubernetes logins don't have" + pol.Ask())
	}
	client, err := kubeParent(f.Settings.KubeClients)
	if err != nil {
		return deny(err.Error())
	}
	var info execInfo
	if json.Unmarshal([]byte(os.Getenv("KUBERNETES_EXEC_INFO")), &info) != nil || info.Spec.Cluster == nil || info.APIVersion != "client.authentication.k8s.io/v1" {
		return deny("the client did not say which cluster it is for (the kubeconfig entry needs provideClusterInfo: true)")
	}
	c := info.Spec.Cluster
	now := store.KubeCluster{Server: c.Server, ServerName: c.ServerName, Insecure: c.Insecure, CA: digestCA(c.CAData), Proxy: c.Proxy}
	to := savedFor(t.Kube.Clusters, now)
	if to == nil {
		return deny(fmt.Sprintf("it does not belong to %s, or that cluster's certificate changed. If this is your cluster: ocluso kube approve", printable(c.Server)))
	}
	if a.Agent && f.Settings.KubeLost {
		return deny(kubeLost)
	}
	if x := protectedServer(f, c.Server); a.Agent && x != "" {
		return deny("the context " + printable(x) + " is off-limits to AI agents. Ask the user to run this command")
	}
	a.askFor = filepath.Base(client) + " to " + c.Server // for a Touch ID prompt
	a.use.program, a.use.via, a.use.cluster = client, "kube", to
	kr, err := a.keyring()
	if err != nil {
		return err
	}
	v, err := kr.Fetch(t.Name)
	if err != nil {
		return firstErr(approvalErr(err), fmt.Errorf("cannot read %s: %w", t.Name, err))
	}
	s, err := openKube(t, v)
	if err != nil {
		return fmt.Errorf("cannot read %s: %w", t.Name, err)
	}
	status := map[string]string{}
	if s.Token != "" {
		status["token"] = s.Token
	}
	if t.ShortLived && s.Token != "" { // never the token that doesn't end
		tok, until, err := a.kubeShort(t, s.Token, c.Server, c.ServerName, c.CAData, c.Insecure, c.Proxy)
		if err != nil {
			return deny("no token for the hour: " + err.Error())
		}
		status["token"], status["expirationTimestamp"] = tok, until.UTC().Format(time.RFC3339)
	}
	if s.Key != "" {
		status["clientCertificateData"], status["clientKeyData"] = string(decode64(t.Kube.Cert)), string(s.keyPEM(t.Kube))
	}
	a.audit(audit.Entry{Event: "access", Via: "kube", Tokens: []string{t.Name}, Command: filepath.Base(client) + " -> " + c.Server})
	return json.NewEncoder(a.Stdout).Encode(map[string]any{"apiVersion": info.APIVersion, "kind": "ExecCredential", "status": status})
}

// savedFor returns c as an alert shows it, or nil if it is not one of clusters.
// Everything but the context's name has to be the same.
func savedFor(clusters []store.KubeCluster, c store.KubeCluster) *alerts.Cluster {
	var to *alerts.Cluster
	for _, k := range clusters {
		name := k.Context
		if k.Context = ""; k != c {
			continue
		}
		if to == nil {
			to = &alerts.Cluster{Contexts: []string{}, Server: c.Server, Unchecked: c.Insecure || !strings.HasPrefix(strings.ToLower(c.Server), "https://")}
		}
		if name != "" && !contains(to.Contexts, name) {
			to.Contexts = append(to.Contexts, name)
		}
	}
	return to
}

// sameServer compares cluster addresses the way a connection would. The path
// counts: Rancher has all its clusters behind one address.
func sameServer(a, b string) bool {
	ha, pa := splitServer(a)
	hb, pb := splitServer(b)
	return ha == hb && pa == pb
}

func splitServer(s string) (host, dir string) {
	norm := func(s string) string {
		if !strings.Contains(s, "://") {
			s = "https://" + s
		}
		u, err := url.Parse(s)
		if err != nil {
			return s
		}
		port := u.Port()
		if port == "" {
			port = map[string]string{"http": "80"}[u.Scheme]
		}
		return strings.TrimSuffix(strings.ToLower(u.Hostname()), ".") + ":" + firstNonEmpty(port, "443")
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	if u, err := url.Parse(s); err == nil {
		dir = strings.TrimSuffix(path.Clean("/"+u.Path), "/")
	}
	return norm(s), dir
}

// kubeLost: better no cluster for agents than the wrong one.
const kubeLost = "the list of contexts that are off-limits to AI agents is missing, so none can be used (the user can protect them again: ocluso kube protect CONTEXT)"

// protectedServer returns the protected context that server belongs to. An
// address below or above a protected one counts as well.
func protectedServer(f *store.File, server string) string {
	host, dir := splitServer(server)
	for _, c := range f.Settings.KubeProtected {
		if h, d := splitServer(c.Server); h == host && (strings.HasPrefix(dir+"/", d+"/") || strings.HasPrefix(d+"/", dir+"/")) {
			return c.Context
		}
	}
	return ""
}

// kubeFlags are the options that choose a cluster.
var kubeFlags = map[string]map[string]string{
	"kubectl": {"--context": "context", "--kubeconfig": "kubeconfig", "--cluster": "cluster", "--server": "server", "-s": "server"},
	"helm":    {"--kube-context": "context", "--kubeconfig": "kubeconfig", "--kube-apiserver": "server"},
}

// kubeOffline reports a command that never talks to a cluster. Anything with
// options before the subcommand is not looked into.
func kubeOffline(tool string, args []string) bool {
	if len(args) == 0 {
		return true
	}
	if args[0] == "--help" || args[0] == "-h" || args[0] == "help" || args[0] == "completion" || args[0] == "options" && tool == "kubectl" {
		return true
	}
	has := func(names ...string) bool {
		for _, x := range args {
			n, _, _ := strings.Cut(x, "=")
			if contains(names, n) {
				return true
			}
		}
		return false
	}
	sub := ""
	if len(args) > 1 {
		sub = args[1]
	}
	if tool == "helm" {
		switch args[0] {
		case "version", "lint", "create", "package", "dependency", "dep", "repo", "search", "show", "pull", "env", "verify":
			return true
		case "template":
			return !has("--validate", "--dry-run")
		}
		return false
	}
	switch args[0] {
	case "version":
		return contains(args, "--client") || contains(args, "--client=true")
	case "kustomize":
		return !has("--enable-helm", "--enable-alpha-plugins")
	case "config":
		return contains([]string{"get-contexts", "current-context", "use-context", "use", "get-clusters", "get-users", "set-context"}, sub) || sub == "view" && !has("--raw")
	}
	return len(args) > 1 && args[len(args)-1] == "--help" && !strings.HasPrefix(args[len(args)-2], "-") && !contains(args, "--") &&
		contains([]string{"get", "describe", "apply", "create", "delete", "logs", "explain", "rollout", "scale", "top", "label", "annotate", "patch", "wait", "auth"}, args[0])
}

// kubeGate stops an agent's kubectl or helm command that would reach a
// protected cluster. kubectl itself says which cluster that is.
func (a *App) kubeGate(f *store.File, argv []string) error {
	if !a.Agent || f == nil || len(f.Settings.KubeProtected) == 0 && !f.Settings.KubeLost || len(argv) == 0 || kubeFlags[filepath.Base(argv[0])] == nil {
		return nil
	}
	tool := filepath.Base(argv[0])
	if kubeOffline(tool, argv[1:]) {
		return nil
	}
	got := map[string]string{}
	if tool == "helm" {
		got["context"], got["server"] = os.Getenv("HELM_KUBECONTEXT"), os.Getenv("HELM_KUBEAPISERVER")
	}
	for i := 1; i < len(argv) && argv[i] != "--"; i++ {
		k, v, has := strings.Cut(argv[i], "=")
		if strings.HasPrefix(argv[i], "-s") && !strings.HasPrefix(argv[i], "--") && len(argv[i]) > 2 && tool == "kubectl" {
			k, v, has = "-s", strings.TrimPrefix(argv[i][2:], "="), true
		}
		what := kubeFlags[tool][k]
		if what == "" {
			continue
		}
		if !has && i+1 < len(argv) {
			i++
			v = argv[i]
		}
		got[what] = v
	}
	deny := func(why string) error {
		a.audit(audit.Entry{Event: "denied", Via: "shim", Command: strings.Join(argv, " "), Result: why})
		return errors.New("not run: " + why + ". Ask the user to run it, or name another context")
	}
	if f.Settings.KubeLost {
		return errors.New("not run: " + kubeLost + ". Ask the user")
	}
	for _, c := range f.Settings.KubeProtected {
		if got["context"] == c.Context {
			return deny("the context " + printable(c.Context) + " is off-limits to AI agents")
		}
	}
	args := []string{"config", "view", "-o", "json"}
	if got["cluster"] == "" { // --minify ignores --cluster
		args = append(args, "--minify")
	}
	for _, k := range []string{"context", "kubeconfig"} {
		if got[k] != "" {
			args = append(args, "--"+k+"="+got[k])
		}
	}
	servers := []string{got["server"]}
	out, err := kubectl(nil, args...)
	var v kubeView
	switch {
	case err == nil && json.Unmarshal(out, &v) == nil:
		for _, c := range v.Clusters {
			if got["cluster"] == "" || got["cluster"] == c.Name {
				servers = append(servers, c.Cluster.Server)
			}
		}
		for _, c := range f.Settings.KubeProtected {
			if v.Current == c.Context && got["server"] == "" && got["cluster"] == "" {
				return deny("the current context, " + printable(c.Context) + ", is off-limits to AI agents")
			}
		}
	case err != nil && (strings.Contains(err.Error(), "must exist") || strings.Contains(err.Error(), "does not exist") || strings.Contains(err.Error(), "cannot locate")):
		// No such context: the command will fail, or needs no cluster.
	default:
		return deny("ocluso could not tell which cluster this command is for, and some are off-limits to AI agents")
	}
	for _, s := range servers {
		if s == "" {
			continue
		}
		if c := protectedServer(f, s); c != "" {
			return deny("this goes to the cluster of the context " + printable(c) + ", which is off-limits to AI agents")
		}
	}
	return nil
}

// kubeHelper reports whether this is a cloud CLI that kubectl asked for a
// login. Its answer goes to kubectl and must arrive as it is: masking would
// damage it, because an EKS token contains the session it was made with.
func (a *App) kubeHelper(f *store.File, argv []string) bool {
	if out, ok := a.Stdout.(*os.File); !ok || term.IsTerminal(int(out.Fd())) || os.Getenv("KUBERNETES_EXEC_INFO") == "" {
		return false
	}
	switch filepath.Base(argv[0]) {
	case "aws":
		rest := argv[1:]
		for len(rest) > 1 && strings.HasPrefix(rest[0], "--") { // aws --region x eks get-token
			name, _, has := strings.Cut(rest[0], "=")
			if !contains([]string{"--region", "--profile", "--output", "--endpoint-url", "--ca-bundle", "--cli-read-timeout", "--cli-connect-timeout", "--color"}, name) {
				return false
			}
			if rest = rest[1:]; !has {
				rest = rest[1:]
			}
		}
		if len(rest) < 2 || rest[0] != "eks" || rest[1] != "get-token" {
			return false
		}
	case "gke-gcloud-auth-plugin":
	case "kubelogin":
		if len(argv) < 2 || argv[1] != "get-token" {
			return false
		}
	default:
		return false
	}
	// Otherwise setting a variable would turn masking off.
	_, err := kubeParent(f.Settings.KubeClients)
	return err == nil
}
