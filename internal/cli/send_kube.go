package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ocluso/ocluso/internal/config"
	"github.com/ocluso/ocluso/internal/redact"
	"github.com/ocluso/ocluso/internal/runner"
	"github.com/ocluso/ocluso/internal/store"
)

// `ocluso send NAME k8s:CONTEXT/NAMESPACE/SECRET` puts a key into a Kubernetes
// Secret. kubectl gets it through a pipe, never as an argument or in a file.
// Not with `kubectl apply`: that keeps a second copy in an annotation.
//
// The copy remembers the cluster's address. A context is only a name, and
// tomorrow it may stand for another cluster. Each copy also writes under a
// name of its own (a field manager). Kubernetes notes who wrote a value last,
// so ocluso can tell whether somebody else did, without keeping the value.

type k8sPlace struct{ context, namespace, secret string }

func (k k8sPlace) String() string { return "k8s:" + k.context + "/" + k.namespace + "/" + k.secret }

var (
	k8sNameRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$`)
	k8sKeyRe  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,253}$`)
)

func isK8s(place string) bool { return strings.HasPrefix(place, "k8s:") }

// parseK8s reads k8s:CONTEXT/NAMESPACE/SECRET. A context may have slashes of
// its own (EKS). Without one it is the current context, "" here.
func parseK8s(s string) (k k8sPlace, err error) {
	parts := strings.Split(strings.TrimPrefix(s, "k8s:"), "/")
	n := len(parts)
	if n < 2 || !isK8s(s) {
		return k, errors.New("write it as k8s:CONTEXT/NAMESPACE/SECRET, or k8s:NAMESPACE/SECRET for the current context")
	}
	k = k8sPlace{strings.Join(parts[:n-2], "/"), parts[n-2], parts[n-1]}
	if !k8sNameRe.MatchString(k.namespace) || !k8sNameRe.MatchString(k.secret) {
		return k, errors.New("a namespace and a Secret have names of small letters, digits, - and .")
	}
	if n > 2 && k.context == "" || strings.HasPrefix(k.context, "-") || printable(k.context) != k.context || len(s) > 400 {
		return k, errors.New("that is not the name of a context")
	}
	return k, nil
}

// kubeCall runs kubectl against a cluster with the user's own login.
func kubeCall(stdin []byte, hide []redact.Secret, args ...string) ([]byte, error) {
	bin, err := runner.LookPath("kubectl", config.ShimDir())
	if err != nil || !filepath.IsAbs(bin) {
		return nil, errors.New("this needs kubectl, and it was not found")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second) // a login may open a browser
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, append([]string{"--request-timeout=20s"}, args...)...)
	cmd.Env = runner.BuildEnv(os.Environ(), map[string]string{"KUBERC": "off", "GODEBUG": runner.Unset, "DEBUG": runner.Unset})
	cmd.Stdin, cmd.WaitDelay = bytes.NewReader(stdin), 2*time.Second
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err = cmd.Run(); err == nil {
		return out.Bytes(), nil
	}
	if ctx.Err() != nil {
		return nil, errors.New("the cluster did not answer in time")
	}
	msg := strings.TrimSpace(redact.String(errb.String(), hide))
	if i := strings.LastIndexByte(msg, '\n'); i >= 0 { // warnings come first
		msg = msg[i+1:]
	}
	if r := []rune(msg); len(r) > 300 {
		msg = string(r[:300]) + "…"
	}
	return nil, errors.New("kubectl: " + firstNonEmpty(printable(msg), err.Error()))
}

// k8sServer returns the context (the current one if "") and its cluster's
// address, if a key can go there safely.
func k8sServer(name string) (context, server string, err error) {
	args := []string{"config", "view", "--minify", "-o", "json"}
	if name != "" {
		args = append(args, "--context="+name)
	}
	out, err := kubectl(nil, args...)
	if err != nil {
		return "", "", fmt.Errorf("there is no context %s in your kubeconfig", firstNonEmpty(printable(name), "chosen"))
	}
	var v struct {
		Current  string `json:"current-context"`
		Clusters []struct {
			Cluster struct {
				Server   string `json:"server"`
				Insecure bool   `json:"insecure-skip-tls-verify"`
			} `json:"cluster"`
		} `json:"clusters"`
	}
	if json.Unmarshal(out, &v) != nil || len(v.Clusters) != 1 || v.Clusters[0].Cluster.Server == "" || v.Current == "" {
		return "", "", errors.New("kubectl gave an unexpected answer about the context")
	}
	c := v.Clusters[0].Cluster
	u, err := url.Parse(c.Server)
	if err != nil {
		return "", "", errors.New("the context has no usable address")
	}
	ip := net.ParseIP(u.Hostname())
	if local := u.Hostname() == "localhost" || ip != nil && ip.IsLoopback(); !local && (u.Scheme != "https" || c.Insecure) {
		return "", "", fmt.Errorf("the context %s doesn't check which server answers (http, or insecure-skip-tls-verify), so no key is sent there", printable(v.Current))
	}
	return v.Current, c.Server, nil
}

// k8sSecret is what ocluso looks at in a Secret.
type k8sSecret struct {
	Type      string            `json:"type"`
	Immutable bool              `json:"immutable"`
	Data      map[string]string `json:"data"`
	Metadata  struct {
		UID         string            `json:"uid"`
		Version     string            `json:"resourceVersion"`
		Labels      map[string]string `json:"labels"`
		Annotations map[string]string `json:"annotations"`
		Owners      []struct {
			Kind string `json:"kind"`
			Name string `json:"name"`
		} `json:"ownerReferences"`
		Managed []struct {
			Manager string `json:"manager"`
			Fields  struct {
				Data map[string]json.RawMessage `json:"f:data"`
			} `json:"fieldsV1"`
		} `json:"managedFields"`
	} `json:"metadata"`
}

// getK8s reads the Secret. nil: there is none.
func getK8s(k k8sPlace) (*k8sSecret, error) {
	out, err := kubeCall(nil, nil, "--context="+k.context, "--namespace="+k.namespace, "get", "secret", k.secret, "--ignore-not-found", "--show-managed-fields", "-o", "json")
	if err != nil || len(bytes.TrimSpace(out)) == 0 {
		return nil, err
	}
	var s k8sSecret
	if json.Unmarshal(out, &s) != nil || s.Metadata.UID == "" || s.Metadata.Version == "" {
		return nil, errors.New("the cluster's answer could not be read")
	}
	return &s, nil
}

// managedBy names what would undo a change to this Secret, or makes one
// impossible. "" if ocluso may write to it.
func (s *k8sSecret) managedBy() string {
	if len(s.Metadata.Owners) > 0 {
		o := s.Metadata.Owners[0]
		return fmt.Sprintf("%s %s makes it, and would put its own value back", printable(o.Kind), printable(o.Name))
	}
	for _, m := range []struct{ mark, who string }{
		{"argocd.argoproj.io/tracking-id", "Argo CD"}, {"argocd.argoproj.io/instance", "Argo CD"}, {"kustomize.toolkit.fluxcd.io/name", "Flux"},
		{"helm.toolkit.fluxcd.io/name", "Flux"}, {"meta.helm.sh/release-name", "Helm"}, {"sealedsecrets.bitnami.com/managed", "Sealed Secrets"},
		{"reconcile.external-secrets.io/data-hash", "External Secrets"}, {"objectset.rio.cattle.io/id", "Rancher Fleet"},
	} {
		if s.Metadata.Labels[m.mark] != "" || s.Metadata.Annotations[m.mark] != "" {
			return m.who + " manages it, and would put its own value back"
		}
	}
	switch {
	case s.Metadata.Labels["app.kubernetes.io/managed-by"] == "Helm":
		return "Helm manages it, and would put its own value back"
	case s.Immutable:
		return "it is immutable"
	case s.Type == "kubernetes.io/service-account-token", s.Type == "bootstrap.kubernetes.io/token":
		return "Kubernetes itself makes it"
	}
	return ""
}

// wroteLast reports whether the value of key is the one that manager wrote.
func (s *k8sSecret) wroteLast(manager, key string) bool {
	for _, m := range s.Metadata.Managed {
		if _, ok := m.Fields.Data["f:"+key]; ok && manager != "" && m.Manager == manager {
			return true
		}
	}
	return false
}

// putK8s writes one value. was is the Secret as it was looked at (nil: none).
// If it changed since, nothing is written.
func putK8s(k k8sPlace, c store.Copy, was *k8sSecret, value string) (store.Copy, error) {
	enc := base64.StdEncoding.EncodeToString([]byte(value))
	hide := []redact.Secret{{Name: "key", Value: value}, {Name: "key", Value: enc}}
	if c.Seen == "" {
		b := make([]byte, 6)
		_, _ = rand.Read(b)
		c.Seen = "ocluso-" + hex.EncodeToString(b)
	}
	at := []string{"--context=" + k.context, "--namespace=" + k.namespace}
	if was == nil {
		b, err := json.Marshal(map[string]any{"apiVersion": "v1", "kind": "Secret", "type": "Opaque", "metadata": map[string]any{"name": k.secret, "namespace": k.namespace}, "data": map[string]string{c.Secret: enc}})
		if err != nil {
			return c, err
		}
		_, err = kubeCall(b, hide, append(at, "create", "--validate=false", "--field-manager="+c.Seen, "-o", "name", "-f", "-")...)
		return c, err
	}
	type op struct {
		Op    string `json:"op"`
		Path  string `json:"path"`
		Value any    `json:"value"`
	}
	ops := []op{{"test", "/metadata/uid", was.Metadata.UID}, {"test", "/metadata/resourceVersion", was.Metadata.Version}}
	if was.Data == nil {
		ops = append(ops, op{"add", "/data", map[string]string{}})
	}
	b, err := json.Marshal(append(ops, op{"add", "/data/" + c.Secret, enc}))
	if err != nil {
		return c, err
	}
	_, err = kubeCall(b, hide, append(at, "patch", "secret", k.secret, "--type=json", "--field-manager="+c.Seen, "-o", "name", "--patch-file=/dev/stdin")...)
	return c, err
}

// sendK8s is `ocluso send NAME k8s:...`.
func (a *App) sendK8s(t *store.Token, p *args) error {
	k, err := parseK8s(p.pos[1])
	if err != nil {
		return usageError{err.Error()}
	}
	if p.has("app") || p.has("env") {
		return usagef("--app and --env are for GitHub")
	}
	c := store.Copy{Secret: p.str("as")}
	if c.Secret == "" {
		c.Secret = store.DefaultEnvName(t.Name)
		if len(t.Env) > 0 {
			c.Secret = t.Env[0]
		}
	}
	if !k8sKeyRe.MatchString(c.Secret) || looksLikeKey(p.str("as")) {
		return usagef("--as is the name inside the Secret: letters, digits, _, - and .")
	}
	if err := sendable(t); err != nil {
		return err
	}
	if k.context == "" && p.has("yes") {
		return fmt.Errorf("with --yes, name the context: ocluso send %s k8s:CONTEXT/%s/%s", t.Name, k.namespace, k.secret)
	}
	if !a.stdinTTY() && !p.has("yes") && !p.has("dry-run") {
		return errors.New("nothing was sent: re-run with --yes, or in a terminal, where it can ask you")
	}
	if k.context, c.Server, err = k8sServer(k.context); err != nil {
		return err
	}
	if s := p.str("server"); s != "" && s != c.Server { // the app: what was shown is where it goes
		return fmt.Errorf("nothing was sent: the context %s stands for another cluster now (%s)", printable(k.context), printable(c.Server))
	}
	c.Place = k.String()
	if _, err := parseK8s(c.Place); err != nil || looksLikeKey(c.Place) {
		return errors.New("ocluso can't use a context with that name")
	}
	was, err := getK8s(k)
	if err != nil {
		return err
	}
	if was != nil {
		if why := was.managedBy(); why != "" {
			return fmt.Errorf("nothing was sent: %s in %s can't be changed from here, because %s", k.secret, k.namespace, why)
		}
	}
	for _, o := range t.Copies {
		if o.Same(c) && o.Server == c.Server {
			c.Seen = o.Seen
		}
	}
	has := was != nil && was.Data[c.Secret] != ""
	ours := has && was.wroteLast(c.Seen, c.Secret)
	applied := was != nil && was.Metadata.Annotations["kubectl.kubernetes.io/last-applied-configuration"] != ""
	if p.has("dry-run") && p.has("json") {
		return a.printJSON(map[string]any{"server": c.Server, "creates": was == nil, "replaces": has && !ours, "applied": applied})
	}
	if !ours || p.has("dry-run") {
		a.printf("%s goes to the Secret %s (%s), namespace %s, context %s.\n  Cluster: %s\n", t.Name, k.secret, c.Secret, k.namespace, printable(k.context), printable(c.Server))
		a.printf("  Everyone who may read Secrets or start pods in that namespace can read it.\n")
		if was == nil {
			a.printf("  The Secret doesn't exist yet, and will be created.\n")
		}
		if has && !ours {
			a.printf("  It already has a %s. That will be replaced, and Kubernetes keeps no old value.\n", c.Secret)
		}
		if applied {
			a.printf("  It was made with `kubectl apply`. Applying that file again can put its old value back.\n")
		}
		if p.has("dry-run") {
			return nil
		}
		if has && !ours && p.has("yes") && !p.has("force") {
			return errors.New("nothing was sent: to replace that value without being asked, add --force")
		}
		if !p.has("yes") && !a.confirm("Send it?") {
			return exitError{exitErr, "Nothing was sent."}
		}
	}
	v, read, err := a.valueToSend(t, c.Place)
	if err != nil {
		return err
	}
	if _, err := a.whileCurrent(t.Name, read, func() (store.Copy, error) { return putK8s(k, c, was, v) }); err != nil {
		return fmt.Errorf("sending %s: %w", t.Name, err)
	}
	a.printf("Sent %s to %s. When you replace the key with ocluso, that copy is replaced too.\n", t.Name, printable(c.String()))
	a.k8sRestart(k)
	return nil
}

func (a *App) k8sRestart(k k8sPlace) {
	a.printf("Pods that have it as a variable see it after a restart: kubectl --context %s -n %s rollout restart deployment NAME\n", shellQuoteIf(k.context), k.namespace)
}

func shellQuoteIf(s string) string {
	if regexp.MustCompile(`^[A-Za-z0-9_./:@-]+$`).MatchString(s) {
		return s
	}
	return shellQuote(s)
}

// refreshK8s brings one copy up to date. changed: somebody else wrote there,
// so only the user can say that ocluso may.
func (a *App) refreshK8s(name string, c store.Copy, value string, read time.Time) (changed bool, err error) {
	k, err := parseK8s(c.Place)
	if err != nil {
		return false, err
	}
	_, server, err := k8sServer(k.context)
	if err != nil {
		return false, err
	}
	if !sameServer(server, c.Server) {
		return true, fmt.Errorf("the context %s stands for another cluster now (%s, before %s)", printable(k.context), printable(server), printable(c.Server))
	}
	was, err := getK8s(k)
	switch {
	case err != nil:
		return false, err
	case was == nil || was.Data[c.Secret] == "":
		return true, errors.New("it isn't in the cluster any more")
	case was.managedBy() != "":
		return true, errors.New(was.managedBy())
	case !was.wroteLast(c.Seen, c.Secret):
		return true, errors.New("somebody else changed it in the cluster since ocluso last sent it")
	}
	c.At = read
	_, err = a.whileCurrent(name, read, func() (store.Copy, error) { return putK8s(k, c, was, value) })
	if err == nil {
		a.printf("Updated the copy in %s.\n", printable(c.String()))
		a.k8sRestart(k)
	}
	return false, err
}

// goodK8sCopy checks a copy in a list from another computer.
func goodK8sCopy(c store.Copy) bool {
	k, err := parseK8s(c.Place)
	return err == nil && k.context != "" && k8sKeyRe.MatchString(c.Secret) && c.App == "" && c.Env == "" && printable(c.Server) == c.Server && len(c.Server) < 500 && !slices.Contains([]string{"", "http://"}, c.Server)
}
