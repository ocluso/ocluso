package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/checks"
	"github.com/DeeAjayi/ocluso/internal/redact"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// Kubernetes tokens for the hour. A service account's token from a Secret
// never ends. With --short-lived, kubectl gets a token for the same account
// from the TokenRequest API instead, which ends after an hour, and the one
// that doesn't end stays in ocluso behind Touch ID. The account has to be
// allowed to ask for its own tokens: create on serviceaccounts/token, for its
// own name. Without that kubectl gets nothing, and is told what to add.
// https://kubernetes.io/docs/reference/access-authn-authz/service-accounts-admin/
// https://kubernetes.io/docs/reference/kubernetes-api/authentication-resources/token-request-v1/

const kubeLife = time.Hour

// kubeSA is "NAMESPACE/NAME" of the service account a token is for, or "".
// Tokens from Secrets carry kubernetes.io/serviceaccount/... claims; bound
// tokens a kubernetes.io object.
func kubeSA(token string) string {
	if !checks.LooksLikeJWT(token) {
		return ""
	}
	parts := strings.Split(token, ".")
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return ""
	}
	var c struct {
		NS   string `json:"kubernetes.io/serviceaccount/namespace"`
		Name string `json:"kubernetes.io/serviceaccount/service-account.name"`
		Sub  string `json:"sub"`
		K8s  struct {
			NS string `json:"namespace"`
			SA struct {
				Name string `json:"name"`
			} `json:"serviceaccount"`
		} `json:"kubernetes.io"`
	}
	if json.Unmarshal(raw, &c) != nil {
		return ""
	}
	ns, name := firstNonEmpty(c.NS, c.K8s.NS), firstNonEmpty(c.Name, c.K8s.SA.Name)
	if ns == "" || name == "" {
		if rest, ok := strings.CutPrefix(c.Sub, "system:serviceaccount:"); ok {
			ns, name, _ = strings.Cut(rest, ":")
		}
	}
	if ns == "" || name == "" || strings.ContainsAny(ns+name, "/?#%") {
		return ""
	}
	return ns + "/" + name
}

// kubeShort is a token for the hour for t's service account, from the cluster
// that kubectl is about to talk to (checked against the saved one already).
func (a *App) kubeShort(t *store.Token, parent, server, serverName string, caData []byte, insecure bool, proxy string) (string, time.Time, error) {
	ns, name, ok := strings.Cut(t.Kube.SA, "/")
	if !ok {
		if ns, name, ok = strings.Cut(kubeSA(parent), "/"); !ok {
			return "", time.Time{}, fmt.Errorf("%s is not a service account's token, so there is no token for the hour to get for it", t.Name)
		}
	}
	h := sha256.Sum256([]byte(t.Name + "\x00" + server + "\x00" + parent))
	sum := hex.EncodeToString(h[:16])
	cache := a.childrenFor(t)
	if c, ok := cache.get(t.Name, sum); ok && c.Until.Sub(a.Now()) > shortRefresh {
		return c.Value, c.Until, nil
	}
	pool := x509.NewCertPool()
	if len(caData) > 0 && !pool.AppendCertsFromPEM(caData) {
		return "", time.Time{}, errors.New("the cluster's certificate authority can't be read")
	}
	cfg := &tls.Config{ServerName: serverName, InsecureSkipVerify: insecure, MinVersion: tls.VersionTLS12} // insecure only if the saved cluster is
	if len(caData) > 0 {
		cfg.RootCAs = pool
	}
	tr := &http.Transport{TLSClientConfig: cfg}
	if proxy != "" { // as the kubeconfig says, as kubectl would
		if pu, err := url.Parse(proxy); err == nil {
			tr.Proxy = http.ProxyURL(pu)
		}
	}
	hc := &http.Client{Timeout: 30 * time.Second, Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	body, _ := json.Marshal(map[string]any{"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest", "spec": map[string]any{"expirationSeconds": int(kubeLife / time.Second)}})
	u := strings.TrimRight(server, "/") + "/api/v1/namespaces/" + url.PathEscape(ns) + "/serviceaccounts/" + url.PathEscape(name) + "/token"
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return "", time.Time{}, err
	}
	req.Header.Set("Authorization", "Bearer "+parent)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	code, raw, err := send(hc, req)
	if err != nil {
		return "", time.Time{}, errors.New("could not reach the cluster at " + hostOf(server))
	}
	var ans struct {
		Status struct {
			Token string    `json:"token"`
			Until time.Time `json:"expirationTimestamp"`
		} `json:"status"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(raw, &ans)
	switch {
	case code == 401:
		err = errors.New("the cluster does not accept the token (HTTP 401)")
	case code == 403:
		err = fmt.Errorf("the cluster doesn't let %s/%s ask for its own tokens (HTTP 403). An admin can allow that:\n%s", ns, name, kubeAllowYAML(ns, name))
	case code != 201 && code != 200 || ans.Status.Token == "":
		err = fmt.Errorf("the cluster made no token (HTTP %d%s)", code, map[bool]string{true: ": " + ans.Message}[ans.Message != ""])
	}
	if err != nil {
		a.audit(audit.Entry{Event: "failed", Via: "kube", Tokens: []string{t.Name}, Command: a.asked(), Result: "no temporary key: " + why(err)})
		return "", time.Time{}, err
	}
	until := ans.Status.Until
	if until.IsZero() || until.After(a.Now().Add(kubeLife+5*time.Minute)) {
		// A cluster that extends tokens (--service-account-extend-token-expiration)
		// may give one that lasts longer. kubectl asks again after the hour.
		until = a.Now().Add(kubeLife)
	}
	cache.put(t.Name, sum, shortChild{Value: ans.Status.Token, Until: until})
	a.audit(audit.Entry{Event: "mint", Via: "kube", Tokens: []string{t.Name}, Command: a.asked(), Result: "temporary key, until " + until.Local().Format("15:04")},
		redact.Secret{Name: t.Name, Value: ans.Status.Token})
	return ans.Status.Token, until, nil
}

// kubeAllowYAML is the Role and RoleBinding that let ns/name ask for its own
// tokens, and nothing else.
func kubeAllowYAML(ns, name string) string {
	return fmt.Sprintf(`  kubectl apply -f - <<'EOF'
  apiVersion: rbac.authorization.k8s.io/v1
  kind: Role
  metadata: {namespace: %[1]s, name: %[2]s-own-token}
  rules:
  - {apiGroups: [""], resources: [serviceaccounts/token], resourceNames: [%[2]s], verbs: [create]}
  ---
  apiVersion: rbac.authorization.k8s.io/v1
  kind: RoleBinding
  metadata: {namespace: %[1]s, name: %[2]s-own-token}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: %[2]s-own-token}
  subjects:
  - {kind: ServiceAccount, namespace: %[1]s, name: %[2]s}
  EOF`, ns, name)
}

// prepareKube checks, before an edit turns on --short-lived for a Kubernetes
// login, that it is a service account's token, and returns which account.
func (a *App) prepareKube(t *store.Token) (string, error) {
	if t.Kube.Cert != "" {
		return "", errors.New("nothing was changed: --short-lived is for a service account's token, and this login is a certificate")
	}
	v, err := a.fetchKube(t)
	if err != nil {
		return "", fmt.Errorf("nothing was changed: cannot read %s: %w", t.Name, err)
	}
	sa := kubeSA(v.Token)
	if sa == "" {
		return "", errors.New("nothing was changed: --short-lived is for a service account's token, and this one isn't")
	}
	return sa, nil
}
