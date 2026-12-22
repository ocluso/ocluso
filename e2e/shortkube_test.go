package e2e

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// tokenCluster stands in for an API server that hands out TokenRequest tokens.
type tokenCluster struct {
	mu     sync.Mutex
	url    string
	ca     string
	parent string
	refuse bool
	made   []string
	paths  []string
}

func newTokenCluster(t *testing.T, parent string) *tokenCluster {
	c := &tokenCluster{parent: parent}
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.paths = append(c.paths, r.Method+" "+r.URL.Path)
		if strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ") != c.parent {
			w.WriteHeader(401)
			return
		}
		var body struct {
			Kind string `json:"kind"`
			Spec struct {
				Seconds int `json:"expirationSeconds"`
			} `json:"spec"`
		}
		json.NewDecoder(r.Body).Decode(&body)
		if r.URL.Path != "/api/v1/namespaces/ci/serviceaccounts/deployer/token" || body.Kind != "TokenRequest" || body.Spec.Seconds != 3600 {
			w.WriteHeader(400)
			return
		}
		if c.refuse {
			w.WriteHeader(403)
			json.NewEncoder(w).Encode(map[string]string{"message": `serviceaccounts "deployer" is forbidden`})
			return
		}
		tok := fakeJWT(map[string]any{"sub": "system:serviceaccount:ci:deployer", "jti": randomToken("", 10)})
		c.made = append(c.made, tok)
		w.WriteHeader(201)
		json.NewEncoder(w).Encode(map[string]any{"kind": "TokenRequest", "status": map[string]any{"token": tok, "expirationTimestamp": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}})
	}))
	s.TLS = &tls.Config{}
	s.StartTLS()
	t.Cleanup(s.Close)
	c.url = s.URL
	c.ca = base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}))
	return c
}

func (c *tokenCluster) get() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string{}, c.made...)
}

func TestShortLivedKube(t *testing.T) {
	x, _, _ := newTimedBox(t)
	realKubectl(t, x.sandbox) // kube move reads kubeconfig with it
	x.person("yes")
	parent := fakeJWT(map[string]any{"iss": "kubernetes/serviceaccount", "kubernetes.io/serviceaccount/namespace": "ci",
		"kubernetes.io/serviceaccount/service-account.name": "deployer", "sub": "system:serviceaccount:ci:deployer", "jti": randomToken("", 10)})
	c := newTokenCluster(t, parent)
	dir := filepath.Join(x.home, ".kube")
	os.MkdirAll(dir, 0o700)
	os.WriteFile(filepath.Join(dir, "config"), []byte(`apiVersion: v1
kind: Config
clusters:
- cluster:
    certificate-authority-data: `+c.ca+`
    server: `+c.url+`
  name: ci
contexts:
- context: {cluster: ci, user: deployer}
  name: ci
current-context: ci
users:
- name: deployer
  user:
    token: `+parent+`
`), 0o600)
	out, code := x.do("", "kube", "move", "--yes", "--no-check")
	must(t, code == 0 && strings.Contains(out, "stored as kube-deployer") && strings.Contains(out, "a service account's token that doesn't end") && strings.Contains(out, "ocluso edit kube-deployer --short-lived"), "move: %s", out)
	out, _ = x.do("", "report")
	must(t, strings.Contains(out, "Could be short-lived") && strings.Contains(out, "kube-deployer"), "report: %s", out)

	fake := filepath.Join(x.root, "fake")
	must(t, exec.Command("go", "build", "-o", filepath.Join(fake, "kubectl"), "../internal/testing/fakekube").Run() == nil, "build")
	info := `KUBERNETES_EXEC_INFO={"apiVersion":"client.authentication.k8s.io/v1","spec":{"cluster":{"server":"` + c.url + `","certificate-authority-data":"` + c.ca + `"}}}`
	login := func(env ...string) (string, string, int) {
		t.Helper()
		e := append(append([]string{}, x.env...), append(env, info, "OCLUSO_TEST_KUBE_CLIENTS="+fake)...)
		return x.run(x.home, "", x.sandbox.env(e...), filepath.Join(fake, "kubectl"), twBin, "kube-login", "kube-deployer")
	}
	token := func(out string) (string, string) {
		var cred struct {
			Status struct {
				Token string `json:"token"`
				Until string `json:"expirationTimestamp"`
			} `json:"status"`
		}
		json.Unmarshal([]byte(out), &cred)
		return cred.Status.Token, cred.Status.Until
	}
	o, e, _ := login()
	tok, _ := token(o)
	must(t, tok == parent, "before: %s %s", o, e)

	out, code = x.agent("edit", "kube-deployer", "--short-lived")
	must(t, code != 0, "an agent turned it on: %s", out)
	out, code = x.do("", "edit", "kube-deployer", "--short-lived")
	must(t, code == 0 && strings.Contains(out, "for the service account ci/deployer") && strings.Contains(out, "asks for Touch ID from now on"), "edit: %s", out)
	x.prompts()

	// One window per terminal or agent conversation (a pipe, as here, is one per program).
	o, e, code = login(claude1...)
	tok, until := token(o)
	made := c.get()
	must(t, code == 0 && len(made) == 1 && tok == made[0] && until != "", "the hour's token: %d %s %s", code, o, e)
	must(t, len(x.prompts()) == 1, "Touch ID was not asked")
	o, _, _ = login(claude1...)
	tok, _ = token(o)
	pr := x.prompts()
	must(t, tok == made[0] && len(c.get()) == 1 && len(pr) == 0, "not the same one inside the window: %v %d %q", tok == made[0], len(c.get()), pr)
	o, _, _ = login(claude2...)
	tok, _ = token(o)
	made = c.get()
	must(t, len(made) == 2 && tok == made[1], "another conversation shares the first one's token")
	x.prompts()

	// The cluster doesn't allow it: kubectl gets nothing, and the rule to add.
	x.do("", "lock")
	c.mu.Lock()
	c.refuse = true
	c.mu.Unlock()
	o, e, code = login()
	must(t, code != 0 && !strings.Contains(o, parent) && strings.Contains(e, "serviceaccounts/token") && strings.Contains(e, "resourceNames: [deployer]"), "refused: %s %s", o, e)

	log, _ := os.ReadFile(filepath.Join(x.conf, "audit.log"))
	must(t, strings.Contains(string(log), `"via":"kube"`) && strings.Contains(string(log), `"event":"mint"`), "log: %s", log)
	for _, v := range append(made, parent) {
		must(t, !strings.Contains(string(log), v), "a token in the log")
	}
}
