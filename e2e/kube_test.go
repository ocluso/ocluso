package e2e

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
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

// realKubectl links the installed kubectl into the sandbox. It only ever sees
// a made-up kubeconfig and servers of this test.
func realKubectl(t *testing.T, s *sandbox) {
	t.Helper()
	p, err := exec.LookPath("kubectl")
	if err != nil {
		t.Skip("kubectl is not installed")
	}
	if p, err = filepath.EvalSymlinks(p); err != nil {
		t.Skip(err)
	}
	os.Symlink(p, filepath.Join(s.fakebin, "kubectl"))
	if !strings.HasSuffix(p, "/kubectl") {
		t.Skip("kubectl is a wrapper here")
	}
}

type cluster struct {
	url, ca string
	mu      sync.Mutex
	who     []string
}

func (c *cluster) seen() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := strings.Join(c.who, ",")
	c.who = nil
	return out
}

func fakeCluster(t *testing.T) *cluster {
	c := &cluster{}
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		who := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if len(r.TLS.PeerCertificates) > 0 {
			name := "cert:" + r.TLS.PeerCertificates[0].Subject.CommonName
			if who != "" { // both, as with AKS
				name += "+" + who
			}
			who = name
		}
		c.mu.Lock()
		c.who = append(c.who, who)
		c.mu.Unlock()
		w.Write([]byte("ok\n"))
	}))
	s.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	s.StartTLS()
	t.Cleanup(s.Close)
	c.url = s.URL
	c.ca = base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}))
	return c
}

func clientCert(t *testing.T) (crt, key string) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "cert-user"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(1000 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &k.PublicKey, k)
	must(t, err == nil, "cert: %v", err)
	kd, _ := x509.MarshalECPrivateKey(k)
	b := func(typ string, d []byte) string {
		return base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: d}))
	}
	return b("CERTIFICATE", der), b("EC PRIVATE KEY", kd)
}

func kubeConfig(one, two *cluster, tok, crt, key string) string {
	return fmt.Sprintf(`# my clusters
apiVersion: v1
kind: Config
clusters:
- cluster:
    certificate-authority-data: %s
    server: %s
  name: one
- cluster:
    certificate-authority: two.crt   # beside this file
    server: %s
  name: two
contexts:
- context: {cluster: one, user: "admin@one"}
  name: dev
- context:
    cluster: two
    user: cert user
  name: prod
- context:
    cluster: one
    user: old
  name: old
current-context: dev
users:
- name: admin@one
  user:
    token: %s
- name: cert user
  user:
    client-certificate-data: %s
    client-key-data: %s
- name: old
  user:
    username: me
    password: secret-password-1
- name: sso
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1
      command: aws
      args: [eks, get-token]
      interactiveMode: IfAvailable
      provideClusterInfo: false
`, one.ca, one.url, two.url, tok, crt, key)
}

func TestKube(t *testing.T) {
	s := newSandbox(t)
	realKubectl(t, s)
	one, two := fakeCluster(t), fakeCluster(t)
	tok := randomToken("tok-", 60)
	crt, key := clientCert(t)
	dir := filepath.Join(s.home, ".kube")
	conf := filepath.Join(dir, "config")
	os.MkdirAll(dir, 0o700)
	orig := kubeConfig(one, two, tok, crt, key)
	os.WriteFile(conf, []byte(orig), 0o600)
	ca, _ := base64.StdEncoding.DecodeString(two.ca)
	os.WriteFile(filepath.Join(dir, "two.crt"), ca, 0o600)
	read := func() string { b, _ := os.ReadFile(conf); return string(b) }
	k := func(env []string, args ...string) (string, string, int) {
		return s.run(s.home, "", s.env(env...), filepath.Join(s.fakebin, "kubectl"), args...)
	}

	// Looking and planning change nothing.
	out, errb, code := s.tw("", nil, "kube")
	must(t, code == 0 && strings.Count(out, "LOGIN IN PLAIN TEXT") == 2 && strings.Contains(out, "can't get a user name and password from a command"), "status: %s %s", out, errb)
	s.tw("", nil, "kube", "move", "--dry-run")
	_, _, code = s.tw("", nil, "kube", "move")
	must(t, code != 0, "moved without asking")
	_, errb, code = s.tw("", []string{"CLAUDECODE=1"}, "kube", "move", "--yes")
	must(t, code != 0 && strings.Contains(errb, "not available to AI agents") && read() == orig, "agent: %s", errb)

	out, errb, code = s.tw("", nil, "kube", "move", "--yes")
	must(t, code == 0 && strings.Contains(out, "stored as kube-admin-one") && strings.Contains(out, "stored as kube-cert-user"), "move: %s %s", out, errb)
	must(t, strings.Contains(out, "kubectl signed in to dev with it") && one.seen() == tok, "it was not tried: %s", out)
	moved := read()
	must(t, !strings.Contains(moved, tok) && !strings.Contains(moved, key) && strings.HasPrefix(moved, orig[:strings.Index(orig, "    token:")]) && strings.HasSuffix(moved, orig[strings.Index(orig, "- name: old\n  user"):]), "file: %s", moved)
	left, _ := os.ReadDir(dir)
	must(t, len(left) == 2, "files left behind: %v", left)
	out, _, _ = s.tw("", nil, "kube", "move", "--yes")
	must(t, strings.Contains(out, "Nothing to move") && read() == moved, "second move: %s", out)

	// kubectl signs in as before, for people and agents.
	for _, env := range [][]string{nil, {"CLAUDECODE=1"}} {
		out, errb, code = k(env, "get", "--raw", "/version", "-v=9")
		must(t, code == 0 && one.seen() == tok && !strings.Contains(out+errb, tok), "token login: %s %s", out, errb)
		out, errb, code = k(env, "--context", "prod", "get", "--raw", "/version")
		must(t, code == 0 && two.seen() == "cert:cert-user", "certificate login: %s %s", out, errb)
	}
	out, _, _ = s.tw("", nil, "log", "--json")
	must(t, strings.Contains(out, `"via": "kube"`) && strings.Contains(out, "kubectl -\\u003e "+one.url), "log: %s", out)
	out, _, _ = s.tw("", nil, "list", "--json")
	must(t, strings.Contains(out, `"expires_at"`), "the certificate's expiry is not known: %s", out)

	// An alert names the cluster, and not only its address.
	s.learned()
	_, errb, code = k([]string{"CURSOR_AGENT=1"}, "--context", "prod", "get", "--raw", "/version")
	must(t, code == 0, "cursor: %s", errb)
	out, _, _ = s.tw("", nil, "alerts")
	must(t, strings.Contains(out, "cursor used kube-cert-user for the first time") && strings.Contains(out, "to prod, the cluster this login was saved for\n              "+two.url+"\n"), "alert: %s", out)
	out, _, _ = s.tw("", nil, "alerts", "--json")
	must(t, strings.Contains(out, `"cluster":{"contexts":["prod"],"server":"`+two.url+`"}`), "alert: %s", out)

	// Sent nowhere else, and to nobody else.
	evil := fakeCluster(t)
	info := `KUBERNETES_EXEC_INFO={"apiVersion":"client.authentication.k8s.io/v1","spec":{"cluster":{"server":"` + one.url + `","certificate-authority-data":"` + one.ca + `"}}}`
	_, errb, code = k(nil, "--server", evil.url, "--insecure-skip-tls-verify", "get", "--raw", "/version")
	must(t, code != 0 && !strings.Contains(evil.seen(), tok) && strings.Contains(errb, "does not belong to"), "another server: %s", errb)
	theirs := filepath.Join(s.root, "theirs")
	os.WriteFile(theirs, []byte(strings.ReplaceAll(strings.ReplaceAll(moved, one.url, evil.url), one.ca, evil.ca)), 0o600)
	_, errb, code = k([]string{"KUBECONFIG=" + theirs}, "get", "--raw", "/version")
	must(t, code != 0 && evil.seen() == "", "a stranger's kubeconfig: %s", errb)
	out, errb, code = s.tw("", []string{info}, "kube-login", "kube-admin-one")
	must(t, code != 0 && out == "" && strings.Contains(errb, "not a Kubernetes client"), "asked directly: %s", errb)
	script := filepath.Join(s.fakebin, "helm")
	os.WriteFile(script, []byte("#!/bin/sh\n"+twBin+" kube-login kube-admin-one\n"), 0o755)
	out, errb, code = s.run(s.home, "", s.env(info), script)
	must(t, code != 0 && out == "", "a script called helm: %s", errb)
	fake := filepath.Join(s.root, "fake")
	must(t, exec.Command("go", "build", "-o", filepath.Join(fake, "kubectl"), "../internal/testing/fakekube").Run() == nil, "build")
	out, errb, code = s.run(s.home, "", s.env(info), filepath.Join(fake, "kubectl"), twBin, "kube-login", "kube-admin-one")
	must(t, code != 0 && out == "" && strings.Contains(errb, "in a temporary folder"), "a program called kubectl in a temporary folder: %s", errb)
	s.tw("ghx-0123456789", nil, "add", "OTHER")
	client := "OCLUSO_TEST_KUBE_CLIENTS=" + fake
	out, errb, code = s.run(s.home, "", s.env(info, client), filepath.Join(fake, "kubectl"), twBin, "kube-login", "OTHER")
	must(t, code != 0 && out == "" && strings.Contains(errb, "not a Kubernetes login"), "another token: %s", errb)
	out, _ = s.tty("", "kube-login", "kube-admin-one")
	must(t, !strings.Contains(out, tok) && strings.Contains(out, "for kubectl, not for people"), "in a terminal: %s", out)

	// Off-limits keys and the only copy.
	s.tw("", nil, "edit", "kube-admin-one", "--no-agents")
	_, errb, code = k([]string{"CLAUDECODE=1"}, "get", "--raw", "/version")
	must(t, code != 0 && one.seen() == "" && strings.Contains(errb, "off-limits to agents"), "off-limits: %s", errb)
	_, errb, code = s.tw("", nil, "rm", "kube-admin-one", "--yes")
	must(t, code != 0 && strings.Contains(errb, "the only copy"), "rm: %s", errb)
	_, errb, code = s.tw("x", nil, "rotate", "kube-cert-user")
	must(t, code != 0 && strings.Contains(errb, "ocluso kube move"), "rotate: %s", errb)

	// The cluster got a new certificate: ask again.
	os.WriteFile(filepath.Join(dir, "two.crt"), append(ca, "\n"...), 0o600)
	_, errb, code = k(nil, "--context", "prod", "get", "--raw", "/version")
	must(t, code != 0 && strings.Contains(errb, "ocluso kube approve"), "new certificate: %s", errb)
	out, errb, code = s.tw("", nil, "kube", "approve", "--yes")
	must(t, code == 0 && strings.Contains(out, two.url), "approve: %s %s", out, errb)
	_, errb, code = k(nil, "--context", "prod", "get", "--raw", "/version")
	must(t, code == 0, "after approve: %s", errb)

	// And back.
	_, errb, code = s.tw("", nil, "kube", "restore", "kube-cert-user")
	must(t, code != 0 && strings.Contains(errb, "terminal"), "restore without a terminal: %s", errb)
	for _, n := range []string{"kube-cert-user", "kube-admin-one"} {
		out, code = s.tty("y\n", "kube", "restore", n)
		must(t, code == 0, "restore: %s", out)
	}
	back := read()
	for _, v := range []string{tok, crt, key} {
		back = strings.Replace(back, `"`+v+`"`, v, 1)
	}
	must(t, back == orig, "restored file: %s", back)
	_, errb, code = s.tw("", nil, "rm", "kube-admin-one", "--yes")
	must(t, code == 0, "rm after restore: %s", errb)
	for _, o := range s.outputs {
		must(t, !strings.Contains(o, tok) && !strings.Contains(o, key), "a login was printed: %s", o)
	}
}

// Secret manifests and Helm values keep ocluso://NAME; kubectl gets the key.
// Everything here is offline.
func TestKubeManifests(t *testing.T) {
	s := newSandbox(t)
	realKubectl(t, s)
	pw := `p"w: #` + randomToken("", 24)
	s.tw(pw, nil, "add", "DB_PASSWORD")
	repo := filepath.Join(s.home, "repo")
	os.MkdirAll(repo, 0o755)
	in := func(args ...string) (string, string, int) { return s.run(repo, "", s.env(), twBin, args...) }
	write := func(name, text string) { os.WriteFile(filepath.Join(repo, name), []byte(text), 0o600) }
	write("secret.yaml", "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\ndata:\n  mode: x\n---\napiVersion: v1\nkind: Secret\nmetadata:\n  name: db\nstringData:\n  password: ocluso://DB_PASSWORD\n")
	_, errb, code := in("trust", "secret.yaml", "--yes")
	must(t, code == 0, "trust: %s", errb)
	made := filepath.Join(s.krDir, "made.json")
	out, errb, code := in("run", "--file", "secret.yaml", "--", "sh", "-c", `kubectl label --local -o json -f "$1" a=b > '`+made+`'`, "sh", "{}")
	b, _ := os.ReadFile(made)
	must(t, code == 0 && strings.Contains(string(b), "ConfigMap"), "kubectl: %s %s", out, errb)
	var got string
	for d := json.NewDecoder(strings.NewReader(string(b))); ; {
		var x struct {
			Kind       string
			StringData map[string]string
			Items      []struct{ StringData map[string]string }
		}
		if d.Decode(&x) != nil {
			break
		}
		got += x.StringData["password"]
		for _, i := range x.Items {
			got += i.StringData["password"]
		}
	}
	must(t, got == pw, "kubectl read another value")
	out, errb, code = in("run", "--file", "secret.yaml", "--", "kubectl", "label", "--local", "-o", "json", "-f", "{}", "a=b")
	must(t, code != 0 && out == "" && strings.Contains(errb, "instead of the real value"), "a manifest with a hidden key in it: %s %s", out, errb)

	for name, text := range map[string]string{
		"data.yaml": "apiVersion: v1\nkind: Secret\nmetadata:\n  name: db\ndata:\n  password: ocluso://DB_PASSWORD\n",
		"data.json": `{"apiVersion":"v1","kind":"List","items":[{"kind":"Secret","data":{"password":"ocluso://DB_PASSWORD"}}]}`,
	} {
		write(name, text)
		_, errb, code = in("trust", name, "--yes")
		_, errb2, code2 := in("run", "--file", name, "--", "echo", "{}")
		must(t, code != 0 && code2 != 0 && strings.Contains(errb+errb2, "stringData:"), "%s: %s %s", name, errb, errb2)
	}

	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not installed")
	}
	os.MkdirAll(filepath.Join(repo, "chart", "templates"), 0o755)
	write("chart/Chart.yaml", "apiVersion: v2\nname: x\nversion: 0.1.0\n")
	write("chart/templates/s.yaml", "apiVersion: v1\nkind: Secret\nmetadata:\n  name: db\ndata:\n  password: {{ .Values.db.password | b64enc }}\n")
	write("values.yaml", "db:\n  password: ocluso://DB_PASSWORD\n")
	in("trust", "values.yaml", "--yes")
	out, errb, code = in("run", "--file", "values.yaml", "--", "sh", "-c", `"$0" template x ./chart -f "$1" > '`+made+`'`, helm, "{}")
	b, _ = os.ReadFile(made)
	must(t, code == 0 && strings.Contains(string(b), base64.StdEncoding.EncodeToString([]byte(pw))), "helm: %s %s", out, errb)
}

// What is unclear, shared through git or locked is left as it is.
func TestKubeMoveLeavesOddFiles(t *testing.T) {
	s := newSandbox(t)
	realKubectl(t, s)
	one, two := fakeCluster(t), fakeCluster(t)
	tok := randomToken("tok-", 60)
	crt, key := clientCert(t)
	repo := filepath.Join(s.home, "ré po")
	os.MkdirAll(repo, 0o755)
	conf := filepath.Join(repo, "kube config")
	env := []string{"KUBECONFIG=" + conf}
	text := kubeConfig(one, two, tok, crt, key)
	for name, c := range map[string]string{
		"flow": strings.Replace(text, "  user:\n    token: "+tok, "  user: {token: "+tok+"}", 1),
		"json": fmt.Sprintf(`{"apiVersion":"v1","kind":"Config","clusters":[{"name":"one","cluster":{"server":"https://x"}}],"contexts":[{"name":"dev","context":{"cluster":"one","user":"u"}}],"users":[{"name":"u","user":{"token":%q}}]}`, tok),
		"both": strings.Replace(text, "    token: ", "    as: root\n    token: ", 1),
	} {
		os.WriteFile(conf, []byte(c), 0o600)
		out, errb, _ := s.tw("", env, "kube", "move", "--context", "dev", "--yes")
		b, _ := os.ReadFile(conf)
		must(t, string(b) == c && strings.Contains(out, "left alone"), "%s: %s %s", name, out, errb)
	}
	os.WriteFile(conf, []byte("not: [valid"), 0o600)
	out, _, _ := s.tw("", env, "kube", "move", "--yes")
	must(t, strings.Contains(out, "kubectl can't read it"), "broken: %s", out)
	os.WriteFile(conf, []byte(text), 0o600)
	os.WriteFile(conf+".lock", nil, 0o600)
	_, errb, code := s.tw("", env, "kube", "move", "--yes")
	b, _ := os.ReadFile(conf)
	must(t, code != 0 && strings.Contains(errb, "locked") && string(b) == text, "locked: %s", errb)
	os.Remove(conf + ".lock")
	if _, err := exec.LookPath("git"); err == nil {
		for _, a := range [][]string{{"init", "-q"}, {"add", "-A"}} {
			s.run(repo, "", s.env(), "git", a...)
		}
		out, _, _ = s.tw("", env, "kube", "move", "--yes")
		b, _ = os.ReadFile(conf)
		must(t, string(b) == text && strings.Contains(out, "in git"), "tracked: %s", out)
		os.RemoveAll(filepath.Join(repo, ".git"))
	}
	// After a failed try the same stored login is used, not a second one.
	out, errb, code = s.tw("", env, "kube", "move", "--yes")
	must(t, code == 0 && strings.Contains(out, "stored as kube-admin-one\n"), "again: %s %s", out, errb)
	// The cluster's tool wrote a new login: it replaces the old one.
	os.WriteFile(conf, []byte(strings.ReplaceAll(text, tok, "new-"+tok)), 0o600)
	out, errb, code = s.tw("", env, "kube", "move", "--context", "dev", "--yes")
	l := s.list()
	must(t, code == 0 && len(l.Tokens) == 2 && l.Tokens[0].RotatedAt != nil, "new login: %s %s %+v", out, errb, l)
	one.seen()
	_, errb, code = s.run(s.home, "", s.env(env...), filepath.Join(s.fakebin, "kubectl"), "get", "--raw", "/version")
	must(t, code == 0 && one.seen() == "new-"+tok, "use: %s", errb)
}

func TestKubeProtect(t *testing.T) {
	s := newSandbox(t)
	realKubectl(t, s)
	one, two := fakeCluster(t), fakeCluster(t)
	crt, key := clientCert(t)
	dir := filepath.Join(s.home, ".kube")
	conf := filepath.Join(dir, "config")
	os.MkdirAll(dir, 0o700)
	text := strings.Replace(kubeConfig(one, two, randomToken("tok-", 60), crt, key), "    certificate-authority: two.crt   # beside this file", "    certificate-authority-data: "+two.ca, 1)
	os.WriteFile(conf, []byte(text), 0o600)
	os.WriteFile(filepath.Join(s.fakebin, "helm"), []byte("#!/bin/sh\necho HELM RAN\n"), 0o755)
	_, errb, code := s.tw("", nil, "kube", "protect", "nope")
	must(t, code != 0, "unknown context: %s", errb)
	_, _, code = s.tw("", []string{"CLAUDECODE=1"}, "kube", "unprotect", "prod")
	must(t, code != 0, "an agent may unprotect")
	out, errb, code := s.tw("", nil, "kube", "protect", "prod")
	must(t, code == 0 && strings.Contains(out, "full path"), "protect: %s %s", out, errb)

	path := "PATH=" + filepath.Join(s.home, ".config", "ocluso", "shims") + ":" + s.fakebin + ":" + filepath.Join(s.home, ".local", "bin") + ":/usr/bin:/bin"
	renamed := filepath.Join(s.root, "renamed")
	os.WriteFile(renamed, []byte(strings.ReplaceAll(strings.ReplaceAll(text, "name: prod", "name: dev2"), "current-context: dev", "current-context: dev2")), 0o600)
	sh := func(agent, cmd string) (string, string, int) {
		return s.run(s.home, "", s.env(path, agent), "/bin/sh", "-c", cmd)
	}
	for _, c := range []string{
		"kubectl --context prod get --raw /version", "kubectl get --raw /version --context=prod", "kubectl --cluster two get --raw /version",
		"kubectl --server " + two.url + " get --raw /version", "kubectl -s" + two.url + "/ get --raw /version", "kubectl -s=" + two.url + " get --raw /version",
		"KUBECONFIG=" + renamed + " kubectl get --raw /version", "kubectl --kubeconfig " + renamed + " get --raw /version",
		"OCLUSO_NO_INJECT=1 kubectl --context prod get --raw /version", "ocluso run --no-project -t X -- kubectl --context prod get --raw /version",
		"helm --kube-context prod list", "HELM_KUBECONTEXT=prod helm list", "helm --kube-apiserver " + two.url + " list", "KUBECONFIG=" + renamed + " helm list",
	} {
		out, errb, code := sh("CLAUDECODE=1", c)
		must(t, code != 0 && two.seen() == "" && !strings.Contains(out, "HELM RAN") && strings.Contains(errb, "off-limits"), "%s: %s %s", c, out, errb)
	}
	for _, c := range []string{"kubectl get --raw /version", "kubectl version --client", "helm list", "KUBECONFIG=/nope kubectl version --client"} {
		out, errb, code := sh("CLAUDECODE=1", c)
		must(t, code == 0, "%s: %s %s", c, out, errb)
	}
	out, errb, code = sh("X=1", "kubectl --context prod get --raw /version")
	must(t, code == 0 && two.seen() == "cert:cert-user", "a person: %s %s", out, errb)

	// With the login in ocluso, the full path does not help either.
	s.tw("", nil, "kube", "move", "--context", "prod", "--yes")
	two.seen()
	_, errb, code = s.run(s.home, "", s.env("CLAUDECODE=1"), filepath.Join(s.fakebin, "kubectl"), "--context", "prod", "get", "--raw", "/version")
	must(t, code != 0 && two.seen() == "" && strings.Contains(errb, "off-limits"), "full path: %s", errb)
	_, _, code = s.tw("", nil, "kube", "unprotect", "prod")
	_, errb, c2 := sh("CLAUDECODE=1", "kubectl --context prod get --raw /version")
	must(t, code == 0 && c2 == 0, "unprotect: %s", errb)
}

// kubectl -> aws eks get-token, with kubectl or aws linked to an AWS profile.
// The answer holds the session token in base64 and must not be masked.
func TestKubeWithEKS(t *testing.T) {
	s := newSandbox(t)
	realKubectl(t, s)
	one := fakeCluster(t)
	os.WriteFile(filepath.Join(s.fakebin, "aws"), []byte(`#!/bin/sh
case "$*" in
  *export-credentials*) echo '{"Version":1,"AccessKeyId":"ASIAFAKE","SecretAccessKey":"fake-secret-0123456789","SessionToken":"fake-session-0123456789abcdef","Expiration":"2030-01-01T00:00:00+00:00"}';;
  *"eks get-token"*) [ -n "$AWS_SESSION_TOKEN" ] || { echo "no credentials" >&2; exit 1; }
    t=$(printf 'https://sts?X-Amz-Security-Token=%s&x' "$AWS_SESSION_TOKEN" | base64 | tr -d '\n=')
    printf '{"kind":"ExecCredential","apiVersion":"client.authentication.k8s.io/v1beta1","status":{"token":"k8s-aws-v1.%s"}}\n' "$t";;
esac
`), 0o755)
	os.MkdirAll(filepath.Join(s.home, ".aws"), 0o700)
	os.WriteFile(filepath.Join(s.home, ".aws", "config"), []byte("[profile work]\nregion = eu-west-1\n"), 0o600)
	os.MkdirAll(filepath.Join(s.home, ".kube"), 0o700)
	os.WriteFile(filepath.Join(s.home, ".kube", "config"), []byte(fmt.Sprintf(`apiVersion: v1
kind: Config
clusters: [{name: eks, cluster: {server: %s, certificate-authority-data: %s}}]
contexts: [{name: eks, context: {cluster: eks, user: eks}}]
current-context: eks
users:
- name: eks
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1beta1
      command: aws
      args: [--region, eu-west-1, eks, get-token, --cluster-name, x]
`, one.url, one.ca)), 0o600)
	_, errb, code := s.tw("", nil, "add", "work-aws", "--aws-profile", "work")
	must(t, code == 0, "add: %s", errb)
	want := "k8s-aws-v1." + strings.TrimRight(base64.StdEncoding.EncodeToString([]byte("https://sts?X-Amz-Security-Token=fake-session-0123456789abcdef&x")), "=")
	path := "PATH=" + filepath.Join(s.home, ".config", "ocluso", "shims") + ":" + s.fakebin + ":/usr/bin:/bin"
	for _, cmds := range []string{"kubectl", "aws", "aws,kubectl"} {
		_, errb, code := s.tw("", nil, "edit", "work-aws", "--for", cmds)
		must(t, code == 0, "edit: %s", errb)
		for _, agent := range []string{"X=1", "CLAUDECODE=1"} {
			out, errb, code := s.run(s.home, "", s.env(path, agent), "/bin/sh", "-c", "kubectl get --raw /version")
			got := one.seen()
			must(t, code == 0 && got == want, "linked to %s: got %s: %s %s", cmds, got, out, errb)
		}
	}
	// A variable alone does not turn masking off.
	out, _, _ := s.run(s.home, "", s.env(path, "KUBERNETES_EXEC_INFO={}"), "/bin/sh", "-c", "aws eks get-token")
	must(t, strings.Contains(out, "[REDACTED:work-aws]"), "not masked: %s", out)
	b, _ := json.Marshal(s.list())
	must(t, strings.Contains(string(b), "work-aws"), "list")
}

// Copies in ~/.kube are named, never changed; Tailscale's stand-in token is
// not a login.
func TestKubeOtherFiles(t *testing.T) {
	s := newSandbox(t)
	realKubectl(t, s)
	one, two := fakeCluster(t), fakeCluster(t)
	tok, old := randomToken("tok-", 60), randomToken("tok-", 60)
	crt, key := clientCert(t)
	dir := filepath.Join(s.home, ".kube")
	os.MkdirAll(filepath.Join(dir, "cache", "discovery"), 0o700)
	// As `tailscale configure kubeconfig` writes it, beside a real login.
	conf := fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- cluster:
    server: https://k8s-proxy.example-tailnet.ts.net
  name: k8s-proxy.example-tailnet.ts.net
- cluster:
    certificate-authority-data: %s
    server: %s
  name: one
contexts:
- context:
    cluster: k8s-proxy.example-tailnet.ts.net
    user: tailscale-auth
  name: k8s-proxy.example-tailnet.ts.net
- context: {cluster: one, user: admin}
  name: dev
current-context: dev
users:
- name: admin
  user:
    token: %s
- name: tailscale-auth
  user:
    token: unused
`, one.ca, one.url, tok)
	backup := kubeConfig(one, two, old, crt, key)
	os.WriteFile(filepath.Join(dir, "config"), []byte(conf), 0o600)
	os.WriteFile(filepath.Join(dir, "config.bak"), []byte(backup), 0o600)
	os.WriteFile(filepath.Join(dir, "cache", "discovery", "config"), []byte(backup), 0o600)
	os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("users: see the wiki\n"), 0o600)

	out, errb, code := s.tw("", nil, "kube")
	must(t, code == 0 && strings.Count(out, "LOGIN IN PLAIN TEXT") == 1 && strings.Contains(out, "tailscale-auth               nothing to protect: Tailscale signs you in"), "status: %s %s", out, errb)
	must(t, strings.Contains(out, "~/.kube/config.bak           3 logins\n") && strings.Contains(out, "If it is an old copy, delete it: rm ~/.kube/config.bak\n") && !strings.Contains(out, "cache") && !strings.Contains(out, "notes"), "other files: %s", out)
	js, _, _ := s.tw("", nil, "kube", "--json")
	var m struct {
		Other []struct {
			File   string
			Users  []string
			Logins int
		} `json:"other_files"`
	}
	must(t, json.Unmarshal([]byte(js), &m) == nil && len(m.Other) == 1 && m.Other[0].Logins == 3 && strings.HasSuffix(m.Other[0].File, "/.kube/config.bak"), "json: %s", js)

	out, _, _ = s.run(s.home, "", s.env(), twBin, "report")
	must(t, strings.Contains(out, "~/.kube/config.bak           3 logins, not used by kubectl\n") && strings.Contains(out, "rm ~/.kube/config.bak") && strings.Contains(out, "~/.kube/config               admin\n"), "report: %s", out)
	js, _, _ = s.run(s.home, "", s.env(), twBin, "report", "--json")
	must(t, strings.Contains(js, `"note":"3 logins, not used by kubectl"`) && strings.Contains(js, `rm ~/.kube/config.bak","kubectl_reads":false`) && strings.Contains(js, `"names":["admin"],"keys":1,"kubectl_reads":true`) && !strings.Contains(js, "unused"), "report json: %s", js)

	out, _, _ = s.tw("", nil, "kube", "move", "--dry-run")
	must(t, strings.Contains(out, "~/.kube/config\n  admin ") && strings.Contains(out, "~/.kube/config.bak") && !strings.Contains(out, "tailscale-auth"), "dry run: %s", out)
	out, errb, code = s.tw("", nil, "kube", "move", "--yes")
	b, _ := os.ReadFile(filepath.Join(dir, "config.bak"))
	now, _ := os.ReadFile(filepath.Join(dir, "config"))
	must(t, code == 0 && strings.Contains(out, "stored as kube-admin") && string(b) == backup && strings.Contains(string(now), "    token: unused\n") && !strings.Contains(string(now), tok), "move: %s %s", out, errb)
	l := s.list()
	must(t, len(l.Tokens) == 1, "stored: %+v", l)
	for _, o := range s.outputs {
		must(t, !strings.Contains(o, tok) && !strings.Contains(o, old) && !strings.Contains(o, key), "a login was printed: %s", o)
	}
}

// Test clusters are one line in the plan; those that are gone may be taken
// out, with a copy of the file kept first.
func TestKubeTestClusters(t *testing.T) {
	s := newSandbox(t)
	realKubectl(t, s)
	one, two := fakeCluster(t), fakeCluster(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err == nil, "listen: %v", err)
	closed := "https://" + l.Addr().String()
	l.Close()
	crt, key := clientCert(t)
	tok := randomToken("tok-", 60)
	head := fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- cluster:
    certificate-authority-data: %s
    server: %s
  name: prod
- cluster:
    certificate-authority-data: %s
    server: %s
  name: kind-dev
`, two.ca, two.url, one.ca, one.url)
	oldCluster := fmt.Sprintf("- cluster:\n    certificate-authority-data: %s\n    server: %s\n  name: kind-old\n", one.ca, closed)
	mid := "- cluster:\n    server: https://kubernetes.docker.internal:6443\n  name: docker-desktop\n" +
		"- cluster:\n    server: " + closed + "\n  name: tunnel\n" +
		"contexts:\n- context: {cluster: prod, user: admin}\n  name: prod\n- context: {cluster: kind-dev, user: kind-dev}\n  name: kind-dev\n"
	oldContext := "- context: {cluster: kind-old, user: kind-old}\n  name: kind-old\n"
	rest := "- context: {cluster: docker-desktop, user: docker-desktop}\n  name: docker-desktop\n- context: {cluster: tunnel, user: admin}\n  name: tunnel\ncurrent-context: prod\n" +
		"users:\n- name: admin\n  user:\n    token: " + tok + "\n- name: kind-dev\n  user:\n    client-certificate-data: " + crt + "\n    client-key-data: " + key + "\n"
	oldUser := "- name: kind-old\n  user:\n    client-certificate-data: " + crt + "\n    client-key-data: " + key + "\n"
	tail := "- name: docker-desktop\n  user:\n    client-certificate-data: " + crt + "\n    client-key-data: " + key + "\n"
	orig := head + oldCluster + mid + oldContext + rest + oldUser + tail
	dir := filepath.Join(s.home, ".kube")
	conf := filepath.Join(dir, "config")
	os.MkdirAll(dir, 0o700)
	os.WriteFile(conf, []byte(orig), 0o600)
	read := func() string { b, _ := os.ReadFile(conf); return string(b) }

	// One line for the test clusters; a cluster through a tunnel is not one.
	out, errb, code := s.tw("", nil, "kube", "move", "--dry-run")
	must(t, code == 0 && strings.Contains(out, "  test clusters                3 logins, for docker-desktop, kind-dev, kind-old\n") && strings.Contains(out, "  admin                        for prod, tunnel\n"), "dry run: %s %s", out, errb)
	must(t, strings.Contains(out, "not running now: kind-old\n") && strings.Contains(out, "run ocluso kube move in a terminal") && read() == orig, "gone: %s", out)
	out, _, _ = s.tw("", nil, "kube", "move", "--yes", "--no-check", "--context", "prod", "--dry-run")
	must(t, !strings.Contains(out, "not running"), "--context: %s", out)

	// Taken out, the rest as it was; then the move itself is declined.
	out, code = s.tty("y\nn\n", "kube", "move")
	must(t, code != 0 && strings.Contains(out, "Taken out.") && strings.Contains(out, "2 logins, for docker-desktop, kind-dev"), "forget: %s", out)
	must(t, read() == head+mid+rest+tail, "file: %s", read())
	copies, _ := filepath.Glob(conf + ".before-ocluso-*")
	must(t, len(copies) == 1, "copies: %v", copies)
	b, _ := os.ReadFile(copies[0])
	fi, _ := os.Stat(copies[0])
	must(t, string(b) == orig && fi.Mode().Perm() == 0o600, "copy: %v", fi.Mode())
	out, _, _ = s.tw("", nil, "kube", "move", "--dry-run")
	must(t, !strings.Contains(out, "not running"), "again: %s", out)
	for _, o := range s.outputs {
		must(t, !strings.Contains(o, tok) && !strings.Contains(o, key), "a login was printed: %s", o)
	}
}
