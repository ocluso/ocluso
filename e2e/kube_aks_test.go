package e2e

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// aksLogin is what `az aks get-credentials` writes for a cluster without Entra
// sign-in: a certificate with an RSA key of 4096 bits, and a token beside it.
func aksLogin(t *testing.T, until time.Time) (crt, key, tok string) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 4096)
	must(t, err == nil, "key: %v", err)
	c := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "masterclient", Organization: []string{"system:masters"}}, NotBefore: time.Now().Add(-time.Hour), NotAfter: until}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &k.PublicKey, k)
	must(t, err == nil, "cert: %v", err)
	b := func(typ string, d []byte) string {
		return base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: d}))
	}
	return b("CERTIFICATE", der), b("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(k)), randomToken("", 128)
}

func TestKubeAKS(t *testing.T) {
	s := newSandbox(t)
	realKubectl(t, s)
	aks := fakeCluster(t)
	conf := filepath.Join(s.home, ".kube", "config")
	const user = "clusterUser_shop-rg_shop-az"
	const name = "kube-clusteruser-shop-rg-shop-az"
	write := func(crt, key, tok string) string {
		text := "apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority-data: " + aks.ca + "\n    server: " + aks.url + "\n  name: shop-az\ncontexts:\n- context:\n    cluster: shop-az\n    user: " + user +
			"\n  name: shop-az\ncurrent-context: shop-az\nkind: Config\npreferences: {}\nusers:\n- name: " + user + "\n  user:\n    client-certificate-data: " + crt + "\n    client-key-data: " + key + "\n    token: " + tok + "\n"
		s.write(conf, text)
		return text
	}
	boxes := func() []string {
		l, _ := filepath.Glob(filepath.Join(s.home, ".config", "ocluso", "keyfiles", "*"))
		return l
	}
	kubectl := func(env ...string) (string, string, int) {
		return s.run(s.home, "", s.env(env...), filepath.Join(s.fakebin, "kubectl"), "get", "--raw", "/version")
	}
	ends := time.Now().Add(400 * 24 * time.Hour)
	crt, key, tok := aksLogin(t, ends)
	write(crt, key, tok)

	out, errb, code := s.tw("", nil, "kube", "move", "--yes")
	must(t, code == 0 && strings.Contains(out, "stored as "+name) && strings.Contains(out, "signed in to shop-az"), "move: %s %s", out, errb)
	must(t, aks.seen() == "cert:masterclient+"+tok, "the cluster must get both, as before")
	must(t, len(boxes()) == 1, "boxes: %v", boxes())
	filepath.Walk(s.krDir, func(p string, fi os.FileInfo, err error) error {
		must(t, err == nil && (fi.IsDir() || fi.Size() < 1900), "too large for a Mac's keychain: %s", p)
		return nil
	})
	raw, _ := base64.StdEncoding.DecodeString(key)
	blk, _ := pem.Decode(raw)
	oneLine := base64.StdEncoding.EncodeToString(blk.Bytes)
	for _, v := range []string{tok, key, oneLine} {
		s.assertNoLeak(v)
	}

	// Only kubectl and the like get it, and an agent that is barred does not.
	_, errb, code = s.tw("", nil, "run", "-t", name, "--", "true")
	must(t, code != 0 && strings.Contains(errb, "Kubernetes login"), "run: %s", errb)
	_, errb, code = s.tw("x", nil, "rotate", name)
	must(t, code != 0 && strings.Contains(errb, "ocluso kube move"), "rotate: %s", errb)
	out, code = s.tty("", "copy", name)
	must(t, code != 0 && strings.Contains(out, "kube restore"), "copy: %s", out)
	for _, o := range [][]string{{"--keep-in", "1password"}, {"--from", "op://v/i/f"}} { // also where 1Password isn't installed
		_, errb, code = s.tw("", []string{"OCLUSO_OP=/nowhere/op"}, append([]string{"edit", name}, o...)...)
		must(t, code != 0 && strings.Contains(errb, "doesn't go with"), "%s: %s", o[0], errb)
	}
	_, errb, code = s.tw("", nil, "rm", name, "--yes")
	must(t, code != 0 && len(boxes()) == 1, "deleted the only copy: %s", errb)
	out, _, _ = s.tw("", nil, "list", "--json")
	must(t, strings.Contains(out, ends.UTC().Format("2006-01-02")), "its end date: %s", out)

	// A copy that lies about is recognised by its token.
	s.put(".zsh_history", "ls\ncurl -H 'Authorization: Bearer "+tok+"' x\n")
	out, _, _ = s.tw("", nil, "cleanup", "--dry-run")
	must(t, strings.Contains(out, "delete  1 entry from ~/.zsh_history  ("+name+")"), "cleanup: %s", out)
	os.Remove(filepath.Join(s.home, ".zsh_history"))

	// The same login again, then a new one: one key in ocluso, one box.
	moved := s.read(".kube/config")
	write(crt, key, tok)
	out, errb, code = s.tw("", nil, "kube", "move", "--yes")
	must(t, code == 0 && strings.Contains(out, "stored as "+name+"\n") && s.read(".kube/config") == moved && len(boxes()) == 1, "again: %s %s", out, errb)
	aks.seen()
	was := boxes()[0]
	crt2, key2, tok2 := aksLogin(t, ends.Add(24*time.Hour))
	second := write(crt2, key2, tok2)
	out, errb, code = s.tw("", nil, "kube", "move", "--yes")
	must(t, code == 0 && strings.Contains(out, "stored as "+name+"\n") && aks.seen() == "cert:masterclient+"+tok2, "renewed: %s %s", out, errb)
	must(t, len(boxes()) == 1 && boxes()[0] != was, "boxes: %v", boxes())
	out, _, _ = s.tw("", nil, "log", "--event", "rotate")
	must(t, strings.Contains(out, name), "log: %s", out)

	// A lost box is said to be, and nothing else is handed out.
	box := boxes()[0]
	os.Rename(box, box+".away")
	_, errb, code = kubectl()
	must(t, code != 0 && aks.seen() == "" && strings.Contains(errb, "cannot read "+name), "no box: %s", errb)
	out, _, _ = s.tw("", nil, "doctor")
	must(t, strings.Contains(out, "its login is missing"), "doctor: %s", out)
	os.Rename(box+".away", box)

	// Agents, if told so.
	s.tw("", nil, "edit", name, "--no-agents")
	_, errb, code = kubectl("CLAUDECODE=1")
	must(t, code != 0 && aks.seen() == "", "agent: %s", errb)

	// Back as it was, except for quotes around the values, and then nothing stays behind.
	out, code = s.tty("y\n", "kube", "restore", name)
	must(t, code == 0 && strings.ReplaceAll(s.read(".kube/config"), `"`, "") == second, "restore: %s", strings.ReplaceAll(out, tok2, "<token>"))
	_, errb, code = kubectl()
	must(t, code == 0 && aks.seen() == "cert:masterclient+"+tok2, "after restore: %s", errb)
	_, errb, code = s.tw("", nil, "rm", name, "--yes")
	must(t, code == 0 && len(boxes()) == 0, "rm: %s %v", errb, boxes())

	var v struct{ Users []map[string]any }
	out, _, _ = s.tw("", nil, "kube", "--json")
	must(t, json.Unmarshal([]byte(out), &v) == nil && len(v.Users) == 1 && v.Users[0]["status"] == "exposed", "status: %s", out)
}

// Halves and odd ones stay where they are.
func TestKubeAKSOdd(t *testing.T) {
	s := newSandbox(t)
	realKubectl(t, s)
	aks := fakeCluster(t)
	crt, key := clientCert(t)
	_, errb, code := s.tw("", []string{"KUBECONFIG=" + s.home + "/gone"}, "kube", "move", "--yes")
	must(t, code != 0 && strings.Contains(errb, "no kubeconfig file at ~/gone (from $KUBECONFIG)"), "no file: %s", errb)
	for what, user := range map[string]string{
		"half of a certificate login": "    client-certificate-data: " + crt + "\n    token: abcdefgh12345678\n",
		"several lines":               "    client-certificate-data: " + crt + "\n    client-key-data: " + key + "\n    token: \"abcdefgh\\n12345678\"\n",
		"setting username":            "    client-certificate-data: " + crt + "\n    client-key-data: " + key + "\n    token: abcdefgh12345678\n    username: x\n",
	} {
		text := "apiVersion: v1\nkind: Config\nclusters:\n- cluster:\n    certificate-authority-data: " + aks.ca + "\n    server: " + aks.url + "\n  name: c\ncontexts:\n- context:\n    cluster: c\n    user: u\n  name: c\ncurrent-context: c\nusers:\n- name: u\n  user:\n" + user
		s.write(filepath.Join(s.home, ".kube", "config"), text)
		out, _, _ := s.tw("", nil, "kube", "move", "--yes")
		if what == "setting username" {
			what = "user name and password"
		}
		must(t, strings.Contains(out, what) && strings.Contains(out, "Nothing to move") && s.read(".kube/config") == text, "%s: %s", what, out)
	}
}
