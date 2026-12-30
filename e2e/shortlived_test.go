package e2e

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestShortLivedAWS(t *testing.T) {
	s := newSandbox(t)
	id, secret := "AKIAABCDEFGHIJ234567", randomToken("zz", 38)
	sts, tmp := fakeSTS(t, id)
	env := []string{"OCLUSO_TEST_AWS=" + sts.URL}
	s.tw(id, nil, "add", "AWS_ACCESS_KEY_ID", "--for", "apicall")
	s.tw(secret, nil, "add", "AWS_SECRET_ACCESS_KEY", "--for", "apicall")
	script := `[ "$AWS_SECRET_ACCESS_KEY" = "` + tmp["SecretAccessKey"] + `" ] && [ "$AWS_SESSION_TOKEN" = "` + tmp["SessionToken"] + `" ] && [ "$AWS_ACCESS_KEY_ID" = "` + tmp["AccessKeyId"] + `" ] && echo TEMP; [ "$AWS_SECRET_ACCESS_KEY" = "` + secret + `" ] && echo REAL; echo "s=$AWS_SESSION_TOKEN"`
	run := []string{"run", "-t", "AWS_ACCESS_KEY_ID", "-t", "AWS_SECRET_ACCESS_KEY", "--", "sh", "-c", script}
	out, _, _ := s.tw("", env, run...)
	must(t, strings.Contains(out, "REAL"), "off by default: %s", out)
	_, errb, code := s.tw("", nil, "edit", "AWS_SECRET_ACCESS_KEY", "--short-lived")
	must(t, code == 0, "edit: %s", errb)
	out, errb, _ = s.tw("", env, run...)
	must(t, strings.Contains(out, "TEMP") && !strings.Contains(out, "REAL") && strings.Contains(out, "s=[REDACTED"), "temporary: %s%s", out, errb)

	// Half a key, or AWS not answering: the real one is never the way out.
	_, errb, code = s.tw("", env, "run", "-t", "AWS_SECRET_ACCESS_KEY", "--", "sh", "-c", script)
	must(t, code != 0 && strings.Contains(errb, "both halves"), "half: %s", errb)
	down := []string{"OCLUSO_TEST_AWS=http://127.0.0.1:1"}
	out, errb, code = s.tw("", down, run...)
	must(t, code != 0 && out == "", "down: %s%s", out, errb)
	os.WriteFile(filepath.Join(s.fakebin, "apicall"), []byte("#!/bin/sh\n"+script+"\necho \"secret:${AWS_SECRET_ACCESS_KEY:+set} id:${AWS_ACCESS_KEY_ID:+set}\"\n"), 0o755)
	out, errb, code = s.tw("", down, "shim-exec", "apicall")
	must(t, code != 0 && out == "" && strings.Contains(errb, "not injected"), "shim: %d %s%s", code, out, errb)
	s.tw("", nil, "shims", "optional", "apicall")
	out, errb, _ = s.tw("", down, "shim-exec", "apicall")
	must(t, strings.Contains(out, "secret: id:\n") && strings.Contains(errb, "not injected"), "shim, optional: %s%s", out, errb)
	out, _, _ = s.tw("", env, "shim-exec", "apicall")
	must(t, strings.Contains(out, "TEMP"), "shim: %s", out)
	s.tw(randomToken("zz", 30), nil, "add", "OTHER")
	_, _, code = s.tw("", nil, "edit", "OTHER", "--short-lived")
	must(t, code != 0, "only for AWS keys")
}

func TestShortLivedGitHubApp(t *testing.T) {
	s := newSandbox(t)
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	os.MkdirAll(filepath.Join(s.home, "Downloads"), 0o755)
	pemFile := filepath.Join(s.home, "Downloads", "my-app.2026-12-08.private-key.pem")
	os.WriteFile(pemFile, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0o600)
	var last, body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.Split(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), ".")
		sum := sha256.Sum256([]byte(p[0] + "." + p[1]))
		sig, _ := base64.RawURLEncoding.DecodeString(p[len(p)-1])
		claims, _ := base64.RawURLEncoding.DecodeString(p[1])
		if rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, sum[:], sig) != nil || !strings.Contains(string(claims), `"iss":"12345"`) {
			w.WriteHeader(401)
			return
		}
		switch r.Method + r.URL.Path {
		case "GET/repos/acme/shop/installation", "GET/users/me/installation":
			io.WriteString(w, `{"id":77}`)
		case "POST/app/installations/77/access_tokens":
			b, _ := io.ReadAll(r.Body)
			body, last = string(b), randomToken("ghs_", 36)
			w.WriteHeader(201)
			json.NewEncoder(w).Encode(map[string]string{"token": last})
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	env := []string{"OCLUSO_TEST_GITHUB=" + srv.URL}
	out, errb, code := s.tw("", nil, "keep", pemFile, "--yes", "--name", "MY_APP")
	must(t, code == 0, "keep: %s%s", out, errb)
	out, errb, code = s.tw("", env, "add", "GITHUB_TOKEN", "--from", "github-app://12345/MY_APP/acme/shop", "--for", "apicall")
	must(t, code == 0 && strings.Contains(out, "ends by itself") && body == `{"repositories":["shop"]}`, "add: %s%s %s", out, errb, body)
	first := last
	// An agent may use the token it makes, not the app's key.
	out, errb, _ = s.tw("", append(env, "CLAUDECODE=1"), "run", "-t", "GITHUB_TOKEN", "--", "sh", "-c", `echo "t=$GITHUB_TOKEN" len=${#GITHUB_TOKEN}`)
	must(t, strings.Contains(out, "t=[REDACTED:GITHUB_TOKEN] len=40") && last != first, "run: %s%s", out, errb)
	_, _, code = s.tw("", append(env, "CLAUDECODE=1"), "run", "-t", "MY_APP", "--", "true")
	must(t, code != 0, "the app's key is off-limits")
	out, _, code = s.tw("", env, "check", "GITHUB_TOKEN")
	must(t, code == 0 && strings.Contains(out, "new short-lived key"), "check: %s", out)
	out, _, _ = s.tw("", env, "log", "--event", "rotate")
	must(t, !strings.Contains(out, "GITHUB_TOKEN"), "a new one each time is not a rotation: %s", out)
	_, errb, code = s.tw("", env, "add", "X", "--from", "github-app://12345/MY_APP/nobody/shop")
	must(t, code != 0 && strings.Contains(errb, "not installed for nobody/shop"), "other repo: %s", errb)

	// A repository can't ask for such a key.
	repo := filepath.Join(s.home, "repo")
	os.MkdirAll(repo, 0o755)
	os.WriteFile(filepath.Join(repo, ".ocluso.toml"), []byte("tokens = [\"T\"]\n[from]\nT = \"github-app://12345/MY_APP/acme/shop\"\n"), 0o644)
	_, errb, code = s.run(repo, "", s.env(env...), twBin, "trust", "--yes")
	must(t, code != 0, "trust: %s", errb)
}

func TestShortLivedGoogle(t *testing.T) {
	s := newSandbox(t)
	v := randomToken("ya29.", 60)
	os.WriteFile(filepath.Join(s.fakebin, "gcloud"), []byte("#!/bin/sh\n[ \"$*\" = \"auth print-access-token --quiet me@example.com\" ] && echo "+v+"\n"), 0o755)
	out, errb, code := s.tw("", nil, "add", "GOOGLE_OAUTH_ACCESS_TOKEN", "--from", "gcloud://me@example.com")
	must(t, code == 0, "add: %s%s", out, errb)
	out, _, _ = s.tw("", nil, "run", "-t", "GOOGLE_OAUTH_ACCESS_TOKEN", "--", "sh", "-c", `echo "t=$GOOGLE_OAUTH_ACCESS_TOKEN"`)
	must(t, strings.Contains(out, "t=[REDACTED:GOOGLE_OAUTH_ACCESS_TOKEN]"), "run: %s", out)
	_, _, code = s.tw("", nil, "add", "Y", "--from", "gcloud://--help")
	must(t, code != 0, "an option is not an account")
}

// az's sign-in makes a token for the hour each time a command needs one.
func TestShortLivedAzure(t *testing.T) {
	s := newSandbox(t)
	calls := filepath.Join(s.root, "az-calls")
	n := filepath.Join(s.root, "az-n")
	script := `echo "$*" >> '` + calls + `'
[ "$1 $2" = "account get-access-token" ] || exit 2
echo x >> '` + n + `'
printf '{"accessToken":"eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.%s.sig%s","expires_on":1900000000,"tokenType":"Bearer"}\n' "$(wc -l < '` + n + `' | tr -d ' ')" "` + randomToken("", 20) + `"
`
	os.WriteFile(filepath.Join(s.fakebin, "az"), []byte("#!/bin/sh\n"+script), 0o755)
	out, errb, code := s.tw("", nil, "add", "AZURE_ACCESS_TOKEN", "--from", "azure://arm?tenant=contoso.onmicrosoft.com")
	must(t, code == 0, "add: %s%s", out, errb)
	for i := 0; i < 2; i++ {
		out, _, _ = s.tw("", nil, "run", "-t", "AZURE_ACCESS_TOKEN", "--", "sh", "-c", `echo "t=$AZURE_ACCESS_TOKEN"`)
		must(t, strings.Contains(out, "t=[REDACTED:AZURE_ACCESS_TOKEN]"), "run: %s", out)
	}
	b, _ := os.ReadFile(calls)
	must(t, strings.Count(string(b), "account get-access-token --resource-type arm --tenant contoso.onmicrosoft.com --output json --only-show-errors") >= 2, "az was not asked each time: %s", b)
	out, _, _ = s.tw("", nil, "sources")
	must(t, strings.Contains(out, "azure://arm") && strings.Contains(out, "azurerm and az itself can't use"), "sources: %s", out)
	for _, bad := range []string{"azure://--help", "azure://arm?tenant=a;b", "azure://anything"} {
		_, _, code = s.tw("", nil, "add", "Y", "--from", bad)
		must(t, code != 0, "%s was taken", bad)
	}
}
