package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DeeAjayi/ocluso/internal/store"
)

func TestGitLeaks(t *testing.T) {
	for _, e := range []map[string]string{{"GIT_TRACE_REDACT": "0"}, {"GIT_TRACE_REDACT": "False"}, {"GIT_SSL_NO_VERIFY": "1"}, {"GIT_CONFIG_PARAMETERS": "'http.sslVerify'='false'"}} {
		if gitLeaks(func(k string) string { return e[k] }) == nil {
			t.Errorf("%v must be refused", e)
		}
	}
	if err := gitLeaks(func(k string) string { return map[string]string{"GIT_TRACE_CURL": "1", "GIT_TRACE_REDACT": "1"}[k] }); err != nil {
		t.Error(err)
	}
}

func TestGitSettings(t *testing.T) {
	const own, bad = "global\x00http.sslverify\nfalse\x00", "local\x00core.bare\nfalse\x00"
	for list, refuse := range map[string]bool{
		own: false,
		bad + "command\x00http.sslverify\nfalse\x00":                         true,
		bad + "local\x00http.https://github.com/.sslverify\n0\x00":           true,
		bad + "local\x00http.https://git.corp.example/.sslverify\nfalse\x00": false,
		bad + "command\x00http.sslverify\ntrue\x00":                          false,
		bad + "command\x00http.sslverify\x00":                                false, // no value means true
		bad + "worktree\x00http.sslcainfo\n/tmp/no-such-ca.pem\x00":          true,
		bad + "command\x00http.proxy\nhttp://proxy.example\x00":              false,
	} {
		if err := badSettings(list, false); (err != nil) != refuse {
			t.Errorf("%q: %v", list, err)
		}
	}
	if badSettings(own, true) == nil {
		t.Error("another file in place of ~/.gitconfig must not count as the user's choice")
	}
	if gitLeaks(func(k string) string { return map[string]string{"GIT_SSL_CAINFO": "/tmp/no-such-ca.pem"}[k] }) == nil {
		t.Error("GIT_SSL_CAINFO")
	}
	t.Setenv("GIT_CONFIG_COUNT", "1")
	t.Setenv("GIT_CONFIG_KEY_0", "http.sslVerify")
	t.Setenv("GIT_CONFIG_VALUE_0", "false")
	if gitSettings(func(string) string { return "" }) == nil {
		t.Error("GIT_CONFIG_COUNT")
	}
}

func TestDockerElsewhere(t *testing.T) {
	for line, refuse := range map[string]bool{
		"docker pull ghcr.io/a/b": false, "docker run img serve --host 0.0.0.0 -H x": false, "docker -l debug pull x": false, "docker run -c 512 x": false,
		"docker -H tcp://127.0.0.1:1 pull x": true, "docker -Htcp://127.0.0.1:1 pull x": true, "docker --host=tcp://127.0.0.1:1 pull x": true,
		"docker --debug --context evil pull x": true, "docker -l debug -c evil pull x": true, "docker --config /tmp/x pull x": true,
	} {
		if err := dockerElsewhere(strings.Fields(line)); (err != nil) != refuse {
			t.Errorf("%s: %v", line, err)
		}
	}
}

// Whatever the file looks like: either it is refused, or what stays is valid,
// has no secret, and goes back to what it was.
func TestCutLogin(t *testing.T) {
	const pass = "c2VjcmV0OnNlY3JldA=="
	for text, ok := range map[string]bool{
		`{"auths":{"ghcr.io":{"auth":"` + pass + `"}}}`: true,
		"{\n\t\"auths\": {\n\t\t\"a.io\": {},\n\t\t\"ghcr.io\": {\n\t\t\t\"auth\": \"" + pass + "\"\n\t\t},\n\t\t\"z.io\": {\"auth\": \"eA==\"}\n\t},\n\t\"credsStore\": \"\",\n\t\"n\": 1e400\n}\n": true,
		`{ "x" : [ {"auths":1} ] , "auths" : { "é\"}" : {} , "ghcr.io" : { "auth" : "` + pass + `" } } , "credHelpers" : { "q.io" : "pass" } }`:                                                      true,
		`{"credHelpers":{},"auths":{"ghcr.io":{"email":"a@b","auth":"` + pass + `"}}}`:                                                                                                               true,
		`{"credHelpers":{"ghcr.io":"x"},"auths":{"ghcr.io":{"auth":"` + pass + `"}}}`:                                                                                                                false, // somebody else's helper
		`{"auths":{"ghcr.io":{"auth":"` + pass + `"},"ghcr.io":{"auth":"` + pass + `"}}}`:                                                                                                            false,
		`{"auths":{"ghcr.io":{"auth":"` + pass + `"}},"Auths":{}}`:                                                                                                                                   false,
		`{"auths":{"ghcr.io":{"auth":"` + pass + `","password":"` + pass + `"}}}`:                                                                                                                    false, // twice
		`{"auths":{"ghcr.io":{"auth":"c2VjcmV0OnNlY3JldA\u003d="}}}`:                                                                                                                                 false, // written in another way
		"\ufeff" + `{"auths":{"ghcr.io":{"auth":"` + pass + `"}}}`:                                                                                                                                   false,
		`{"auths":[]}`: false, `[]`: false, ``: false, `{"auths":{"ghcr.io":{"auth":"` + pass + `"}}} x`: false,
	} {
		after, u, err := dockerCut("f", text, "ghcr.io", pass)
		if (err == nil) != ok {
			t.Errorf("%q: %v", text, err)
		}
		if err != nil {
			continue
		}
		b, _ := json.Marshal(u)
		if strings.Contains(after+string(b), pass) || !json.Valid([]byte(after)) || !strings.Contains(after, `"ghcr.io": "ocluso"`) {
			t.Errorf("%q became %q, undo %s", text, after, b)
		}
		var back store.LoginUndo
		_ = json.Unmarshal(b, &back)
		if was, ok := pasteLogin(after, pass, &back); !ok || was != text {
			t.Errorf("%q went back to %q", text, was)
		}
		if _, ok := pasteLogin(after+" ", pass, &back); ok {
			t.Error("a changed file must not be pasted into")
		}
	}
}

func TestLoginProvider(t *testing.T) {
	gitlab := "glpat-" + strings.Repeat("x", 20)
	if loginProvider("registry.gitlab.com", gitlab) != "gitlab" || loginProvider("registry.corp.example", gitlab) != "" || loginProvider("ghcr.io", "password") != "" {
		t.Error("a login may only be checked with the host it is for")
	}
}

// Fake files in the shape az writes them: MSAL's cache, az's own list of
// service principals, and ADAL's file from before az 2.30.
func TestAzureLogins(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("AZURE_CONFIG_DIR", "")
	d := filepath.Join(home, ".azure")
	_ = os.MkdirAll(d, 0o700)
	write := func(name, text string, mode os.FileMode) {
		if err := os.WriteFile(filepath.Join(d, name), []byte(text), mode); err != nil {
			t.Fatal(err)
		}
	}
	if len(azureLogins()) != 0 {
		t.Fatal("no files, no logins")
	}
	const app, cert = "11111111-2222-3333-4444-555555555555", "66666666-7777-8888-9999-000000000000"
	write("msal_token_cache.json", `{"AccessToken": {"a": {"credential_type": "AccessToken", "secret": "fake-access-1"}},
		"RefreshToken": {
			"uid.utid-login.microsoftonline.com-refreshtoken-04b07795-8ddb-461a-bbee-02f9e1bf7b46--": {"credential_type": "RefreshToken", "secret": "fake-refresh-1", "home_account_id": "uid.utid", "environment": "login.microsoftonline.com", "client_id": "04b07795-8ddb-461a-bbee-02f9e1bf7b46", "target": ""},
			"uid2.utid-login.microsoftonline.com-refreshtoken-04b07795-8ddb-461a-bbee-02f9e1bf7b46--": {"credential_type": "RefreshToken", "secret": "fake-refresh-2"},
			"gone": {"credential_type": "RefreshToken", "secret": ""}},
		"IdToken": {}, "Account": {}, "AppMetadata": {}}`, 0o600)
	write("service_principal_entries.json", `[{"client_id": "`+app+`", "tenant": "t", "client_secret": "fake-secret-1"},
		{"client_id": "`+cert+`", "tenant": "t", "certificate": "/Users/u/sp.pem"},
		{"client_id": "x y; rm -rf", "tenant": "t", "client_secret": "fake-secret-2"}]`, 0o644)
	write("accessTokens.json", `[{"tokenType": "Bearer", "accessToken": "fake-old-access", "refreshToken": "fake-old-refresh", "userId": "u@example.com"},
		{"servicePrincipalId": "`+app+`", "servicePrincipalTenant": "t", "accessToken": "fake-old-secret"}]`, 0o600)

	if n, s, o := len(azureSignIns()), len(azureSecrets()), azureLeftOver(); n != 2 || s != 2 || strings.Join(o, " ") != "fake-old-refresh fake-old-secret" {
		t.Errorf("counted %d sign-ins, %d secrets, left over %v", n, s, o)
	}
	var got []string
	for _, l := range azureLogins() {
		got = append(got, l.What)
		if l.Tool != loginAzure || l.State != "left" || len(l.Why) > 300 || strings.Contains(l.Why, "fake-") {
			t.Errorf("%+v", l)
		}
		if strings.HasPrefix(l.What, "service principal "+app) && !strings.Contains(l.Why, "az logout --username "+app) {
			t.Errorf("no command: %s", l.Why)
		}
	}
	if strings.Join(got, "|") != "Azure sign-ins|service principal "+app+"|service principal APP_ID|~/.azure/accessTokens.json" {
		t.Errorf("found %q", got)
	}
	_ = os.Chmod(d, 0o755) // a folder others may enter, as ~/.azure is
	if !othersCanReadIn(d, filepath.Join(d, "service_principal_entries.json")) || othersCanReadIn(d, filepath.Join(d, "msal_token_cache.json")) {
		t.Error("who can read them")
	}

	// Somewhere else, and a file that isn't JSON.
	t.Setenv("AZURE_CONFIG_DIR", t.TempDir())
	_ = os.WriteFile(azureFiles()[azureCache], []byte(`"RefreshToken": {"secret": "fake-refresh-3"`), 0o600)
	if len(azureLogins()) != 0 {
		t.Error("AZURE_CONFIG_DIR")
	}
}
