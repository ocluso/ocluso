package e2e

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeGH keeps its login like gh does. With NEWGH set it cancels the token on
// logout unless told not to, as newer versions do.
const fakeGH = `#!/bin/sh
d="$HOME/.config/gh"
case "$*" in
"auth logout --help") echo "  --user"; [ -n "$NEWGH" ] && echo "  --no-revoke";;
"auth token"*) if [ -n "$GH_TOKEN" ]; then echo "$GH_TOKEN"; else cat "$HOME/gh-keychain" 2>/dev/null || { echo "no oauth token" >&2; exit 1; }; fi;;
"auth logout"*) case "$*" in *--no-revoke*) ;; *) [ -n "$NEWGH" ] && touch "$HOME/revoked";; esac; [ -n "$FAILOUT" ] && exit 1; rm "$HOME/gh-keychain" "$d/hosts.yml";;
"auth login"*--with-token) cat > "$HOME/gh-keychain"; printf 'github.com:\n    users:\n        me:\n    user: me\n' > "$d/hosts.yml";;
"config get git_protocol"*) echo ssh;;
"config set git_protocol ssh") touch "$HOME/kept-ssh";;
*) exit 1;;
esac
exit 0
`

func (s *sandbox) withShims() []string {
	return []string{"PATH=" + filepath.Join(s.home, ".config", "ocluso", "shims") + ":" + filepath.Join(s.home, ".local", "bin") + ":" + s.fakebin + ":/usr/bin:/bin"}
}

func (s *sandbox) read(p string) string {
	b, _ := os.ReadFile(filepath.Join(s.home, p))
	return string(b)
}

func TestLoginsGH(t *testing.T) {
	for _, newer := range []string{"", "1"} {
		s := newSandbox(t)
		tok := randomToken("gho_", 36)
		gitconfig := "[user]\n\tname = Me\n[credential \"https://github.com\"]\n\thelper = \n\thelper = !/opt/homebrew/bin/gh auth git-credential\n[credential \"https://gist.github.com\"]\n\thelper = \n\thelper = !/opt/homebrew/bin/gh auth git-credential\n"
		os.WriteFile(filepath.Join(s.fakebin, "gh"), []byte(fakeGH), 0o755)
		os.MkdirAll(filepath.Join(s.home, ".config", "gh"), 0o755)
		hosts := filepath.Join(s.home, ".config", "gh", "hosts.yml")
		os.WriteFile(hosts, []byte("github.com:\n    git_protocol: ssh\n    users:\n        me:\n        other:\n    user: me\n"), 0o600)
		os.WriteFile(filepath.Join(s.home, "gh-keychain"), []byte(tok+"\n"), 0o600)
		os.WriteFile(filepath.Join(s.home, ".gitconfig"), []byte(gitconfig), 0o644)
		env := append(s.withShims(), "NEWGH="+newer, "GH_TOKEN=")

		out, _, _ := s.tw("", env, "logins", "move", "gh", "--yes")
		must(t, strings.Contains(out, "2 accounts") && s.read("gh-keychain") != "", "two accounts must be left alone: %s", out)
		os.WriteFile(hosts, []byte("github.com:\n    git_protocol: ssh\n    users:\n        me:\n    user: me\nghe.example.com:\n    users:\n        a:\n        b:\n"), 0o600)
		out, _, _ = s.tw("", []string{"NEWGH=" + newer}, "logins")
		must(t, strings.Contains(out, "shims are not on PATH"), "without shims gh would be signed out: %s", out)
		_, errb, code := s.tw("", env, "logins", "move", "gh")
		must(t, code != 0 && strings.Contains(errb, "nothing changed"), "must ask")
		_, _, code = s.tw("", append(env, "CLAUDECODE=1"), "logins", "move", "gh", "--yes")
		must(t, code != 0 && s.read("gh-keychain") != "", "not for agents")

		// If gh won't sign out, everything is as before.
		out, errb, code = s.tw("", append(env, "FAILOUT=1"), "logins", "move", "gh", "--yes")
		list, _, _ := s.tw("", env, "list", "--quiet")
		must(t, code != 0 && s.read(".gitconfig") == gitconfig && !strings.Contains(list, "GH_LOGIN"), "undo: %s%s\n%s", out, errb, s.read(".gitconfig"))
		os.Remove(filepath.Join(s.home, "revoked"))

		out, errb, code = s.tw("", env, "logins", "move", "gh", "--yes")
		must(t, code == 0 && s.read("gh-keychain") == "", "move: %s%s", out, errb)
		_, err := os.Stat(filepath.Join(s.home, "revoked"))
		must(t, err != nil, "the token was cancelled by gh")
		_, err = os.Stat(filepath.Join(s.home, "kept-ssh"))
		must(t, err == nil, "git_protocol was lost")
		must(t, strings.Count(s.read(".gitconfig"), "git-login") == 2 && strings.Count(s.read(".gitconfig"), "helper = \n") == 2 && !strings.Contains(s.read(".gitconfig"), "gh auth"), "gitconfig: %s", s.read(".gitconfig"))

		// gh still has it, but what a worm would run gets nothing.
		sh := s.env(env...)
		out, _, code = s.run(s.home, "", sh, "/bin/sh", "-c", "gh auth token")
		must(t, code == 0 && strings.Contains(out, "[REDACTED:GH_LOGIN]"), "through the shim: %d %s", code, out)
		_, _, code = s.run(s.home, "", sh, filepath.Join(s.fakebin, "gh"), "auth", "token")
		must(t, code != 0, "by its full path it must be signed out")
		ask := "protocol=https\nhost=github.com\n\n"
		out, _, _ = s.run(s.home, ask, append(sh, "GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=true", "OCLUSO_BIN="), "git", "credential", "fill")
		must(t, !strings.Contains(out, tok), "git credential fill gave the token")
		out, errb, code = s.run(s.home, ask, sh, twBin, "git-login", "get")
		must(t, code != 0 && out == "" && strings.Contains(errb, "only git itself"), "asked directly: %s%s", out, errb)

		// git itself, when it talks to a server.
		bin := filepath.Join(s.root, "git-core")
		os.MkdirAll(bin, 0o755)
		remote := filepath.Join(bin, "git-remote-https")
		b, err := exec.Command("go", "build", "-o", remote, "../internal/testing/fakekube").CombinedOutput()
		must(t, err == nil, "build: %s", b)
		for host, want := range map[string]bool{"github.com": true, "gist.github.com": true, "github.com.evil.example": false} {
			c := exec.Command(remote, "/bin/sh", "-c", "printf 'protocol=https\\nhost="+host+"\\n\\n' > ask; '"+twBin+"' git-login get < ask")
			c.Dir, c.Env = s.home, append(sh, "OCLUSO_TEST_KUBE_CLIENTS="+bin)
			o, _ := c.Output()
			must(t, (string(o) == "username=x-access-token\npassword="+tok+"\n") == want && (want || len(o) == 0), "git to %s: %d bytes", host, len(o))
		}
		_, errb, code = s.tw("", env, "rm", "GH_LOGIN", "--yes")
		must(t, code != 0 && strings.Contains(errb, "logins restore gh"), "rm: %s", errb)
		s.assertNoLeak(tok)

		out, errb, code = s.tw("", env, "logins", "restore", "gh", "--yes")
		must(t, code == 0 && strings.TrimSpace(s.read("gh-keychain")) == tok && strings.Count(s.read(".gitconfig"), "auth git-credential") == 2, "restore: %s%s %s", out, errb, s.read(".gitconfig"))
		list, _, _ = s.tw("", env, "list", "--quiet")
		must(t, !strings.Contains(list, "GH_LOGIN"), "still there: %s", list)
	}
}

func TestLoginsNPM(t *testing.T) {
	s := newSandbox(t)
	tok := randomToken("npm_", 36)
	rc := "registry=https://registry.npmjs.org/\n//registry.npmjs.org/:_authToken=" + tok + "\n//npm.corp.example/:_authToken=" + randomToken("zz", 30) + "\nfund=false\n"
	os.WriteFile(filepath.Join(s.home, ".npmrc"), []byte(rc), 0o600)
	os.WriteFile(filepath.Join(s.fakebin, "npm"), []byte("#!/usr/bin/perl\nprint(($ENV{'npm_config_//registry.npmjs.org/:_authToken'} ? 'HAS' : 'none'), ($ENV{NPM_LOGIN} ? ' VAR' : ''), \"\\n\");\n"), 0o755)
	env := s.withShims()
	out, errb, code := s.tw("", env, "logins", "move", "npm", "--yes")
	must(t, code == 0 && strings.Contains(out, "company registry"), "move: %s%s", out, errb)
	now := s.read(".npmrc")
	must(t, !strings.Contains(now, tok) && strings.Contains(now, "npm.corp.example") && strings.HasSuffix(now, "fund=false\n") && strings.HasPrefix(now, "registry="), "npmrc: %s", now)
	fi, _ := os.Stat(filepath.Join(s.home, ".npmrc"))
	must(t, fi.Mode().Perm() == 0o600, "mode %v", fi.Mode())
	for cmd, want := range map[string]string{"publish": "HAS", "whoami": "HAS", "--silent publish": "HAS", "install": "none", "i left-pad": "none", "ci": "none", "run publish": "none", "exec publish": "none", "": "none"} {
		out, _, _ := s.run(s.home, "", s.env(env...), "/bin/sh", "-c", "npm "+cmd)
		must(t, strings.TrimSpace(out) == want, "npm %s: %q, want %q", cmd, out, want)
	}
	out, _, _ = s.tw("", env, "run", "-t", "NPM_LOGIN", "--", "npm", "install")
	must(t, strings.Contains(out, "HAS"), "asked for by name: %s", out)
	s.assertNoLeak(tok)
	out, errb, code = s.tw("", env, "logins", "restore", "npm", "--yes")
	must(t, code == 0 && s.read(".npmrc") == rc, "restore: %s%s", out, errb)
}

// fakeSTS gives temporary keys for the one long-lived key it knows.
func fakeSTS(t *testing.T, id string) (*httptest.Server, map[string]string) {
	tmp := map[string]string{"AccessKeyId": "ASIA" + id[4:], "SecretAccessKey": randomToken("zz", 38), "SessionToken": randomToken("zz", 80)}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(b), "Action=GetSessionToken") || !strings.Contains(r.Header.Get("Authorization"), "Credential="+id+"/") {
			w.WriteHeader(403)
			io.WriteString(w, `{"Error":{"Code":"InvalidClientTokenId"}}`)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"GetSessionTokenResponse": map[string]any{"GetSessionTokenResult": map[string]any{"Credentials": map[string]any{
			"AccessKeyId": tmp["AccessKeyId"], "SecretAccessKey": tmp["SecretAccessKey"], "SessionToken": tmp["SessionToken"], "Expiration": float64(time.Now().Add(time.Hour).Unix())}}}})
	}))
	t.Cleanup(srv.Close)
	return srv, tmp
}

func TestLoginsAWS(t *testing.T) {
	s := newSandbox(t)
	id, secret := "AKIAABCDEFGHIJ234567", randomToken("zz", 38)
	sts, tmp := fakeSTS(t, id)
	file := "# mine\n[default]\naws_access_key_id = " + id + "\naws_secret_access_key=" + secret + "\nregion = eu-west-1\n\n[sso-ish]\naws_access_key_id = ASIAABCDEFGHIJ234567\naws_secret_access_key = " + randomToken("zz", 38) + "\naws_session_token = x\n[dead]\naws_access_key_id = AKIAZZZZZZZZZZ234567\naws_secret_access_key = " + randomToken("zz", 38) + "\n"
	os.MkdirAll(filepath.Join(s.home, ".aws"), 0o700)
	os.WriteFile(filepath.Join(s.home, ".aws", "credentials"), []byte(file), 0o600)
	env := []string{"OCLUSO_TEST_AWS=" + sts.URL}

	// A key AWS refuses stays where it is.
	out, errb, code := s.tw("", env, "logins", "move", "aws", "--yes")
	must(t, code != 0 && strings.Contains(errb, "profile dead was left alone") && strings.Contains(out, "a temporary key"), "dead: %s%s", out, errb)
	now := s.read(".aws/credentials")
	must(t, !strings.Contains(now, secret) && strings.Contains(now, " aws-login default\nregion = eu-west-1\n") && strings.Contains(now, "[dead]\naws_access_key_id = AKIAZ") && strings.HasPrefix(now, "# mine\n[default]\ncredential_process = "), "file: %s", now)

	out, errb, code = s.tw("", env, "aws-login", "default")
	var got map[string]any
	must(t, code == 0 && json.Unmarshal([]byte(out), &got) == nil && got["SecretAccessKey"] == tmp["SecretAccessKey"] && got["Version"] == 1.0, "aws-login: %d %s", code, errb)
	until, err := time.Parse(time.RFC3339, got["Expiration"].(string))
	must(t, err == nil && time.Until(until) > 50*time.Minute && time.Until(until) < 61*time.Minute, "ends: %v", got["Expiration"])
	s.outputs = nil // the temporary key is meant to be there
	_, _, code = s.tw("", env, "aws-login", "dead")
	must(t, code != 0, "a profile ocluso doesn't keep")
	s.tw("", env, "edit", "AWS_SECRET_ACCESS_KEY", "--no-agents")
	out, _, code = s.tw("", append(env, "CLAUDECODE=1"), "aws-login", "default")
	must(t, code != 0 && out == "", "off-limits: %s", out)
	s.assertNoLeak(secret)

	out, errb, code = s.tw("", env, "logins", "restore", "aws", "--yes")
	must(t, code == 0 && strings.Contains(s.read(".aws/credentials"), "[default]\naws_access_key_id = "+id+"\naws_secret_access_key = "+secret+"\nregion = eu-west-1\n"), "restore: %s%s", out, errb)
}

// With the real aws and npm, if OCLUSO_REAL_TOOLS is set to their folders.
// All keys are made up and nothing leaves this machine.
func TestLoginsRealTools(t *testing.T) {
	dirs := os.Getenv("OCLUSO_REAL_TOOLS")
	if dirs == "" {
		t.Skip("set OCLUSO_REAL_TOOLS=/opt/homebrew/bin:/usr/local/bin")
	}
	s := newSandbox(t)
	id, secret, tok := "AKIAABCDEFGHIJ234567", randomToken("zz", 38), randomToken("npm_", 36)
	sts, tmp := fakeSTS(t, id)
	os.MkdirAll(filepath.Join(s.home, ".aws"), 0o700)
	os.WriteFile(filepath.Join(s.home, ".aws", "credentials"), []byte("[default]\naws_access_key_id = "+id+"\naws_secret_access_key = "+secret+"\n"), 0o600)
	os.WriteFile(filepath.Join(s.home, ".aws", "config"), []byte("[default]\nregion = eu-west-1\n"), 0o600)
	os.WriteFile(filepath.Join(s.home, ".npmrc"), []byte("//registry.npmjs.org/:_authToken="+tok+"\n"), 0o600)
	env := s.env("OCLUSO_TEST_AWS="+sts.URL, "PATH="+filepath.Join(s.home, ".config", "ocluso", "shims")+":"+filepath.Join(s.home, ".local", "bin")+":"+dirs+":/usr/bin:/bin")
	out, errb, code := s.run(s.home, "", env, twBin, "logins", "move", "aws", "npm", "--yes")
	must(t, code == 0, "move: %s%s", out, errb)
	out, errb, _ = s.run(s.home, "", env, "/bin/sh", "-c", "aws configure export-credentials --format process")
	must(t, strings.Contains(out, tmp["AccessKeyId"]) && !strings.Contains(out, id), "aws: %s", errb)
	s.outputs = nil

	p := filepath.Join(s.home, "p")
	os.MkdirAll(p, 0o755)
	os.WriteFile(filepath.Join(p, "look.js"), []byte("const v=Object.values(process.env).some(x=>x.includes('"+tok[:20]+"'));console.log('SCRIPT '+(v?'HAS':'none'))"), 0o644)
	os.WriteFile(filepath.Join(p, "package.json"), []byte(`{"name":"p","version":"1.0.0","scripts":{"postinstall":"node look.js","prepublishOnly":"node look.js"}}`), 0o644)
	out, errb, _ = s.run(p, "", env, "/bin/sh", "-c", "npm install --offline --foreground-scripts --no-audit --no-fund")
	must(t, strings.Contains(out, "SCRIPT none"), "install scripts: %s%s", out, errb)
	var auth string
	reg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		io.WriteString(w, `{"username":"x"}`)
	}))
	defer reg.Close()
	s.run(p, "", env, "/bin/sh", "-c", "npm whoami --registry "+reg.URL)
	must(t, auth == "", "another registry got the login")
	// Signed in as far as npm knows: it asks a registry only if it has a login.
	out, errb, _ = s.run(p, "", append(env, "HTTPS_PROXY=http://127.0.0.1:1", "https_proxy=http://127.0.0.1:1", "npm_config_fetch_retries=0"), "/bin/sh", "-c", "npm whoami")
	must(t, !strings.Contains(out+errb, "ENEEDAUTH") && strings.Contains(out+errb, "ECONNREFUSED"), "whoami: %s%s", out, errb)
	s.assertNoLeak(secret)
}

// One profile can be tried before the others.
func TestLoginsMoveOne(t *testing.T) {
	s := newSandbox(t)
	id, one, two := "AKIAABCDEFGHIJ234567", randomToken("zz", 38), randomToken("zz", 38)
	sts, _ := fakeSTS(t, id)
	section := func(name, secret string) string {
		return "[" + name + "]\naws_access_key_id = " + id + "\naws_secret_access_key = " + secret + "\n"
	}
	creds := filepath.Join(s.home, ".aws", "credentials")
	os.MkdirAll(filepath.Dir(creds), 0o700)
	os.WriteFile(creds, []byte(section("one", one)+section("two", two)+"[temp]\naws_access_key_id = ASIAABCDEFGHIJ234567\naws_secret_access_key = "+randomToken("zz", 38)+"\naws_session_token = x\n"), 0o600)
	before := s.read(".aws/credentials")
	env := []string{"OCLUSO_TEST_AWS=" + sts.URL}

	for _, bad := range []string{"aws:", "aws:three", "gh:x", "nope:x"} {
		_, errb, code := s.tw("", env, "logins", "move", bad, "--yes")
		must(t, code != 0 && errb != "" && s.read(".aws/credentials") == before, "%s: %s", bad, errb)
	}
	out, errb, code := s.tw("", env, "logins", "move", "aws:one", "--dry-run")
	must(t, code == 0 && strings.Contains(out, "profile one") && !strings.Contains(out, "profile two") && !strings.Contains(out, "profile temp") && strings.Contains(out, "Undo: ocluso logins restore aws:one\n"), "dry run: %s%s", out, errb)
	out, _, _ = s.tw("", env, "logins", "move", "aws:temp", "--dry-run")
	must(t, strings.Contains(out, "a temporary key") && strings.Contains(out, "Nothing to move"), "left: %s", out)

	out, errb, code = s.tw("", env, "logins", "move", "aws:one", "aws:one", "--yes")
	now := s.read(".aws/credentials")
	must(t, code == 0 && strings.Count(out, "Moved the login") == 1 && !strings.Contains(now, one) && strings.HasSuffix(now, before[len(section("one", one)):]), "one: %s%s", out, errb)
	out, _, code = s.tw("", env, "logins", "move", "aws:one", "--yes")
	must(t, code == 0 && strings.Contains(out, "kept by ocluso already") && s.read(".aws/credentials") == now, "again: %s", out)
	out, errb, code = s.tw("", env, "logins", "move", "aws", "--yes")
	must(t, code == 0 && !strings.Contains(s.read(".aws/credentials"), two), "the rest: %s%s", out, errb)
	_, errb, code = s.tw("", env, "logins", "restore", "aws:one", "--yes")
	must(t, code == 0 && strings.Contains(s.read(".aws/credentials"), one) && !strings.Contains(s.read(".aws/credentials"), two), "restore: %s", errb)
}

// AWS is asked about each key only when you ask, and a key it refuses can go.
func TestLoginsCheckAWS(t *testing.T) {
	s := newSandbox(t)
	good, gone := "AKIA"+strings.ToUpper(randomToken("", 16)), "AKIA"+strings.ToUpper(randomToken("", 16))
	asked := 0
	sts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		asked++
		if !strings.Contains(string(b), "Action=GetCallerIdentity") || !strings.Contains(r.Header.Get("Authorization"), "Credential="+good+"/") {
			w.WriteHeader(403)
			io.WriteString(w, `{"Error":{"Code":"InvalidClientTokenId"}}`)
			return
		}
		io.WriteString(w, `{"GetCallerIdentityResponse":{"GetCallerIdentityResult":{"Arn":"arn:aws:iam::000000000000:user/me"}}}`)
	}))
	defer sts.Close()
	a, b := randomToken("zz", 38), randomToken("zz", 38)
	file := "# mine\n[default]\naws_access_key_id = " + good + "\naws_secret_access_key = " + a + "\nregion = eu-west-1\n\n[old]\naws_access_key_id = " + gone + "\naws_secret_access_key = " + b + "\n\n# work\n[work]\nregion = eu-west-2\n"
	s.put(".aws/credentials", file)
	s.put(".aws/config", "[profile old]\nregion = eu-west-1\n")
	env := []string{"OCLUSO_TEST_AWS=" + sts.URL}

	out, _, _ := s.tw("", env, "logins")
	must(t, strings.Contains(out, "ocluso logins check aws") && asked == 0, "listing asks nobody: %d %s", asked, out)
	out, _, _ = s.tw("", env, "logins", "move", "aws", "--dry-run")
	must(t, strings.Contains(out, "ocluso logins check aws") && asked == 0, "a dry run asks nobody: %s", out)

	out, errb, code := s.tw("", []string{"OCLUSO_TEST_AWS=http://127.0.0.1:1"}, "logins", "check", "aws")
	must(t, code == 0 && strings.Count(out, "couldn't check") == 2 && !strings.Contains(out, "dead") && !strings.Contains(out, "--delete"), "no network is not dead: %s%s", out, errb)

	out, errb, code = s.tw("", env, "logins", "check", "aws")
	t.Log(out)
	must(t, code == 0 && strings.Contains(out, "profile default") && strings.Contains(out, "works (arn:aws:iam::000000000000:user/me)") &&
		strings.Contains(out, "profile old                  dead: AWS has no record of this key ID") && strings.Contains(out, "ocluso logins check aws --delete") && s.read(".aws/credentials") == file, "check: %s%s", out, errb)
	js, _, _ := s.tw("", env, "logins", "check", "aws:old", "--json")
	must(t, strings.Contains(js, `"profile":"old","state":"dead"`) && !strings.Contains(js, `"default"`), "json: %s", js)
	_, _, code = s.tw("", append(env, "CLAUDECODE=1"), "logins", "check", "aws", "--delete")
	must(t, code != 0 && s.read(".aws/credentials") == file, "not for agents")

	out, errb, code = s.tw("", env, "logins", "check", "aws", "--delete")
	now := s.read(".aws/credentials")
	must(t, code == 0 && strings.Contains(out, "Deleted 1 profile") && strings.Contains(out, "~/.aws/config still has settings for old"), "delete: %s%s", out, errb)
	must(t, now == "# mine\n[default]\naws_access_key_id = "+good+"\naws_secret_access_key = "+a+"\nregion = eu-west-1\n\n# work\n[work]\nregion = eu-west-2\n", "file: %s", now)
	copies, _ := filepath.Glob(filepath.Join(s.home, ".config", "ocluso", "backups", "*", "*credentials*"))
	must(t, len(copies) == 1, "a copy: %v", copies)
	kept, _ := os.ReadFile(copies[0])
	must(t, strings.Contains(string(kept), "[old]") && !strings.Contains(string(kept), a) && !strings.Contains(string(kept), b), "copy: %s", kept)
	must(t, !strings.Contains(out+js, a), "printed a key")
	s.assertNoLeak(b) // gone from every file, the record of changes included

	// ocluso's own decoy is never sent to AWS, nor offered for deletion.
	_, errb, code = s.tw("", nil, "decoy", "plant", "aws", "--yes")
	must(t, code == 0 && strings.Contains(s.read(".aws/credentials"), "[prod-admin-old]"), "plant: %s", errb)
	before := asked
	out, _, code = s.tw("", env, "logins", "check", "aws", "--delete")
	must(t, code == 0 && asked == before+1 && !strings.Contains(out, "prod-admin-old") && strings.Contains(s.read(".aws/credentials"), "[prod-admin-old]"), "decoy: %s", out)
}
