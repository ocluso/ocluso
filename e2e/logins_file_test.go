package e2e

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// client builds a program called name. It runs a script whose last command
// has it as its parent.
func (s *sandbox) client(name string) func(env []string, script string) (string, string, int) {
	s.t.Helper()
	p := filepath.Join(s.root, "clients", name)
	b, err := exec.Command("go", "build", "-o", p, "../internal/testing/fakekube").CombinedOutput()
	must(s.t, err == nil, "build: %s", b)
	return func(env []string, script string) (string, string, int) {
		return s.run(s.home, "", append(env, "OCLUSO_TEST_KUBE_CLIENTS="+filepath.Dir(p)), p, "/bin/sh", "-c", script)
	}
}

func (s *sandbox) writeMode(p, text string, mode os.FileMode) {
	p = filepath.Join(s.home, p)
	os.MkdirAll(filepath.Dir(p), 0o755)
	must(s.t, os.WriteFile(p, []byte(text), mode) == nil && os.Chmod(p, mode) == nil, "write %s", p)
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func TestLoginsDocker(t *testing.T) {
	s := newSandbox(t)
	hub, ghcr, next := randomToken("dckr_pat_", 27), randomToken("ghp_", 36), randomToken("ghp_", 36)
	conf := "{\n\t\"auths\": {\n\t\t\"1.dkr.ecr.eu-west-1.amazonaws.com\": {\n\t\t\t\"auth\": \"" + b64("AWS:ends-by-itself") + "\"\n\t\t},\n\t\t\"ghcr.io\": {\n\t\t\t\"auth\": \"" + b64("me:"+ghcr) +
		"\"\n\t\t},\n\t\t\"https://index.docker.io/v1/\": {\n\t\t\t\"auth\": \"" + b64("me:"+hub) + "\"\n\t\t},\n\t\t\"https://old.example/v1/\": {\n\t\t\t\"auth\": \"" + b64("me:oldpassword") +
		"\"\n\t\t},\n\t\t\"corp.example\": {\n\t\t\t\"auth\": \"" + b64("me:leftover") + "\"\n\t\t}\n\t},\n\t\"credHelpers\": {\n\t\t\"corp.example\": \"pass\"\n\t},\n\t\"currentContext\": \"colima\"\n}"
	s.writeMode("dotfiles/docker.json", conf, 0o640)
	os.MkdirAll(filepath.Join(s.home, ".docker"), 0o700)
	os.Symlink("../dotfiles/docker.json", filepath.Join(s.home, ".docker", "config.json"))
	env := s.withShims()

	out, _, _ := s.tw("", nil, "logins")
	must(t, strings.Contains(out, "shims are not on PATH"), "docker could not find the helper: %s", out)
	out, errb, code := s.tw("", env, "logins", "move", "docker", "--dry-run")
	must(t, code == 0 && s.read(".docker/config.json") == conf && strings.Count(out, "moves to ocluso") == 2 && strings.Contains(out, "ends by itself") && strings.Contains(out, "(pass)") && strings.Contains(out, "unusual address"), "dry run: %s%s", out, errb)
	_, _, code = s.tw("", append(env, "CLAUDECODE=1"), "logins", "move", "docker", "--yes")
	must(t, code != 0 && s.read(".docker/config.json") == conf, "not for agents")

	// A file that can't be written: everything is as before.
	os.Chmod(filepath.Join(s.home, "dotfiles"), 0o555)
	_, errb, code = s.tw("", env, "logins", "move", "docker", "--yes")
	os.Chmod(filepath.Join(s.home, "dotfiles"), 0o755)
	list, _, _ := s.tw("", env, "list", "--quiet")
	helper := filepath.Join(s.home, ".config", "ocluso", "shims", "docker-credential-ocluso")
	_, err := os.Stat(helper)
	must(t, code != 0 && !strings.Contains(list, "DOCKER") && err != nil && s.read(".docker/config.json") == conf, "undo: %s %s", errb, list)

	out, errb, code = s.tw("", env, "logins", "move", "docker", "--yes")
	must(t, code == 0, "move: %s%s", out, errb)
	now := s.read(".docker/config.json")
	var c struct {
		Auths       map[string]any
		CredHelpers map[string]string
	}
	must(t, json.Unmarshal([]byte(now), &c) == nil && len(c.Auths) == 3 && len(c.CredHelpers) == 3 && c.CredHelpers["corp.example"] == "pass" && c.CredHelpers["https://index.docker.io/v1/"] == "ocluso" && !strings.Contains(now, b64("me:"+ghcr)), "file: %s", now)
	fi, _ := os.Lstat(filepath.Join(s.home, ".docker", "config.json"))
	to, _ := os.Stat(filepath.Join(s.home, "dotfiles", "docker.json"))
	must(t, fi.Mode()&os.ModeSymlink != 0 && to.Mode().Perm() == 0o640, "the link or its mode changed")
	s.tw("", env, "shims", "sync")

	// Only docker and the like get it, for the registry it is for.
	docker := s.client("docker")
	sh := s.env(env...)
	get := func(host string) string { return "printf " + host + " > ask; exec docker-credential-ocluso get < ask" }
	denied, _, code := s.run(s.home, "", sh, "/bin/sh", "-c", "echo ghcr.io | docker-credential-ocluso get")
	must(t, code != 0 && strings.TrimSpace(denied) == "credentials not found in native keychain", "a shell asked: %s", denied)
	s.assertNoLeak(ghcr)
	s.assertNoLeak(hub)
	for host, want := range map[string]string{"ghcr.io": ghcr, "https://index.docker.io/v1/": hub, "evil.example": "", "ghcr.io.evil.example": "", "https://ghcr.io": "", "corp.example": "", "": ""} {
		out, errb, code := docker(sh, get(host))
		var got map[string]string
		_ = json.Unmarshal([]byte(out), &got)
		must(t, got["Secret"] == want && (code == 0) == (want != "") && (want == "" || got["Username"] == "me"), "docker to %s: %d %s", host, code, errb)
	}
	out, _, code = s.client("crane")(sh, get("ghcr.io")+" # auth")
	must(t, code == 0, "crane pull: %s", out)
	s.outputs = nil
	log, _, _ := s.tw("", env, "log", "--json", "-n", "50")
	must(t, strings.Contains(log, "docker -\\u003e ghcr.io") && strings.Contains(log, "docker -\\u003e docker.io") && strings.Contains(log, `"denied"`) && !strings.Contains(log, "evil.example"), "log: %s", log)
	s.tw("", env, "edit", "DOCKER_LOGIN", "--no-agents")
	out, errb, code = docker(append(sh, "CLAUDECODE=1"), get("https://index.docker.io/v1/"))
	must(t, code != 0 && strings.Contains(errb, "off-limits") && !strings.Contains(out, "Secret"), "off-limits: %s%s", out, errb)

	// docker login and docker logout
	store := func(host, user, pass string) string {
		b, _ := json.Marshal(map[string]string{"ServerURL": host, "Username": user, "Secret": pass})
		os.WriteFile(filepath.Join(s.root, "new"), b, 0o600)
		return "exec docker-credential-ocluso store < '" + filepath.Join(s.root, "new") + "'"
	}
	_, errb, code = docker(append(sh, "CLAUDECODE=1"), store("ghcr.io", "x", next))
	must(t, code != 0 && strings.Contains(errb, "AI agents can't change"), "an agent changed it: %s", errb)
	_, _, code = docker(sh, store("evil.example", "x", next))
	must(t, code != 0, "a registry ocluso was not set up for")
	_, errb, code = docker(sh, store("https://index.docker.io/v1/refresh-token", "x", next))
	must(t, code != 0 && strings.Contains(errb, "access token"), "browser login: %s", errb)
	_, errb, code = docker(sh, store("ghcr.io", "me", ghcr))
	must(t, code == 0, "the same again: %s", errb)
	_, errb, code = docker(sh, store("ghcr.io", "you", next))
	must(t, code == 0, "docker login: %s", errb)
	os.Remove(filepath.Join(s.root, "new"))
	_, errb, code = docker(sh, "printf ghcr.io > ask; exec docker-credential-ocluso erase < ask")
	must(t, code != 0 && strings.Contains(errb, "logins drop docker:ghcr.io"), "docker logout: %s", errb)
	s.assertNoLeak(next)

	// Nobody touched the file: what was there, with the new password.
	out, errb, code = s.tw("", env, "logins", "restore", "docker", "--yes")
	must(t, code == 0 && s.read(".docker/config.json") == strings.Replace(conf, b64("me:"+ghcr), b64("you:"+next), 1), "restore: %s%s\n%s", out, errb, s.read(".docker/config.json"))
	_, err = os.Stat(helper)
	must(t, err != nil, "the helper is still there")

	// Somebody did: docker writes {} for a registry after a login.
	out, errb, code = s.tw("", env, "logins", "move", "docker", "--yes")
	must(t, code == 0, "move: %s%s", out, errb)
	s.writeMode("dotfiles/docker.json", strings.Replace(s.read(".docker/config.json"), `"auths": {`, `"auths": {"ghcr.io": {},`, 1), 0o640)
	out, errb, code = s.tw("", env, "logins", "restore", "docker:ghcr.io", "--yes")
	now = s.read(".docker/config.json")
	must(t, code == 0 && json.Valid([]byte(now)) && strings.Contains(now, `"ghcr.io": {"auth": "`+b64("you:"+next)) && !strings.Contains(now, `"ghcr.io": "ocluso"`) && strings.Contains(now, `"https://index.docker.io/v1/": "ocluso"`), "restore one: %s%s\n%s", out, errb, now)
	out, errb, code = s.tw("", env, "logins", "drop", "docker", "--yes")
	now = s.read(".docker/config.json")
	must(t, code == 0 && json.Valid([]byte(now)) && !strings.Contains(now, `"ocluso"`) && !strings.Contains(now, b64("me:"+hub)) && strings.Contains(now, `"corp.example": "pass"`), "drop: %s%s\n%s", out, errb, now)
}

func TestLoginsDockerOwnStore(t *testing.T) {
	s := newSandbox(t)
	conf := `{"auths":{"ghcr.io":{"auth":"` + b64("me:leftover-password") + `"},"x.io":{}},"credsStore":"osxkeychain"}`
	s.writeMode(".docker/config.json", conf, 0o600)
	out, errb, code := s.tw("", s.withShims(), "logins", "move", "docker", "--yes")
	must(t, code == 0 && s.read(".docker/config.json") == conf && strings.Contains(out, "osxkeychain") && strings.Contains(out, "Nothing to move"), "its own store: %s%s", out, errb)
}

func TestLoginsDockerLost(t *testing.T) {
	s := newSandbox(t)
	s.writeMode(".docker/config.json", `{"credHelpers":{"ghcr.io":"ocluso","x.io":"pass"}}`, 0o600)
	out, _, code := s.tw("", s.withShims(), "logins")
	must(t, code == 0 && strings.Count(out, "ocluso doesn't have it") == 1, "lost: %s", out)
}

func TestLoginsTerraform(t *testing.T) {
	s := newSandbox(t)
	tok, corp, next := randomToken("zz", 14)+".atlasv1."+randomToken("zz", 60), randomToken("zz", 50), randomToken("zz", 50)
	conf := "{\n  \"credentials\": {\n    \"app.terraform.io\": {\n      \"token\": \"" + tok + "\"\n    },\n    \"tf.corp.example\": {\n      \"token\": \"" + corp + "\"\n    },\n    \"odd.example\": {\n      \"token\": \"x\",\n      \"more\": 1\n    }\n  }\n}\n"
	s.writeMode(".terraform.d/credentials.tfrc.json", conf, 0o600)
	helper, rc := filepath.Join(s.home, ".terraform.d/plugins/terraform-credentials-ocluso"), filepath.Join(s.home, ".terraform.d/ocluso.tfrc")

	// Two helpers are an error to terraform, whatever file the other is in.
	for _, p := range []string{".terraformrc", ".tofurc", ".terraform.d/mine.tfrc"} {
		s.writeMode(p, "# mine\ncredentials_helper \"vault\" {\n  args = []\n}\n", 0o644)
		out, _, _ := s.tw("", nil, "logins", "move", "terraform", "--yes")
		must(t, strings.Contains(out, "can't have two") && strings.Contains(out, "Nothing to move") && s.read(".terraform.d/credentials.tfrc.json") == conf, "%s: %s", p, out)
		os.Remove(filepath.Join(s.home, p))
	}
	s.writeMode(".terraformrc", "# credentials_helper \"vault\" {}\ncredentials \"by.hand.example\" {\n  token = \"x\"\n}\n", 0o644)

	// Something else in the helper's place is not overwritten.
	s.writeMode(".terraform.d/ocluso.tfrc", "# mine\n", 0o644)
	_, errb, code := s.tw("", nil, "logins", "move", "terraform", "--yes")
	list, _, _ := s.tw("", nil, "list", "--quiet")
	must(t, code != 0 && strings.Contains(errb, "not from ocluso") && s.read(".terraform.d/ocluso.tfrc") == "# mine\n" && s.read(".terraform.d/credentials.tfrc.json") == conf && !strings.Contains(list, "TERRAFORM"), "undo: %s", errb)
	os.Remove(rc)

	out, errb, code := s.tw("", nil, "logins", "move", "terraform", "--yes")
	now := s.read(".terraform.d/credentials.tfrc.json")
	must(t, code == 0 && strings.Contains(out, "by hand") && json.Valid([]byte(now)) && !strings.Contains(now, corp) && strings.Contains(now, "odd.example") && strings.Contains(s.read(".terraform.d/ocluso.tfrc"), `credentials_helper "ocluso"`), "move: %s%s\n%s", out, errb, now)
	must(t, strings.HasPrefix(s.read(".terraformrc"), "# credentials_helper"), "the user's own file was changed")

	tf := s.client("terraform")
	sh := s.env()
	out, errb, code = s.run(s.home, "", sh, helper, "get", "app.terraform.io")
	must(t, code != 0 && out == "" && strings.Contains(errb, "not a program that gets this login"), "a test asked: %s%s", out, errb)
	s.assertNoLeak(tok)
	for host, want := range map[string]string{"app.terraform.io": `{"token":"` + tok + `"}`, "tf.corp.example": `{"token":"` + corp + `"}`, "registry.terraform.io": "{}"} {
		out, errb, code = tf(sh, "exec '"+helper+"' get "+host)
		must(t, code == 0 && strings.TrimSpace(out) == want, "terraform to %s: %s", host, errb)
	}
	s.outputs = nil
	log, _, _ := s.tw("", nil, "log", "--json", "-n", "50")
	must(t, strings.Contains(log, "terraform -\\u003e app.terraform.io") && strings.Contains(log, `"denied"`), "log: %s", log)

	// terraform login and logout
	s.writeMode("new", `{"token":"`+next+`"}`, 0o600)
	s.writeMode("odd", `{"token":"`+next+`","more":1}`, 0o600)
	_, _, code = tf(append(sh, "CLAUDECODE=1"), "exec '"+helper+"' store new.example < new")
	must(t, code != 0, "an agent stored a login")
	_, _, code = tf(sh, "exec '"+helper+"' store new.example < odd")
	must(t, code != 0, "what ocluso can't keep must be refused")
	for _, host := range []string{"new.example", "app.terraform.io"} {
		out, errb, code = tf(sh, "exec '"+helper+"' store "+host+" < new")
		must(t, code == 0 && out == "" && errb == "", "terraform login %s: %s%s", host, out, errb)
	}
	os.Remove(filepath.Join(s.home, "new"))
	os.Remove(filepath.Join(s.home, "odd"))
	_, errb, code = tf(sh, "exec '"+helper+"' forget app.terraform.io")
	must(t, code != 0 && strings.Contains(errb, "logins drop terraform:app.terraform.io"), "terraform logout: %s", errb)
	_, _, code = tf(sh, "exec '"+helper+"' forget unknown.example")
	must(t, code == 0, "logout of a host ocluso doesn't know")
	s.assertNoLeak(next)

	// Without ocluso, hosts that need no login go on working.
	b, _ := os.ReadFile(helper)
	gone := filepath.Join(s.root, "gone")
	os.WriteFile(gone, []byte(strings.ReplaceAll(string(b), "if [ -x '", "if [ -x '/nowhere")), 0o755)
	out, _, code = s.run(s.home, "", sh, gone, "get", "registry.terraform.io")
	must(t, code == 0 && out == "{}\n", "without ocluso: %s", out)

	out, errb, code = s.tw("", nil, "logins", "drop", "terraform:new.example", "--yes")
	must(t, code == 0, "drop: %s%s", out, errb)
	out, errb, code = s.tw("", nil, "logins", "restore", "terraform", "--yes")
	must(t, code == 0 && s.read(".terraform.d/credentials.tfrc.json") == strings.Replace(conf, tok, next, 1), "restore: %s%s\n%s", out, errb, s.read(".terraform.d/credentials.tfrc.json"))
	_, err1 := os.Stat(helper)
	_, err2 := os.Stat(rc)
	must(t, err1 != nil && err2 != nil, "the helper is still there")
}

// A move that was cut off after the key was stored: nothing is lost, and both
// ways on work.
func TestLoginsCutOff(t *testing.T) {
	s := newSandbox(t)
	tok := randomToken("zz", 40)
	conf := `{"credentials":{"app.terraform.io":{"token":"` + tok + `"}}}`
	s.writeMode(".terraform.d/credentials.tfrc.json", conf, 0o600)
	_, errb, code := s.tw("", nil, "logins", "move", "terraform", "--yes")
	must(t, code == 0, "move: %s", errb)
	s.writeMode(".terraform.d/credentials.tfrc.json", conf, 0o600)
	out, _, _ := s.tw("", nil, "logins")
	must(t, strings.Contains(out, "kept by ocluso as TERRAFORM_LOGIN_APP_TERRAFORM_IO") && strings.Contains(out, "logins drop terraform:app.terraform.io"), "list: %s", out)
	_, errb, code = s.tw("", nil, "logins", "restore", "terraform", "--yes")
	must(t, code != 0 && strings.Contains(errb, "another login") && s.read(".terraform.d/credentials.tfrc.json") == conf, "restore over it: %s", errb)
	_, errb, code = s.tw("", nil, "logins", "drop", "terraform", "--yes")
	must(t, code == 0 && s.read(".terraform.d/credentials.tfrc.json") == conf, "drop: %s", errb)
}

func TestLoginsLeft(t *testing.T) {
	s := newSandbox(t)
	env := []string{"XDG_CONFIG_HOME=" + filepath.Join(s.home, "c"), "XDG_DATA_HOME=" + filepath.Join(s.home, "d"), "XDG_CACHE_HOME=" + filepath.Join(s.home, "k")}
	secret := randomToken("zz", 40)
	files := map[string]string{
		"k/huggingface/token":                                 secret,
		".pypirc":                                             "[distutils]\nindex-servers = pypi\n[pypi]\nusername = __token__\npassword = " + secret + "\n",
		"d/uv/credentials/credentials.toml":                   "[[credential]]\nservice = \"https://x.example\"\npassword = \"" + secret + "\"\n",
		"d/com.vercel.cli/auth.json":                          `{"token": "` + secret + `", "refreshToken": "` + secret + `"}`,
		"c/.wrangler/config/default.toml":                     "oauth_token = \"" + secret + "\"\nrefresh_token = \"" + secret + "\"\n",
		".config/gcloud/credentials.db":                       "SQLite format 3\x00{\"refresh_token\": \"" + secret + "\"}",
		".config/gcloud/application_default_credentials.json": `{"refresh_token": "` + secret + `"}`,
	}
	for p, text := range files {
		s.writeMode(p, text, 0o600)
	}
	out, _, code := s.tw("", env, "logins", "--json")
	var got struct {
		Logins []struct{ Tool, What, State, Why string }
	}
	must(t, code == 0 && json.Unmarshal([]byte(out), &got) == nil && len(got.Logins) == 7, "found: %s", out)
	for _, l := range got.Logins {
		must(t, l.State == "left" && strings.Contains(l.Why, "ocluso"), "%+v", l)
	}
	out, errb, code := s.tw("", env, "logins", "move", "--yes")
	must(t, code == 0 && strings.Contains(out, "Nothing to move"), "move: %s%s", out, errb)
	for p, text := range files {
		must(t, s.read(p) == text, "%s was changed", p)
	}
	for _, o := range s.outputs {
		must(t, !strings.Contains(o, secret), "a login was printed")
	}
}

// With the real docker, crane, skopeo, terraform and tofu, if OCLUSO_REAL_TOOLS is set
// to their folders. All logins are made up and nothing leaves this machine.
func TestLoginsRealHelpers(t *testing.T) {
	dirs := os.Getenv("OCLUSO_REAL_TOOLS")
	if dirs == "" {
		t.Skip("set OCLUSO_REAL_TOOLS=/opt/homebrew/bin:/usr/local/bin")
	}
	s := newSandbox(t)
	pass, tok := randomToken("zz", 30), randomToken("zz", 40)
	var auth string
	reg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth = r.Header.Get("Authorization"); auth == "" {
			w.Header().Set("WWW-Authenticate", `Basic realm="x"`)
			w.WriteHeader(401)
		}
	}))
	defer reg.Close()
	host := strings.Replace(strings.TrimPrefix(reg.URL, "http://"), "127.0.0.1", "localhost", 1)
	s.writeMode(".docker/config.json", `{"auths":{"`+host+`":{"auth":"`+b64("me:"+pass)+`"}}}`, 0o600)
	s.writeMode(".terraform.d/credentials.tfrc.json", `{"credentials":{"tf.invalid":{"token":"`+tok+`"}}}`, 0o600)
	env := s.env("PATH=" + filepath.Join(s.home, ".config", "ocluso", "shims") + ":" + dirs + ":/usr/bin:/bin")
	out, errb, code := s.run(s.home, "", env, twBin, "logins", "move", "--yes")
	must(t, code == 0, "move: %s%s", out, errb)
	for _, c := range []string{"crane digest --insecure " + host + "/a/b:c", "skopeo inspect --tls-verify=false docker://" + host + "/a/b:c", "DOCKER_HOST=tcp://127.0.0.1:1 docker manifest inspect --insecure " + host + "/a/b:c"} {
		auth = ""
		out, errb, _ := s.run(s.home, "", env, "/bin/sh", "-c", c)
		must(t, auth == "Basic "+b64("me:"+pass), "%s: %s%s", c, out, errb)
	}
	out, errb, code = s.run(s.home, "", env, "/bin/sh", "-c", "crane auth get "+host)
	must(t, !strings.Contains(out, pass), "crane auth get printed it: %s", errb)
	s.writeMode("p/main.tf", fmt.Sprintf("module \"m\" {\n  source = %q\n}\n", "tf.invalid/a/b/c"), 0o644)
	for _, c := range []string{"terraform", "tofu"} {
		out, errb, code := s.run(filepath.Join(s.home, "p"), "", append(env, "CHECKPOINT_DISABLE=1", "HTTPS_PROXY=http://127.0.0.1:1"), "/bin/sh", "-c", c+" init -no-color")
		log, _, _ := s.tw("", nil, "log", "--json", "-n", "50")
		must(t, code != 0 && strings.Contains(log, c+" -\\u003e tf.invalid"), "%s: %s%s", c, out, errb)
		out, errb, _ = s.run(filepath.Join(s.home, "p"), "", env, "/bin/sh", "-c", c+" logout tf.invalid")
		must(t, strings.Contains(strings.Join(strings.Fields(out+errb), " "), "logins drop"), "%s logout: %s%s", c, out, errb)
	}
	s.assertNoLeak(tok)
}

// The logins of AI coding tools are shown and counted, and nothing else.
func TestLoginsAI(t *testing.T) {
	s := newSandbox(t)
	r := func() string { return randomToken("zz", 40) }
	claude, mcp, codex, key, gemini, short := r(), r(), r(), r(), r(), r()
	files := map[string]string{
		".claude/.credentials.json": `{"claudeAiOauth":{"accessToken":"` + short + `","refreshToken":"` + claude + `"},"mcpOAuth":{"x":{"accessToken":"` + short + `","refreshToken":"` + mcp + `"}}}`,
		".codex/auth.json":          `{"OPENAI_API_KEY": "` + key + `", "tokens": {"id_token": "` + short + `", "access_token": "` + short + `", "refresh_token": "` + codex + `"}}`,
		".gemini/oauth_creds.json":  `{"access_token": "` + short + `", "refresh_token": "` + gemini + `"}`,
	}
	for p, text := range files {
		s.writeMode(p, text, 0o600)
	}
	type list struct {
		Logins []struct{ Tool, What, State, Why string }
	}
	logins := func(env ...string) (l list) {
		out, errb, code := s.tw("", env, "logins", "--json")
		must(t, code == 0 && json.Unmarshal([]byte(out), &l) == nil, "logins: %s%s", out, errb)
		return l
	}
	got := logins()
	must(t, len(got.Logins) == 3, "found: %+v", got)
	for i, want := range []string{"claude ~/.claude/.credentials.json", "codex ~/.codex/auth.json", "gemini ~/.gemini/oauth_creds.json"} {
		l := got.Logins[i]
		must(t, l.Tool+" "+l.What == want && l.State == "left" && len(l.Why) <= 300, "%+v", l) // the app shows 300 characters
	}
	out, errb, code := s.tw("", nil, "logins", "move", "--yes")
	must(t, code == 0 && strings.Contains(out, "Nothing to move"), "move: %s%s", out, errb)
	out, errb, code = s.tw("", nil, "report")
	must(t, code == 0 && strings.HasPrefix(out, "5 keys in plain text, in 1 place") && strings.Contains(out, "Codex") && strings.Contains(out, "ocluso logins"), "report: %s%s", out, errb)
	for p, text := range files {
		must(t, s.read(p) == text, "%s was changed", p)
	}

	// Other folders, a login without a refresh token, and files without a login.
	s.writeMode("c/.credentials.json", `{"claudeAiOauth":{"accessToken":"`+short+`"}}`, 0o600)
	s.writeMode("x/auth.json", `{"OPENAI_API_KEY":null,"tokens":{"refresh_token":""}}`, 0o600)
	got = logins("CLAUDE_CONFIG_DIR="+filepath.Join(s.home, "c"), "CODEX_HOME="+filepath.Join(s.home, "x"), "GEMINI_CLI_HOME="+filepath.Join(s.home, "none"))
	must(t, len(got.Logins) == 1 && got.Logins[0].What == "~/c/.credentials.json", "other folders: %+v", got)
	for _, o := range s.outputs {
		for _, v := range []string{claude, mcp, codex, key, gemini, short} {
			must(t, !strings.Contains(o, v), "a login was printed")
		}
	}
}

// The logins of opencode, OpenClaw and Hermes are shown and counted, and the
// files are left as they were.
func TestLoginsAIMore(t *testing.T) {
	s := newSandbox(t)
	r := func() string { return randomToken("zz", 40) }
	oc, ockey, claw, clawkey, hermes, henv := r(), r(), r(), r(), r(), r()
	files := map[string]string{
		".local/share/opencode/opencode.db":                 "SQLite format 3\x00" + strings.Repeat("x", 5000) + `{"type":"oauth","methodID":"oauth","refresh":"` + oc + `","access":"` + r() + `","expires":1}`,
		".local/share/opencode/opencode.db-wal":             `{"type":"key","key":"` + ockey + `"}`,
		".openclaw/state/openclaw.sqlite":                   "SQLite format 3\x00" + `{"version":1,"profiles":{"openai:default":{"type":"oauth","provider":"openai","access":"` + r() + `","refresh":"` + claw + `"}}}`,
		".openclaw/agents/main/agent/openclaw-agent.sqlite": `{"profiles":{"anthropic:default":{"type":"api_key","provider":"anthropic","key":"` + clawkey + `"}}}`,
		".hermes/auth.json":                                 `{"providers":{"nous":{"access_token":"` + r() + `","refresh_token":"` + hermes + `"}}}`,
		".hermes/.env":                                      "OPENROUTER_API_KEY=" + henv + "\nWEB_TOOLS_DEBUG=false\n",
	}
	for p, text := range files {
		s.writeMode(p, text, 0o600)
	}
	var got struct {
		Logins []struct{ Tool, What, State, Why string }
	}
	out, errb, code := s.tw("", nil, "logins", "--json")
	must(t, code == 0 && json.Unmarshal([]byte(out), &got) == nil, "logins: %s%s", out, errb)
	var seen []string
	for _, l := range got.Logins {
		must(t, l.State == "left" && l.Why != "" && len(l.Why) <= 300, "%+v", l) // the app shows 300 characters
		seen = append(seen, l.Tool+" "+l.What)
	}
	must(t, strings.Join(seen, ", ") == "opencode ~/.local/share/opencode/opencode.db, openclaw ~/.openclaw/state/openclaw.sqlite, openclaw ~/.openclaw/agents/main/agent/openclaw-agent.sqlite, hermes ~/.hermes/auth.json, hermes ~/.hermes/.env", "found: %s", seen)
	out, errb, code = s.tw("", nil, "report")
	must(t, code == 0 && strings.HasPrefix(out, "6 keys in plain text, in 1 place") && strings.Contains(out, "OpenClaw") && strings.Contains(out, "Hermes"), "report: %s%s", out, errb)
	for p, text := range files {
		must(t, s.read(p) == text, "%s was changed", p)
	}
	for _, o := range s.outputs {
		for _, v := range []string{oc, ockey, claw, clawkey, hermes, henv} {
			must(t, !strings.Contains(o, v), "a login was printed")
		}
	}
}

// az's logins are shown and counted, with who can read them, and nothing is
// changed. The files have the shape az writes, with made-up values.
func TestLoginsAzure(t *testing.T) {
	s := newSandbox(t)
	r := func() string { return randomToken("zz", 40) }
	refresh, refresh2, access, secret, old := r(), r(), r(), r(), r()
	const app = "11111111-2222-3333-4444-555555555555"
	files := map[string]string{
		".azure/msal_token_cache.json": `{"AccessToken": {"k": {"credential_type": "AccessToken", "secret": "` + access + `"}}, "RefreshToken": {` +
			`"a": {"credential_type": "RefreshToken", "secret": "` + refresh + `", "client_id": "04b07795-8ddb-461a-bbee-02f9e1bf7b46"}, "b": {"credential_type": "RefreshToken", "secret": "` + refresh2 + `"}}, "Account": {}}`,
		".azure/service_principal_entries.json": `[{"client_id": "` + app + `", "tenant": "t", "client_secret": "` + secret + `"}]`,
		".azure/accessTokens.json":              `[{"tokenType": "Bearer", "accessToken": "` + access + `", "refreshToken": "` + old + `"}]`,
	}
	for p, text := range files {
		s.writeMode(p, text, 0o600)
	}
	must(t, os.Chmod(filepath.Join(s.home, ".azure/service_principal_entries.json"), 0o644) == nil, "chmod")
	var got struct {
		Logins []struct{ Tool, What, State, Why string }
	}
	out, errb, code := s.tw("", nil, "logins", "--json")
	must(t, code == 0 && json.Unmarshal([]byte(out), &got) == nil && len(got.Logins) == 3, "logins: %s%s", out, errb)
	for i, want := range []string{"Azure sign-ins", "service principal " + app, "~/.azure/accessTokens.json"} {
		l := got.Logins[i]
		must(t, l.Tool == "az" && l.What == want && l.State == "left" && len(l.Why) <= 300, "%+v", l)
	}
	must(t, strings.Contains(got.Logins[1].Why, "az logout --username "+app), "%s", got.Logins[1].Why)
	out, errb, code = s.tw("", nil, "logins")
	must(t, code == 0 && strings.Contains(out, "enable_broker_on_mac") && strings.Contains(out, "rm ~/.azure/accessTokens.json"), "logins: %s%s", out, errb)
	out, errb, code = s.tw("", nil, "logins", "move", "az", "--yes")
	must(t, code == 0 && strings.Contains(out, "Nothing to move"), "move: %s%s", out, errb)
	out, errb, code = s.tw("", nil, "report")
	must(t, code == 0 && strings.HasPrefix(out, "4 keys in plain text, in 1 place") && strings.Contains(out, "Azure, 2 sign-ins\n") &&
		strings.Contains(out, "Azure, 1 service principal with a secret\n    Other users of this computer can read it. Keep them out: chmod 600 ") &&
		strings.Contains(out, "Azure, left over from az before 2.30"), "report: %s%s", out, errb)
	js, _, _ := s.tw("", nil, "report", "--json")
	must(t, strings.Contains(js, `"where":"~/.azure/msal_token_cache.json"`), "%s", js)

	// Signed out: az deletes the files.
	for p := range files {
		os.Remove(filepath.Join(s.home, p))
	}
	out, _, _ = s.tw("", nil, "logins", "--json")
	must(t, !strings.Contains(out, `"az"`), "signed out: %s", out)
	for _, o := range s.outputs {
		for _, v := range []string{refresh, refresh2, access, secret, old} {
			must(t, !strings.Contains(o, v), "a login was printed")
		}
	}
}
