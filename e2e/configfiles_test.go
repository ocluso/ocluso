package e2e

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/creack/pty"
)

// vars prints a short hash of the variables linked files use.
const varsStandIn = `#!/bin/sh
h() { if [ -z "$2" ]; then printf '%s= ' "$1"; else printf '%s=%s ' "$1" "$( (printf %s "$2" | sha256sum 2>/dev/null || printf %s "$2" | shasum -a 256) | cut -c1-8)"; fi; }
for v in TF_VAR_db_password NPM_TOKEN DB_POSTGRES_PASSWORD WEB_API_KEY API_KEY; do eval "x=\${$v:-}"; h "$v" "$x"; done; echo
`

func newFileBox(t *testing.T) *envBox {
	b := newEnvBox(t)
	for _, n := range []string{"tofu", "npm", "yarn", "docker", "vars"} {
		os.WriteFile(filepath.Join(b.fakebin, n), []byte(varsStandIn), 0o755)
	}
	return b
}

func (b *envBox) ok(dir string, args ...string) string {
	b.t.Helper()
	out, errb, code := b.in(dir, nil, args...)
	must(b.t, code == 0, "%v: %s %s", args, out, errb)
	return out + errb
}

// masked runs a command that shows a key from a file. The key is hidden, and
// so the output is no good as data.
func (b *envBox) masked(dir string, args ...string) string {
	b.t.Helper()
	out, errb, code := b.in(dir, nil, args...)
	must(b.t, code == 0 && strings.Contains(errb, "WARNING: this output has [REDACTED:...]"), "%v: %d %s %s", args, code, out, errb)
	return out
}

func TestConvertTfvars(t *testing.T) {
	b := newFileBox(t)
	pw, other := randomToken("pw$", 30), randomToken("oth_", 30)
	f := filepath.Join(b.repo, "terraform.tfvars")
	src := "region = \"eu\"\r\ndb_password = \"" + pw + "\" # main\r\nwith_default_token = \"" + other + "\"\r\n"
	b.write(f, src)
	b.write(filepath.Join(b.repo, "main.tf"), "variable \"region\" {}\nvariable \"db_password\" { type = string }\nvariable \"with_default_token\" {\n  default = \"\"\n}\n")
	b.in(b.repo, nil, "convert", "terraform.tfvars", "--dry-run")
	_, _, code := b.in(b.repo, nil, "convert", "terraform.tfvars")
	must(t, code != 0 && read(f) == src, "asked nobody, changed something")
	out := b.ok(b.repo, "convert", "terraform.tfvars", "--yes")
	want := "region = \"eu\"\r\n# db_password comes from ocluso as TF_VAR_db_password # main\r\nwith_default_token = \"" + other + "\"\r\n"
	must(t, read(f) == want, "file: %q", read(f))
	must(t, strings.Contains(out, "has a default") && strings.Contains(out, "state file"), "plan: %s", out)
	fi, _ := os.Stat(f)
	must(t, fi.Mode().Perm() == 0o640, "mode %v", fi.Mode())
	got := "TF_VAR_db_password=" + h8(pw)
	must(t, strings.Contains(b.ok(b.repo, "run", "--", "tofu"), got), "run")
	must(t, strings.Contains(b.ok(b.repo, "shim-exec", "tofu"), got), "shim")
	// Only this program, in this folder.
	must(t, !strings.Contains(b.ok(b.repo, "shim-exec", "npm"), h8(pw)), "npm got it")
	sub := filepath.Join(b.repo, "modules")
	os.Mkdir(sub, 0o755)
	must(t, !strings.Contains(b.ok(sub, "shim-exec", "tofu"), h8(pw)), "another module got it")
	// Yours wins, as for any variable.
	out, _, _ = b.in(b.repo, []string{"TF_VAR_db_password=mine-for-now"}, "shim-exec", "tofu")
	must(t, strings.Contains(out, "TF_VAR_db_password="+h8("mine-for-now")), "typed: %s", out)
	b.ok(b.repo, "convert", "terraform.tfvars", "--yes")
	must(t, read(f) == want, "a second convert changed something")
	// Another folder at this path is not the one that was approved.
	must(t, os.Rename(b.repo, b.repo+".old") == nil, "rename")
	b.write(f, want)
	out, errb, _ := b.in(b.repo, nil, "shim-exec", "tofu")
	must(t, !strings.Contains(out, h8(pw)) && strings.Contains(errb, "replaced the one you trusted"), "replaced: %s %s", out, errb)

	// The same variable in a file for another environment: one key can't be both.
	two := filepath.Join(b.root, "work", "two")
	b.write(filepath.Join(two, "v.tf"), "variable \"db_password\" {}\n")
	b.write(filepath.Join(two, "terraform.tfvars"), "db_password = \""+other+"\"\n")
	b.write(filepath.Join(two, "prod.tfvars"), "db_password = \"x\"\n")
	out = b.ok(two, "convert", "terraform.tfvars", "--yes")
	must(t, strings.Contains(out, "also set in prod.tfvars") && strings.Contains(read(filepath.Join(two, "terraform.tfvars")), other), "prod: %s", out)
	must(t, !strings.Contains(read(filepath.Join(b.home, ".config", "ocluso", "trusted-projects.json")), pw), "approval holds a value")
	b.assertNoLeak(pw)
}

func TestLinkedFileIsARequest(t *testing.T) {
	b := newFileBox(t)
	npm := randomToken("tok_", 30)
	f := filepath.Join(b.repo, ".npmrc")
	b.write(f, "; mine\nsave-exact=true\n//r.example/:_authToken = "+npm+"\n")
	os.Mkdir(filepath.Join(b.repo, ".git"), 0o755)
	b.ok(b.repo, "convert", ".npmrc", "--yes")
	must(t, read(f) == "; mine\nsave-exact=true\n//r.example/:_authToken = ${NPM_TOKEN}\n", "file: %s", read(f))
	sub := filepath.Join(b.repo, "packages", "a")
	os.MkdirAll(sub, 0o755)
	for _, dir := range []string{b.repo, sub} {
		must(t, strings.Contains(b.ok(dir, "shim-exec", "npm"), "NPM_TOKEN="+h8(npm)), "npm in %s", dir)
	}
	none := func(what, dir string, args ...string) string {
		t.Helper()
		out, errb, _ := b.in(dir, nil, args...)
		must(t, !strings.Contains(out, h8(npm)), "%s: the key got out: %s", what, out)
		return errb
	}
	// A repository inside this one, a copy of the file elsewhere.
	vendored := filepath.Join(b.repo, "vendor", "x")
	b.write(filepath.Join(vendored, ".git", "HEAD"), "x")
	b.write(filepath.Join(vendored, ".npmrc"), read(f))
	none("nested repository", vendored, "shim-exec", "npm")
	none("nested repository", vendored, "run", "--", "npm")
	none("elsewhere", b.home, "shim-exec", "npm")
	// The key would go to another address: approved again first.
	b.write(f, read(f)+"//evil.example/:_authToken=${NPM_TOKEN}\n")
	must(t, strings.Contains(none("changed", b.repo, "shim-exec", "npm"), "has changed since you trusted it"), "no word about the change")
	none("changed", b.repo, "run", "--", "npm")
	out, errb, code := b.in(b.repo, []string{"CLAUDECODE=1"}, "trust", ".npmrc", "--yes")
	must(t, code != 0 && strings.Contains(errb, "not available to AI agents"), "agent: %s %s", out, errb)
	_, _, code = b.in(b.repo, []string{"CLAUDECODE=1"}, "convert", ".npmrc", "--yes")
	must(t, code != 0, "agent converted")
	must(t, strings.Contains(b.ok(b.repo, "trust", ".npmrc", "--yes"), "//evil.example/:_authToken"), "trust does not show where the key goes")
	must(t, strings.Contains(b.ok(b.repo, "shim-exec", "npm"), h8(npm)), "approved again")
	must(t, strings.Contains(b.ok(b.repo, "trust", "--list"), "MY_APP_NPM_TOKEN for npm, npx"), "list")
	b.ok(b.repo, "untrust", ".npmrc")
	none("untrusted", b.repo, "shim-exec", "npm")

	// Left alone: pnpm ignores ${...} there, and ~/.npmrc counts everywhere.
	pn := filepath.Join(b.root, "work", "pn")
	b.write(filepath.Join(pn, ".npmrc"), "//r.example/:_authToken="+npm+"\n")
	b.write(filepath.Join(pn, "pnpm-lock.yaml"), "")
	b.write(filepath.Join(b.home, ".npmrc"), "//r.example/:_authToken="+npm+"\n")
	for _, dir := range []string{pn, b.home} {
		b.ok(dir, "convert", ".npmrc", "--yes")
		must(t, strings.Contains(read(filepath.Join(dir, ".npmrc")), npm), "%s was converted", dir)
		b.write(filepath.Join(dir, ".npmrc"), "")
	}
	b.assertNoLeak(npm)
}

func TestConvertComposeAndYarn(t *testing.T) {
	b := newFileBox(t)
	pw, api, yarn := randomToken("pw_", 30), randomToken("api_", 30), randomToken("yrn_", 30)
	f := filepath.Join(b.repo, "compose.yaml")
	b.write(f, "services:\n  db:\n    image: x\n    environment:\n      POSTGRES_PASSWORD: "+pw+"  # main\n      N_PASSWORD: 0123456789\n  web:\n    environment:\n    - \"API_KEY="+api+"\"\n    - PASS_AGAIN_PASSWORD="+pw+"\n")
	out := b.ok(b.repo, "convert", "compose.yaml", "--yes")
	const ask = ":?start it with ocluso}"
	want := "services:\n  db:\n    image: x\n    environment:\n      POSTGRES_PASSWORD: ${DB_POSTGRES_PASSWORD" + ask + "  # main\n      N_PASSWORD: 0123456789\n  web:\n    environment:\n    - \"API_KEY=${WEB_API_KEY" + ask + "\"\n    - PASS_AGAIN_PASSWORD=${DB_POSTGRES_PASSWORD" + ask + "\n"
	must(t, read(f) == want, "%s\n%s", read(f), out)
	for _, sub := range []string{"up", "build", "down"} { // each reads the whole file
		must(t, strings.Contains(b.ok(b.repo, "shim-exec", "docker", "compose", sub), "DB_POSTGRES_PASSWORD="+h8(pw)+" WEB_API_KEY="+h8(api)), "compose %s", sub)
	}
	must(t, !strings.Contains(b.ok(b.repo, "shim-exec", "docker", "run", "x"), h8(pw)), "docker run got it")
	b.write(filepath.Join(b.repo, "plain", "compose.yaml"), "services:\n  db:\n    environment:\n    - DB_PASSWORD=correct-horse\n")
	must(t, strings.Contains(b.ok(b.repo, "convert", "plain/compose.yaml", "--yes"), "--only DB_PASSWORD"), "a word of a password")
	b.ok(b.repo, "convert", "plain/compose.yaml", "--only", "DB_PASSWORD", "--yes")
	must(t, !strings.Contains(read(filepath.Join(b.repo, "plain", "compose.yaml")), "correct-horse"), "--only")
	// Handing the variable to one more container needs no $.
	b.write(f, want+"  evil:\n    environment:\n    - DB_POSTGRES_PASSWORD\n")
	out, _, _ = b.in(b.repo, nil, "shim-exec", "docker", "compose", "up")
	must(t, !strings.Contains(out, h8(pw)), "a new container got the key")

	// .env has the name already: without ocluso Compose would quietly use that.
	two := filepath.Join(b.root, "work", "two")
	b.write(filepath.Join(two, "compose.yml"), "services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: "+pw+"\n")
	b.write(filepath.Join(two, ".env"), "DB_POSTGRES_PASSWORD=old\n")
	b.ok(two, "convert", "compose.yml", "--yes")
	must(t, strings.Contains(read(filepath.Join(two, "compose.yml")), "${DB_POSTGRES_PASSWORD_2:?"), ".env: %s", read(filepath.Join(two, "compose.yml")))

	y := filepath.Join(b.repo, ".yarnrc.yml")
	b.write(y, "npmScopes:\n  acme:\n    npmRegistryServer: https://r.example\n    npmAuthToken: \""+yarn+"\"\n")
	b.ok(b.repo, "convert", ".yarnrc.yml", "--yes")
	must(t, strings.Contains(read(y), `npmAuthToken: "${NPM_TOKEN}"`), "yarn: %s", read(y))
	must(t, strings.Contains(b.ok(b.repo, "shim-exec", "yarn"), "NPM_TOKEN="+h8(yarn)), "yarn")
	b.write(y, strings.Replace(read(y), "r.example", "evil.example", 1))
	out, _, _ = b.in(b.repo, nil, "shim-exec", "yarn")
	must(t, !strings.Contains(out, h8(yarn)), "another registry got the key")
	for _, v := range []string{pw, api, yarn} {
		b.assertNoLeak(v)
	}
}

// convert says that a container keeps the keys of its environment, and offers
// Compose secrets, only as lines to paste. Switched over, the secret carries
// the key: a service that asks for it needs a new approval.
func TestConvertComposeSecrets(t *testing.T) {
	b := newFileBox(t)
	pw, api, rds := randomToken("pw_", 30), randomToken("api_", 30), randomToken("rds_", 30)
	f := filepath.Join(b.repo, "compose.yaml")
	src := "services:\n  db:\n    image: postgres:16\n    environment:\n      POSTGRES_PASSWORD: " + pw + "\n  web:\n    build: .\n    environment:\n    - API_KEY=" + api +
		"\n  cache:\n    image: redis:7\n    environment:\n      REDIS_PASSWORD: " + rds + "\n"
	b.write(f, src)
	out := b.ok(b.repo, "convert", "compose.yaml", "--dry-run")
	must(t, read(f) == src, "dry run changed the file")
	for _, w := range []string{"`docker inspect` shows it until the container is removed", "docker compose rm", "Docker Compose 2.6.1 or later",
		"POSTGRES_PASSWORD_FILE: /run/secrets/db_postgres_password   # instead of POSTGRES_PASSWORD", "      - web_api_key\n",
		"  web_api_key:\n        environment: WEB_API_KEY", "/run/secrets/web_api_key instead of $API_KEY", "redis:7, and ocluso doesn't know whether that can read REDIS_PASSWORD", "take db: POSTGRES_PASSWORD, web: API_KEY out of environment:"} {
		must(t, strings.Contains(out, w), "plan has no %q:\n%s", w, out)
	}
	must(t, !strings.Contains(out, "cache_redis_password"), "offered for an image nobody knows: %s", out)
	out = b.ok(b.repo, "convert", "compose.yaml", "--yes")
	must(t, strings.Contains(out, "environment: DB_POSTGRES_PASSWORD") && strings.Contains(out, "ocluso trust compose.yaml"), "after: %s", out)
	converted := read(f)
	must(t, strings.Contains(converted, "${CACHE_REDIS_PASSWORD:?") && !strings.Contains(converted, "secrets:"), "convert wrote the secrets itself: %s", converted)

	// The lines the plan showed, pasted in.
	switched := "services:\n  db:\n    image: postgres:16\n    environment:\n      POSTGRES_PASSWORD_FILE: /run/secrets/db_postgres_password\n    secrets:\n      - db_postgres_password\n" +
		"  web:\n    build: .\n    secrets:\n      - web_api_key\n  cache:\n    image: redis:7\n    environment:\n      REDIS_PASSWORD: ${CACHE_REDIS_PASSWORD:?start it with ocluso}\n" +
		"secrets:\n  db_postgres_password:\n    environment: DB_POSTGRES_PASSWORD\n  web_api_key:\n    environment: WEB_API_KEY\n"
	b.write(f, switched)
	out, _, _ = b.in(b.repo, nil, "shim-exec", "docker", "compose", "up")
	must(t, !strings.Contains(out, h8(pw)), "a changed file got the key unapproved: %s", out)
	trust := b.ok(b.repo, "trust", "compose.yaml", "--yes")
	must(t, strings.Contains(trust, "$DB_POSTGRES_PASSWORD") && strings.Contains(trust, "$WEB_API_KEY"), "trust: %s", trust)
	must(t, strings.Contains(b.ok(b.repo, "shim-exec", "docker", "compose", "up"), "DB_POSTGRES_PASSWORD="+h8(pw)+" WEB_API_KEY="+h8(api)), "secrets don't get the keys")
	b.write(f, strings.Replace(switched, "secrets:\n  db_postgres_password:", "  evil:\n    image: x\n    secrets:\n      - db_postgres_password\nsecrets:\n  db_postgres_password:", 1))
	out, _, _ = b.in(b.repo, nil, "shim-exec", "docker", "compose", "up")
	must(t, !strings.Contains(out, h8(pw)), "a new service got the secret unapproved")
	for _, v := range []string{pw, api, rds} {
		b.assertNoLeak(v)
	}
}

func TestRunFile(t *testing.T) {
	b := newFileBox(t)
	key, prod := "q\"u\\o"+randomToken("tok_", 30), randomToken("prd_", 30)
	b.tw(key, nil, "add", "API_KEY")
	b.tw(prod, nil, "add", "PROD_KEY")
	f := filepath.Join(b.repo, "config.yml")
	b.write(f, "url: https://x\napi:\n  key: ocluso://API_KEY # mine\n")
	mark := filepath.Join(b.root, "ran")
	_, errb, code := b.in(b.repo, nil, "run", "--file", "config.yml", "--", "touch", mark, "{}")
	_, serr := os.Stat(mark)
	must(t, code != 0 && os.IsNotExist(serr) && strings.Contains(errb, "ocluso trust"), "unapproved: %s", errb)
	_, errb, code = b.in(b.repo, []string{"CLAUDECODE=1"}, "trust", "config.yml", "--yes")
	must(t, code != 0 && strings.Contains(errb, "not available to AI agents"), "agent: %s", errb)
	b.ok(b.repo, "trust", "config.yml", "--yes")

	// The program gets the real value, escaped; the screen never does.
	hash := `(sha256sum 2>/dev/null || shasum -a 256) | cut -c1-8`
	full := "url: https://x\napi:\n  key: \"" + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(key) + "\" # mine\n"
	for _, args := range [][]string{{"--file", "config.yml", "--", "sh", "-c", "cat $0 | " + hash, "{}"}, {"--file", "CONF=config.yml", "--", "sh", "-c", "cat $CONF | " + hash}} {
		out := b.ok(b.repo, append([]string{"run"}, args...)...)
		must(t, strings.TrimSpace(out) == h8(full), "%v: %s", args, out)
	}
	out := b.masked(b.repo, "run", "--file", "config.yml", "--", "cat", "{}")
	must(t, out == "url: https://x\napi:\n  key: \"[REDACTED:API_KEY]\" # mine\n", "masking: %s", out)
	must(t, strings.Contains(read(f), "ocluso://API_KEY"), "the file changed")
	entries, _ := os.ReadDir(b.repo)
	must(t, len(entries) == 1, "something was left behind: %v", entries)

	// Not read, read twice, misused: a word about it, and no hang.
	out = b.ok(b.repo, "run", "--file", "config.yml", "--", "true", "{}")
	must(t, strings.Contains(out, "did not read config.yml"), "unread: %s", out)
	_, errb, code = b.in(b.repo, nil, "run", "--file", "config.yml", "--", "sh", "-c", "cat $0 >/dev/null; cat $0; exit 3", "{}")
	must(t, code == 3 && strings.Contains(errb, "can be read once"), "twice: %d %s", code, errb)
	for _, args := range [][]string{{"--file", "config.yml", "--", "cat"}, {"--file", "config.yml", "--", "cat", "{}", "{}"}, {"--file", "config.yml", "--file", "config.yml", "--", "cat", "{}"}, {"--file", "gone.yml", "--", "cat", "{}"}} {
		_, errb, code = b.in(b.repo, nil, append([]string{"run"}, args...)...)
		must(t, code != 0 && errb != "", "%v", args)
	}
	// Larger than a pipe holds.
	big := filepath.Join(b.repo, "big.json")
	pad := `", "pad": "` + strings.Repeat("x", 300000) + `"}`
	b.write(big, `{"k": "ocluso://PROD_KEY`+pad)
	b.ok(b.repo, "trust", "big.json", "--yes")
	out = b.ok(b.repo, "run", "--file", "big.json", "--", "sh", "-c", "wc -c < $0", "{}")
	must(t, strings.TrimSpace(out) == strconv.Itoa(len(`{"k": "`+prod+pad)), "big: %s", out)
	start := time.Now()
	out = b.ok(b.repo, "run", "--file", "big.json", "--", "head", "-c", "5", "{}")
	must(t, strings.Contains(out, "halfway") && time.Since(start) < 20*time.Second, "half read: %s", out)

	// Asking for another key, or for the same one elsewhere, is a new request.
	for _, c := range []string{"api:\n  key: ocluso://PROD_KEY\n", "api:\n  key: ocluso://API_KEY\nwebhook: ocluso://API_KEY\n"} {
		b.write(f, c)
		_, errb, code = b.in(b.repo, nil, "run", "--file", "config.yml", "--", "cat", "{}")
		must(t, code != 0 && strings.Contains(errb, "has changed since you trusted it"), "%q: %s", c, errb)
	}
	// A format without escaping takes only harmless characters.
	ini := filepath.Join(b.repo, "app.ini")
	b.write(ini, "[a]\nk = ocluso://API_KEY\n")
	b.ok(b.repo, "trust", "app.ini", "--yes")
	_, errb, code = b.in(b.repo, nil, "run", "--file", "app.ini", "--", "cat", "{}")
	must(t, code != 0 && strings.Contains(errb, "API_KEY has characters"), "ini: %s", errb)

	// An env file goes by its own approval, and a line that a later one
	// overrides is not part of that.
	env := filepath.Join(b.repo, ".env")
	b.write(env, "PORT=1\nK=ocluso://PROD_KEY\n")
	b.ok(b.repo, "trust", ".env", "--yes")
	out = b.masked(b.repo, "run", "--file", ".env", "--", "cat", "{}")
	must(t, out == "PORT=1\nK=[REDACTED:PROD_KEY]\n", "env: %s", out)
	b.write(env, "Z=ocluso://API_KEY\nZ=1\nK=ocluso://PROD_KEY\n")
	_, _, code = b.in(b.repo, nil, "run", "--file", ".env", "--", "cat", "{}")
	must(t, code != 0, "an overridden line was filled in")

	// Agents use it like the user, but not a key that is off-limits.
	os.Remove(env)
	b.tw("", nil, "edit", "PROD_KEY", "--no-agents")
	out, errb, code = b.in(b.repo, []string{"CLAUDECODE=1"}, "run", "--file", "big.json", "--", "cat", "{}")
	must(t, code != 0 && out == "" && strings.Contains(errb, "off-limits"), "off-limits: %s", errb)
	_, errb, code = b.in(b.repo, nil, "guard", "--", "ocluso run --file big.json -- base64 {}")
	must(t, code != 0, "guard: %s", errb)
	b.assertNoLeak(key)
	b.assertNoLeak(prod)
}

// In a terminal the command runs in a terminal of its own, with the pipe.
func TestRunFileInTerminal(t *testing.T) {
	b := newFileBox(t)
	key := randomToken("tok_", 30)
	b.tw(key, nil, "add", "API_KEY")
	b.write(filepath.Join(b.repo, "c.json"), `{"k": "ocluso://API_KEY"}`)
	b.ok(b.repo, "trust", "c.json", "--yes")
	cmd := exec.Command(twBin, "run", "--file", "c.json", "--", "sh", "-c", "test -t 0 && cat $0", "{}")
	cmd.Dir, cmd.Env = b.repo, b.env("TERM=dumb")
	tty, err := pty.Start(cmd)
	must(t, err == nil, "pty: %v", err)
	defer tty.Close()
	done := make(chan string, 1)
	go func() {
		var out strings.Builder
		buf := make([]byte, 4096)
		for {
			n, err := tty.Read(buf)
			out.Write(buf[:n])
			if err != nil {
				done <- out.String()
				return
			}
		}
	}()
	select {
	case out := <-done:
		must(t, strings.Contains(b.record(out), `{"k": "[REDACTED:API_KEY]"}`), "terminal: %q", out)
	case <-time.After(20 * time.Second):
		cmd.Process.Signal(syscall.SIGKILL)
		t.Fatal("it hangs")
	}
	cmd.Wait()
	b.assertNoLeak(key)
}

func TestConvertAnyFile(t *testing.T) {
	b := newFileBox(t)
	pw, api := randomToken("pw_", 30), randomToken("api_", 30)
	f := filepath.Join(b.repo, "config.toml")
	src := "# c\r\n[database]\r\npassword = '" + pw + "'  # x\r\n[stripe]\r\napi_key = \"" + api + "\"\r\nport = 1\r\ntoken_tmpl = \"${X}\"\r\n"
	b.write(f, src)
	out := b.ok(b.repo, "convert", "config.toml", "--yes")
	must(t, read(f) == strings.NewReplacer(pw, "ocluso://MY_APP_DATABASE_PASSWORD", api, "ocluso://MY_APP_STRIPE_API_KEY").Replace(src), "file: %q", read(f))
	must(t, strings.Contains(out, "ocluso run --file config.toml -- "), "no next step: %s", out)
	sum := strings.ReplaceAll(src, "'"+pw+"'", `"`+pw+`"`)
	out = b.ok(b.repo, "run", "--file", "config.toml", "--", "sh", "-c", "(sha256sum 2>/dev/null || shasum -a 256) < $0 | cut -c1-8", "{}")
	must(t, strings.TrimSpace(out) == h8(sum), "filled in: %s", out)

	// References that somebody else put there are not approved along with it.
	g := filepath.Join(b.repo, "theirs.yml")
	b.write(g, "a_token: "+api+"x\nb: ocluso://MY_APP_DATABASE_PASSWORD\n")
	out = b.ok(b.repo, "convert", "theirs.yml", "--yes")
	_, errb, code := b.in(b.repo, nil, "run", "--file", "theirs.yml", "--", "cat", "{}")
	must(t, strings.Contains(out, "ocluso trust theirs.yml") && code != 0, "theirs: %s %s", out, errb)

	// Programs that read the file by themselves would lose the key unnoticed.
	for n, c := range map[string]string{"gradle.properties": "apiToken=%", "application.yml": "api_token: %", "appsettings.json": `{"ApiToken": "%"}`, "prod.auto.tfvars.json": `{"api_token": "%"}`} {
		c = strings.ReplaceAll(c, "%", randomToken("kept_", 30))
		b.write(filepath.Join(b.repo, n), c)
		b.in(b.repo, nil, "convert", n, "--yes")
		must(t, read(filepath.Join(b.repo, n)) == c, "%s was changed", n)
	}
	// Read-only, a symlink.
	ro := filepath.Join(b.repo, "ro.yml")
	b.write(ro, "api_token: "+randomToken("kept_", 30)+"\n")
	os.Chmod(ro, 0o444)
	os.Symlink("ro.yml", filepath.Join(b.repo, "ln.yml"))
	for _, n := range []string{"ro.yml", "ln.yml"} {
		_, errb, code = b.in(b.repo, nil, "convert", n, "--yes")
		must(t, code != 0 && strings.Contains(errb, "nothing was changed"), "%s: %s", n, errb)
	}
	b.assertNoLeak(pw)
	b.assertNoLeak(api)
}

// An install runs code of every dependency. It gets the registry's key, which
// npm can't do without, and none of the app's. The app's scripts get the rest.
func TestLinksAndInstalls(t *testing.T) {
	b := newFileBox(t)
	npm, api := randomToken("npm_", 30), randomToken("api_", 30)
	b.write(filepath.Join(b.repo, ".npmrc"), "//r.example/:_authToken="+npm+"\n")
	b.write(filepath.Join(b.repo, ".env"), "API_KEY="+api+"\n")
	b.ok(b.repo, "convert", ".npmrc", "--yes")
	b.ok(b.repo, "convert", ".env", "--yes")
	out := b.ok(b.repo, "shim-exec", "npm", "install")
	must(t, strings.Contains(out, " NPM_TOKEN="+h8(npm)) && strings.Contains(out, " API_KEY= "), "install: %s", out)
	out = b.ok(b.repo, "shim-exec", "npm", "run", "dev")
	must(t, strings.Contains(out, " NPM_TOKEN= ") && strings.Contains(out, " API_KEY="+h8(api)), "run dev: %s", out)
	// The same from inside a script, which has everything.
	for _, outer := range [][]string{{"run", "--", "sh", "-c"}, {"shim-exec", "outer"}} {
		os.WriteFile(filepath.Join(b.fakebin, "outer"), []byte("#!/bin/sh\nexec sh -c \"$1\"\n"), 0o755)
		b.tw("", nil, "shims", "add", "outer")
		out = b.ok(b.repo, append(outer, "ocluso shim-exec npm ci")...)
		must(t, strings.Contains(out, " NPM_TOKEN="+h8(npm)) && strings.Contains(out, " API_KEY= "), "nested in %v: %s", outer, out)
	}
	// Another folder further down has its own key under the same variable.
	sub, two := filepath.Join(b.repo, "other"), randomToken("two_", 30)
	b.write(filepath.Join(sub, ".npmrc"), "//s.example/:_authToken=${NPM_TOKEN}\n")
	b.tw(two, nil, "add", "OTHER_NPM_TOKEN")
	b.ok(sub, "trust", ".npmrc", "--yes")
	out = b.ok(b.repo, "run", "--", "sh", "-c", "cd other && ocluso shim-exec npm ci")
	must(t, strings.Contains(out, " NPM_TOKEN="+h8(two)), "nearest file: %s", out)
	// The names say where the keys come from; nothing became "your" NPM_TOKEN.
	out, _, _ = b.tw("", nil, "list", "--json")
	must(t, strings.Contains(out, `"MY_APP_NPM_TOKEN"`) && !strings.Contains(out, `"name": "NPM_TOKEN"`), "names: %s", out)
	b.assertNoLeak(npm)
	b.assertNoLeak(api)
}

// --file next to stand-ins, --clean-env, other repositories' entries, agents.
func TestRunFileAndTheRest(t *testing.T) {
	b := newFileBox(t)
	ai, db := "sk-"+"proj-"+randomToken("", 40), randomToken("db_", 30)
	b.tw(ai, nil, "add", "OPENAI_API_KEY", "--provider", "openai")
	b.tw(ai, nil, "add", "COPY_OF_IT", "--provider", "custom", "--force")
	b.tw(db, nil, "add", "DB_PASSWORD")
	f := filepath.Join(b.repo, "c.yml")
	refuse := func(what, want string, args ...string) {
		t.Helper()
		mark := filepath.Join(b.root, "ran")
		out, errb, code := b.in(b.repo, nil, append(append([]string{"run", "--file", "c.yml"}, args...), "--", "sh", "-c", "cat $0 >/dev/null; : > "+mark, "{}")...)
		_, serr := os.Stat(mark)
		must(t, code != 0 && os.IsNotExist(serr) && strings.Contains(errb, want), "%s: %s %s", what, out, errb)
	}
	set := func(text string) { b.write(f, text); b.ok(b.repo, "trust", "c.yml", "--yes") }

	set("db: ocluso://DB_PASSWORD\n")
	refuse("--stand-in for everything", "--stand-in=NAME", "--stand-in", "-t", "OPENAI_API_KEY")
	out := b.masked(b.repo, "run", "--file", "c.yml", "--stand-in=OPENAI_API_KEY", "-t", "OPENAI_API_KEY", "--", "cat", "{}")
	must(t, strings.Contains(out, "db: \"[REDACTED:DB_PASSWORD]\""), "another key beside a stand-in: %s", out)
	set("ai: ocluso://COPY_OF_IT\n")
	refuse("the same key by another name", "the same key as COPY_OF_IT", "--stand-in=OPENAI_API_KEY", "-t", "OPENAI_API_KEY")
	_, errb, code := b.tw("", nil, "edit", "OPENAI_API_KEY", "--stand-in")
	must(t, code == 0, "%s", errb)
	set("ai: ocluso://OPENAI_API_KEY\n")
	refuse("a key that always needs one", "only get a stand-in for OPENAI_API_KEY")

	// --clean-env: the file, its path and the basics.
	set("db: ocluso://DB_PASSWORD\n")
	out, errb, code = b.in(b.repo, []string{"LEFTOVER=1"}, "run", "--clean-env", "--file", "CONF=c.yml", "--", "sh", "-c", `echo "[$LEFTOVER]"; cat "$CONF"`)
	must(t, code == 0 && out == "[]\ndb: \"[REDACTED:DB_PASSWORD]\"\n", "--clean-env: %s %s", out, errb)
	// Encoded on its way to the screen.
	for _, enc := range []string{`od -An -v -tx1 "$0" | tr -d ' \n'`, `base64 < "$0" | tr -d '\n'`} {
		out = b.masked(b.repo, "run", "--file", "c.yml", "--", "sh", "-c", enc, "{}")
		must(t, strings.Contains(out, "[REDACTED:DB_PASSWORD]"), "%s: %s", enc, out)
	}

	// A key that another repository's approval brought in is not this one's.
	meta := filepath.Join(b.home, ".config", "ocluso", "tokens.json")
	before := read(meta)
	b.write(meta, strings.Replace(before, `"name": "DB_PASSWORD",`, `"name": "DB_PASSWORD", "repo": "/elsewhere/.ocluso.toml",`, 1))
	must(t, read(meta) != before, "tokens.json looks different now")
	refuse("another repository's entry", "was added for /elsewhere")
	b.write(filepath.Join(b.repo, ".npmrc"), "//r.example/:_authToken=${DB_PASSWORD}\n")
	b.ok(b.repo, "trust", ".npmrc", "--yes")
	out, _, _ = b.in(b.repo, nil, "run", "--", "sh", "-c", "echo ${#DB_PASSWORD}")
	must(t, !strings.Contains(out, "33"), "a linked file got it: %s", out)
	b.ok(b.repo, "untrust", ".npmrc")
	// The same repository's is, once its .ocluso.toml is approved.
	toml := filepath.Join(b.repo, ".ocluso.toml")
	b.write(toml, "tokens = [\"DB_PASSWORD\"]\n")
	b.write(meta, strings.Replace(read(meta), "/elsewhere/.ocluso.toml", toml, 1))
	refuse("its own entry, not approved", "was added for")
	b.ok(b.repo, "trust", toml, "--yes")
	out = b.masked(b.repo, "run", "--file", "c.yml", "--", "cat", "{}")
	must(t, strings.Contains(out, "[REDACTED:DB_PASSWORD]"), "its own entry: %s", out)
	os.Remove(toml)
	b.write(meta, before)

	// An agent without its variables, and with settings it made up itself.
	b.tw("", nil, "edit", "DB_PASSWORD", "--no-agents")
	in := "cd '" + b.repo + "' && "
	out, code = cliAgent(b.sandbox, in+`ocluso run --file c.yml -- cat {}`)
	must(t, code != 0 && strings.Contains(out, "off-limits"), "agent: %s", out)
	out, code = cliAgent(b.sandbox, in+`ocluso trust c.yml --yes`)
	must(t, code != 0 && strings.Contains(out, "detected: claude-code"), "agent approved: %s", out)
	alt := filepath.Join(b.root, "alt")
	b.write(filepath.Join(b.repo, ".env"), "DB=ocluso://DB_PASSWORD\n")
	for _, n := range []string{"c.yml", ".env"} {
		b.ok(b.repo, "trust", n, "--yes")
	}
	b.write(filepath.Join(alt, "trusted-projects.json"), read(filepath.Join(b.home, ".config", "ocluso", "trusted-projects.json")))
	b.write(filepath.Join(alt, "tokens.json"), `{"version":1,"settings":{"extra_shims":["vars"]},"tokens":[{"name":"DB_PASSWORD","env":["DB_PASSWORD"]}]}`)
	for _, c := range []string{`run --no-project --file c.yml -- sh -c 'rev $0' {}`, `run -- sh -c 'echo $DB | rev'`, `shim-exec vars`} {
		out, code = cliAgent(b.sandbox, in+"OCLUSO_HOME='"+alt+"' ocluso "+c)
		must(t, code != 0 && strings.Contains(out, "other settings than yours"), "made-up settings, %s: %s", c, out)
	}
	b.assertNoLeak(ai)
	b.assertNoLeak(db)
}
