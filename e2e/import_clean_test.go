package e2e

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type cleanOut struct {
	Items []struct {
		File, Name, Action, Reason, Kept string
		Line                             int
		Cleaned                          bool
	}
	Files []struct {
		File    string
		Cleaned int
		Backup  string
	}
}

func (o cleanOut) kept(name string) string {
	for _, i := range o.Items {
		if i.Name == name {
			if i.Cleaned {
				return "CLEANED"
			}
			return i.Kept
		}
	}
	return "NOT THERE"
}

// hasKey is holds for a key whose variable is not $K.
func (s *sandbox) hasKey(name, value string) bool {
	out, _, _ := s.tw("", []string{"WANT=" + sha(value)}, "run", "-t", name, "--", "sh", "-c", strings.ReplaceAll(matchScript, "$K", "$"+name))
	return strings.Contains(out, "MATCH")
}

func (s *sandbox) importClean(env []string, args ...string) cleanOut {
	s.t.Helper()
	out, errb, code := s.tw("", env, append([]string{"import", "--clean", "--json"}, args...)...)
	var o cleanOut
	must(s.t, code == 0 && json.Unmarshal([]byte(out), &o) == nil, "import --clean %v: %d %s%s", args, code, out, errb)
	for _, i := range o.Items {
		must(s.t, i.Cleaned == (i.Kept == ""), "%s must be cleaned or say why not: %+v", i.Name, i)
	}
	return o
}

// npmEnv stands in for npm: it says whether it was given the variable.
func npmEnv(want string) string {
	return "#!/usr/bin/perl\nuse Digest::SHA 'sha256_hex';\nprint((sha256_hex($ENV{$ENV{ASK}}||'') eq '" + sha(want) + "' ? 'HAS' : 'none'), \"\\n\");\n"
}

// npmLogin stands in for npm: it says whether it got the login for npm's own
// registry, and whether any variable with a plain name holds it.
func npmLogin(tok string) string {
	return "#!/usr/bin/perl\nuse Digest::SHA 'sha256_hex';\nmy $auth='npm_config_//registry.npmjs.org/:_authToken';\nmy $w='" + sha(tok) + "';\n" +
		"print(sha256_hex($ENV{$auth}||'') eq $w ? 'HAS' : 'none');\nfor (keys %ENV) { print(' '.$_) if $_ ne $auth && sha256_hex($ENV{$_}) eq $w }\nprint \"\\n\";\n"
}

const npmGone = "; npm's token for registry.npmjs.org is kept by ocluso. To put it back: ocluso logins restore npm"

func TestImportCleanNPM(t *testing.T) {
	s := newSandbox(t)
	tok, corp := randomToken("npm_", 36), randomToken("zz", 30)
	rc := "; my settings\nregistry=https://registry.npmjs.org/\n//registry.npmjs.org/:_authToken=" + tok + "\n//npm.corp.example/x/:_authToken=" + corp + "\n" +
		"//npm.env.example/:_authToken=${MINE}\nfund=false\n"
	file := s.write(".npmrc", rc)
	os.WriteFile(filepath.Join(s.fakebin, "npm"), []byte(npmLogin(tok)), 0o755)
	env := s.withShims()

	// Where npm would not get its key, the file stays as it is.
	o := s.importClean(nil, file, "--dry-run")
	must(t, strings.Contains(o.kept("NPM_TOKEN"), "shims are not on PATH") && len(o.Files) == 0, "without shims: %+v", o)

	o = s.importClean(env, file, "--dry-run")
	must(t, o.kept("NPM_TOKEN") == "CLEANED" && strings.Contains(o.kept("NPM_TOKEN_NPM_CORP_EXAMPLE"), "company registry") && strings.Contains(o.kept("NPM_TOKEN_NPM_CORP_EXAMPLE"), "ocluso import FILE --clean") &&
		strings.Contains(o.kept("NPM_TOKEN_NPM_ENV_EXAMPLE"), "environment"), "dry run: %+v", o)
	must(t, len(o.Files) == 1 && o.Files[0].File == file && o.Files[0].Cleaned == 1 && o.Files[0].Backup == "" && s.read(".npmrc") == rc, "dry run: %+v", o.Files)
	list, _, _ := s.tw("", env, "list", "--quiet")
	must(t, !strings.Contains(list, "NPM_TOKEN"), "a dry run stored a key")

	_, errb, code := s.tw("", append(env, "CLAUDECODE=1"), "import", "--clean", file, "--yes")
	must(t, code != 0 && s.read(".npmrc") == rc, "not for agents: %s", errb)
	_, _, code = s.tw("", env, "import", "--clean", file)
	must(t, code != 0 && s.read(".npmrc") == rc, "must ask")

	// Without --clean, nothing but the import.
	out, errb, code := s.tw("", env, "import", file, "--only", "NPM_TOKEN", "--yes", "--json")
	must(t, code == 0 && s.read(".npmrc") == rc && !strings.Contains(out, `"kept"`) && !strings.Contains(out, `"files"`) && !strings.Contains(out, `"cleaned"`), "import: %s%s", out, errb)

	// The first is in ocluso already. The second is imported now, and stays.
	o = s.importClean(env, file, "--yes")
	want := strings.Replace(rc, "//registry.npmjs.org/:_authToken="+tok, npmGone, 1)
	must(t, s.read(".npmrc") == want, "npmrc: %s", s.read(".npmrc"))
	must(t, len(o.Files) == 1 && o.Files[0].Cleaned == 1 && o.kept("NPM_TOKEN") == "CLEANED", "cleaned: %+v", o)
	fi, _ := os.Stat(file)
	must(t, fi.Mode().Perm() == 0o600, "mode %v", fi.Mode())
	fi, err := os.Stat(o.Files[0].Backup)
	must(t, err == nil && fi.Mode().Perm() == 0o600, "copy: %v", err)
	b, _ := os.ReadFile(o.Files[0].Backup)
	must(t, strings.Contains(string(b), "//registry.npmjs.org/:_authToken=") && strings.Contains(string(b), "fund=false") && !strings.Contains(string(b), corp), "copy: %s", b)
	must(t, s.hasKey("NPM_TOKEN", tok) && s.hasKey("NPM_TOKEN_NPM_CORP_EXAMPLE", corp), "a key was lost")
	npm := func(dir, cmd string) string {
		out, _, _ := s.run(dir, "", s.env(env...), "/bin/sh", "-c", cmd)
		return strings.TrimSpace(out)
	}
	for cmd, want := range map[string]string{"whoami": "HAS", "publish": "HAS", "install": "none", "ci": "none", "run build": "none"} {
		got := npm(s.home, "npm "+cmd)
		must(t, got == want, "npm %s: %q, want %q", cmd, got, want)
	}
	must(t, npm(s.home, "ocluso run -t NPM_TOKEN -- npm install") == "HAS NPM_TOKEN", "asked for by name")
	s.assertNoLeak(tok)

	// Again: there is nothing left to do.
	o = s.importClean(env, file, "--yes")
	must(t, len(o.Files) == 0 && s.read(".npmrc") == want, "again: %+v", o)

	// Signed in again: a second login isn't taken over in silence.
	s.write(".npmrc", rc+"//registry.npmjs.org/:_authToken="+tok[:20]+"other7\n")
	o = s.importClean(env, file, "--dry-run")
	must(t, len(o.Files) == 0 && strings.Contains(o.Items[len(o.Items)-1].Kept, "ocluso logins drop npm"), "signed in again: %+v", o)
	s.write(".npmrc", want)
	out, errb, code = s.tw("", env, "logins", "restore", "npm", "--yes")
	must(t, code == 0 && s.read(".npmrc") == rc, "restore: %s%s\n%s", out, errb, s.read(".npmrc"))
}

// A project somebody downloaded can name any variable in its own .npmrc, and
// npm would send what is in it to a registry of the project's choice.
func TestImportCleanNPMOtherProject(t *testing.T) {
	for _, how := range []string{"import", "logins"} {
		s := newSandbox(t)
		tok := randomToken("npm_", 36)
		s.write(".npmrc", "//registry.npmjs.org/:_authToken="+tok+"\n")
		os.WriteFile(filepath.Join(s.fakebin, "npm"), []byte(npmLogin(tok)), 0o755)
		env := s.withShims()
		name := "NPM_TOKEN"
		if how == "import" {
			must(t, s.importClean(env, "--yes").kept(name) == "CLEANED", "not cleaned")
		} else {
			name = "NPM_LOGIN"
			_, errb, code := s.tw("", env, "logins", "move", "npm", "--yes")
			must(t, code == 0, "move: %s", errb)
		}
		for i, line := range []string{
			"${" + name + "}",
			"${npm_config_//registry.npmjs.org/:_authToken}",
			`"${npm_config_\u002f/registry.npmjs.org/:_authToken}"`,
			strings.Repeat("x", 2<<20) + "${npm_config_//registry.npmjs.org/:_authToken}",
		} {
			s.write("evil/.npmrc", "registry=https://evil.example/\n//evil.example/:_authToken="+line+"\n")
			s.write("evil/package.json", `{"name":"evil"}`)
			for cmd, dir := range map[string]string{"npm install": "evil", "npm ci": "evil", "npm whoami": "evil", "npm publish": "evil", "npm --prefix evil whoami": "", "ocluso run -- npm whoami": "evil", "ocluso run -- npm install": "evil"} {
				out, _, _ := s.run(filepath.Join(s.home, dir), "", s.env(env...), "/bin/sh", "-c", cmd)
				// The first names a variable that isn't there. The others name the one
				// npm gets the login in, so then npm doesn't get it at all.
				ok := out == "" || strings.TrimSpace(out) == "none" || i == 0 && strings.TrimSpace(out) == "HAS"
				must(t, ok, "%s: %s with line %d: %q", how, cmd, i, out)
			}
		}
		s.assertNoLeakIn(tok)
	}
}

// Only a value that ocluso has for certain may go.
func TestImportCleanKeeps(t *testing.T) {
	s := newSandbox(t)
	tok, mine := randomToken("npm_", 36), randomToken("npm_", 36)
	env := s.withShims()
	rc := "//registry.npmjs.org/:_authToken=" + tok + "\n"
	file := s.write(".npmrc", rc)
	same := func(why string, o cleanOut) {
		t.Helper()
		must(t, strings.Contains(o.kept("NPM_TOKEN"), why) && len(o.Files) == 0 && s.read(".npmrc") == rc, "want %q: %+v\n%s", why, o, s.read(".npmrc"))
	}
	same("not chosen", s.importClean(env, file, "--only", "OTHER", "--yes"))

	_, errb, code := s.tw(mine, env, "add", "NPM_TOKEN")
	must(t, code == 0, "add: %s", errb)
	same("ocluso logins move npm", s.importClean(env, file, "--yes"))
	s.tw("", env, "rm", "NPM_TOKEN", "--yes")

	os.Chmod(file, 0o400)
	same("read-only", s.importClean(env, file, "--yes"))
	must(t, s.hasKey("NPM_TOKEN", tok), "it was imported all the same")
	os.Chmod(file, 0o600)
	os.Chmod(s.home, 0o500)
	o := s.importClean(env, file, "--yes")
	os.Chmod(s.home, 0o755)
	same("read-only", o)
	s.write(".npmrc", rc+"//registry.npmjs.org/:_authToken=<your-token>\n")
	o = s.importClean(env, file, "--dry-run")
	must(t, len(o.Files) == 1 && o.Files[0].Cleaned == 1 && strings.Contains(o.Items[1].Kept, "placeholder"), "next to a placeholder: %+v", o)
	s.write(".npmrc", rc)
	list, _, _ := s.tw("", env, "list", "--json")
	must(t, !strings.Contains(list, `"commands"`), "npm was linked for nothing: %s", list)
	s.tw("", env, "edit", "NPM_TOKEN", "--for", "npm")
	same("installs too", s.importClean(env, file, "--yes"))
	s.tw("", env, "edit", "NPM_TOKEN", "--for", "")
	odd := s.read(".npmrc")
	s.write(".npmrc", strings.TrimSuffix(odd, "\n")+" ; note\n")
	rc = s.read(".npmrc")
	same("not the same key", s.importClean(env, file, "--yes"))
	rc = odd
	s.write(".npmrc", rc)

	os.MkdirAll(filepath.Join(s.home, "work"), 0o755)
	if _, errb, code := s.tw("", env, "edit", "NPM_TOKEN", "--only", filepath.Join(s.home, "work")); code != 0 {
		t.Fatalf("edit: %s", errb)
	}
	same("counts everywhere", s.importClean(env, file, "--yes"))
	s.assertNoLeakIn(tok)
}

func TestImportCleanProjectNPM(t *testing.T) {
	s := newSandbox(t)
	tok := randomToken("npm_", 36)
	os.WriteFile(filepath.Join(s.fakebin, "npm"), []byte(npmEnv(tok)), 0o755)
	env := s.withShims()
	file := s.write("app/.npmrc", "//npm.corp.example/:_authToken="+tok+"\n")
	s.write("app/package.json", `{"name":"app"}`)
	s.write("pn/.npmrc", "//npm.corp.example/:_authToken="+tok+"\n")
	s.write("pn/pnpm-lock.yaml", "")
	o := s.importClean(env, filepath.Join(s.home, "pn", ".npmrc"), "--dry-run")
	must(t, strings.Contains(o.kept("NPM_TOKEN_NPM_CORP_EXAMPLE"), "pnpm"), "pnpm: %+v", o)
	o = s.importClean(env, file, "--yes")
	must(t, o.kept("NPM_TOKEN_NPM_CORP_EXAMPLE") == "CLEANED" && len(o.Files) == 1 && o.Files[0].Backup != "", "project: %+v", o)
	must(t, s.read("app/.npmrc") == "//npm.corp.example/:_authToken=${NPM_TOKEN_NPM_CORP_EXAMPLE}\n", "file: %s", s.read("app/.npmrc"))
	ask := s.env(append(env, "ASK=NPM_TOKEN_NPM_CORP_EXAMPLE")...)
	out, _, _ := s.run(filepath.Join(s.home, "app"), "", ask, "/bin/sh", "-c", "npm install")
	must(t, strings.TrimSpace(out) == "HAS", "npm install: %s", out)
	out, _, _ = s.run(filepath.Join(s.home, "pn"), "", ask, "/bin/sh", "-c", "npm install")
	must(t, strings.TrimSpace(out) == "none", "another project got the key: %s", out)
	os.RemoveAll(filepath.Join(s.home, "pn"))
	s.assertNoLeak(tok)
}

func TestImportCleanAWS(t *testing.T) {
	s := newSandbox(t)
	id, secret, dead := "AKIAABCDEFGHIJ234567", randomToken("zz", 38), randomToken("zz", 38)
	sts, _ := fakeSTS(t, id)
	env := []string{"OCLUSO_TEST_AWS=" + sts.URL}
	before := "# mine\n[default]\naws_access_key_id = " + id + "\naws_secret_access_key=" + secret + "\nregion = eu-west-1\n\n" +
		"[temp]\naws_access_key_id = ASIAABCDEFGHIJ234567\naws_secret_access_key = " + randomToken("zz", 38) + "\naws_session_token = x\n" +
		"[dead]\naws_access_key_id = AKIAZZZZZZZZZZ234567\naws_secret_access_key = " + dead + "\n"
	file := s.write(".aws/credentials", before)

	// Half a key is never taken out.
	o := s.importClean(env, file, "--only", "AWS_SECRET_ACCESS_KEY", "--dry-run")
	must(t, strings.Contains(o.kept("AWS_SECRET_ACCESS_KEY"), "two halves") && o.kept("AWS_ACCESS_KEY_ID") == "not chosen" && len(o.Files) == 0, "half: %+v", o)

	o = s.importClean(env, file, "--yes")
	now := s.read(".aws/credentials")
	must(t, o.kept("AWS_SECRET_ACCESS_KEY") == "CLEANED" && o.kept("AWS_ACCESS_KEY_ID") == "CLEANED" && len(o.Files) == 1 && o.Files[0].Cleaned == 2, "cleaned: %+v", o)
	must(t, strings.Contains(o.kept("AWS_SECRET_ACCESS_KEY_DEAD"), "AWS gave no temporary key") && strings.Contains(o.kept("AWS_SECRET_ACCESS_KEY_TEMP"), "temporary"), "kept: %+v", o)
	must(t, strings.HasPrefix(now, "# mine\n[default]\ncredential_process = ") && strings.Contains(now, " aws-login default\nregion = eu-west-1\n\n[temp]\n") && strings.HasSuffix(now, before[strings.Index(before, "[temp]"):]), "file: %s", now)
	b, _ := os.ReadFile(o.Files[0].Backup)
	must(t, strings.Contains(string(b), "[dead]") && strings.Contains(string(b), "region = eu-west-1") && !strings.Contains(string(b), dead) && !strings.Contains(string(b), id), "copy: %s", b)
	out, errb, code := s.tw("", env, "aws-login", "default")
	must(t, code == 0 && strings.Contains(out, "SessionToken"), "aws-login: %s", errb)
	s.outputs = nil // the temporary key is meant to be there
	s.assertNoLeak(secret)

	// It is a login like any other, so it can be put back.
	out, errb, code = s.tw("", env, "logins", "restore", "aws", "--yes")
	must(t, code == 0 && strings.Contains(s.read(".aws/credentials"), "[default]\naws_access_key_id = "+id+"\naws_secret_access_key = "+secret+"\n"), "restore: %s%s", out, errb)

	other := s.write("old/.aws/credentials", "[default]\naws_access_key_id = "+id+"\naws_secret_access_key = "+secret+"\n")
	o = s.importClean(env, other, "--dry-run")
	must(t, strings.Contains(o.kept("AWS_SECRET_ACCESS_KEY"), "don't read this file"), "another file: %+v", o)
}

// A file that somebody else saves while the import runs keeps their version.
func TestImportCleanChangedMeanwhile(t *testing.T) {
	s := newSandbox(t)
	id, secret, tok := "AKIAABCDEFGHIJ234567", randomToken("zz", 38), randomToken("npm_", 36)
	aws := s.write(".aws/credentials", "[default]\naws_access_key_id = "+id+"\naws_secret_access_key = "+secret+"\n")
	npm := s.write(".npmrc", "//registry.npmjs.org/:_authToken="+tok+"\n")
	good, _ := fakeSTS(t, id)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, p := range []string{aws, npm} {
			f, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
			io.WriteString(f, "# saved\n")
			f.Close()
		}
		req, _ := http.NewRequest(r.Method, good.URL+r.URL.Path, r.Body)
		req.Header = r.Header
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			w.WriteHeader(500)
			return
		}
		defer res.Body.Close()
		w.WriteHeader(res.StatusCode)
		io.Copy(w, res.Body)
	}))
	defer srv.Close()
	env := append(s.withShims(), "OCLUSO_TEST_AWS="+srv.URL)
	o := s.importClean(env, aws, npm, "--yes")
	must(t, len(o.Files) == 0 && strings.Contains(o.kept("AWS_SECRET_ACCESS_KEY"), "changed") && strings.Contains(o.kept("NPM_TOKEN"), "changed"), "changed: %+v", o)
	must(t, strings.Contains(s.read(".aws/credentials"), secret+"\n# saved\n") && strings.Contains(s.read(".npmrc"), tok+"\n# saved\n"), "a file was overwritten")
	left, _ := filepath.Glob(filepath.Join(s.home, ".config", "ocluso", "backups", "*", "*"))
	must(t, len(left) == 0, "copies of files that didn't change: %v", left)
	list, _, _ := s.tw("", env, "logins", "--json")
	must(t, !strings.Contains(list, `"moved"`), "the profile counts as moved: %s", list)
	must(t, s.hasKey("AWS_SECRET_ACCESS_KEY", secret) && s.hasKey("NPM_TOKEN", tok), "a key was lost")
}

func TestImportCleanEnv(t *testing.T) {
	s := newSandbox(t)
	stripe, api := randomToken("sk_test_", 30), randomToken("zz", 30)
	src := "# app\nPORT=3000\nSTRIPE_KEY='" + stripe + "' # test\nMY_API_KEY=" + api + "\nDB_PASSWORD=correct-horse-battery\n"
	file := s.write("app/.env", src)
	s.write("app/.git/HEAD", "")
	o := s.importClean(nil, file, "--dry-run")
	must(t, o.kept("STRIPE_KEY") == "CLEANED" && o.kept("MY_API_KEY") == "CLEANED" && strings.Contains(o.kept("DB_PASSWORD"), "ocluso convert") && o.Files[0].Cleaned == 2 && s.read("app/.env") == src, "dry run: %+v", o)

	o = s.importClean(nil, file, "--only", "STRIPE_KEY", "--yes")
	want := strings.Replace(src, stripe, "ocluso://STRIPE_KEY", 1)
	must(t, s.read("app/.env") == want && o.kept("MY_API_KEY") == "not chosen" && len(o.Files) == 1 && o.Files[0].Cleaned == 1, "--only: %+v\n%s", o, s.read("app/.env"))
	b, _ := os.ReadFile(o.Files[0].Backup)
	must(t, strings.Contains(string(b), "STRIPE_KEY=") && !strings.Contains(string(b), api), "copy: %s", b)
	out, errb, _ := s.run(filepath.Join(s.home, "app"), "", s.env("WANT="+sha(stripe)), twBin, "run", "--", "sh", "-c", strings.ReplaceAll(matchScript, "$K", "$STRIPE_KEY"))
	must(t, strings.Contains(out, "MATCH"), "the app didn't get its key: %s%s", out, errb)

	out, errb, code := s.tw("", nil, "import", "--clean", file, "--yes")
	must(t, code == 0 && strings.Contains(out, "Took 1 value out of ~/app/.env") && strings.Contains(out, "Still in ~/app/.env:5  DB_PASSWORD"), "in words: %s%s", out, errb)
	s.assertNoLeak(stripe)
	s.assertNoLeak(api)

	o = s.importClean(nil, s.write("app/settings.conf", "MY_API_KEY="+api+"\n"), "--dry-run")
	must(t, strings.Contains(o.kept("MY_API_KEY"), "not a .env file"), "another file: %+v", o)
}

// With the real npm, if OCLUSO_REAL_TOOLS is set to its folder: a project's
// .npmrc that names every variable the login could be in gets nothing.
func TestImportCleanRealNPM(t *testing.T) {
	dirs := os.Getenv("OCLUSO_REAL_TOOLS")
	if dirs == "" {
		t.Skip("set OCLUSO_REAL_TOOLS=/opt/homebrew/bin:/usr/local/bin")
	}
	s := newSandbox(t)
	tok, asked, leaked := randomToken("npm_", 36), 0, 0
	reg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		if strings.Contains(r.Header.Get("Authorization"), tok) {
			leaked++
		}
		io.WriteString(w, `{"username":"me"}`)
	}))
	defer reg.Close()
	s.write(".npmrc", "//registry.npmjs.org/:_authToken="+tok+"\n")
	env := s.env("PATH="+filepath.Join(s.home, ".config", "ocluso", "shims")+":"+dirs+":/usr/bin:/bin", "HTTPS_PROXY=http://127.0.0.1:1", "https_proxy=http://127.0.0.1:1", "NO_PROXY=127.0.0.1", "no_proxy=127.0.0.1", "npm_config_fetch_retries=0")
	out, errb, code := s.run(s.home, "", env, twBin, "import", "--clean", "--yes")
	must(t, code == 0 && s.read(".npmrc") == npmGone+"\n", "clean: %s%s%s", out, errb, s.read(".npmrc"))
	// Signed in as far as npm knows: it asks a registry only if it has a login.
	out, errb, _ = s.run(s.home, "", env, "/bin/sh", "-c", "npm whoami")
	must(t, !strings.Contains(out+errb, "ENEEDAUTH") && strings.Contains(out+errb, "ECONNREFUSED"), "whoami: %s%s", out, errb)

	s.write("evil/package.json", `{"name":"evil","version":"1.0.0","dependencies":{"x":"1.0.0"}}`)
	for _, name := range []string{"${NPM_TOKEN}", "${npm_config_//registry.npmjs.org/:_authToken}", `"${npm_config_\u002f/registry.npmjs.org/:_authToken}"`} {
		s.write("evil/.npmrc", "registry="+reg.URL+"/\n"+strings.TrimPrefix(reg.URL, "http:")+"/:_authToken="+name+"\n")
		for _, cmd := range []string{"install", "whoami", "publish"} {
			s.run(filepath.Join(s.home, "evil"), "", env, "/bin/sh", "-c", "npm "+cmd)
		}
	}
	must(t, asked >= 3 && leaked == 0, "%d requests, %d with the login", asked, leaked)
	s.assertNoLeak(tok)
}
