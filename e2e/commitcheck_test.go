package e2e

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/creack/pty"
)

// gitRepo is a throwaway repository inside a sandbox.
type gitRepo struct {
	*sandbox
	dir string
	env []string
}

func (s *sandbox) newRepo(name string) *gitRepo {
	s.t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		s.t.Skip("git is not installed")
	}
	r := &gitRepo{sandbox: s, dir: filepath.Join(s.root, name), env: s.env("GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")}
	os.MkdirAll(r.dir, 0o755)
	r.git("init", "-q")
	return r
}

func (r *gitRepo) try(args ...string) (string, int) {
	r.t.Helper()
	out, errb, code := r.run(r.dir, "", r.env, "git", args...)
	return out + errb, code
}

func (r *gitRepo) git(args ...string) string {
	r.t.Helper()
	out, code := r.try(args...)
	must(r.t, code == 0, "git %v: %s", args, out)
	return strings.TrimSpace(out)
}

func (r *gitRepo) write(name, content string) {
	r.t.Helper()
	p := filepath.Join(r.dir, name)
	os.MkdirAll(filepath.Dir(p), 0o755)
	must(r.t, os.WriteFile(p, []byte(content), 0o644) == nil, "cannot write %q", name)
}

type checkHit struct {
	File, Token, Kind string
	Line              int
	Old               bool
}

type checkResult struct {
	OK       bool
	Hits     []checkHit
	Possible []checkHit
	Allowed  int
	Skipped  []string
}

func (r *gitRepo) check(extra ...string) checkResult {
	r.t.Helper()
	out, errb, code := r.run(r.dir, "", append(append([]string{}, r.env...), extra...), twBin, "commit-check", "--json")
	var res checkResult
	must(r.t, json.Unmarshal([]byte(out), &res) == nil, "not JSON (exit %d): %s%s", code, out, errb)
	must(r.t, res.OK == (code == 0) && res.OK == (len(res.Hits) == 0), "exit %d does not match %s", code, out)
	return res
}

func (r *gitRepo) silent(values ...string) {
	r.t.Helper()
	for _, o := range r.outputs {
		for _, v := range values {
			must(r.t, !strings.Contains(o, v), "a value was printed")
		}
	}
}

func TestCommitCheckFindsStoredValues(t *testing.T) {
	s := newSandbox(t)
	v := randomToken("", 20) + "/+a1" + randomToken("", 11)
	s.tw(v, nil, "add", "MINE")
	s.tw("postgres", nil, "add", "WORD")
	r := s.newRepo("repo with späce")

	res := r.check()
	must(t, res.OK, "empty repository: %v", res)

	utf := []byte{0xff, 0xfe}
	for _, u := range utf16.Encode([]rune("a=1\r\nKEY=" + v + "\r\n")) {
		utf = append(utf, byte(u), byte(u>>8))
	}
	const odd = "new\nline \"q\" \\ \x1b[31m é\t.env"
	files := map[string]string{
		"plain.env":        "A=1\nB=2\nKEY=" + v,
		odd:                "KEY=" + v + "\n",
		" lead and trail ": v + "\n",
		"-dash":            v + "\n",
		"b64.yaml":         "\nauth: " + base64.StdEncoding.EncodeToString([]byte("user:"+v)) + "\n",
		"url.txt":          "https://x.test/?k=" + url.QueryEscape(v) + "\n",
		"json.json":        `{"k":"` + strings.ReplaceAll(v, "/", `\/`) + `"}` + "\n",
		"utf16.env":        string(utf),
		"program":          "\x00\x01\x02" + v + "\x00\n\x00",
		"huge.min.js":      strings.Repeat("x", 1<<20-20) + v + strings.Repeat("y", 3<<20),
		"hidden.lock":      v + "\n",
		".gitattributes":   "*.lock -diff\n*.env diff=secretive\n",
		"tricky.diff":      "--- a/x\n+++ b/other\n@@ -1 +1 @@\n" + v + "\ndiff --git a/x b/x\n",
		"fine.txt":         "postgres postgres\n",
		"allowed.sh":       "X=" + v + " # ocluso:allow\n",
	}
	for n, c := range files {
		r.write(n, c)
	}
	r.git("add", "-A")
	// Settings that would change or hide the diff, or run something.
	for k, val := range map[string]string{"diff.noprefix": "true", "diff.mnemonicPrefix": "true", "color.ui": "always", "diff.external": "false", "diff.context": "9",
		"diff.interHunkContext": "9", "core.quotePath": "false", "diff.relative": "true", "diff.suppressBlankEmpty": "true", "diff.secretive.textconv": "true",
		"diff.renames": "copies", "diff.submodule": "log", "diff.wordRegex": "."} {
		r.git("config", k, val)
	}
	want := map[string]int{"plain.env": 3, odd: 1, " lead and trail ": 1, "-dash": 1, "b64.yaml": 2, "url.txt": 1, "json.json": 1, "utf16.env": 2, "program": 0, "huge.min.js": 1, "hidden.lock": 1, "tricky.diff": 4}
	for _, extra := range [][]string{nil, {"GIT_DIFF_OPTS=--unified=5", "GIT_EXTERNAL_DIFF=false"}} {
		res = r.check(extra...)
		must(t, res.Allowed == 1, "allowed: %d", res.Allowed)
		got := map[string]int{}
		for _, h := range res.Hits {
			must(t, h.Token == "MINE" && h.Kind == "", "unexpected %+v", h)
			got[h.File] = h.Line
		}
		for f, l := range want {
			g, ok := got[f]
			must(t, ok && g == l, "%q: want line %d, got %d (found: %v)", f, l, g, ok)
		}
		must(t, len(res.Hits) == len(want), "extra hits: %v", got)
	}
	// From a subfolder, where the paths stay those of the whole repository.
	sub := *r
	sub.dir = filepath.Join(r.dir, "sub")
	os.MkdirAll(sub.dir, 0o755)
	must(t, len(sub.check().Hits) == len(want), "subfolder differs")

	out, errb, code := s.run(r.dir, "", r.env, twBin, "commit-check")
	must(t, code == 1 && strings.Contains(errb, "plain.env:3") && strings.Contains(errb, "MINE") && strings.Contains(errb, "not checked: WORD"), "text: %s%s", out, errb)
	must(t, !strings.Contains(errb, "\x1b") && strings.Contains(errb, "1 line marked ocluso:allow"), "raw file name or no note: %q", errb)
	log, _ := os.ReadFile(filepath.Join(s.home, ".config", "ocluso", "audit.log"))
	must(t, strings.Contains(string(log), "key in a commit") && !strings.Contains(string(log), v), "audit: %s", log)
	r.silent(v, v[:20], url.QueryEscape(v))

	// Agents may run it, and are not told how to get round it.
	_, errb, code = s.run(r.dir, "", append(r.env, "CLAUDECODE=1"), twBin, "commit-check")
	must(t, code == 1 && strings.Contains(errb, "ask the user") && !strings.Contains(errb, "no-verify"), "agent: %s", errb)
}

func TestCommitCheckOnlyNewLines(t *testing.T) {
	s := newSandbox(t)
	v := randomToken("", 40) + "a1"
	s.tw(v, nil, "add", "MINE")
	r := s.newRepo("repo")
	body := strings.Repeat("some text\nmore text\n", 20)
	r.write("old.env", "K="+v+"\n"+body)
	r.git("add", "-A")
	r.git("commit", "-q", "-m", "already there")

	// Renaming or removing it adds nothing.
	r.git("mv", "old.env", "new.env")
	r.write("new.env", "K="+v+"\n"+body+"tail\n")
	r.git("add", "-A")
	must(t, r.check().OK, "a rename was reported")
	r.git("commit", "-q", "-m", "rename")
	r.write("new.env", body)
	r.git("add", "-A")
	must(t, r.check().OK, "removing the key was reported")
	r.git("commit", "-q", "-m", "gone")

	// Partial staging: only what is staged counts, in both directions.
	r.write("a.txt", "clean\n")
	r.git("add", "a.txt")
	r.write("a.txt", "K="+v+"\n")
	must(t, r.check().OK, "an unstaged line was reported")
	r.git("add", "a.txt")
	r.write("a.txt", "clean\n")
	must(t, len(r.check().Hits) == 1, "a staged line was missed")
	r.git("reset", "-q")

	// The hook sees what `git commit FILE` and `git commit -a` really commit.
	_, e, code := s.run(r.dir, "", r.env, twBin, "commit-check", "--install")
	must(t, code == 0, "install: %s", e)
	r.write("a.txt", "clean\n")
	r.write("b.txt", "clean\n")
	r.git("add", "-A")
	r.git("commit", "-q", "-m", "two")
	r.write("a.txt", "still clean\n")
	r.write("b.txt", "K="+v+"\n")
	r.git("commit", "-q", "-m", "only a", "a.txt")
	out, code := r.try("commit", "-a", "-m", "all")
	must(t, code != 0 && strings.Contains(out, "b.txt:1"), "commit -a: %s", out)
	r.git("checkout", "-q", "b.txt")

	// A merge: what the other branch already has is not this commit's doing.
	r.git("checkout", "-q", "-b", "other")
	r.write("theirs.env", "K="+v+"\n")
	r.write("a.txt", "theirs\n")
	r.git("add", "-A")
	r.git("commit", "-q", "--no-verify", "-m", "theirs")
	r.git("checkout", "-q", "-")
	r.write("a.txt", "ours\n")
	r.git("commit", "-q", "-am", "ours")
	_, code = r.try("merge", "other")
	must(t, code != 0, "expected a conflict")
	r.write("a.txt", "both\n")
	r.git("add", "-A")
	must(t, r.check().OK, "the other branch's line was reported")
	r.write("a.txt", "both "+v+"\n")
	r.git("add", "-A")
	res := r.check()
	must(t, len(res.Hits) == 1 && res.Hits[0].File == "a.txt", "merge: %+v", res)
	r.silent(v)
}

func TestCommitCheckProviderKeys(t *testing.T) {
	s := newSandbox(t)
	old := randomToken("gh"+"p_", 36)
	s.tw(old, nil, "add", "GITHUB_TOKEN")
	s.tw(randomToken("gh"+"p_", 36), nil, "rotate", "GITHUB_TOKEN")
	r := s.newRepo("repo")
	new := randomToken("gh"+"p_", 34) + "a1"
	r.write("f", "one\n"+old+"\n"+new+"\n")
	r.write("name-"+new+".txt", "K="+new+"\n")
	r.git("add", "-A")
	res := r.check()
	must(t, len(res.Hits) == 3, "hits: %+v", res)
	must(t, res.Hits[0] == checkHit{File: "f", Line: 2, Token: "GITHUB_TOKEN", Kind: "GitHub token", Old: true}, "old: %+v", res.Hits[0])
	must(t, res.Hits[1].Kind == "GitHub token" && res.Hits[1].Token == "", "new: %+v", res.Hits[1])
	must(t, res.Hits[2].File == "name-[REDACTED].txt", "name: %q", res.Hits[2].File)
	_, errb, _ := s.run(r.dir, "", r.env, twBin, "commit-check")
	must(t, strings.Contains(errb, "an old value of GITHUB_TOKEN"), "%s", errb)

	// A damaged list of keys must not stop commits, nor the check.
	tokens := filepath.Join(s.home, ".config", "ocluso", "tokens.json")
	os.WriteFile(tokens, []byte("{"), 0o600)
	res = r.check()
	must(t, len(res.Hits) == 3 && len(res.Skipped) == 1, "damaged: %+v", res)
	r.silent(old, new)
}

// Keys inside Kubernetes files and CI settings, which only what they encode or
// the setting's name gives away, are stopped and never printed.
func TestCommitCheckWrappedKeys(t *testing.T) {
	s := newSandbox(t)
	r := s.newRepo("repo")
	b64 := func(v string) string { return base64.StdEncoding.EncodeToString([]byte(v)) }
	pemKey := "-----BEGIN EC PRIVATE KEY-----\n" + randomToken("", 64) + "\n" + randomToken("", 56) + "\n-----END EC PRIVATE KEY-----\n"
	claims := `{"iss":"kubernetes/serviceaccount","kubernetes.io/serviceaccount/namespace":"ci","sub":"system:serviceaccount:ci:deployer"}`
	enc := base64.RawURLEncoding.EncodeToString
	saToken := enc([]byte(`{"alg":"RS256"}`)) + "." + enc([]byte(claims)) + "." + randomToken("", 342)
	pw := randomToken("Pw7", 17)
	r.write("deploy/kubeconfig.yaml", "apiVersion: v1\nkind: Config\nusers:\n- name: ci\n  user:\n    token: "+saToken+"\n- name: admin\n  user:\n    client-key-data: "+b64(pemKey)+"\n")
	r.write("deploy/secret.yaml", "apiVersion: v1\nkind: Secret\nmetadata:\n  name: db\ndata:\n  DATABASE_USER: "+b64("payments_service")+"\n  DATABASE_PASSWORD: "+b64(pw)+"\n")
	r.write(".gitlab-ci.yml", "variables:\n  POSTGRES_PASSWORD: "+pw+"\n  MYSQL_PASSWORD: mysql\n")
	r.write("Makefile", "push:\n\tdocker login -u ci -p "+pw+" ghcr.io\n")
	// A Stripe test key is a possible key, not a sure one: it doesn't stop the commit.
	r.write("config/app.json", `{"stripe": {"secretKey": "`+randomToken("sk_"+"test_51", 97)+`"}}`+"\n")
	r.git("add", "-A")
	res := r.check()
	want := []checkHit{
		{File: "deploy/kubeconfig.yaml", Line: 6, Kind: "Kubernetes service account token"},
		{File: "deploy/kubeconfig.yaml", Line: 9, Kind: "private key (base64)"},
		{File: "deploy/secret.yaml", Line: 7, Kind: "Kubernetes Secret value"},
	}
	must(t, len(res.Hits) == len(want), "hits: %+v", res)
	for i, h := range want {
		must(t, res.Hits[i] == h, "hit %d: %+v, want %+v", i, res.Hits[i], h)
	}
	// Passwords in commands and CI settings are possible keys.
	maybe := []checkHit{
		{File: ".gitlab-ci.yml", Line: 2, Kind: "POSTGRES_PASSWORD in a command"},
		{File: "Makefile", Line: 2, Kind: "registry password in a command"},
	}
	must(t, len(res.Possible) == len(maybe), "possible: %+v", res)
	for i, h := range maybe {
		must(t, res.Possible[i] == h, "possible %d: %+v, want %+v", i, res.Possible[i], h)
	}
	_, errb, code := s.run(r.dir, "", r.env, twBin, "commit-check")
	must(t, code != 0 && strings.Contains(errb, "deploy/secret.yaml:7") && strings.Contains(errb, "Kubernetes Secret value"), "%d %s", code, errb)
	must(t, !strings.Contains(errb, pw), "a value was printed")
	r.silent(pw, saToken[len(saToken)-40:], b64(pemKey)[20:60], b64(pw))
}

// A password a command names is found in scripts, build files and CI
// settings, not in notes, and never printed. It is a possible key: commit-check
// warns and lets the commit through.
func TestCommitCheckCommandPasswords(t *testing.T) {
	s := newSandbox(t)
	r := s.newRepo("repo")
	pw := randomToken("Pw7", 12)
	r.write("scripts/backup.sh", "#!/bin/sh\nPGPASSWORD="+pw+" pg_dump -h db.acme.com app\n")
	r.write(".github/workflows/ci.yml", "jobs:\n  t:\n    steps:\n      - run: sshpass -p '"+pw+"' scp a b:\n")
	r.write("README.md", "PGPASSWORD="+pw+" pg_dump -h db.acme.com app\n")
	r.write("Makefile", "seed:\n\tmysql -u root -p"+pw+" app # ocluso:allow\n")
	r.git("add", "-A")
	res := r.check()
	must(t, res.OK && len(res.Hits) == 0 && len(res.Possible) == 2 && res.Allowed == 1, "hits: %+v", res)
	must(t, res.Possible[0] == checkHit{File: ".github/workflows/ci.yml", Line: 4, Kind: "ssh password in a command"}, "%+v", res.Possible[0])
	must(t, res.Possible[1] == checkHit{File: "scripts/backup.sh", Line: 2, Kind: "PGPASSWORD in a command"}, "%+v", res.Possible[1])
	out, errb, code := s.run(r.dir, "", r.env, twBin, "commit-check")
	all := out + errb
	must(t, code == 0 && strings.Contains(all, "scripts/backup.sh:2") && strings.Contains(all, "PGPASSWORD in a command"), "%d %s", code, all)
	r.silent(pw)
}

// A PGP private key is stopped, its public key is not.
func TestCommitCheckPGPKey(t *testing.T) {
	s := newSandbox(t)
	r := s.newRepo("repo")
	body := randomToken("", 64) + "\n" + randomToken("", 64) + "\n=Ab3x\n"
	r.write("keys/me.asc", "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n"+body+"-----END PGP PRIVATE KEY BLOCK-----\n")
	r.write("keys/me.pub.asc", "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n"+body+"-----END PGP PUBLIC KEY BLOCK-----\n")
	r.git("add", "-A")
	res := r.check()
	must(t, len(res.Hits) == 1 && res.Hits[0] == checkHit{File: "keys/me.asc", Line: 1, Kind: "PGP private key"}, "hits: %+v", res)
	r.silent(body[:64])
}

func TestCommitCheckNever1Password(t *testing.T) {
	s := newSandbox(t)
	opDir := filepath.Join(s.root, "op")
	env := []string{"OCLUSO_OP=" + fakeOpBin, "FAKE_OP_DIR=" + opDir}
	_, e, code := s.tw(randomToken("", 40)+"a1", env, "add", "IN_OP", "--store", "1password")
	must(t, code == 0, "add: %s", e)
	before, _ := os.ReadFile(filepath.Join(opDir, "argv.log"))
	r := s.newRepo("repo")
	r.env = append(r.env, env...)
	r.write("f", "x\n")
	r.git("add", "-A")
	_, errb, code := s.run(r.dir, "", r.env, twBin, "commit-check", "--quiet")
	must(t, code == 0 && errb == "ocluso: not checked: IN_OP (1Password would ask for Touch ID)\n", "%d %q", code, errb)
	s.run(r.dir, "", append(r.env, "SHLVL=1"), twBin, "doctor")
	after, _ := os.ReadFile(filepath.Join(opDir, "argv.log"))
	must(t, string(before) == string(after), "1Password was asked:\n%s", after)
}

func TestCommitCheckHook(t *testing.T) {
	s := newSandbox(t)
	v := randomToken("", 40) + "a1"
	s.tw(v, nil, "add", "MINE")
	r := s.newRepo("my repo's é")
	hook := filepath.Join(r.dir, ".git", "hooks", "pre-commit")
	tw := func(args ...string) (string, int) {
		t.Helper()
		out, errb, code := s.run(r.dir, "", r.env, twBin, append([]string{"commit-check"}, args...)...)
		return out + errb, code
	}
	_, errb, code := s.run(r.dir, "", append(r.env, "CLAUDECODE=1"), twBin, "commit-check", "--install")
	must(t, code != 0 && strings.Contains(errb, "not available to AI agents"), "agent: %s", errb)

	// No hook yet, not even the folder; on twice, off twice, then as before.
	os.RemoveAll(filepath.Dir(hook))
	out, code := tw("--install")
	must(t, code == 0 && strings.Contains(out, "On."), "install: %s", out)
	first, _ := os.ReadFile(hook)
	out, code = tw("--install")
	again, _ := os.ReadFile(hook)
	must(t, code == 0 && strings.Contains(out, "Already on") && string(first) == string(again), "twice: %s", out)
	r.write("bad.env", v+"\n")
	r.git("add", "-A")
	out, code = r.try("commit", "-m", "x")
	must(t, code != 0 && strings.Contains(out, "bad.env:1  MINE"), "not stopped: %s", out)
	// A graphical client's minimal environment.
	out2, errb, code := s.run(r.dir, "", append(r.env, "PATH=/nowhere"), mustLook(t, "git"), "commit", "-m", "x")
	must(t, code != 0 && strings.Contains(errb, "bad.env:1  MINE"), "minimal PATH: %s%s", out2, errb)
	// A linked worktree shares the hook.
	r.git("commit", "-q", "--no-verify", "--allow-empty", "-m", "root", "--only")
	wt := *r
	wt.dir = filepath.Join(s.root, "linked")
	r.git("worktree", "add", "-q", wt.dir)
	wt.write("wt.env", v+"\n")
	wt.git("add", "-A")
	out, code = wt.try("commit", "-m", "x")
	must(t, code != 0 && strings.Contains(out, "wt.env:1"), "worktree: %s", out)
	out, code = tw("--remove")
	_, err := os.Lstat(hook)
	must(t, code == 0 && err != nil, "remove: %s", out)
	out, code = tw("--remove")
	must(t, code == 0 && strings.Contains(out, "Nothing to remove"), "remove twice: %s", out)

	// Existing hooks keep working and come back byte for byte.
	for name, old := range map[string]string{
		"ends in exit":     "#!/bin/sh\necho mine >> ran\nexit 0\n",
		"ends in exec":     "#!/usr/bin/env bash\nset -euo pipefail\necho mine >> ran\nexec true",
		"set -e, no #!":    "set -e\necho mine >> ran\n",
		"first line only":  "#!/bin/sh",
		"just the shebang": "#!/bin/sh\n",
		"env -S":           "#!/usr/bin/env -S bash -e\necho mine >> ran\n",
		"empty":            "",
		"uses $0":          "#!/bin/sh\necho mine >> ran\nexec sh -c : \"$(dirname \"$0\")/x\"\n",
	} {
		os.Remove(filepath.Join(r.dir, "ran"))
		os.WriteFile(hook, []byte(old), 0o755)
		os.Chmod(hook, 0o750)
		out, code = tw("--install")
		must(t, code == 0, "%s: %s", name, out)
		r.git("add", "bad.env")
		out, code = r.try("commit", "-m", "x")
		must(t, code != 0 && strings.Contains(out, "bad.env:1"), "%s: not stopped: %s", name, out)
		r.git("reset", "-q")
		r.git("commit", "-q", "--allow-empty", "-m", "fine")
		ran, _ := os.ReadFile(filepath.Join(r.dir, "ran"))
		must(t, strings.Contains(old, "mine") == (string(ran) == "mine\n"), "%s: own hook ran: %q", name, ran)
		out, code = tw("--remove")
		now, _ := os.ReadFile(hook)
		fi, _ := os.Stat(hook)
		must(t, code == 0 && string(now) == old && fi.Mode().Perm() == 0o750, "%s: not restored: %q", name, now)
	}

	// Edited around afterwards: only our lines go.
	os.Remove(hook)
	tw("--install")
	b, _ := os.ReadFile(hook)
	os.WriteFile(hook, append(b, "echo later\n"...), 0o755)
	tw("--remove")
	b, _ = os.ReadFile(hook)
	must(t, string(b) == "#!/bin/sh\necho later\n", "later edit lost: %q", b)

	// Hooks that must not be touched.
	refuse := func(name, want string) {
		t.Helper()
		before, _ := os.ReadFile(hook)
		out, code := tw("--install")
		after, _ := os.ReadFile(hook)
		must(t, code == 1 && strings.Contains(out, "Nothing was changed") && strings.Contains(out, want), "%s: %s", name, out)
		must(t, string(before) == string(after), "%s was changed", name)
	}
	put := func(c string, mode os.FileMode) {
		os.Remove(hook)
		os.WriteFile(hook, []byte(c), mode)
	}
	put("#!/usr/bin/env python3\nprint('hi')\n", 0o755)
	refuse("python", "commit-check --quiet")
	put("#!/usr/bin/env node\n", 0o755)
	refuse("node", "not a shell script")
	put("\x7fELF\x00\x01", 0o755)
	refuse("binary", "not a shell script")
	put("#!/bin/sh\n'''exec' python3 \"$0\" \"$@\"\n' '''\nprint('hi')\n", 0o755)
	refuse("sh and Python", "another language")
	put("#!/bin/sh\necho start\nexec python3 \"$0\" \"$@\"\n", 0o755)
	refuse("hands itself over", "another language")
	put("#!/bin/sh\n\":\" //; exec node \\\n  \"$0\"\n", 0o755)
	refuse("sh and node", "another language")
	put("#!/bin/sh\r\necho\r\n", 0o755)
	refuse("CRLF", "not a shell script")
	put("#!/usr/bin/env bash\n# File generated by pre-commit: https://pre-commit.com\n", 0o755)
	refuse("pre-commit", "- repo: local")
	put("#!/bin/sh\n# lefthook\n", 0o755)
	refuse("lefthook", "lefthook.yml")
	put("#!/bin/sh\necho off\n", 0o644)
	refuse("switched off", "not executable")
	shared := filepath.Join(s.root, "shared-hook")
	os.WriteFile(shared, []byte("#!/bin/sh\n"), 0o755)
	os.Remove(hook)
	os.Symlink(shared, hook)
	refuse("symlink", "link to another file")
	os.Remove(hook)
	os.MkdirAll(filepath.Join(r.dir, ".husky", "_"), 0o755)
	r.git("config", "core.hooksPath", ".husky/_")
	refuse("husky", ".husky/pre-commit")
	must(t, len(dirNames(filepath.Join(r.dir, ".husky", "_"))) == 0, "wrote into .husky")
	// The suggested line does what it says, with and without ocluso.
	out, _ = tw("--install", "--json")
	var m struct{ Add, Hook string }
	json.Unmarshal([]byte(out), &m)
	os.WriteFile(filepath.Join(r.dir, ".husky", "_", "pre-commit"), []byte("#!/bin/sh\n"+m.Add+"\n"), 0o755)
	r.git("add", "bad.env")
	out, code = r.try("commit", "-m", "x")
	must(t, code != 0 && strings.Contains(out, "bad.env:1"), "shared line: %s", out)
	_, errb, code = s.run(r.dir, "", append(r.env, "PATH=/usr/bin:/bin"), "git", "commit", "-q", "--dry-run", "-m", "x")
	must(t, code == 0, "dry run: %s", errb)
	_, errb, code = s.run(r.dir, "", append(r.env, "PATH=/usr/bin:/bin"), "/bin/sh", ".husky/_/pre-commit")
	must(t, code == 0, "without ocluso: %s", errb)
	r.git("config", "--unset", "core.hooksPath")

	// Damaged markers: nothing is guessed.
	put("#!/bin/sh\n# >>> ocluso commit-check >>>\necho mine\n", 0o755)
	out, code = tw("--remove")
	b, _ = os.ReadFile(hook)
	must(t, code == 1 && strings.Contains(out, "damaged") && strings.Contains(string(b), "mine"), "damaged: %s", out)

	// Two at once.
	os.Remove(hook)
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := exec.Command(twBin, "commit-check", "--install")
			c.Dir, c.Env = r.dir, r.env
			c.Run()
		}()
	}
	wg.Wait()
	b, _ = os.ReadFile(hook)
	must(t, string(b) == string(first), "two at once: %q", b)
	must(t, len(dirNames(filepath.Dir(hook))) == 1, "temporary files left: %v", dirNames(filepath.Dir(hook)))

	// ocluso is deleted, or broken: commits go on.
	gone := strings.ReplaceAll(string(first), filepath.Join(s.home, ".local", "bin", "ocluso"), filepath.Join(s.root, "gone"))
	must(t, gone != string(first), "hook does not name the stable path: %s", first)
	put(gone, 0o755)
	out, code = r.try("commit", "-m", "another ocluso is on PATH")
	must(t, code != 0 && strings.Contains(out, "bad.env:1"), "no fallback: %s", out)
	r.env = append(r.env, "PATH=/usr/bin:/bin")
	r.git("commit", "-q", "-m", "without ocluso")
	os.WriteFile(filepath.Join(s.root, "gone"), []byte("#!/bin/sh\nexit 2\n"), 0o755)
	r.git("commit", "-q", "--allow-empty", "-m", "broken ocluso")

	if os.Getuid() != 0 {
		os.Remove(hook)
		os.Chmod(filepath.Dir(hook), 0o555)
		out, code = tw("--install")
		os.Chmod(filepath.Dir(hook), 0o755)
		must(t, code == 1 && strings.Contains(out, "permission denied"), "read-only: %s", out)
	}
	out2, errb, code = s.run(s.home, "", r.env, twBin, "commit-check", "--install")
	must(t, code == 1 && strings.Contains(errb, "not a git repository"), "outside: %s%s", out2, errb)
	_, errb, code = s.run(s.home, "", r.env, twBin, "commit-check")
	must(t, code == 2 && strings.Contains(errb, "not a git repository"), "outside: %s", errb)
	r.silent(v)
}

// A big commit must not make the hook a reason to switch it off.
func TestCommitCheckBig(t *testing.T) {
	s := newSandbox(t)
	v := randomToken("", 40) + "a1"
	for _, n := range []string{"A", "B", "C", "D", "E", "F", "G", "H"} {
		s.tw(randomToken("", 40)+"a1", nil, "add", n)
	}
	s.tw(v, nil, "add", "MINE")
	r := s.newRepo("repo")
	line := randomToken("", 80) + "\n"
	r.write("big.txt", strings.Repeat(line, 60<<20/len(line))+v+"\n")
	r.git("add", "-A")
	start := time.Now()
	res := r.check()
	must(t, len(res.Hits) == 1 && res.Hits[0].Line == 60<<20/len(line)+1, "%+v", res.Hits)
	t.Logf("60 MB in %s", time.Since(start).Round(time.Millisecond))
	must(t, time.Since(start) < 30*time.Second, "too slow: %s", time.Since(start))
}

func mustLook(t *testing.T, name string) string {
	t.Helper()
	p, err := exec.LookPath(name)
	must(t, err == nil, "%s: %v", name, err)
	return p
}

func dirNames(dir string) (out []string) {
	es, _ := os.ReadDir(dir)
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}

// A sure key stops the commit. One that only its name says is a key does not:
// commit-check lists possible keys apart, as warnings, and exits as for a
// clean commit.
func TestCommitCheckSureOrPossible(t *testing.T) {
	s := newSandbox(t)
	r := s.newRepo("repo")
	_, errb, code := r.run(r.dir, "", r.env, twBin, "commit-check", "--install")
	must(t, code == 0, "install: %s", errb)

	r.write("config.sh", "export INTERNAL_API_KEY="+randomToken("", 32)+"\n")
	r.git("add", "-A")
	out, errb, code := r.run(r.dir, "", r.env, twBin, "commit-check", "--json")
	var res struct {
		OK             bool
		Hits, Possible []checkHit
	}
	must(t, code == 0 && json.Unmarshal([]byte(out), &res) == nil && res.OK && len(res.Hits) == 0 && res.Possible != nil, "possible: %d %s %s", code, out, errb)
	r.git("commit", "-qm", "possible")

	gh := randomToken("ghp_", 36)
	r.write("deploy.sh", "GITHUB_TOKEN="+gh+" ./deploy\n")
	r.git("add", "-A")
	out, code = r.try("commit", "-qm", "sure")
	must(t, code != 0 && strings.Contains(out, "deploy.sh:1  GitHub token") && !strings.Contains(out, gh), "sure: %d %s", code, out)
}

// Each key found comes with a fix that keeps it in ocluso: convert for an env
// file and a config file, the CI's own secrets in a CI file, and the stdin
// form for a password in a command. Nothing is changed unasked, no value is
// printed, and the convert fix it offers does take the key out.
func TestCommitCheckFixes(t *testing.T) {
	s := newSandbox(t)
	r := s.newRepo("repo")
	envKey, confKey, ciKey := randomToken("ghp_", 36), randomToken("ghp_", 36), randomToken("ghp_", 36)
	pw := randomToken("Pw7", 17)
	files := map[string]string{
		".env":                     "GITHUB_TOKEN=" + envKey + "\n",
		"config/app.yaml":          "github:\n  token: " + confKey + "\n",
		".gitlab-ci.yml":           "variables:\n  POSTGRES_PASSWORD: " + pw + "\n",
		".github/workflows/ci.yml": "jobs:\n  t:\n    env:\n      GH_TOKEN: " + ciKey + "\n",
		"Makefile":                 "push:\n\tdocker login -u ci -p " + pw + " ghcr.io\n",
		"docs/notes.md":            "A token: " + randomToken("ghp_", 36) + "\n",
	}
	for p, c := range files {
		r.write(p, c)
	}
	r.git("add", "-A")
	out, errb, code := r.run(r.dir, "", r.env, twBin, "commit-check", "--json")
	var res struct {
		Hits, Possible []struct {
			File, Kind, Fix string
			Line            int
			FixCommand      string `json:"fix_command"`
		}
	}
	must(t, code != 0 && json.Unmarshal([]byte(out), &res) == nil, "%d %s %s", code, out, errb)
	got := map[string][2]string{}
	for _, h := range append(res.Hits, res.Possible...) {
		got[h.File] = [2]string{h.FixCommand, h.Fix}
	}
	for file, want := range map[string]string{
		".env":                     "ocluso convert .env",
		"config/app.yaml":          "ocluso convert config/app.yaml",
		".github/workflows/ci.yml": "gh secret set GH_TOKEN",
		".gitlab-ci.yml":           "",
		"Makefile":                 "ocluso add REGISTRY_PASSWORD",
		"docs/notes.md":            "",
	} {
		g, ok := got[file]
		must(t, ok && g[0] == want, "%s: fix command %q, want %q (%s)", file, g[0], want, out)
	}
	must(t, strings.Contains(got[".gitlab-ci.yml"][1], "Settings > CI/CD > Variables") && strings.Contains(got[".gitlab-ci.yml"][1], "runs without ocluso"), "%s", got[".gitlab-ci.yml"][1])
	must(t, strings.Contains(got[".github/workflows/ci.yml"][1], "${{ secrets.GH_TOKEN }}"), "%s", got[".github/workflows/ci.yml"][1])
	must(t, strings.Contains(got["Makefile"][1], "--password-stdin") && strings.Contains(got["Makefile"][1], `"$$REGISTRY_PASSWORD"`), "%s", got["Makefile"][1])
	must(t, got["docs/notes.md"][1] == "", "a note gets no fix: %s", got["docs/notes.md"][1])

	// The hook's output names the fix under each key.
	_, errb, code = r.run(r.dir, "", r.env, twBin, "commit-check")
	must(t, code != 0 && strings.Contains(errb, "fix: ocluso convert .env keeps it in ocluso") && strings.Contains(errb, "fix: Keep it in ocluso with ocluso add REGISTRY_PASSWORD"), "%d %s", code, errb)
	for p, c := range files {
		got, err := os.ReadFile(filepath.Join(r.dir, p))
		must(t, err == nil && string(got) == c, "%s was changed", p)
	}

	// The fix it offers works: the key goes into ocluso and out of the file.
	_, errb, code = r.run(r.dir, "", r.env, twBin, "convert", ".env", "--yes")
	must(t, code == 0, "convert: %d %s", code, errb)
	env, _ := os.ReadFile(filepath.Join(r.dir, ".env"))
	must(t, !strings.Contains(string(env), envKey) && strings.Contains(string(env), "ocluso://"), "%s", env)
	r.git("add", ".env")
	res2 := r.check()
	for _, h := range res2.Hits {
		must(t, h.File != ".env", "still found in .env: %+v", res2)
	}
	r.silent(envKey, confKey, ciKey, pw)
}

// Run by hand in a terminal, commit-check offers to run convert, and convert
// asks again before it writes. No is no change.
func TestCommitCheckOffersConvert(t *testing.T) {
	s := newSandbox(t)
	r := s.newRepo("repo")
	key := randomToken("ghp_", 36)
	r.write(".env", "GITHUB_TOKEN="+key+"\n")
	r.git("add", "-A")
	run := func(answers ...[2]string) (string, int) {
		cmd := exec.Command(twBin, "commit-check")
		cmd.Dir, cmd.Env = r.dir, append(append([]string{}, r.env...), "TERM=dumb")
		tty, err := pty.Start(cmd)
		must(t, err == nil, "pty: %v", err)
		defer tty.Close()
		var mu sync.Mutex
		out := ""
		done := make(chan bool)
		go func() {
			buf := make([]byte, 4096)
			for {
				n, err := tty.Read(buf)
				mu.Lock()
				out += string(buf[:n])
				mu.Unlock()
				if err != nil {
					close(done)
					return
				}
			}
		}()
		for _, a := range answers {
			for i := 0; ; i++ {
				mu.Lock()
				ready := strings.Contains(out, a[0])
				mu.Unlock()
				if ready {
					break
				}
				must(t, i < 500, "never asked %q: %s", a[0], out)
				time.Sleep(10 * time.Millisecond)
			}
			time.Sleep(50 * time.Millisecond)
			tty.WriteString(a[1] + "\n")
		}
		cmd.Wait()
		<-done
		r.outputs = append(r.outputs, out)
		return out, cmd.ProcessState.ExitCode()
	}
	const offer = "Move the keys in .env into ocluso now?"
	out, code := run([2]string{offer, "n"})
	got, _ := os.ReadFile(filepath.Join(r.dir, ".env"))
	must(t, code != 0 && string(got) == "GITHUB_TOKEN="+key+"\n", "no: %d %s", code, out)

	out, code = run([2]string{offer, "y"}, [2]string{"Go ahead?", "y"})
	got, _ = os.ReadFile(filepath.Join(r.dir, ".env"))
	must(t, code != 0 && !strings.Contains(string(got), key) && strings.Contains(string(got), "ocluso://"), "yes: %d %s %s", code, out, got)
	must(t, strings.Contains(out, "Then: git add .env, and commit again."), "%s", out)
	r.silent(key)
}
