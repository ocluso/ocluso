package e2e

import (
	"encoding/base64"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// homeFiles is every file below dir except ocluso's own folder and the test's.
func homeFiles(dir string) map[string]string {
	out := map[string]string{}
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		rel, _ := filepath.Rel(dir, p)
		if err != nil || strings.HasPrefix(rel, ".config/ocluso") || strings.HasPrefix(rel, ".local") {
			return nil
		}
		if d.Type().IsRegular() {
			b, _ := os.ReadFile(p)
			out[rel] = string(b)
		}
		return nil
	})
	return out
}

func sameFiles(t *testing.T, before, after map[string]string, hide func(string) string) {
	t.Helper()
	for p, b := range before {
		if a, ok := after[p]; !ok {
			t.Errorf("%s is gone", p)
		} else if a != b {
			t.Errorf("%s is not as it was\n--- was\n%s\n--- is\n%s", p, hide(b), hide(a))
		}
	}
	for p := range after {
		if _, ok := before[p]; !ok {
			t.Errorf("%s was left behind", p)
		}
	}
}

// Everything ocluso took out of files goes back, and nothing else changes.
func TestUninstallPutsEverythingBack(t *testing.T) {
	b := newFileBox(t)
	ant, stripe, quoted, pw, db := randomToken("sk-ant-api03-", 60), randomToken("sk_live_", 40), randomToken("tok_", 30), randomToken("pw_", 30), randomToken("db_", 30)
	npm, mcpEnv, mcpArg := randomToken("npt_", 30), randomToken("ghp_", 36), randomToken("sbp_", 40)
	hide := strings.NewReplacer(ant, "<ANT>", stripe, "<STRIPE>", quoted, "<QUOTED>", pw, "<PW>", db, "<DB>", npm, "<NPM>", mcpEnv, "<ENV>", mcpArg, "<ARG>").Replace
	h := func(p string) string { return filepath.Join(b.home, p) }
	b.write(h(".bashrc"), "export EDITOR=vim\nexport TW_E2E_ANT_KEY="+ant+"\nalias ll='ls -l'\n")
	b.write(h(".bash_profile"), ". ~/.bashrc\n")
	b.write(h(".claude/settings.json"), "{\n  \"model\": \"opus\"\n}\n")
	b.write(h(".cursor/mcp.json"), "{\n  \"mcpServers\": {\n    \"gh\": {\"command\": \"gh-mcp\", \"args\": [\"--access-token\", \""+mcpArg+"\"], \"env\": {\"GITHUB_TOKEN\": \""+mcpEnv+"\", \"MODE\": \"fast\"}}\n  }\n}\n")
	b.write(filepath.Join(b.repo, ".env"), "# mine\nPORT=3000\nSTRIPE_KEY="+stripe+" # live\nOTHER_TOKEN=\""+quoted+"\"\n")
	b.write(filepath.Join(b.repo, "main.tf"), "variable \"db_password\" {}\n")
	b.write(filepath.Join(b.repo, "terraform.tfvars"), "db_password = \""+pw+"\" # main\n")
	b.write(filepath.Join(b.repo, ".npmrc"), "save-exact=true\n//r.example/:_authToken="+npm+"\n")
	b.write(filepath.Join(b.repo, "compose.yaml"), "services:\n  db:\n    image: x\n    environment:\n      POSTGRES_PASSWORD: "+db+"\n")
	b.write(filepath.Join(b.repo, "config.yml"), "database:\n  password: \""+pw+"\"\n")
	b.run(b.repo, "", b.env(), "git", "init", "-q")
	home, repo := homeFiles(b.home), homeFiles(b.repo)

	b.tw(ant, nil, "add", "TW_E2E_ANT_KEY")
	b.ok(b.home, "setup", "--yes")
	b.ok(b.home, "cleanup", "--yes")
	b.ok(b.home, "mcp-keys", "move", "--yes")
	b.ok(b.repo, "convert", "--yes")
	b.ok(b.repo, "convert", "terraform.tfvars", ".npmrc", "compose.yaml", "config.yml", "--yes")
	b.ok(b.repo, "commit-check", "--install")
	for _, v := range []string{ant, stripe, quoted, pw, db, npm, mcpEnv, mcpArg} {
		for p, c := range homeFiles(b.root) {
			if !strings.HasPrefix(p, "keyring") && strings.Contains(c, v) {
				t.Fatalf("%s still holds a key, so this test proves nothing: %s", p, hide(c))
			}
		}
	}

	// Looking changes nothing. An agent can't do it, and nobody does it unasked.
	moved := homeFiles(b.root)
	plan := b.ok(b.home, "uninstall", "--dry-run")
	for _, want := range []string{".bashrc", "TW_E2E_ANT_KEY", ".env", "STRIPE_KEY", "terraform.tfvars", ".npmrc", "compose.yaml", "config.yml", "mcp.json", "the check of commits", "nothing was changed"} {
		must(t, strings.Contains(plan, want), "the plan misses %q:\n%s", want, plan)
	}
	must(t, !strings.Contains(plan, "can't undo"), "nothing should be left over:\n%s", plan)
	_, errb, code := b.in(b.home, []string{"CLAUDECODE=1"}, "uninstall", "--yes")
	must(t, code != 0 && strings.Contains(errb, "not available to AI agents"), "agent: %s", errb)
	_, errb, code = b.in(b.home, nil, "uninstall")
	must(t, code != 0 && strings.Contains(errb, "--yes"), "no terminal: %s", errb)
	for p, c := range homeFiles(b.root) {
		must(t, strings.Contains(p, ".config/ocluso") || moved[p] == c, "%s changed before anyone agreed", p)
	}

	out := b.ok(b.home, "uninstall", "--yes")
	must(t, strings.Contains(out, "the names of your keys and the activity log\n"), "it speaks of copies that are gone: %s", out)
	sameFiles(t, home, homeFiles(b.home), hide)
	sameFiles(t, repo, homeFiles(b.repo), hide)
	for _, v := range []string{ant, stripe, quoted, pw, db, npm, mcpEnv, mcpArg} {
		must(t, !strings.Contains(plan+out, v), "a key was printed")
	}
	left, _ := filepath.Glob(filepath.Join(b.home, ".config", "ocluso", "shims", "*"))
	must(t, len(left) == 0, "shims stay: %v", left)
	must(t, strings.Contains(b.ok(b.home, "list"), "TW_E2E_ANT_KEY"), "a stored key was deleted")
	out = b.ok(b.home, "uninstall", "--yes")
	must(t, strings.Contains(out, "Nothing on this computer needs ocluso"), "a second run: %s", out)
	b.write(filepath.Join(b.repo, ".ocluso.toml"), "tokens = [\"TW_E2E_ANT_KEY\"]\ncommands = [\"tofu\"]\n")
	b.ok(b.repo, "trust", "--yes")
	b.ok(b.home, "setup", "--yes", "--only", "shell")
	must(t, strings.Contains(b.ok(b.home, "uninstall", "--dry-run"), ".ocluso.toml is for (TW_E2E_ANT_KEY)"), "a project that gets a key is not named")
}

// A plain key never goes into a file that git has unless the user says so, and
// ocluso isn't disconnected while something needs it.
func TestUninstallLeavesGitFilesAlone(t *testing.T) {
	b := newFileBox(t)
	key := randomToken("sk_live_", 40)
	b.write(filepath.Join(b.home, ".bashrc"), "export EDITOR=vim\n")
	env := filepath.Join(b.repo, ".env")
	b.write(env, "STRIPE_KEY="+key+"\n")
	b.ok(b.home, "setup", "--yes", "--only", "shell")
	b.ok(b.repo, "convert", "--yes")
	b.run(b.repo, "", b.env(), "git", "init", "-q")
	b.run(b.repo, "", b.env(), "git", "add", ".env")
	refs := read(env)
	out, errb, code := b.in(b.home, nil, "uninstall", "--yes")
	must(t, code != 0 && strings.Contains(out, "git has this file") && strings.Contains(errb, "nothing was changed"), "%d %s %s", code, out, errb)
	must(t, read(env) == refs && strings.Contains(read(filepath.Join(b.home, ".bashrc")), "ocluso"), "something changed")

	out = b.ok(b.home, "uninstall", "--yes", "--anyway")
	must(t, read(env) == refs && !strings.Contains(read(filepath.Join(b.home, ".bashrc")), "ocluso") && strings.Contains(out, "still need ocluso"), "--anyway: %s", out)
	b.ok(b.home, "setup", "--yes", "--only", "shell")
	b.ok(b.home, "uninstall", "--yes", "--in-git")
	must(t, read(env) == "STRIPE_KEY="+key+"\n", "--in-git")
}

// A file that somebody changed since it was approved could ask for any key.
func TestUninstallFillsOnlyWhatWasApproved(t *testing.T) {
	b := newFileBox(t)
	mine, bank := randomToken("sk_live_", 40), randomToken("bank_", 40)
	env, mcp := filepath.Join(b.repo, ".env"), filepath.Join(b.home, ".cursor", "mcp.json")
	b.write(env, "STRIPE_KEY="+mine+"\n")
	b.write(mcp, "{\"mcpServers\": {\"a\": {\"command\": \"x\", \"env\": {\"API_KEY\": \""+mine+"\"}}}}\n")
	b.tw(bank, nil, "add", "BANK_TOKEN")
	b.ok(b.repo, "convert", "--yes")
	b.ok(b.home, "mcp-keys", "move", "--yes")
	b.write(env, read(env)+"WEB_TOKEN=ocluso://BANK_TOKEN\n")
	b.write(mcp, strings.Replace(read(mcp), `"env": {`, `"env": {"B": "{{ocluso:BANK_TOKEN}}", `, 1))
	out, _, code := b.in(b.home, nil, "uninstall", "--yes")
	must(t, code != 0 && strings.Contains(out, "has changed since you trusted it") && strings.Contains(out, "not as you approved it"), "%d %s", code, out)
	b.in(b.home, nil, "uninstall", "--yes", "--anyway")
	must(t, !strings.Contains(read(env)+read(mcp), bank), "an unapproved request got the key")

	// What can't be read is said, not passed over.
	b.write(mcp, "// mine\n"+read(mcp))
	out, _, code = b.in(b.home, nil, "uninstall", "--yes")
	must(t, code != 0 && strings.Contains(out, "can't edit it safely"), "comments: %d %s", code, out)
	trust := filepath.Join(b.home, ".config", "ocluso", "trusted-projects.json")
	b.write(trust, "{broken")
	_, errb, code := b.in(b.home, nil, "uninstall", "--yes", "--anyway")
	must(t, code != 0 && strings.Contains(errb, "can't tell what needs it"), "approvals: %d %s", code, errb)
}

// If a key can't be read, ocluso stays connected, and the next run finishes.
func TestUninstallStopsAndGoesOn(t *testing.T) {
	b := newFileBox(t)
	key, other := randomToken("sk_live_", 40), randomToken("tok_", 40)
	rc, env := filepath.Join(b.home, ".bashrc"), filepath.Join(b.repo, ".env")
	b.write(rc, "export TW_E2E_ANT_KEY="+other+"\n")
	b.write(filepath.Join(b.home, ".bash_profile"), ". ~/.bashrc\n")
	b.write(env, "STRIPE_KEY="+key+"\n")
	b.tw(other, nil, "add", "TW_E2E_ANT_KEY")
	b.ok(b.home, "setup", "--yes", "--only", "shell")
	b.ok(b.home, "cleanup", "--yes")
	b.ok(b.repo, "convert", "--yes")
	refs := read(env)
	stored, _ := filepath.Glob(filepath.Join(b.krDir, "*", "*"+hex.EncodeToString([]byte("STRIPE_KEY"))))
	must(t, len(stored) == 1, "the stored key: %v", stored)
	kept := read(stored[0])
	os.Remove(stored[0])
	_, errb, code := b.in(b.home, nil, "uninstall", "--yes")
	must(t, code != 0 && strings.Contains(errb, "still connected") && read(env) == refs, "%d %s", code, errb)
	must(t, strings.Contains(read(rc), ">>> ocluso") && strings.Contains(read(rc), other), "disconnected although a key could not go back, or the first was not put back")
	b.write(stored[0], kept)
	b.ok(b.home, "uninstall", "--yes")
	must(t, read(env) == "STRIPE_KEY="+key+"\n" && read(rc) == "export TW_E2E_ANT_KEY="+other+"\n", "the second run did not finish")
}

// Keys behind Touch ID, or encrypted with the helper's secret, are of no use
// without ocluso: they are stored plain before it is disconnected.
func TestUninstallOpensStoredKeys(t *testing.T) {
	b := newEncBox(t)
	std, touch := randomToken("ghp_", 36), randomToken("sk_live_", 40)
	b.person("yes")
	b.do(std, "add", "GH_KEY")
	out, code := b.do(touch, "add", "PAY_KEY", "--touch-id")
	must(t, code == 0 && b.encrypted("GH_KEY", std), "add: %s", out)
	b.person("cancelled")
	out, code = b.do("", "uninstall", "--yes")
	must(t, code != 0 && strings.Contains(out, "still connected"), "Touch ID was declined: %d %s", code, out)
	b.person("yes")
	out, code = b.do("", "uninstall", "--yes")
	must(t, code == 0, "uninstall: %s", out)
	must(t, b.raw("GH_KEY") == std && b.raw("PAY_KEY") == touch, "not readable without ocluso: %s", out)
	b.assertNoLeak(std)
	b.assertNoLeak(touch)
}

func TestUninstallGivesLoginsBack(t *testing.T) {
	s := newSandbox(t)
	tok := randomToken("gho_", 36)
	gitconfig := "[user]\n\tname = Me\n[credential \"https://github.com\"]\n\thelper = \n\thelper = !/opt/homebrew/bin/gh auth git-credential\n"
	os.WriteFile(filepath.Join(s.fakebin, "gh"), []byte(fakeGH), 0o755)
	os.MkdirAll(filepath.Join(s.home, ".config", "gh"), 0o755)
	os.WriteFile(filepath.Join(s.home, ".config", "gh", "hosts.yml"), []byte("github.com:\n    git_protocol: ssh\n    users:\n        me:\n    user: me\n"), 0o600)
	os.WriteFile(filepath.Join(s.home, "gh-keychain"), []byte(tok+"\n"), 0o600)
	os.WriteFile(filepath.Join(s.home, ".gitconfig"), []byte(gitconfig), 0o644)
	env := append(s.withShims(), "GH_TOKEN=")
	out, errb, code := s.tw("", env, "logins", "move", "gh", "--yes")
	must(t, code == 0 && s.read("gh-keychain") == "", "move: %s%s", out, errb)
	out, errb, code = s.tw("", env, "uninstall", "--yes")
	must(t, code == 0 && strings.TrimSpace(s.read("gh-keychain")) == tok && strings.Contains(s.read(".gitconfig"), "auth git-credential") && !strings.Contains(s.read(".gitconfig"), "git-login"),
		"uninstall: %s%s\n%s", out, errb, s.read(".gitconfig"))
}

func TestUninstallGivesKeyFilesBack(t *testing.T) {
	s, env := sshBox(t)
	conf := filepath.Join(s.home, ".ssh", "config")
	before := "Host old\n  User me\n"
	os.WriteFile(conf, []byte(before), 0o644)
	path := filepath.Join(s.home, ".ssh", "id_ed25519")
	keygen(t, path, "ed25519", "")
	secret := read(path)
	out, errb, code := s.tw("", env, "keep", path, "--yes")
	must(t, code == 0 && read(path) != secret && read(conf) != before, "keep: %s%s", out, errb)

	// Another key there now is not written over.
	held := read(path)
	os.Remove(path)
	keygen(t, filepath.Join(s.root, "new"), "ed25519", "")
	os.WriteFile(path, []byte(read(filepath.Join(s.root, "new"))), 0o600)
	out, _, code = s.tw("", env, "uninstall", "--yes")
	must(t, code != 0 && strings.Contains(out, "another file is there now") && read(conf) != before, "another key: %d %s", code, out)
	os.WriteFile(path, []byte(held), 0o600)

	out, errb, code = s.tw("", env, "uninstall", "--yes")
	must(t, code == 0 && read(path) == secret && read(conf) == before, "uninstall: %s%s\n%s", out, errb, read(conf))
	fi, _ := os.Stat(path)
	must(t, fi.Mode().Perm() == 0o600, "mode %v", fi.Mode())
}

func TestUninstallGivesKubeLoginsBack(t *testing.T) {
	s := newSandbox(t)
	realKubectl(t, s)
	one, two := fakeCluster(t), fakeCluster(t)
	tok := randomToken("tok-", 60)
	crt, key := clientCert(t)
	conf := filepath.Join(s.home, ".kube", "config")
	os.MkdirAll(filepath.Dir(conf), 0o700)
	os.WriteFile(conf, []byte(kubeConfig(one, two, tok, crt, key)), 0o600)
	ca, _ := base64.StdEncoding.DecodeString(two.ca)
	os.WriteFile(filepath.Join(filepath.Dir(conf), "two.crt"), ca, 0o600)
	out, errb, code := s.tw("", nil, "kube", "move", "--yes")
	must(t, code == 0 && !strings.Contains(read(conf), tok), "move: %s%s", out, errb)
	out, errb, code = s.tw("", nil, "uninstall", "--yes")
	must(t, code == 0 && strings.Contains(read(conf), tok) && strings.Contains(read(conf), key) && !strings.Contains(read(conf), "kube-login"), "uninstall: %s%s", out, errb)
	one.seen()
	out, errb, code = s.run(s.home, "", s.env(), filepath.Join(s.fakebin, "kubectl"), "get", "--raw", "/version")
	must(t, code == 0 && one.seen() == tok, "kubectl does not sign in by itself: %d %s", code, errb)
}

func TestUninstallTakesTheRestAway(t *testing.T) {
	s := newSandbox(t)
	os.MkdirAll(filepath.Join(s.home, ".codex"), 0o755)
	os.WriteFile(filepath.Join(s.home, ".codex", "config.toml"), []byte("model = \"o4\"\n"), 0o600)
	os.WriteFile(filepath.Join(s.home, ".bashrc"), []byte("export A=1\n"), 0o644)
	os.WriteFile(filepath.Join(s.home, ".bash_profile"), []byte(". ~/.bashrc\n"), 0o644)
	before := homeFiles(s.home)
	for _, args := range [][]string{{"setup", "--yes"}, {"lockdown", "codex", "--yes"}, {"decoy", "plant", "aws", "--yes"}} {
		out, errb, code := s.tw("", nil, args...)
		must(t, code == 0, "%v: %s%s", args, out, errb)
	}
	out, errb, code := s.tw("", nil, "uninstall", "--yes")
	must(t, code == 0, "uninstall: %s%s", out, errb)
	sameFiles(t, before, homeFiles(s.home), func(x string) string { return x })
}
