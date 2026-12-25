package e2e

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type plainAnswer struct {
	New, Others []struct {
		Place, File, Fix string
		Names            []string
		More             int
		OthersCanRead    bool   `json:"others_can_read"`
		KeepOut          string `json:"keep_out"`
		KubectlReads     *bool  `json:"kubectl_reads"`
		FixCommand       string `json:"fix_command"`
	}
	Watch *struct {
		Files, Folders []string
		Pattern        string
	}
}

func (s *sandbox) plain(files ...string) plainAnswer {
	s.t.Helper()
	out, errb, code := s.run(s.home, "", s.env(), twBin, append([]string{"_plain"}, files...)...)
	var a plainAnswer
	must(s.t, code == 0 && json.Unmarshal([]byte(out), &a) == nil, "_plain: %d %s %s", code, out, errb)
	return a
}

// news is what the app would say: "place names+more".
func (a plainAnswer) news() string {
	var out []string
	for _, n := range a.New {
		x := n.Place + " " + strings.Join(n.Names, ",")
		if n.More > 0 {
			x += "+" + string(rune('0'+n.More))
		}
		out = append(out, x)
	}
	return strings.Join(out, "; ")
}

// The app can't read null where it expects a list.
func TestPlainNothing(t *testing.T) {
	s := newSandbox(t)
	for _, args := range [][]string{{"_plain"}, {"_plain", s.home + "/.zshrc"}} {
		out, errb, code := s.run(s.home, "", s.env(), twBin, args...)
		var a struct {
			New, Others json.RawMessage
			Watch       *struct{ Files, Folders json.RawMessage }
		}
		must(t, code == 0 && json.Unmarshal([]byte(out), &a) == nil, "%v: %d %s %s", args, code, out, errb)
		must(t, string(a.New) == "[]" && string(a.Others) == "[]", "%v: %s", args, out)
		must(t, (a.Watch != nil) == (len(args) == 1), "%v: %s", args, out)
		must(t, a.Watch == nil || string(a.Watch.Files) != "null" && string(a.Watch.Folders) == "[]", "%v: %s", args, out)
	}
}

func TestPlainNews(t *testing.T) {
	s := newSandbox(t)
	stripe := func() string { return randomToken("sk_"+"live_", 30) + "2" }
	s.put(".bashrc", "export GITHUB_TOKEN="+randomToken("ghp_", 35)+"1\n")
	s.put("app/.env", "PORT=3000\nSTRIPE_KEY="+stripe()+"\n")
	s.put("app/.git/HEAD", "ref: refs/heads/main\n")
	s.put(".claude.json", `{"projects":{"`+s.home+`/app":{}}}`)
	s.put(".aws/credentials", "[default]\naws_access_key_id = "+"AKIA"+"ABCDEFGHIJKLMNOP\naws_secret_access_key = "+randomToken("", 39)+"1\n")

	a := s.plain()
	must(t, a.news() == "", "the first look is not news: %s", a.news())
	must(t, a.Watch != nil && len(a.Watch.Folders) == 1 && a.Watch.Folders[0] == s.home+"/app", "folders: %+v", a.Watch)
	for _, f := range []string{".zshrc", ".bashrc", ".aws/credentials", ".docker/config.json", ".kube/config", ".npmrc", ".netrc", ".claude.json", ".pypirc"} {
		must(t, strings.Contains(strings.Join(a.Watch.Files, "\n"), s.home+"/"+f), "not watched: %s", f)
	}
	must(t, s.plain().news() == "", "twice")

	// One new key in a file that had one, and only once.
	b, _ := os.ReadFile(s.home + "/app/.env")
	s.put("app/.env", string(b)+"OPENAI_API_KEY="+randomToken("sk-"+"proj-", 40)+"1\n")
	a = s.plain(s.home + "/app/.env")
	must(t, a.news() == "env_files OPENAI_API_KEY" && a.New[0].Fix == "ocluso convert ~/app/.env", "env: %+v", a)
	must(t, s.plain(s.home+"/app/.env").news() == "" && s.plain().news() == "", "said twice")

	// A package of a monorepo, but not an installed one, nor another repository.
	for _, d := range []string{"app/packages/web", "app/node_modules/x", "app/other"} {
		s.put(d+"/.env", "STRIPE_KEY="+stripe()+"\n")
	}
	s.put("app/other/.git/HEAD", "x")
	a = s.plain(s.home+"/app/packages/web/.env", s.home+"/app/node_modules/x/.env", s.home+"/app/other/.env")
	must(t, len(a.New) == 1 && strings.HasSuffix(a.New[0].File, "/packages/web/.env"), "monorepo: %+v", a)

	// Gone for a moment, as when an editor saves, is no news; taken out and put back is.
	env := text(s.home + "/app/.env")
	os.Remove(s.home + "/app/.env")
	s.plain(s.home + "/app/.env")
	s.put("app/.env", env)
	must(t, s.plain(s.home+"/app/.env").news() == "", "replaced file")
	s.put("app/.env", "PORT=3000\n")
	s.plain(s.home + "/app/.env")
	s.put("app/.env", env)
	must(t, s.plain(s.home+"/app/.env").news() == "env_files STRIPE_KEY,OPENAI_API_KEY", "put back")

	// The user's own files.
	s.put(".zshrc", "export LINEAR_API_KEY="+randomToken("lin_api_", 39)+"1\nalias x='GITLAB_TOKEN="+randomToken("glpat"+"-", 20)+"2 glab'\n")
	must(t, s.plain(s.home+"/.zshrc").news() == "shell_files LINEAR_API_KEY+1", "shell")
	s.put(".bash_history", "ls\ncurl -H 'Authorization: Bearer "+randomToken("ghp_", 35)+"1' x\n")
	a = s.plain(s.home + "/.bash_history")
	must(t, a.news() == "history +1" && len(a.Others) == 1 && a.Others[0].Place == "history", "history: %+v", a)
	s.put(".cursor/mcp.json", `{"mcpServers":{"linear":{"command":"x","env":{"LINEAR_API_KEY":"`+randomToken("lin_api_", 39)+`3"}}}}`)
	must(t, s.plain(s.home+"/.cursor/mcp.json").news() == "mcp linear: LINEAR_API_KEY", "mcp")
	s.put(".netrc", "machine x login y password "+randomToken("pw", 20)+"\n")
	must(t, s.plain(s.home+"/.netrc").news() == "passwords +1", "netrc")
	s.put(".claude/settings.json", `{"permissions":{"allow":["Bash(GITHUB_TOKEN=`+randomToken("ghp_", 35)+`1 gh pr list)"]}}`)
	must(t, s.plain(s.home+"/.claude/settings.json").news() == "saved_commands +1", "saved command")

	// AWS: a new permanent key is news. One that ends by itself, as SSO tools write every hour, is not.
	aws := text(s.home + "/.aws/credentials")
	s.put(".aws/credentials", aws+"[sso]\naws_access_key_id = "+"ASIA"+"ABCDEFGHIJKLMNOP\naws_secret_access_key = "+randomToken("", 39)+"1\naws_session_token = "+randomToken("", 80)+"\n")
	must(t, s.plain(s.home+"/.aws/credentials").news() == "", "temporary aws key")
	s.put(".aws/credentials", aws+"[prod]\naws_access_key_id = "+"AKIA"+"BBCDEFGHIJKLMNOP\naws_secret_access_key = "+randomToken("", 39)+"1\n")
	a = s.plain(s.home + "/.aws/credentials")
	must(t, a.news() == "programs profile prod" && a.New[0].File == "aws" && a.New[0].Fix == "ocluso logins move", "aws: %+v", a)

	// What happened while nobody looked is news at the next full look. A
	// possible key, which only its name says is one, is never news.
	s.put("app/.env", env+"TWILIO_AUTH_TOKEN="+randomToken("", 31)+"1\nGROQ_API_KEY="+randomToken("gsk_", 51)+"1\n")
	a = s.plain()
	must(t, a.news() == "env_files GROQ_API_KEY", "missed while closed: %s", a.news())

	// Names only on disk, and nothing for an agent.
	st := text(s.home + "/.config/ocluso/plain.json")
	for _, line := range strings.Split(env, "\n") {
		if _, v, _ := strings.Cut(line, "="); len(v) > 8 {
			must(t, !strings.Contains(st, v), "a value on disk")
		}
	}
	_, _, code := s.run(s.home, "", s.env("CLAUDECODE=1"), twBin, "_plain")
	must(t, code != 0, "agents may not ask")
}

// In a project that is new to ocluso, what was written since the first look is
// news. What came before, or with git, is not.
func TestPlainNewProject(t *testing.T) {
	s := newSandbox(t)
	s.plain()
	key := func() string { return "STRIPE_KEY=" + randomToken("sk_"+"live_", 30) + "2\n" }
	s.put("old/.env", key())
	s.put("new/.env", key())
	s.put("cloned/.env", key())
	past := time.Now().Add(-time.Hour)
	os.Chtimes(s.home+"/old/.env", past, past)
	for _, args := range [][]string{{"init", "-q"}, {"add", ".env"}} {
		cmd := exec.Command("git", args...)
		cmd.Dir = s.home + "/cloned"
		must(t, cmd.Run() == nil, "git")
	}
	s.put(".claude.json", `{"projects":{"`+s.home+`/old":{},"`+s.home+`/new":{},"`+s.home+`/cloned":{}}}`)
	a := s.plain()
	must(t, len(a.New) == 1 && a.New[0].File == s.home+"/new/.env", "new project: %+v", a)
}

func TestPlainKube(t *testing.T) {
	s := newSandbox(t)
	realKubectl(t, s)
	conf := func(users ...string) string {
		out := "apiVersion: v1\nkind: Config\nclusters:\n- {name: far, cluster: {server: 'https://k8s.example.com'}}\n- {name: near, cluster: {server: 'https://127.0.0.1:6443'}}\ncontexts:\n"
		for _, u := range users {
			name, cluster, _ := strings.Cut(u, "@")
			out += "- {name: " + name + ", context: {cluster: " + cluster + ", user: " + name + "}}\n"
		}
		out += "users:\n"
		for _, u := range users {
			name, _, _ := strings.Cut(u, "@")
			out += "- {name: " + name + ", user: {token: " + randomToken("tok", 40) + "}}\n"
		}
		return out
	}
	s.put(".kube/config", conf("ada@far"))
	must(t, s.plain().news() == "", "first look")
	s.put(".kube/config", conf("ada@far", "kind@near"))
	must(t, s.plain(s.home+"/.kube/config").news() == "", "a cluster on this machine")
	s.put(".kube/config", conf("ada@far", "kind@near", "prod@far"))
	a := s.plain(s.home + "/.kube/config")
	must(t, a.news() == "kubernetes prod" && a.New[0].Fix == "ocluso kube move", "kube: %+v", a)
}

// Clean up gets what report says of a file: copies in ~/.aws and ~/.kube,
// who else can read them, and whether kubectl reads a kubeconfig.
func TestPlainAWSAndKubeCopies(t *testing.T) {
	s := newSandbox(t)
	realKubectl(t, s)
	kube := func(user string) string {
		return "apiVersion: v1\nkind: Config\nclusters:\n- {name: far, cluster: {server: 'https://k8s.example.com'}}\ncontexts:\n" +
			"- {name: " + user + ", context: {cluster: far, user: " + user + "}}\nusers:\n- name: " + user + "\n  user:\n    token: " + randomToken("tok", 40) + "\n"
	}
	s.put(".kube/config", kube("ada"))
	os.Chmod(s.put(".kube/config.bak", kube("old")), 0o644)
	old := s.put(".aws/old_secret", randomToken("zz", 38)+"\n")
	os.Chmod(old, 0o644)
	a := s.plain()
	must(t, a.news() == "", "first look: %+v", a)
	got := map[string]int{}
	for i, o := range a.Others {
		got[strings.TrimPrefix(o.File, s.home)] = i
	}
	i, ok := got["/.aws/old_secret"]
	must(t, ok && a.Others[i].Place == "aws" && a.Others[i].OthersCanRead && a.Others[i].KeepOut == "chmod 600 ~/.aws/old_secret" && strings.HasPrefix(a.Others[i].Fix, "if nothing uses this copy, delete it") && a.Others[i].FixCommand == "rm ~/.aws/old_secret", "aws: %+v", a.Others)
	i, ok = got["/.kube/config"]
	must(t, ok && a.Others[i].KubectlReads != nil && *a.Others[i].KubectlReads && a.Others[i].FixCommand == "ocluso kube move", "kubeconfig: %+v", a.Others)
	i, ok = got["/.kube/config.bak"]
	must(t, ok && a.Others[i].KubectlReads != nil && !*a.Others[i].KubectlReads && a.Others[i].FixCommand == "rm ~/.kube/config.bak" && a.Others[i].More == 1, "copy: %+v", a.Others)
	// Both places decide "other users can read it" the same way.
	must(t, a.Others[i].OthersCanRead && a.Others[i].KeepOut == "chmod 600 ~/.kube/config.bak", "copy readable: %+v", a.Others[i])

	// A new copy is news; a file whose key is gone is forgotten.
	s.put(".aws/backup", randomToken("zz", 38)+"\n")
	a = s.plain()
	must(t, len(a.New) == 1 && a.New[0].Place == "aws" && strings.HasSuffix(a.New[0].File, "/.aws/backup"), "new copy: %+v", a.New)
	os.WriteFile(old, []byte("gone\n"), 0o600)
	a = s.plain()
	for _, o := range a.Others {
		must(t, !strings.HasSuffix(o.File, "/.aws/old_secret"), "still listed: %+v", o)
	}
}

// Without kubectl, ~/.kube/config is still read: its logins are counted, as
// report counts them. A spot an earlier look found doesn't outlive its file.
func TestPlainKubeWithoutKubectl(t *testing.T) {
	s := newSandbox(t)
	realKubectl(t, s)
	conf := func(users ...string) string {
		out := "apiVersion: v1\nkind: Config\nclusters:\n- {name: far, cluster: {server: 'https://k8s.example.com'}}\ncontexts:\n"
		for _, u := range users {
			out += "- {name: " + u + ", context: {cluster: far, user: " + u + "}}\n"
		}
		out += "users:\n"
		for _, u := range users {
			out += "- name: " + u + "\n  user:\n    token: " + randomToken("tok", 40) + "\n"
		}
		return out
	}
	spot := func(a plainAnswer, suffix string) (int, bool) {
		for i, o := range a.Others {
			if strings.HasSuffix(o.File, suffix) {
				return i, true
			}
		}
		return 0, false
	}
	kubectl := filepath.Join(s.fakebin, "kubectl")
	real, _ := os.Readlink(kubectl)
	cfg := s.home + "/.kube/config"
	s.put(".kube/config", conf("ada"))
	s.put(".kube/config.bak", conf("old"))
	a := s.plain()
	i, ok := spot(a, "/.kube/config")
	must(t, ok && strings.Join(a.Others[i].Names, ",") == "ada", "with kubectl: %+v", a.Others)

	// kubectl can't read it (or is gone; a runner may have one in /usr/bin): the
	// login is counted, not forgotten, and that is not news.
	os.Remove(kubectl)
	must(t, os.WriteFile(kubectl, []byte("#!/bin/sh\nexit 1\n"), 0o755) == nil, "failing kubectl")
	a = s.plain(cfg)
	i, ok = spot(a, "/.kube/config")
	must(t, ok && len(a.Others[i].Names) == 0 && a.Others[i].More == 1 && a.Others[i].FixCommand == "ocluso kube move" &&
		strings.Contains(a.Others[i].Fix, "kubectl is needed"), "without kubectl: %+v", a.Others)
	must(t, a.news() == "", "kubectl gone is no news: %+v", a.New)

	// A new login without kubectl is news.
	s.put(".kube/config", conf("ada", "bob"))
	a = s.plain(cfg)
	must(t, a.news() == "kubernetes +1", "new login without kubectl: %+v", a.New)

	// kubectl is back: names again, and the same two logins are no news.
	os.Remove(kubectl)
	must(t, os.Symlink(real, kubectl) == nil, "kubectl back")
	a = s.plain(cfg)
	i, ok = spot(a, "/.kube/config")
	must(t, ok && strings.Join(a.Others[i].Names, ",") == "ada,bob", "kubectl back: %+v", a.Others)
	must(t, a.news() == "", "kubectl back is no news: %+v", a.New)

	// A copy that is deleted is forgotten at the next look at kubeconfig.
	os.Remove(s.home + "/.kube/config.bak")
	a = s.plain(cfg)
	_, ok = spot(a, "/.kube/config.bak")
	must(t, !ok, "deleted copy still listed: %+v", a.Others)
}

// An open terminal says so when a key is exported in it.
func TestPlainInTerminal(t *testing.T) {
	for _, sh := range [][]string{{"bash", "--norc", "--noprofile", "-i"}, {"zsh", "-f", "-i"}} {
		t.Run(sh[0], func(t *testing.T) {
			path, err := exec.LookPath(sh[0])
			if err != nil {
				t.Skip("no " + sh[0])
			}
			s := newSandbox(t)
			out, errb, code := s.run(s.home, "", s.env(), twBin, "setup", "--only", "shell", "--yes")
			must(t, code == 0, "setup: %s %s", out, errb)
			gh, st := randomToken("ghp_", 35)+"1", randomToken("sk_"+"live_", 30)+"2"
			script := strings.Join([]string{
				". ~/.config/ocluso/shell/init.sh",
				"export STRIPE_KEY=" + st, "true", "true",
				"export INTERNAL_API_KEY=" + randomToken("", 32), "true", // only possible: no word at every prompt
				"export EDITOR=vim", "export AWS_SESSION_TOKEN=x" + gh + " AWS_SECRET_ACCESS_KEY=" + randomToken("", 39) + "1", "true",
				"echo status=$?", "false", "echo status=$?", "exit 0"}, "\n") + "\n"
			got, errb, _ := s.run(s.home, script, s.env("GITHUB_TOKEN="+gh), path, sh[1:]...)
			all := got + errb
			said := all[strings.Index(all, "ocluso: $")+1:]
			must(t, strings.Count(all, "in plain text in this terminal") == 1 && strings.Contains(all, "ocluso add STRIPE_KEY --from-env && unset STRIPE_KEY"), "said: %s", all)
			must(t, !strings.Contains(said, "$GITHUB_TOKEN") && !strings.Contains(said, "$AWS_") && !strings.Contains(said, "$EDITOR") && !strings.Contains(said, "$INTERNAL_API_KEY"), "too much: %s", all)
			must(t, strings.Contains(got, "status=0") && strings.Contains(got, "status=1"), "exit status: %s", all)
			got, errb, _ = s.run(s.home, script, s.env("OCLUSO_NO_ENV_NOTE=1"), path, sh[1:]...)
			must(t, !strings.Contains(got+errb, "in plain text"), "switched off: %s", got+errb)
		})
	}
}

// A terminal that was opened before an update loads the script that setup wrote
// since, at its next prompt, and is told what was exported in it meanwhile. One
// whose script is from before that is told when the new one is typed into it.
func TestOpenTerminalLoadsANewScript(t *testing.T) {
	for _, sh := range []struct{ bin, rc string }{{"zsh", ".zshrc"}, {"bash", ".bashrc"}} {
		t.Run(sh.bin, func(t *testing.T) {
			bin, err := exec.LookPath(sh.bin)
			if err != nil {
				t.Skip(sh.bin + " not installed")
			}
			s := newSandbox(t)
			atStart, later := randomToken("ghp_", 36), randomToken("gho_", 36)
			env := s.env("SHELL="+bin, "TERM=dumb", "PS1=$ ")
			os.WriteFile(filepath.Join(s.home, sh.rc), []byte("export TW_AT_START="+atStart+"\nset -u\n"), 0o644)
			_, errb, code := s.run(s.home, "", env, twBin, "setup", "--yes", "--only", "shell")
			must(t, code == 0, "setup: %s", errb)
			init := filepath.Join(s.home, ".config", "ocluso", "shell", "init.sh")
			now, _ := os.ReadFile(init)
			stamp := strings.TrimPrefix(strings.SplitN(string(now), "\n", 3)[1], "# script ")
			must(t, len(stamp) == 12, "the script's second line: %q", stamp)
			hide := func(got string) string {
				return strings.ReplaceAll(strings.ReplaceAll(got, later, "<later>"), atStart, "<at start>")
			}
			keep := "export TW_LATER=" + later + "; echo set-$((1+1))"

			// From long before: it left its mark and has no word about keys.
			os.WriteFile(init, []byte("_ocluso_seen=0\n"), 0o644)
			long := openTerminal(t, s, bin, env, later)
			long.ask("echo open-$((1+1))", "open-2")
			long.ask(keep, "set-2")

			// From before the update: it loads a new one, and says nothing itself.
			old := strings.ReplaceAll(strings.ReplaceAll(string(now), stamp, "theonebefore"), `command ocluso _plain-env "$@" </dev/null`, ":")
			must(t, !strings.Contains(old, "_plain-env") && !strings.Contains(old, stamp), "the script from before")
			os.WriteFile(init, []byte(old), 0o644)
			x := openTerminal(t, s, bin, env, later)
			x.ask("echo open-$((1+1))", "open-2")
			got := x.ask(keep, "set-2") + x.ask("echo quiet-$((1+1))", "quiet-2")
			must(t, !strings.Contains(got, "ocluso:"), "the script from before spoke: %q", hide(got))

			os.WriteFile(init, now, 0o644) // ocluso setup, after the update
			got = x.ask("", "in plain text in this terminal") + x.ask("echo more-$((1+1))", "more-2") + x.ask("echo last-$((1+1))", "last-2")
			must(t, strings.Count(got, "in plain text in this terminal") == 1 && strings.Contains(got, "$TW_LATER is in plain text"), "after the update: %q", hide(got))
			must(t, !strings.Contains(got, "TW_AT_START"), "what the shell file exports was said: %q", hide(got))
			x.exit()

			got = long.ask("echo still-$((1+1))", "still-2")
			must(t, !strings.Contains(got, "ocluso:"), "a terminal with no hook spoke: %q", hide(got))
			got = long.ask(". "+init, "in plain text in this terminal") + long.ask("echo more-$((1+1))", "more-2")
			must(t, strings.Count(got, "in plain text in this terminal") == 1 && strings.Contains(got, "$TW_LATER"), "typed into an older terminal: %q", hide(got))
			long.exit()
		})
	}
}
