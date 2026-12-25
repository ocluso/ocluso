package cli

import (
	"bytes"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ocluso/ocluso/internal/store"
)

// testApp is a person's ocluso in an empty home folder.
func testApp(t *testing.T) (a *App, out, errb *bytes.Buffer) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("OCLUSO_HOME", home+"/conf")
	t.Setenv("OCLUSO_NO_SYSLOG", "1")
	t.Setenv("OCLUSO_KEYRING", "none")
	t.Chdir(home)
	null, _ := os.Open(os.DevNull)
	t.Cleanup(func() { null.Close() })
	out, errb = &bytes.Buffer{}, &bytes.Buffer{}
	return &App{Stdin: null, Stdout: out, Stderr: errb, Now: time.Now}, out, errb
}

// The table must say what the commands really accept.
func TestTableMatchesCommands(t *testing.T) {
	defer func() { onParse = nil }()
	src, err := os.ReadFile("main.go") // before testApp changes the folder
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range commands {
		if c.group == "" {
			continue
		}
		if c.short == "" || len(c.usage) == 0 || len(c.ex) < 2 || strings.HasSuffix(c.short, ".") || len(c.short) > 64 {
			t.Errorf("%s: needs a summary of one line, usage and two examples", c.name)
		}
		for _, s := range strings.Split(c.see, ", ") {
			if name, _, _ := strings.Cut(s, " "); name != "" && findCommand(name) == nil {
				t.Errorf("%s: see also %q, which does not exist", c.name, s)
			}
		}
		if c.name == "version" || c.name == "login" || c.name == "shims" {
			continue // no options
		}
		a, _, errb := testApp(t)
		var got []spec
		onParse = func(s []spec) { got = append([]spec{}, s...) }
		args := []string{c.name}
		if sub := map[string]string{"project": "init", "mcp": "add"}[c.name]; sub != "" {
			args = append(args, sub)
		}
		if code := a.Run(append(args, "--zzzz")); code != exitUsage || !strings.Contains(errb.String(), "unknown option --zzzz") {
			t.Errorf("%s --zzzz: exit %d: %s", c.name, code, errb)
		}
		if c.name == "ssh" { // each of its verbs has options of its own
			for _, l := range sshSpecs {
				got = append(got, l...)
			}
		}
		have := map[string]bool{}
		for _, s := range got {
			have[s.long] = true
			o := c.option(s.long)
			switch {
			case o == nil:
				t.Errorf("%s: --%s is not in the table", c.name, s.long)
			case o.short != s.short:
				t.Errorf("%s --%s: short form %q, really %q", c.name, s.long, o.short, s.short)
			case (s.k == kBool) != (o.arg == "") || (s.k == kOpt) != strings.HasPrefix(o.arg, "["):
				t.Errorf("%s --%s: takes a value differently (%q)", c.name, s.long, o.arg)
			case s.k == kMulti && !strings.Contains(o.arg, ",") && o.arg != "VAR=NAME" && s.long != "check-header" && s.long != "header":
				t.Errorf("%s --%s: takes a list, say so", c.name, s.long)
			}
		}
		for _, o := range c.opts {
			if !have[o.long] {
				t.Errorf("%s: --%s is in the table but not accepted", c.name, o.long)
			}
		}
	}
	// Every command Run knows is in the table, except hidden ones.
	for _, m := range regexp.MustCompile(`(?m)^\tcase "([a-z][a-z-]*)":`).FindAllStringSubmatch(string(src), -1) {
		if findCommand(m[1]) == nil {
			t.Errorf("%s is not in the table (commands.go)", m[1])
		}
	}
}

// Examples must be valid: the right command, and options that exist.
func TestExamples(t *testing.T) {
	re := regexp.MustCompile(`(?:^|\| |\$\()ocluso ([a-z-]+)([^|)]*)`)
	for _, c := range commands {
		for _, e := range c.ex {
			m := re.FindStringSubmatch(e[1])
			if m == nil {
				if e[1] != "ocluso" && e[1] != "which -a ocluso" {
					t.Errorf("%s: odd example %q", c.name, e[1])
				}
				continue
			}
			x := findCommand(m[1])
			if x == nil {
				t.Errorf("%q: no such command", e[1])
				continue
			}
			rest, _, _, extra := preview(x, strings.Fields(m[2]))
			if extra != "" {
				t.Errorf("%q: %s takes no %s", e[1], x.name, extra)
			}
			for _, w := range rest {
				if w == "--" {
					break
				}
				if n, _, _ := strings.Cut(strings.TrimLeft(w, "-"), "="); strings.HasPrefix(w, "-") && x.option(n) == nil {
					t.Errorf("%q: no option %s", e[1], w)
				}
			}
		}
	}
}

// Help works for every command and spelling, and never does anything.
func TestHelpRunsNothing(t *testing.T) {
	for _, c := range commands {
		if c.group == "" {
			continue
		}
		for _, name := range append([]string{c.name}, c.aliases...) {
			for _, args := range [][]string{{name, "--help"}, {name, "-h"}, {name, "X", "--yes", "--help"}, {"help", name}} {
				if args[0] == "help" && name[0] == '-' || c.nested && len(args) == 4 || c.name == "help" && (len(args) == 4 || args[0] == "help" && name != "help") {
					continue
				}
				a, out, errb := testApp(t)
				a.Agent, a.AgentName = true, "codex"
				code := a.Run(args)
				if code != 0 || errb.Len() > 0 || !strings.Contains(out.String(), "ocluso") || c.name != "help" && !strings.Contains(out.String(), "Examples\n") {
					t.Errorf("%v: exit %d\n%s%s", args, code, out, errb)
				}
				if left, _ := os.ReadDir("."); len(left) > 0 {
					t.Fatalf("%v left something behind: %v", args, left)
				}
			}
		}
	}
	a, out, _ := testApp(t)
	a.Run([]string{"help"})
	if !strings.Contains(out.String(), "\n  convert ") {
		t.Error("the desktop app looks for convert in this text")
	}
	if n := strings.Count(out.String(), "\n"); n > 24 {
		t.Errorf("help is %d lines; it must fit one screen", n)
	}
	for _, l := range strings.Split(out.String(), "\n") {
		if len(l) > 80 {
			t.Errorf("wider than 80: %q", l)
		}
	}
}

func TestPreviewLeavesOthersArguments(t *testing.T) {
	for in, want := range map[string]string{
		"run -- gh --help":                "-- gh --help",
		"run gh --help --no-color":        "gh --help --no-color",
		"run -t A gh -h":                  "-t A gh -h",
		"run --no-color -t A -- x -h":     "-t A -- x -h",
		"guard -- ocluso --help":          "-- ocluso --help",
		"shim-exec gh --help":             "gh --help",
		"mcp-run --home=/x -- srv -h":     "--home=/x -- srv -h",
		"add X --note --help":             "X --note --help",
		"add X --check-cmd -h --no-color": "X --check-cmd -h",
	} {
		f := strings.Fields(in)
		rest, help, _, _ := preview(findCommand(f[0]), f[1:])
		if got := strings.Join(rest, " "); got != want || help {
			t.Errorf("%s: %q, help %v", in, got, help)
		}
	}
	if _, help, _, _ := preview(findCommand("run"), []string{"-t", "A", "--help", "--", "x"}); !help {
		t.Error("run --help before the --")
	}
}

func TestDidYouMean(t *testing.T) {
	f := &store.File{Tokens: []*store.Token{{Name: "GITHUB_TOKEN", Env: []string{"GITHUB_TOKEN"}}, {Name: "work", Env: []string{"NPM_AUTH"}}}}
	key := "gh" + "p_q8Zt3LmN7vXc2RbW5yKdA4sF6gH9jP1uE0oT"
	for in, want := range map[string]string{
		"lst": "Did you mean list?", "lits": "Did you mean list?", "rotat": "Did you mean rotate?", "comit-check": "Did you mean commit-check?", "new": "Did you mean add?",
		"uninstall": "Did you mean teardown?", "integ": "Did you mean integrations?", "history": "Did you mean log?", "zzqqxx": "Unknown command zzqqxx.\nTry: ocluso help",
		"list --jsn": "unknown option --jsn. Did you mean --json?\nTry:   ocluso list --json ", "list --exitcode": "Did you mean --exit-code?", "setup claude": "setup does not take claude",
		"add": "Try:   ocluso add GITHUB_TOKEN", "backend set": "Try:   ocluso backend set 1password", "log --since": "Try:   ocluso log GITHUB_TOKEN --since 7d", "help lst": "Did you mean list?",
		"rotate github_token": "Did you mean GITHUB_TOKEN?", "rotate GITHUB_TOKN": "Did you mean GITHUB_TOKEN?", "rotate NPM_AUTH": "$NPM_AUTH comes from work", "where WORK": "Did you mean work?",
		"GITHUB_TOKEN": "is a key, not a command", "sh -c x": "ocluso run -- sh", key: "looks like a key", "rotate " + key: "looks like a key", "list --" + key: "unknown option",
		"completion": "zsh, bash or fish", "shims ad x": "Did you mean shims add?", "kube mov": "Try:   ocluso kube move --dry-run", "teardown --only cursr": "Did you mean cursor?", "mcp-keys mov": "Did you mean mcp-keys move?", "backend nope": "It has: set", "add X --provider githb": "Did you mean github?", "rm": "Try:   ocluso rm OLD_TOKEN ", "log --since x": "bad time span",
	} {
		a, out, errb := testApp(t)
		if err := a.update(func(x *store.File) error { x.Tokens = f.Tokens; return nil }); err != nil {
			t.Fatal(err)
		}
		code := a.Run(strings.Fields(in))
		got := out.String() + errb.String()
		if code == 0 || !strings.Contains(got, want) || strings.Contains(got, key) || strings.Count(got, "\n") > 5 {
			t.Errorf("ocluso %.20s: exit %d, want %q:\n%s", in, code, want, got)
		}
	}
}

func TestManPage(t *testing.T) {
	m := manPage()
	for _, want := range []string{".TH OCLUSO 1", ".SS commit\\-check", ".B \\-n, \\-\\-dry\\-run", ".SH EXIT STATUS"} {
		if !strings.Contains(m, want) {
			t.Errorf("no %q", want)
		}
	}
	for _, l := range strings.Split(m, "\n") {
		if strings.HasPrefix(l, "'") || strings.HasPrefix(l, ".") && !regexp.MustCompile(`^\.(TH|SH|SS|TP|PP|B|RI|nf|fi)\b`).MatchString(l) {
			t.Errorf("not text and not a macro: %q", l)
		}
	}
}

// `keep --find` has a column without a heading, which crashed a narrow terminal.
func TestStackedWithoutHeading(t *testing.T) {
	a, out, _ := testApp(t)
	a.stacked([]string{"FILE", "WHAT", "", "ENDS"}, [][]cell{{{"~/.ssh/id", ""}, {"SSH key", ""}, {"any program can read it", yellow}, {"no end date", dim}}}, 60)
	if want := "~/.ssh/id\n  What: SSH key\n  any program can read it\n  Ends: no end date\n"; out.String() != want {
		t.Errorf("got %q, want %q", out, want)
	}
}
