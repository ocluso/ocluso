package e2e

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type toolBox struct {
	*touchBox
}

// tool puts a program called toolx at dir under the sandbox's root.
func (b *toolBox) tool(dir, says string) string {
	p := filepath.Join(b.root, dir, "toolx")
	os.MkdirAll(filepath.Dir(p), 0o755)
	must(b.t, os.WriteFile(p, []byte("#!/bin/sh\necho "+says+" ${#TOOLX_KEY}\n"), 0o755) == nil, "write %s", p)
	return p
}

// use runs toolx as a terminal or an agent would, with dirs first on PATH.
func (b *toolBox) use(agent bool, in string, dirs ...string) (out, errb string) {
	b.t.Helper()
	path := b.home + "/.config/ocluso/shims"
	for _, d := range dirs {
		path += ":" + filepath.Join(b.root, d)
	}
	env := append([]string{"PATH=" + path + ":/usr/bin:/bin"}, b.env...)
	if agent {
		env = append(env, "CLAUDECODE=1")
	}
	out, errb, _ = b.run(in, "", b.sandbox.env(env...), b.home+"/.config/ocluso/shims/toolx")
	return strings.TrimSpace(out), errb
}

func newToolBox(t *testing.T) *toolBox {
	b := &toolBox{touchBox: newTouchBox(t)}
	b.tool("opt/Cellar/toolx/1.2.0/bin", "real")
	os.MkdirAll(b.root+"/opt/bin", 0o755)
	os.Symlink("../Cellar/toolx/1.2.0/bin/toolx", b.root+"/opt/bin/toolx")
	env := append([]string{"PATH=" + b.root + "/opt/bin:" + b.home + "/.local/bin:/usr/bin:/bin"}, b.env...)
	_, errb, code := b.tw(randomToken("zz_", 36), env, "add", "TOOLX_KEY", "--for", "toolx") // 39 characters
	must(t, code == 0, "add: %s", errb)
	return b
}

// A program that takes the name of a linked command gets no key unseen.
func TestProgramTakesTheName(t *testing.T) {
	b := newToolBox(t)
	out, _, _ := b.tw("", nil, "programs")
	must(t, strings.Contains(out, "toolx") && strings.Contains(out, "/opt/bin/toolx"), "not remembered when the key was linked: %s", out)
	for range 2 {
		out, errb := b.use(false, b.home, "opt/bin")
		must(t, out == "real 39" && errb == "" && len(b.prompts()) == 0, "the real one: %s %s", out, errb)
	}

	// Another one, first on PATH: the person is asked, and says no.
	b.tool("mine", "posing")
	b.person("cancelled")
	for _, agent := range []bool{false, true} {
		out, errb := b.use(agent, b.home, "mine", "opt/bin")
		p := b.prompts()
		must(t, out == "posing 0" && strings.Contains(errb, "no key was given to toolx") && strings.Contains(errb, "/mine/toolx is not the toolx"), "agent %v: %s %s", agent, out, errb)
		must(t, len(p) == 1 && strings.Contains(p[0], "another program called toolx") && strings.Contains(p[0], "/mine/toolx") && strings.Contains(p[0], "/opt/bin/toolx"), "asked: %q", p)
	}
	out, _, _ = b.tw("", nil, "log", "--event", "denied")
	must(t, strings.Contains(out, "TOOLX_KEY") && strings.Contains(out, "another program called toolx"), "log: %s", out)
	os.Remove(b.home + "/.config/ocluso/touch-id-declined")

	// Yes counts from then on, for this file as it is.
	b.person("yes")
	out, errb := b.use(false, b.home, "mine", "opt/bin")
	must(t, out == "posing 39" && len(b.prompts()) == 1, "allowed: %s %s", out, errb)
	out, errb = b.use(true, b.home, "mine", "opt/bin")
	must(t, out == "posing 39" && len(b.prompts()) == 0, "asked again: %s %s", out, errb)
	b.tool("mine", "edited")
	b.person("cancelled")
	out, errb = b.use(false, b.home, "mine", "opt/bin")
	must(t, out == "edited 39" && len(b.prompts()) == 0, "a script that was edited: %s %s", out, errb)
	out, _ = b.use(false, b.home, "opt/bin")
	must(t, out == "real 39" && len(b.prompts()) == 0, "the real one after that: %s", out)
}

// Updates and other versions in the same install are no question.
func TestProgramUpdates(t *testing.T) {
	b := newToolBox(t)
	b.person("cancelled")
	b.tool("opt/Cellar/toolx/1.10.0_2/bin", "newer")
	os.RemoveAll(b.root + "/opt/Cellar/toolx/1.2.0")
	os.Remove(b.root + "/opt/bin/toolx")
	os.Symlink("../Cellar/toolx/1.10.0_2/bin/toolx", b.root+"/opt/bin/toolx")
	for range 2 {
		out, errb := b.use(true, b.home, "opt/bin")
		must(t, out == "newer 39" && errb == "" && len(b.prompts()) == 0, "after an update: %s %s", out, errb)
	}
	var v struct {
		Programs []struct {
			Command, Real string
			ByYou         bool `json:"by_you"`
		}
	}
	out, _, _ := b.tw("", nil, "programs", "--json")
	must(t, json.Unmarshal([]byte(out), &v) == nil && len(v.Programs) == 1 && strings.Contains(v.Programs[0].Real, "1.10.0_2") && !v.Programs[0].ByYou, "programs: %s", out)
}

// A program that is no script, written over by hand: that is worth a question.
func TestProgramOverwritten(t *testing.T) {
	b := newToolBox(t)
	hand := filepath.Join(b.root, "hand", "toolx")
	copyProgram := func(from string) {
		raw, err := os.ReadFile(from)
		must(t, err == nil && os.MkdirAll(filepath.Dir(hand), 0o755) == nil && os.RemoveAll(hand) == nil && os.WriteFile(hand, raw, 0o755) == nil, "copy %s: %v", from, err)
	}
	copyProgram(fakeOpBin)
	b.person("yes")
	b.use(false, b.home, "hand", "opt/bin")
	must(t, len(b.prompts()) == 1, "a new place")
	b.use(false, b.home, "hand", "opt/bin")
	must(t, len(b.prompts()) == 0, "asked twice")
	b.tool("hand", "swapped")
	b.person("cancelled")
	out, errb := b.use(false, b.home, "hand", "opt/bin")
	p := b.prompts()
	must(t, out == "swapped 0" && strings.Contains(errb, "was changed since") && len(p) == 1, "overwritten: %s %s %q", out, errb, p)
}

// A temporary folder and the current repository: no key, and no question.
func TestProgramInARiskyPlace(t *testing.T) {
	b := newToolBox(t)
	b.env = append(b.env, "OCLUSO_TEST_TOOLS="+b.root+"/opt") // the rest of the sandbox is a temporary folder
	b.tool("mine", "posing")
	out, errb := b.use(false, b.home, "mine", "opt/bin")
	must(t, out == "posing 0" && strings.Contains(errb, "in a temporary folder") && !strings.Contains(errb, "programs allow") && len(b.prompts()) == 0, "temporary: %s %s", out, errb)
	_, errb, code := b.tw("", b.env, "programs", "allow", "toolx", b.root+"/mine/toolx")
	must(t, code != 0 && strings.Contains(errb, "Move it first") && len(b.prompts()) == 0, "allowed: %s", errb)
}

func TestProgramsAllowAndForget(t *testing.T) {
	b := newToolBox(t)
	mine := b.tool("mine", "mine")
	_, errb, code := b.tw("", append([]string{"CLAUDECODE=1"}, b.env...), "programs", "allow", "toolx", mine)
	must(t, code != 0 && strings.Contains(errb, "not available to AI agents"), "an agent: %s", errb)
	_, errb, code = b.tw("", append([]string{"CLAUDECODE=1"}, b.env...), "programs", "forget", "toolx")
	must(t, code != 0 && len(b.prompts()) == 0, "an agent forgets: %s", errb)
	b.person("cancelled")
	_, errb, code = b.tw("", b.env, "programs", "allow", "toolx", mine)
	must(t, code != 0 && strings.Contains(errb, "nothing was changed") && len(b.prompts()) == 1, "said no: %s", errb)
	b.person("yes")
	out, errb, code := b.tw("", b.env, "programs", "allow", "toolx", mine)
	must(t, code == 0 && strings.Contains(out, "until it changes") && len(b.prompts()) == 1, "allow: %s %s", out, errb)
	out, _ = b.use(false, b.home, "mine", "opt/bin")
	must(t, out == "mine 39" && len(b.prompts()) == 0, "allowed: %s", out)
	_, errb, code = b.tw("", b.env, "programs", "forget", "toolx")
	must(t, code == 0 && len(b.prompts()) == 1, "forget: %s", errb)
	out, _, _ = b.tw("", nil, "programs")
	must(t, strings.Contains(out, "None yet"), "after forget: %s", out)

	// A damaged list is not an empty one.
	os.WriteFile(b.home+"/.config/ocluso/programs.json", []byte("{"), 0o600)
	out, errb = b.use(false, b.home, "opt/bin")
	must(t, out == "real 0" && strings.Contains(errb, "programs.json"), "damaged: %s %s", out, errb)
}

// `ocluso run` checks a name's own keys, not a key that was named with -t.
func TestProgramWithRun(t *testing.T) {
	b := newToolBox(t)
	mine := b.tool("mine", "posing")
	b.person("cancelled")
	_, errb, code := b.tw("", b.env, "run", "--", mine)
	must(t, code != 0 && strings.Contains(errb, "not run") && len(b.prompts()) == 1, "by its name: %s", errb)
	out, errb, code := b.tw("", b.env, "run", "-t", "TOOLX_KEY", "--", mine)
	must(t, code == 0 && strings.TrimSpace(out) == "posing 39" && len(b.prompts()) == 0, "named: %s %s", out, errb)
}

// A tool that comes with the current repository gets a key only once a person
// has allowed it, and until it changes.
func TestProgramOfTheRepository(t *testing.T) {
	b := newToolBox(t)
	r := b.newRepo("home/app")
	b.tool("home/app/bin", "repo")
	use := func() (string, string) { return b.use(false, r.dir, "home/app/bin", "opt/bin") }
	out, errb := use()
	must(t, out == "repo 0" && strings.Contains(errb, "in the current repository") && strings.Contains(errb, "ocluso programs allow toolx") && len(b.prompts()) == 0, "refused: %s %s", out, errb)
	_, errb, code := b.run(r.dir, "", b.sandbox.env(b.env...), twBin, "programs", "allow", "toolx", "bin/toolx")
	must(t, code == 0 && len(b.prompts()) == 1, "allow: %s", errb)
	out, errb = use()
	must(t, out == "repo 39" && errb == "" && len(b.prompts()) == 0, "allowed: %s %s", out, errb)
	b.tool("home/app/bin", "pulled")
	out, errb = use()
	must(t, out == "pulled 0" && strings.Contains(errb, "in the current repository"), "changed by a pull: %s %s", out, errb)
}

// The app's key page: what each command of a key is today, and what its next
// use would do, without a question and without remembering anything.
func TestProgramsCommandsJSON(t *testing.T) {
	b := newToolBox(t)
	b.person("cancelled")
	type view struct {
		Command, Path, State, How, Since, Was, Why string
		Keys                                       []string
	}
	look := func(dirs ...string) view {
		t.Helper()
		path := ""
		for _, d := range dirs {
			path += filepath.Join(b.root, d) + ":"
		}
		var v struct{ Commands []view }
		out, errb, code := b.tw("", append([]string{"PATH=" + path + "/usr/bin:/bin"}, b.env...), "programs", "--json", "--key", "TOOLX_KEY")
		must(t, code == 0 && json.Unmarshal([]byte(out), &v) == nil && len(v.Commands) == 1, "programs --json --key: %s %s", out, errb)
		must(t, len(b.prompts()) == 0, "it asked")
		return v.Commands[0]
	}
	v := look("opt/bin")
	must(t, v.Command == "toolx" && v.State == "same" && v.How == "checksum" && v.Since != "" && strings.HasSuffix(v.Path, "/opt/bin/toolx") && len(v.Keys) == 1 && v.Keys[0] == "TOOLX_KEY", "pinned: %+v", v)

	b.tool("mine", "posing")
	v = look("mine", "opt/bin")
	must(t, v.State == "asks" && strings.HasSuffix(v.Path, "/mine/toolx") && strings.HasSuffix(v.Was, "/opt/bin/toolx") && strings.Contains(v.Why, "is not the toolx"), "another one: %+v", v)
	must(t, look("opt/bin").State == "same", "looking remembered the other one")

	b.tool("opt/Cellar/toolx/1.10.0_2/bin", "newer")
	os.Remove(b.root + "/opt/bin/toolx")
	os.Symlink("../Cellar/toolx/1.10.0_2/bin/toolx", b.root+"/opt/bin/toolx")
	v = look("opt/bin")
	must(t, v.State == "fits" && v.How == "version", "an update: %+v", v)
	must(t, look().State == "missing", "not on PATH")

	_, _, code := b.tw("", nil, "programs", "--json", "--key", "NO_SUCH_KEY")
	must(t, code != 0, "an unknown key")
}
