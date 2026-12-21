package e2e

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

type whichGot struct {
	Key, Why, At, Status string
	Commands             []string
	Run                  bool
	ByName               bool `json:"by_name"`
}

type whichFolder struct {
	Folder  string
	Gets    []whichGot
	KeptOut []string `json:"kept_out"`
}

type whichOut struct {
	Variable string
	Keys     []struct {
		Name, Elsewhere string
		Commands, Only  []string
	}
	Folders  []whichFolder
	AnyOther whichFolder `json:"any_other"`
}

func (b *envBox) which(v string) whichOut {
	b.t.Helper()
	out, errb, code := b.in(b.root, nil, "which", v, "--json")
	must(b.t, code == 0 && errb == "", "which %s: %s %s", v, out, errb)
	var w whichOut
	if err := json.Unmarshal([]byte(out), &w); err != nil {
		b.t.Fatalf("%v: %s", err, out)
	}
	return w
}

// `ocluso which` says what commands really get: in every kind of folder the
// shim and `ocluso run` are started, and must agree with it.
func TestWhichAgreesWithCommands(t *testing.T) {
	b := newEnvBox(t)
	os.WriteFile(filepath.Join(b.fakebin, "unlinked"), []byte(hashesStandIn), 0o755)
	values := map[string]string{} // hash -> key
	secrets := []string{}
	dir := func(n string) string {
		d := filepath.Join(b.root, "work", n)
		os.MkdirAll(filepath.Join(d, ".git"), 0o755)
		return d
	}
	add := func(name string, args ...string) {
		t.Helper()
		v := randomToken("tok_", 30)
		values[h8(v)], secrets = name, append(secrets, v)
		_, errb, code := b.tw(v, nil, append([]string{"add", name}, args...)...)
		must(t, code == 0, "add %s: %s", name, errb)
	}
	kept, keptEnv, elsewhere := dir("kept"), dir("kept-env"), dir("elsewhere")
	add("GLOBAL_GH", "--env", "GITHUB_TOKEN", "--for", "hashes,gh")
	add("MINE_GH", "--env", "GITHUB_TOKEN", "--only", kept+","+keptEnv)
	add("TEAM_GH")
	add("CHOSEN_GH")
	add("GONE_GH")
	b.ok(b.root, "shims", "add", "hashes")

	file, fileFor, untrusted, use, useFile, env, useEnv, missing, plain := dir("file"), dir("file-for"), dir("untrusted"), dir("use"), dir("use-file"), dir("env"), dir("use-env"), dir("missing"), dir("plain")
	team := "[env]\nGITHUB_TOKEN = \"TEAM_GH\"\n"
	for d, s := range map[string]string{file: team, fileFor: "commands = [\"gh\"]\n" + team, untrusted: team, useFile: team, elsewhere: "[env]\nGITHUB_TOKEN = \"MINE_GH\"\n"} {
		b.write(filepath.Join(d, ".ocluso.toml"), s)
	}
	for d, n := range map[string]string{env: "TEAM_GH", useEnv: "TEAM_GH", keptEnv: "TEAM_GH"} {
		b.write(filepath.Join(d, ".env"), "GITHUB_TOKEN=ocluso://"+n+"\n")
	}
	for _, d := range []string{file, fileFor, useFile, elsewhere, env, useEnv, keptEnv} {
		b.ok(d, "trust", "--yes")
	}
	for _, d := range []string{use, useFile, useEnv} {
		b.ok(d, "use", "GITHUB_TOKEN=CHOSEN_GH")
	}
	b.ok(missing, "use", "GITHUB_TOKEN=GONE_GH")
	b.ok(b.root, "rm", "GONE_GH", "--yes")
	for _, d := range []string{plain, untrusted} { // known from the log
		b.in(d, nil, "shim-exec", "hashes")
	}

	why := map[string]string{kept: "only", file: "ocluso.toml", fileFor: "everywhere", untrusted: "everywhere", use: "use", useFile: "use", env: "env", useEnv: "use", missing: "use", plain: "everywhere", elsewhere: "ocluso.toml"}
	for _, v := range []string{"GITHUB_TOKEN", "GH_TOKEN"} {
		got := regexp.MustCompile(`(?:^| )` + v + `=(\w*) `)
		w := b.which(v)
		rows := map[string]whichFolder{}
		for _, r := range w.Folders {
			rows[r.Folder] = r
		}
		other := filepath.Join(b.root, "never", "seen")
		os.MkdirAll(other, 0o755)
		rows[other] = w.AnyOther
		for _, d := range []string{kept, keptEnv, elsewhere, file, fileFor, untrusted, use, useFile, env, useEnv, missing, plain, other} {
			r, ok := rows[d]
			must(t, ok, "%s is not listed: %+v", d, w)
			for _, via := range [][]string{{"shim-exec", "hashes"}, {"run", "--", "unlinked"}} {
				out, errb, _ := b.in(d, nil, via...)
				really := ""
				if m := got.FindStringSubmatch(out); m != nil && m[1] != "" {
					really = values[m[1]]
				}
				said := ""
				for _, g := range r.Gets {
					if g.Status == "given" && (via[0] == "run" && g.Run || via[0] != "run" && strings.Contains(strings.Join(g.Commands, " "), "hashes")) {
						said = g.Key
					}
				}
				must(t, said == really, "%s in %s, %v: which says %q, the command got %q: %+v\n%s %s", v, d, via, said, really, r, out, errb)
			}
			if want := why[d]; want != "" && v == "GITHUB_TOKEN" {
				found := false
				for _, g := range r.Gets {
					found = found || g.Why == want
				}
				must(t, found, "%s: why should be %s: %+v", d, want, r)
			}
		}
		if v != "GITHUB_TOKEN" {
			continue
		}
		must(t, rows[elsewhere].Gets[0].Status == "refused" && rows[elsewhere].Gets[0].Key == "MINE_GH", "refused elsewhere: %+v", rows[elsewhere])
		must(t, rows[missing].Gets[0].Status == "missing" && rows[missing].Gets[0].Key == "GONE_GH", "missing: %+v", rows[missing])
		must(t, len(rows[plain].KeptOut) == 1 && rows[plain].KeptOut[0] == "MINE_GH" && len(rows[kept].KeptOut) == 0, "kept out: %+v %+v", rows[plain], rows[kept])
		must(t, rows[file].Gets[0].At == filepath.Join(file, ".ocluso.toml") && rows[use].Gets[0].At == use && rows[kept].Gets[0].At == kept, "at: %+v", rows)
		must(t, len(w.AnyOther.Gets) == 1 && w.AnyOther.Gets[0].Key == "GLOBAL_GH" && w.AnyOther.Folder == "", "any other: %+v", w.AnyOther)
	}
	text := b.ok(b.root, "which", "GITHUB_TOKEN")
	for _, want := range []string{"4 keys give $GITHUB_TOKEN.", "Any other folder", "your key for every project", "MINE_GH: only in ", "refused elsewhere", "no longer stored"} {
		must(t, strings.Contains(text, want), "missing %q in:\n%s", want, text)
	}
	t.Log("\n" + text)
	for _, v := range secrets {
		b.assertNoLeak(v)
	}
}
