package rcscan

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const val = "abcdef0123456789secret"

func canRemove(home string) (bool, string) {
	for _, f := range Scan(home) {
		if f.Name == "API_KEY" && f.Value == val {
			return CanRemove(f, Files(home))
		}
	}
	return false, "not found"
}

func TestCanRemove(t *testing.T) {
	exp := "export API_KEY=" + val
	for src, want := range map[string]bool{
		exp:                                      true,
		"export API_KEY=\"" + val + "\"  # mine": true,
		"API_KEY='" + val + "';":                 true,
		"typeset -x API_KEY=" + val:              true,
		exp + "; echo hi":                        false,
		exp + " && echo hi":                      false,
		exp + " OTHER=1":                         false,
		"export API_KEY=\"" + val + "\"$X":       false,
		exp + " \\":                              false,
		// used or set elsewhere
		exp + "\nexport B=$API_KEY":  false,
		exp + "\necho ${#API_KEY}":   false,
		exp + "\n# uses $API_KEY":    true,
		exp + "\necho ${API_KEY_ID}": true,
		"export API_KEY=old\n" + exp: false,
		exp + "\n" + exp:             true,
		exp + "\nMY_API_KEY=1":       true,
		// not a command of its own
		"foo \\\n" + exp:                                                             false,
		"cat > x <<EOF\nA=1\n" + exp + "\nEOF":                                       false,
		"cat > x <<-'E F'\nA=1\n\tE F\n" + exp:                                       true,
		"CFG='\n" + exp + "\n'":                                                      false,
		"ARGS=(\n  API_KEY=" + val + "\n)":                                           false,
		"# don't\necho \"it's\" $'it\\'s' ${x#y}\n" + exp:                            true,
		"case $x in\n a) echo;;\nesac\ncat <<<hi\n" + exp:                            true,
		"for f in ~/.zcompdump(#qN.mh+24); do\n echo\ndone\n" + exp:                  true,
		"(( n = 1 << 2 ))\n" + exp:                                                   true,
		"f() {\n case $1 in\n (a) echo ;;\n esac\n}\nx=\"$(echo \"it's\")\"\n" + exp: true,
		"f() {\n if true; then\n" + exp + "\n fi\n}\necho )":                         true,
		"[[ -n x ]] &&\n" + exp:                                                      true,
		"echo \"\n" + exp + "\n\"":                                                   false,
		"if true; then\n" + exp + "\nfi":                                             true,
	} {
		home := t.TempDir()
		os.WriteFile(filepath.Join(home, ".zshrc"), []byte(src+"\n"), 0o600)
		// Without zsh to parse the file, ocluso may keep a line it could have removed, never the reverse.
		_, noZsh := exec.LookPath("zsh")
		if got, why := canRemove(home); got != want && !(noZsh != nil && want) {
			t.Errorf("got %v (%s), want %v:\n%s", got, why, want, src)
		}
	}
	// A use in another startup file counts.
	home := t.TempDir()
	os.WriteFile(filepath.Join(home, ".secrets"), []byte(exp+"\n"), 0o600)
	os.WriteFile(filepath.Join(home, ".bashrc"), []byte("source ~/.secrets\nexport OTHER=$API_KEY\n"), 0o600)
	if got, why := canRemove(home); got || !strings.Contains(why, ".bashrc:2") {
		t.Errorf("use in another file: %v %s", got, why)
	}
	// One file under two names is one finding; fish's -gx form is found.
	home = t.TempDir()
	os.WriteFile(filepath.Join(home, ".bashrc"), []byte(exp+"\n"), 0o600)
	os.Symlink(filepath.Join(home, ".bashrc"), filepath.Join(home, ".bash_profile"))
	os.MkdirAll(filepath.Join(home, ".config/fish"), 0o755)
	os.WriteFile(filepath.Join(home, ".config/fish/config.fish"), []byte("set -gx FISH_TOKEN "+val+"\n"), 0o600)
	if fs := Scan(home); len(fs) != 2 || fs[1].Name != "FISH_TOKEN" {
		t.Errorf("findings: %d", len(fs))
	}
}

func TestRemoveLines(t *testing.T) {
	home := t.TempDir()
	dot := filepath.Join(home, "dotfiles")
	os.Mkdir(dot, 0o755)
	real, rc := filepath.Join(dot, "zshrc"), filepath.Join(home, ".zshrc")
	os.WriteFile(real, []byte("# top\r\nexport API_KEY="+val+"\r\nif true; then\n  export B_TOKEN='"+val+"2'\nfi\nlast"), 0o640)
	os.Symlink(real, rc)
	if err := RemoveLines(rc, []Removal{{2, "API_KEY", val}, {4, "B_TOKEN", val + "2"}}); err != nil {
		t.Fatal(err)
	}
	want := "# top\r\n: # API_KEY is now in ocluso\r\nif true; then\n  : # B_TOKEN is now in ocluso\nfi\nlast"
	if b, _ := os.ReadFile(rc); string(b) != want {
		t.Errorf("got:\n%q\nwant:\n%q", b, want)
	}
	if fi, _ := os.Lstat(rc); fi.Mode()&os.ModeSymlink == 0 {
		t.Error("the symlink was replaced")
	}
	if fi, _ := os.Stat(real); fi.Mode().Perm() != 0o640 {
		t.Errorf("mode changed: %v", fi.Mode())
	}
	// All or nothing; and never over someone else's change, a read-only file or a hard link.
	p := filepath.Join(home, "x")
	src := "export API_KEY=" + val + "\nother\n"
	os.WriteFile(p, []byte(src), 0o600)
	if RemoveLines(p, []Removal{{1, "API_KEY", val}, {2, "API_KEY", val}}) == nil || replaceFile(p, "stale", "new") == nil {
		t.Error("expected errors")
	}
	os.Link(p, p+"2")
	if RemoveLines(p, []Removal{{1, "API_KEY", val}}) == nil {
		t.Error("hard link should be refused")
	}
	os.Remove(p + "2")
	os.Chmod(p, 0o400)
	if RemoveLines(p, []Removal{{1, "API_KEY", val}}) == nil {
		t.Error("read-only file should be refused")
	}
	if b, _ := os.ReadFile(p); string(b) != src {
		t.Errorf("a refused removal changed the file")
	}
	if left, _ := filepath.Glob(filepath.Join(home, ".ocluso-*")); len(left) > 0 {
		t.Error("temporary file left behind")
	}
}

func TestCleanHistory(t *testing.T) {
	sec := map[string]string{"K": val, "WORD": "postgres", "PHRASE": "brew-install-postgresql"}
	for name, c := range map[string][3]string{
		".zsh_history": {": 1:0;ls\n: 2:0;export K=" + val + "\n: 3:0;for x in 1\\\n echo " + val + "\\\ndone\n: 4:0;p\x83wd\n", ": 1:0;ls\n: 4:0;p\x83wd\n", "2"},
		// bash keeps a trailing backslash as typed: the next line is another command
		".bash_history": {"brew-install-postgresql postgres\nimportant \\\nexport K=" + val + "\nx" + val + "y\n", "brew-install-postgresql postgres\nimportant \\\nx" + val + "y\n", "1"},
		"stamped_bash":  {"#1700000000\nls\n#1700000001\ncat <<E " + val + "\nrm -rf build\nE\n#1700000002\npwd\n", "#1700000000\nls\n#1700000002\npwd\n", "1"},
		"fish_history":  {"- cmd: ls\n  when: 1\n- cmd: set K " + val + "\n  when: 2\n  paths:\n    - x\n- cmd: pwd\n  when: 3\n", "- cmd: ls\n  when: 1\n- cmd: pwd\n  when: 3\n", "1"},
	} {
		p := filepath.Join(t.TempDir(), name)
		os.WriteFile(p, []byte(c[0]), 0o600)
		hits, _ := ScanHistory([]string{p}, sec)
		if len(hits) != 1 || strings.Join(hits[0].Tokens, ",") != "K" || string(rune('0'+hits[0].Entries)) != c[2] {
			t.Errorf("%s: hits %+v", name, hits)
		}
		if _, err := CleanHistory(p, sec); err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(p); string(b) != c[1] {
			t.Errorf("%s: got %q want %q", name, b, c[1])
		}
	}
}

func TestHistoryNamesTheVariablesItSets(t *testing.T) {
	for line, want := range map[string]string{
		"export K=" + val: "K",
		": 1:0;export A='" + val + "' B=\"" + val + "\"": "A,B",
		"cd x && OTHER=" + val + " make; ls":             "OTHER",
		"curl -H 'Authorization: Bearer " + val + "'":    "",
		"tool --token=" + val:                            "",
		"curl https://x.example/?key=" + val:             "",
		"export URL=https://u:" + val + "@x.example":     "",
		"export LONGER=" + val + "-more":                 "",
	} {
		p := filepath.Join(t.TempDir(), ".zsh_history")
		os.WriteFile(p, []byte(line+"\n"), 0o600)
		hits, _ := ScanHistory([]string{p}, map[string]string{"K": val})
		if len(hits) != 1 || strings.Join(hits[0].Vars, ",") != want {
			t.Errorf("%s: %+v, want %q", strings.ReplaceAll(line, val, "<value>"), hits, want)
		}
	}
}

func TestScrubBackups(t *testing.T) {
	home, dir := t.TempDir(), t.TempDir()
	os.MkdirAll(filepath.Join(dir, "s1"), 0o700)
	os.MkdirAll(filepath.Join(home, ".cursor"), 0o700)
	write := func(p, s string) { os.WriteFile(p, []byte(s), 0o600) }
	write(filepath.Join(home, ".zshrc"), "clean\n")
	write(filepath.Join(home, ".cursor", "mcp.json"), `{"k":"`+val+`"}`)
	rc, mcp := filepath.Join(dir, "s1", ".zshrc"), filepath.Join(dir, "s1", ".cursor__mcp.json")
	write(rc, "export K="+val+"\nexport L="+val+"TAIL99\n")
	write(mcp, `{"k":"`+val+`"}`)
	sec := map[string]string{"K": val, "L": val + "TAIL99"}
	if n, err := ScrubBackups(dir, home, Scrub{Secrets: sec, Known: true, DryRun: true}); n.Files != 1 || err != nil {
		t.Fatalf("dry run: %+v %v", n, err)
	}
	if n, err := ScrubBackups(dir, home, Scrub{Secrets: sec, Known: true}); n.Files != 1 || len(n.Lone) != 0 || err != nil {
		t.Fatalf("%+v %v", n, err)
	}
	if b, _ := os.ReadFile(rc); strings.Contains(string(b), val) || strings.Contains(string(b), "TAIL99") {
		t.Error("value left in the backup of a cleaned file")
	}
	if b, _ := os.ReadFile(mcp); !strings.Contains(string(b), val) {
		t.Error("a backup teardown may still restore was changed")
	}
}

// A key with a known format goes from a copy whether ocluso stores it or not,
// but one that may be nowhere else only when asked for.
func TestScrubBackupsKnownFormats(t *testing.T) {
	const body = "RtGb7KpLw2QzNc9VdHs4JmTy6BfXr3PkWn8C"
	inFile, gone, had := "ghp_"+body, "gho_"+body, "ghu_"+body
	home, dir, away := t.TempDir(), t.TempDir(), t.TempDir()
	write := func(p, s string) string {
		os.MkdirAll(filepath.Dir(p), 0o700)
		os.WriteFile(p, []byte(s), 0o600)
		return p
	}
	read := func(p string) string { b, _ := os.ReadFile(p); return string(b) }
	write(filepath.Join(home, ".zshrc"), "export A="+inFile+"\n")
	rc := write(filepath.Join(dir, "s1", ".zshrc"), "export A="+inFile+"\nexport B="+gone+"\nexport C="+had+"\nexport D=ordinary\n")
	write(filepath.Join(home, "plain"), "x\n")
	plain := write(filepath.Join(dir, "s1", "plain"), "nothing here: ghp_short, "+val+"\n")
	lost := write(filepath.Join(dir, "s1", ".cursor__mcp.json"), `{"k":"`+val+`"}`) // its file is gone
	out := write(filepath.Join(away, "mcp.json"), inFile)                           // not under home
	outCopy := write(filepath.Join(dir, "s2", BackupName(home, out)), inFile)

	o := Scrub{Secrets: map[string]string{"K": val}, Ours: func(k string) bool { return k == had }}
	if _, err := ScrubBackups(dir, home, o); err != nil || !strings.Contains(read(rc), inFile) {
		t.Errorf("only stored values were asked for: %v", err)
	}
	if strings.Contains(read(lost), val) {
		t.Error("a stored value stays in the copy of a file that is gone")
	}
	write(plain, "nothing here: ghp_short\n")
	o.Known = true
	if n, err := ScrubBackups(dir, home, o); err != nil || n.Files != 2 || len(n.Lone) != 1 || n.Lone[0] != rc {
		t.Fatalf("%+v %v", n, err)
	}
	if want := "export A=" + Blank + "\nexport B=" + gone + "\nexport C=" + Blank + "\nexport D=ordinary\n"; read(rc) != want {
		t.Error("wrong values blanked in .zshrc's copy")
	}
	if read(outCopy) != Blank {
		t.Error("the copy of a file outside home keeps its key")
	}
	if read(plain) != "nothing here: ghp_short\n" {
		t.Error("a copy without a key was changed")
	}
	o.Lone = true
	if n, err := ScrubBackups(dir, home, o); err != nil || n.Files != 1 || len(n.Lone) != 0 || strings.Contains(read(rc), body) {
		t.Errorf("asked for, the last one stays: %+v %v", n, err)
	}
}

// The shell only parses the file; it must never run it or a startup hook.
func TestAtCommandExecutesNothing(t *testing.T) {
	dir := t.TempDir()
	mark := filepath.Join(dir, "ran")
	env := filepath.Join(dir, "env")
	os.WriteFile(env, []byte("touch "+mark+"\n"), 0o600)
	os.WriteFile(filepath.Join(dir, ".zshenv"), []byte("touch "+mark+"\n"), 0o600)
	t.Setenv("BASH_ENV", env)
	t.Setenv("ZDOTDIR", dir)
	lines := []string{"touch " + mark, "x=$(touch " + mark + ")", "export A=1"}
	for _, f := range []string{".zshrc", ".bashrc"} {
		if yes, known, _ := atCommand(lines, f, 3); known && !yes {
			t.Errorf("%s: a plain line was not recognised", f)
		}
	}
	if _, err := os.Stat(mark); err == nil {
		t.Fatal("checking the file executed it")
	}
}
