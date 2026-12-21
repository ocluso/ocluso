package decoy

import (
	"bytes"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func sandbox(t *testing.T) string {
	t.Helper()
	home, _ := filepath.EvalSymlinks(t.TempDir()) // as git prints it
	t.Setenv("HOME", home)
	t.Setenv("OCLUSO_HOME", filepath.Join(home, "conf"))
	return home
}

// Every value passes its provider's own format check, GitHub's checksum
// included, and two decoys are never the same.
func TestGeneratedValuesAreValid(t *testing.T) {
	seen := map[string]bool{}
	for _, k := range Kinds {
		for range 50 {
			vs, err := Generate(k, nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, v := range vs {
				if !Valid(v.Name, v.Value) {
					t.Errorf("%s %s: %q fails its format check", k, v.Name, v.Value)
				}
				if seen[v.Value] {
					t.Errorf("%s: the same value twice", k)
				}
				seen[v.Value] = true
			}
		}
	}
	if _, err := Generate("nothing", nil); err == nil {
		t.Error("an unknown kind made a decoy")
	}
}

// The checksum is CRC-32 of the 30 random characters in GitHub's base62. A
// token with one character changed fails it.
func TestGitHubChecksum(t *testing.T) {
	// crc32 of 30 zeros is 0x77E5DB82, in base62 "2C8GjS" (worked out with
	// Python's zlib, not with this code).
	if got := GitHubChecksum(strings.Repeat("0", 30)); got != "2C8GjS" {
		t.Errorf("checksum of 30 zeros = %q", got)
	}
	vs, _ := Generate("github", nil)
	v := vs[0].Value
	b := []byte(v)
	b[10] ^= 1
	if b[10] < '0' || !strings.ContainsRune(alnum, rune(b[10])) {
		b[10] = 'a'
		if v[10] == 'a' {
			b[10] = 'b'
		}
	}
	if Valid("GITHUB_TOKEN", string(b)) {
		t.Errorf("%s passed the checksum with a character changed", b)
	}
	if Valid("GITHUB_TOKEN", "ghp_"+strings.Repeat("a", 36)) {
		t.Error("a made-up token passed the checksum")
	}
}

// The matcher finds a decoy by its print alone, anywhere in text, and stays
// quiet for random text of the same shape and for a real key.
func TestMatcher(t *testing.T) {
	var r Registry
	var all []Value
	for _, k := range Kinds {
		vs, _ := Generate(k, nil)
		all = append(all, vs...)
		p := Placement{ID: k}
		for _, v := range vs {
			p.Prints = append(p.Prints, PrintOf(v))
		}
		r.Placements = append(r.Placements, p)
	}
	m := r.Matcher()
	for _, v := range all {
		text := "curl -H 'Authorization: Bearer " + v.Value + "' x"
		h := m.FindString(text)
		if len(h) != 1 || text[h[0].Start:h[0].End] != v.Value || h[0].Name != v.Name {
			t.Errorf("%s: found %+v", v.Name, h)
		}
		if !m.Is(`"`+v.Value+`"`) || m.Is(v.Value[1:]) {
			t.Errorf("%s: Is is wrong", v.Name)
		}
		if got := m.Mask(text); strings.Contains(got, v.Value) || !strings.Contains(got, "[REDACTED:"+v.Name+"]") {
			t.Errorf("mask: %s", got)
		}
		// Same shape, other value: one character changed, or freshly made.
		other, _ := Generate(v.Kind, nil)
		for _, o := range other {
			if m.Is(o.Value) || len(m.FindString(o.Value)) > 0 {
				t.Errorf("%s: random text of the same shape matched", v.Name)
			}
		}
		b := []byte(v.Value)
		b[len(b)-3]++
		if m.Is(string(b)) {
			t.Errorf("%s: a near miss matched", v.Name)
		}
	}
	if !(&Matcher{}).Empty() || m.Empty() || (*Matcher)(nil).Is("x") {
		t.Error("Empty")
	}

	// A stream: the decoy split over two writes is still seen, once.
	var got []Hit
	w := &Watcher{M: m, On: func(h Hit) { got = append(got, h) }}
	v := all[0].Value
	w.Write([]byte("noise " + v[:7]))
	w.Write([]byte(v[7:] + " and " + v + " again"))
	if len(got) != 1 || got[0].Name != all[0].Name {
		t.Errorf("watcher: %+v", got)
	}
}

func gitRepo(t *testing.T, dir, ignore string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	os.MkdirAll(dir, 0o755)
	for _, args := range [][]string{{"init", "-q"}, {"config", "user.email", "t@example.com"}, {"config", "user.name", "t"}} {
		if out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	if ignore != "" {
		os.WriteFile(filepath.Join(dir, ".gitignore"), []byte(ignore), 0o644)
	}
}

// Placement: only files git ignores, never a framework's .env name, never a
// file or line that is there already; removal restores every byte.
func TestPlantAndRemove(t *testing.T) {
	home := sandbox(t)
	shop, open, tracked := filepath.Join(home, "shop"), filepath.Join(home, "open"), filepath.Join(home, "tracked")
	gitRepo(t, shop, ".env*\n")
	gitRepo(t, open, "")
	gitRepo(t, tracked, "")
	// .env.backup is committed in this one, though .gitignore names it now.
	os.WriteFile(filepath.Join(tracked, ".env.backup"), []byte("A=1\n"), 0o644)
	exec.Command("git", "-C", tracked, "add", ".env.backup").Run()
	exec.Command("git", "-C", tracked, "commit", "-qm", "x").Run()
	os.WriteFile(filepath.Join(tracked, ".gitignore"), []byte(".env*\n"), 0o644)
	envBefore := []byte("STRIPE_SECRET_KEY=sk_test_real\n")
	os.WriteFile(filepath.Join(shop, ".env"), envBefore, 0o600)
	zsh := ": 1700000000:0;ls\n: 1700000001:0;git status\n"
	bash := "ls\ncd /tmp" // no line break at the end
	os.WriteFile(filepath.Join(home, ".zsh_history"), []byte(zsh), 0o600)
	os.WriteFile(filepath.Join(home, ".bash_history"), []byte(bash), 0o600)
	trackedBefore, _ := os.ReadFile(filepath.Join(tracked, ".env.backup"))

	o := Options{Home: home, Projects: []string{shop, open, tracked, filepath.Join(home, "nowhere")}, Rand: rand.New(rand.NewSource(1)), Now: time.Unix(1700000100, 0)}
	steps := Plan([]string{"projects", "history"}, o)
	byFile := map[string]Step{}
	for _, s := range steps {
		byFile[s.File] = s
		if s.Skip == "" && strings.Contains(s.Shown, s.values[0].Value) {
			t.Errorf("the plan shows a whole value: %s", s.Shown)
		}
	}
	if s := byFile[filepath.Join(shop, ".env.backup")]; s.Skip != "" || !s.created {
		t.Errorf("shop: %+v", s)
	}
	if s := byFile[filepath.Join(open, ".env.backup")]; !strings.Contains(s.Skip, "does not ignore") {
		t.Errorf("a file git doesn't ignore: %+v", s)
	}
	// The tracked .env.backup is the user's; .env.old is ignored, so it goes there.
	if s := byFile[filepath.Join(tracked, ".env.old")]; s.Skip != "" {
		t.Errorf("tracked: %+v", steps)
	}
	if s := byFile[filepath.Join(home, ".bash_history")]; s.Skip != "" || !s.newline || s.Line != 3 {
		t.Errorf("bash history: %+v", s)
	}
	if s := byFile[filepath.Join(home, ".zsh_history")]; !strings.HasPrefix(s.Shown, ": 1700000100:0;export ") || s.Line != 3 {
		t.Errorf("zsh history keeps its format: %+v", s)
	}
	for _, s := range steps {
		if FrameworkName(filepath.Base(s.File)) && s.Skip == "" {
			t.Errorf("a framework's file: %s", s.File)
		}
	}

	var placed []Placement
	for _, s := range steps {
		if s.Skip != "" {
			continue
		}
		p, err := Apply(s, o.Now)
		if err != nil {
			t.Fatalf("%s: %v", s.File, err)
		}
		placed = append(placed, p)
	}
	if len(placed) != 4 {
		t.Fatalf("placed %d: %+v", len(placed), steps)
	}
	if b, _ := os.ReadFile(filepath.Join(shop, ".env")); !bytes.Equal(b, envBefore) {
		t.Error("the real .env changed")
	}
	if b, _ := os.ReadFile(filepath.Join(tracked, ".env.backup")); !bytes.Equal(b, trackedBefore) {
		t.Error("a tracked file changed")
	}
	if b, _ := os.ReadFile(filepath.Join(home, ".zsh_history")); !strings.HasPrefix(string(b), zsh) || strings.Count(string(b), "\n") != 3 {
		t.Errorf("an existing line changed: %q", b)
	}
	if out, _ := exec.Command("git", "-C", shop, "status", "--porcelain").Output(); strings.Contains(string(out), ".env") {
		t.Errorf("git sees the decoy: %s", out)
	}
	// Planting twice puts nothing more.
	o.Have = placed
	for _, s := range Plan([]string{"projects", "history"}, o) {
		if s.Skip == "" {
			t.Errorf("planted twice: %+v", s)
		}
	}

	// The shell keeps writing; the user edits the decoy file in one project.
	fh, _ := os.OpenFile(filepath.Join(home, ".zsh_history"), os.O_APPEND|os.O_WRONLY, 0)
	fh.WriteString(": 1700000200:0;make\n")
	fh.Close()
	changed := filepath.Join(tracked, ".env.old")
	os.WriteFile(changed, []byte("MINE=1\n"), 0o600)

	for _, p := range placed {
		got, err := Remove(p, nil)
		if err != nil {
			t.Fatal(err)
		}
		want := Removed
		if p.File == changed {
			want = Changed
		}
		if got != want {
			t.Errorf("%s: %s, want %s", p.File, got, want)
		}
	}
	if _, err := os.Stat(filepath.Join(shop, ".env.backup")); err == nil {
		t.Error("the decoy file is still there")
	}
	if b, _ := os.ReadFile(changed); string(b) != "MINE=1\n" {
		t.Error("a changed file was touched")
	}
	if b, _ := os.ReadFile(filepath.Join(home, ".bash_history")); string(b) != bash {
		t.Errorf("bash history not restored byte for byte: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(home, ".zsh_history")); string(b) != zsh+": 1700000200:0;make\n" {
		t.Errorf("zsh history: %q", b)
	}
	if got, _ := Remove(placed[0], nil); got != Gone {
		t.Errorf("removing twice: %s", got)
	}
}

// The AWS profile is a new section; the default profile and the others stay.
func TestPlantAWS(t *testing.T) {
	home := sandbox(t)
	o := Options{Home: home}
	if s := Plan([]string{"aws"}, o); s[0].Skip == "" {
		t.Error("made ~/.aws/credentials")
	}
	os.MkdirAll(filepath.Join(home, ".aws"), 0o700)
	before := "[default]\naws_access_key_id = AKIAREAL\naws_secret_access_key = real"
	cred := filepath.Join(home, ".aws", "credentials")
	os.WriteFile(cred, []byte(before), 0o600)
	s := Plan([]string{"aws"}, o)[0]
	if s.Skip != "" {
		t.Fatal(s.Skip)
	}
	p, err := Apply(s, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(cred)
	if !strings.HasPrefix(string(b), before+"\n[prod-admin-old]\naws_access_key_id = AKIA") {
		t.Errorf("%s", b)
	}
	if got, _ := Remove(p, nil); got != Removed {
		t.Error(got)
	}
	if b, _ := os.ReadFile(cred); string(b) != before {
		t.Errorf("not restored: %q", b)
	}
}

func TestRegistry(t *testing.T) {
	sandbox(t)
	if !Known().Empty() {
		t.Fatal("decoys before any were planted")
	}
	vs, _ := Generate("stripe", nil)
	if err := Update(func(r *Registry) error {
		r.Placements = append(r.Placements, Placement{ID: "a", Prints: []Print{PrintOf(vs[0])}})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !Known().Is(vs[0].Value) {
		t.Error("Known did not see the new decoy")
	}
	b, _ := os.ReadFile(Path())
	if bytes.Contains(b, []byte(vs[0].Value)) {
		t.Error("the registry holds a value")
	}
	if fi, _ := os.Stat(Path()); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
}
