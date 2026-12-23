package commitcheck

import (
	"fmt"
	"math/rand"
	"regexp/syntax"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/DeeAjayi/ocluso/internal/redact"
)

// sample makes a random string that re matches.
func sample(re *syntax.Regexp, r *rand.Rand) string {
	var b strings.Builder
	switch re.Op {
	case syntax.OpLiteral:
		b.WriteString(string(re.Rune))
	case syntax.OpCharClass:
		n := 0
		for i := 0; i < len(re.Rune); i += 2 {
			n += int(re.Rune[i+1]-re.Rune[i]) + 1
		}
		k := r.Intn(n)
		for i := 0; i < len(re.Rune); i += 2 {
			size := int(re.Rune[i+1]-re.Rune[i]) + 1
			if k < size {
				b.WriteRune(re.Rune[i] + rune(k))
				break
			}
			k -= size
		}
	case syntax.OpRepeat:
		for range re.Min {
			b.WriteString(sample(re.Sub[0], r))
		}
	case syntax.OpConcat, syntax.OpCapture:
		for _, s := range re.Sub {
			b.WriteString(sample(s, r))
		}
	case syntax.OpAlternate:
		b.WriteString(sample(re.Sub[r.Intn(len(re.Sub))], r))
	}
	return b.String()
}

// Every provider format is found in the places keys are usually pasted.
func TestShapes(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	f := NewFinder(nil)
	for _, s := range shapes() {
		if s.check != nil {
			continue // random text is not what they encode: TestEncodedKeys
		}
		re, err := syntax.Parse(s.re.String(), syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		missed := 0
		const tries = 300
		for range tries {
			v := sample(re, r)
			for _, line := range []string{"KEY=%", `{"gemini": "%"}`, "https://%@host/ genai", `gemini: '%',`, `"a\n%"gemini`} {
				found := f.find([]byte(strings.Replace(line, "%", v, 1)))
				if s.near != nil && line == "KEY=%" {
					if len(found) > 0 {
						t.Errorf("%s: reported without its context", s.kind)
					}
					continue
				}
				if len(found) != 1 || found[0].kind != s.kind {
					missed++
					break
				}
			}
		}
		if missed > tries/50 {
			t.Errorf("%s (%s): %d of %d missed", s.kind, s.prefix, missed, tries)
		}
	}
}

func TestNotKeys(t *testing.T) {
	f := NewFinder([]redact.Secret{{Name: "MINE", Value: "q8Zt3LmN7vXc2RbW5yKd"}})
	hex := "0f3a9c" + strings.Repeat("7be1", 20)
	for _, l := range []string{
		"GITHUB_TOKEN=gh" + "p_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
		"GITHUB_TOKEN=ghp_" + "1234567890abcdefghijklmnopqrstuvwxyz",
		"GITHUB_TOKEN=gh" + "p_YourGitHubPersonalAccessTokenGoesHere",
		"GITLAB_TOKEN=gl" + "pat-your-gitlab-token-goes-here",
		"token: gl" + "pat-my-super-secret-gitlab-token-1",
		"aws_access_key_id = AKIA" + "IOSFODNN7EXAMPLE",
		"aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCY" + "EXAMPLEKEY",
		"AWS_SECRET_ACCESS_KEY=${{ secrets.AWS_SECRET_ACCESS_KEY_FOR_DEPLOYING }}",
		"AWS_SECRET_ACCESS_KEY: " + strings.Repeat("aB3/", 25), // longer than a key
		"OPENAI_API_KEY=sk-...", "OPENAI_API_KEY=ocluso://OPENAI_API_KEY", "{{ocluso:OPENAI_API_KEY}}",
		"class='mask-proj-LongClassNameForTheProjectPageHeaderAndFooterBox'",
		`firebase.initializeApp({apiKey: "AIza` + `SyD3kQ9xV7mN2bR5tW8yZ1cF4gH6jK0pLs"})`,
		"sk_test_" + "4eC39HqLyjWDarjtT1zdp7dc",
		`if strings.Contains(s, "-----BEGIN PRIVATE KEY-----") {`,
		`"-----BEGIN RSA PRIVATE KEY-----\n" + body`,
		"integrity sha512-" + hex, "commit " + hex[:40], "ghp_" + hex + "_x", "npm_config_registry_and_other_settings_that_are_long",
		"https://hooks.slack.com/" + "services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX",
		"q8Zt3LmN7vXc2RbW5yK", "",
	} {
		if found := f.find([]byte(l)); len(found) > 0 {
			t.Errorf("%q reported as %+v", l, found)
		}
	}
}

func TestPrivateKeyBlock(t *testing.T) {
	r := rand.New(rand.NewSource(2))
	line := func() string {
		b := make([]byte, 64)
		for i := range b {
			b[i] = alnum[r.Intn(len(alnum))]
		}
		return string(b)
	}
	diff := func(file, header string) string {
		return "diff --git a/x b/x\n--- /dev/null\n+++ b/" + file + "\n@@ -0,0 +1,3 @@\n+" + header + "\n+" + line() + "\n+" + line() + "\n"
	}
	head := "-----BEGIN OPENSSH " + "PRIVATE KEY-----"
	for _, c := range []struct {
		diff string
		want int
	}{
		{diff("id_ed25519", head), 1}, {diff("deploy/contest.pem", head), 1},
		{diff("internal/testdata/id_ed25519", head), 0}, {diff("server_test.go", head), 0},
		{diff("id.pub", "-----BEGIN PUBLIC KEY-----"), 0}, {diff("enc.pem", "-----BEGIN ENCRYPTED "+"PRIVATE KEY-----"), 0},
	} {
		s, err := NewFinder(nil).ReadDiff(strings.NewReader(c.diff), nil)
		if err != nil || len(s.Hits) != c.want {
			t.Errorf("%s: %v %+v", c.diff[:60], err, s.Hits)
		}
	}
}

// A diff that is cut short or makes no sense is an error, never "no keys".
func TestBrokenDiff(t *testing.T) {
	for _, d := range []string{
		"diff --git a/x b/x\n+++ b/x\n@@ -0,0 +1,3 @@\n+one\n",
		"diff --git a/x b/x\n+++ b/x\n@@ nonsense\n",
		"diff --git a/x b/x\n+++ b/x\n@@ -1 +1 @@\nwhat\n",
		"diff --git a/x b/x\n+++ \"b/x\\\n",
		"@@ -0,0 +1 @@\n+x\n",
	} {
		if _, err := NewFinder(nil).ReadDiff(strings.NewReader(d), nil); err == nil {
			t.Errorf("%q: no error", d)
		}
	}
}

func FuzzReadDiff(f *testing.F) {
	f.Add("diff --git a/x b/x\n+++ \"b/\\303\\251\\t\"\n@@ -1,2 +3 @@\n-a\n-b\n+c\n\\ No newline at end of file\n")
	finder := NewFinder([]redact.Secret{{Name: "MINE", Value: "q8Zt3LmN7vXc2RbW5yKd"}})
	f.Fuzz(func(t *testing.T, s string) {
		finder.ReadDiff(strings.NewReader(s), func(string) string { return "" })
		finder.Mask(s)
	})
}

func TestMask(t *testing.T) {
	f := NewFinder([]redact.Secret{{Name: "MINE", Value: "q8Zt3LmN7vXc2RbW5yKd"}})
	if got := f.Mask("a/q8Zt3LmN7vXc2RbW5yKd.txt"); got != "a/[REDACTED].txt" {
		t.Error(got)
	}
}

// A private key inside a setting or source code.
func TestPrivateKeyInText(t *testing.T) {
	r := rand.New(rand.NewSource(3))
	one := make([]byte, 64)
	for i := range one {
		one[i] = alnum[r.Intn(len(alnum))]
	}
	k := string(one)
	for _, kind := range []string{"", "EC ", "RSA ", "OPENSSH "} {
		h, e := "-----BEGIN "+kind+"PRIVATE"+" KEY-----", "-----END "+kind+"PRIVATE KEY-----"
		for _, text := range []string{
			"PRIVATE_KEY=\"" + h + "\n" + k + "\n" + e + "\"",
			"key = \"\"\"" + h + "\n" + k + "\n" + e + "\"\"\"",
			"const key = `" + h + "\n" + k + "\n" + e + "`;",
			"key: |\n  " + h + "\n  " + k + "\n  " + e,
			"key := \"" + h + "\\n\" +\n\t\"" + k + "\\n\" +",
			"# " + h + "\n# " + k,
			`K="` + h + `\n` + k + `\n` + e + `"`,
			`{"k":"` + h + `\\n` + k + `"}`,
			"K=" + h + " " + k + " " + e,
		} {
			lines := strings.Split(text, "\n")
			diff := fmt.Sprintf("diff --git a/x b/x\n+++ b/x\n@@ -0,0 +1,%d @@\n+%s\n", len(lines), strings.Join(lines, "\n+"))
			s, err := NewFinder(nil).ReadDiff(strings.NewReader(diff), nil)
			if err != nil || len(s.Hits) != 1 || s.Hits[0].Kind != "private key" {
				t.Errorf("%s: %v %+v", strings.ReplaceAll(text, k, "KEY"), err, s.Hits)
			}
		}
	}
}

// UTF-16, with and without the mark at the start, in both byte orders.
func TestWideText(t *testing.T) {
	key := "gh" + "p_q8Zt3LmN7vXc2RbW5yKdA4sF6gH9jP1uE0oT"
	for _, big := range []bool{false, true} {
		for _, text := range []string{"\ufeffA=1\r\n# 漢字\r\nK=" + key + "\r\n", "A=1\r\nK=" + key + "\r\n"} {
			var b strings.Builder
			for _, u := range utf16.Encode([]rune(text)) {
				if big {
					u = u<<8 | u>>8
				}
				b.WriteByte(byte(u))
				b.WriteByte(byte(u >> 8))
			}
			n := strings.Count(b.String(), "\n")
			raw := strings.ReplaceAll(strings.TrimSuffix(b.String(), "\n"), "\n", "\n+")
			if !strings.HasSuffix(b.String(), "\n") {
				n++
			}
			s, err := NewFinder(nil).ReadDiff(strings.NewReader(fmt.Sprintf("diff --git a/x b/x\n+++ b/x\n@@ -0,0 +1,%d @@\n+%s\n", n, raw)), nil)
			if err != nil || len(s.Hits) != 1 || s.Hits[0].Line != strings.Count(text, "\n") {
				t.Errorf("big=%v %q: %v %+v", big, text[:4], err, s.Hits)
			}
		}
	}
}

// What gpg --export-secret-keys --armor writes, but not a public key or a
// signature, which look the same.
func TestPGPKeyBlock(t *testing.T) {
	r := rand.New(rand.NewSource(4))
	line := func() string {
		b := make([]byte, 64)
		for i := range b {
			b[i] = alnum[r.Intn(len(alnum))]
		}
		return string(b)
	}
	block := func(kind string, between ...string) []string {
		return append(append([]string{"-----BEGIN PGP " + kind + "-----"}, between...), line(), line(), "=Ab3x", "-----END PGP "+kind+"-----")
	}
	diff := func(file string, lines []string) string {
		return fmt.Sprintf("diff --git a/x b/x\n--- /dev/null\n+++ b/%s\n@@ -0,0 +1,%d @@\n+%s\n", file, len(lines), strings.Join(lines, "\n+"))
	}
	k := line()
	for _, c := range []struct {
		name, diff string
		want       int
	}{
		{"armored", diff("secret.asc", block("PRIVATE KEY BLOCK", "")), 1},
		{"with a comment", diff("keys/me.asc", block("PRIVATE KEY BLOCK", "Comment: laptop", "")), 1},
		{"in a YAML setting", diff("ci.yml", []string{"gpg_key: |", "  -----BEGIN PGP PRIVATE KEY BLOCK-----", "  ", "  " + line(), "  " + line()}), 1},
		{"on one line", diff(".env", []string{`GPG_KEY="-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n` + k + `\n` + k + `\n-----END PGP PRIVATE KEY BLOCK-----"`}), 1},
		{"public", diff("key.asc", block("PUBLIC KEY BLOCK", "")), 0},
		{"signature", diff("x.asc", block("SIGNATURE", "")), 0},
		{"message", diff("x.asc", block("MESSAGE", "")), 0},
		{"among tests", diff("internal/testdata/secret.asc", block("PRIVATE KEY BLOCK", "")), 0},
		{"in code", diff("gpg.go", []string{`if strings.Contains(s, "-----BEGIN PGP PRIVATE KEY BLOCK-----") {`, "\treturn true", "}"}), 0},
		{"code after it", diff("gpg.go", []string{`const h = "-----BEGIN PGP PRIVATE KEY BLOCK-----"`, "", "func f() {}"}), 0},
		{"a placeholder", diff("README.md", []string{"-----BEGIN PGP PRIVATE KEY BLOCK-----", "", strings.Repeat("x", 64), "-----END PGP PRIVATE KEY BLOCK-----"}), 0},
	} {
		s, err := NewFinder(nil).ReadDiff(strings.NewReader(c.diff), nil)
		if err != nil || len(s.Hits) != c.want || c.want == 1 && s.Hits[0].Kind != pgpKey {
			t.Errorf("%s: %v %+v", c.name, err, s.Hits)
		}
	}
}
