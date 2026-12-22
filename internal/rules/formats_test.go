package rules

import (
	"strings"
	"testing"

	"github.com/DeeAjayi/ocluso/internal/keyformat"
)

// A rule copied from a .gitleaks.toml, with the regex in triple quotes.
func TestFormatTables(t *testing.T) {
	src := `watch = false

[[format]]
id = "acme-deploy"
description = "Acme deploy token"
regex = '''(?i)\b(acme_dep_[a-z0-9]{32})(?:['|\"|\n|\r|\s|\x60|;]|$)''' # a comment
keywords = ["acme_dep_"]
entropy = 3.5
secretGroup = 1
tags = ["key", "Acme"]

[key.GITHUB_TOKEN]
read = "allow"

[[format]]
id = "own"
name = "My key"
regex = 'my-[0-9]{20}#x'
prefix = "my-"
`
	s, err := Parse(src, "rules.toml", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Formats) != 2 || len(s.Keys) != 1 || s.Keys[0].Tables[0].Class[Read].Kind != Allow {
		t.Fatalf("%+v", s)
	}
	f := s.Formats[0]
	if f.ID != "acme-deploy" || f.Regex != `(?i)\b(acme_dep_[a-z0-9]{32})(?:['|\"|\n|\r|\s|\x60|;]|$)` || f.Entropy != 3.5 || f.SecretGroup != 1 ||
		f.Keywords[0] != "acme_dep_" || f.Line != 3 || f.Source != keyformat.Yours || f.From != "rules.toml" {
		t.Errorf("%+v", f)
	}
	if g := s.Formats[1]; g.Regex != "my-[0-9]{20}#x" || g.Name != "My key" || g.Prefix != "my-" || g.Line != 15 {
		t.Errorf("%+v", g)
	}
	if p := keyformat.Prepare(s.Formats); !p[0].Usable() || !p[1].Usable() {
		t.Errorf("%q %q", p[0].Problem, p[1].Problem)
	}
}

func TestFormatErrors(t *testing.T) {
	for src, want := range map[string]string{
		"[[rules]]\nid = \"x\"":                        "key formats are [[format]]",
		"[format]\nid = \"x\"":                         "with two brackets",
		"[[format]]\nid = \"x\"\nallowlists = 1":       "Gitleaks setting isn't used",
		"[[format]]\n[[format.allowlists]]":            "allowlists and other tables",
		"[[format]]\nregexx = 'a'":                     `unknown setting "regexx" in a [[format]]`,
		"[[format]]\nentropy = high":                   "expected a number",
		"[[format]]\nsecretGroup = 1.5":                "whole number",
		"[[format]]\nregex = '''abc":                   "same line",
		"[[format]]\nregex = \"\"\"abc\"\"\"":          "use '''",
		"[[format]]\nkeywords = [\n\"a\"]":             "same line",
		"[[format]]\nid = \"x\"\n[[format]]\nid = 'y'": "",
	} {
		_, err := Parse(src, "rules.toml", "")
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%q: %v, want %q", src, err, want)
		}
	}
}
