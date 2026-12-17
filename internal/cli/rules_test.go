package cli

import (
	"reflect"
	"testing"

	"github.com/DeeAjayi/ocluso/internal/rules"
)

func TestRuleWords(t *testing.T) {
	for cmd, want := range map[string][]string{
		"gh pr list":                {"gh", "pr", "list"},
		"gh api -f title=x repos/o": {"gh", "api", "-f", "title=x", "repos/o"},
		"gh pr list | head":         {"sh", "-c", "gh pr list | head"},
		"GH_HOST=x gh pr list":      {"sh", "-c", "GH_HOST=x gh pr list"},
		"gh secret set X --body $V": {"sh", "-c", "gh secret set X --body $V"},
		"gh pr list; gh secret set": {"sh", "-c", "gh pr list; gh secret set"},
		"   ":                       nil,
	} {
		if got := ruleWords(cmd); !reflect.DeepEqual(got, want) {
			t.Errorf("%q: %q, want %q", cmd, got, want)
		}
	}
	// A shell script is unknown to every pack.
	if a := rules.Classify("sh", []string{"-c", "gh pr list"}); a.Class != rules.Unknown {
		t.Errorf("sh -c: %v", a.Class)
	}
}

func TestLineDiff(t *testing.T) {
	got := lineDiff("a\nb\nc\n", "a\nc\nd\n")
	if got != "  - b\n  + d" {
		t.Errorf("%q", got)
	}
}
