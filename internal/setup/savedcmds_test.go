package setup

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDropSavedCommands(t *testing.T) {
	// Every choice of entries to drop, in both usual layouts.
	for _, layout := range []struct{ head, sep, tail string }{{"{\n  \"permissions\": {\n    \"allow\": [\n      ", ",\n      ", "\n    ],\n    \"deny\": [\"x-a\"]\n  },\n  \"z\": 1\n}\n"}, {`{"permissions":{"allow":[`, ",", `]}}`}} {
		for n := 0; n <= 5; n++ {
			for mask := 0; mask < 1<<n; mask++ {
				var all, keep []string
				for i := range n {
					s := string(rune('a' + i))
					all = append(all, `"`+s+`A"`)
					if mask>>i&1 == 0 {
						keep = append(keep, `"`+s+`A"`)
					}
				}
				src := layout.head + strings.Join(all, layout.sep) + layout.tail
				got, gone, err := DropSavedCommands(src, func(s string) bool { return mask>>(s[0]-'a')&1 == 1 })
				if err != nil || gone != n-len(keep) {
					t.Fatalf("%v %d", err, gone)
				}
				want := layout.head + strings.Join(keep, layout.sep) + layout.tail
				if len(keep) == 0 && n > 0 {
					want = strings.TrimRight(layout.head, " \n") + "]" + strings.TrimSpace(layout.tail)[1:] + map[bool]string{true: "\n"}[strings.HasSuffix(layout.tail, "\n")]
				}
				if got != want || !json.Valid([]byte(got)) {
					t.Fatalf("n=%d mask=%b\n got %q\nwant %q", n, mask, got, want)
				}
			}
		}
	}
}

func TestSavedCommandsOddFiles(t *testing.T) {
	cmds, err := SavedCommands("\xef\xbb\xbf{\"permissions\":{\"allow\":[\n\"Bash(ls)\",\n 7, null, {\"a\":1},\n\"Bash(a\\nb)\"]}}")
	if err != nil || len(cmds) != 2 || cmds[0].Line != 2 || cmds[1].Line != 4 || cmds[1].Text != "Bash(a\nb)" {
		t.Fatalf("%v %v", cmds, err)
	}
	for _, s := range []string{"", "{}", `{"permissions":[]}`, `{"permissions":{"allow":"x"}}`, `{"permissions":{"deny":["x"]}}`} {
		if c, err := SavedCommands(s); len(c) != 0 || err != nil {
			t.Errorf("%q: %v %v", s, c, err)
		}
	}
	for _, s := range []string{"{", "[1]", `{"permissions":{"allow":["x]}}`, strings.Repeat("[", 5_000_000)} {
		if _, err := SavedCommands(s); err == nil {
			t.Errorf("%.20q: no error", s)
		}
		if got, n, err := DropSavedCommands(s, func(string) bool { return true }); got != s || n != 0 || err == nil {
			t.Errorf("%.20q was changed", s)
		}
	}
}

func TestSavedCommandFiles(t *testing.T) {
	home, _ := filepath.EvalSymlinks(t.TempDir())
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	for _, f := range []string{".claude/settings.json", "app/.claude/settings.local.json", "dir/.claude/settings.json/x"} {
		os.MkdirAll(filepath.Dir(filepath.Join(home, f)), 0o755)
		os.WriteFile(filepath.Join(home, f), []byte("{}"), 0o600)
	}
	os.Symlink("settings.local.json", filepath.Join(home, "app/.claude/settings.json"))
	got := SavedCommandFiles(home, []string{home, filepath.Join(home, "app"), filepath.Join(home, "app"), filepath.Join(home, "dir"), filepath.Join(home, "gone")})
	if len(got) != 2 || got[0] != filepath.Join(home, ".claude/settings.json") || got[1] != filepath.Join(home, "app/.claude/settings.local.json") {
		t.Fatal(got)
	}
}
