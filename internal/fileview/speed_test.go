package fileview

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// A settings file can have megabytes, and be written to slow us down.
func TestBlankSpeed(t *testing.T) {
	var big strings.Builder
	big.WriteString("{\n \"projects\": {\n")
	for i := 0; big.Len() < 3<<20; i++ {
		fmt.Fprintf(&big, "  \"/Users/me/p%d\": {\n   \"allowedTools\": [],\n   \"history\": [{\"display\": \"it's a \\\"test\\\" number %d\"}],\n   \"mcpServers\": {\"a\": {\"command\": \"npx\", \"env\": {\"A\": \"b%dXyZ12\"}}},\n   \"hasTrust\": true\n  },\n", i, i, i)
	}
	big.WriteString("  \"x\": {}\n }\n}\n")
	n := 200 << 10
	for name, src := range map[string]string{
		"large": big.String(), "quotes": strings.Repeat("a=\"", n/3), "apostrophes": strings.Repeat("a='b ", n/5), "brackets": strings.Repeat("env:{", n/5), "triple": strings.Repeat("a=\"\"\"b", n/6),
		"pem": strings.Repeat("-----BEGIN A-----", n/17), "words": strings.Repeat("a", n), "pairs": strings.Repeat("a=", n/2), "yaml": strings.Repeat("env:\n", n/5), "toml": strings.Repeat("[a.env]\n", n/8), "flags": strings.Repeat("--a ", n/4),
	} {
		limit := 4 * time.Second
		if name == "large" { // 15 times the size of the others; a busy CI machine needs over 4s
			limit = 12 * time.Second
		}
		for _, k := range []Kind{Env, Shell, Config} {
			at := time.Now()
			got := Blank(k, src, nil)
			if name == "large" && k == Config && !strings.Contains(got, "hasTrust") {
				t.Errorf("a large ordinary file is hidden as a whole")
			}
			if d := time.Since(at); d > limit {
				t.Errorf("%s as %s: %s for %d KB", name, k, d.Round(time.Millisecond), len(src)>>10)
			} else if d > 300*time.Millisecond {
				t.Logf("%s as %s: %s for %d KB", name, k, d.Round(time.Millisecond), len(src)>>10)
			}
		}
	}
}
