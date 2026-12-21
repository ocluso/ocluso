package fileview

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/DeeAjayi/ocluso/internal/testing/speed"
)

// A settings file can have megabytes, and be written to slow us down.
func TestBlankSpeed(t *testing.T) {
	large := func(n int) string {
		var big strings.Builder
		big.WriteString("{\n \"projects\": {\n")
		for i := 0; big.Len() < n; i++ {
			fmt.Fprintf(&big, "  \"/Users/me/p%d\": {\n   \"allowedTools\": [],\n   \"history\": [{\"display\": \"it's a \\\"test\\\" number %d\"}],\n   \"mcpServers\": {\"a\": {\"command\": \"npx\", \"env\": {\"A\": \"b%dXyZ12\"}}},\n   \"hasTrust\": true\n  },\n", i, i, i)
		}
		big.WriteString("  \"x\": {}\n }\n}\n")
		return big.String()
	}
	texts := map[string]func(n int) string{"large": large}
	for name, s := range map[string]string{
		"quotes": "a=\"", "apostrophes": "a='b ", "brackets": "env:{", "triple": "a=\"\"\"b", "pem": "-----BEGIN A-----", "words": "a", "pairs": "a=", "yaml": "env:\n", "toml": "[a.env]\n", "flags": "--a ",
	} {
		texts[name] = func(n int) string { return strings.Repeat(s, n/len(s)) }
	}
	for name, text := range texts {
		n := 200 << 10
		if name == "large" {
			n = 3 << 20
		}
		for _, k := range []Kind{Env, Shell, Config} {
			speed.Check(t, fmt.Sprintf("%s as %s", name, k), 5*time.Second, n, func(n int) {
				if got := Blank(k, text(n), nil); name == "large" && k == Config && !strings.Contains(got, "hasTrust") {
					t.Errorf("a large ordinary file is hidden as a whole")
				}
			})
		}
	}
}
