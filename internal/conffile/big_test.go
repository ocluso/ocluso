package conffile

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/DeeAjayi/ocluso/internal/testing/speed"
)

// The largest file that is read (1 MB) must not keep a command waiting.
func TestLargeFilesAreQuick(t *testing.T) {
	type text = func(n int) string
	fill := func(s string) text { return func(n int) string { return strings.Repeat(s, n/len(s)) } }
	in := func(before, s, after string) text {
		return func(n int) string { return before + fill(s)(n) + after }
	}
	for _, c := range []struct {
		format string
		text   text
	}{
		{JSON, in(`{"a": [`, `"x",`, `]}`)}, {JSON, fill("[")},
		{YAML, fill("a: b\n")}, {YAML, fill("- ")}, {YAML, fill("a: 'b\n")}, {YAML, in("a: ", "[", "")}, {YAML, fill("a: {}\n")}, {YAML, fill("- \"\n")},
		{YAML, fill("a:\n ")}, {YAML, fill("x ")}, {YAML, fill("a: |\n b\n")},
		{TOML, fill("a = 'b'\n")}, {TOML, in("a = ", "[", "")}, {TOML, fill("a.")},
		{XML, in("<a>", "<b c='d'/>", "</a>")}, {XML, fill("<b>")}, {XML, in("<a ", "b='c' ", "/>")}, {XML, fill("<b>x</b>")},
		{HCL, fill("a = \"b\"\n")}, {HCL, in("a = ", "[", "")}, {HCL, in("a = \"", "${\"", "")}, {HCL, fill("a ")}, {HCL, fill("\"a\" ")}, {HCL, fill("+")},
		{Text, fill("a = b\n")}, {Text, fill("ocluso://a ")}, {NPM, fill("a=b\n")}, {NPM, fill("ocluso://a\n")},
	} {
		speed.Check(t, fmt.Sprintf("%s %.20q", c.format, c.text(100)), 5*time.Second, 1<<20, func(n int) {
			if f, err := Parse(c.format, c.text(n)); err == nil {
				f.Refs()
			}
		})
	}
}
