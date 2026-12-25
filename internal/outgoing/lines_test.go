package outgoing

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"strings"
	"testing"

	"github.com/ocluso/ocluso/internal/redact"
)

// A private key is recognised, all of it, however a tool shows its lines:
// stored in ocluso or not.
func TestPrivateKeyLines(t *testing.T) {
	const abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	r := rand.New(rand.NewSource(4))
	var lines []string
	for range 5 {
		b := make([]byte, 64)
		for i := range b {
			b[i] = abc[r.Intn(len(abc))]
		}
		lines = append(lines, string(b))
	}
	pem := "-----BEGIN RSA " + "PRIVATE KEY-----\n" + strings.Join(lines, "\n") + "\n-----END RSA PRIVATE KEY-----"
	number := func(f string) string {
		var out []string
		for i, l := range strings.Split(pem, "\n") {
			out = append(out, fmt.Sprintf(f, i+1, l))
		}
		return strings.Join(out, "\n")
	}
	inner, _ := json.Marshal(map[string]string{"stdout": number("%6d\t%s")})
	for who, c := range map[string]*Checker{"stored": New([]redact.Secret{{Name: "PEM", Value: pem}}), "stored in one line": New([]redact.Secret{{Name: "PEM", Value: strings.Join(lines, "")}}), "unknown": New(nil)} {
		for name, s := range map[string]string{
			"plain": pem, "cat -n": number("%6d\t%s"), "grep -n": number("%d:%s"), "indent": strings.ReplaceAll(pem, "\n", "\n    "), "diff": number("-%[2]s"), "added": number("+%[2]s"),
			"quote": number("> %[2]s"), "arrow": number("%5d→%s"), "pipe": number(" %d | %s"), "nested": string(inner), "cut short": pem[:strings.Index(pem, "\n-----END")],
		} {
			b, _ := json.Marshal(map[string]string{"content": s})
			out, names, ok := c.JSON(b)
			left := ""
			for _, l := range lines {
				if strings.Contains(string(out), l[8:40]) {
					left += l[:4] + " "
				}
			}
			if !ok || !json.Valid(out) || len(names) == 0 || left != "" {
				t.Errorf("%s, %s: found %v, still there: %s", who, name, names, left)
			}
		}
	}
	for _, s := range []string{`my code checks for "-----BEGIN RSA ` + `PRIVATE KEY-----" in the header, why does it fail`, "-----BEGIN PUBLIC KEY-----\n" + lines[0]} {
		if _, names := New(nil).Text([]byte(s), false); len(names) > 0 {
			t.Errorf("%.40s: %v", s, names)
		}
	}
}
