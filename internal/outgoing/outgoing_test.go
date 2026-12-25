package outgoing

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/ocluso/ocluso/internal/redact"
)

const simple = "corp-7Kq2mZ9xW4vB8nR3tY6u"

var odd = `p"w\d/<&é7Kq2mZ9xW4vB` // needs escaping in JSON

func checker() *Checker {
	return New([]redact.Secret{{Name: "SIMPLE", Value: simple}, {Name: "ODD", Value: odd}})
}

func TestJSONStaysValid(t *testing.T) {
	gh := "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"
	file := base64.StdEncoding.EncodeToString([]byte("some file with " + simple + " in it, and more text after it"))
	inner, _ := json.Marshal(map[string]string{"env": odd, "two": simple})
	doc := map[string]any{"a": "key " + simple + ".", "b": []any{odd, 1.5, nil, true, "fine \" \\ é \u2028"}, "file": file, "tool": string(inner), "gh": "export T=" + gh, "name-" + simple: 1}
	for _, html := range []bool{true, false} {
		var sb strings.Builder
		e := json.NewEncoder(&sb)
		e.SetEscapeHTML(html)
		e.SetIndent(" ", "\t")
		e.Encode(doc)
		out, names, ok := checker().JSON([]byte(sb.String()))
		var got map[string]any
		if !ok || json.Unmarshal(out, &got) != nil {
			t.Fatalf("not JSON: %s", out)
		}
		if len(names) != 7 {
			t.Errorf("found %v", names)
		}
		if got["a"] != "key [REDACTED:SIMPLE]." || got["b"].([]any)[0] != "[REDACTED:ODD]" || got["b"].([]any)[4] != doc["b"].([]any)[4] || got["gh"] != "export T=[REDACTED:GitHub token]" {
			t.Errorf("%s", out)
		}
		var in map[string]string
		if json.Unmarshal([]byte(got["tool"].(string)), &in) != nil || !reflect.DeepEqual(in, map[string]string{"env": "[REDACTED:ODD]", "two": "[REDACTED:SIMPLE]"}) {
			t.Errorf("JSON inside a string: %v", got["tool"])
		}
		raw, err := base64.StdEncoding.DecodeString(got["file"].(string))
		if err != nil || strings.Contains(string(raw), simple[4:]) || !strings.HasPrefix(string(raw), "some file with") || !strings.HasSuffix(string(raw), "after it") {
			t.Errorf("encoded file: %v %q", err, raw)
		}
	}
}

func TestCleanJSONIsUntouched(t *testing.T) {
	for _, s := range []string{`{}`, ` [ 1e5 , "a\u0041\ud83d" ]`, `"x"`, `{"a":"\\","b":"\""}`, `0`} {
		if out, names, ok := checker().JSON([]byte(s)); !ok || string(out) != s || names != nil {
			t.Errorf("%s -> %s", s, out)
		}
	}
	for _, s := range []string{``, `{`, `{"a":"` + simple, `{"a":1}{"b":2}`, "\xff"} {
		if _, _, ok := checker().JSON([]byte(s)); ok {
			t.Errorf("%q passed as JSON", s)
		}
	}
}

func TestTextKeepsItsLength(t *testing.T) {
	in := []byte("\x00\x01" + simple + "\xff" + base64.StdEncoding.EncodeToString([]byte("xy"+simple)))
	out, names := checker().Text(in, true)
	if len(out) != len(in) || len(names) != 2 || strings.Contains(string(out), simple) {
		t.Errorf("%q %v", out, names)
	}
}

// Encoded pictures must not be taken for keys.
func TestFormatsInsideWords(t *testing.T) {
	in := `{"data":"iVBORw0KGgoAAAAAKIAJ5QWERTZUIOPASDFGxyz` + strings.Repeat("q8Zr", 40) + `/AKIA` + "J5QW7RTZUIOPASDF" + `+` + strings.Repeat("xY7k", 40) + `"}`
	if out, names, _ := checker().JSON([]byte(in)); string(out) != in {
		t.Error(names)
	}
}

func FuzzJSON(f *testing.F) {
	f.Add(`{"a":"` + simple + `"}`)
	f.Add(`["\ud83d\"` + simple + `\\"]`)
	c := checker()
	f.Fuzz(func(t *testing.T, s string) {
		out, _, ok := c.JSON([]byte(s))
		var v any
		d := json.NewDecoder(strings.NewReader(string(out)))
		d.UseNumber() // 1E700 is valid JSON
		if ok && (!json.Valid(out) || d.Decode(&v) != nil || strings.Contains(fmt.Sprint(v), simple)) {
			t.Fatalf("%q -> %q", s, out)
		}
	})
}
