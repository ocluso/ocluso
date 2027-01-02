package dotenv

import (
	"strings"
	"testing"
)

func TestPutBack(t *testing.T) {
	const ref = "ocluso://K"
	for _, c := range []struct{ src, value, want string }{
		{"A=" + ref + "\n", "abc", "A=abc\n"},
		{"\ufeffexport A=" + ref + "  # mine\r\nB=1", "abc", "\ufeffexport A=abc  # mine\r\nB=1"},
		{"A=\"" + ref + "\"\n", "a b#c", "A=\"a b#c\"\n"},
		{"A=" + ref + "\n", "a b#c", "A='a b#c'\n"},       // needs quotes now
		{"A=" + ref + "\n", "it's #1", "A=\"it's #1\"\n"}, // and the other kind
		{"A=" + ref + "\n", "a$b", ""},                    // programs read a $ differently, quoted or not
		{"A='" + ref + "'\n", "it's", ""},
		{"A=" + ref + "\n", "a\nb", ""},
		{"A=" + ref + "\n", "", ""},
		{"A=" + ref + "\n", "ocluso://OTHER", ""}, // would be a reference again
		{"A=" + ref + "\n", "op://Vault/Item/field", ""},
	} {
		f := &File{Src: c.src, Entries: Parse(c.src)}
		got, err := f.PutBack(map[int]string{0: c.value})
		if got != c.want || (err != nil) != (c.want == "") {
			t.Errorf("%q with %q: %q, %v; want %q", c.src, c.value, got, err, c.want)
		}
		if err != nil && len(c.value) > 3 && strings.Contains(err.Error(), c.value) {
			t.Errorf("the error repeats the value: %v", err)
		}
	}
	// Several at once, of different lengths, next to a line that stays.
	src := "A=" + ref + "\nB=plain\nC='" + ref + "'\n"
	f := &File{Src: src, Entries: Parse(src)}
	if got, err := f.PutBack(map[int]string{0: "x", 2: "a much longer value"}); err != nil || got != "A=x\nB=plain\nC='a much longer value'\n" {
		t.Errorf("%q %v", got, err)
	}
	if _, err := f.PutBack(map[int]string{1: "x"}); err == nil {
		t.Error("a line without a reference was changed")
	}
}
