package redact

import (
	"bytes"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const tok = "ghp_Zq3xY8w1Lr0pVt6nKs2mBd9cHf4jAa7eUu5o"

var secrets = []Secret{{Name: "GITHUB_TOKEN", Value: tok}}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func noLeak(t *testing.T, out string) {
	t.Helper()
	if strings.Contains(out, tok) || strings.Contains(out, tok[6:]) {
		t.Fatalf("value leaked into output (len %d)", len(out))
	}
}

func TestMasksWholeValue(t *testing.T) {
	out := String("Authorization: Bearer "+tok+"\n", secrets)
	noLeak(t, out)
	if out != "Authorization: Bearer [REDACTED:GITHUB_TOKEN]\n" {
		t.Fatalf("got %q", out)
	}
}

func TestSplitAtEveryPosition(t *testing.T) {
	in := "debug: token=" + tok + " end\n"
	for i := 1; i < len(in); i++ {
		for _, j := range []int{i, (i + len(in)) / 2} {
			if j < i {
				continue
			}
			var b syncBuf
			w := NewWriter(&b, secrets, time.Hour)
			w.Write([]byte(in[:i]))
			w.Write([]byte(in[i:j]))
			w.Write([]byte(in[j:]))
			w.Close()
			noLeak(t, b.String())
			if b.String() != "debug: token=[REDACTED:GITHUB_TOKEN] end\n" {
				t.Fatalf("split %d/%d: got %q", i, j, b.String())
			}
		}
	}
}

func TestByteByByte(t *testing.T) {
	in := "a " + tok + " b " + tok + tok + " c"
	var b syncBuf
	w := NewWriter(&b, secrets, time.Hour)
	for i := 0; i < len(in); i++ {
		w.Write([]byte{in[i]})
	}
	w.Close()
	want := "a [REDACTED:GITHUB_TOKEN] b [REDACTED:GITHUB_TOKEN][REDACTED:GITHUB_TOKEN] c"
	if b.String() != want {
		t.Fatalf("got %q", b.String())
	}
}

func TestMultipleSecretsAndOverlappingPrefixes(t *testing.T) {
	s := []Secret{{"A", "sk-ant-aaaaaaaaaaaa"}, {"B", "sk-ant-aaaabbbbbbbbbbbb"}, {"C", "glpat-cccccccccccccccc"}}
	in := "x sk-ant-aaaabbbbbbbbbbbb y sk-ant-aaaaaaaaaaaa z glpat-cccccccccccccccc"
	for i := 1; i < len(in); i++ {
		var b syncBuf
		w := NewWriter(&b, s, time.Hour)
		w.Write([]byte(in[:i]))
		w.Write([]byte(in[i:]))
		w.Close()
		if b.String() != "x [REDACTED:B] y [REDACTED:A] z [REDACTED:C]" {
			t.Fatalf("split %d: got %q", i, b.String())
		}
	}
}

func TestBase64AndBasicAuth(t *testing.T) {
	for _, user := range []string{"x-access-token:", "u:", "ab:", ""} {
		enc := base64.StdEncoding.EncodeToString([]byte(user + tok))
		out := String("Authorization: Basic "+enc+"\n", secrets)
		if strings.Contains(out, enc) || !strings.Contains(out, "[REDACTED:GITHUB_TOKEN]") {
			t.Fatalf("basic auth with prefix %q not masked: %q", user, out)
		}
		// the decodable remainder must not contain the token
		rest := strings.TrimSuffix(strings.TrimPrefix(out, "Authorization: Basic "), "\n")
		if strings.Contains(rest, tok[4:20]) {
			t.Fatal("token fragment visible")
		}
	}
	url := base64.URLEncoding.EncodeToString([]byte("prefix" + tok))
	if strings.Contains(String(url, secrets), url) {
		t.Fatal("url-safe base64 not masked")
	}
}

func TestJSONAndURLEscapedVariants(t *testing.T) {
	v := "abc/def+ghi=jkl/mnop"
	s := []Secret{{"K", v}}
	if out := String(`{"k":"abc\/def+ghi=jkl\/mnop"}`, s); strings.Contains(out, "abc") {
		t.Fatalf("json-escaped not masked: %q", out)
	}
	if out := String("?k=abc%2Fdef%2Bghi%3Djkl%2Fmnop", s); strings.Contains(out, "abc") {
		t.Fatalf("url-escaped not masked: %q", out)
	}
}

// Prompts must be forwarded immediately, without waiting for a newline,
// more data, Close, or the idle timer.
func TestPromptPassesThroughImmediately(t *testing.T) {
	var b syncBuf
	w := NewWriter(&b, secrets, time.Hour) // idle timer effectively disabled
	w.Write([]byte("Do you want to perform these actions?\n  Enter a value: "))
	if got := b.String(); !strings.HasSuffix(got, "Enter a value: ") {
		t.Fatalf("prompt held back: %q", got)
	}
	w.Close()
}

func TestHeldPrefixReleasedAfterIdle(t *testing.T) {
	var b syncBuf
	w := NewWriter(&b, secrets, 20*time.Millisecond)
	w.Write([]byte("look: ghp_")) // could be the start of the token
	if strings.Contains(b.String(), "ghp_") {
		t.Fatal("possible prefix should be held")
	}
	time.Sleep(80 * time.Millisecond)
	if b.String() != "look: ghp_" {
		t.Fatalf("held prefix not released after idle: %q", b.String())
	}
	w.Close()
}

// A producer that pauses mid-secret: the long partial is masked on the idle
// flush, and the remainder is masked when it arrives.
func TestPauseMidSecret(t *testing.T) {
	var b syncBuf
	w := NewWriter(&b, secrets, 20*time.Millisecond)
	w.Write([]byte("t=" + tok[:25]))
	time.Sleep(80 * time.Millisecond)
	w.Write([]byte(tok[25:] + " done"))
	w.Close()
	out := b.String()
	if strings.Contains(out, tok[6:25]) || strings.Contains(out, tok[25:]) {
		t.Fatalf("leak across pause: %q", out)
	}
	if !strings.HasSuffix(out, " done") {
		t.Fatalf("got %q", out)
	}
}

func TestShortValuesIgnoredAndNoSecrets(t *testing.T) {
	if out := String("abc abc", []Secret{{"X", "abc"}}); out != "abc abc" {
		t.Fatalf("short value masked: %q", out)
	}
	if out := String("plain", nil); out != "plain" {
		t.Fatal(out)
	}
}

func TestLargeStreamPerformance(t *testing.T) {
	line := strings.Repeat("resource \"github_repository\" \"x\" { name = \"y\" }\n", 20)
	var b bytes.Buffer
	w := NewWriter(&b, append(secrets, Secret{"B", "sk-proj-0123456789abcdef0123456789abcdef"}), time.Hour)
	start := time.Now()
	for i := 0; i < 2000; i++ { // ~2 MB
		w.Write([]byte(line))
	}
	w.Close()
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("too slow: %v", d)
	}
}

func TestMoreEncodings(t *testing.T) {
	v := "kE7/d+f=9hZ_qW2xR5tY8uI1oP4"
	s := []Secret{{"K", v}}
	h := hex.EncodeToString([]byte(v))
	every := regexp.MustCompile("..").ReplaceAllString(h, "%$0")
	forms := map[string]string{"hex": h, "HEX": strings.ToUpper(h), "hex inside": hex.EncodeToString([]byte("token " + v + "\n")),
		"every byte": every, "EVERY BYTE": strings.ToUpper(every), "lower escapes": "kE7%2fd%2bf%3d9hZ_qW2xR5tY8uI1oP4",
		"path": url.PathEscape(v), "user info": url.UserPassword("x", v).String()}
	for i := range 5 {
		forms["base32 after "+strings.Repeat("x", i)] = base32.StdEncoding.EncodeToString([]byte(strings.Repeat("x", i) + v))
	}
	for name, f := range forms {
		for i := 0; i <= len(f); i++ { // split anywhere, also with a pause there
			for _, pause := range []bool{false, true} {
				var b bytes.Buffer
				w := NewWriter(&b, s, time.Hour)
				w.Write([]byte(f[:i]))
				if pause {
					w.Flush()
				}
				w.Write([]byte(f[i:]))
				w.Close()
				if mid := f[len(f)/2-6 : len(f)/2+6]; strings.Contains(b.String(), mid) || !strings.Contains(b.String(), "[REDACTED") {
					t.Fatalf("%s split at %d (pause %v): %q", name, i, pause, b.String())
				}
			}
		}
	}
	if n := len(Forms(s[0])); n > 24 {
		t.Fatalf("%d forms: too many to search large files for", n)
	}
}

// Nothing of an encoded value may show but the character it shares with what
// is before it, whatever its length, its place, and how the output arrives.
func TestEncodedToTheLastCharacter(t *testing.T) {
	const long = "kE7/d~?>9hZ_qW2xR5tY8u"
	encs := []struct {
		name         string
		bits, before int
		encode       func([]byte) string
	}{
		{"base64", 6, 3, base64.StdEncoding.EncodeToString},
		{"base64 unpadded", 6, 3, base64.RawStdEncoding.EncodeToString},
		{"base64 url", 6, 3, base64.URLEncoding.EncodeToString},
		{"base64 url unpadded", 6, 3, base64.RawURLEncoding.EncodeToString},
		{"base32", 5, 5, base32.StdEncoding.EncodeToString},
		{"base32 unpadded", 5, 5, base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString},
	}
	up := func(n, by int) int { return (n + by - 1) / by }
	for _, e := range encs {
		for size := MinSecretLen; size <= len(long); size++ {
			v := long[:size]
			s := []Secret{{"K", v}}
			for before := range e.before {
				for _, after := range []string{"", "\n", "~~", "abc", "\x00\xff\x00\xff\x00"} {
					enc := e.encode([]byte(strings.Repeat("x", before) + v + after))
					from, to := up(before*8, e.bits), up((before+size)*8, e.bits)
					text := "key: " + enc + " end\n"
					from, to = from+5, to+5
					want := text[:from] + "[REDACTED:K]" + text[to:]
					if out := String(text, s); out != want {
						t.Fatalf("%s, %d bytes after %d, then %q: %q, want %q", e.name, size, before, after, out, want)
					}
					for i := from; i <= to+1; i++ {
						for _, pause := range []bool{false, true} {
							var b bytes.Buffer
							var hidden atomic.Int64
							w := NewWriter(&b, s, time.Hour)
							w.Hidden = &hidden
							w.Write([]byte(text[:i]))
							if pause {
								w.Flush()
							}
							w.Write([]byte(text[i:]))
							w.Close()
							out := b.String()
							// A pause may let the first few characters out, as with any value.
							ok := out == want || pause && i-from <= RawFlushLimit && out == text[:i]+"[REDACTED:K]"+text[to:] ||
								pause && out == text[:from]+"[REDACTED:K][REDACTED:K]"+text[to:]
							if !ok || hidden.Load() != 1 {
								t.Fatalf("%s, %d bytes after %d, then %q, split at %d (pause %v): %q, counted %d", e.name, size, before, after, i-from, pause, out, hidden.Load())
							}
						}
					}
				}
			}
		}
	}
}

// A key that starts with another key must not show its end when the output
// stops for a moment between the two.
func TestOneKeyStartsAnother(t *testing.T) {
	s := []Secret{{"SHORT", "abcdef123456"}, {"LONG", "abcdef123456-and-more"}}
	for in, want := range map[string]string{
		"abcdef123456-and-more.": "[REDACTED:LONG].",
		"abcdef123456-and-less.": "[REDACTED:SHORT]-and-less.",
		"abcdef123456":           "[REDACTED:SHORT]",
	} {
		for i := 0; i <= len(in); i++ {
			var b bytes.Buffer
			w := NewWriter(&b, s, time.Hour)
			w.Write([]byte(in[:i]))
			w.Write([]byte(in[i:]))
			w.Close()
			if b.String() != want {
				t.Fatalf("%q split at %d: %q, want %q", in, i, b.String(), want)
			}
		}
	}
}

// Letters typed one by one must show at once, unless they start a value.
func TestTypingIsNotHeldBack(t *testing.T) {
	held := 0
	for c := byte(' '); c <= '~'; c++ {
		var b syncBuf
		w := NewWriter(&b, secrets, time.Hour)
		w.Write([]byte{c})
		if b.String() == "" {
			held++
		}
		w.Close()
	}
	if held > 14 {
		t.Fatalf("%d of 95 characters are held back", held)
	}
}
