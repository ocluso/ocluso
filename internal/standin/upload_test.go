package standin

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/ocluso/ocluso/internal/outgoing"
	"github.com/ocluso/ocluso/internal/redact"
)

// Files over 16 MB arrive whole: packed or not, with and without stored keys.
func TestLargeUploads(t *testing.T) {
	big := strings.Repeat("audio data 0123456789 ", (20<<20)/22)
	want := fmt.Sprintf("%x", sha256.Sum256([]byte(big)))
	for _, secrets := range [][]redact.Secret{nil, {{Name: "DB", Value: stored}}} {
		c := outgoing.New(secrets)
		with(t, Options{Check: func() *outgoing.Checker { return c }})
		got := ""
		s, st := start(t, "openai", func(w http.ResponseWriter, r *http.Request) {
			b, err := io.ReadAll(r.Body)
			got = fmt.Sprintf("%x", sha256.Sum256(b))
			if err != nil || r.Header.Get("Content-Encoding") != "" {
				got = fmt.Sprint(err, r.Header)
			}
			fmt.Fprint(w, "ok")
		})
		for _, zip := range []bool{false, true} {
			got = ""
			b, head := big, []string{"Authorization", "Bearer " + st, "Content-Type", "multipart/form-data; boundary=b"}
			if zip {
				b, head = zipped(big), append(head, "Content-Encoding", "gzip")
			}
			r, out := call(t, s, "POST", "/v1/files", b, head...)
			if r.StatusCode != 200 || got != want {
				t.Errorf("%d stored, packed %v: %d %.100s, upstream %.100s", len(secrets), zip, r.StatusCode, out, got)
			}
		}
	}
}
