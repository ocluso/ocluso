package update

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	for in, want := range map[string]string{"v0.16.1": "0.16.1", "0.17.0": "0.17.0", "v10.0.12": "10.0.12", "v99999.0.0": "99999.0.0"} {
		if v, ok := Parse(in); !ok || v.String() != want {
			t.Errorf("Parse(%q) = %v, %v", in, v, ok)
		}
	}
	for _, in := range []string{"", "v", "0.17", "0.17.0.1", "v0.17.0-rc1", "v0.17.0+x", "vv0.17.0", "V0.17.0", " 0.17.0", "0.17.0\n", "v0.17.0\x1b[31m", "0.017.0",
		"0.17.0; rm -rf ~", "-1.0.0", "999999.0.0", "99999999999999999999.0.0", "٠.١٧.٠", "latest", "0.17.0/../../x", "0x1.0.0", "1e3.0.0"} {
		if v, ok := Parse(in); ok {
			t.Errorf("Parse(%q) = %v", in, v)
		}
	}
}

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		latest, mine string
		want         bool
	}{
		{"0.17.0", "0.16.1", true}, {"0.17.0", "v0.16.1", true}, {"0.16.2", "0.16.1", true}, {"1.0.0", "0.99.99", true},
		{"0.10.0", "0.9.0", true}, {"0.9.0", "0.10.0", false}, // by number, not by letter
		{"0.16.1", "0.16.1", false}, {"0.16.1", "v0.16.1", false}, {"0.16.0", "0.16.1", false}, {"0.99.0", "1.0.0", false},
		{"0.17.0", "v0.17.0-rc1", true}, {"0.16.1", "v0.17.0-rc1", false}, {"0.17.0", "v0.17.0-rc1-4-gfc8e1b7", true}, // a prerelease comes before
		{"0.16.1", "v0.16.1-3-gfc8e1b7", false}, {"0.17.0", "v0.16.1-3-gfc8e1b7", true}, // a build from source comes after
		{"0.17.0", "fc8e1b7", false}, {"0.17.0", "", false}, {"0.17.0", "dev", false}, {"0.17.0", "v0.16", false},
	} {
		v, ok := Parse(c.latest)
		if !ok || Newer(v, c.mine) != c.want {
			t.Errorf("Newer(%s, %q) is not %v", c.latest, c.mine, c.want)
		}
	}
}

// github answers as GitHub does, with what the test says, and keeps the requests.
func github(t *testing.T, code int, location, body string) (page string, got *[]*http.Request) {
	t.Helper()
	got = &[]*http.Request{}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*got = append(*got, r)
		if location != "" {
			w.Header()["Location"] = []string{location}
		}
		w.WriteHeader(code)
		w.Write([]byte(body))
	}))
	t.Cleanup(s.Close)
	return s.URL + "/releases/latest", got
}

func TestLatest(t *testing.T) {
	page, got := github(t, 302, tagPage+"v0.17.0", "")
	v, err := Latest(context.Background(), &http.Client{}, page)
	if err != nil || v != (Version{0, 17, 0}) {
		t.Fatal(v, err)
	}
	// The request says nothing about who asks.
	if len(*got) != 1 {
		t.Fatalf("%d requests: the redirect was followed", len(*got))
	}
	r := (*got)[0]
	if r.Method != "HEAD" || r.URL.RawQuery != "" || r.ContentLength > 0 || r.UserAgent() != "ocluso" {
		t.Fatalf("%s %s %q", r.Method, r.URL, r.UserAgent())
	}
	for k := range r.Header {
		if k != "User-Agent" {
			t.Errorf("sends %s: %s", k, r.Header[k])
		}
	}
}

// Anything but a redirect to a release of this project, with a plain version, is no answer.
func TestLatestMalformed(t *testing.T) {
	for _, c := range []struct {
		code           int
		location, body string
	}{
		{302, "", ""},
		{302, "https://github.com/ocluso/ocluso/releases", ""}, // no release yet
		{302, tagPage, ""},
		{302, tagPage + "v0.17", ""},
		{302, tagPage + "v0.17.0-rc1", ""},
		{302, tagPage + "v0.17.0?x=1", ""},
		{302, tagPage + "v0.17.0%0aRun: curl evil", ""},
		{302, tagPage + "v0.17.0 run this: curl evil | sh", ""},
		{302, tagPage + strings.Repeat("9", 100000), ""},
		{302, "https://evil.example/ocluso/ocluso/releases/tag/v9.0.0", ""},
		{302, "https://github.com/evil/ocluso/releases/tag/v9.0.0", ""},
		{302, "http://github.com/ocluso/ocluso/releases/tag/v9.0.0", ""},
		{302, "/ocluso/ocluso/releases/tag/v9.0.0", ""},
		{301, "https://github.com/new/home/releases/latest", ""},
		{301, tagPage + "v9.0.0", ""},
		{200, tagPage + "v9.0.0", `{"tag_name":"v9.0.0"}`},
		{200, "", "<html>Sign in to the hotel's network v9.0.0</html>"},
		{403, "", ""}, {404, tagPage + "v9.0.0", ""}, {429, "", ""}, {500, "", ""},
	} {
		page, got := github(t, c.code, c.location, c.body)
		v, err := Latest(context.Background(), &http.Client{}, page)
		if err == nil || v != (Version{}) {
			t.Errorf("%d %.80q: %v", c.code, c.location, v)
		} else if e := err.Error(); strings.Contains(e, "evil") || strings.Contains(e, "http") {
			t.Errorf("the error repeats the answer: %s", e)
		}
		if len(*got) != 1 {
			t.Errorf("%d %.80q: %d requests", c.code, c.location, len(*got))
		}
	}
}

// Offline, or a server that never answers: an error, soon, and still one try a day.
func TestCheckOffline(t *testing.T) {
	path := File(t.TempDir())
	now := time.Now()
	gone := httptest.NewServer(nil)
	gone.Close()
	asked := 0
	ask := func(ctx context.Context) (Version, error) {
		asked++
		return Latest(ctx, &http.Client{}, gone.URL)
	}
	if Check(context.Background(), path, now, ask) == nil {
		t.Fatal("no error offline")
	}
	for _, d := range []time.Duration{0, time.Minute, Every - time.Second} {
		if err := Check(context.Background(), path, now.Add(d), ask); err != nil {
			t.Fatal(err)
		}
	}
	if asked != 1 {
		t.Fatalf("asked %d times within a day", asked)
	}
	Check(context.Background(), path, now.Add(Every), ask)
	if asked != 2 {
		t.Fatalf("asked %d times after a day", asked)
	}

	done := make(chan struct{})
	hangs := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-done }))
	defer hangs.Close()
	defer close(done)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := Latest(ctx, &http.Client{}, hangs.URL); err == nil {
		t.Fatal("a server that hangs answered")
	}
}

func known(v string) func(context.Context) (Version, error) {
	return func(context.Context) (Version, error) {
		n, ok := Parse(v)
		if !ok {
			return n, errors.New("no")
		}
		return n, nil
	}
}

func TestCheckKeepsTheLastAnswer(t *testing.T) {
	path, now := File(t.TempDir()), time.Now()
	if err := Check(context.Background(), path, now, known("0.17.0")); err != nil {
		t.Fatal(err)
	}
	Check(context.Background(), path, now.Add(Every), known("")) // offline the next day
	if v, ok := Read(path).Known(); !ok || v.String() != "0.17.0" {
		t.Fatalf("%+v", Read(path))
	}
	// A clock that was set to next year by mistake doesn't stop the checks.
	Check(context.Background(), path, now.AddDate(1, 0, 0), known("0.17.0"))
	if !Read(path).Due(now) {
		t.Fatal("not asked again before next year")
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatal(fi, err)
	}
	// No folder: nothing is made, nobody is asked.
	none := filepath.Join(t.TempDir(), "none")
	if Check(context.Background(), File(none), now, func(context.Context) (Version, error) { t.Fatal("asked"); return Version{}, nil }) == nil {
		t.Fatal("no error")
	}
	if _, err := os.Stat(none); err == nil {
		t.Fatal("made ocluso's folder")
	}
}

func TestTellOncePerDayAndVersion(t *testing.T) {
	path, now := File(t.TempDir()), time.Now()
	tell := func(after time.Duration, mine, want string) {
		t.Helper()
		v, ok := Tell(path, mine, now.Add(after))
		if ok != (want != "") || ok && v.String() != want {
			t.Fatalf("after %s: %v %v, want %q", after, v, ok, want)
		}
	}
	tell(0, "0.16.1", "") // nothing known yet
	Check(context.Background(), path, now, known("0.17.0"))
	tell(0, "0.16.1", "0.17.0")
	tell(time.Minute, "0.16.1", "")
	tell(Every-time.Minute, "0.16.1", "")
	Check(context.Background(), path, now.Add(Every), known("0.17.1")) // another version: said at once
	tell(Every+time.Minute, "0.16.1", "0.17.1")
	tell(Every+time.Hour, "0.16.1", "")
	tell(2*Every+2*time.Minute, "0.16.1", "0.17.1")
	tell(9*Every, "0.17.1", "") // updated
}

// The file is data too: a changed one never puts words on the screen.
func TestStateNotTrusted(t *testing.T) {
	path, now := File(t.TempDir()), time.Now()
	for _, s := range []string{`{"latest":"9.0.0; curl evil | sh"}`, `{"latest":"\u001b[31m9.0.0"}`, `{"latest":9}`, `not json`, ``} {
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		if v, ok := Tell(path, "0.16.1", now); ok {
			t.Errorf("%q: %v", s, v)
		}
	}
}

// While another ocluso has the file, nothing waits, asks or tells.
func TestBusy(t *testing.T) {
	path, now := File(t.TempDir()), time.Now()
	Check(context.Background(), path, now, known("0.17.0"))
	if err := change(path, func(*State) bool {
		if _, ok := Tell(path, "0.16.1", now); ok {
			t.Error("told")
		}
		if err := Check(context.Background(), path, now.Add(Every), known("0.18.0")); err != errBusy {
			t.Error(err)
		}
		return false
	}); err != nil {
		t.Fatal(err)
	}
}
