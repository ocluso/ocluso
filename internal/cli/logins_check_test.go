package cli

import (
	"crypto/rand"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeAWSValue is made at run time: GitHub refuses a realistic pair in the source.
func fakeAWSValue(prefix string, n int) string {
	const from = "BCDFGHJKLMNPQRSTVWYZ234567"
	b := []byte(prefix)
	for len(b) < n {
		x, _ := rand.Int(rand.Reader, big.NewInt(int64(len(from))))
		b = append(b, from[x.Int64()])
	}
	return string(b)
}

func TestWithoutSections(t *testing.T) {
	for in, want := range map[string]string{
		"[a]\nk = 1\n\n[dead]\nk = 2\n\n[b]\nk = 3\n":      "[a]\nk = 1\n\n[b]\nk = 3\n",
		"[a]\nk = 1\n[dead]\nk = 2\n":                      "[a]\nk = 1\n",
		"# mine\n[dead]\nk = 2\n# about b\n[b]\nk = 3":     "# mine\n# about b\n[b]\nk = 3",
		"[dead]\nk = 2\n":                                  "",
		"[a]\nk = 1\n[dead]\nk = 2\n[dead2]\nk = 3\n[b]\n": "[a]\nk = 1\n[b]\n",
	} {
		got := strings.Join(withoutSections(strings.Split(in, "\n"), func(p string) bool { return strings.HasPrefix(p, "dead") }), "\n")
		if got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestCheckAWS(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("AWS_CONFIG_FILE", "")
	t.Setenv("AWS_REGION", "")
	t.Setenv("AWS_DEFAULT_REGION", "")
	os.MkdirAll(filepath.Join(home, ".aws"), 0o700)
	os.WriteFile(filepath.Join(home, ".aws", "config"), []byte("[profile china]\nregion = cn-north-1\n"), 0o600)
	good, gone, wrong, expired := fakeAWSValue("AKIA", 20), fakeAWSValue("AKIA", 20), fakeAWSValue("AKIA", 20), fakeAWSValue("ASIA", 20)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		auth := r.Header.Get("Authorization")
		if !strings.Contains(string(b), "Action=GetCallerIdentity") {
			w.WriteHeader(400)
			return
		}
		code := map[string]string{gone: "InvalidClientTokenId", wrong: "SignatureDoesNotMatch", expired: "ExpiredToken"}
		for id, c := range code {
			if strings.Contains(auth, "Credential="+id+"/") {
				w.WriteHeader(403)
				io.WriteString(w, `{"Error":{"Code":"`+c+`"}}`)
				return
			}
		}
		io.WriteString(w, `{"GetCallerIdentityResponse":{"GetCallerIdentityResult":{"Arn":"arn:aws:iam::000000000000:user/me"}}}`)
	}))
	defer srv.Close()
	old := awsAPI
	awsAPI = func() string { return srv.URL }
	defer func() { awsAPI = old }()

	secret := func() string { return fakeAWSValue("", 40) }
	text := "[good]\naws_access_key_id = " + good + "\naws_secret_access_key = " + secret() +
		"\n[gone]\naws_access_key_id = " + gone + "\naws_secret_access_key = " + secret() +
		"\n[wrong]\naws_access_key_id = " + wrong + "\naws_secret_access_key = " + secret() +
		"\n[expired]\naws_access_key_id = " + expired + "\naws_secret_access_key = " + secret() + "\naws_session_token = " + secret() +
		"\n[half]\naws_access_key_id = " + fakeAWSValue("AKIA", 20) +
		"\n[china]\naws_access_key_id = " + gone + "\naws_secret_access_key = " + secret() +
		"\n[process]\ncredential_process = x\n"
	all := awsCheckable(text)
	a := &App{HTTP: http.DefaultClient, Now: time.Now}
	a.checkAWS(all)
	got := map[string]string{}
	for _, c := range all {
		got[c.Profile] = c.State
	}
	want := map[string]string{"good": "works", "gone": "dead", "wrong": "refused", "expired": "dead", "half": "left", "china": "unchecked"}
	if len(got) != len(want) {
		t.Errorf("%v, want %v", got, want)
	}
	for p, w := range want {
		if got[p] != w {
			t.Errorf("%s: %s, want %s", p, got[p], w)
		}
	}

	// Not reached is never dead.
	a.HTTP = &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) { return nil, errors.New("no network") })}
	all = awsCheckable(text)
	a.checkAWS(all)
	for _, c := range all {
		if c.State != "unchecked" && c.State != "left" {
			t.Errorf("%s: %s without a network", c.Profile, c.State)
		}
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
