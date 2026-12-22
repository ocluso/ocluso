package cli

import (
	"crypto/rand"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeAWS makes a value of n letters in both cases, as no placeholder is. Made
// at run time: a realistic pair in the source would be refused by GitHub.
func fakeAWS(prefix string, n int, from string) string {
	b := []byte(prefix)
	for len(b) < n {
		x, _ := rand.Int(rand.Reader, big.NewInt(int64(len(from))))
		b = append(b, from[x.Int64()])
	}
	return string(b)
}

func TestAWSFiles(t *testing.T) {
	home := t.TempDir()
	os.Chmod(home, 0o755)
	t.Setenv("HOME", home)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "")
	t.Setenv("AWS_CONFIG_FILE", "")
	const mixed, upper = "BCDFGHJKLMNPQRSTVWYZbcdfghjklmnpqrstvwyz2345678/+", "BCDFGHJKLMNPQRSTVWYZ234567"
	secret := func() string { return fakeAWS("", 40, mixed) }
	keep, temp, bare, cached, sso := secret(), secret(), secret(), secret(), fakeAWS("", 60, mixed)
	put := func(name, text string, mode os.FileMode) {
		p := filepath.Join(home, ".aws", name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(text), mode)
	}
	put("credentials", "[default]\naws_access_key_id = "+fakeAWS("AKIA", 20, upper)+"\naws_secret_access_key = "+keep+"\n\n"+
		"[work]\naws_access_key_id = "+fakeAWS("ASIA", 20, upper)+"\naws_secret_access_key = "+temp+"\naws_session_token = "+fakeAWS("", 200, mixed)+"\n", 0o600)
	put("config", "[default]\nregion = eu-west-1\n", 0o644)
	put("old_secret", bare+"\n", 0o644)
	put("old_id", fakeAWS("AKIA", 20, upper)+"\n", 0o644)
	put("cli/cache/abc.json", `{"Credentials":{"AccessKeyId":"`+fakeAWS("ASIA", 20, upper)+`","SecretAccessKey":"`+cached+`","SessionToken":"`+fakeAWS("", 200, mixed)+`"}}`, 0o600)
	put("sso/cache/def.json", `{"startUrl":"https://example.awsapps.com/start","accessToken":"`+sso+`","expiresAt":"2026-12-21T10:00:00Z"}`, 0o600)
	put("sso/cache/reg.json", `{"clientId":"x","clientSecret":"`+fakeAWS("", 60, mixed)+`"}`, 0o600)
	put("big", strings.Repeat("aws_secret_access_key = "+secret()+"\n", 3000), 0o600)

	got := map[string]awsSpot{}
	for _, s := range awsFiles(home) {
		got[tilde(s.where)+map[bool]string{true: " temporary"}[s.temporary]] = s
	}
	want := map[string]struct {
		names  string
		values int
		others bool
	}{
		"~/.aws/credentials":           {"profile default", 1, false},
		"~/.aws/credentials temporary": {"profile work", 1, false},
		"~/.aws/old_secret":            {"AWS secret key, alone in its file", 1, true},
		"~/.aws/cli/cache temporary":   {"1 file", 1, false},
		"~/.aws/sso/cache temporary":   {"1 file", 1, false},
	}
	for k, w := range want {
		s, ok := got[k]
		if !ok || strings.Join(s.names, ", ") != w.names || len(s.values) != w.values || s.others != w.others {
			t.Errorf("%s: %+v, want %+v", k, s, w)
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok {
			t.Errorf("%s should not be listed", k)
		}
	}
	if s := got["~/.aws/old_secret"]; chmodFix(s) != "chmod 600 ~/.aws/old_secret" || s.values[0] != bare {
		t.Errorf("fix: %s", chmodFix(s))
	}

	// Nobody else gets into a private home.
	os.Chmod(home, 0o700)
	if othersCanReadIn(home, filepath.Join(home, ".aws", "old_secret")) {
		t.Error("home is private")
	}
}
