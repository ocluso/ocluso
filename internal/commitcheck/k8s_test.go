package commitcheck

import (
	"encoding/base64"
	"fmt"
	"math/rand"
	"strings"
	"testing"
)

// mixedText is random letters and digits, made when the test runs: GitHub's
// push protection refuses realistic keys in the repository.
func mixedText(r *rand.Rand, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alnum[r.Intn(len(alnum))]
	}
	return string(b)
}

func pemBlock(r *rand.Rand, kind string) string { return pemLines(r, kind, 4) }

func pemLines(r *rand.Rand, kind string, n int) string {
	var b strings.Builder
	b.WriteString("-----BEGIN " + kind + "-----\n")
	for range n {
		b.WriteString(mixedText(r, 64) + "\n")
	}
	b.WriteString("-----END " + kind + "-----\n")
	return b.String()
}

func jwt(r *rand.Rand, claims string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"RS256","kid":"`+mixedText(r, 43)+`"}`)) + "." + enc([]byte(claims)) + "." + mixedText(r, 342)
}

// Keys that only what they encode tells apart.
func TestEncodedKeys(t *testing.T) {
	r := rand.New(rand.NewSource(3))
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	aws := mixedText(r, 18) + "/" + mixedText(r, 10) + "+" + mixedText(r, 10)
	sa := `{"iss":"kubernetes/serviceaccount","kubernetes.io/serviceaccount/namespace":"ci","sub":"system:serviceaccount:ci:deployer"}`
	bound := `{"aud":["https://kubernetes.default.svc"],"exp":1797000000,"iss":"https://oidc.eks.eu-west-2.amazonaws.com/id/ABC","kubernetes.io":{"namespace":"ci","serviceaccount":{"name":"deployer"}},"sub":"system:serviceaccount:ci:deployer"}`
	f := NewFinder(nil)
	for line, want := range map[string]string{
		"    client-key-data: " + b64(pemBlock(r, "EC PRIVATE KEY")):                                        pemBase64,
		"  tls.key: " + b64(pemBlock(r, "RSA PRIVATE KEY")):                                                 pemBase64,
		`key = "` + b64(pemBlock(r, "OPENSSH PRIVATE KEY")) + `"`:                                           pemBase64,
		"    client-certificate-data: " + b64(pemBlock(r, "CERTIFICATE")):                                   "",
		"  key: " + b64(pemBlock(r, "PUBLIC KEY")):                                                          "",
		"  key: " + b64(pemBlock(r, "ENCRYPTED PRIVATE KEY")):                                               "",
		"    token: " + jwt(r, sa):                                                                          k8sToken,
		"Authorization: Bearer " + jwt(r, bound):                                                            k8sToken,
		"id_token: " + jwt(r, `{"iss":"https://accounts.google.com","sub":"1234567890","name":"John Doe"}`): "",
		`STRIPE_KEY: "sk_` + `test_51` + mixedText(r, 97) + `"`:                                             "", // test mode: possible, not sure
		"rk_" + "test_51" + mixedText(r, 97):                                                                "",
		"sk_" + "test_" + mixedText(r, 24):                                                                  "", // the short form of Stripe's docs
		`  secret_key = "` + aws + `"`:                                                                      awsSecret,
		`aws_secret_key = "` + aws + `"`:                                                                    awsSecret,
		`    "    aws_secret_access_key=\"` + aws + `\")\n",`:                                               awsSecret,
		`  secret_key = "` + strings.ToLower(aws[:40]) + `"`:                                                "", // a checksum
		`  client_secret_key = "` + aws + `"`:                                                               "",
		`  secret_key_base = "` + aws + `"`:                                                                 "",
	} {
		var got []string
		for _, x := range f.find([]byte(line)) {
			got = append(got, x.kind)
		}
		if strings.Join(got, ",") != want {
			t.Errorf("%.70s: got %q, want %q", line, got, want)
		}
	}
}

// A long key in base64 is found whole, not only as far as a shape looks.
func TestLongPrivateKeyBase64(t *testing.T) {
	r := rand.New(rand.NewSource(5))
	v := base64.StdEncoding.EncodeToString([]byte(pemLines(r, "RSA PRIVATE KEY", 40)))
	found := NewFinder(nil).find([]byte("client-key-data: " + v + "\n"))
	if len(found) != 1 || found[0].start != len("client-key-data: ") || found[0].end != len("client-key-data: ")+len(v) {
		t.Errorf("%d characters: %+v", len(v), found)
	}
}

// The values under a Kubernetes Secret's data: are found when the Secret is
// added with them.
func TestKubernetesSecret(t *testing.T) {
	r := rand.New(rand.NewSource(4))
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	pw := "Q7!" + mixedText(r, 17)
	diff := func(file string, lines ...string) string {
		return fmt.Sprintf("diff --git a/x b/x\n--- /dev/null\n+++ b/%s\n@@ -0,0 +1,%d @@\n+%s\n", file, len(lines), strings.Join(lines, "\n+"))
	}
	head := []string{"apiVersion: v1", "kind: Secret", "metadata:", "  name: db", "type: Opaque", "data:"}
	secret := func(more ...string) []string { return append(append([]string{}, head...), more...) }
	for _, c := range []struct {
		diff string
		want string
	}{
		{diff("k8s/secret.yaml", secret("  DATABASE_PASSWORD: "+b64(pw), "  DATABASE_USER: "+b64("payments_service"), `  "api-token": "`+b64(mixedText(r, 32))+`"`)...),
			"k8s/secret.yaml:7 Kubernetes Secret value, k8s/secret.yaml:9 Kubernetes Secret value"},
		{diff("k8s/secret.yml", secret("  tls.crt: "+b64(pemBlock(r, "CERTIFICATE")), "  tls.key: "+b64(pemBlock(r, "RSA PRIVATE KEY")))...), "k8s/secret.yml:8 private key (base64)"},
		{diff("k8s/secret.yaml", secret("  .dockerconfigjson: "+b64(`{"auths":{"ghcr.io":{"auth":"`+b64("ci:"+pw)+`"}}}`))...), "k8s/secret.yaml:7 Kubernetes Secret value"},
		{diff("k8s/secret.yaml", secret("  url: "+b64("postgres://app:"+pw+"@db.acme.com/app"), "  endpoint: "+b64("https://api.acme.com/v2"), "  site: "+b64("https://api.acme.com/v2"))...),
			"k8s/secret.yaml:7 Kubernetes Secret value"},
		// Placeholders, words and templates.
		{diff("k8s/secret.yaml", secret("  password: "+b64("changeme"), "  password2: "+b64("postgres"), "  token: {{ .Values.token | b64enc }}", "  key: "+b64("short"))...), ""},
		// Not a Secret, or not under its data.
		{diff("k8s/config.yaml", "kind: ConfigMap", "data:", "  PASSWORD_HASH: "+b64(pw)), ""},
		{diff("k8s/sealed.yaml", "kind: SealedSecret", "spec:", "  encryptedData:", "    password: "+b64(pw)), ""},
		{diff("k8s/two.yaml", append(secret("  a: "+b64("x")), "---", "kind: ConfigMap", "data:", "  password: "+b64(pw))...), ""},
		{diff("k8s/secret.yaml", secret("  # an old one: "+b64(pw), "metadata2:", "  password: "+b64(pw))...), ""},
		{diff("k8s/secret.yaml", "data:", "  password: "+b64(pw), "kind: Secret"), ""},
		{diff("k8s/secret.json", secret("  password: "+b64(pw))...), ""},
		{diff("test/fixtures/secret.yaml", secret("  password: "+b64(pw))...), ""},
		{diff("k8s/secret.yaml", secret("  password: "+b64(pw)+" # ocluso:allow")...), ""},
	} {
		s, err := NewFinder(nil).ReadDiff(strings.NewReader(c.diff), nil)
		var got []string
		for _, h := range s.Hits {
			got = append(got, fmt.Sprintf("%s:%d %s", h.File, h.Line, h.Kind))
		}
		if g := strings.Join(got, ", "); err != nil || g != c.want {
			t.Errorf("%s\n got %q %v\nwant %q", c.diff[:min(len(c.diff), 90)], g, err, c.want)
		}
	}
}
